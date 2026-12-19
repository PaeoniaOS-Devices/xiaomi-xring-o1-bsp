#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# u3b2_hotbind_npu_oss_test.sh - Zero-flash reversible MS_BIND live-test harness
# for U-3b2 L4 promotion (dijun_npu_bridge_dual + init.dijun.npu_oss.cfg).
#
# Strict POSIX / Toybox / mksh R59 compatibility:
#   - ZERO grep \|, awk, sed, tr, cut, [[, local, stat -c, usleep, <<EOF, recursive-remove
#   - Default mode is dry-run (read-only); explicit apply/probe-only/verify/rollback
#   - Two-step read-only bind mounts (mount -o bind -- + mount -o remount,bind,ro --)
#   - Anti-reentrant INT/TERM cleanup traps and strict Fail-Closed JSON/socket checks
#   - Preserves stock /dev/unix/socket/dijun/npu.v1 untouched at all times

set -u
umask 0022

ACTION="dry-run"
STAGE_DIR="/data/local/tmp/u3b2_l4_hotbind"
TARGET_MODE="oss"
WAIT_SEC=3
AUTO_ROLLBACK=0
ALLOW_NO_STOCK_SOCK=0

usage() {
    printf '%s\n' \
        "Usage: u3b2_hotbind_npu_oss_test.sh <dry-run|probe-only|apply|verify|rollback> [options]" \
        "Actions:" \
        "  dry-run              Print execution plan without modifying system state (default)" \
        "  probe-only           Run selftest + oss-strict hardware probe on staged binary only" \
        "  apply                Bind-mount staged files (ro), verify oss_ready, switch backend" \
        "  verify               Verify active backend param, stock socket integrity, and oss socket" \
        "  rollback             Switch backend back to stock and unmount any MS_BIND mounts" \
        "Options:" \
        "  --stage-dir DIR      Absolute staged artifact dir (default: /data/local/tmp/u3b2_l4_hotbind)" \
        "  --mode MODE          oss (default, oss-strict) | oss-fallback | stock" \
        "  --wait-sec N         Seconds to poll socket state after switch (0..30, default: 3)" \
        "  --keep-bound         Keep MS_BIND mounts & backend active after apply (default)" \
        "  --auto-rollback      Automatically roll back to stock + umount before apply exits" \
        "  --allow-no-stock-sock  Allow verify without stock /dev/unix/socket/dijun/npu.v1" \
        "  --help | -h          Show this usage"
}

u3h_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

u3h_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

u3h_is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        dry-run|probe-only|apply|verify|rollback) ACTION="$1"; shift ;;
        --stage-dir)
            [ "$#" -ge 2 ] || { printf 'U3B2_HOTBIND_RESULT=FAIL reason=missing_stage_dir\n'; exit 2; }
            STAGE_DIR="$2"; shift 2
            ;;
        --stage-dir=*) STAGE_DIR="${1#--stage-dir=}"; shift ;;
        --mode)
            [ "$#" -ge 2 ] || { printf 'U3B2_HOTBIND_RESULT=FAIL reason=missing_mode\n'; exit 2; }
            TARGET_MODE="$2"; shift 2
            ;;
        --mode=*) TARGET_MODE="${1#--mode=}"; shift ;;
        --wait-sec)
            [ "$#" -ge 2 ] || { printf 'U3B2_HOTBIND_RESULT=FAIL reason=missing_wait_sec\n'; exit 2; }
            WAIT_SEC="$2"; shift 2
            ;;
        --wait-sec=*) WAIT_SEC="${1#--wait-sec=}"; shift ;;
        --keep-bound) AUTO_ROLLBACK=0; shift ;;
        --auto-rollback) AUTO_ROLLBACK=1; shift ;;
        --allow-no-stock-sock) ALLOW_NO_STOCK_SOCK=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'U3B2_HOTBIND_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

case "$STAGE_DIR" in
    /*) ;;
    *)
        printf 'U3B2_HOTBIND_RESULT=FAIL reason=stage_dir_not_absolute\n'
        exit 2
        ;;
esac
if u3h_has_dotdot "$STAGE_DIR" || u3h_has_newline "$STAGE_DIR"; then
    printf 'U3B2_HOTBIND_RESULT=FAIL reason=unsafe_stage_dir\n'
    exit 2
fi
if ! u3h_is_uint "$WAIT_SEC" || [ "$WAIT_SEC" -gt 30 ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL reason=invalid_wait_sec\n'
    exit 2
fi
case "$TARGET_MODE" in
    oss|oss-fallback|stock) ;;
    *)
        printf 'U3B2_HOTBIND_RESULT=FAIL reason=invalid_mode\n'
        exit 2
        ;;
esac

BIN_SRC="${STAGE_DIR}/dijun_npu_bridge_dual"
CFG_SRC="${STAGE_DIR}/init.dijun.npu_oss.cfg"
BIN_DST="/vendor/bin/dijun_npu_bridge_dual"
CFG_DST="/vendor/etc/init/init.dijun.npu_oss.cfg"
SOCK_OSS="/dev/unix/socket/dijun/npu_oss.v1"
SOCK_STOCK="/dev/unix/socket/dijun/npu.v1"

u3h_is_mounted() {
    _im_target="$1"
    [ -r /proc/mounts ] || return 1
    while IFS=' ' read -r _im_dev _im_mp _im_rest; do
        if [ "$_im_mp" = "$_im_target" ]; then
            return 0
        fi
    done < /proc/mounts
    return 1
}

u3h_bind_ro() {
    _br_src="$1"
    _br_dst="$2"
    mount -o bind -- "$_br_src" "$_br_dst" || return 1
    mount -o remount,bind,ro -- "$_br_dst" || {
        umount -- "$_br_dst" >/dev/null 2>&1 || true
        return 1
    }
    return 0
}

u3h_run_selftest_and_probe() {
    _sp_bin="$1"
    _sp_st="$("$_sp_bin" --selftest --json 2>&1)" || {
        printf 'ERR: selftest exit non-zero: %s\n' "$_sp_st" >&2
        return 1
    }
    case "$_sp_st" in
        *'"selftest":"PASS"'*) ;;
        *)
            printf 'ERR: selftest JSON missing PASS: %s\n' "$_sp_st" >&2
            return 1
            ;;
    esac
    case "$_sp_st" in
        *'"fails":0'*) ;;
        *)
            printf 'ERR: selftest JSON fails != 0: %s\n' "$_sp_st" >&2
            return 1
            ;;
    esac
    _sp_pr="$("$_sp_bin" --mode oss-strict --probe-once --dev-root /dev --sysfs-devfreq /sys/class/devfreq/npu_freq --json 2>&1)" || {
        printf 'ERR: probe-once exit non-zero: %s\n' "$_sp_pr" >&2
        return 1
    }
    printf '%s\n' "$_sp_pr"
    case "$_sp_pr" in
        *'"rc":0'*) ;;
        *)
            printf 'ERR: probe-once rc != 0\n' >&2
            return 2
            ;;
    esac
    case "$_sp_pr" in
        *'"oss_ready":1'*) ;;
        *)
            printf 'ERR: probe-once oss_ready != 1\n' >&2
            return 2
            ;;
    esac
    case "$_sp_pr" in
        *'"dev_mask":"0x0"'*)
            printf 'ERR: probe-once dev_mask is 0x0\n' >&2
            return 2
            ;;
        *'"dev_mask":"0x'*) ;;
        *)
            printf 'ERR: probe-once missing hex dev_mask\n' >&2
            return 2
            ;;
    esac
    return 0
}

u3h_wait_oss_sock() {
    _ws_want="$1"
    _ws_i=0
    while [ "$_ws_i" -le "$WAIT_SEC" ]; do
        if [ "$_ws_want" -eq 1 ]; then
            [ -S "$SOCK_OSS" ] && return 0
        else
            [ ! -S "$SOCK_OSS" ] && return 0
        fi
        if [ "$_ws_i" -lt "$WAIT_SEC" ]; then
            sleep 1
        fi
        _ws_i=$((_ws_i + 1))
    done
    return 1
}

u3h_rollback() {
    _rb_rc=0
    if command -v param >/dev/null 2>&1; then
        param set persist.dijun.npu.backend stock >/dev/null 2>&1 || _rb_rc=1
        u3h_wait_oss_sock 0 || _rb_rc=1
    else
        _rb_rc=1
    fi
    if u3h_is_mounted "$BIN_DST"; then
        umount -- "$BIN_DST" >/dev/null 2>&1 || _rb_rc=1
    fi
    if u3h_is_mounted "$CFG_DST"; then
        umount -- "$CFG_DST" >/dev/null 2>&1 || _rb_rc=1
    fi
    if u3h_is_mounted "$BIN_DST" || u3h_is_mounted "$CFG_DST"; then
        _rb_rc=1
    fi
    return "$_rb_rc"
}

if [ "$ACTION" = "dry-run" ]; then
    printf 'U3B2_HOTBIND_PLAN stage_dir=%s mode=%s wait_sec=%s auto_rollback=%s\n' \
        "$STAGE_DIR" "$TARGET_MODE" "$WAIT_SEC" "$AUTO_ROLLBACK"
    printf '  1. validate staged %s & %s (regular non-symlink files) and /vendor placeholders\n' "$BIN_SRC" "$CFG_SRC"
    printf '  2. verify stock socket %s remains untouched\n' "$SOCK_STOCK"
    printf '  3. two-step bind-mount (bind + remount,bind,ro) %s -> %s and %s -> %s\n' "$BIN_SRC" "$BIN_DST" "$CFG_SRC" "$CFG_DST"
    printf '  4. run selftest + --probe-once --mode oss-strict and require oss_ready=1 & dev_mask!=0x0\n'
    printf '  5. param set persist.dijun.npu.backend %s and poll %s ready\n' "$TARGET_MODE" "$SOCK_OSS"
    printf '  6. explicit rollback: param set persist.dijun.npu.backend stock + umount -- binds\n'
    printf 'U3B2_HOTBIND_RESULT=PASS action=dry-run mode=%s\n' "$TARGET_MODE"
    exit 0
fi

if [ "$ACTION" = "probe-only" ]; then
    if [ "$(id -u)" -ne 0 ]; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=probe-only reason=uid_not_root\n'
        exit 1
    fi
    if [ ! -f "$BIN_SRC" ] || [ -L "$BIN_SRC" ] || [ ! -x "$BIN_SRC" ]; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=probe-only reason=missing_staged_bin\n'
        exit 1
    fi
    u3h_run_selftest_and_probe "$BIN_SRC"
    _pr_rc=$?
    if [ "$_pr_rc" -eq 0 ]; then
        printf 'U3B2_HOTBIND_RESULT=PASS action=probe-only\n'
        exit 0
    fi
    if [ "$_pr_rc" -eq 2 ]; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=probe-only reason=probe_oss_not_ready\n'
    else
        printf 'U3B2_HOTBIND_RESULT=FAIL action=probe-only reason=selftest_or_probe_failed\n'
    fi
    exit 1
fi

if [ "$ACTION" = "rollback" ]; then
    if u3h_rollback; then
        printf 'U3B2_HOTBIND_RESULT=PASS action=rollback\n'
        exit 0
    fi
    printf 'U3B2_HOTBIND_RESULT=FAIL action=rollback\n'
    exit 1
fi

if [ "$ACTION" = "verify" ]; then
    if ! command -v param >/dev/null 2>&1; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=verify reason=param_cmd_missing\n'
        exit 1
    fi
    _cur_be="$(param get persist.dijun.npu.backend 2>/dev/null || printf '')"
    case "$_cur_be" in
        stock|oss|oss-fallback) ;;
        *)
            printf 'U3B2_HOTBIND_STATUS backend=%s stock_sock=unknown oss_sock=unknown\n' "${_cur_be:-empty}"
            printf 'U3B2_HOTBIND_RESULT=FAIL action=verify reason=invalid_backend backend=%s\n' "${_cur_be:-empty}"
            exit 1
            ;;
    esac
    _stock_ok=0
    _oss_ok=0
    [ -S "$SOCK_STOCK" ] && _stock_ok=1
    [ -S "$SOCK_OSS" ] && _oss_ok=1
    printf 'U3B2_HOTBIND_STATUS backend=%s stock_sock=%s oss_sock=%s\n' "$_cur_be" "$_stock_ok" "$_oss_ok"
    if [ "$ALLOW_NO_STOCK_SOCK" -eq 0 ] && [ "$_stock_ok" -ne 1 ]; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=verify reason=missing_stock_sock backend=%s\n' "$_cur_be"
        exit 1
    fi
    if [ "$_cur_be" = "stock" ]; then
        if [ "$_oss_ok" -eq 0 ]; then
            printf 'U3B2_HOTBIND_RESULT=PASS action=verify backend=stock\n'
            exit 0
        fi
        printf 'U3B2_HOTBIND_RESULT=FAIL action=verify reason=unexpected_oss_sock_in_stock\n'
        exit 1
    fi
    if [ "$_oss_ok" -eq 1 ]; then
        printf 'U3B2_HOTBIND_RESULT=PASS action=verify backend=%s\n' "$_cur_be"
        exit 0
    fi
    printf 'U3B2_HOTBIND_RESULT=FAIL action=verify reason=missing_oss_sock backend=%s\n' "$_cur_be"
    exit 1
fi

# ACTION == apply (requires uid=0, param CLI, staged files, and existing /vendor placeholders)
if [ "$(id -u)" -ne 0 ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=uid_not_root\n'
    exit 1
fi
if ! command -v param >/dev/null 2>&1; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=param_cmd_missing\n'
    exit 1
fi
if [ ! -f "$BIN_SRC" ] || [ -L "$BIN_SRC" ] || [ ! -x "$BIN_SRC" ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=missing_staged_bin\n'
    exit 1
fi
if [ ! -f "$CFG_SRC" ] || [ -L "$CFG_SRC" ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=missing_staged_cfg\n'
    exit 1
fi
if [ ! -f "$BIN_DST" ] || [ -L "$BIN_DST" ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=missing_vendor_bin_placeholder\n'
    exit 1
fi
if [ ! -f "$CFG_DST" ] || [ -L "$CFG_DST" ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=missing_vendor_cfg_placeholder\n'
    exit 1
fi

APPLY_OK=0
CLEANED=0
cleanup_on_exit() {
    if [ "$CLEANED" -eq 0 ]; then
        if [ "$APPLY_OK" -eq 0 ] || [ "$AUTO_ROLLBACK" -eq 1 ]; then
            CLEANED=1
            u3h_rollback >/dev/null 2>&1 || true
        fi
    fi
}
trap 'cleanup_on_exit' EXIT
trap 'trap "" INT TERM; APPLY_OK=0; cleanup_on_exit; exit 130' INT
trap 'trap "" INT TERM; APPLY_OK=0; cleanup_on_exit; exit 143' TERM

if ! u3h_is_mounted "$BIN_DST"; then
    u3h_bind_ro "$BIN_SRC" "$BIN_DST" || {
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=bind_bin_failed\n'
        exit 1
    }
fi
if ! u3h_is_mounted "$CFG_DST"; then
    u3h_bind_ro "$CFG_SRC" "$CFG_DST" || {
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=bind_cfg_failed\n'
        exit 1
    }
fi

u3h_run_selftest_and_probe "$BIN_DST"
_ap_rc=$?
if [ "$_ap_rc" -ne 0 ]; then
    if [ "$_ap_rc" -eq 2 ]; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=probe_oss_not_ready\n'
    else
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=selftest_or_probe_failed\n'
    fi
    exit 1
fi

_had_stock_sock=0
[ -S "$SOCK_STOCK" ] && _had_stock_sock=1

param set persist.dijun.npu.backend "$TARGET_MODE" || {
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=param_set_failed\n'
    exit 1
}

if [ "$TARGET_MODE" = "stock" ]; then
    if ! u3h_wait_oss_sock 0; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=oss_socket_still_present\n'
        exit 1
    fi
else
    if ! u3h_wait_oss_sock 1; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=oss_socket_not_ready\n'
        exit 1
    fi
fi

if [ "$_had_stock_sock" -eq 1 ] && [ ! -S "$SOCK_STOCK" ]; then
    printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=stock_socket_disrupted\n'
    exit 1
fi

if [ "$AUTO_ROLLBACK" -eq 1 ]; then
    CLEANED=1
    if ! u3h_rollback; then
        printf 'U3B2_HOTBIND_RESULT=FAIL action=apply reason=auto_rollback_failed\n'
        exit 1
    fi
else
    APPLY_OK=1
fi

printf 'U3B2_HOTBIND_RESULT=PASS action=apply mode=%s auto_rollback=%s\n' "$TARGET_MODE" "$AUTO_ROLLBACK"
exit 0
