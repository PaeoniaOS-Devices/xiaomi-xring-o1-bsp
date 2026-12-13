#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track A Coldboot Fragment (runs BEFORE Step 7z Enforcing=1 barrier,
# AFTER Step 6d HUKS SA:3510 bringup)
# Target: /vendor/bin/coldboot_fragment_w49d_t1.sh (u:object_r:dijun_hw_diag_exec:s0)
#
# Responsibilities:
#   1. Invoke upgraded full-depth idempotent fix_bh17_unlabeled_el1_bundle.sh --coldboot
#      before Step 7z flips Enforcing=1 (Plan A zero-wipe /data).
#   2. DEF-10 ClockWeatherCard freeze guard:
#      If com.huawei.hmsapp.totemweather:form was spawned BEFORE Step 6d huks_service
#      (SA:3510) came up (comparing /proc/<pid>/stat starttime ticks), gracefully send
#      a single one-shot SIGTERM per boot_id AFTER HUKS is ready and xattr labels are
#      repaired, allowing form_mgr_service / SceneBoard to respawn a clean instance
#      that restores per-minute TIME_TICK / onDateChange updates.
#
# Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe:
#   - ZERO awk, ZERO tr, ZERO sed -i, ZERO grep '\|', ZERO sqlite3 CLI
#   - NEVER touches userauth_db.bin, SceneBoard, huks_service, or OLED backlight

set -u
export PATH="/system/bin:/vendor/bin:/bin:/usr/bin"

w49d_t1_log() {
    _msg="$1"
    _lfile="${DIJUN_W49D_T1_LOG:-${_W49D_ROOT}/data/vendor/dijun_m4_coldboot.log}"
    echo "w49d_t1: $_msg"
    if [ -n "$_lfile" ]; then
        _ldir="${_lfile%/*}"
        [ -d "$_ldir" ] || mkdir -p "$_ldir" 2>/dev/null || true
        printf 'w49d_t1 %s\n' "$_msg" >> "$_lfile" 2>/dev/null || true
    fi
}

# Read /proc/<pid>/stat field 22 (starttime ticks) in pure POSIX sh (immune to spaces/parens in comm)
w49d_t1_proc_start_ticks() {
    _stat_file="$1"
    PROC_TICKS=""
    [ -r "$_stat_file" ] || return 1
    IFS= read -r _sline < "$_stat_file" || return 1
    _after="${_sline##*) }"
    if [ "$_after" = "$_sline" ]; then
        return 1
    fi
    _old_ifs="$IFS"
    IFS=' 	'
    set -- $_after
    IFS="$_old_ifs"
    if [ "$#" -lt 20 ]; then
        return 1
    fi
    shift 19
    case "$1" in
        ''|*[!0-9]*)
            return 1
            ;;
    esac
    PROC_TICKS="$1"
    return 0
}

w49d_t1_find_huks_pid_and_ticks() {
    _proc_root="$1"
    HUKS_PID=""
    HUKS_TICKS=""
    for _pdir in "$_proc_root"/[0-9]*; do
        [ -d "$_pdir" ] || continue
        _pid="${_pdir##*/}"
        [ -r "$_pdir/comm" ] || continue
        IFS= read -r _comm < "$_pdir/comm" 2>/dev/null || continue
        if [ "$_comm" = "huks_service" ]; then
            if w49d_t1_proc_start_ticks "$_pdir/stat"; then
                # Track newest active huks_service instance (highest starttime ticks)
                if [ -z "$HUKS_TICKS" ] || [ "$PROC_TICKS" -gt "$HUKS_TICKS" ]; then
                    HUKS_PID="$_pid"
                    HUKS_TICKS="$PROC_TICKS"
                fi
            fi
        fi
    done
    [ -n "$HUKS_PID" ]
}

w49d_t1_reconcile_totemweather_form() {
    _proc_root="${DIJUN_W49D_PROC_ROOT:-${_W49D_ROOT}/proc}"
    _param_bin="${DIJUN_PARAM_BIN:-param}"
    _kill_bin="${DIJUN_W49D_KILL_BIN:-kill}"
    _boot_id_file="${_proc_root}/sys/kernel/random/boot_id"

    _boot_id="unknown"
    if [ -r "$_boot_id_file" ]; then
        IFS= read -r _boot_id < "$_boot_id_file" 2>/dev/null || _boot_id="unknown"
    fi
    _mark_dir="${_W49D_ROOT}/data/local/tmp"
    mkdir -p "$_mark_dir" 2>/dev/null || true
    _mark_file="${_mark_dir}/.w49d_t1_weather_form_reconciled.${_boot_id}"

    if [ -f "$_mark_file" ]; then
        w49d_t1_log "def10_reconcile=already_done boot_id=$_boot_id"
        return 0
    fi

    # 1. Confirm Step 6d HUKS SA:3510 is ready (bounded 5s wait, never blocks coldboot)
    _huks_ready=""
    _tries=0
    while [ "$_tries" -lt 10 ]; do
        if command -v "$_param_bin" >/dev/null 2>&1 || [ -x "$_param_bin" ]; then
            _huks_ready="$("$_param_bin" get bootevent.huksService.ready 2>/dev/null || true)"
        fi
        case "$_huks_ready" in
            true*|1*)
                break
                ;;
        esac
        if w49d_t1_find_huks_pid_and_ticks "$_proc_root"; then
            # On offline test or if param not set yet but huks_service is alive after Step 6d
            [ "$_tries" -ge 4 ] && break
        fi
        usleep 500000 2>/dev/null || sleep 1
        _tries=$((_tries + 1))
    done

    if ! w49d_t1_find_huks_pid_and_ticks "$_proc_root"; then
        w49d_t1_log "def10_reconcile=skipped reason=huks_pid_missing huks_ready=${_huks_ready:-unset}"
        return 0
    fi

    case "$_huks_ready" in
        true*|1*)
            ;;
        *)
            w49d_t1_log "def10_reconcile=skipped reason=huks_not_ready huks_pid=$HUKS_PID huks_ready=${_huks_ready:-unset}"
            return 0
            ;;
    esac

    # 2. Find com.huawei.hmsapp.totemweather:form spawned strictly BEFORE huks_service
    _restarted=0
    _kept_fresh=0
    for _pdir in "$_proc_root"/[0-9]*; do
        [ -d "$_pdir" ] || continue
        _pid="${_pdir##*/}"
        [ "$_pid" != "$HUKS_PID" ] || continue
        [ -r "$_pdir/cmdline" ] || continue
        if grep -q -a -F "com.huawei.hmsapp.totemweather:form" "$_pdir/cmdline" 2>/dev/null; then
            if w49d_t1_proc_start_ticks "$_pdir/stat"; then
                if [ "$PROC_TICKS" -lt "$HUKS_TICKS" ]; then
                    if "$_kill_bin" -15 "$_pid" 2>/dev/null; then
                        _restarted=$((_restarted + 1))
                        w49d_t1_log "def10_reconcile=sigterm_sent pid=$_pid weather_ticks=$PROC_TICKS huks_pid=$HUKS_PID huks_ticks=$HUKS_TICKS"
                        # Wait briefly (up to 2s) for graceful exit
                        _w=0
                        while [ "$_w" -lt 10 ] && [ -d "$_pdir" ]; do
                            usleep 200000 2>/dev/null || sleep 1
                            _w=$((_w + 1))
                        done
                    else
                        w49d_t1_log "def10_reconcile=sigterm_failed pid=$_pid"
                    fi
                else
                    _kept_fresh=$((_kept_fresh + 1))
                    w49d_t1_log "def10_reconcile=kept_fresh pid=$_pid weather_ticks=$PROC_TICKS huks_ticks=$HUKS_TICKS"
                fi
            fi
        fi
    done

    printf 'boot_id=%s huks_pid=%s huks_ticks=%s restarted=%s kept_fresh=%s\n' \
        "$_boot_id" "$HUKS_PID" "$HUKS_TICKS" "$_restarted" "$_kept_fresh" > "$_mark_file" 2>/dev/null || true
    w49d_t1_log "def10_reconcile=done huks_pid=$HUKS_PID huks_ticks=$HUKS_TICKS restarted=$_restarted kept_fresh=$_kept_fresh"
    return 0
}

dijun_w49d_t1_coldboot_apply() {
    _W49D_ROOT="${DIJUN_W49D_SYSROOT:-}"
    if [ "$_W49D_ROOT" = "/" ]; then
        _W49D_ROOT=""
    else
        _W49D_ROOT="${_W49D_ROOT%/}"
    fi

    _bh17_script="${DIJUN_BH17_SCRIPT:-/vendor/bin/fix_bh17_unlabeled_el1_bundle.sh}"
    _xattr_log="${DIJUN_BH17_LOG:-${_W49D_ROOT}/data/local/tmp/bh17_xattr_fix.log}"
    _mounts_file="${DIJUN_W49D_MOUNTS_FILE:-${_W49D_ROOT}/proc/mounts}"
    _f2fs_seed_mark="${_W49D_ROOT}/data/vendor/dijun/.f2fs_clean_seeded_v2"

    # Step A: Track 1 Pure F2FS Fastpath vs Legacy Dirty ext4 Full-Depth xattr Repair
    # When /data is formatted as fresh zero-compression F2FS v2 (mounted with seclabel),
    # skip the 45s legacy ext4 full-disk unlabeled scan and record clean F2FS state immediately.
    _is_clean_f2fs=0
    if [ -r "$_mounts_file" ] && grep -qaE " (${_W49D_ROOT})?/data f2fs " "$_mounts_file" 2>/dev/null; then
        if [ -f "$_f2fs_seed_mark" ]; then
            _is_clean_f2fs=1
        elif [ ! -d "${_W49D_ROOT}/data/app/el1/bundle" ]; then
            _is_clean_f2fs=1
        else
            _el1_z="$(ls -ldZ "${_W49D_ROOT}/data/app/el1/bundle" 2>/dev/null || true)"
            case "$_el1_z" in
                *:unlabeled:*) _is_clean_f2fs=0 ;;
                *) _is_clean_f2fs=1 ;;
            esac
        fi
    fi

    if [ "$_is_clean_f2fs" -eq 1 ]; then
        _xldir="${_xattr_log%/*}"
        [ -d "$_xldir" ] || mkdir -p "$_xldir" 2>/dev/null || true
        printf 'FIXED_TOTAL=0 F2FS_CLEAN_FASTPATH=1\n' > "$_xattr_log" 2>/dev/null || true
        _smd="${_f2fs_seed_mark%/*}"
        [ -d "$_smd" ] || mkdir -p "$_smd" 2>/dev/null || true
        printf 'fs=f2fs clean_seed=1\n' > "$_f2fs_seed_mark" 2>/dev/null || true
        chmod 0644 "$_f2fs_seed_mark" 2>/dev/null || true
        w49d_t1_log "xattr_fix_skipped=clean_f2fs_data FIXED_TOTAL=0"
    elif [ -r "$_bh17_script" ]; then
        if [ -n "$_W49D_ROOT" ]; then
            /bin/sh "$_bh17_script" --coldboot --sys-root "$_W49D_ROOT" --log-file "$_xattr_log" >/dev/null 2>&1
            _rc=$?
        else
            /system/bin/sh "$_bh17_script" --coldboot --log-file "$_xattr_log" >/dev/null 2>&1
            _rc=$?
        fi
        _summary="$(grep -a '^FIXED_TOTAL=' "$_xattr_log" 2>/dev/null | tail -n 1 || echo 'FIXED_TOTAL=NA')"
        w49d_t1_log "xattr_fix_rc=$_rc $_summary"
    else
        w49d_t1_log "xattr_fix_skipped=missing_script path=$_bh17_script"
    fi

    # Step B: DEF-10 early-spawned totemweather:form reconciliation after HUKS SA:3510 ready
    w49d_t1_reconcile_totemweather_form
    return 0
}

# Execute directly if invoked as a standalone script (skip if sourced by dijun_m4_coldboot.sh)
case "${0##*/}" in
    coldboot_fragment_w49d_t1.sh)
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --sys-root)
                    [ "$#" -ge 2 ] || { echo "ERROR: --sys-root requires arg" >&2; exit 2; }
                    DIJUN_W49D_SYSROOT="$2"
                    shift 2
                    ;;
                --bh17-script)
                    [ "$#" -ge 2 ] || { echo "ERROR: --bh17-script requires arg" >&2; exit 2; }
                    DIJUN_BH17_SCRIPT="$2"
                    shift 2
                    ;;
                --apply)
                    shift
                    ;;
                -h|--help)
                    echo "Usage: sh coldboot_fragment_w49d_t1.sh [--apply] [--sys-root <dir>] [--bh17-script <path>]"
                    exit 0
                    ;;
                *)
                    echo "ERROR: unknown option: $1" >&2
                    exit 2
                    ;;
            esac
        done
        dijun_w49d_t1_coldboot_apply
        exit $?
        ;;
esac
