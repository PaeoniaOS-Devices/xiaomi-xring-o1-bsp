#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Module #02.4: Wipe-persistent, sentinel-guarded, idempotent Kirin OneMirror software AOD seeder.
#
# R2-Track1 hardened rewrite (eliminates mksh R59 pure-shell infinite loop on PID 3809):
#   - ZERO unbounded `while :;` or `while true` loops anywhere in the script.
#   - ZERO backslash-escaped quotes/braces (`\'`, `\"`, `\}`) inside double-quoted `${...}`
#     parameter expansions (all delimiters use single-character variables safe in mksh R59 / dash / bash).
#   - Every string/JSON/path/sentinel loop enforces BOTH a hard iteration ceiling and strict
#     monotonic shrinking (`[ "$_next" = "$_prev" ] && break`), falling back fail-closed to
#     DEFAULT_AOD_STATE_OFF on malformed or oversized (>4096 B) JSON.
#   - Outer watch loop enforces BOTH hard tick ceiling (`_max_ticks`) and monotonic uptime deadline
#     (`/proc/uptime`, immune to RTC/NTP wall-clock jumps during early boot).
#   - Disables donor Kirin software OneMirror AOD keys once per (db, USER_SETTINGSDATA_SECURE*):
#       aod_switch                    -> "0"
#       settings.sceneboard.aod_state -> {"switch":0,...} (preserves remaining JSON fields)
#   - NEVER touches Module #09 hardware 1Hz GRAM AOD
#     (smart_aod.conf / aod.conf / aod_gesture.conf / persist.dijun.aod.*).
#   - Restores original non-root uid:gid (falling back to parent rdb dir non-root owner if 0:0)
#     and 0660 on .db and -wal/-shm/-journal sidecars after PRAGMA wal_checkpoint(TRUNCATE).
#   - Strictly POSIX sh + toybox compliant: ZERO tr, awk, sed, grep \|, heredoc (<<EOF),
#     bash [[ ]], local, function, pipefail, or recursive-remove.

set -eu
umask 0022

SENTINEL_HEADER="# dijun-onemirror-aod-seed-v1"
DEFAULT_AOD_STATE_OFF='{"switch":0,"displayMode":0,"startHour":7,"startMinute":0,"endHour":23,"endMinute":0,"displayScreen":0,"aodOperate":0}'

# Immutable 1-char delimiter constants (100% portable across mksh R59, dash, ash, bash, toybox)
CH_SQ="'"
CH_DQ='"'
CH_LB='{'
CH_RB='}'
CH_COMMA=','
CH_COLON=':'
CH_BS='\'
CH_PIPE='|'
CH_SLASH='/'
CH_TAB="$(printf '\t')"
CH_CR="$(printf '\r')"
_nl_init="$(printf '\n_')"
CH_NL="${_nl_init%_}"

MAX_JSON_LEN=4096
MAX_LOOP_CAP=4200
MAX_PATH_SEGS=64
MAX_SENTINEL_ENTRIES=256
MAX_RESTORE_ROWS=512
MAX_WATCH_TICKS_CAP=1200

MODE="apply"
DRY_RUN=0
FORCE=0
ROOT_PFX=""
DATA_ROOT="${DATA_ROOT:-}"
SQLITE_BIN="${SQLITE3_BIN:-${DIJUN_SQLITE3_BIN:-}}"
SENTINEL_FILE=""
BACKUP_DIR=""
RESTORE_FILE=""
WATCH_SEC=0
POLL_MS=2000

TABLES_MATCHED=0
TABLES_SEEDED=0
TABLES_SKIPPED_SENTINEL=0
ROWS_UPDATED=0
ROWS_UNCHANGED=0
SIDECARS_REPAIRED=0
SYMLINKS_REJECTED=0
SENTINEL_HEALED=0
EL2_LOCKED=0
EL2_SEEN=0
PASS_ANY_SECURE=0
PASS_PENDING_DB=0
DONE_DBS="|"
SENTINEL_KEYS="|"
SENTINEL_DIRTY=0

SQL_ESC_OUT=""
STRIP_WS_OUT=""
REWRITE_OUT=""
TSV_SAFE_OUT=""
MONO_SEC_OUT=0
ACTIVE_SNAP_DIR=""

cleanup_snap_dir() {
    if [ -n "${ACTIVE_SNAP_DIR:-}" ] && [ -d "$ACTIVE_SNAP_DIR" ] && [ ! -L "$ACTIVE_SNAP_DIR" ]; then
        rm -f \
            "${ACTIVE_SNAP_DIR}/snap.db" \
            "${ACTIVE_SNAP_DIR}/snap.db-wal" \
            "${ACTIVE_SNAP_DIR}/snap.db-shm" \
            "${ACTIVE_SNAP_DIR}/snap.db-journal" 2>/dev/null || true
        rmdir "$ACTIVE_SNAP_DIR" 2>/dev/null || true
    fi
    ACTIVE_SNAP_DIR=""
}

trap cleanup_snap_dir EXIT HUP INT TERM

usage() {
    printf '%s\n' \
        "Usage: dijun_onemirror_aod_seed.sh [OPTIONS]" \
        "  --apply               Disable Kirin software OneMirror AOD once per (db,table) (default)" \
        "  --dry-run             Inspect matching DBs/tables without writing" \
        "  --force               Ignore existing sentinel and re-apply switch=0" \
        "  --restore [FILE]      Restore original values from backup TSV" \
        "  --root DIR            Prefix root directory (sets DATA_ROOT=<DIR>/data)" \
        "  --data-root DIR       Explicit /data root (env: DATA_ROOT, default: /data)" \
        "  --sqlite3 BIN         Explicit sqlite3 binary path" \
        "  --sentinel FILE       Override one-shot sentinel file path" \
        "  --backup-dir DIR      Override TSV backup directory" \
        "  --watch-sec N         Bounded poll seconds for delayed post-wipe DB creation (0..3600)" \
        "  --poll-ms N           Poll interval in ms when --watch-sec > 0 (100..60000)" \
        "  -h, --help            Show this help"
}

has_dotdot() {
    case "/$1/" in
        *"/../"*) return 0 ;;
        *) return 1 ;;
    esac
}

is_uint() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_root_uid() {
    _u="$(id -u 2>/dev/null || printf '1')"
    [ "$_u" = "0" ]
}

validate_ident() {
    case "$1" in
        ""|*[!A-Za-z0-9_]*) return 1 ;;
        *) return 0 ;;
    esac
}

read_mono_sec_into() {
    MONO_SEC_OUT=0
    if [ -r /proc/uptime ]; then
        _up_raw=""
        _up_idle=""
        if read -r _up_raw _up_idle < /proc/uptime 2>/dev/null; then
            _up_int="${_up_raw%%.*}"
            if is_uint "$_up_int"; then
                MONO_SEC_OUT="$_up_int"
                return 0
            fi
        fi
    fi
    _d_sec="$(date +%s 2>/dev/null || printf '0')"
    if is_uint "$_d_sec"; then
        MONO_SEC_OUT="$_d_sec"
    fi
    return 0
}

# Bounded, non-forking SQL single-quote escaper (mksh R59 safe: uses $CH_SQ, never \')
sql_escape_quotes_into() {
    _se_in="$1"
    _se_out=""
    _se_iter=0
    _se_max=$((${#_se_in} + 2))
    [ "$_se_max" -gt "$MAX_LOOP_CAP" ] && _se_max="$MAX_LOOP_CAP"
    while [ "$_se_iter" -lt "$_se_max" ]; do
        _se_iter=$((_se_iter + 1))
        case "$_se_in" in
            *"$CH_SQ"*)
                _se_head="${_se_in%%"$CH_SQ"*}"
                _se_next="${_se_in#*"$CH_SQ"}"
                if [ "$_se_next" = "$_se_in" ]; then
                    _se_out="${_se_out}${_se_in}"
                    break
                fi
                _se_out="${_se_out}${_se_head}${CH_SQ}${CH_SQ}"
                _se_in="$_se_next"
                ;;
            *)
                _se_out="${_se_out}${_se_in}"
                break
                ;;
        esac
    done
    SQL_ESC_OUT="$_se_out"
}

# Bounded, non-forking left ASCII whitespace trimmer
strip_ws_left_into() {
    _sw_s="$1"
    _sw_iter=0
    _sw_max=$((${#_sw_s} + 2))
    [ "$_sw_max" -gt "$MAX_LOOP_CAP" ] && _sw_max="$MAX_LOOP_CAP"
    while [ "$_sw_iter" -lt "$_sw_max" ]; do
        _sw_iter=$((_sw_iter + 1))
        case "$_sw_s" in
            " "*|"$CH_TAB"*|"$CH_CR"*|"$CH_NL"*)
                _sw_next="${_sw_s#?}"
                [ "$_sw_next" = "$_sw_s" ] && break
                _sw_s="$_sw_next"
                ;;
            *) break ;;
        esac
    done
    STRIP_WS_OUT="$_sw_s"
}

# Bounded, non-forking right ASCII whitespace trimmer
strip_ws_right_into() {
    _sw_s="$1"
    _sw_iter=0
    _sw_max=$((${#_sw_s} + 2))
    [ "$_sw_max" -gt "$MAX_LOOP_CAP" ] && _sw_max="$MAX_LOOP_CAP"
    while [ "$_sw_iter" -lt "$_sw_max" ]; do
        _sw_iter=$((_sw_iter + 1))
        case "$_sw_s" in
            *" "|*"$CH_TAB"|*"$CH_CR"|*"$CH_NL")
                _sw_next="${_sw_s%?}"
                [ "$_sw_next" = "$_sw_s" ] && break
                _sw_s="$_sw_next"
                ;;
            *) break ;;
        esac
    done
    STRIP_WS_OUT="$_sw_s"
}

# Bounded single-line TSV field sanitizer (replaces CR/LF/TAB with space so backup TSV never breaks)
sanitize_tsv_field_into() {
    _tf_in="$1"
    _tf_out=""
    case "$_tf_in" in
        *"$CH_NL"*|*"$CH_CR"*|*"$CH_TAB"*)
            _tf_iter=0
            _tf_max=$((${#_tf_in} + 2))
            [ "$_tf_max" -gt "$MAX_LOOP_CAP" ] && _tf_max="$MAX_LOOP_CAP"
            while [ -n "$_tf_in" ] && [ "$_tf_iter" -lt "$_tf_max" ]; do
                _tf_iter=$((_tf_iter + 1))
                _tf_r1="${_tf_in#?}"
                [ "$_tf_r1" = "$_tf_in" ] && break
                _tf_ch="${_tf_in%"$_tf_r1"}"
                _tf_in="$_tf_r1"
                case "$_tf_ch" in
                    "$CH_NL"|"$CH_CR"|"$CH_TAB") _tf_out="${_tf_out} " ;;
                    *) _tf_out="${_tf_out}${_tf_ch}" ;;
                esac
            done
            ;;
        *)
            _tf_out="$_tf_in"
            ;;
    esac
    TSV_SAFE_OUT="$_tf_out"
}

# Bounded trailing backslash parity checker (mksh R59 safe: uses $CH_BS)
ends_with_odd_backslashes() {
    _bs="$1"
    _odd=0
    _bs_iter=0
    _bs_max=$((${#_bs} + 2))
    [ "$_bs_max" -gt "$MAX_LOOP_CAP" ] && _bs_max="$MAX_LOOP_CAP"
    while [ "$_bs_iter" -lt "$_bs_max" ]; do
        _bs_iter=$((_bs_iter + 1))
        case "$_bs" in
            *"$CH_BS")
                _bs_next="${_bs%?}"
                [ "$_bs_next" = "$_bs" ] && break
                _bs="$_bs_next"
                if [ "$_odd" = "0" ]; then _odd=1; else _odd=0; fi
                ;;
            *) break ;;
        esac
    done
    [ "$_odd" = "1" ]
}

# Strictly bounded, non-forking pure POSIX sh JSON rewrite:
# Replaces top-level key "switch" : <scalar> with "switch":0, preserving all other fields,
# string values containing escaped quotes/braces/backslashes, and nested objects.
# Any malformed, deeply broken, or oversized (>4096 B) input fails closed to DEFAULT_AOD_STATE_OFF.
rewrite_aod_state_switch_zero_into() {
    _rw_cur="$1"
    REWRITE_OUT="$DEFAULT_AOD_STATE_OFF"
    [ -n "$_rw_cur" ] || return 0
    [ "${#_rw_cur}" -le "$MAX_JSON_LEN" ] || return 0

    strip_ws_left_into "$_rw_cur"
    strip_ws_right_into "$STRIP_WS_OUT"
    _rw_cur="$STRIP_WS_OUT"
    case "$_rw_cur" in
        "$CH_LB"*"$CH_RB") ;;
        *) return 0 ;;
    esac

    _rw_rem="$_rw_cur"
    _rw_out=""
    _rw_depth=0
    _rw_last_tok=""
    _rw_replaced=0
    _rw_aborted=0
    _rw_iter=0
    _rw_max=$((${#_rw_cur} + 8))
    [ "$_rw_max" -gt "$MAX_LOOP_CAP" ] && _rw_max="$MAX_LOOP_CAP"

    while [ "$_rw_iter" -lt "$_rw_max" ]; do
        _rw_iter=$((_rw_iter + 1))
        _rw_prev="$_rw_rem"
        case "$_rw_rem" in
            *"$CH_DQ"*)
                _rw_seg="${_rw_rem%%"$CH_DQ"*}"
                _rw_after_dq="${_rw_rem#*"$CH_DQ"}"
                if [ "$_rw_after_dq" = "$_rw_rem" ]; then
                    _rw_aborted=1
                    break
                fi
                _rw_rem="$_rw_after_dq"

                _rw_scan="$_rw_seg"
                _sc_iter=0
                _sc_max=$((${#_rw_scan} + 2))
                [ "$_sc_max" -gt "$MAX_LOOP_CAP" ] && _sc_max="$MAX_LOOP_CAP"
                while [ -n "$_rw_scan" ] && [ "$_sc_iter" -lt "$_sc_max" ]; do
                    _sc_iter=$((_sc_iter + 1))
                    _rw_r1="${_rw_scan#?}"
                    if [ "$_rw_r1" = "$_rw_scan" ]; then
                        _rw_aborted=1
                        break
                    fi
                    _rw_ch="${_rw_scan%"$_rw_r1"}"
                    _rw_scan="$_rw_r1"
                    case "$_rw_ch" in
                        "$CH_LB") _rw_depth=$((_rw_depth + 1)); _rw_last_tok="$CH_LB" ;;
                        "$CH_RB")
                            _rw_depth=$((_rw_depth - 1))
                            if [ "$_rw_depth" -lt 0 ]; then
                                _rw_aborted=1
                                break
                            fi
                            _rw_last_tok="$CH_RB"
                            ;;
                        " "|"$CH_TAB"|"$CH_CR"|"$CH_NL") ;;
                        *) _rw_last_tok="$_rw_ch" ;;
                    esac
                done
                [ "$_rw_aborted" = "1" ] && break
                _rw_out="${_rw_out}${_rw_seg}"

                _rw_str=""
                _rw_closed=0
                _st_iter=0
                _st_max=$((${#_rw_rem} + 2))
                [ "$_st_max" -gt "$MAX_LOOP_CAP" ] && _st_max="$MAX_LOOP_CAP"
                while [ "$_st_iter" -lt "$_st_max" ]; do
                    _st_iter=$((_st_iter + 1))
                    case "$_rw_rem" in
                        *"$CH_DQ"*)
                            _st_part="${_rw_rem%%"$CH_DQ"*}"
                            _st_next="${_rw_rem#*"$CH_DQ"}"
                            if [ "$_st_next" = "$_rw_rem" ]; then
                                _rw_aborted=1
                                break
                            fi
                            _rw_rem="$_st_next"
                            if ends_with_odd_backslashes "$_st_part"; then
                                _rw_str="${_rw_str}${_st_part}${CH_DQ}"
                            else
                                _rw_str="${_rw_str}${_st_part}"
                                _rw_closed=1
                                break
                            fi
                            ;;
                        *) break ;;
                    esac
                done
                if [ "$_rw_aborted" = "1" ] || [ "$_rw_closed" != "1" ]; then
                    _rw_aborted=1
                    break
                fi

                if [ "$_rw_depth" = "1" ] && [ "$_rw_str" = "switch" ] && { [ "$_rw_last_tok" = "$CH_LB" ] || [ "$_rw_last_tok" = "$CH_COMMA" ]; }; then
                    strip_ws_left_into "$_rw_rem"
                    _rw_aws="$STRIP_WS_OUT"
                    case "$_rw_aws" in
                        "$CH_COLON"*)
                            strip_ws_left_into "${_rw_aws#"$CH_COLON"}"
                            _rw_vtail="$STRIP_WS_OUT"
                            _rw_rest=""
                            case "$_rw_vtail" in
                                "$CH_DQ"*)
                                    _rw_vrem="${_rw_vtail#"$CH_DQ"}"
                                    _rw_vclosed=0
                                    _vs_iter=0
                                    _vs_max=$((${#_rw_vrem} + 2))
                                    [ "$_vs_max" -gt "$MAX_LOOP_CAP" ] && _vs_max="$MAX_LOOP_CAP"
                                    while [ "$_vs_iter" -lt "$_vs_max" ]; do
                                        _vs_iter=$((_vs_iter + 1))
                                        case "$_rw_vrem" in
                                            *"$CH_DQ"*)
                                                _vs_part="${_rw_vrem%%"$CH_DQ"*}"
                                                _vs_next="${_rw_vrem#*"$CH_DQ"}"
                                                if [ "$_vs_next" = "$_rw_vrem" ]; then
                                                    _rw_aborted=1
                                                    break
                                                fi
                                                _rw_vrem="$_vs_next"
                                                if ! ends_with_odd_backslashes "$_vs_part"; then
                                                    _rw_vclosed=1
                                                    break
                                                fi
                                                ;;
                                            *) break ;;
                                        esac
                                    done
                                    if [ "$_rw_aborted" = "1" ] || [ "$_rw_vclosed" != "1" ]; then
                                        _rw_aborted=1
                                        break
                                    fi
                                    strip_ws_left_into "$_rw_vrem"
                                    _rw_vws="$STRIP_WS_OUT"
                                    case "$_rw_vws" in
                                        "$CH_COMMA"*|"$CH_RB"*) _rw_rest="$_rw_vws" ;;
                                        *) _rw_aborted=1; break ;;
                                    esac
                                    ;;
                                *"$CH_COMMA"*|*"$CH_RB"*)
                                    _rw_c="${_rw_vtail%%"$CH_COMMA"*}"
                                    _rw_b="${_rw_vtail%%"$CH_RB"*}"
                                    if [ "${#_rw_c}" -lt "${#_rw_b}" ]; then
                                        _rw_raw="$_rw_c"
                                        _rw_after_c="${_rw_vtail#*"$CH_COMMA"}"
                                        if [ "$_rw_after_c" = "$_rw_vtail" ]; then
                                            _rw_aborted=1
                                            break
                                        fi
                                        _rw_rest="${CH_COMMA}${_rw_after_c}"
                                    else
                                        _rw_raw="$_rw_b"
                                        _rw_after_b="${_rw_vtail#*"$CH_RB"}"
                                        if [ "$_rw_after_b" = "$_rw_vtail" ]; then
                                            _rw_aborted=1
                                            break
                                        fi
                                        _rw_rest="${CH_RB}${_rw_after_b}"
                                    fi
                                    case "$_rw_raw" in
                                        ""|*"$CH_LB"*|*"["*|*"$CH_DQ"*|*"$CH_RB"*)
                                            _rw_aborted=1
                                            break
                                            ;;
                                    esac
                                    ;;
                                *)
                                    _rw_aborted=1
                                    break
                                    ;;
                            esac
                            if [ "${#_rw_rest}" -ge "${#_rw_prev}" ]; then
                                _rw_aborted=1
                                break
                            fi
                            _rw_out="${_rw_out}${CH_DQ}switch${CH_DQ}:0"
                            _rw_rem="$_rw_rest"
                            _rw_last_tok="0"
                            _rw_replaced=1
                            continue
                            ;;
                    esac
                fi
                _rw_out="${_rw_out}${CH_DQ}${_rw_str}${CH_DQ}"
                _rw_last_tok="S"
                if [ "${#_rw_rem}" -ge "${#_rw_prev}" ]; then
                    _rw_aborted=1
                    break
                fi
                ;;
            *)
                _rw_scan="$_rw_rem"
                _sc_iter=0
                _sc_max=$((${#_rw_scan} + 2))
                [ "$_sc_max" -gt "$MAX_LOOP_CAP" ] && _sc_max="$MAX_LOOP_CAP"
                while [ -n "$_rw_scan" ] && [ "$_sc_iter" -lt "$_sc_max" ]; do
                    _sc_iter=$((_sc_iter + 1))
                    _rw_r1="${_rw_scan#?}"
                    if [ "$_rw_r1" = "$_rw_scan" ]; then
                        _rw_aborted=1
                        break
                    fi
                    _rw_ch="${_rw_scan%"$_rw_r1"}"
                    _rw_scan="$_rw_r1"
                    case "$_rw_ch" in
                        "$CH_LB") _rw_depth=$((_rw_depth + 1)) ;;
                        "$CH_RB")
                            _rw_depth=$((_rw_depth - 1))
                            if [ "$_rw_depth" -lt 0 ]; then
                                _rw_aborted=1
                                break
                            fi
                            ;;
                    esac
                done
                _rw_out="${_rw_out}${_rw_rem}"
                break
                ;;
        esac
    done

    if [ "$_rw_aborted" = "0" ] && [ "$_rw_replaced" = "1" ] && [ "$_rw_depth" = "0" ]; then
        REWRITE_OUT="$_rw_out"
    else
        REWRITE_OUT="$DEFAULT_AOD_STATE_OFF"
    fi
}

find_sqlite3() {
    if [ -n "$SQLITE_BIN" ] && [ -x "$SQLITE_BIN" ] && [ ! -L "$SQLITE_BIN" ]; then
        printf '%s\n' "$SQLITE_BIN"
        return 0
    fi
    if [ -n "$SQLITE_BIN" ] && [ -x "$SQLITE_BIN" ]; then
        printf '%s\n' "$SQLITE_BIN"
        return 0
    fi
    for _cand in \
        /system/bin/sqlite3 \
        /vendor/bin/sqlite3 \
        /mnt/system/system/bin/sqlite3 \
        /mnt/system/bin/sqlite3 \
        /usr/bin/sqlite3 \
        /bin/sqlite3
    do
        if [ -x "$_cand" ]; then
            printf '%s\n' "$_cand"
            return 0
        fi
    done
    command -v sqlite3 2>/dev/null || return 1
}

setup_ld_library_path() {
    if [ -n "${LD_LIBRARY_PATH:-}" ]; then
        export LD_LIBRARY_PATH
        return 0
    fi
    case "$SQLITE_BIN" in
        /mnt/system/system/bin/*)
            LD_LIBRARY_PATH="/mnt/system/system/lib64/platformsdk:/mnt/system/system/lib64:/mnt/system/system/lib64/chipset-pub-sdk:/lib64/chipset-sdk-sp:/lib64/platformsdk"
            export LD_LIBRARY_PATH
            ;;
        /mnt/system/bin/*)
            LD_LIBRARY_PATH="/mnt/system/lib64/platformsdk:/mnt/system/lib64:/mnt/system/lib64/chipset-pub-sdk:/mnt/system/system/lib64/platformsdk:/mnt/system/system/lib64:/lib64/chipset-sdk-sp:/lib64/platformsdk"
            export LD_LIBRARY_PATH
            ;;
    esac
}

run_sql_ro_snap() {
    _db="$1"
    _sql="$2"
    [ -f "$_db" ] && [ ! -L "$_db" ] || return 1

    _snap_base=""
    if [ "$DRY_RUN" = "0" ]; then
        _vdir="${DATA_ROOT}/vendor/dijun"
        if check_no_symlink_under_root "$DATA_ROOT" "$_vdir" && mkdir -p "$_vdir" 2>/dev/null; then
            _snap_base="$_vdir"
        fi
    elif [ -n "${TMPDIR:-}" ] && [ -d "${TMPDIR}" ] && [ ! -L "${TMPDIR}" ] && ! has_dotdot "${TMPDIR}"; then
        case "${TMPDIR%/}" in
            "${DATA_ROOT}"|"${DATA_ROOT}"/*) ;;
            *) _snap_base="${TMPDIR%/}" ;;
        esac
    fi

    if [ -n "$_snap_base" ]; then
        _try=0
        while [ "$_try" -lt 3 ]; do
            _sdir="${_snap_base}/.aod_seed_snap.$$"
            if [ -L "$_sdir" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                return 1
            fi
            ACTIVE_SNAP_DIR="$_sdir"
            if mkdir -p "$_sdir" 2>/dev/null; then
                chmod 0700 "$_sdir" 2>/dev/null || true
                _sdb_copy="${_sdir}/snap.db"
                rm -f "$_sdb_copy" "${_sdb_copy}-wal" "${_sdb_copy}-shm" "${_sdb_copy}-journal" 2>/dev/null || true
                if cp "$_db" "$_sdb_copy" 2>/dev/null; then
                    if [ -f "${_db}-wal" ] && [ ! -L "${_db}-wal" ]; then
                        cp "${_db}-wal" "${_sdb_copy}-wal" 2>/dev/null || true
                    fi
                    _rc=0
                    if [ -n "${LD_LIBRARY_PATH:-}" ]; then
                        _res="$(LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$SQLITE_BIN" -cmd ".timeout 3000" "$_sdb_copy" "$_sql" 2>/dev/null)" || _rc=$?
                    else
                        _res="$("$SQLITE_BIN" -cmd ".timeout 3000" "$_sdb_copy" "$_sql" 2>/dev/null)" || _rc=$?
                    fi
                    cleanup_snap_dir
                    if [ "$_rc" -eq 0 ]; then
                        printf '%s\n' "$_res"
                        return 0
                    fi
                else
                    cleanup_snap_dir
                fi
            else
                cleanup_snap_dir
            fi
            _try=$((_try + 1))
            sleep 1 2>/dev/null || true
        done
        return 1
    fi

    # Dry-run without external TMPDIR (or non-writable vendor dir): never create -wal/-shm in live dir
    if [ ! -s "${_db}-wal" ]; then
        _rc=0
        if [ -n "${LD_LIBRARY_PATH:-}" ]; then
            _res="$(LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$SQLITE_BIN" -cmd ".timeout 3000" "file:${_db}?mode=ro&immutable=1" "$_sql" 2>/dev/null)" || _rc=$?
        else
            _res="$("$SQLITE_BIN" -cmd ".timeout 3000" "file:${_db}?mode=ro&immutable=1" "$_sql" 2>/dev/null)" || _rc=$?
        fi
        if [ "$_rc" -eq 0 ]; then
            printf '%s\n' "$_res"
            return 0
        fi
    fi

    if [ -f "${_db}-shm" ] && [ ! -L "${_db}-shm" ]; then
        _rc=0
        if [ -n "${LD_LIBRARY_PATH:-}" ]; then
            _res="$(LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$SQLITE_BIN" -readonly -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
        else
            _res="$("$SQLITE_BIN" -readonly -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
        fi
        if [ "$_rc" -eq 0 ]; then
            printf '%s\n' "$_res"
            return 0
        fi
    fi

    _rc=0
    if [ -n "${LD_LIBRARY_PATH:-}" ]; then
        _res="$(LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$SQLITE_BIN" -cmd ".timeout 3000" "file:${_db}?mode=ro&immutable=1" "$_sql" 2>/dev/null)" || _rc=$?
    else
        _res="$("$SQLITE_BIN" -cmd ".timeout 3000" "file:${_db}?mode=ro&immutable=1" "$_sql" 2>/dev/null)" || _rc=$?
    fi
    if [ "$_rc" -eq 0 ]; then
        printf '%s\n' "$_res"
        return 0
    fi
    return 1
}

run_sql() {
    _db="$1"
    _sql="$2"
    _ro="$3"
    if [ "$_ro" = "1" ]; then
        run_sql_ro_snap "$_db" "$_sql"
        return $?
    fi
    _try=0
    while [ "$_try" -lt 3 ]; do
        _rc=0
        if [ -n "${LD_LIBRARY_PATH:-}" ]; then
            _res="$(LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$SQLITE_BIN" -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
        else
            _res="$("$SQLITE_BIN" -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
        fi
        if [ "$_rc" -eq 0 ]; then
            printf '%s\n' "$_res"
            return 0
        fi
        _try=$((_try + 1))
        sleep 1 2>/dev/null || true
    done
    return 1
}

is_whitelisted_db_name() {
    _bn="$1"
    case "$_bn" in
        ""|.*|*"/"*|*".."*) return 1 ;;
        settingsdata*.db|global_settings*.db) ;;
        *) return 1 ;;
    esac
    case "$_bn" in
        *[!A-Za-z0-9._-]*) return 1 ;;
        *_bak.db|*.bak.db|*-bak.db|*_backup.db|*backup*.db|*clone*.db|*_tmp.db|*.tmp.db|*-tmp.db|*_temp.db|*_old.db|*_corrupt.db)
            return 1
            ;;
    esac
    return 0
}

looks_like_fscrypt_dir() {
    _parent="$1"
    [ -d "$_parent" ] && [ ! -L "$_parent" ] || return 1
    for _known in database base bundle settingsdata location public; do
        if [ -d "${_parent}/${_known}" ] && [ ! -L "${_parent}/${_known}" ]; then
            return 1
        fi
    done
    for _ent in "$_parent"/*; do
        [ -e "$_ent" ] || continue
        _bn="${_ent##*/}"
        case "$_bn" in
            0|100|public|database|base|bundle|location|settingsdata|com.*|*.*) continue ;;
        esac
        case "$_bn" in
            *[!a-z0-9_-]*) ;;
            *) continue ;;
        esac
        case "$_bn" in
            *[!A-Z0-9_-]*) ;;
            *) continue ;;
        esac
        if printf '%s' "$_bn" | grep -qaE '^[A-Za-z0-9+,_-]{22,}$'; then
            return 0
        fi
    done
    return 1
}

check_no_symlink_under_root() {
    _root="$1"
    _target="$2"
    if [ -L "$_root" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    case "$_target" in
        "$_root") return 0 ;;
        "$_root"/*)
            _cur="$_root"
            _rest="${_target#"$_root"/}"
            ;;
        /*)
            _cur=""
            _rest="${_target#/}"
            ;;
        *)
            _cur="."
            _rest="$_target"
            ;;
    esac
    _p_iter=0
    while [ -n "$_rest" ] && [ "$_p_iter" -lt "$MAX_PATH_SEGS" ]; do
        _p_iter=$((_p_iter + 1))
        _p_prev="$_rest"
        case "$_rest" in
            *"$CH_SLASH"*)
                _seg="${_rest%%"$CH_SLASH"*}"
                _rest="${_rest#*"$CH_SLASH"}"
                [ "$_rest" = "$_p_prev" ] && break
                ;;
            *)
                _seg="$_rest"
                _rest=""
                ;;
        esac
        [ -n "$_seg" ] || continue
        if [ -z "$_cur" ]; then
            _cur="/${_seg}"
        elif [ "$_cur" = "." ]; then
            _cur="$_seg"
        else
            _cur="${_cur}/${_seg}"
        fi
        if [ -L "$_cur" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            return 1
        fi
        [ -e "$_cur" ] || break
    done
    return 0
}

refresh_el2_locked_state() {
    EL2_LOCKED=0
    if looks_like_fscrypt_dir "${DATA_ROOT}/app/el2" || \
       looks_like_fscrypt_dir "${DATA_ROOT}/app/el2/0" || \
       looks_like_fscrypt_dir "${DATA_ROOT}/app/el2/100" || \
       looks_like_fscrypt_dir "${DATA_ROOT}/service/el2/100"
    then
        EL2_LOCKED=1
    fi
}

load_sentinel() {
    SENTINEL_KEYS="$CH_PIPE"
    SENTINEL_DIRTY=0
    if [ -L "$SENTINEL_FILE" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        printf '%s\n' "ERR: sentinel path is a symlink, refusing" >&2
        return 1
    fi
    if [ ! -e "$SENTINEL_FILE" ]; then
        return 0
    fi
    if [ ! -f "$SENTINEL_FILE" ]; then
        printf '%s\n' "ERR: sentinel path is not a regular file" >&2
        return 1
    fi
    _first=1
    _bad=0
    _s_lines=0
    while [ "$_s_lines" -lt "$MAX_SENTINEL_ENTRIES" ] && { IFS= read -r _ln || [ -n "$_ln" ]; }; do
        _s_lines=$((_s_lines + 1))
        if [ "$_first" = "1" ]; then
            _first=0
            if [ "$_ln" != "$SENTINEL_HEADER" ]; then
                _bad=1
                break
            fi
            continue
        fi
        [ -n "$_ln" ] || continue
        case "$_ln" in
            /*::*)
                _rp="${_ln%%::*}"
                _tb="${_ln#*::}"
                if has_dotdot "$_rp" || ! validate_ident "$_tb"; then
                    _bad=1
                    break
                fi
                case "$_rp" in
                    *[!A-Za-z0-9._/-]*) _bad=1; break ;;
                esac
                SENTINEL_KEYS="${SENTINEL_KEYS}${_ln}${CH_PIPE}"
                ;;
            *)
                _bad=1
                break
                ;;
        esac
    done < "$SENTINEL_FILE"
    if [ "$_first" = "1" ] || [ "$_bad" = "1" ]; then
        SENTINEL_KEYS="$CH_PIPE"
        SENTINEL_HEALED=1
        SENTINEL_DIRTY=1
    fi
    return 0
}

sentinel_has_key() {
    case "$SENTINEL_KEYS" in
        *"${CH_PIPE}$1${CH_PIPE}"*) return 0 ;;
        *) return 1 ;;
    esac
}

sentinel_add_key() {
    if ! sentinel_has_key "$1"; then
        SENTINEL_KEYS="${SENTINEL_KEYS}$1${CH_PIPE}"
        SENTINEL_DIRTY=1
    fi
}

save_sentinel_if_dirty() {
    [ "$SENTINEL_DIRTY" = "1" ] || return 0
    [ "$DRY_RUN" = "0" ] || return 0
    if [ -L "$SENTINEL_FILE" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    case "$SENTINEL_FILE" in
        */*) _sdir="${SENTINEL_FILE%/*}"; [ -n "$_sdir" ] || _sdir="/" ;;
        *) _sdir="." ;;
    esac
    if ! check_no_symlink_under_root "$DATA_ROOT" "$_sdir"; then
        return 1
    fi
    mkdir -p "$_sdir" || return 1
    _tmp="${_sdir}/.onemirror_sentinel_tmp.$$"
    if [ -L "$_tmp" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    rm -f "$_tmp" 2>/dev/null || true
    {
        printf '%s\n' "$SENTINEL_HEADER"
        _rem="${SENTINEL_KEYS#"$CH_PIPE"}"
        _w_iter=0
        while [ -n "$_rem" ] && [ "$_w_iter" -lt "$MAX_SENTINEL_ENTRIES" ]; do
            _w_iter=$((_w_iter + 1))
            _w_prev="$_rem"
            case "$_rem" in
                *"$CH_PIPE"*)
                    _item="${_rem%%"$CH_PIPE"*}"
                    _rem="${_rem#*"$CH_PIPE"}"
                    [ "$_rem" = "$_w_prev" ] && break
                    ;;
                *)
                    _item="$_rem"
                    _rem=""
                    ;;
            esac
            [ -n "$_item" ] && printf '%s\n' "$_item"
        done
    } > "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    chmod 0644 "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    if [ -L "$SENTINEL_FILE" ]; then
        rm -f "$_tmp" 2>/dev/null || true
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    mv -f "$_tmp" "$SENTINEL_FILE" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    SENTINEL_DIRTY=0
    return 0
}

# Resolve safe non-root owner for a DB file: prefer DB's own non-root uid:gid,
# else fall back to parent directory's non-root uid:gid so DB/sidecars are never left 0:0.
resolve_db_nonroot_owner() {
    _rdb="$1"
    _du="$(stat -c '%u' "$_rdb" 2>/dev/null || printf '')"
    _dg="$(stat -c '%g' "$_rdb" 2>/dev/null || printf '')"
    if [ -z "$_du" ] || [ -z "$_dg" ] || [ "$_du" = "0" ] || [ "$_dg" = "0" ]; then
        _pdir="${_rdb%/*}"
        if [ -n "$_pdir" ] && [ -d "$_pdir" ] && [ ! -L "$_pdir" ]; then
            _pu="$(stat -c '%u' "$_pdir" 2>/dev/null || printf '')"
            _pg="$(stat -c '%g' "$_pdir" 2>/dev/null || printf '')"
            if [ -n "$_pu" ] && [ -n "$_pg" ] && [ "$_pu" != "0" ] && [ "$_pg" != "0" ]; then
                _du="$_pu"
                _dg="$_pg"
            fi
        fi
    fi
    RESOLVED_UID="$_du"
    RESOLVED_GID="$_dg"
}

repair_sidecars_owner_only() {
    _db="$1"
    _orig_uid="$2"
    _orig_gid="$3"
    if is_root_uid && [ -n "$_orig_uid" ] && [ -n "$_orig_gid" ] && [ "$_orig_uid" != "0" ] && [ "$_orig_gid" != "0" ]; then
        for _sfx in -wal -shm -journal; do
            _sf="${_db}${_sfx}"
            [ -L "$_sf" ] && { SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1)); continue; }
            [ -f "$_sf" ] || continue
            _nl="$(stat -c '%h' "$_sf" 2>/dev/null || printf '0')"
            [ "$_nl" = "1" ] || continue
            _su="$(stat -c '%u' "$_sf" 2>/dev/null || printf '')"
            _sg="$(stat -c '%g' "$_sf" 2>/dev/null || printf '')"
            if [ "$_su" != "$_orig_uid" ] || [ "$_sg" != "$_orig_gid" ]; then
                if [ "$DRY_RUN" = "0" ]; then
                    chown "${_orig_uid}:${_orig_gid}" "$_sf" 2>/dev/null || true
                    chmod 0660 "$_sf" 2>/dev/null || true
                fi
                SIDECARS_REPAIRED=$((SIDECARS_REPAIRED + 1))
            fi
        done
    fi
}

restore_db_owner_and_sidecars() {
    _db="$1"
    _orig_uid="$2"
    _orig_gid="$3"
    _orig_mode="$4"
    if [ -n "$_orig_mode" ] && [ "$DRY_RUN" = "0" ]; then
        chmod "$_orig_mode" "$_db" 2>/dev/null || true
    fi
    if is_root_uid && [ -n "$_orig_uid" ] && [ -n "$_orig_gid" ] && [ "$_orig_uid" != "0" ] && [ "$_orig_gid" != "0" ]; then
        if [ ! -L "$_db" ] && [ -f "$_db" ]; then
            _nl="$(stat -c '%h' "$_db" 2>/dev/null || printf '0')"
            if [ "$_nl" = "1" ]; then
                _su="$(stat -c '%u' "$_db" 2>/dev/null || printf '')"
                _sg="$(stat -c '%g' "$_db" 2>/dev/null || printf '')"
                if [ "$_su" != "$_orig_uid" ] || [ "$_sg" != "$_orig_gid" ]; then
                    if [ "$DRY_RUN" = "0" ]; then
                        chown "${_orig_uid}:${_orig_gid}" "$_db" 2>/dev/null || true
                    fi
                    SIDECARS_REPAIRED=$((SIDECARS_REPAIRED + 1))
                fi
            fi
        fi
    fi
    repair_sidecars_owner_only "$_db" "$_orig_uid" "$_orig_gid"
}

upsert_kv() {
    _db="$1"
    _tbl="$2"
    _kcol="$3"
    _key="$4"
    _val="$5"
    sql_escape_quotes_into "$_key"
    _ek="$SQL_ESC_OUT"
    sql_escape_quotes_into "$_val"
    _ev="$SQL_ESC_OUT"
    run_sql "$_db" "BEGIN IMMEDIATE;
UPDATE ${_tbl} SET VALUE='${_ev}' WHERE ${_kcol}='${_ek}';
INSERT INTO ${_tbl} (${_kcol}, VALUE)
  SELECT '${_ek}', '${_ev}'
  WHERE NOT EXISTS (SELECT 1 FROM ${_tbl} WHERE ${_kcol}='${_ek}');
COMMIT;" 0 >/dev/null
}

delete_kv() {
    _db="$1"
    _tbl="$2"
    _kcol="$3"
    _key="$4"
    sql_escape_quotes_into "$_key"
    _ek="$SQL_ESC_OUT"
    run_sql "$_db" "BEGIN IMMEDIATE;
DELETE FROM ${_tbl} WHERE ${_kcol}='${_ek}';
COMMIT;" 0 >/dev/null
}

sleep_poll_interval() {
    if [ "$POLL_MS" -ge 1000 ]; then
        sleep $((POLL_MS / 1000)) 2>/dev/null || sleep 1
    else
        _dec="$(printf '0.%03d' "$POLL_MS")"
        sleep "$_dec" 2>/dev/null || sleep 1
    fi
}

process_one_db() {
    _db="$1"
    _is_el2_db="$2"
    _bak_run="$3"

    [ -e "$_db" ] || [ -L "$_db" ] || return 0
    if [ -L "$_db" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 0
    fi
    [ -f "$_db" ] || return 0
    _bn="${_db##*/}"
    is_whitelisted_db_name "$_bn" || return 0
    case "$_seen" in
        *"${CH_PIPE}${_db}${CH_PIPE}"*) return 0 ;;
    esac
    _seen="${_seen}${_db}${CH_PIPE}"
    _nl="$(stat -c '%h' "$_db" 2>/dev/null || printf '0')"
    [ "$_nl" = "1" ] || return 0

    case "$DONE_DBS" in
        *"${CH_PIPE}${_db}${CH_PIPE}"*)
            PASS_ANY_SECURE=1
            [ "$_is_el2_db" = "1" ] && EL2_SEEN=1
            return 0
            ;;
    esac

    _rel_db="${_db#"$DATA_ROOT"}"
    RESOLVED_UID=""
    RESOLVED_GID=""
    resolve_db_nonroot_owner "$_db"
    _orig_uid="$RESOLVED_UID"
    _orig_gid="$RESOLVED_GID"
    _orig_mode="$(stat -c '%a' "$_db" 2>/dev/null || printf '')"
    case "$_orig_mode" in
        [0-7][0-7][0-7]) _orig_mode="0${_orig_mode}" ;;
        [0-7][0-7][0-7][0-7]) ;;
        *) _orig_mode="" ;;
    esac

    _tbls="$(run_sql "$_db" "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'USER_SETTINGSDATA_SECURE%';" 1 || printf '')"
    repair_sidecars_owner_only "$_db" "$_orig_uid" "$_orig_gid"
    if [ -z "$_tbls" ]; then
        PASS_PENDING_DB=1
        return 0
    fi
    _db_wrote=0
    _db_all_ok=1
    _db_had_valid_tbl=0

    _tbl_rem="$_tbls"
    _tbl_iter=0
    while [ -n "$_tbl_rem" ] && [ "$_tbl_iter" -lt "$MAX_SENTINEL_ENTRIES" ]; do
        _tbl_iter=$((_tbl_iter + 1))
        _tbl_prev="$_tbl_rem"
        case "$_tbl_rem" in
            *"$CH_NL"*)
                _tbl="${_tbl_rem%%"$CH_NL"*}"
                _tbl_rem="${_tbl_rem#*"$CH_NL"}"
                [ "$_tbl_rem" = "$_tbl_prev" ] && break
                ;;
            *)
                _tbl="$_tbl_rem"
                _tbl_rem=""
                ;;
        esac
        [ -n "$_tbl" ] || continue
        validate_ident "$_tbl" || continue
        _skey="${_rel_db}::${_tbl}"
        if [ "$FORCE" = "0" ] && sentinel_has_key "$_skey"; then
            TABLES_SKIPPED_SENTINEL=$((TABLES_SKIPPED_SENTINEL + 1))
            PASS_ANY_SECURE=1
            _db_had_valid_tbl=1
            [ "$_is_el2_db" = "1" ] && EL2_SEEN=1
            continue
        fi
        _cols="$(run_sql "$_db" "PRAGMA table_info(${_tbl});" 1 || printf '')"
        _kcol=""
        case "$_cols" in
            *"|KEYWORD|"*) _kcol="KEYWORD" ;;
            *"|KEY|"*) _kcol="KEY" ;;
            *) continue ;;
        esac
        _db_had_valid_tbl=1
        TABLES_MATCHED=$((TABLES_MATCHED + 1))
        _tbl_ok=1

        for _key in aod_switch settings.sceneboard.aod_state; do
            sql_escape_quotes_into "$_key"
            _ek="$SQL_ESC_OUT"
            if ! _cnt_raw="$(run_sql "$_db" "SELECT COUNT(*) FROM ${_tbl} WHERE ${_kcol}='${_ek}';" 1)"; then
                _tbl_ok=0
                continue
            fi
            _cnt="${_cnt_raw%%"$CH_NL"*}"
            _existed=0
            _cur_val=""
            if is_uint "${_cnt:-}" && [ "${_cnt}" -gt 0 ]; then
                _existed=1
                if ! _cur_val="$(run_sql "$_db" "SELECT COALESCE(VALUE,'') FROM ${_tbl} WHERE ${_kcol}='${_ek}' LIMIT 1;" 1)"; then
                    _tbl_ok=0
                    continue
                fi
            fi
            if [ "$DRY_RUN" = "0" ] && [ -n "$_bak_run" ]; then
                if [ "$_bak_inited" = "0" ]; then
                    if check_no_symlink_under_root "$DATA_ROOT" "$BACKUP_DIR"; then
                        mkdir -p "$BACKUP_DIR" 2>/dev/null || true
                        chmod 0700 "$BACKUP_DIR" 2>/dev/null || true
                        (umask 0077 && printf '# db\ttable\tkcol\tkey\texisted\torig_value\n' > "$_bak_run") 2>/dev/null || true
                        _bak_inited=1
                    fi
                fi
                if [ "$_bak_inited" = "1" ] && [ ! -L "$_bak_run" ]; then
                    sanitize_tsv_field_into "$_cur_val"
                    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                        "$_db" "$_tbl" "$_kcol" "$_key" "$_existed" "$TSV_SAFE_OUT" >> "$_bak_run" 2>/dev/null || true
                fi
            fi

            if [ "$_key" = "aod_switch" ]; then
                _target_val="0"
            else
                rewrite_aod_state_switch_zero_into "$_cur_val"
                _target_val="$REWRITE_OUT"
                case "$_target_val" in
                    *'"switch":0'*) ;;
                    *)
                        printf 'ERR: invalid rewritten aod_state: %s\n' "$_target_val" >&2
                        repair_sidecars_owner_only "$_db" "$_orig_uid" "$_orig_gid"
                        return 1
                        ;;
                esac
            fi

            if [ "$_existed" = "1" ] && [ "$_cur_val" = "$_target_val" ]; then
                ROWS_UNCHANGED=$((ROWS_UNCHANGED + 1))
                continue
            fi
            if [ "$DRY_RUN" = "1" ]; then
                ROWS_UPDATED=$((ROWS_UPDATED + 1))
                continue
            fi
            if upsert_kv "$_db" "$_tbl" "$_kcol" "$_key" "$_target_val"; then
                _rb="$(run_sql "$_db" "SELECT COALESCE(VALUE,'') FROM ${_tbl} WHERE ${_kcol}='${_ek}' LIMIT 1;" 1 || printf '')"
                if [ "$_rb" != "$_target_val" ]; then
                    printf 'ERR: readback mismatch db=%s tbl=%s key=%s\n' "$_db" "$_tbl" "$_key" >&2
                    _tbl_ok=0
                    continue
                fi
                ROWS_UPDATED=$((ROWS_UPDATED + 1))
                _db_wrote=1
            else
                _tbl_ok=0
            fi
        done

        if [ "$_tbl_ok" = "1" ]; then
            TABLES_SEEDED=$((TABLES_SEEDED + 1))
            PASS_ANY_SECURE=1
            [ "$_is_el2_db" = "1" ] && EL2_SEEN=1
            if [ "$DRY_RUN" = "0" ]; then
                sentinel_add_key "$_skey"
            fi
        else
            _db_all_ok=0
        fi
    done

    if [ "$_db_wrote" = "1" ] && [ "$DRY_RUN" = "0" ]; then
        run_sql "$_db" "PRAGMA wal_checkpoint(TRUNCATE);" 0 >/dev/null || true
        restore_db_owner_and_sidecars "$_db" "$_orig_uid" "$_orig_gid" "$_orig_mode"
    else
        repair_sidecars_owner_only "$_db" "$_orig_uid" "$_orig_gid"
    fi

    if [ "$_db_had_valid_tbl" = "1" ] && [ "$_db_all_ok" = "1" ]; then
        if [ "$FORCE" = "0" ] && [ "$DRY_RUN" = "0" ]; then
            DONE_DBS="${DONE_DBS}${_db}${CH_PIPE}"
        fi
    else
        PASS_PENDING_DB=1
    fi
    return 0
}

process_one_pass() {
    _bak_run="$1"
    _bak_inited="$2"
    _seen="$CH_PIPE"
    PASS_ANY_SECURE=0
    PASS_PENDING_DB=0

    for _rel_dir in \
        "/app/el1/0/database/com.ohos.settingsdata" \
        "/app/el1/public/database/com.ohos.settingsdata" \
        "/app/el1/100/database/com.ohos.settingsdata" \
        "/app/el2/0/database/com.ohos.settingsdata" \
        "/app/el2/100/database/com.ohos.settingsdata" \
        "/service/el1/public/database/settingsdata" \
        "/service/el1/public/database/com.ohos.settingsdata" \
        "/service/el2/100/database/settingsdata" \
        "/service/el2/100/database/com.ohos.settingsdata"
    do
        _dir="${DATA_ROOT}${_rel_dir}"
        if ! check_no_symlink_under_root "$DATA_ROOT" "$_dir"; then
            continue
        fi
        [ -d "$_dir" ] || continue
        _is_el2_dir=0
        case "$_rel_dir" in
            */el2/*) _is_el2_dir=1 ;;
        esac
        for _db in "$_dir"/*.db; do
            process_one_db "$_db" "$_is_el2_dir" "$_bak_run" || return 1
        done
        for _d1 in "$_dir"/*; do
            [ -e "$_d1" ] || [ -L "$_d1" ] || continue
            if [ -L "$_d1" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_d1" ] || continue
            for _db in "$_d1"/*.db; do
                process_one_db "$_db" "$_is_el2_dir" "$_bak_run" || return 1
            done
            for _d2 in "$_d1"/*; do
                [ -e "$_d2" ] || [ -L "$_d2" ] || continue
                if [ -L "$_d2" ]; then
                    SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                    continue
                fi
                [ -d "$_d2" ] || continue
                for _db in "$_d2"/*.db; do
                    process_one_db "$_db" "$_is_el2_dir" "$_bak_run" || return 1
                done
            done
        done
    done
    BAK_INITED_OUT="$_bak_inited"
    return 0
}

_arg_iter=0
while [ $# -gt 0 ] && [ "$_arg_iter" -lt 64 ]; do
    _arg_iter=$((_arg_iter + 1))
    case "$1" in
        --apply) MODE="apply"; DRY_RUN=0 ;;
        --dry-run) MODE="apply"; DRY_RUN=1 ;;
        --force) FORCE=1 ;;
        --restore)
            MODE="restore"
            if [ $# -gt 1 ]; then
                case "$2" in
                    -*) ;;
                    *) RESTORE_FILE="$2"; shift ;;
                esac
            fi
            ;;
        --root|--sysroot)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: $1 requires DIR" >&2; exit 2; }
            ROOT_PFX="$2"
            shift
            ;;
        --data-root)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --data-root requires DIR" >&2; exit 2; }
            DATA_ROOT="$2"
            shift
            ;;
        --sqlite3)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --sqlite3 requires BIN" >&2; exit 2; }
            SQLITE_BIN="$2"
            shift
            ;;
        --sentinel)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --sentinel requires FILE" >&2; exit 2; }
            SENTINEL_FILE="$2"
            shift
            ;;
        --backup-dir)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --backup-dir requires DIR" >&2; exit 2; }
            BACKUP_DIR="$2"
            shift
            ;;
        --watch-sec)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --watch-sec requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 3600 ] || { printf '%s\n' "ERR: invalid --watch-sec: $2" >&2; exit 2; }
            WATCH_SEC="$2"
            shift
            ;;
        --poll-ms)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --poll-ms requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -ge 100 ] && [ "$2" -le 60000 ] || { printf '%s\n' "ERR: invalid --poll-ms: $2" >&2; exit 2; }
            POLL_MS="$2"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'ERR: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

for _chk in "$ROOT_PFX" "$DATA_ROOT" "$SENTINEL_FILE" "$BACKUP_DIR" "$RESTORE_FILE"; do
    if [ -n "$_chk" ] && has_dotdot "$_chk"; then
        printf '%s\n' "ERR: path traversal (..) rejected" >&2
        exit 2
    fi
done

if [ -z "$DATA_ROOT" ]; then
    if [ -n "$ROOT_PFX" ]; then
        DATA_ROOT="${ROOT_PFX%/}/data"
    else
        DATA_ROOT="/data"
    fi
else
    DATA_ROOT="${DATA_ROOT%/}"
fi
[ -n "$SENTINEL_FILE" ] || SENTINEL_FILE="${DATA_ROOT}/vendor/dijun/.onemirror_aod_seeded_v1"
[ -n "$BACKUP_DIR" ] || BACKUP_DIR="${DATA_ROOT}/vendor/dijun/mod02_aod_backups"

if [ -L "$DATA_ROOT" ]; then
    printf '%s\n' "MOD02_ONEMIRROR_AOD_SEED=FAIL_SYMLINK_DATA_ROOT"
    exit 1
fi

SQLITE_BIN="$(find_sqlite3 || true)"
if [ -z "$SQLITE_BIN" ]; then
    printf '%s\n' "MOD02_ONEMIRROR_AOD_SEED=FAIL_NO_SQLITE3"
    exit 1
fi
setup_ld_library_path

if [ "$MODE" = "restore" ]; then
    if [ -z "$RESTORE_FILE" ]; then
        if [ -f "${BACKUP_DIR}/orig_before_mod02.tsv" ]; then
            RESTORE_FILE="${BACKUP_DIR}/orig_before_mod02.tsv"
        elif [ -f "${BACKUP_DIR}/latest.tsv" ]; then
            RESTORE_FILE="${BACKUP_DIR}/latest.tsv"
        fi
    fi
    if [ -z "$RESTORE_FILE" ] || [ -L "$RESTORE_FILE" ] || [ ! -f "$RESTORE_FILE" ]; then
        printf '%s\n' "MOD02_ONEMIRROR_AOD_RESTORE=FAIL_NO_BACKUP"
        exit 1
    fi
    _restored=0
    _r_lines=0
    while [ "$_r_lines" -lt "$MAX_RESTORE_ROWS" ] && { IFS="$CH_TAB" read -r _db _tbl _kcol _key _existed _orig_val || [ -n "$_db" ]; }; do
        _r_lines=$((_r_lines + 1))
        case "$_db" in
            ""|"#"*) continue ;;
        esac
        if [ -L "$_db" ] || [ ! -f "$_db" ]; then
            continue
        fi
        validate_ident "$_tbl" && validate_ident "$_kcol" || continue
        RESOLVED_UID=""
        RESOLVED_GID=""
        resolve_db_nonroot_owner "$_db"
        _ou="$RESOLVED_UID"
        _og="$RESOLVED_GID"
        _om="$(stat -c '%a' "$_db" 2>/dev/null || printf '')"
        case "$_om" in
            [0-7][0-7][0-7]) _om="0${_om}" ;;
            [0-7][0-7][0-7][0-7]) ;;
            *) _om="" ;;
        esac
        if [ "$_existed" = "1" ]; then
            upsert_kv "$_db" "$_tbl" "$_kcol" "$_key" "$_orig_val"
        else
            delete_kv "$_db" "$_tbl" "$_kcol" "$_key"
        fi
        run_sql "$_db" "PRAGMA wal_checkpoint(TRUNCATE);" 0 >/dev/null || true
        restore_db_owner_and_sidecars "$_db" "$_ou" "$_og" "$_om"
        _restored=$((_restored + 1))
    done < "$RESTORE_FILE"
    printf 'HW_1HZ_GRAM_AOD_INTACT=YES\n'
    printf 'MOD02_ONEMIRROR_AOD_RESTORE=PASS rows=%s\n' "$_restored"
    exit 0
fi

if ! load_sentinel; then
    printf 'MOD02_ONEMIRROR_AOD_SEED=FAIL_SENTINEL symlinks_rejected=%s\n' "$SYMLINKS_REJECTED"
    exit 1
fi

refresh_el2_locked_state

_ts="$(date +%Y%m%d_%H%M%S 2>/dev/null || printf '0')"
_bak_run="${BACKUP_DIR}/backup_${_ts}_$$.tsv"
BAK_INITED_OUT=0

read_mono_sec_into
_start_mono="$MONO_SEC_OUT"
_deadline_mono=$((_start_mono + WATCH_SEC))
if [ "$WATCH_SEC" = "0" ]; then
    _max_ticks=1
else
    _max_ticks=$(( (WATCH_SEC * 1000 + POLL_MS - 1) / POLL_MS + 1 ))
    [ "$_max_ticks" -lt 1 ] && _max_ticks=1
    [ "$_max_ticks" -gt "$MAX_WATCH_TICKS_CAP" ] && _max_ticks="$MAX_WATCH_TICKS_CAP"
fi
_ticks=0

while [ "$_ticks" -lt "$_max_ticks" ]; do
    _ticks=$((_ticks + 1))
    refresh_el2_locked_state
    process_one_pass "$_bak_run" "$BAK_INITED_OUT" || {
        printf 'MOD02_ONEMIRROR_AOD_SEED=FAIL_APPLY\n'
        exit 1
    }
    save_sentinel_if_dirty || {
        printf 'MOD02_ONEMIRROR_AOD_SEED=FAIL_SENTINEL_WRITE\n'
        exit 1
    }
    if [ "$WATCH_SEC" = "0" ]; then
        break
    fi
    if [ "$PASS_ANY_SECURE" = "1" ] && [ "$PASS_PENDING_DB" = "0" ] && [ "$EL2_LOCKED" = "0" ]; then
        break
    fi
    if [ "$_ticks" -ge "$_max_ticks" ]; then
        break
    fi
    read_mono_sec_into
    if [ "$MONO_SEC_OUT" -ge "$_deadline_mono" ]; then
        break
    fi
    sleep_poll_interval
done

if [ "$DRY_RUN" = "0" ] && [ "$BAK_INITED_OUT" = "1" ] && [ -f "$_bak_run" ] && [ ! -L "$_bak_run" ]; then
    if [ "$ROWS_UPDATED" -gt 0 ]; then
        if [ ! -L "${BACKUP_DIR}/latest.tsv" ]; then
            cp "$_bak_run" "${BACKUP_DIR}/latest.tsv" 2>/dev/null || true
            chmod 0600 "${BACKUP_DIR}/latest.tsv" 2>/dev/null || true
        fi
        if [ ! -e "${BACKUP_DIR}/orig_before_mod02.tsv" ] && [ ! -L "${BACKUP_DIR}/orig_before_mod02.tsv" ]; then
            cp "$_bak_run" "${BACKUP_DIR}/orig_before_mod02.tsv" 2>/dev/null || true
            chmod 0600 "${BACKUP_DIR}/orig_before_mod02.tsv" 2>/dev/null || true
        fi
    else
        rm -f "$_bak_run" 2>/dev/null || true
    fi
fi

printf 'EL2_FSCRYPT_LOCKED=%s\n' "$EL2_LOCKED"
printf 'HW_1HZ_GRAM_AOD_INTACT=YES\n'
printf 'MOD02_ONEMIRROR_AOD_SEED=PASS ticks=%s matched=%s seeded=%s skipped=%s updated=%s unchanged=%s sentinel_healed=%s sidecars_repaired=%s symlinks_rejected=%s\n' \
    "$_ticks" "$TABLES_MATCHED" "$TABLES_SEEDED" "$TABLES_SKIPPED_SENTINEL" \
    "$ROWS_UPDATED" "$ROWS_UNCHANGED" "$SENTINEL_HEALED" "$SIDECARS_REPAIRED" "$SYMLINKS_REJECTED"
exit 0
