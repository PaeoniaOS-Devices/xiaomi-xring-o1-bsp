#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# verify_8h_deep_sleep_suite.sh -- Wave P4-B 8h Unplugged Deep-Sleep Acceptance Suite
#
# Chains three real contracts (read-only verification, zero daemon, zero mutation):
#   1. Wave P1  : rtc0_s2idle.status, PMIC/DW RTC wakeup nodes, power_off_alarm.state,
#                 and dmesg RTC wake-storm guard.
#   2. Wave P2  : 16 GiB VM watermarks (32768/65536/60/0), dmesg delta warn_alloc==0,
#                 page allocation failure==0, taint [W] (bit 9) == 0, Panic/Oops/BUG/kCFI==0,
#                 plus mitee overflow & sc6601a Buck FAULT : 0x10 noise counters.
#   3. Wave B-9 : net-sla-guard (dijun_net_slactl status / net_sla_status.kv)
#                 screen-off ICMP guard active, dual-link off, zero module fallback errors.
#
# Hard safety rules:
#   - Pure POSIX sh / Toybox compatible (zero bashisms, awk, sed, tr, bc, jq, grep \|,
#     heredoc, local, eval, source, dot-include, recursive-remove, /tmp, /dev/shm, or user-home paths).
#   - Global set -f prevents pathname expansion of untrusted sysfs/dmesg/state strings.
#   - Every integer passes strict digit-only validation BEFORE [ -eq ] or $(( ... )).
#   - Zero silent SKIP: missing mandatory inputs FAIL explicitly (Fail-Closed).

set -eu
set -f

MODE=""
TARGET_DIR=""
SYSROOT=""
DMESG_FILE=""
B9_STATUS_FILE=""
TEST_DIR="${DIJUN_TEST_DIR:-}"
MIN_DURATION_S=28800
MAX_PCT_PER_HOUR="0.8"
MAX_PCT_PER_HOUR_MILLI=800
MIN_SUCCESS_DELTA=1
MAX_FAIL_DELTA=0
MIN_RESIDENCY_PCT="85.0"
MIN_RESIDENCY_X10=850
MAX_RTC_WAKE_EVENTS=32
MAX_B9_WAKE_ALERTS=0
MAX_MITEE_OVERFLOW=-1
MAX_BUCK_FAULT=-1
TOP_N=10
BATT_DESIGN_MAH=6100
KEEP_TEST_DIR=0

REQ_MIN_FREE_KB=32768
REQ_EXTRA_FREE_KB=65536
REQ_WM_SCALE=60
REQ_WM_BOOST=0

CR_CHAR=$(printf '\r')
TAB_CHAR=$(printf '\t')
CTRL_CHARS=$(printf '\001\002\003\004\005\006\007\010\013\014\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177')
NL_CHAR='
'

FAIL_COUNT=0
FAIL_REASONS=""
WARN_COUNT=0
WARN_LIST=""

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *)
            [ "${#1}" -le 20 ] || return 1
            return 0
            ;;
    esac
}

is_int() {
    case "$1" in
        ''|'-') return 1 ;;
        -*) is_uint "${1#-}" ;;
        *) is_uint "$1" ;;
    esac
}

# Pure string decimal comparison (safe on 32-bit mksh with arbitrarily large uints).
# Returns 0 iff unsigned decimal A > unsigned decimal B.
uint_gt_str() {
    _ug_a=$(norm_uint "$1") || return 1
    _ug_b=$(norm_uint "$2") || return 1
    _ug_la="${#_ug_a}"
    _ug_lb="${#_ug_b}"
    if [ "$_ug_la" -ne "$_ug_lb" ]; then
        [ "$_ug_la" -gt "$_ug_lb" ]
        return $?
    fi
    while [ -n "$_ug_a" ]; do
        _ug_ra="${_ug_a#?}"
        _ug_rb="${_ug_b#?}"
        _ug_da="${_ug_a%"$_ug_ra"}"
        _ug_db="${_ug_b%"$_ug_rb"}"
        if [ "$_ug_da" != "$_ug_db" ]; then
            [ "$_ug_da" -gt "$_ug_db" ]
            return $?
        fi
        _ug_a="$_ug_ra"
        _ug_b="$_ug_rb"
    done
    return 1
}

uint_ge_str() {
    _uge_a=$(norm_uint "$1") || return 1
    _uge_b=$(norm_uint "$2") || return 1
    [ "$_uge_a" = "$_uge_b" ] && return 0
    uint_gt_str "$_uge_a" "$_uge_b"
}

uint_le_str() {
    _ule_a=$(norm_uint "$1") || return 1
    _ule_b=$(norm_uint "$2") || return 1
    uint_gt_str "$_ule_a" "$_ule_b" && return 1
    return 0
}

# Safe 31-bit signed positive upper-bound guard for 32-bit mksh arithmetic.
is_i31_uint() {
    _i31_v=$(norm_uint "$1") || return 1
    uint_le_str "$_i31_v" "2147483647"
}

# Pure string decimal subtraction A - B (requires A >= B). Safe past 2^32 on 32-bit mksh.
uint_sub_str() {
    _us_a=$(norm_uint "$1") || return 1
    _us_b=$(norm_uint "$2") || return 1
    uint_ge_str "$_us_a" "$_us_b" || return 1
    _us_res=""
    _us_borrow=0
    while [ -n "$_us_a" ] || [ -n "$_us_b" ]; do
        if [ -n "$_us_a" ]; then
            _us_pa="${_us_a%?}"
            _us_da="${_us_a#"$_us_pa"}"
            _us_a="$_us_pa"
        else
            _us_da=0
        fi
        if [ -n "$_us_b" ]; then
            _us_pb="${_us_b%?}"
            _us_db="${_us_b#"$_us_pb"}"
            _us_b="$_us_pb"
        else
            _us_db=0
        fi
        _us_diff=$((_us_da - _us_db - _us_borrow))
        if [ "$_us_diff" -lt 0 ]; then
            _us_diff=$((_us_diff + 10))
            _us_borrow=1
        else
            _us_borrow=0
        fi
        _us_res="${_us_diff}${_us_res}"
    done
    norm_uint "$_us_res"
}

# Left-pad decimal string with zeros to 20 chars for overflow-free LC_ALL=C sort.
pad20_str() {
    _p20_s=$(norm_uint "$1") || _p20_s="0"
    while [ "${#_p20_s}" -lt 20 ]; do
        _p20_s="0${_p20_s}"
    done
    printf '%s' "$_p20_s"
}

# 32-bit mksh safe calculation of (num * 1000) / den (clamped to 1000 when num >= den).
ratio_x1000_i31() {
    _rx_n="$1"
    _rx_d="$2"
    if [ "$_rx_d" -le 0 ] || [ "$_rx_n" -le 0 ]; then
        printf '0'
        return 0
    fi
    if [ "$_rx_n" -ge "$_rx_d" ]; then
        printf '1000'
        return 0
    fi
    if [ "$_rx_d" -le 200000000 ]; then
        _rx_rem="$_rx_n"
        _rx_acc=0
        for _rx_i in 1 2 3; do
            _rx_rem=$((_rx_rem * 10))
            _rx_dig=$((_rx_rem / _rx_d))
            _rx_rem=$((_rx_rem % _rx_d))
            _rx_acc=$((_rx_acc * 10 + _rx_dig))
        done
        printf '%s' "$_rx_acc"
        return 0
    fi
    _rx_div=$((_rx_d / 1000))
    [ "$_rx_div" -ge 1 ] || _rx_div=1
    _rx_val=$((_rx_n / _rx_div))
    [ "$_rx_val" -le 1000 ] || _rx_val=1000
    printf '%s' "$_rx_val"
}

# Parse non-negative integer or decimal (up to 3 fractional digits) into milli-units.
# Enforces 32-bit signed mksh safe ceiling (<= 2000000.999 -> <= 2000000999).
parse_milli() {
    _pm_raw="$1"
    case "$_pm_raw" in
        ''|*[!0-9.]*|*.*.*) return 1 ;;
    esac
    case "$_pm_raw" in
        *.*)
            _pm_int="${_pm_raw%%.*}"
            _pm_frac="${_pm_raw#*.}"
            [ -n "$_pm_int" ] || _pm_int="0"
            is_uint "$_pm_int" || return 1
            case "$_pm_frac" in
                '') _pm_frac="000" ;;
                ?) _pm_frac="${_pm_frac}00" ;;
                ??) _pm_frac="${_pm_frac}0" ;;
                ???) ;;
                *) return 1 ;;
            esac
            is_uint "$_pm_frac" || return 1
            ;;
        *)
            _pm_int="$_pm_raw"
            _pm_frac="000"
            is_uint "$_pm_int" || return 1
            ;;
    esac
    # Strip leading zeros safely so shell arithmetic never treats as octal
    _pm_int=$(norm_uint "$_pm_int") || return 1
    _pm_frac=$(norm_uint "$_pm_frac") || return 1
    uint_le_str "$_pm_int" "2000000" || return 1
    printf '%s' "$((_pm_int * 1000 + _pm_frac))"
}

# Strip leading decimal zeros so POSIX $((...)) never parses e.g. 08 as invalid octal.
norm_uint() {
    _nu_v="$1"
    is_uint "$_nu_v" || return 1
    while [ "${#_nu_v}" -gt 1 ]; do
        case "$_nu_v" in
            0*) _nu_v="${_nu_v#0}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_nu_v"
}

norm_int() {
    _ni_v="$1"
    is_int "$_ni_v" || return 1
    case "$_ni_v" in
        -*)
            _ni_abs=$(norm_uint "${_ni_v#-}") || return 1
            if [ "$_ni_abs" = "0" ]; then
                printf '0'
            else
                printf -- '-%s' "$_ni_abs"
            fi
            ;;
        *)
            norm_uint "$_ni_v"
            ;;
    esac
}

trim_ws() {
    _tw_s="$1"
    _tw_s="${_tw_s%$CR_CHAR}"
    while :; do
        case "$_tw_s" in
            " "*|"$TAB_CHAR"*) _tw_s="${_tw_s#?}" ;;
            *) break ;;
        esac
    done
    while :; do
        case "$_tw_s" in
            *" "|*"$TAB_CHAR") _tw_s="${_tw_s%?}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_tw_s"
}

has_dotdot_segment() {
    case "$1" in
        ..|../*|*/../*|*/..) return 0 ;;
        *) return 1 ;;
    esac
}

json_escape() {
    _je_in="$1"
    _je_out=""
    while [ -n "$_je_in" ]; do
        _je_rest="${_je_in#?}"
        _je_ch="${_je_in%"$_je_rest"}"
        case "$_je_ch" in
            '"') _je_out="${_je_out}\\\"" ;;
            '\') _je_out="${_je_out}\\\\" ;;
            "$TAB_CHAR") _je_out="${_je_out}\\t" ;;
            "$CR_CHAR") _je_out="${_je_out}\\r" ;;
            "$NL_CHAR") _je_out="${_je_out}\\n" ;;
            *)
                # Filter remaining ASCII control characters safely without POSIX [[:cntrl:]]
                case "$CTRL_CHARS" in
                    *"$_je_ch"*) _je_out="${_je_out}?" ;;
                    *) _je_out="${_je_out}${_je_ch}" ;;
                esac
                ;;
        esac
        _je_in="$_je_rest"
    done
    printf '%s' "$_je_out"
}

add_fail() {
    _af_msg="$1"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    if [ -z "$FAIL_REASONS" ]; then
        FAIL_REASONS="$_af_msg"
    else
        FAIL_REASONS="${FAIL_REASONS}${NL_CHAR}${_af_msg}"
    fi
}

add_warn() {
    _aw_msg="$1"
    WARN_COUNT=$((WARN_COUNT + 1))
    if [ -z "$WARN_LIST" ]; then
        WARN_LIST="$_aw_msg"
    else
        WARN_LIST="${WARN_LIST}${NL_CHAR}${_aw_msg}"
    fi
}

usage() {
    printf 'Usage: %s <MODE> [OPTIONS]\n' "$0"
    printf 'Modes (mutually exclusive):\n'
    printf '  --snapshot-pre <dir>         Capture pre-sleep baseline into <dir>/pre\n'
    printf '  --snapshot-post <dir>        Capture post-sleep state into <dir>/post\n'
    printf '  --evaluate <dir>             Evaluate <dir>/pre vs <dir>/post -> verdict.json + summary.txt\n'
    printf '  --self-test                  Run built-in offline self-test (uses --test-dir or DIJUN_TEST_DIR)\n'
    printf 'Options:\n'
    printf '  --sysroot <dir>              Injectable sysfs/proc/data root for offline/mock runs\n'
    printf '  --dmesg-file <file>          Explicit dmesg text capture file for pre/post snapshot\n'
    printf '  --b9-status-file <file>      Explicit Wave H4 B-9 status file (single-line or k=v)\n'
    printf '  --min-duration-s <N>         Min sleep window in seconds (default: 28800; <28800 -> SHORT_PREFLIGHT)\n'
    printf '  --max-pct-per-hour <X>       Max drain rate pct/h (default: 0.8)\n'
    printf '  --min-success-delta <N>      Min suspend_stats success delta (default: 1)\n'
    printf '  --max-fail-delta <N>         Max suspend_stats fail delta (default: 0)\n'
    printf '  --min-residency-pct <X>      Min deep-sleep residency pct (default: 85.0)\n'
    printf '  --max-rtc-wake-events <N>    Max RTC wake storm lines in dmesg delta (default: 32)\n'
    printf '  --max-b9-wake-alerts <N>     Max B-9 sleep_wake_alerts delta (default: 0)\n'
    printf '  --max-mitee-overflow <N>     Optional hard cap for mitee overflow delta (-1=report/warn)\n'
    printf '  --max-buck-fault <N>         Optional hard cap for Buck FAULT : 0x10 delta (-1=report/warn)\n'
    printf '  --top-n <N>                  Top-N wakeup/IRQ attribution count (default: 10)\n'
    printf '  --test-dir <dir>             Base scratch dir for --self-test (never /tmp or /dev/shm)\n'
    printf '  --keep-test-dir              Keep --self-test artifacts\n'
    printf '  --help, -h                   Show this help\n'
}

set_mode() {
    if [ -n "$MODE" ]; then
        printf 'ERR: multiple modes specified (%s and %s)\n' "$MODE" "$1" >&2
        exit 2
    fi
    MODE="$1"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --snapshot-pre)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <dir>\n' "$1" >&2; exit 2; }
            set_mode "pre"
            TARGET_DIR="$2"
            shift 2
            ;;
        --snapshot-post)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <dir>\n' "$1" >&2; exit 2; }
            set_mode "post"
            TARGET_DIR="$2"
            shift 2
            ;;
        --evaluate)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <dir>\n' "$1" >&2; exit 2; }
            set_mode "eval"
            TARGET_DIR="$2"
            shift 2
            ;;
        --self-test)
            set_mode "selftest"
            shift 1
            ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <dir>\n' "$1" >&2; exit 2; }
            SYSROOT="$2"
            shift 2
            ;;
        --dmesg-file)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <file>\n' "$1" >&2; exit 2; }
            DMESG_FILE="$2"
            shift 2
            ;;
        --b9-status-file)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <file>\n' "$1" >&2; exit 2; }
            B9_STATUS_FILE="$2"
            shift 2
            ;;
        --min-duration-s)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MIN_DURATION_S=$(norm_uint "$2") || { printf 'ERR: invalid --min-duration-s: %s\n' "$2" >&2; exit 2; }
            is_i31_uint "$MIN_DURATION_S" || { printf 'ERR: --min-duration-s exceeds 32-bit range\n' >&2; exit 2; }
            shift 2
            ;;
        --max-pct-per-hour)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <X>\n' "$1" >&2; exit 2; }
            MAX_PCT_PER_HOUR="$2"
            MAX_PCT_PER_HOUR_MILLI=$(parse_milli "$2") || { printf 'ERR: invalid --max-pct-per-hour: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --min-success-delta)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MIN_SUCCESS_DELTA=$(norm_uint "$2") || { printf 'ERR: invalid --min-success-delta: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --max-fail-delta)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MAX_FAIL_DELTA=$(norm_uint "$2") || { printf 'ERR: invalid --max-fail-delta: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --min-residency-pct)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <X>\n' "$1" >&2; exit 2; }
            MIN_RESIDENCY_PCT="$2"
            _mr_milli=$(parse_milli "$2") || { printf 'ERR: invalid --min-residency-pct: %s\n' "$2" >&2; exit 2; }
            [ "$_mr_milli" -le 100000 ] || { printf 'ERR: --min-residency-pct > 100\n' >&2; exit 2; }
            MIN_RESIDENCY_X10=$((_mr_milli / 100))
            shift 2
            ;;
        --max-rtc-wake-events)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MAX_RTC_WAKE_EVENTS=$(norm_uint "$2") || { printf 'ERR: invalid --max-rtc-wake-events: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --max-b9-wake-alerts)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MAX_B9_WAKE_ALERTS=$(norm_uint "$2") || { printf 'ERR: invalid --max-b9-wake-alerts: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --max-mitee-overflow)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MAX_MITEE_OVERFLOW=$(norm_int "$2") || { printf 'ERR: invalid --max-mitee-overflow: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --max-buck-fault)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            MAX_BUCK_FAULT=$(norm_int "$2") || { printf 'ERR: invalid --max-buck-fault: %s\n' "$2" >&2; exit 2; }
            shift 2
            ;;
        --top-n)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <N>\n' "$1" >&2; exit 2; }
            TOP_N=$(norm_uint "$2") || { printf 'ERR: invalid --top-n: %s\n' "$2" >&2; exit 2; }
            [ "$TOP_N" -ge 1 ] && [ "$TOP_N" -le 50 ] || { printf 'ERR: --top-n must be 1..50\n' >&2; exit 2; }
            shift 2
            ;;
        --test-dir)
            [ "$#" -ge 2 ] || { printf 'ERR: %s requires <dir>\n' "$1" >&2; exit 2; }
            TEST_DIR="$2"
            shift 2
            ;;
        --keep-test-dir)
            KEEP_TEST_DIR=1
            shift 1
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

[ -n "$MODE" ] || { usage >&2; exit 2; }

if [ -n "$SYSROOT" ]; then
    if has_dotdot_segment "$SYSROOT"; then
        printf 'ERR: path traversal rejected in --sysroot\n' >&2
        exit 2
    fi
    if [ "$SYSROOT" = "/" ]; then
        SYSROOT=""
    else
        while [ "${#SYSROOT}" -gt 1 ]; do
            case "$SYSROOT" in
                */) SYSROOT="${SYSROOT%/}" ;;
                *) break ;;
            esac
        done
    fi
fi

if [ "$MODE" != "selftest" ]; then
    [ -n "$TARGET_DIR" ] || { printf 'ERR: target dir must not be empty\n' >&2; exit 2; }
    if has_dotdot_segment "$TARGET_DIR"; then
        printf 'ERR: path traversal rejected in target dir\n' >&2
        exit 2
    fi
fi

if [ -n "$DMESG_FILE" ] && has_dotdot_segment "$DMESG_FILE"; then
    printf 'ERR: path traversal rejected in --dmesg-file\n' >&2
    exit 2
fi

if [ -n "$B9_STATUS_FILE" ] && has_dotdot_segment "$B9_STATUS_FILE"; then
    printf 'ERR: path traversal rejected in --b9-status-file\n' >&2
    exit 2
fi

# Safe single-line reader (no eval, no subshell command injection, strips CR).
read_line_opt() {
    _rlo_p="$1"
    if [ -f "$_rlo_p" ] && [ -r "$_rlo_p" ]; then
        _rlo_line=""
        IFS= read -r _rlo_line < "$_rlo_p" || true
        _rlo_line="${_rlo_line%$CR_CHAR}"
        printf '%s' "$_rlo_line"
        return 0
    fi
    return 1
}

# Strict non-symlink reader for data/state files under /data or explicit overrides.
read_data_file_safe() {
    _rdf_p="$1"
    _rdf_out="$2"
    if [ -f "$_rdf_p" ] && [ ! -L "$_rdf_p" ] && [ -r "$_rdf_p" ]; then
        cat "$_rdf_p" > "$_rdf_out"
        return 0
    fi
    return 1
}

# Strict KV reader from our own captured snapshot files (never sources or evals).
get_kv() {
    _gk_file="$1"
    _gk_key="$2"
    _gk_def="$3"
    if [ -f "$_gk_file" ] && [ -r "$_gk_file" ]; then
        while IFS= read -r _gk_line || [ -n "$_gk_line" ]; do
            _gk_line="${_gk_line%$CR_CHAR}"
            case "$_gk_line" in
                "${_gk_key}="*)
                    printf '%s' "${_gk_line#${_gk_key}=}"
                    return 0
                    ;;
            esac
        done < "$_gk_file"
    fi
    printf '%s' "$_gk_def"
}

has_kv() {
    _hk_file="$1"
    _hk_key="$2"
    if [ -f "$_hk_file" ] && [ -r "$_hk_file" ]; then
        while IFS= read -r _hk_line || [ -n "$_hk_line" ]; do
            _hk_line="${_hk_line%$CR_CHAR}"
            case "$_hk_line" in
                "${_hk_key}="*) return 0 ;;
            esac
        done < "$_hk_file"
    fi
    return 1
}

read_epoch_sec() {
    _re_mock="${SYSROOT}/proc/dijun_mock_epoch"
    if _re_v=$(read_line_opt "$_re_mock"); then
        _re_v=$(trim_ws "$_re_v")
        if _re_n=$(norm_uint "$_re_v"); then
            printf '%s' "$_re_n"
            return 0
        fi
    fi
    date +%s
}

read_uptime_sec() {
    if _ru_line=$(read_line_opt "${SYSROOT}/proc/uptime"); then
        _ru_tok="${_ru_line%% *}"
        _ru_int="${_ru_tok%%.*}"
        if _ru_n=$(norm_uint "$_ru_int"); then
            printf '%s' "$_ru_n"
            return 0
        fi
    fi
    printf '0'
}

# Read awake-only CLOCK_MONOTONIC seconds (freezes during mem [deep] suspend).
read_awake_sec() {
    if _ra_v=$(read_line_opt "${SYSROOT}/proc/dijun_mock_mono_sec"); then
        _ra_v=$(trim_ws "$_ra_v")
        if _ra_n=$(norm_uint "$_ra_v"); then
            printf '%s%s%s\n' "$_ra_n" "$TAB_CHAR" "mock_mono"
            return 0
        fi
    fi
    _ra_tl="${SYSROOT}/proc/timer_list"
    if [ -f "$_ra_tl" ] && [ -r "$_ra_tl" ]; then
        _ra_lcnt=0
        while IFS= read -r _ra_line || [ -n "$_ra_line" ]; do
            _ra_line="${_ra_line%$CR_CHAR}"
            _ra_lcnt=$((_ra_lcnt + 1))
            case "$_ra_line" in
                "now at "*" nsecs"*)
                    _ra_ns="${_ra_line#now at }"
                    _ra_ns="${_ra_ns%% nsecs*}"
                    if is_uint "$_ra_ns"; then
                        if [ "${#_ra_ns}" -le 9 ]; then
                            _ra_sec=0
                        else
                            _ra_sec="${_ra_ns%?????????}"
                        fi
                        if _ra_sn=$(norm_uint "$_ra_sec"); then
                            printf '%s%s%s\n' "$_ra_sn" "$TAB_CHAR" "timer_list"
                            return 0
                        fi
                    fi
                    break
                    ;;
            esac
            [ "$_ra_lcnt" -lt 16 ] || break
        done < "$_ra_tl"
    fi
    _ra_st="${SYSROOT}/proc/stat"
    if [ -f "$_ra_st" ] && [ -r "$_ra_st" ]; then
        while IFS= read -r _ra_line || [ -n "$_ra_line" ]; do
            _ra_line="${_ra_line%$CR_CHAR}"
            case "$_ra_line" in
                "cpu0 "*)
                    set -- $_ra_line
                    shift 1
                    _ra_ticks=0
                    _ra_ticks_sec=0
                    _ra_seen=0
                    for _ra_tok in "$@"; do
                        [ "$_ra_seen" -lt 8 ] || break
                        if _ra_tn=$(norm_uint "$_ra_tok"); then
                            if is_i31_uint "$_ra_tn"; then
                                _ra_ticks_sec=$((_ra_ticks_sec + _ra_tn / 100))
                                _ra_ticks=$((_ra_ticks + _ra_tn % 100))
                                if [ "$_ra_ticks" -ge 100 ]; then
                                    _ra_ticks_sec=$((_ra_ticks_sec + _ra_ticks / 100))
                                    _ra_ticks=$((_ra_ticks % 100))
                                fi
                            else
                                _ra_tok_s="${_ra_tok%??}"
                                [ -n "$_ra_tok_s" ] || _ra_tok_s="0"
                                if is_i31_uint "$_ra_tok_s"; then
                                    _ra_ticks_sec=$((_ra_ticks_sec + _ra_tok_s))
                                fi
                            fi
                            _ra_seen=$((_ra_seen + 1))
                        else
                            break
                        fi
                    done
                    if [ "$_ra_seen" -ge 4 ]; then
                        printf '%s%s%s\n' "$_ra_ticks_sec" "$TAB_CHAR" "proc_stat_cpu0"
                        return 0
                    fi
                    break
                    ;;
            esac
        done < "$_ra_st"
    fi
    _ra_up=$(read_uptime_sec)
    printf '%s%s%s\n' "$_ra_up" "$TAB_CHAR" "uptime_boottime_fallback"
}

capture_suspend_stats() {
    _cs_raw="$1"
    _cs_kv="$2"
    _cs_ok=0
    if [ -f "${SYSROOT}/sys/power/suspend_stats" ] && [ -r "${SYSROOT}/sys/power/suspend_stats" ]; then
        cat "${SYSROOT}/sys/power/suspend_stats" > "$_cs_raw"
        _cs_ok=1
    elif [ -d "${SYSROOT}/sys/power/suspend_stats" ]; then
        _cs_any=0
        : > "$_cs_raw"
        for _cs_k in success fail failed_freeze failed_prepare failed_suspend failed_suspend_late failed_suspend_noirq last_failed_dev last_failed_errno last_failed_step; do
            if [ -f "${SYSROOT}/sys/power/suspend_stats/${_cs_k}" ] && [ -r "${SYSROOT}/sys/power/suspend_stats/${_cs_k}" ]; then
                _cs_val=$(read_line_opt "${SYSROOT}/sys/power/suspend_stats/${_cs_k}") || _cs_val=""
                printf '%s: %s\n' "$_cs_k" "$_cs_val" >> "$_cs_raw"
                _cs_any=1
            fi
        done
        [ "$_cs_any" -eq 1 ] && _cs_ok=1
    elif [ -f "${SYSROOT}/sys/kernel/debug/suspend_stats" ] && [ -r "${SYSROOT}/sys/kernel/debug/suspend_stats" ]; then
        cat "${SYSROOT}/sys/kernel/debug/suspend_stats" > "$_cs_raw"
        _cs_ok=1
    else
        : > "$_cs_raw"
    fi

    _ps_succ=""
    _ps_fail=""
    _ps_ffrz="0"
    _ps_fprep="0"
    _ps_fsusp="0"
    _ps_flate="0"
    _ps_fnoirq="0"
    _ps_ldev="none"
    _ps_lerr="0"
    _ps_lstep="none"

    if [ "$_cs_ok" -eq 1 ]; then
        while IFS= read -r _ps_line || [ -n "$_ps_line" ]; do
            _ps_line="${_ps_line%$CR_CHAR}"
            case "$_ps_line" in
                *:*)
                    _ps_k=$(trim_ws "${_ps_line%%:*}")
                    _ps_v=$(trim_ws "${_ps_line#*:}")
                    case "$_ps_k" in
                        success) _ps_succ="$_ps_v" ;;
                        fail) _ps_fail="$_ps_v" ;;
                        failed_freeze) _ps_ffrz="$_ps_v" ;;
                        failed_prepare) _ps_fprep="$_ps_v" ;;
                        failed_suspend) _ps_fsusp="$_ps_v" ;;
                        failed_suspend_late) _ps_flate="$_ps_v" ;;
                        failed_suspend_noirq) _ps_fnoirq="$_ps_v" ;;
                        last_failed_dev) [ -n "$_ps_v" ] && _ps_ldev="$_ps_v" ;;
                        last_failed_errno) [ -n "$_ps_v" ] && _ps_lerr="$_ps_v" ;;
                        last_failed_step) [ -n "$_ps_v" ] && _ps_lstep="$_ps_v" ;;
                    esac
                    ;;
            esac
        done < "$_cs_raw"
    fi

    {
        printf 'present=%s\n' "$_cs_ok"
        printf 'success=%s\n' "$_ps_succ"
        printf 'fail=%s\n' "$_ps_fail"
        printf 'failed_freeze=%s\n' "$_ps_ffrz"
        printf 'failed_prepare=%s\n' "$_ps_fprep"
        printf 'failed_suspend=%s\n' "$_ps_fsusp"
        printf 'failed_suspend_late=%s\n' "$_ps_flate"
        printf 'failed_suspend_noirq=%s\n' "$_ps_fnoirq"
        printf 'last_failed_dev=%s\n' "$_ps_ldev"
        printf 'last_failed_errno=%s\n' "$_ps_lerr"
        printf 'last_failed_step=%s\n' "$_ps_lstep"
    } > "$_cs_kv"
}

capture_dmesg() {
    _cd_out="$1"
    _cd_meta="$2"
    _cd_ok=0
    _cd_src="unavailable"

    if [ -n "$DMESG_FILE" ]; then
        if [ -f "$DMESG_FILE" ] && [ ! -L "$DMESG_FILE" ] && [ -r "$DMESG_FILE" ]; then
            cat "$DMESG_FILE" > "$_cd_out"
            _cd_ok=1
            _cd_src="explicit_file"
        else
            : > "$_cd_out"
            _cd_src="explicit_file_unreadable"
        fi
    elif [ -f "${SYSROOT}/proc/dijun_mock_dmesg" ] && [ -r "${SYSROOT}/proc/dijun_mock_dmesg" ]; then
        cat "${SYSROOT}/proc/dijun_mock_dmesg" > "$_cd_out"
        _cd_ok=1
        _cd_src="mock_proc_dmesg"
    elif [ -f "${SYSROOT}/var/log/dmesg" ] && [ -r "${SYSROOT}/var/log/dmesg" ]; then
        cat "${SYSROOT}/var/log/dmesg" > "$_cd_out"
        _cd_ok=1
        _cd_src="var_log_dmesg"
    elif [ -z "$SYSROOT" ]; then
        if command -v dmesg >/dev/null 2>&1; then
            if dmesg > "$_cd_out" 2>/dev/null; then
                _cd_ok=1
                _cd_src="live_dmesg"
            else
                : > "$_cd_out"
                _cd_src="live_dmesg_failed"
            fi
        else
            : > "$_cd_out"
            _cd_src="dmesg_cmd_missing"
        fi
    else
        : > "$_cd_out"
        _cd_src="sysroot_dmesg_missing"
    fi

    _cd_lines=0
    _cd_last=""
    if [ "$_cd_ok" -eq 1 ]; then
        while IFS= read -r _cd_ln || [ -n "$_cd_ln" ]; do
            _cd_ln="${_cd_ln%$CR_CHAR}"
            _cd_lines=$((_cd_lines + 1))
            _cd_last="$_cd_ln"
        done < "$_cd_out"
    fi
    {
        printf 'dmesg_readable=%s\n' "$_cd_ok"
        printf 'dmesg_source=%s\n' "$_cd_src"
        printf 'dmesg_line_count=%s\n' "$_cd_lines"
        printf 'dmesg_anchor_last=%s\n' "$_cd_last"
    } > "$_cd_meta"
}

capture_b9_status() {
    _cb_raw="$1"
    _cb_meta="$2"
    _cb_ok=0
    _cb_src="missing"

    if [ -n "$B9_STATUS_FILE" ]; then
        if read_data_file_safe "$B9_STATUS_FILE" "$_cb_raw"; then
            _cb_ok=1
            _cb_src="explicit_file"
        else
            : > "$_cb_raw"
            _cb_src="explicit_file_unreadable"
        fi
    elif [ -z "$SYSROOT" ] && [ -x "/vendor/bin/dijun_net_slactl" ] && [ -S "/dev/unix/socket/dijun/net_sla.v1" ]; then
        if /vendor/bin/dijun_net_slactl --socket /dev/unix/socket/dijun/net_sla.v1 --timeout-ms 1000 status > "$_cb_raw" 2>/dev/null; then
            _cb_ok=1
            _cb_src="live_slactl"
        elif read_data_file_safe "${SYSROOT}/data/vendor/dijun/net_sla_status.kv" "$_cb_raw"; then
            _cb_ok=1
            _cb_src="net_sla_status_kv_fallback_after_slactl_fail"
        elif read_data_file_safe "${SYSROOT}/data/vendor/dijun/net_sla_status.txt" "$_cb_raw"; then
            _cb_ok=1
            _cb_src="net_sla_status_txt_fallback_after_slactl_fail"
        else
            : > "$_cb_raw"
            _cb_src="live_slactl_failed"
        fi
    elif read_data_file_safe "${SYSROOT}/data/vendor/dijun/net_sla_status.kv" "$_cb_raw"; then
        _cb_ok=1
        _cb_src="net_sla_status_kv"
    elif read_data_file_safe "${SYSROOT}/data/vendor/dijun/net_sla_status.txt" "$_cb_raw"; then
        _cb_ok=1
        _cb_src="net_sla_status_txt"
    else
        : > "$_cb_raw"
        _cb_src="missing"
    fi

    _cb_sla_mod=0
    _cb_minet_mod=0
    _cb_icmp_mod=0
    _cb_miwill_mod=0
    _cb_mods_seen=0
    if [ -f "${SYSROOT}/proc/modules" ] && [ -r "${SYSROOT}/proc/modules" ]; then
        _cb_mods_seen=1
        while IFS= read -r _cb_ml || [ -n "$_cb_ml" ]; do
            _cb_mname="${_cb_ml%% *}"
            case "$_cb_mname" in
                sla|slm|mi_sla) _cb_sla_mod=1 ;;
                minet) _cb_minet_mod=1 ;;
                miicmpfilter) _cb_icmp_mod=1 ;;
                miwill|miwillp) _cb_miwill_mod=1 ;;
            esac
        done < "${SYSROOT}/proc/modules"
    fi

    {
        printf 'b9_present=%s\n' "$_cb_ok"
        printf 'b9_source=%s\n' "$_cb_src"
        printf 'proc_modules_seen=%s\n' "$_cb_mods_seen"
        printf 'kmod_sla_loaded=%s\n' "$_cb_sla_mod"
        printf 'kmod_minet_loaded=%s\n' "$_cb_minet_mod"
        printf 'kmod_miicmpfilter_loaded=%s\n' "$_cb_icmp_mod"
        printf 'kmod_miwill_loaded=%s\n' "$_cb_miwill_mod"
    } > "$_cb_meta"
}

capture_snapshot() {
    _sn_stage="$1"
    _sn_dir="${TARGET_DIR}/${_sn_stage}"
    mkdir -p "$_sn_dir"

    _sn_epoch=$(read_epoch_sec)
    _sn_up=$(read_uptime_sec)
    _sn_aw_pair=$(read_awake_sec)
    _sn_awake="${_sn_aw_pair%%$TAB_CHAR*}"
    _sn_awake_src="${_sn_aw_pair#*$TAB_CHAR}"

    _sn_bootid_ok=0
    _sn_bootid=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/kernel/random/boot_id"); then
        _sn_v=$(trim_ws "$_sn_v")
        if [ -n "$_sn_v" ]; then
            _sn_bootid="$_sn_v"
            _sn_bootid_ok=1
        fi
    fi

    _sn_memsleep_ok=0
    _sn_memsleep=""
    if _sn_ms=$(read_line_opt "${SYSROOT}/sys/power/mem_sleep"); then
        _sn_memsleep="$_sn_ms"
        _sn_memsleep_ok=1
    fi

    _sn_cap_ok=0; _sn_cap=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/power_supply/battery/capacity"); then
        _sn_cap=$(trim_ws "$_sn_v"); _sn_cap_ok=1
    fi
    _sn_cc_ok=0; _sn_cc=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/power_supply/battery/charge_counter"); then
        _sn_cc=$(trim_ws "$_sn_v"); _sn_cc_ok=1
    fi
    _sn_bstat_ok=0; _sn_bstat=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/power_supply/battery/status"); then
        _sn_bstat=$(trim_ws "$_sn_v"); _sn_bstat_ok=1
    fi
    _sn_usb_ok=0; _sn_usb=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/power_supply/usb/online"); then
        _sn_usb=$(trim_ws "$_sn_v"); _sn_usb_ok=1
    fi
    _sn_wls_ok=0; _sn_wls=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/power_supply/wireless/online"); then
        _sn_wls=$(trim_ws "$_sn_v"); _sn_wls_ok=1
    fi

    # Wave P2 VM watermarks and kernel taint
    _sn_vm_min_ok=0; _sn_vm_min=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/vm/min_free_kbytes"); then
        _sn_vm_min=$(trim_ws "$_sn_v"); _sn_vm_min_ok=1
    fi
    _sn_vm_extra_ok=0; _sn_vm_extra=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/vm/extra_free_kbytes"); then
        _sn_vm_extra=$(trim_ws "$_sn_v"); _sn_vm_extra_ok=1
    fi
    _sn_vm_scale_ok=0; _sn_vm_scale=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/vm/watermark_scale_factor"); then
        _sn_vm_scale=$(trim_ws "$_sn_v"); _sn_vm_scale_ok=1
    fi
    _sn_vm_boost_ok=0; _sn_vm_boost=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/vm/watermark_boost_factor"); then
        _sn_vm_boost=$(trim_ws "$_sn_v"); _sn_vm_boost_ok=1
    fi
    _sn_taint_ok=0; _sn_taint=""
    if _sn_v=$(read_line_opt "${SYSROOT}/proc/sys/kernel/tainted"); then
        _sn_taint=$(trim_ws "$_sn_v"); _sn_taint_ok=1
    fi

    # Wave P1 RTC wakeup nodes
    _sn_rtc_dw_ok=0; _sn_rtc_dw=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup"); then
        _sn_rtc_dw=$(trim_ws "$_sn_v"); _sn_rtc_dw_ok=1
    fi
    _sn_rtc_cls_ok=0; _sn_rtc_cls=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/class/rtc/rtc0/device/power/wakeup"); then
        _sn_rtc_cls=$(trim_ws "$_sn_v"); _sn_rtc_cls_ok=1
    fi
    _sn_rtc_pmic_ok=0; _sn_rtc_pmic=""
    if _sn_v=$(read_line_opt "${SYSROOT}/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup"); then
        _sn_rtc_pmic=$(trim_ws "$_sn_v"); _sn_rtc_pmic_ok=1
    fi

    {
        printf 'stage=%s\n' "$_sn_stage"
        printf 'boot_id_present=%s\n' "$_sn_bootid_ok"
        printf 'boot_id=%s\n' "$_sn_bootid"
        printf 'epoch_sec=%s\n' "$_sn_epoch"
        printf 'uptime_sec=%s\n' "$_sn_up"
        printf 'awake_sec=%s\n' "$_sn_awake"
        printf 'awake_src=%s\n' "$_sn_awake_src"
        printf 'mem_sleep_present=%s\n' "$_sn_memsleep_ok"
        printf 'mem_sleep=%s\n' "$_sn_memsleep"
        printf 'batt_capacity_present=%s\n' "$_sn_cap_ok"
        printf 'batt_capacity=%s\n' "$_sn_cap"
        printf 'batt_charge_counter_present=%s\n' "$_sn_cc_ok"
        printf 'batt_charge_counter_uah=%s\n' "$_sn_cc"
        printf 'batt_status_present=%s\n' "$_sn_bstat_ok"
        printf 'batt_status=%s\n' "$_sn_bstat"
        printf 'usb_online_present=%s\n' "$_sn_usb_ok"
        printf 'usb_online=%s\n' "$_sn_usb"
        printf 'wls_online_present=%s\n' "$_sn_wls_ok"
        printf 'wls_online=%s\n' "$_sn_wls"
        printf 'vm_min_free_kbytes_present=%s\n' "$_sn_vm_min_ok"
        printf 'vm_min_free_kbytes=%s\n' "$_sn_vm_min"
        printf 'vm_extra_free_kbytes_present=%s\n' "$_sn_vm_extra_ok"
        printf 'vm_extra_free_kbytes=%s\n' "$_sn_vm_extra"
        printf 'vm_watermark_scale_factor_present=%s\n' "$_sn_vm_scale_ok"
        printf 'vm_watermark_scale_factor=%s\n' "$_sn_vm_scale"
        printf 'vm_watermark_boost_factor_present=%s\n' "$_sn_vm_boost_ok"
        printf 'vm_watermark_boost_factor=%s\n' "$_sn_vm_boost"
        printf 'kernel_tainted_present=%s\n' "$_sn_taint_ok"
        printf 'kernel_tainted=%s\n' "$_sn_taint"
        printf 'rtc_dw_wakeup_present=%s\n' "$_sn_rtc_dw_ok"
        printf 'rtc_dw_wakeup=%s\n' "$_sn_rtc_dw"
        printf 'rtc_cls_wakeup_present=%s\n' "$_sn_rtc_cls_ok"
        printf 'rtc_cls_wakeup=%s\n' "$_sn_rtc_cls"
        printf 'rtc_pmic_wakeup_present=%s\n' "$_sn_rtc_pmic_ok"
        printf 'rtc_pmic_wakeup=%s\n' "$_sn_rtc_pmic"
    } > "${_sn_dir}/meta.kv"

    capture_suspend_stats "${_sn_dir}/suspend_stats.raw" "${_sn_dir}/suspend_stats.kv"

    if read_data_file_safe "${SYSROOT}/data/vendor/dijun/rtc0_s2idle.status" "${_sn_dir}/rtc0_s2idle.raw"; then
        printf '1\n' > "${_sn_dir}/rtc0_s2idle.ok"
    else
        : > "${_sn_dir}/rtc0_s2idle.raw"
        printf '0\n' > "${_sn_dir}/rtc0_s2idle.ok"
    fi

    if read_data_file_safe "${SYSROOT}/data/vendor/dijun/power_off_alarm.state" "${_sn_dir}/power_off_alarm.raw"; then
        printf '1\n' > "${_sn_dir}/power_off_alarm.ok"
    else
        : > "${_sn_dir}/power_off_alarm.raw"
        printf '0\n' > "${_sn_dir}/power_off_alarm.ok"
    fi

    capture_dmesg "${_sn_dir}/dmesg.raw" "${_sn_dir}/dmesg.meta"
    capture_b9_status "${_sn_dir}/b9_status.raw" "${_sn_dir}/b9_status.meta"

    if [ -f "${SYSROOT}/sys/kernel/debug/wakeup_sources" ] && [ -r "${SYSROOT}/sys/kernel/debug/wakeup_sources" ]; then
        cat "${SYSROOT}/sys/kernel/debug/wakeup_sources" > "${_sn_dir}/wakeup_sources.raw"
        printf '1\n' > "${_sn_dir}/wakeup_sources.ok"
    else
        : > "${_sn_dir}/wakeup_sources.raw"
        printf '0\n' > "${_sn_dir}/wakeup_sources.ok"
    fi

    if [ -f "${SYSROOT}/proc/interrupts" ] && [ -r "${SYSROOT}/proc/interrupts" ]; then
        cat "${SYSROOT}/proc/interrupts" > "${_sn_dir}/interrupts.raw"
        printf '1\n' > "${_sn_dir}/interrupts.ok"
    else
        : > "${_sn_dir}/interrupts.raw"
        printf '0\n' > "${_sn_dir}/interrupts.ok"
    fi

    printf 'DEEP_SLEEP_SNAPSHOT_OK stage=%s dir=%s epoch=%s\n' "$_sn_stage" "$_sn_dir" "$_sn_epoch"
}

# Strictly parse untrusted k=v file (handles both multi-line k=v and single-line
# space-separated k=v emitted by dijun_net_slactl status).
# Outputs normalized lines "key=val" ONLY for safe keys matching [a-zA-Z0-9_].
normalize_kv_tokens() {
    _nk_in="$1"
    _nk_out="$2"
    : > "$_nk_out"
    [ -f "$_nk_in" ] && [ -r "$_nk_in" ] || return 0
    while IFS= read -r _nk_line || [ -n "$_nk_line" ]; do
        _nk_line="${_nk_line%$CR_CHAR}"
        _nk_trim=$(trim_ws "$_nk_line")
        [ -n "$_nk_trim" ] || continue
        case "$_nk_trim" in
            '#'*) continue ;;
        esac
        # If line contains spaces and multiple '=', split on spaces (slactl single-line format).
        # Otherwise treat whole line as single k=v entry so arbitrary values never execute.
        case "$_nk_trim" in
            *=*" "*=*)
                for _nk_tok in $_nk_trim; do
                    case "$_nk_tok" in
                        *=*)
                            _nk_k="${_nk_tok%%=*}"
                            _nk_v="${_nk_tok#*=}"
                            case "$_nk_k" in
                                ''|*[!a-zA-Z0-9_]*) continue ;;
                            esac
                            printf '%s=%s\n' "$_nk_k" "$_nk_v" >> "$_nk_out"
                            ;;
                    esac
                done
                ;;
            *=*)
                _nk_k=$(trim_ws "${_nk_trim%%=*}")
                _nk_v=$(trim_ws "${_nk_trim#*=}")
                case "$_nk_k" in
                    ''|*[!a-zA-Z0-9_]*) continue ;;
                esac
                printf '%s=%s\n' "$_nk_k" "$_nk_v" >> "$_nk_out"
                ;;
        esac
    done < "$_nk_in"
}

# Normalize /sys/kernel/debug/wakeup_sources -> "<name>\t<active_time_ms>\t<wakeup_count>"
parse_wakeup_sources() {
    _pw_in="$1"
    _pw_out="$2"
    : > "$_pw_out"
    [ -f "$_pw_in" ] && [ -r "$_pw_in" ] || return 0
    _pw_hdr=1
    while IFS= read -r _pw_line || [ -n "$_pw_line" ]; do
        _pw_line="${_pw_line%$CR_CHAR}"
        if [ "$_pw_hdr" -eq 1 ]; then
            _pw_hdr=0
            continue
        fi
        _pw_old_ifs="$IFS"
        IFS="$TAB_CHAR"
        set -- $_pw_line
        IFS="$_pw_old_ifs"
        if [ "$#" -ge 7 ]; then
            _pw_name="$1"
            _pw_wcnt="$4"
            _pw_total="$7"
        else
            set -- $_pw_line
            [ "$#" -ge 7 ] || continue
            _pw_name="$1"
            _pw_wcnt="$4"
            _pw_total="$7"
        fi
        _pw_name=$(trim_ws "$_pw_name")
        _pw_total=$(trim_ws "$_pw_total")
        _pw_wcnt=$(trim_ws "$_pw_wcnt")
        _pw_tn=$(norm_uint "$_pw_total") || continue
        _pw_wn=$(norm_uint "$_pw_wcnt") || _pw_wn=0
        printf '%s%s%s%s%s\n' "$_pw_name" "$TAB_CHAR" "$_pw_tn" "$TAB_CHAR" "$_pw_wn" >> "$_pw_out"
    done < "$_pw_in"
}

lookup_ws_field() {
    _lw_file="$1"
    _lw_name="$2"
    _lw_col="$3"
    if [ -f "$_lw_file" ] && [ -r "$_lw_file" ]; then
        while IFS="$TAB_CHAR" read -r _lw_n _lw_t _lw_w || [ -n "$_lw_n" ]; do
            if [ "$_lw_n" = "$_lw_name" ]; then
                if [ "$_lw_col" = "2" ]; then
                    printf '%s' "$_lw_t"
                else
                    printf '%s' "$_lw_w"
                fi
                return 0
            fi
        done < "$_lw_file"
    fi
    printf '0'
}

parse_interrupts() {
    _pi_in="$1"
    _pi_out="$2"
    : > "$_pi_out"
    [ -f "$_pi_in" ] && [ -r "$_pi_in" ] || return 0
    _pi_ncpu=0
    while IFS= read -r _pi_line || [ -n "$_pi_line" ]; do
        _pi_line="${_pi_line%$CR_CHAR}"
        set -- $_pi_line
        [ "$#" -ge 2 ] || continue
        if [ "$_pi_ncpu" -eq 0 ]; then
            case "$1" in
                CPU*)
                    _pi_ncpu="$#"
                    continue
                    ;;
            esac
        fi
        case "$1" in
            *:)
                _pi_irq="${1%:}"
                shift 1
                _pi_sum=0
                _pi_seen=0
                while [ "$#" -gt 0 ] && [ "$_pi_seen" -lt "$_pi_ncpu" ]; do
                    if _pi_vn=$(norm_uint "$1"); then
                        _pi_sum=$((_pi_sum + _pi_vn))
                        _pi_seen=$((_pi_seen + 1))
                        shift 1
                    else
                        break
                    fi
                done
                [ "$_pi_seen" -gt 0 ] || continue
                _pi_desc="$*"
                [ -n "$_pi_desc" ] || _pi_desc="irq_${_pi_irq}"
                printf '%s%s%s%s%s\n' "$_pi_irq" "$TAB_CHAR" "$_pi_sum" "$TAB_CHAR" "$_pi_desc" >> "$_pi_out"
                ;;
        esac
    done < "$_pi_in"
}

lookup_irq_total() {
    _li_file="$1"
    _li_irq="$2"
    if [ -f "$_li_file" ] && [ -r "$_li_file" ]; then
        while IFS="$TAB_CHAR" read -r _li_id _li_cnt _li_d || [ -n "$_li_id" ]; do
            if [ "$_li_id" = "$_li_irq" ]; then
                printf '%s' "$_li_cnt"
                return 0
            fi
        done < "$_li_file"
    fi
    printf '0'
}

# Detect whether a line is a real kernel BUG (avoiding DEBUG: false positives).
is_kernel_bug_line() {
    _kb_ln="$1"
    case "$_kb_ln" in
        *"kernel BUG at"*|*"BUG: failure"*|*"BUG: KASAN"*|*"BUG: unable to handle"*|*"BUG: sleeping function"*|*"BUG: scheduling while atomic"*|*"BUG: soft lockup"*|*"BUG: spinlock"*|*"BUG: Bad page"*|*"BUG: corrupted"*|*"BUG: workqueue"*|*"BUG: Dentry"*|*"BUG: kernel NULL"*|*"BUG: stack guard"*)
            return 0
            ;;
        *"BUG: "*)
            case "$_kb_ln" in
                *"DEBUG: "*)
                    # Check if a standalone BUG: exists outside DEBUG:
                    _kb_stripped="$_kb_ln"
                    case "$_kb_stripped" in
                        *"[ "*" ] BUG: "*|*"<"*">"*"BUG: "*|"BUG: "*) return 0 ;;
                        *) return 1 ;;
                    esac
                    ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

# Detect RTC wake storm log entries (excludes one-shot rtc0-setup/s2idle init messages
# and XR_PMICRTC probe lines; covers XR_PMICRTC:, rtc-pmic, alarmtimer real driver prefixes).
is_rtc_wake_line() {
    _rw_ln="$1"
    case "$_rw_ln" in
        *"rtc0-setup"*|*"rtc0_s2idle"*) return 1 ;;
        *"XR_PMICRTC:"*"probe"*|*"rtc-pmic"*"probe"*) return 1 ;;
    esac
    case "$_rw_ln" in
        *"XR_PMICRTC:"*|*"rtc-pmic"*|*"alarmtimer"*|*"spmi_pmic_rtc"*"wake"*|*"spmi_pmic_rtc"*"alarm"*|*"dw_apb_rtc"*"wake"*|*"dw_apb_rtc"*"alarm"*|*"rtc0"*"alarm"*|*"rtc0"*"wake"*|*"PMIC_RTC"*"alarm"*|*"RTC_WKALM"*|*"poweroffalarm"*"irq"*|*"rtc_alarm"*"irq"*)
            return 0
            ;;
        *) return 1 ;;
    esac
}

# Slice post dmesg delta with strict byte-for-byte prefix verification (zero anchor-skip
# bugs, single block output redirection). If pre is empty, post is shorter, or ANY prefix
# line diverges (ring wrap, reboot, duplicate anchor), fall back to scanning FULL post.
build_dmesg_delta() {
    _bd_pre="$1"
    _bd_post="$2"
    _bd_out="$3"
    _bd_pre_lines="$4"
    _bd_pre_last="$5"
    : > "$_bd_out"
    DMESG_WRAPPED=0
    DMESG_DELTA_LINES=0

    if [ "$_bd_pre_lines" -eq 0 ] || [ -z "$_bd_pre_last" ] || [ ! -f "$_bd_pre" ]; then
        [ "$_bd_pre_lines" -gt 0 ] && DMESG_WRAPPED=1
        {
            while IFS= read -r _bd_l || [ -n "$_bd_l" ]; do
                _bd_l="${_bd_l%$CR_CHAR}"
                printf '%s\n' "$_bd_l"
                DMESG_DELTA_LINES=$((DMESG_DELTA_LINES + 1))
            done < "$_bd_post"
        } > "$_bd_out"
        # Count reliably outside subshell (redirection runs in current shell in POSIX sh,
        # but avoid any shell quirk by computing post line count if needed).
        DMESG_DELTA_LINES=0
        while IFS= read -r _bd_cnt_l || [ -n "$_bd_cnt_l" ]; do
            DMESG_DELTA_LINES=$((DMESG_DELTA_LINES + 1))
        done < "$_bd_out"
        return 0
    fi

    # Verify EVERY line in pre strictly matches the corresponding prefix line in post.
    _bd_prefix_ok=1
    _bd_matched=0
    exec 3< "$_bd_pre"
    exec 4< "$_bd_post"
    while IFS= read -r _bd_p || [ -n "$_bd_p" ]; do
        _bd_p="${_bd_p%$CR_CHAR}"
        if IFS= read -r _bd_q <&4 || [ -n "$_bd_q" ]; then
            _bd_q="${_bd_q%$CR_CHAR}"
            if [ "$_bd_p" != "$_bd_q" ]; then
                _bd_prefix_ok=0
                break
            fi
            _bd_matched=$((_bd_matched + 1))
        else
            _bd_prefix_ok=0
            break
        fi
    done <&3
    if [ "$_bd_prefix_ok" -eq 1 ] && [ "$_bd_matched" -eq "$_bd_pre_lines" ]; then
        {
            while IFS= read -r _bd_rest <&4 || [ -n "$_bd_rest" ]; do
                _bd_rest="${_bd_rest%$CR_CHAR}"
                printf '%s\n' "$_bd_rest"
            done
        } > "$_bd_out"
    else
        DMESG_WRAPPED=1
        cat "$_bd_post" > "$_bd_out"
    fi
    exec 3<&-
    exec 4<&-

    DMESG_DELTA_LINES=0
    while IFS= read -r _bd_cnt_l || [ -n "$_bd_cnt_l" ]; do
        DMESG_DELTA_LINES=$((DMESG_DELTA_LINES + 1))
    done < "$_bd_out"
}

check_vm_triplet() {
    _cv_stage="$1"
    _cv_meta="$2"
    _cv_ok=1
    for _cv_spec in \
        "vm_min_free_kbytes:$REQ_MIN_FREE_KB" \
        "vm_extra_free_kbytes:$REQ_EXTRA_FREE_KB" \
        "vm_watermark_scale_factor:$REQ_WM_SCALE" \
        "vm_watermark_boost_factor:$REQ_WM_BOOST"; do
        _cv_key="${_cv_spec%%:*}"
        _cv_exp="${_cv_spec#*:}"
        _cv_pres=$(get_kv "$_cv_meta" "${_cv_key}_present" "0")
        _cv_raw=$(get_kv "$_cv_meta" "$_cv_key" "")
        if [ "$_cv_pres" != "1" ]; then
            add_fail "vm_${_cv_stage}_missing:${_cv_key}"
            _cv_ok=0
            continue
        fi
        if _cv_val=$(norm_uint "$_cv_raw"); then
            if [ "$_cv_val" -ne "$_cv_exp" ]; then
                add_fail "vm_${_cv_stage}_mismatch:${_cv_key}=${_cv_val}!=${_cv_exp}"
                _cv_ok=0
            fi
        else
            add_fail "vm_${_cv_stage}_invalid:${_cv_key}"
            _cv_ok=0
        fi
    done
    return $((1 - _cv_ok))
}

evaluate_snapshots() {
    _pre="${TARGET_DIR}/pre"
    _post="${TARGET_DIR}/post"
    if [ ! -f "${_pre}/meta.kv" ] || [ ! -f "${_post}/meta.kv" ]; then
        printf 'ERR: missing pre/post meta.kv under %s\n' "$TARGET_DIR" >&2
        exit 2
    fi

    _eval_dir="${TARGET_DIR}/eval_tmp"
    mkdir -p "$_eval_dir"
    FAIL_COUNT=0
    FAIL_REASONS=""
    WARN_COUNT=0
    WARN_LIST=""

    # 1. Boot continuity, window duration & unplugged verification
    _bid0_p=$(get_kv "${_pre}/meta.kv" "boot_id_present" "0")
    _bid1_p=$(get_kv "${_post}/meta.kv" "boot_id_present" "0")
    _bid0=$(get_kv "${_pre}/meta.kv" "boot_id" "")
    _bid1=$(get_kv "${_post}/meta.kv" "boot_id" "")
    _boot_id_match=0
    if [ "$_bid0_p" != "1" ] || [ "$_bid1_p" != "1" ] || [ -z "$_bid0" ] || [ -z "$_bid1" ]; then
        add_fail "boot_id_missing"
    elif [ "$_bid0" != "$_bid1" ]; then
        add_fail "boot_id_changed_reboot_detected"
    else
        _boot_id_match=1
    fi

    _e0_raw=$(get_kv "${_pre}/meta.kv" "epoch_sec" "")
    _e1_raw=$(get_kv "${_post}/meta.kv" "epoch_sec" "")
    _e0_ok=0; _e1_ok=0
    _e0="0"; _e1="0"
    if _e0=$(norm_uint "$_e0_raw"); then _e0_ok=1; else _e0="0"; add_fail "epoch_pre_invalid"; fi
    if _e1=$(norm_uint "$_e1_raw"); then _e1_ok=1; else _e1="0"; add_fail "epoch_post_invalid"; fi
    _wall_dt_str="0"
    _wall_dt=0
    _wall_dt_i31=1
    if [ "$_e0_ok" -eq 1 ] && [ "$_e1_ok" -eq 1 ] && uint_gt_str "$_e0" "0" && uint_ge_str "$_e1" "$_e0"; then
        _wall_dt_str=$(uint_sub_str "$_e1" "$_e0")
        if is_i31_uint "$_wall_dt_str"; then
            _wall_dt="$_wall_dt_str"
        else
            _wall_dt_i31=0
            _wall_dt=2147483647
        fi
    else
        add_fail "epoch_invalid_or_rollback"
    fi

    _window_mode="SHORT_PREFLIGHT"
    if [ "$MIN_DURATION_S" -ge 28800 ] && uint_ge_str "$_wall_dt_str" "28800"; then
        _window_mode="FULL_8H"
    fi
    _duration_ok=1
    if ! uint_ge_str "$_wall_dt_str" "$MIN_DURATION_S"; then
        _duration_ok=0
        add_fail "duration_below_min:${_wall_dt_str}<${MIN_DURATION_S}"
    fi

    _unplugged_ok=1
    _usb0_p=$(get_kv "${_pre}/meta.kv" "usb_online_present" "0")
    _usb1_p=$(get_kv "${_post}/meta.kv" "usb_online_present" "0")
    _wls0_p=$(get_kv "${_pre}/meta.kv" "wls_online_present" "0")
    _wls1_p=$(get_kv "${_post}/meta.kv" "wls_online_present" "0")
    _usb0=$(get_kv "${_pre}/meta.kv" "usb_online" "")
    _usb1=$(get_kv "${_post}/meta.kv" "usb_online" "")
    _wls0=$(get_kv "${_pre}/meta.kv" "wls_online" "")
    _wls1=$(get_kv "${_post}/meta.kv" "wls_online" "")
    _bs0_p=$(get_kv "${_pre}/meta.kv" "batt_status_present" "0")
    _bs1_p=$(get_kv "${_post}/meta.kv" "batt_status_present" "0")
    _bs0=$(get_kv "${_pre}/meta.kv" "batt_status" "")
    _bs1=$(get_kv "${_post}/meta.kv" "batt_status" "")

    if [ "$_usb0_p" != "1" ] || [ "$_usb1_p" != "1" ]; then
        _unplugged_ok=0; add_fail "usb_online_missing"
    elif [ "$_usb0" != "0" ] || [ "$_usb1" != "0" ]; then
        _unplugged_ok=0; add_fail "usb_charging_detected"
    fi
    if [ "$_wls0_p" != "1" ] || [ "$_wls1_p" != "1" ]; then
        _unplugged_ok=0; add_fail "wls_online_missing"
    elif [ "$_wls0" != "0" ] || [ "$_wls1" != "0" ]; then
        _unplugged_ok=0; add_fail "wls_charging_detected"
    fi
    if [ "$_bs0_p" != "1" ] || [ "$_bs1_p" != "1" ]; then
        _unplugged_ok=0; add_fail "batt_status_missing"
    else
        case "$_bs0" in
            Charging|Full) _unplugged_ok=0; add_fail "batt_status_pre_charging:${_bs0}" ;;
            Discharging|"Not charging") ;;
            *) _unplugged_ok=0; add_fail "batt_status_pre_invalid:${_bs0}" ;;
        esac
        case "$_bs1" in
            Charging|Full) _unplugged_ok=0; add_fail "batt_status_post_charging:${_bs1}" ;;
            Discharging|"Not charging") ;;
            *) _unplugged_ok=0; add_fail "batt_status_post_invalid:${_bs1}" ;;
        esac
    fi

    # 2. Power drain & charge_counter sanity
    _power_ok=1
    _cap0_p=$(get_kv "${_pre}/meta.kv" "batt_capacity_present" "0")
    _cap1_p=$(get_kv "${_post}/meta.kv" "batt_capacity_present" "0")
    _cap0_raw=$(get_kv "${_pre}/meta.kv" "batt_capacity" "")
    _cap1_raw=$(get_kv "${_post}/meta.kv" "batt_capacity" "")
    _cap0=-1; _cap1=-1
    _delta_pct=0
    _milli_pct_h=0
    if [ "$_cap0_p" != "1" ] || [ "$_cap1_p" != "1" ]; then
        _power_ok=0; add_fail "batt_capacity_missing"
    else
        if _c0n=$(norm_uint "$_cap0_raw") && _c1n=$(norm_uint "$_cap1_raw") && [ "$_c0n" -le 100 ] && [ "$_c1n" -le 100 ]; then
            _cap0="$_c0n"; _cap1="$_c1n"
            if [ "$_cap1" -gt "$_cap0" ]; then
                _unplugged_ok=0
                _power_ok=0
                add_fail "batt_capacity_increased_charging_suspected:${_cap0}->${_cap1}"
            else
                _delta_pct=$((_cap0 - _cap1))
                if [ "$_wall_dt_i31" -eq 0 ]; then
                    _milli_pct_h=0
                elif [ "$_wall_dt" -gt 0 ]; then
                    _milli_pct_h=$((_delta_pct * 3600000 / _wall_dt))
                    if [ "$_milli_pct_h" -gt "$MAX_PCT_PER_HOUR_MILLI" ]; then
                        _power_ok=0
                        add_fail "drain_pct_per_hour_exceeded:${_milli_pct_h}>${MAX_PCT_PER_HOUR_MILLI}_milli"
                    fi
                fi
            fi
        else
            _power_ok=0; add_fail "batt_capacity_invalid"
        fi
    fi

    _cc0_p=$(get_kv "${_pre}/meta.kv" "batt_charge_counter_present" "0")
    _cc1_p=$(get_kv "${_post}/meta.kv" "batt_charge_counter_present" "0")
    _cc0_raw=$(get_kv "${_pre}/meta.kv" "batt_charge_counter_uah" "")
    _cc1_raw=$(get_kv "${_post}/meta.kv" "batt_charge_counter_uah" "")
    _cc_delta_uah=-1
    _avg_ma=-1
    if [ "$_cc0_p" = "1" ] && [ "$_cc1_p" = "1" ]; then
        if _cc0=$(norm_uint "$_cc0_raw") && _cc1=$(norm_uint "$_cc1_raw"); then
            if uint_gt_str "$_cc1" "$_cc0"; then
                _unplugged_ok=0
                _power_ok=0
                add_fail "charge_counter_increased_charging_suspected:${_cc0}->${_cc1}"
            else
                _cc_delta_str=$(uint_sub_str "$_cc0" "$_cc1")
                _cc_delta_uah="$_cc_delta_str"
                # 32-bit mksh safe avg_mA: convert uAh -> mAh_q/mAh_r before *3600 so
                # intermediate numerator stays <= 360,003,596 << 2,147,483,647.
                if [ "$_wall_dt_i31" -eq 0 ]; then
                    _avg_ma=0
                elif [ "$_wall_dt" -gt 0 ] && uint_le_str "$_cc_delta_str" "100000000"; then
                    _cc_d="$_cc_delta_str"
                    _cc_mah_q=$((_cc_d / 1000))
                    _cc_mah_r=$((_cc_d % 1000))
                    _mah_sec=$((_cc_mah_q * 3600 + (_cc_mah_r * 3600) / 1000))
                    _avg_ma=$((_mah_sec / _wall_dt))
                fi
            fi
        else
            _unplugged_ok=0
            _power_ok=0
            add_fail "charge_counter_invalid"
        fi
    elif [ "$_power_ok" -eq 1 ] && [ "$_wall_dt" -gt 0 ] && [ "$_wall_dt_i31" -eq 1 ]; then
        _avg_ma=$((_delta_pct * BATT_DESIGN_MAH * 36 / _wall_dt))
    fi

    # 3. Suspend stats & deep-sleep residency (strictly mem [deep] only; AGENTS.md #8)
    _suspend_ok=1
    _clock_cont_ok=1
    if [ "$_boot_id_match" -ne 1 ]; then
        _suspend_ok=0
        _clock_cont_ok=0
    fi
    _ms_p=$(get_kv "${_post}/meta.kv" "mem_sleep_present" "0")
    _ms1=$(get_kv "${_post}/meta.kv" "mem_sleep" "unknown")
    _sleep_mode="unknown"
    if [ "$_ms_p" != "1" ]; then
        _suspend_ok=0; add_fail "mem_sleep_missing"
    else
        case "$_ms1" in
            *"[deep]"*) _sleep_mode="deep" ;;
            *"[s2idle]"*)
                _sleep_mode="s2idle"
                _suspend_ok=0
                add_fail "mem_sleep_s2idle_forbidden_must_be_deep"
                ;;
            *"[freeze]"*)
                _sleep_mode="freeze"
                _suspend_ok=0
                add_fail "mem_sleep_freeze_forbidden_must_be_deep"
                ;;
            *) _suspend_ok=0; add_fail "mem_sleep_invalid_mode:${_ms1}" ;;
        esac
    fi

    _u0_raw=$(get_kv "${_pre}/meta.kv" "uptime_sec" "")
    _u1_raw=$(get_kv "${_post}/meta.kv" "uptime_sec" "")
    if _u0=$(norm_uint "$_u0_raw") && _u1=$(norm_uint "$_u1_raw"); then
        if uint_gt_str "$_u0" "$_u1"; then
            _suspend_ok=0
            _clock_cont_ok=0
            add_fail "uptime_rollback_reboot_detected:${_u0}->${_u1}"
        fi
    else
        _suspend_ok=0
        _clock_cont_ok=0
        add_fail "uptime_sec_invalid"
    fi

    _aw0_raw=$(get_kv "${_pre}/meta.kv" "awake_sec" "")
    _aw1_raw=$(get_kv "${_post}/meta.kv" "awake_sec" "")
    _aw_src0=$(get_kv "${_pre}/meta.kv" "awake_src" "uptime_boottime_fallback")
    _aw_src1=$(get_kv "${_post}/meta.kv" "awake_src" "uptime_boottime_fallback")
    _awake_dt_str="0"
    _awake_dt=0
    _sleep_sec_str="0"
    _sleep_sec=0
    _residency_x10=0
    _awake_src="$_aw_src1"
    if _aw0=$(norm_uint "$_aw0_raw") && _aw1=$(norm_uint "$_aw1_raw"); then
        if [ "$_aw_src0" != "$_aw_src1" ]; then
            _suspend_ok=0
            _clock_cont_ok=0
            add_fail "awake_src_mismatch:${_aw_src0}->${_aw_src1}"
        elif uint_gt_str "$_aw0" "$_aw1"; then
            _suspend_ok=0
            _clock_cont_ok=0
            add_fail "awake_sec_rollback_reboot_detected:${_aw0}->${_aw1}"
        else
            _awake_dt_str=$(uint_sub_str "$_aw1" "$_aw0")
            if is_i31_uint "$_awake_dt_str"; then
                _awake_dt="$_awake_dt_str"
            else
                _awake_dt=2147483647
            fi
        fi
    else
        _suspend_ok=0
        _clock_cont_ok=0
        add_fail "awake_sec_invalid"
    fi
    if [ "$_clock_cont_ok" -eq 1 ] && uint_gt_str "$_wall_dt_str" "$_awake_dt_str"; then
        _sleep_sec_str=$(uint_sub_str "$_wall_dt_str" "$_awake_dt_str")
        if is_i31_uint "$_sleep_sec_str"; then
            _sleep_sec="$_sleep_sec_str"
        else
            _sleep_sec=2147483647
        fi
    elif [ "$_clock_cont_ok" -eq 1 ] && uint_gt_str "$_awake_dt_str" "$_wall_dt_str"; then
        _sleep_sec_str="0"
        _sleep_sec=0
    fi
    if [ "$_wall_dt_i31" -eq 1 ] && [ "$_wall_dt" -gt 0 ] && [ "$_clock_cont_ok" -eq 1 ]; then
        _residency_x10=$(ratio_x1000_i31 "$_sleep_sec" "$_wall_dt")
    fi
    if [ "$_residency_x10" -lt "$MIN_RESIDENCY_X10" ]; then
        _suspend_ok=0
        add_fail "residency_below_min:${_residency_x10}<${MIN_RESIDENCY_X10}_x0.1pct"
    fi

    _ss0_p=$(get_kv "${_pre}/suspend_stats.kv" "present" "0")
    _ss1_p=$(get_kv "${_post}/suspend_stats.kv" "present" "0")
    _succ_dt=0; _fail_dt=0
    _ldev=$(get_kv "${_post}/suspend_stats.kv" "last_failed_dev" "none")
    _lerr=$(get_kv "${_post}/suspend_stats.kv" "last_failed_errno" "0")
    _lstep=$(get_kv "${_post}/suspend_stats.kv" "last_failed_step" "none")
    if [ "$_ss0_p" != "1" ] || [ "$_ss1_p" != "1" ]; then
        _suspend_ok=0; add_fail "suspend_stats_missing"
    else
        _s0_raw=$(get_kv "${_pre}/suspend_stats.kv" "success" "")
        _s1_raw=$(get_kv "${_post}/suspend_stats.kv" "success" "")
        _f0_raw=$(get_kv "${_pre}/suspend_stats.kv" "fail" "")
        _f1_raw=$(get_kv "${_post}/suspend_stats.kv" "fail" "")
        if _s0=$(norm_uint "$_s0_raw") && _s1=$(norm_uint "$_s1_raw") && _f0=$(norm_uint "$_f0_raw") && _f1=$(norm_uint "$_f1_raw"); then
            if [ "$_s1" -lt "$_s0" ] || [ "$_f1" -lt "$_f0" ]; then
                _suspend_ok=0; add_fail "suspend_stats_counter_rollback"
            else
                _succ_dt=$((_s1 - _s0))
                _fail_dt=$((_f1 - _f0))
                if [ "$_succ_dt" -lt "$MIN_SUCCESS_DELTA" ]; then
                    _suspend_ok=0; add_fail "suspend_success_delta_low:${_succ_dt}<${MIN_SUCCESS_DELTA}"
                fi
                if [ "$_fail_dt" -gt "$MAX_FAIL_DELTA" ]; then
                    _suspend_ok=0; add_fail "suspend_fail_delta_high:${_fail_dt}>${MAX_FAIL_DELTA}"
                fi
            fi
        else
            _suspend_ok=0; add_fail "suspend_stats_invalid_counters"
        fi
    fi

    # 4. dmesg delta & kernel health (Wave P2 + RTC wake storm + noise counters)
    _kernel_ok=1
    _d0_ok=$(get_kv "${_pre}/dmesg.meta" "dmesg_readable" "0")
    _d1_ok=$(get_kv "${_post}/dmesg.meta" "dmesg_readable" "0")
    _d0_lines=$(norm_uint "$(get_kv "${_pre}/dmesg.meta" "dmesg_line_count" "0")") || _d0_lines=0
    _d0_last=$(get_kv "${_pre}/dmesg.meta" "dmesg_anchor_last" "")
    _d_delta_file="${_eval_dir}/dmesg_delta.raw"
    _warn_alloc=0
    _page_alloc_fail=0
    _panic_cnt=0
    _oops_cnt=0
    _bug_cnt=0
    _kcfi_cnt=0
    _ubsan_cnt=0
    _mitee_ovf=0
    _buck_flt=0
    _rtc_wake_cnt=0
    DMESG_WRAPPED=0
    DMESG_DELTA_LINES=0

    if [ "$_d0_ok" != "1" ] || [ "$_d1_ok" != "1" ] || [ ! -f "${_post}/dmesg.raw" ]; then
        _kernel_ok=0; add_fail "dmesg_unreadable"
    else
        build_dmesg_delta "${_pre}/dmesg.raw" "${_post}/dmesg.raw" "$_d_delta_file" "$_d0_lines" "$_d0_last"
        [ "$DMESG_WRAPPED" -eq 1 ] && add_warn "dmesg_ring_wrapped_full_post_scanned"
        while IFS= read -r _dl || [ -n "$_dl" ]; do
            _dl="${_dl%$CR_CHAR}"
            case "$_dl" in
                *"warn_alloc:"*|*"warn_alloc_show_mem"*|*"warn_alloc "*) _warn_alloc=$((_warn_alloc + 1)) ;;
            esac
            case "$_dl" in
                *"page allocation failure"*) _page_alloc_fail=$((_page_alloc_fail + 1)) ;;
            esac
            case "$_dl" in
                *"Kernel panic"*|*"kernel panic"*) _panic_cnt=$((_panic_cnt + 1)) ;;
            esac
            case "$_dl" in
                *"Internal error: Oops"*|*"Oops - "*|*"Oops:"*) _oops_cnt=$((_oops_cnt + 1)) ;;
            esac
            if is_kernel_bug_line "$_dl"; then
                _bug_cnt=$((_bug_cnt + 1))
            fi
            case "$_dl" in
                *"CFI failure"*|*"kCFI"*|*"KCFI"*) _kcfi_cnt=$((_kcfi_cnt + 1)) ;;
            esac
            case "$_dl" in
                *"UBSAN:"*) _ubsan_cnt=$((_ubsan_cnt + 1)) ;;
            esac
            case "$_dl" in
                *"mitee"*"overflow"*|*"MITEE"*"overflow"*) _mitee_ovf=$((_mitee_ovf + 1)) ;;
            esac
            case "$_dl" in
                *"Buck FAULT : 0x10"*|*"Buck FAULT: 0x10"*|*"Buck FAULT :0x10"*) _buck_flt=$((_buck_flt + 1)) ;;
            esac
            if is_rtc_wake_line "$_dl"; then
                _rtc_wake_cnt=$((_rtc_wake_cnt + 1))
            fi
        done < "$_d_delta_file"

        [ "$_warn_alloc" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_warn_alloc:${_warn_alloc}"; }
        [ "$_page_alloc_fail" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_page_alloc_failure:${_page_alloc_fail}"; }
        [ "$_panic_cnt" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_panic:${_panic_cnt}"; }
        [ "$_oops_cnt" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_oops:${_oops_cnt}"; }
        [ "$_bug_cnt" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_bug:${_bug_cnt}"; }
        [ "$_kcfi_cnt" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_kcfi:${_kcfi_cnt}"; }
        [ "$_ubsan_cnt" -eq 0 ] || { _kernel_ok=0; add_fail "dmesg_ubsan:${_ubsan_cnt}"; }

        if [ "$MAX_MITEE_OVERFLOW" -ge 0 ] && [ "$_mitee_ovf" -gt "$MAX_MITEE_OVERFLOW" ]; then
            _kernel_ok=0; add_fail "dmesg_mitee_overflow_exceeded:${_mitee_ovf}>${MAX_MITEE_OVERFLOW}"
        elif [ "$_mitee_ovf" -gt 0 ]; then
            add_warn "dmesg_mitee_overflow_present:${_mitee_ovf}"
        fi
        if [ "$MAX_BUCK_FAULT" -ge 0 ] && [ "$_buck_flt" -gt "$MAX_BUCK_FAULT" ]; then
            _kernel_ok=0; add_fail "dmesg_buck_fault_0x10_exceeded:${_buck_flt}>${MAX_BUCK_FAULT}"
        elif [ "$_buck_flt" -gt 0 ]; then
            add_warn "dmesg_buck_fault_0x10_present:${_buck_flt}"
        fi
    fi

    # Kernel tainted [W] (bit 9 = 512)
    _t0_p=$(get_kv "${_pre}/meta.kv" "kernel_tainted_present" "0")
    _t1_p=$(get_kv "${_post}/meta.kv" "kernel_tainted_present" "0")
    _t0=0; _t1=0; _tw0=0; _tw1=0
    if [ "$_t0_p" != "1" ] || [ "$_t1_p" != "1" ]; then
        _kernel_ok=0; add_fail "kernel_tainted_missing"
    else
        _t0_raw=$(get_kv "${_pre}/meta.kv" "kernel_tainted" "")
        _t1_raw=$(get_kv "${_post}/meta.kv" "kernel_tainted" "")
        if _t0=$(norm_uint "$_t0_raw") && _t1=$(norm_uint "$_t1_raw"); then
            _tw0=$(( (_t0 / 512) % 2 ))
            _tw1=$(( (_t1 / 512) % 2 ))
            if [ "$_tw0" -ne 0 ] || [ "$_tw1" -ne 0 ]; then
                _kernel_ok=0; add_fail "kernel_taint_warn_bit9_set:pre=${_tw0},post=${_tw1}"
            fi
        else
            _kernel_ok=0; add_fail "kernel_tainted_invalid"
        fi
    fi

    # 5. Wave P2 VM watermarks (16 GiB: 32768/65536/60/0)
    _vm_ok=1
    check_vm_triplet "pre" "${_pre}/meta.kv" || _vm_ok=0
    check_vm_triplet "post" "${_post}/meta.kv" || _vm_ok=0
    _vm_min_post=$(get_kv "${_post}/meta.kv" "vm_min_free_kbytes" "")
    _vm_extra_post=$(get_kv "${_post}/meta.kv" "vm_extra_free_kbytes" "")
    _vm_scale_post=$(get_kv "${_post}/meta.kv" "vm_watermark_scale_factor" "")
    _vm_boost_post=$(get_kv "${_post}/meta.kv" "vm_watermark_boost_factor" "")

    # 6. Wave P1 rtc0_s2idle.status & power_off_alarm & RTC wake storm
    _rtc0_ok=1
    _rtc_status_ok=$(read_line_opt "${_post}/rtc0_s2idle.ok") || _rtc_status_ok="0"
    _rtc_kv="${_eval_dir}/rtc0_s2idle.kv"
    _rtc_wakeup_nodes=-1
    _rtc_hctosys=-1
    _rtc_wakealarm=-1
    _rtc_extra_daemon=-1
    _pmic_node_enabled=0
    _dw_node_enabled=0
    _cls_node_enabled=0

    if [ "$_rtc_status_ok" != "1" ]; then
        _rtc0_ok=0; add_fail "rtc0_s2idle_status_missing"
    else
        normalize_kv_tokens "${_post}/rtc0_s2idle.raw" "$_rtc_kv"
        if has_kv "$_rtc_kv" "rtc0_wakeup_nodes"; then
            _v=$(get_kv "$_rtc_kv" "rtc0_wakeup_nodes" "")
            if _vn=$(norm_uint "$_v"); then
                _rtc_wakeup_nodes="$_vn"
                [ "$_vn" -ge 1 ] || { _rtc0_ok=0; add_fail "rtc0_wakeup_nodes_zero"; }
            else
                _rtc0_ok=0; add_fail "rtc0_wakeup_nodes_invalid"
            fi
        else
            _rtc0_ok=0; add_fail "rtc0_wakeup_nodes_missing"
        fi
        if has_kv "$_rtc_kv" "rtc0_hctosys"; then
            _v=$(get_kv "$_rtc_kv" "rtc0_hctosys" "")
            if _vn=$(norm_uint "$_v") && [ "$_vn" -le 1 ]; then
                _rtc_hctosys="$_vn"
            else
                _rtc0_ok=0; add_fail "rtc0_hctosys_invalid"
            fi
        else
            _rtc0_ok=0; add_fail "rtc0_hctosys_missing"
        fi
        if has_kv "$_rtc_kv" "rtc0_wakealarm_present"; then
            _v=$(get_kv "$_rtc_kv" "rtc0_wakealarm_present" "")
            if _vn=$(norm_uint "$_v") && [ "$_vn" -eq 1 ]; then
                _rtc_wakealarm=1
            else
                _rtc0_ok=0; add_fail "rtc0_wakealarm_not_present"
            fi
        else
            _rtc0_ok=0; add_fail "rtc0_wakealarm_field_missing"
        fi
        if has_kv "$_rtc_kv" "extra_keepalive_daemon"; then
            _v=$(get_kv "$_rtc_kv" "extra_keepalive_daemon" "")
            if _vn=$(norm_uint "$_v") && [ "$_vn" -eq 0 ]; then
                _rtc_extra_daemon=0
            else
                _rtc0_ok=0; add_fail "rtc0_extra_keepalive_daemon_nonzero"
            fi
        else
            _rtc0_ok=0; add_fail "rtc0_extra_keepalive_daemon_missing"
        fi
        if has_kv "$_rtc_kv" "pmic_rtc_wakeup_enabled"; then
            _v=$(get_kv "$_rtc_kv" "pmic_rtc_wakeup_enabled" "")
            case "$_v" in
                enabled|1) ;;
                *) _rtc0_ok=0; add_fail "rtc0_status_pmic_wakeup_disabled:${_v}" ;;
            esac
        fi
    fi

    _pmic_p=$(get_kv "${_post}/meta.kv" "rtc_pmic_wakeup_present" "0")
    _pmic_v=$(get_kv "${_post}/meta.kv" "rtc_pmic_wakeup" "")
    _dw_p=$(get_kv "${_post}/meta.kv" "rtc_dw_wakeup_present" "0")
    _dw_v=$(get_kv "${_post}/meta.kv" "rtc_dw_wakeup" "")
    _cls_p=$(get_kv "${_post}/meta.kv" "rtc_cls_wakeup_present" "0")
    _cls_v=$(get_kv "${_post}/meta.kv" "rtc_cls_wakeup" "")
    _real_rtc0_enabled=0
    if [ "$_dw_p" = "1" ]; then
        if [ "$_dw_v" = "enabled" ]; then
            _dw_node_enabled=1
            _real_rtc0_enabled=1
        else
            _rtc0_ok=0; add_fail "dw_rtc_wakeup_disabled:${_dw_v}"
        fi
    fi
    if [ "$_cls_p" = "1" ]; then
        if [ "$_cls_v" = "enabled" ]; then
            _cls_node_enabled=1
            _real_rtc0_enabled=1
        else
            _rtc0_ok=0; add_fail "rtc0_cls_wakeup_disabled:${_cls_v}"
        fi
    fi
    # Require at least one real rtc0 sysfs wakeup node (dw_apb_rtc or rtc0/device) enabled.
    if [ "$_real_rtc0_enabled" -ne 1 ]; then
        _rtc0_ok=0; add_fail "rtc0_real_wakeup_node_missing_or_disabled"
    fi
    # spmi_pmic_rtc driver does not call device_init_wakeup on stock kernel: check only if present.
    if [ "$_pmic_p" = "1" ]; then
        if [ "$_pmic_v" = "enabled" ]; then
            _pmic_node_enabled=1
        else
            _rtc0_ok=0; add_fail "pmic_rtc_wakeup_disabled:${_pmic_v}"
        fi
    else
        _pmic_node_enabled=-1
    fi

    # power_off_alarm.state validation (optional presence, strict schema if present)
    _poa_present=$(read_line_opt "${_post}/power_off_alarm.ok") || _poa_present="0"
    _poa_armed=0
    _poa_target=0
    _poa_wake=0
    _poa_valid=1
    if [ "$_poa_present" = "1" ]; then
        _poa_kv="${_eval_dir}/power_off_alarm.kv"
        normalize_kv_tokens "${_post}/power_off_alarm.raw" "$_poa_kv"
        if has_kv "$_poa_kv" "armed"; then
            _pa_raw=$(get_kv "$_poa_kv" "armed" "")
            if _pa_n=$(norm_uint "$_pa_raw") && [ "$_pa_n" -le 1 ]; then
                _poa_armed="$_pa_n"
            else
                _poa_valid=0; _rtc0_ok=0; add_fail "poa_armed_invalid"
            fi
        else
            _poa_valid=0; _rtc0_ok=0; add_fail "poa_armed_missing"
        fi
        if [ "$_poa_armed" -eq 1 ]; then
            _pt_raw=$(get_kv "$_poa_kv" "target_epoch" "")
            _pw_raw=$(get_kv "$_poa_kv" "wake_epoch" "")
            if _pt=$(norm_uint "$_pt_raw") && _pw=$(norm_uint "$_pw_raw") && uint_gt_str "$_pt" "0" && uint_gt_str "$_pw" "0"; then
                _poa_target="$_pt"
                _poa_wake="$_pw"
                if uint_gt_str "$_pw" "$_pt" || uint_ge_str "$_pw" "4294967295"; then
                    _poa_valid=0; _rtc0_ok=0; add_fail "poa_epoch_bounds_invalid"
                else
                    _poa_lead=$(uint_sub_str "$_pt" "$_pw")
                    if uint_gt_str "$_poa_lead" "600"; then
                        _poa_valid=0; _rtc0_ok=0; add_fail "poa_epoch_bounds_invalid"
                    fi
                fi
            else
                _poa_valid=0; _rtc0_ok=0; add_fail "poa_epoch_missing_or_invalid"
            fi
        fi
    fi

    if [ "$_d0_ok" = "1" ] && [ "$_d1_ok" = "1" ] && [ "$_rtc_wake_cnt" -gt "$MAX_RTC_WAKE_EVENTS" ]; then
        _rtc0_ok=0; add_fail "rtc_wake_storm:${_rtc_wake_cnt}>${MAX_RTC_WAKE_EVENTS}"
    fi

    # 7. Wave H4 B-9 screen-off network coordination
    _b9_ok=1
    _b9_present=$(get_kv "${_post}/b9_status.meta" "b9_present" "0")
    _b9_source=$(get_kv "${_post}/b9_status.meta" "b9_source" "missing")
    _b9_kv_pre="${_eval_dir}/b9_pre.kv"
    _b9_kv_post="${_eval_dir}/b9_post.kv"
    _b9_state=-1; _b9_screen_on=-1; _b9_dl_active=-1; _b9_icmp=-1
    _b9_err_miicmp=-1; _b9_err_minet=-1; _b9_err_miwill=-1; _b9_err_sla=-1
    _b9_wake_alerts_present=0
    _b9_wake_alerts_delta=-1
    _b9_kmod_sla=$(get_kv "${_post}/b9_status.meta" "kmod_sla_loaded" "0")
    _b9_kmod_minet=$(get_kv "${_post}/b9_status.meta" "kmod_minet_loaded" "0")
    _b9_kmod_icmp=$(get_kv "${_post}/b9_status.meta" "kmod_miicmpfilter_loaded" "0")
    _b9_kmod_miwill=$(get_kv "${_post}/b9_status.meta" "kmod_miwill_loaded" "0")

    if [ "$_b9_present" != "1" ]; then
        _b9_ok=0; add_fail "b9_status_missing:${_b9_source}"
    else
        case "$_b9_source" in
            *_fallback_after_slactl_fail) add_warn "b9_live_slactl_failed_used_fallback" ;;
        esac
        normalize_kv_tokens "${_post}/b9_status.raw" "$_b9_kv_post"
        for _bk in state screen_on dual_link_active icmp_guard err_miicmp err_minet err_miwill err_sla; do
            if ! has_kv "$_b9_kv_post" "$_bk"; then
                _b9_ok=0; add_fail "b9_field_missing:${_bk}"
            fi
        done
        if has_kv "$_b9_kv_post" "state"; then
            if _vn=$(norm_uint "$(get_kv "$_b9_kv_post" "state" "")"); then
                _b9_state="$_vn"
                [ "$_vn" -eq 2 ] || { _b9_ok=0; add_fail "b9_state_not_screen_off_sleep:${_vn}"; }
            else
                _b9_ok=0; add_fail "b9_state_invalid"
            fi
        fi
        if has_kv "$_b9_kv_post" "screen_on"; then
            if _vn=$(norm_uint "$(get_kv "$_b9_kv_post" "screen_on" "")"); then
                _b9_screen_on="$_vn"
                [ "$_vn" -eq 0 ] || { _b9_ok=0; add_fail "b9_screen_on_nonzero:${_vn}"; }
            else
                _b9_ok=0; add_fail "b9_screen_on_invalid"
            fi
        fi
        if has_kv "$_b9_kv_post" "dual_link_active"; then
            if _vn=$(norm_uint "$(get_kv "$_b9_kv_post" "dual_link_active" "")"); then
                _b9_dl_active="$_vn"
                [ "$_vn" -eq 0 ] || { _b9_ok=0; add_fail "b9_dual_link_active_in_sleep:${_vn}"; }
            else
                _b9_ok=0; add_fail "b9_dual_link_active_invalid"
            fi
        fi
        if has_kv "$_b9_kv_post" "icmp_guard"; then
            if _vn=$(norm_uint "$(get_kv "$_b9_kv_post" "icmp_guard" "")"); then
                _b9_icmp="$_vn"
                [ "$_vn" -eq 1 ] || { _b9_ok=0; add_fail "b9_icmp_guard_inactive:${_vn}"; }
            else
                _b9_ok=0; add_fail "b9_icmp_guard_invalid"
            fi
        fi
        for _bek in err_miicmp err_minet err_miwill err_sla; do
            if has_kv "$_b9_kv_post" "$_bek"; then
                _bv=$(get_kv "$_b9_kv_post" "$_bek" "")
                if _bn=$(norm_int "$_bv"); then
                    case "$_bek" in
                        err_miicmp) _b9_err_miicmp="$_bn" ;;
                        err_minet) _b9_err_minet="$_bn" ;;
                        err_miwill) _b9_err_miwill="$_bn" ;;
                        err_sla) _b9_err_sla="$_bn" ;;
                    esac
                    [ "$_bn" -eq 0 ] || { _b9_ok=0; add_fail "b9_module_error:${_bek}=${_bn}"; }
                else
                    _b9_ok=0; add_fail "b9_module_error_invalid:${_bek}"
                fi
            fi
        done

        # Optional extended telemetry: sleep_wake_alerts (never fake delta=0 when absent)
        if has_kv "$_b9_kv_post" "sleep_wake_alerts"; then
            _wa1_raw=$(get_kv "$_b9_kv_post" "sleep_wake_alerts" "")
            if _wa1=$(norm_uint "$_wa1_raw"); then
                _b9_wake_alerts_present=1
                _wa0="0"
                _b9_pre_present=$(get_kv "${_pre}/b9_status.meta" "b9_present" "0")
                if [ "$_b9_pre_present" = "1" ]; then
                    normalize_kv_tokens "${_pre}/b9_status.raw" "$_b9_kv_pre"
                    if has_kv "$_b9_kv_pre" "sleep_wake_alerts"; then
                        _wa0=$(norm_uint "$(get_kv "$_b9_kv_pre" "sleep_wake_alerts" "0")") || _wa0="0"
                    fi
                fi
                if uint_ge_str "$_wa1" "$_wa0"; then
                    _b9_wake_alerts_delta=$(uint_sub_str "$_wa1" "$_wa0")
                else
                    _b9_wake_alerts_delta="$_wa1"
                fi
                if uint_gt_str "$_b9_wake_alerts_delta" "$MAX_B9_WAKE_ALERTS"; then
                    _b9_ok=0; add_fail "b9_sleep_wake_alerts_exceeded:${_b9_wake_alerts_delta}>${MAX_B9_WAKE_ALERTS}"
                fi
            else
                _b9_ok=0; add_fail "b9_sleep_wake_alerts_invalid"
            fi
        else
            _b9_wake_alerts_present=0
            _b9_wake_alerts_delta=-1
            add_warn "b9_sleep_wake_alerts_unavailable"
        fi
    fi

    # 8. Top-N wakeup_sources & interrupts deltas
    _ws_ok=$(read_line_opt "${_post}/wakeup_sources.ok") || _ws_ok="0"
    _ws_deltas="${_eval_dir}/ws_deltas.tsv"
    _ws_top="${_eval_dir}/ws_top.tsv"
    : > "$_ws_deltas"
    : > "$_ws_top"
    if [ "$_ws_ok" = "1" ] && [ -f "${_pre}/wakeup_sources.raw" ] && [ -f "${_post}/wakeup_sources.raw" ]; then
        parse_wakeup_sources "${_pre}/wakeup_sources.raw" "${_eval_dir}/ws0.tsv"
        parse_wakeup_sources "${_post}/wakeup_sources.raw" "${_eval_dir}/ws1.tsv"
        {
            while IFS="$TAB_CHAR" read -r _wn _wt1 _ww1 || [ -n "$_wn" ]; do
                _wt0=$(lookup_ws_field "${_eval_dir}/ws0.tsv" "$_wn" "2")
                _ww0=$(lookup_ws_field "${_eval_dir}/ws0.tsv" "$_wn" "3")
                if uint_ge_str "$_wt1" "$_wt0"; then
                    _wdt=$(uint_sub_str "$_wt1" "$_wt0")
                else
                    _wdt="0"
                fi
                if uint_ge_str "$_ww1" "$_ww0"; then
                    _wdw=$(uint_sub_str "$_ww1" "$_ww0")
                else
                    _wdw="0"
                fi
                if uint_gt_str "$_wdt" "0" || uint_gt_str "$_wdw" "0"; then
                    _wpad=$(pad20_str "$_wdt")
                    printf '%s%s%s%s%s%s%s\n' "$_wpad" "$TAB_CHAR" "$_wdt" "$TAB_CHAR" "$_wdw" "$TAB_CHAR" "$_wn"
                fi
            done < "${_eval_dir}/ws1.tsv"
        } > "$_ws_deltas"
        if [ -s "$_ws_deltas" ]; then
            LC_ALL=C sort -r "$_ws_deltas" | head -n "$TOP_N" > "$_ws_top"
        fi
    fi

    _irq_ok=$(read_line_opt "${_post}/interrupts.ok") || _irq_ok="0"
    _irq_deltas="${_eval_dir}/irq_deltas.tsv"
    _irq_top="${_eval_dir}/irq_top.tsv"
    : > "$_irq_deltas"
    : > "$_irq_top"
    if [ "$_irq_ok" = "1" ] && [ -f "${_pre}/interrupts.raw" ] && [ -f "${_post}/interrupts.raw" ]; then
        parse_interrupts "${_pre}/interrupts.raw" "${_eval_dir}/irq0.tsv"
        parse_interrupts "${_post}/interrupts.raw" "${_eval_dir}/irq1.tsv"
        {
            while IFS="$TAB_CHAR" read -r _iid _ic1 _idesc || [ -n "$_iid" ]; do
                _ic0=$(lookup_irq_total "${_eval_dir}/irq0.tsv" "$_iid")
                if uint_gt_str "$_ic1" "$_ic0"; then
                    _idt=$(uint_sub_str "$_ic1" "$_ic0")
                    _ipad=$(pad20_str "$_idt")
                    printf '%s%s%s%s%s%s%s\n' "$_ipad" "$TAB_CHAR" "$_idt" "$TAB_CHAR" "$_iid" "$TAB_CHAR" "$_idesc"
                fi
            done < "${_eval_dir}/irq1.tsv"
        } > "$_irq_deltas"
        if [ -s "$_irq_deltas" ]; then
            LC_ALL=C sort -r "$_irq_deltas" | head -n "$TOP_N" > "$_irq_top"
        fi
    fi

    # 9. Final verdict
    if [ "$FAIL_COUNT" -eq 0 ]; then
        if [ "$_window_mode" = "FULL_8H" ]; then
            _verdict="PASS_8H_DEEP_SLEEP"
        else
            _verdict="PASS_SHORT_PREFLIGHT"
        fi
    else
        _verdict="FAIL"
    fi

    _pct_h_whole=$((_milli_pct_h / 1000))
    _pct_h_frac=$((_milli_pct_h % 1000))
    _pct_h_str=$(printf '%d.%03d' "$_pct_h_whole" "$_pct_h_frac")
    _res_str=$(printf '%d.%d' "$((_residency_x10 / 10))" "$((_residency_x10 % 10))")

    # Emit verdict.json safely
    _vjson="${TARGET_DIR}/verdict.json"
    {
        printf '{\n'
        printf '  "schema": "dijun.8h_deep_sleep_suite.v1",\n'
        printf '  "verdict": "%s",\n' "$(json_escape "$_verdict")"
        printf '  "window_mode": "%s",\n' "$(json_escape "$_window_mode")"
        printf '  "acceptance_scope": "OFFLINE_OR_LOCAL_SCRIPT_ONLY_NOT_LIVE_ACCEPTED",\n'
        printf '  "gates": {\n'
        printf '    "unplugged_ok": %s,\n' "$([ "$_unplugged_ok" -eq 1 ] && printf true || printf false)"
        printf '    "duration_ok": %s,\n' "$([ "$_duration_ok" -eq 1 ] && printf true || printf false)"
        printf '    "power_ok": %s,\n' "$([ "$_power_ok" -eq 1 ] && printf true || printf false)"
        printf '    "suspend_ok": %s,\n' "$([ "$_suspend_ok" -eq 1 ] && printf true || printf false)"
        printf '    "rtc0_ok": %s,\n' "$([ "$_rtc0_ok" -eq 1 ] && printf true || printf false)"
        printf '    "b9_ok": %s,\n' "$([ "$_b9_ok" -eq 1 ] && printf true || printf false)"
        printf '    "vm_watermarks_ok": %s,\n' "$([ "$_vm_ok" -eq 1 ] && printf true || printf false)"
        printf '    "kernel_health_ok": %s\n' "$([ "$_kernel_ok" -eq 1 ] && printf true || printf false)"
        printf '  },\n'
        printf '  "window": {\n'
        printf '    "boot_id_pre": "%s",\n' "$(json_escape "$_bid0")"
        printf '    "boot_id_post": "%s",\n' "$(json_escape "$_bid1")"
        printf '    "boot_id_match": %s,\n' "$([ "$_boot_id_match" -eq 1 ] && printf true || printf false)"
        printf '    "epoch_pre": %s,\n' "$_e0"
        printf '    "epoch_post": %s,\n' "$_e1"
        printf '    "wall_delta_s": %s,\n' "$_wall_dt_str"
        printf '    "min_duration_s": %s,\n' "$MIN_DURATION_S"
        printf '    "awake_delta_s": %s,\n' "$_awake_dt_str"
        printf '    "awake_src": "%s",\n' "$(json_escape "$_awake_src")"
        printf '    "deep_sleep_s": %s,\n' "$_sleep_sec_str"
        printf '    "residency_pct": %s,\n' "$_res_str"
        printf '    "sleep_mode": "%s"\n' "$(json_escape "$_sleep_mode")"
        printf '  },\n'
        printf '  "power": {\n'
        printf '    "usb_online_pre": "%s",\n' "$(json_escape "$_usb0")"
        printf '    "usb_online_post": "%s",\n' "$(json_escape "$_usb1")"
        printf '    "wls_online_pre": "%s",\n' "$(json_escape "$_wls0")"
        printf '    "wls_online_post": "%s",\n' "$(json_escape "$_wls1")"
        printf '    "batt_status_pre": "%s",\n' "$(json_escape "$_bs0")"
        printf '    "batt_status_post": "%s",\n' "$(json_escape "$_bs1")"
        printf '    "capacity_pre": %s,\n' "$_cap0"
        printf '    "capacity_post": %s,\n' "$_cap1"
        printf '    "delta_pct": %s,\n' "$_delta_pct"
        printf '    "pct_per_hour": %s,\n' "$_pct_h_str"
        printf '    "max_pct_per_hour": "%s",\n' "$(json_escape "$MAX_PCT_PER_HOUR")"
        printf '    "charge_counter_delta_uah": %s,\n' "$_cc_delta_uah"
        printf '    "avg_ma": %s\n' "$_avg_ma"
        printf '  },\n'
        printf '  "suspend_stats": {\n'
        printf '    "success_delta": %s,\n' "$_succ_dt"
        printf '    "fail_delta": %s,\n' "$_fail_dt"
        printf '    "last_failed_dev": "%s",\n' "$(json_escape "$_ldev")"
        printf '    "last_failed_errno": "%s",\n' "$(json_escape "$_lerr")"
        printf '    "last_failed_step": "%s"\n' "$(json_escape "$_lstep")"
        printf '  },\n'
        printf '  "rtc0": {\n'
        printf '    "status_present": %s,\n' "$([ "$_rtc_status_ok" = "1" ] && printf true || printf false)"
        printf '    "wakeup_nodes": %s,\n' "$_rtc_wakeup_nodes"
        printf '    "hctosys": %s,\n' "$_rtc_hctosys"
        printf '    "wakealarm_present": %s,\n' "$_rtc_wakealarm"
        printf '    "extra_keepalive_daemon": %s,\n' "$_rtc_extra_daemon"
        printf '    "pmic_rtc_wakeup_enabled": %s,\n' "$_pmic_node_enabled"
        printf '    "dw_rtc_wakeup_enabled": %s,\n' "$_dw_node_enabled"
        printf '    "rtc0_cls_wakeup_enabled": %s,\n' "$_cls_node_enabled"
        printf '    "poa_state_present": %s,\n' "$([ "$_poa_present" = "1" ] && printf true || printf false)"
        printf '    "poa_armed": %s,\n' "$_poa_armed"
        printf '    "poa_target_epoch": %s,\n' "$_poa_target"
        printf '    "poa_wake_epoch": %s,\n' "$_poa_wake"
        printf '    "poa_valid": %s,\n' "$([ "$_poa_valid" -eq 1 ] && printf true || printf false)"
        printf '    "rtc_wake_events_delta": %s,\n' "$_rtc_wake_cnt"
        printf '    "max_rtc_wake_events": %s\n' "$MAX_RTC_WAKE_EVENTS"
        printf '  },\n'
        printf '  "wave_h4_b9": {\n'
        printf '    "present": %s,\n' "$([ "$_b9_present" = "1" ] && printf true || printf false)"
        printf '    "source": "%s",\n' "$(json_escape "$_b9_source")"
        printf '    "state": %s,\n' "$_b9_state"
        printf '    "screen_on": %s,\n' "$_b9_screen_on"
        printf '    "dual_link_active": %s,\n' "$_b9_dl_active"
        printf '    "icmp_guard": %s,\n' "$_b9_icmp"
        printf '    "err_miicmp": %s,\n' "$_b9_err_miicmp"
        printf '    "err_minet": %s,\n' "$_b9_err_minet"
        printf '    "err_miwill": %s,\n' "$_b9_err_miwill"
        printf '    "err_sla": %s,\n' "$_b9_err_sla"
        printf '    "sleep_wake_alerts_present": %s,\n' "$([ "$_b9_wake_alerts_present" -eq 1 ] && printf true || printf false)"
        printf '    "sleep_wake_alerts_delta": %s,\n' "$_b9_wake_alerts_delta"
        printf '    "kmod_sla_loaded": %s,\n' "$_b9_kmod_sla"
        printf '    "kmod_minet_loaded": %s,\n' "$_b9_kmod_minet"
        printf '    "kmod_miicmpfilter_loaded": %s,\n' "$_b9_kmod_icmp"
        printf '    "kmod_miwill_loaded": %s\n' "$_b9_kmod_miwill"
        printf '  },\n'
        printf '  "vm_watermarks": {\n'
        printf '    "expected": {"min_free_kbytes": %s, "extra_free_kbytes": %s, "watermark_scale_factor": %s, "watermark_boost_factor": %s},\n' \
            "$REQ_MIN_FREE_KB" "$REQ_EXTRA_FREE_KB" "$REQ_WM_SCALE" "$REQ_WM_BOOST"
        printf '    "post": {"min_free_kbytes": "%s", "extra_free_kbytes": "%s", "watermark_scale_factor": "%s", "watermark_boost_factor": "%s"}\n' \
            "$(json_escape "$_vm_min_post")" "$(json_escape "$_vm_extra_post")" \
            "$(json_escape "$_vm_scale_post")" "$(json_escape "$_vm_boost_post")"
        printf '  },\n'
        printf '  "kernel_health": {\n'
        printf '    "dmesg_readable": %s,\n' "$([ "$_d0_ok" = "1" ] && [ "$_d1_ok" = "1" ] && printf true || printf false)"
        printf '    "dmesg_wrapped": %s,\n' "$([ "$DMESG_WRAPPED" -eq 1 ] && printf true || printf false)"
        printf '    "dmesg_delta_lines": %s,\n' "$DMESG_DELTA_LINES"
        printf '    "warn_alloc": %s,\n' "$_warn_alloc"
        printf '    "page_allocation_failure": %s,\n' "$_page_alloc_fail"
        printf '    "panic": %s,\n' "$_panic_cnt"
        printf '    "oops": %s,\n' "$_oops_cnt"
        printf '    "bug": %s,\n' "$_bug_cnt"
        printf '    "kcfi": %s,\n' "$_kcfi_cnt"
        printf '    "ubsan": %s,\n' "$_ubsan_cnt"
        printf '    "tainted_pre": %s,\n' "$_t0"
        printf '    "tainted_post": %s,\n' "$_t1"
        printf '    "taint_w_pre": %s,\n' "$_tw0"
        printf '    "taint_w_post": %s,\n' "$_tw1"
        printf '    "mitee_overflow_delta": %s,\n' "$_mitee_ovf"
        printf '    "buck_fault_0x10_delta": %s\n' "$_buck_flt"
        printf '  },\n'
        printf '  "top_wakeup_sources": ['
        _jfirst=1
        if [ -s "$_ws_top" ]; then
            while IFS="$TAB_CHAR" read -r _pad _dms _dwk _wname; do
                [ "$_jfirst" -eq 1 ] || printf ','
                _jfirst=0
                printf '{"name":"%s","delta_active_ms":%s,"delta_wakeups":%s}' \
                    "$(json_escape "$_wname")" "$_dms" "$_dwk"
            done < "$_ws_top"
        fi
        printf '],\n'
        printf '  "top_interrupts": ['
        _jfirst=1
        if [ -s "$_irq_top" ]; then
            while IFS="$TAB_CHAR" read -r _pad _dic _diid _dname; do
                [ "$_jfirst" -eq 1 ] || printf ','
                _jfirst=0
                printf '{"irq":"%s","delta_count":%s,"desc":"%s"}' \
                    "$(json_escape "$_diid")" "$_dic" "$(json_escape "$_dname")"
            done < "$_irq_top"
        fi
        printf '],\n'
        printf '  "fail_reasons": ['
        _jfirst=1
        if [ "$FAIL_COUNT" -gt 0 ]; then
            _rem="$FAIL_REASONS"
            while [ -n "$_rem" ]; do
                case "$_rem" in
                    *"$NL_CHAR"*)
                        _item="${_rem%%$NL_CHAR*}"
                        _rem="${_rem#*$NL_CHAR}"
                        ;;
                    *)
                        _item="$_rem"
                        _rem=""
                        ;;
                esac
                [ "$_jfirst" -eq 1 ] || printf ','
                _jfirst=0
                printf '"%s"' "$(json_escape "$_item")"
            done
        fi
        printf '],\n'
        printf '  "warnings": ['
        _jfirst=1
        if [ "$WARN_COUNT" -gt 0 ]; then
            _rem="$WARN_LIST"
            while [ -n "$_rem" ]; do
                case "$_rem" in
                    *"$NL_CHAR"*)
                        _item="${_rem%%$NL_CHAR*}"
                        _rem="${_rem#*$NL_CHAR}"
                        ;;
                    *)
                        _item="$_rem"
                        _rem=""
                        ;;
                esac
                [ "$_jfirst" -eq 1 ] || printf ','
                _jfirst=0
                printf '"%s"' "$(json_escape "$_item")"
            done
        fi
        printf ']\n'
        printf '}\n'
    } > "$_vjson"

    # Emit human-readable summary.txt
    _stxt="${TARGET_DIR}/summary.txt"
    {
        printf '=== DIJUN 8H DEEP-SLEEP ACCEPTANCE SUITE (WAVE P4-B) ===\n'
        printf 'VERDICT=%s window_mode=%s boot_id_match=%s wall_delta_s=%s min_duration_s=%s sleep_s=%s residency_pct=%s sleep_mode=%s\n' \
            "$_verdict" "$_window_mode" "$_boot_id_match" "$_wall_dt_str" "$MIN_DURATION_S" "$_sleep_sec_str" "$_res_str" "$_sleep_mode"
        printf 'POWER usb=%s->%s wls=%s->%s status=%s->%s cap=%s->%s delta_pct=%s pct_per_h=%s cc_delta_uah=%s avg_ma=%s\n' \
            "$_usb0" "$_usb1" "$_wls0" "$_wls1" "$_bs0" "$_bs1" "$_cap0" "$_cap1" "$_delta_pct" "$_pct_h_str" "$_cc_delta_uah" "$_avg_ma"
        printf 'SUSPEND succ_delta=%s fail_delta=%s last_failed_dev=%s last_failed_errno=%s last_failed_step=%s awake_src=%s\n' \
            "$_succ_dt" "$_fail_dt" "$_ldev" "$_lerr" "$_lstep" "$_awake_src"
        printf 'RTC0 status_present=%s wakeup_nodes=%s pmic_enabled=%s hctosys=%s wakealarm=%s extra_daemon=%s poa_present=%s poa_armed=%s rtc_wake_events=%s\n' \
            "$_rtc_status_ok" "$_rtc_wakeup_nodes" "$_pmic_node_enabled" "$_rtc_hctosys" "$_rtc_wakealarm" "$_rtc_extra_daemon" "$_poa_present" "$_poa_armed" "$_rtc_wake_cnt"
        printf 'B9 present=%s src=%s state=%s screen_on=%s dual_link_active=%s icmp_guard=%s errs=%s/%s/%s/%s wake_alerts_delta=%s\n' \
            "$_b9_present" "$_b9_source" "$_b9_state" "$_b9_screen_on" "$_b9_dl_active" "$_b9_icmp" \
            "$_b9_err_miicmp" "$_b9_err_minet" "$_b9_err_miwill" "$_b9_err_sla" "$_b9_wake_alerts_delta"
        printf 'VM expected=%s/%s/%s/%s post=%s/%s/%s/%s\n' \
            "$REQ_MIN_FREE_KB" "$REQ_EXTRA_FREE_KB" "$REQ_WM_SCALE" "$REQ_WM_BOOST" \
            "$_vm_min_post" "$_vm_extra_post" "$_vm_scale_post" "$_vm_boost_post"
        printf 'KERNEL dmesg_wrapped=%s delta_lines=%s warn_alloc=%s page_alloc_fail=%s panic=%s oops=%s bug=%s kcfi=%s ubsan=%s tainted=%s->%s taint_w=%s->%s mitee_overflow=%s buck_fault_0x10=%s\n' \
            "$DMESG_WRAPPED" "$DMESG_DELTA_LINES" "$_warn_alloc" "$_page_alloc_fail" "$_panic_cnt" "$_oops_cnt" "$_bug_cnt" "$_kcfi_cnt" "$_ubsan_cnt" \
            "$_t0" "$_t1" "$_tw0" "$_tw1" "$_mitee_ovf" "$_buck_flt"
        printf 'TOP_WAKEUP_SOURCES\n'
        if [ -s "$_ws_top" ]; then
            while IFS="$TAB_CHAR" read -r _pad _dms _dwk _wname; do
                printf '  active_ms=%s wakeups=%s name=%s\n' "$_dms" "$_dwk" "$_wname"
            done < "$_ws_top"
        else
            printf '  (none)\n'
        fi
        printf 'TOP_INTERRUPTS\n'
        if [ -s "$_irq_top" ]; then
            while IFS="$TAB_CHAR" read -r _pad _dic _diid _dname; do
                printf '  delta=%s irq=%s desc=%s\n' "$_dic" "$_diid" "$_dname"
            done < "$_irq_top"
        else
            printf '  (none)\n'
        fi
        if [ "$WARN_COUNT" -gt 0 ]; then
            printf 'WARNINGS (%s)\n' "$WARN_COUNT"
            _rem="$WARN_LIST"
            while [ -n "$_rem" ]; do
                case "$_rem" in
                    *"$NL_CHAR"*) _item="${_rem%%$NL_CHAR*}"; _rem="${_rem#*$NL_CHAR}" ;;
                    *) _item="$_rem"; _rem="" ;;
                esac
                printf '  WARN: %s\n' "$_item"
            done
        fi
        if [ "$FAIL_COUNT" -gt 0 ]; then
            printf 'FAIL_REASONS (%s)\n' "$FAIL_COUNT"
            _rem="$FAIL_REASONS"
            while [ -n "$_rem" ]; do
                case "$_rem" in
                    *"$NL_CHAR"*) _item="${_rem%%$NL_CHAR*}"; _rem="${_rem#*$NL_CHAR}" ;;
                    *) _item="$_rem"; _rem="" ;;
                esac
                printf '  FAIL: %s\n' "$_item"
            done
        fi
        printf 'DEEP_SLEEP_VERDICT=%s fail_count=%s warn_count=%s\n' "$_verdict" "$FAIL_COUNT" "$WARN_COUNT"
    } > "$_stxt"

    cat "$_stxt"
    if [ "$FAIL_COUNT" -eq 0 ]; then
        return 0
    fi
    return 1
}

run_self_test() {
    [ -n "$TEST_DIR" ] || {
        printf 'ERR: --self-test requires --test-dir <dir> or DIJUN_TEST_DIR\n' >&2
        exit 2
    }
    if has_dotdot_segment "$TEST_DIR"; then
        printf 'ERR: path traversal rejected in --test-dir\n' >&2
        exit 2
    fi
    case "$TEST_DIR" in
        /tmp|/tmp/*|/dev/shm|/dev/shm/*)
            printf 'ERR: --test-dir must not reside under /tmp or /dev/shm\n' >&2
            exit 2
            ;;
    esac
    _st_root="${TEST_DIR}/p4b_selftest_sys"
    _st_out="${TEST_DIR}/p4b_selftest_out"
    mkdir -p \
        "$_st_root/proc/sys/vm" \
        "$_st_root/proc/sys/kernel/random" \
        "$_st_root/sys/power/suspend_stats" \
        "$_st_root/sys/class/power_supply/battery" \
        "$_st_root/sys/class/power_supply/usb" \
        "$_st_root/sys/class/power_supply/wireless" \
        "$_st_root/sys/devices/platform/soc/e0008000.dw_apb_rtc/power" \
        "$_st_root/sys/devices/platform/soc/spmi_pmic_rtc/power" \
        "$_st_root/sys/class/rtc/rtc0/device/power" \
        "$_st_root/sys/kernel/debug" \
        "$_st_root/data/vendor/dijun"

    # Seed pre state
    printf '11111111-2222-3333-4444-555555555555\n' > "$_st_root/proc/sys/kernel/random/boot_id"
    printf '1700000000\n' > "$_st_root/proc/dijun_mock_epoch"
    printf '1000\n' > "$_st_root/proc/dijun_mock_mono_sec"
    printf '1000.00 0.00\n' > "$_st_root/proc/uptime"
    printf 's2idle [deep]\n' > "$_st_root/sys/power/mem_sleep"
    printf '92\n' > "$_st_root/sys/class/power_supply/battery/capacity"
    printf '5612000\n' > "$_st_root/sys/class/power_supply/battery/charge_counter"
    printf 'Discharging\n' > "$_st_root/sys/class/power_supply/battery/status"
    printf '0\n' > "$_st_root/sys/class/power_supply/usb/online"
    printf '0\n' > "$_st_root/sys/class/power_supply/wireless/online"
    printf '10\n' > "$_st_root/sys/power/suspend_stats/success"
    printf '0\n' > "$_st_root/sys/power/suspend_stats/fail"
    printf 'none\n' > "$_st_root/sys/power/suspend_stats/last_failed_dev"
    printf '0\n' > "$_st_root/sys/power/suspend_stats/last_failed_errno"
    printf 'none\n' > "$_st_root/sys/power/suspend_stats/last_failed_step"
    printf '32768\n' > "$_st_root/proc/sys/vm/min_free_kbytes"
    printf '65536\n' > "$_st_root/proc/sys/vm/extra_free_kbytes"
    printf '60\n' > "$_st_root/proc/sys/vm/watermark_scale_factor"
    printf '0\n' > "$_st_root/proc/sys/vm/watermark_boost_factor"
    printf '0\n' > "$_st_root/proc/sys/kernel/tainted"
    printf 'enabled\n' > "$_st_root/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup"
    printf 'enabled\n' > "$_st_root/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup"
    printf 'enabled\n' > "$_st_root/sys/class/rtc/rtc0/device/power/wakeup"
    printf 'rtc0_wakeup_nodes=3\nrtc0_hctosys=1\nrtc0_wakealarm_present=1\nextra_keepalive_daemon=0\n' > "$_st_root/data/vendor/dijun/rtc0_s2idle.status"
    printf 'armed=0\n' > "$_st_root/data/vendor/dijun/power_off_alarm.state"
    printf 'state=2 screen_on=0 dual_link_req=0 dual_link_active=0 icmp_guard=1 game_uids=0 transitions=2 rollbacks=0 err_miicmp=0 err_minet=0 err_miwill=0 err_sla=0\n' > "$_st_root/data/vendor/dijun/net_sla_status.kv"
    printf '[    1.000000] Booting Linux\n' > "$_st_root/proc/dijun_mock_dmesg"
    printf 'name\tactive_count\tevent_count\twakeup_count\texpire_count\tactive_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time\nws_rtc\t1\t1\t1\t0\t0\t10\t10\t100\t0\n' > "$_st_root/sys/kernel/debug/wakeup_sources"
    printf '           CPU0\n101:        10   GICv3  rtc0\n' > "$_st_root/proc/interrupts"

    SYSROOT="$_st_root"
    TARGET_DIR="$_st_out"
    capture_snapshot "pre" >/dev/null

    # Seed post state (+28800s, -4%, +120 suspends, zero faults)
    printf '1700028800\n' > "$_st_root/proc/dijun_mock_epoch"
    printf '1420\n' > "$_st_root/proc/dijun_mock_mono_sec"
    printf '29800.00 0.00\n' > "$_st_root/proc/uptime"
    printf '88\n' > "$_st_root/sys/class/power_supply/battery/capacity"
    printf '5368000\n' > "$_st_root/sys/class/power_supply/battery/charge_counter"
    printf '130\n' > "$_st_root/sys/power/suspend_stats/success"
    printf '[    1.000000] Booting Linux\n[  100.000000] PM: suspend exit\n' > "$_st_root/proc/dijun_mock_dmesg"
    printf 'name\tactive_count\tevent_count\twakeup_count\texpire_count\tactive_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time\nws_rtc\t2\t2\t2\t0\t0\t50\t40\t200\t0\n' > "$_st_root/sys/kernel/debug/wakeup_sources"
    printf '           CPU0\n101:        18   GICv3  rtc0\n' > "$_st_root/proc/interrupts"
    capture_snapshot "post" >/dev/null

    MIN_DURATION_S=28800
    evaluate_snapshots >/dev/null
    _st_verdict_ok=0
    if [ -f "$_st_out/verdict.json" ]; then
        while IFS= read -r _sl || [ -n "$_sl" ]; do
            case "$_sl" in
                *'"verdict": "PASS_8H_DEEP_SLEEP"'*) _st_verdict_ok=1 ;;
            esac
        done < "$_st_out/verdict.json"
    fi
    if [ "$_st_verdict_ok" -ne 1 ]; then
        printf 'ERR: self-test did not produce PASS_8H_DEEP_SLEEP\n' >&2
        exit 1
    fi
    if [ "$KEEP_TEST_DIR" -eq 0 ]; then
        rm -f \
            "$_st_root/proc/dijun_mock_epoch" \
            "$_st_root/proc/dijun_mock_mono_sec" \
            "$_st_root/proc/uptime" \
            "$_st_root/proc/interrupts" \
            "$_st_root/proc/dijun_mock_dmesg" \
            "$_st_root/proc/sys/vm/min_free_kbytes" \
            "$_st_root/proc/sys/vm/extra_free_kbytes" \
            "$_st_root/proc/sys/vm/watermark_scale_factor" \
            "$_st_root/proc/sys/vm/watermark_boost_factor" \
            "$_st_root/proc/sys/kernel/tainted" \
            "$_st_root/proc/sys/kernel/random/boot_id" \
            "$_st_root/sys/power/mem_sleep" \
            "$_st_root/sys/power/suspend_stats/success" \
            "$_st_root/sys/power/suspend_stats/fail" \
            "$_st_root/sys/power/suspend_stats/last_failed_dev" \
            "$_st_root/sys/power/suspend_stats/last_failed_errno" \
            "$_st_root/sys/power/suspend_stats/last_failed_step" \
            "$_st_root/sys/class/power_supply/battery/capacity" \
            "$_st_root/sys/class/power_supply/battery/charge_counter" \
            "$_st_root/sys/class/power_supply/battery/status" \
            "$_st_root/sys/class/power_supply/usb/online" \
            "$_st_root/sys/class/power_supply/wireless/online" \
            "$_st_root/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup" \
            "$_st_root/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup" \
            "$_st_root/sys/class/rtc/rtc0/device/power/wakeup" \
            "$_st_root/sys/kernel/debug/wakeup_sources" \
            "$_st_root/data/vendor/dijun/rtc0_s2idle.status" \
            "$_st_root/data/vendor/dijun/power_off_alarm.state" \
            "$_st_root/data/vendor/dijun/net_sla_status.kv"
        for _st_sub in pre post; do
            rm -f \
                "$_st_out/$_st_sub/meta.kv" \
                "$_st_out/$_st_sub/suspend_stats.raw" \
                "$_st_out/$_st_sub/suspend_stats.kv" \
                "$_st_out/$_st_sub/rtc0_s2idle.raw" \
                "$_st_out/$_st_sub/rtc0_s2idle.ok" \
                "$_st_out/$_st_sub/power_off_alarm.raw" \
                "$_st_out/$_st_sub/power_off_alarm.ok" \
                "$_st_out/$_st_sub/dmesg.raw" \
                "$_st_out/$_st_sub/dmesg.meta" \
                "$_st_out/$_st_sub/b9_status.raw" \
                "$_st_out/$_st_sub/b9_status.meta" \
                "$_st_out/$_st_sub/wakeup_sources.raw" \
                "$_st_out/$_st_sub/wakeup_sources.ok" \
                "$_st_out/$_st_sub/interrupts.raw" \
                "$_st_out/$_st_sub/interrupts.ok"
            rmdir "$_st_out/$_st_sub"
        done
        rm -f \
            "$_st_out/eval_tmp/dmesg_delta.raw" \
            "$_st_out/eval_tmp/rtc0_s2idle.kv" \
            "$_st_out/eval_tmp/power_off_alarm.kv" \
            "$_st_out/eval_tmp/b9_pre.kv" \
            "$_st_out/eval_tmp/b9_post.kv" \
            "$_st_out/eval_tmp/ws0.tsv" \
            "$_st_out/eval_tmp/ws1.tsv" \
            "$_st_out/eval_tmp/ws_deltas.tsv" \
            "$_st_out/eval_tmp/ws_top.tsv" \
            "$_st_out/eval_tmp/irq0.tsv" \
            "$_st_out/eval_tmp/irq1.tsv" \
            "$_st_out/eval_tmp/irq_deltas.tsv" \
            "$_st_out/eval_tmp/irq_top.tsv" \
            "$_st_out/verdict.json" \
            "$_st_out/summary.txt"
        rmdir \
            "$_st_out/eval_tmp" \
            "$_st_out" \
            "$_st_root/proc/sys/vm" \
            "$_st_root/proc/sys/kernel/random" \
            "$_st_root/proc/sys/kernel" \
            "$_st_root/proc/sys" \
            "$_st_root/proc" \
            "$_st_root/sys/power/suspend_stats" \
            "$_st_root/sys/power" \
            "$_st_root/sys/class/power_supply/battery" \
            "$_st_root/sys/class/power_supply/usb" \
            "$_st_root/sys/class/power_supply/wireless" \
            "$_st_root/sys/class/power_supply" \
            "$_st_root/sys/class/rtc/rtc0/device/power" \
            "$_st_root/sys/class/rtc/rtc0/device" \
            "$_st_root/sys/class/rtc/rtc0" \
            "$_st_root/sys/class/rtc" \
            "$_st_root/sys/class" \
            "$_st_root/sys/devices/platform/soc/e0008000.dw_apb_rtc/power" \
            "$_st_root/sys/devices/platform/soc/e0008000.dw_apb_rtc" \
            "$_st_root/sys/devices/platform/soc/spmi_pmic_rtc/power" \
            "$_st_root/sys/devices/platform/soc/spmi_pmic_rtc" \
            "$_st_root/sys/devices/platform/soc" \
            "$_st_root/sys/devices/platform" \
            "$_st_root/sys/devices" \
            "$_st_root/sys/kernel/debug" \
            "$_st_root/sys/kernel" \
            "$_st_root/sys" \
            "$_st_root/data/vendor/dijun" \
            "$_st_root/data/vendor" \
            "$_st_root/data" \
            "$_st_root"
    fi
    printf 'DEEP_SLEEP_SUITE_SELF_TEST=PASS verdict=PASS_8H_DEEP_SLEEP\n'
}

case "$MODE" in
    pre) capture_snapshot "pre" ;;
    post) capture_snapshot "post" ;;
    eval) evaluate_snapshots ;;
    selftest) run_self_test ;;
esac
