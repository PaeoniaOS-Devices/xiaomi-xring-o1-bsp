#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun_10b_deepsleep_probe.sh -- #10B Unplugged mem [deep] Sleep Quantitative Probe
# Pure Toybox POSIX /bin/sh: ZERO awk/sed/tr/grep-\|/heredoc/bashism/rm-rf/U+00B7.
#
# Captures T0 and T1 snapshots of:
#   - /sys/power/suspend_stats (success/fail deltas + last_failed_dev)
#   - /sys/kernel/debug/wakeup_sources (Top 10 active_time_ms & wakeup_count deltas)
#   - /proc/interrupts (Top 10 IRQ count deltas & rate)
#   - CLOCK_MONOTONIC (/proc/timer_list -> /proc/stat cpu0 fallback) vs wall epoch
#     (hardware mem [deep] sleep seconds & residency %; note /proc/uptime is CLOCK_BOOTTIME!)
#   - battery capacity & charge_counter (%/h drain & average mA estimation, 6100 mAh)

set -u
set -f

DURATION_SEC=28800
SYSFS_ROOT=""
OUT_DIR="/data/vendor/dijun/10b_deepsleep_probe"
MIN_SUCCESS_DELTA=1
MAX_DRAIN_X10=15
MODE="run"
CMP_DIR0=""
CMP_DIR1=""
BATT_DESIGN_MAH=6100

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_int() {
    case "$1" in
        ''|'-') return 1 ;;
        -*)
            _ii_rest="${1#-}"
            is_uint "$_ii_rest"
            ;;
        *)
            is_uint "$1"
            ;;
    esac
}

usage() {
    printf 'Usage: %s [OPTIONS]\n' "$0"
    printf '  --duration-sec <N>          Sleep duration between T0 and T1 (default: 28800)\n'
    printf '  --sysfs-root <DIR>          Injectable sysfs/proc root for offline testing\n'
    printf '  --out-dir <DIR>             Output snapshot and report directory\n'
    printf '  --min-success-delta <N>     Minimum suspend_stats success delta to PASS (default: 1)\n'
    printf '  --max-drain-x10 <N>         Max drain rate in 0.1 pct/h (15 = 1.5 pct/h, default: 15)\n'
    printf '  --t0-only                   Capture T0 snapshot into --out-dir/t0 and exit 0\n'
    printf '  --compare <T0_DIR> <T1_DIR> Compare two existing snapshot directories\n'
    printf '  --help, -h                  Print this help\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --duration-sec)
            [ $# -ge 2 ] || { printf 'ERR: %s requires an argument\n' "$1" >&2; exit 2; }
            DURATION_SEC="$2"
            shift 2
            ;;
        --sysfs-root)
            [ $# -ge 2 ] || { printf 'ERR: %s requires an argument\n' "$1" >&2; exit 2; }
            SYSFS_ROOT="$2"
            shift 2
            ;;
        --out-dir)
            [ $# -ge 2 ] || { printf 'ERR: %s requires an argument\n' "$1" >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --min-success-delta)
            [ $# -ge 2 ] || { printf 'ERR: %s requires an argument\n' "$1" >&2; exit 2; }
            MIN_SUCCESS_DELTA="$2"
            shift 2
            ;;
        --max-drain-x10)
            [ $# -ge 2 ] || { printf 'ERR: %s requires an argument\n' "$1" >&2; exit 2; }
            MAX_DRAIN_X10="$2"
            shift 2
            ;;
        --t0-only)
            MODE="t0"
            shift 1
            ;;
        --compare)
            [ $# -ge 3 ] || { printf 'ERR: --compare requires <T0_DIR> <T1_DIR>\n' >&2; exit 2; }
            MODE="compare"
            CMP_DIR0="$2"
            CMP_DIR1="$3"
            shift 3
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

if ! is_uint "$DURATION_SEC" || ! is_uint "$MIN_SUCCESS_DELTA" || ! is_uint "$MAX_DRAIN_X10"; then
    printf 'ERR: numeric option must be non-negative integer\n' >&2
    exit 2
fi

if [ -z "$OUT_DIR" ]; then
    printf 'ERR: --out-dir must not be empty\n' >&2
    exit 2
fi

case "$SYSFS_ROOT" in
    *".."*)
        printf 'ERR: invalid --sysfs-root\n' >&2
        exit 2
        ;;
esac

if [ "$SYSFS_ROOT" = "/" ]; then
    SYSFS_ROOT=""
fi

read_first_line() {
    _rfl_path="$1"
    _rfl_def="$2"
    if [ -r "$_rfl_path" ]; then
        IFS= read -r _rfl_line < "$_rfl_path" || true
        if [ -n "$_rfl_line" ]; then
            printf '%s' "$_rfl_line"
            return 0
        fi
    fi
    printf '%s' "$_rfl_def"
}

read_epoch_sec() {
    _re_mock="${SYSFS_ROOT}/proc/dijun_mock_epoch"
    if [ -r "$_re_mock" ]; then
        _re_v=$(read_first_line "$_re_mock" "0")
        if is_uint "$_re_v"; then
            printf '%s' "$_re_v"
            return 0
        fi
    fi
    date +%s
}

read_uptime_sec() {
    _ru_line=$(read_first_line "${SYSFS_ROOT}/proc/uptime" "0.00 0.00")
    _ru_tok="${_ru_line%% *}"
    _ru_int="${_ru_tok%%.*}"
    if is_uint "$_ru_int"; then
        printf '%s' "$_ru_int"
    else
        printf '0'
    fi
}

# Read awake-only CLOCK_MONOTONIC seconds (freezes during mem [deep] suspend).
# Linux /proc/uptime uses ktime_get_boottime_ts64() (CLOCK_BOOTTIME), which INCLUDES suspend time!
# Priority:
#   1) /proc/dijun_mock_mono_sec (offline test injection)
#   2) /proc/timer_list "now at <ns> nsecs" (ktime_get() = CLOCK_MONOTONIC; string-sliced for overflow safety)
#   3) /proc/stat cpu0 ticks (first 8 columns, USER_HZ=100; excludes guest/guest_nice already in user/nice)
#   4) /proc/uptime fallback (degraded, marked uptime_boottime_fallback)
read_awake_sec() {
    _ra_mock="${SYSFS_ROOT}/proc/dijun_mock_mono_sec"
    if [ -r "$_ra_mock" ]; then
        _ra_v=$(read_first_line "$_ra_mock" "")
        if is_uint "$_ra_v"; then
            printf '%s\t%s\n' "$_ra_v" "mock_mono"
            return 0
        fi
    fi
    _ra_tl="${SYSFS_ROOT}/proc/timer_list"
    if [ -r "$_ra_tl" ]; then
        _ra_lcnt=0
        while IFS= read -r _ra_line || [ -n "$_ra_line" ]; do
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
                        if is_uint "$_ra_sec"; then
                            printf '%s\t%s\n' "$_ra_sec" "timer_list"
                            return 0
                        fi
                    fi
                    break
                    ;;
            esac
            if [ "$_ra_lcnt" -ge 16 ]; then
                break
            fi
        done < "$_ra_tl"
    fi
    _ra_st="${SYSFS_ROOT}/proc/stat"
    if [ -r "$_ra_st" ]; then
        while IFS= read -r _ra_line || [ -n "$_ra_line" ]; do
            case "$_ra_line" in
                "cpu0 "*)
                    set -- $_ra_line
                    shift 1
                    _ra_ticks=0
                    _ra_seen=0
                    for _ra_tok in "$@"; do
                        [ "$_ra_seen" -lt 8 ] || break
                        if is_uint "$_ra_tok"; then
                            _ra_ticks=$((_ra_ticks + _ra_tok))
                            _ra_seen=$((_ra_seen + 1))
                        fi
                    done
                    if [ "$_ra_seen" -ge 4 ]; then
                        printf '%s\t%s\n' "$((_ra_ticks / 100))" "proc_stat_cpu0"
                        return 0
                    fi
                    break
                    ;;
            esac
        done < "$_ra_st"
    fi
    _ra_up=$(read_uptime_sec)
    printf '%s\t%s\n' "$_ra_up" "uptime_boottime_fallback"
}

parse_suspend_stats_file() {
    _ps_file="$1"
    _ps_out="$2"
    _ps_succ=0
    _ps_fail=0
    _ps_ffrz=0
    _ps_fprep=0
    _ps_fsusp=0
    _ps_flate=0
    _ps_fnoirq=0
    _ps_ldev="none"
    _ps_lerr="0"
    _ps_lstep="none"

    if [ -r "$_ps_file" ]; then
        while IFS= read -r _ps_line || [ -n "$_ps_line" ]; do
            case "$_ps_line" in
                *":"*)
                    _ps_k="${_ps_line%%:*}"
                    _ps_v="${_ps_line#*:}"
                    while :; do
                        case "$_ps_k" in
                            " "*|"	"*) _ps_k="${_ps_k#?}" ;;
                            *) break ;;
                        esac
                    done
                    while :; do
                        case "$_ps_v" in
                            " "*|"	"*) _ps_v="${_ps_v#?}" ;;
                            *) break ;;
                        esac
                    done
                    case "$_ps_k" in
                        success) is_uint "$_ps_v" && _ps_succ="$_ps_v" ;;
                        fail) is_uint "$_ps_v" && _ps_fail="$_ps_v" ;;
                        failed_freeze) is_uint "$_ps_v" && _ps_ffrz="$_ps_v" ;;
                        failed_prepare) is_uint "$_ps_v" && _ps_fprep="$_ps_v" ;;
                        failed_suspend) is_uint "$_ps_v" && _ps_fsusp="$_ps_v" ;;
                        failed_suspend_late) is_uint "$_ps_v" && _ps_flate="$_ps_v" ;;
                        failed_suspend_noirq) is_uint "$_ps_v" && _ps_fnoirq="$_ps_v" ;;
                        last_failed_dev) [ -n "$_ps_v" ] && _ps_ldev="$_ps_v" ;;
                        last_failed_errno) [ -n "$_ps_v" ] && _ps_lerr="$_ps_v" ;;
                        last_failed_step) [ -n "$_ps_v" ] && _ps_lstep="$_ps_v" ;;
                    esac
                    ;;
            esac
        done < "$_ps_file"
    fi

    {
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
    } > "$_ps_out"
}

capture_suspend_stats() {
    _cs_out="$1"
    if [ -f "${SYSFS_ROOT}/sys/power/suspend_stats" ] && [ -r "${SYSFS_ROOT}/sys/power/suspend_stats" ]; then
        cat "${SYSFS_ROOT}/sys/power/suspend_stats" > "$_cs_out"
    elif [ -d "${SYSFS_ROOT}/sys/power/suspend_stats" ]; then
        {
            for _cs_k in success fail failed_freeze failed_prepare failed_suspend failed_suspend_late failed_suspend_noirq last_failed_dev last_failed_errno last_failed_step; do
                if [ -f "${SYSFS_ROOT}/sys/power/suspend_stats/${_cs_k}" ] && [ -r "${SYSFS_ROOT}/sys/power/suspend_stats/${_cs_k}" ]; then
                    _cs_val=$(read_first_line "${SYSFS_ROOT}/sys/power/suspend_stats/${_cs_k}" "")
                    printf '%s: %s\n' "$_cs_k" "$_cs_val"
                fi
            done
        } > "$_cs_out"
    elif [ -f "${SYSFS_ROOT}/sys/kernel/debug/suspend_stats" ] && [ -r "${SYSFS_ROOT}/sys/kernel/debug/suspend_stats" ]; then
        cat "${SYSFS_ROOT}/sys/kernel/debug/suspend_stats" > "$_cs_out"
    else
        printf 'success: 0\nfail: 0\nlast_failed_dev: unavailable\n' > "$_cs_out"
    fi
}

capture_snapshot() {
    _sn_dir="$1"
    mkdir -p "$_sn_dir"

    _sn_epoch=$(read_epoch_sec)
    _sn_up=$(read_uptime_sec)
    _sn_aw_pair=$(read_awake_sec)
    _sn_awake="${_sn_aw_pair%%	*}"
    _sn_awake_src="${_sn_aw_pair#*	}"
    _sn_memsleep=$(read_first_line "${SYSFS_ROOT}/sys/power/mem_sleep" "unknown")
    _sn_cap=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/battery/capacity" "-1")
    _sn_cc=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/battery/charge_counter" "-1")
    _sn_vbat=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/battery/voltage_now" "0")
    _sn_ibat=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/battery/current_now" "0")
    _sn_bstat=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/battery/status" "unknown")
    _sn_usb=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/usb/online" "0")
    _sn_wls=$(read_first_line "${SYSFS_ROOT}/sys/class/power_supply/wireless/online" "0")

    {
        printf 'epoch_sec=%s\n' "$_sn_epoch"
        printf 'uptime_sec=%s\n' "$_sn_up"
        printf 'awake_sec=%s\n' "$_sn_awake"
        printf 'awake_src=%s\n' "$_sn_awake_src"
        printf 'mem_sleep=%s\n' "$_sn_memsleep"
        printf 'batt_capacity=%s\n' "$_sn_cap"
        printf 'batt_charge_counter_uah=%s\n' "$_sn_cc"
        printf 'batt_voltage_uv=%s\n' "$_sn_vbat"
        printf 'batt_current_ua=%s\n' "$_sn_ibat"
        printf 'batt_status=%s\n' "$_sn_bstat"
        printf 'usb_online=%s\n' "$_sn_usb"
        printf 'wls_online=%s\n' "$_sn_wls"
    } > "${_sn_dir}/meta.kv"

    capture_suspend_stats "${_sn_dir}/suspend_stats.raw"
    parse_suspend_stats_file "${_sn_dir}/suspend_stats.raw" "${_sn_dir}/suspend_stats.kv"

    if [ -r "${SYSFS_ROOT}/sys/kernel/debug/wakeup_sources" ]; then
        cat "${SYSFS_ROOT}/sys/kernel/debug/wakeup_sources" > "${_sn_dir}/wakeup_sources.raw"
        printf '1\n' > "${_sn_dir}/wakeup_sources.ok"
    else
        : > "${_sn_dir}/wakeup_sources.raw"
        printf '0\n' > "${_sn_dir}/wakeup_sources.ok"
    fi

    if [ -r "${SYSFS_ROOT}/proc/interrupts" ]; then
        cat "${SYSFS_ROOT}/proc/interrupts" > "${_sn_dir}/interrupts.raw"
    else
        : > "${_sn_dir}/interrupts.raw"
    fi
}

get_kv() {
    _gk_file="$1"
    _gk_key="$2"
    _gk_def="$3"
    if [ -r "$_gk_file" ]; then
        while IFS= read -r _gk_line || [ -n "$_gk_line" ]; do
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

# Normalize /sys/kernel/debug/wakeup_sources -> "<name>\t<active_time_ms>\t<wakeup_count>"
parse_wakeup_sources() {
    _pw_in="$1"
    _pw_out="$2"
    : > "$_pw_out"
    [ -r "$_pw_in" ] || return 0
    _pw_hdr=1
    while IFS= read -r _pw_line || [ -n "$_pw_line" ]; do
        if [ "$_pw_hdr" -eq 1 ]; then
            _pw_hdr=0
            continue
        fi
        # Tab-separated fields in kernel wakeup_sources:
        # name \t active_count \t event_count \t wakeup_count \t expire_count \t active_since \t total_time \t max_time \t last_change \t prevent_suspend_time
        _pw_old_ifs="$IFS"
        IFS='	'
        set -- $_pw_line
        IFS="$_pw_old_ifs"
        if [ $# -ge 7 ]; then
            _pw_name="$1"
            _pw_wcnt="$4"
            _pw_total="$7"
        else
            # Whitespace fallback when spaces separate columns
            set -- $_pw_line
            [ $# -ge 7 ] || continue
            _pw_name="$1"
            _pw_wcnt="$4"
            _pw_total="$7"
        fi
        # Trim trailing spaces from name and any surrounding spaces from numeric fields
        while :; do
            case "$_pw_name" in
                *" ") _pw_name="${_pw_name%?}" ;;
                *) break ;;
            esac
        done
        while :; do
            case "$_pw_total" in
                " "*) _pw_total="${_pw_total#?}" ;;
                *" ") _pw_total="${_pw_total%?}" ;;
                *) break ;;
            esac
        done
        while :; do
            case "$_pw_wcnt" in
                " "*) _pw_wcnt="${_pw_wcnt#?}" ;;
                *" ") _pw_wcnt="${_pw_wcnt%?}" ;;
                *) break ;;
            esac
        done
        is_uint "$_pw_total" || continue
        is_uint "$_pw_wcnt" || _pw_wcnt=0
        printf '%s\t%s\t%s\n' "$_pw_name" "$_pw_total" "$_pw_wcnt" >> "$_pw_out"
    done < "$_pw_in"
}

lookup_ws_field() {
    _lw_file="$1"
    _lw_name="$2"
    _lw_col="$3"
    if [ -r "$_lw_file" ]; then
        while IFS='	' read -r _lw_n _lw_t _lw_w || [ -n "$_lw_n" ]; do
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

# Normalize /proc/interrupts -> "<irq_id>\t<total_count>\t<desc>"
parse_interrupts() {
    _pi_in="$1"
    _pi_out="$2"
    : > "$_pi_out"
    [ -r "$_pi_in" ] || return 0
    _pi_ncpu=0
    while IFS= read -r _pi_line || [ -n "$_pi_line" ]; do
        set -- $_pi_line
        [ $# -ge 2 ] || continue
        if [ "$_pi_ncpu" -eq 0 ]; then
            case "$1" in
                CPU*)
                    _pi_ncpu=$#
                    continue
                    ;;
            esac
        fi
        case "$1" in
            *":")
                _pi_irq="${1%:}"
                shift 1
                _pi_sum=0
                _pi_seen=0
                while [ $# -gt 0 ] && [ "$_pi_seen" -lt "$_pi_ncpu" ]; do
                    if is_uint "$1"; then
                        _pi_sum=$((_pi_sum + $1))
                        _pi_seen=$((_pi_seen + 1))
                        shift 1
                    else
                        break
                    fi
                done
                [ "$_pi_seen" -gt 0 ] || continue
                _pi_desc="$*"
                [ -n "$_pi_desc" ] || _pi_desc="irq_${_pi_irq}"
                printf '%s\t%s\t%s\n' "$_pi_irq" "$_pi_sum" "$_pi_desc" >> "$_pi_out"
                ;;
        esac
    done < "$_pi_in"
}

lookup_irq_total() {
    _li_file="$1"
    _li_irq="$2"
    if [ -r "$_li_file" ]; then
        while IFS='	' read -r _li_id _li_cnt _li_d || [ -n "$_li_id" ]; do
            if [ "$_li_id" = "$_li_irq" ]; then
                printf '%s' "$_li_cnt"
                return 0
            fi
        done < "$_li_file"
    fi
    printf '0'
}

compare_snapshots() {
    _d0="$1"
    _d1="$2"
    _rep_dir="$3"
    if [ ! -r "${_d0}/meta.kv" ] || [ ! -r "${_d1}/meta.kv" ]; then
        printf 'ERR: missing meta.kv in compare dirs (%s, %s)\n' "$_d0" "$_d1" >&2
        return 2
    fi
    mkdir -p "$_rep_dir"

    _e0=$(get_kv "${_d0}/meta.kv" "epoch_sec" "0")
    _e1=$(get_kv "${_d1}/meta.kv" "epoch_sec" "0")
    _u0=$(get_kv "${_d0}/meta.kv" "uptime_sec" "0")
    _u1=$(get_kv "${_d1}/meta.kv" "uptime_sec" "0")
    _aw0=$(get_kv "${_d0}/meta.kv" "awake_sec" "")
    _aw1=$(get_kv "${_d1}/meta.kv" "awake_sec" "")
    _aw_src0=$(get_kv "${_d0}/meta.kv" "awake_src" "uptime_boottime_fallback")
    _aw_src=$(get_kv "${_d1}/meta.kv" "awake_src" "uptime_boottime_fallback")
    _ms1=$(get_kv "${_d1}/meta.kv" "mem_sleep" "unknown")

    is_uint "$_e0" || _e0=0
    is_uint "$_e1" || _e1=0
    is_uint "$_u0" || _u0=0
    is_uint "$_u1" || _u1=0
    if ! is_uint "$_aw0" || ! is_uint "$_aw1" || [ "$_aw_src0" != "$_aw_src" ]; then
        _aw0="$_u0"
        _aw1="$_u1"
        _aw_src="uptime_boottime_fallback"
    fi

    _wall_dt=$((_e1 - _e0))
    if [ "$_wall_dt" -lt 0 ]; then _wall_dt=0; fi
    _up_dt=$((_u1 - _u0))
    if [ "$_up_dt" -lt 0 ]; then _up_dt=0; fi
    _awake_dt=$((_aw1 - _aw0))
    if [ "$_awake_dt" -lt 0 ]; then _awake_dt=0; fi
    _sleep_sec=$((_wall_dt - _awake_dt))
    if [ "$_sleep_sec" -lt 0 ]; then _sleep_sec=0; fi
    if [ "$_wall_dt" -gt 0 ]; then
        _residency_pct=$((_sleep_sec * 100 / _wall_dt))
    else
        _residency_pct=0
    fi

    _s0=$(get_kv "${_d0}/suspend_stats.kv" "success" "0")
    _s1=$(get_kv "${_d1}/suspend_stats.kv" "success" "0")
    _f0=$(get_kv "${_d0}/suspend_stats.kv" "fail" "0")
    _f1=$(get_kv "${_d1}/suspend_stats.kv" "fail" "0")
    is_uint "$_s0" || _s0=0
    is_uint "$_s1" || _s1=0
    is_uint "$_f0" || _f0=0
    is_uint "$_f1" || _f1=0
    _ldev=$(get_kv "${_d1}/suspend_stats.kv" "last_failed_dev" "none")
    _lerr=$(get_kv "${_d1}/suspend_stats.kv" "last_failed_errno" "0")
    _lstep=$(get_kv "${_d1}/suspend_stats.kv" "last_failed_step" "none")
    _succ_dt=$((_s1 - _s0))
    _fail_dt=$((_f1 - _f0))

    _cap0=$(get_kv "${_d0}/meta.kv" "batt_capacity" "-1")
    _cap1=$(get_kv "${_d1}/meta.kv" "batt_capacity" "-1")
    _cc0=$(get_kv "${_d0}/meta.kv" "batt_charge_counter_uah" "-1")
    _cc1=$(get_kv "${_d1}/meta.kv" "batt_charge_counter_uah" "-1")
    _usb0=$(get_kv "${_d0}/meta.kv" "usb_online" "0")
    _usb1=$(get_kv "${_d1}/meta.kv" "usb_online" "0")
    _wls0=$(get_kv "${_d0}/meta.kv" "wls_online" "0")
    _wls1=$(get_kv "${_d1}/meta.kv" "wls_online" "0")

    _unplugged=0
    if [ "$_usb0" = "0" ] && [ "$_usb1" = "0" ] && [ "$_wls0" = "0" ] && [ "$_wls1" = "0" ]; then
        _unplugged=1
    fi

    _have_soc=0
    _soc_drop=0
    _drain_x10=0
    if is_int "$_cap0" && is_int "$_cap1" && [ "$_cap0" -ge 0 ] && [ "$_cap1" -ge 0 ]; then
        _have_soc=1
        _soc_drop=$((_cap0 - _cap1))
        if [ "$_soc_drop" -lt 0 ]; then _soc_drop=0; fi
        if [ "$_wall_dt" -gt 0 ]; then
            _drain_x10=$((_soc_drop * 36000 / _wall_dt))
        fi
    fi

    _avg_ma=-1
    if is_int "$_cc0" && is_int "$_cc1" && [ "$_cc0" -gt 0 ] && [ "$_cc1" -gt 0 ] && [ "$_wall_dt" -gt 0 ]; then
        _cc_drop=$((_cc0 - _cc1))
        if [ "$_cc_drop" -lt 0 ]; then _cc_drop=0; fi
        # charge_counter is in uAh -> avg_mA = (uAh * 3600) / (wall_dt * 1000) = uAh * 36 / (wall_dt * 10)
        _avg_ma=$((_cc_drop * 36 / (_wall_dt * 10)))
    elif [ "$_have_soc" -eq 1 ] && [ "$_wall_dt" -gt 0 ] && [ "$_soc_drop" -ge 0 ]; then
        _avg_ma=$((_soc_drop * BATT_DESIGN_MAH * 36 / _wall_dt))
    fi

    # Top 10 wakeup_sources deltas
    _ws_ok=$(read_first_line "${_d1}/wakeup_sources.ok" "0")
    _ws_tmp="${_rep_dir}/ws_deltas.tsv"
    : > "$_ws_tmp"
    if [ "$_ws_ok" = "1" ]; then
        parse_wakeup_sources "${_d0}/wakeup_sources.raw" "${_rep_dir}/ws0.tsv"
        parse_wakeup_sources "${_d1}/wakeup_sources.raw" "${_rep_dir}/ws1.tsv"
        while IFS='	' read -r _wn _wt1 _ww1 || [ -n "$_wn" ]; do
            _wt0=$(lookup_ws_field "${_rep_dir}/ws0.tsv" "$_wn" "2")
            _ww0=$(lookup_ws_field "${_rep_dir}/ws0.tsv" "$_wn" "3")
            _wdt=$((_wt1 - _wt0))
            _wdw=$((_ww1 - _ww0))
            if [ "$_wdt" -lt 0 ]; then _wdt=0; fi
            if [ "$_wdw" -lt 0 ]; then _wdw=0; fi
            if [ "$_wdt" -gt 0 ] || [ "$_wdw" -gt 0 ]; then
                printf '%012d\t%s\t%s\t%s\n' "$_wdt" "$_wdt" "$_wdw" "$_wn" >> "$_ws_tmp"
            fi
        done < "${_rep_dir}/ws1.tsv"
    fi

    # Top 10 IRQ deltas
    _irq_tmp="${_rep_dir}/irq_deltas.tsv"
    : > "$_irq_tmp"
    parse_interrupts "${_d0}/interrupts.raw" "${_rep_dir}/irq0.tsv"
    parse_interrupts "${_d1}/interrupts.raw" "${_rep_dir}/irq1.tsv"
    while IFS='	' read -r _iid _ic1 _idesc || [ -n "$_iid" ]; do
        _ic0=$(lookup_irq_total "${_rep_dir}/irq0.tsv" "$_iid")
        _idt=$((_ic1 - _ic0))
        if [ "$_idt" -gt 0 ]; then
            printf '%012d\t%s\t%s\t%s\n' "$_idt" "$_idt" "$_iid" "$_idesc" >> "$_irq_tmp"
        fi
    done < "${_rep_dir}/irq1.tsv"

    _verdict="PASS"
    _fail_reason="none"
    if [ "$_succ_dt" -lt "$MIN_SUCCESS_DELTA" ]; then
        _verdict="FAIL"
        _fail_reason="suspend_success_delta_too_low(${_succ_dt}<${MIN_SUCCESS_DELTA},last_failed_dev=${_ldev})"
    elif [ "$_unplugged" -eq 1 ] && [ "$_wall_dt" -ge 3600 ] && [ "$_drain_x10" -gt "$MAX_DRAIN_X10" ]; then
        _verdict="FAIL"
        _fail_reason="battery_drain_too_high(${_drain_x10}_x0.1pct_per_h>${MAX_DRAIN_X10})"
    fi

    _rep_file="${_rep_dir}/deepsleep_probe_report.txt"
    {
        printf '=== DIJUN #10B DEEP-SLEEP PROBE REPORT ===\n'
        printf 'mem_sleep=%s\n' "$_ms1"
        printf 'wall_delta_sec=%s awake_delta_sec=%s awake_src=%s uptime_delta_sec=%s deep_sleep_sec=%s residency_pct=%s\n' \
            "$_wall_dt" "$_awake_dt" "$_aw_src" "$_up_dt" "$_sleep_sec" "$_residency_pct"
        printf 'suspend_success_delta=%s suspend_fail_delta=%s last_failed_dev=%s last_failed_errno=%s last_failed_step=%s\n' \
            "$_succ_dt" "$_fail_dt" "$_ldev" "$_lerr" "$_lstep"
        printf 'unplugged=%s soc_t0=%s soc_t1=%s soc_drop=%s drain_pct_per_h=%s.%s avg_ma=%s\n' \
            "$_unplugged" "$_cap0" "$_cap1" "$_soc_drop" \
            "$((_drain_x10 / 10))" "$((_drain_x10 % 10))" "$_avg_ma"
        printf -- '--- TOP 10 WAKEUP_SOURCES (delta_active_ms, delta_wakeups, name) ---\n'
        if [ "$_ws_ok" != "1" ]; then
            printf 'WAKEUP_SOURCES_UNAVAILABLE (debugfs unreadable)\n'
        elif [ -s "$_ws_tmp" ]; then
            LC_ALL=C sort -r "$_ws_tmp" | head -n 10 | while IFS='	' read -r _pad _dms _dwk _wname; do
                printf '  ws_delta_ms=%s wakeups=%s name=%s\n' "$_dms" "$_dwk" "$_wname"
            done
        else
            printf '  (no wakeup_sources delta > 0)\n'
        fi
        printf -- '--- TOP 10 INTERRUPTS (delta_count, irq, desc) ---\n'
        if [ -s "$_irq_tmp" ]; then
            LC_ALL=C sort -r "$_irq_tmp" | head -n 10 | while IFS='	' read -r _pad _dic _diid _dname; do
                if [ "$_wall_dt" -gt 0 ]; then
                    _rate_x100=$((_dic * 100 / _wall_dt))
                    printf '  irq_delta=%s rate=%d.%02d/s irq=%s desc=%s\n' \
                        "$_dic" "$((_rate_x100 / 100))" "$((_rate_x100 % 100))" "$_diid" "$_dname"
                else
                    printf '  irq_delta=%s irq=%s desc=%s\n' "$_dic" "$_diid" "$_dname"
                fi
            done
        else
            printf '  (no interrupt delta > 0)\n'
        fi
        printf 'DEEPSLEEP_PROBE_SUMMARY wall_s=%s awake_s=%s awake_src=%s sleep_s=%s residency_pct=%s succ_dt=%s fail_dt=%s drain_x10=%s avg_ma=%s\n' \
            "$_wall_dt" "$_awake_dt" "$_aw_src" "$_sleep_sec" "$_residency_pct" "$_succ_dt" "$_fail_dt" "$_drain_x10" "$_avg_ma"
        printf 'DEEPSLEEP_PROBE_VERDICT=%s reason=%s\n' "$_verdict" "$_fail_reason"
    } > "$_rep_file"

    cat "$_rep_file"
    if [ "$_verdict" = "PASS" ]; then
        return 0
    fi
    return 1
}

case "$MODE" in
    t0)
        capture_snapshot "${OUT_DIR}/t0"
        printf 'DEEPSLEEP_PROBE_T0_CAPTURED dir=%s/t0\n' "$OUT_DIR"
        exit 0
        ;;
    compare)
        compare_snapshots "$CMP_DIR0" "$CMP_DIR1" "$OUT_DIR"
        exit $?
        ;;
    run)
        capture_snapshot "${OUT_DIR}/t0"
        if [ "$DURATION_SEC" -gt 0 ]; then
            sleep "$DURATION_SEC"
        fi
        capture_snapshot "${OUT_DIR}/t1"
        compare_snapshots "${OUT_DIR}/t0" "${OUT_DIR}/t1" "$OUT_DIR"
        exit $?
        ;;
esac
