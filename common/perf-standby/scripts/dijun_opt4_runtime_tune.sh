#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun_opt4_runtime_tune.sh - v3.2 Runtime Power & Latency Tuner
#
# Applies post-boot.completed runtime tuning without degrading stock OS4 modules:
#   1. RCU power leak fix: /sys/kernel/rcu_expedited = 0
#   2. 16KB / 64KB mTHP contiguous-PTE acceleration:
#        thp_anon = 16K,64K:always; 2M:madvise
#   3. Memory reclamation stability:
#        vm.compaction_proactiveness = 0, MGLRU enabled = 7, min_ttl_ms = 1000
#   4. UFS 4.1 I/O scheduler: switch sd* queues to kyber (when available)
#   5. L3 cache devfreq governor: keep l3_devfreq on powersave (get_dev_status is a zero stub)
#   6. Network congestion & queue discipline with handoff anti-reset:
#        BBRv3 (tcp_congestion_control=bbr) + CAKE (fallback fq)
#   7. Kernel walt_thermal X925 early rotation (88000 83000 / 100ms),
#      runtime loglevel=4, sched_schedstats=0, and one-shot 500mA boot clamp cleanup.
#
# Strictly POSIX /bin/sh & Toybox compliant.

set -eu

SYS_ROOT="${DIJUN_SYS_ROOT:-}"
DRY_RUN=1
ACTION=""
RT_RESOLVED_DISK=""

normalize_sys_root() {
    _nsr_v="$1"
    while :; do
        case "$_nsr_v" in
            ""|"/")
                printf ''
                return 0
                ;;
            */)
                _nsr_v="${_nsr_v%/}"
                ;;
            *)
                printf '%s' "$_nsr_v"
                return 0
                ;;
        esac
    done
}

SYS_ROOT=$(normalize_sys_root "$SYS_ROOT")

is_safe_token() {
    case "$1" in
        ""|"."|".."|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
            return 1
            ;;
    esac
    return 0
}

is_under_root() {
    [ -n "$2" ] || return 0
    case "$1" in
        "$2"/*|"$2") return 0 ;;
        *) return 1 ;;
    esac
}

strip_leading_zeros() {
    _slz_v="$1"
    while :; do
        case "$_slz_v" in
            0[0123456789]*) _slz_v="${_slz_v#0}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_slz_v"
}

canon_sys_root() {
    [ -n "$SYS_ROOT" ] || return 0
    _csr_r=$(readlink -f "$SYS_ROOT" 2>/dev/null || true)
    _csr_r=$(normalize_sys_root "$_csr_r")
    [ -n "$_csr_r" ] || return 1
    printf '%s' "$_csr_r"
    return 0
}

canon_within_root() {
    _cwr_p="$1"
    _cwr_r="$2"
    case "$_cwr_p" in
        */*)
            _cwr_d="${_cwr_p%/*}"
            _cwr_b="${_cwr_p##*/}"
            ;;
        *)
            _cwr_d="."
            _cwr_b="$_cwr_p"
            ;;
    esac
    [ -n "$_cwr_d" ] || _cwr_d="/"
    if [ -z "$_cwr_b" ] || [ "$_cwr_b" = "." ] || [ "$_cwr_b" = ".." ]; then
        _cwr_f=$(readlink -f "$_cwr_p" 2>/dev/null || true)
        [ -n "$_cwr_f" ] && is_under_root "$_cwr_f" "$_cwr_r" || return 1
        printf '%s' "$_cwr_f"
        return 0
    fi
    _cwr_cd=$(readlink -f "$_cwr_d" 2>/dev/null || true)
    [ -n "$_cwr_cd" ] || return 1
    _cwr_cd="${_cwr_cd%/}"
    if [ -z "$_cwr_cd" ]; then
        _cwr_o="/${_cwr_b}"
    else
        _cwr_o="${_cwr_cd}/${_cwr_b}"
    fi
    is_under_root "$_cwr_o" "$_cwr_r" || return 1
    printf '%s' "$_cwr_o"
    return 0
}

node_within_sys_root() {
    _nws_full="$1"
    [ -n "$SYS_ROOT" ] || return 0
    _nws_croot=$(canon_sys_root) || return 1
    if [ -L "$_nws_full" ]; then
        _nws_real=$(readlink -f "$_nws_full" 2>/dev/null || true)
        [ -n "$_nws_real" ] && is_under_root "$_nws_real" "$_nws_croot" || return 1
    else
        canon_within_root "$_nws_full" "$_nws_croot" >/dev/null 2>&1 || return 1
    fi
    return 0
}

dir_within_sys_root() {
    _dws_dir="$1"
    [ -d "$_dws_dir" ] || return 1
    [ -n "$SYS_ROOT" ] || return 0
    _dws_croot=$(canon_sys_root) || return 1
    _dws_real=$(readlink -f "$_dws_dir" 2>/dev/null || true)
    [ -n "$_dws_real" ] && is_under_root "$_dws_real" "$_dws_croot"
}

is_readable_reg() {
    _irr_path="$1"
    node_within_sys_root "$_irr_path" || return 1
    [ -f "$_irr_path" ] && [ ! -p "$_irr_path" ] && [ -r "$_irr_path" ]
}

resolve_userdata_parent() {
    RT_RESOLVED_DISK=""
    _rup_croot=""
    if [ -n "$SYS_ROOT" ]; then
        _rup_croot=$(canon_sys_root) || return 1
    fi
    for _rup_rel in \
        "/dev/block/by-name/userdata" \
        "/dev/block/bootdevice/by-name/userdata" \
        "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"; do
        _rup_cur="${SYS_ROOT}${_rup_rel}"
        [ -L "$_rup_cur" ] || [ -e "$_rup_cur" ] || continue
        _rup_cur=$(canon_within_root "$_rup_cur" "$_rup_croot" 2>/dev/null || true)
        [ -n "$_rup_cur" ] || continue
        _rup_hops=0
        _rup_done=""
        while [ "$_rup_hops" -lt 8 ]; do
            if [ -L "$_rup_cur" ]; then
                _rup_raw=$(readlink "$_rup_cur" 2>/dev/null || true)
                [ -n "$_rup_raw" ] || break
                case "$_rup_raw" in
                    */) break ;;
                    /*) _rup_nxt="${_rup_croot}${_rup_raw}" ;;
                    *)
                        _rup_d="${_rup_cur%/*}"
                        [ -n "$_rup_d" ] || _rup_d="/"
                        if [ "$_rup_d" = "/" ]; then
                            _rup_nxt="/${_rup_raw}"
                        else
                            _rup_nxt="${_rup_d}/${_rup_raw}"
                        fi
                        ;;
                esac
                _rup_cur=$(canon_within_root "$_rup_nxt" "$_rup_croot" 2>/dev/null || true)
                [ -n "$_rup_cur" ] || break
                if [ -L "$_rup_cur" ]; then
                    _rup_hops=$((_rup_hops + 1))
                    continue
                fi
                _rup_done="$_rup_cur"
                break
            elif [ -e "$_rup_cur" ]; then
                _rup_done="$_rup_cur"
                break
            else
                break
            fi
        done
        [ -n "$_rup_done" ] || continue
        if [ -n "$_rup_croot" ]; then
            _rup_done="${_rup_done#"$_rup_croot"}"
        fi
        case "$_rup_done" in
            /dev/block/*) _rup_part="${_rup_done#/dev/block/}" ;;
            /dev/*) _rup_part="${_rup_done#/dev/}" ;;
            *) continue ;;
        esac
        case "$_rup_part" in
            */*) continue ;;
        esac
        is_safe_token "$_rup_part" || continue
        _rup_bdir="${SYS_ROOT}/sys/block"
        _rup_cls="${SYS_ROOT}/sys/class/block/${_rup_part}"
        _rup_cand=""
        _rup_cls_bad=0
        if [ -L "$_rup_cls" ] || [ -d "$_rup_cls" ]; then
            _rup_tgt=""
            if [ -L "$_rup_cls" ]; then
                _rup_cr=$(readlink "$_rup_cls" 2>/dev/null || true)
                if [ -z "$_rup_cr" ]; then
                    _rup_cls_bad=1
                else
                    case "$_rup_cr" in
                        /*)
                            if [ -n "$SYS_ROOT" ]; then
                                case "$_rup_cr" in
                                    /sys/*)
                                        _rup_cd=$(readlink -f "${_rup_croot}${_rup_cr}" 2>/dev/null || true)
                                        if [ -n "$_rup_cd" ] && is_under_root "$_rup_cd" "$_rup_croot" && [ -d "$_rup_cd" ]; then
                                            _rup_tgt="$_rup_cd"
                                        else
                                            _rup_cls_bad=1
                                        fi
                                        ;;
                                    *)
                                        _rup_cls_bad=1
                                        ;;
                                esac
                            else
                                _rup_tgt=$(readlink -f "$_rup_cls" 2>/dev/null || true)
                                [ -n "$_rup_tgt" ] || _rup_cls_bad=1
                            fi
                            ;;
                        *)
                            _rup_tgt=$(readlink -f "$_rup_cls" 2>/dev/null || true)
                            if [ -z "$_rup_tgt" ]; then
                                _rup_cls_bad=1
                            elif [ -n "$_rup_croot" ] && ! is_under_root "$_rup_tgt" "$_rup_croot"; then
                                _rup_tgt=""
                                _rup_cls_bad=1
                            fi
                            ;;
                    esac
                fi
            else
                _rup_tgt=$(readlink -f "$_rup_cls" 2>/dev/null || true)
                if [ -n "$_rup_croot" ]; then
                    if [ -z "$_rup_tgt" ] || ! is_under_root "$_rup_tgt" "$_rup_croot"; then
                        _rup_tgt=""
                        _rup_cls_bad=1
                    fi
                elif [ -z "$_rup_tgt" ]; then
                    _rup_tgt="$_rup_cls"
                fi
            fi
            [ "$_rup_cls_bad" -eq 0 ] || continue
            while :; do
                case "$_rup_tgt" in
                    ""|"/") break ;;
                    */) _rup_tgt="${_rup_tgt%/}" ;;
                    *) break ;;
                esac
            done
            if [ -n "$_rup_tgt" ] && node_within_sys_root "${_rup_tgt}/partition" && [ -f "${_rup_tgt}/partition" ]; then
                _rup_up="${_rup_tgt%/*}"
                _rup_uc="${_rup_up##*/}"
                if is_safe_token "$_rup_uc" && [ "$_rup_uc" != "block" ] && dir_within_sys_root "${_rup_bdir}/${_rup_uc}/queue"; then
                    _rup_cand="$_rup_uc"
                fi
            fi
        fi
        if [ -z "$_rup_cand" ] && dir_within_sys_root "$_rup_bdir"; then
            for _rup_ent in "$_rup_bdir"/*/"$_rup_part"; do
                dir_within_sys_root "$_rup_ent" || continue
                _rup_up="${_rup_ent%/*}"
                _rup_uc="${_rup_up##*/}"
                if is_safe_token "$_rup_uc" && dir_within_sys_root "${_rup_bdir}/${_rup_uc}/queue"; then
                    _rup_cand="$_rup_uc"
                    break
                fi
            done
        fi
        if [ -z "$_rup_cand" ] && dir_within_sys_root "${_rup_bdir}/${_rup_part}/queue"; then
            _rup_cand="$_rup_part"
        fi
        if [ -z "$_rup_cand" ]; then
            case "$_rup_part" in
                sd[abcdefghijklmnopqrstuvwxyz]*[0123456789])
                    _rup_sc="$_rup_part"
                    while :; do
                        case "$_rup_sc" in
                            *[0123456789]) _rup_sc="${_rup_sc%[0123456789]}" ;;
                            *) break ;;
                        esac
                    done
                    case "$_rup_sc" in
                        sd[abcdefghijklmnopqrstuvwxyz]|sd[abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz]|sd[abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz])
                            if dir_within_sys_root "${_rup_bdir}/${_rup_sc}/queue"; then
                                _rup_cand="$_rup_sc"
                            fi
                            ;;
                    esac
                    ;;
            esac
        fi
        if [ -n "$_rup_cand" ]; then
            RT_RESOLVED_DISK="$_rup_cand"
            return 0
        fi
    done
    return 1
}

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_opt4_runtime_tune.sh [--dry-run|--apply] [--sys-root <dir>] --apply-all
  dijun_opt4_runtime_tune.sh [--dry-run|--apply] [--sys-root <dir>] --reapply-net
  dijun_opt4_runtime_tune.sh [--sys-root <dir>] --status
  dijun_opt4_runtime_tune.sh --self-test <mock_dir>
EOF
}

is_effective_dry() {
    if [ "${FORCE_DRY_RUN:-0}" = "1" ] || [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    return 1
}

write_node() {
    _wn_rel="$1"
    _wn_val="$2"
    _wn_full="${SYS_ROOT}${_wn_rel}"
    if is_effective_dry; then
        printf 'DRY_WRITE %s <= %s\n' "$_wn_full" "$_wn_val"
        return 0
    fi
    node_within_sys_root "$_wn_full" || return 1
    if [ -f "$_wn_full" ] && [ ! -p "$_wn_full" ]; then
        { printf '%s\n' "$_wn_val" > "$_wn_full"; } 2>/dev/null || return 1
        printf 'WRITE_OK %s <= %s\n' "$_wn_full" "$_wn_val"
        return 0
    fi
    printf 'SKIP_MISSING %s\n' "$_wn_full"
    return 0
}

_NL='
'
_CR="$(printf '\r')"
_TAB="$(printf '\t')"

read_first_line() {
    _rfl_full="$1"
    if is_readable_reg "$_rfl_full"; then
        # Bug-Hunt #13: Use buffered cat instead of unbuffered 1-byte `read <` so procfs/sysctl
        # handlers (e.g. /proc/sys/walt/task_pp_temp) return the full line in one syscall.
        _rfl_all="$(cat "$_rfl_full" 2>/dev/null || true)"
        _rfl_line="${_rfl_all%%$_NL*}"
        _rfl_line="${_rfl_line%$_CR}"
        while :; do
            case "$_rfl_line" in
                *"$_TAB"*)
                    _rfl_line="${_rfl_line%%$_TAB*} ${_rfl_line#*$_TAB}"
                    ;;
                *)
                    break
                    ;;
            esac
        done
        printf '%s' "$_rfl_line"
    fi
}

tune_rcu_and_noise() {
    write_node "/sys/kernel/rcu_expedited" "0" || true
    write_node "/proc/sys/kernel/printk" "4 4 1 7" || true
    write_node "/proc/sys/kernel/sched_schedstats" "0" || true
}

tune_memory_mthp_mglru() {
    write_node "/sys/kernel/mm/transparent_hugepage/enabled" "madvise" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled" "always" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled" "always" || true
    write_node "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled" "madvise" || true
    write_node "/proc/sys/vm/compaction_proactiveness" "0" || true
    write_node "/sys/kernel/mm/lru_gen/enabled" "7" || true
    write_node "/sys/kernel/mm/lru_gen/min_ttl_ms" "1000" || true
}

tune_ufs_kyber() {
    _uk_dir="${SYS_ROOT}/sys/block"
    if [ ! -d "$_uk_dir" ]; then
        if is_effective_dry; then
            printf 'DRY_UFS_KYBER %s/sd*/queue/scheduler <= kyber\n' "$_uk_dir"
        fi
        return 0
    fi
    for _uk_dev in "$_uk_dir"/sd*; do
        [ -d "$_uk_dev" ] || continue
        _uk_bn="${_uk_dev##*/}"
        is_safe_token "$_uk_bn" || continue
        _uk_sched_f="$_uk_dev/queue/scheduler"
        is_readable_reg "$_uk_sched_f" || continue
        _uk_avail=$(read_first_line "$_uk_sched_f")
        case " $_uk_avail " in
            *" kyber "*|*" [kyber] "*)
                _uk_rel="/sys/block/${_uk_bn}/queue/scheduler"
                write_node "$_uk_rel" "kyber" || true
                ;;
            *)
                printf 'SKIP_NO_KYBER %s (%s)\n' "$_uk_sched_f" "$_uk_avail"
                ;;
        esac
    done
}

tune_l3_devfreq_governor() {
    # #10S errata: l3_devfreq_get_dev_status() is a 3-insn zero stub -> simple_ondemand
    # locks L3 at max freq; always enforce powersave (scales via PM-QoS floor votes).
    _l3_avail=$(read_first_line "${SYS_ROOT}/sys/class/devfreq/l3_devfreq/available_governors")
    case " $_l3_avail " in
        *" powersave "*|"  ")
            write_node "/sys/class/devfreq/l3_devfreq/governor" "powersave" || true
            ;;
        *)
            if is_effective_dry; then
                write_node "/sys/class/devfreq/l3_devfreq/governor" "powersave" || true
            else
                printf 'SKIP_L3_GOV avail=%s\n' "$_l3_avail"
            fi
            ;;
    esac
}

tune_net_bbr_cake() {
    _nb_avail=$(read_first_line "${SYS_ROOT}/proc/sys/net/ipv4/tcp_available_congestion_control")
    case " $_nb_avail " in
        *" bbr "*|"  ")
            write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            ;;
        *)
            if is_effective_dry; then
                write_node "/proc/sys/net/ipv4/tcp_congestion_control" "bbr" || true
            else
                printf 'SKIP_NO_BBR avail=%s\n' "$_nb_avail"
            fi
            ;;
    esac

    _nb_qdisc="fq"
    if is_readable_reg "${SYS_ROOT}/proc/config.gz" || dir_within_sys_root "${SYS_ROOT}/sys/module/sch_cake"; then
        _nb_qdisc="cake"
    fi
    if is_readable_reg "${SYS_ROOT}/proc/net/psched" \
       && node_within_sys_root "${SYS_ROOT}/proc/sys/net/core/default_qdisc" \
       && [ -f "${SYS_ROOT}/proc/sys/net/core/default_qdisc" ] \
       && [ ! -p "${SYS_ROOT}/proc/sys/net/core/default_qdisc" ]; then
        if is_effective_dry; then
            write_node "/proc/sys/net/core/default_qdisc" "cake" || true
            printf 'DRY_FALLBACK_QDISC fq\n'
        else
            if ! write_node "/proc/sys/net/core/default_qdisc" "cake"; then
                write_node "/proc/sys/net/core/default_qdisc" "fq" || true
                _nb_qdisc="fq"
            else
                _nb_qdisc="cake"
            fi
        fi
    else
        write_node "/proc/sys/net/core/default_qdisc" "$_nb_qdisc" || true
    fi

    write_node "/proc/sys/net/ipv4/tcp_ecn" "2" || true
    write_node "/proc/sys/net/ipv4/tcp_fastopen" "3" || true
    printf 'NET_TUNE_DONE cc=bbr qdisc=%s tcp_ecn=2\n' "$_nb_qdisc"
}

tune_walt_thermal_and_boot_500ma() {
    write_node "/proc/sys/walt/task_pp_temp" "88000 83000" || true
    write_node "/proc/sys/walt/task_pp_delay" "100" || true

    if node_within_sys_root "${SYS_ROOT}/data/vendor/dijun/safe500.lock" \
       && [ -f "${SYS_ROOT}/data/vendor/dijun/safe500.lock" ] \
       && [ ! -p "${SYS_ROOT}/data/vendor/dijun/safe500.lock" ]; then
        printf 'SKIP_500MA_CLEANUP reason=safe500_lock_present\n'
        return 0
    fi
    _wt_batt_t=$(read_first_line "${SYS_ROOT}/sys/class/power_supply/battery/temp")
    case "$_wt_batt_t" in
        ""|"-"|-[!0123456789]*|*[!0123456789-]*|?*-*|-*) ;;
        *)
            _wt_tm=$(strip_leading_zeros "$_wt_batt_t")
            if [ "${#_wt_tm}" -gt 6 ] || [ "$_wt_tm" -ge 420 ]; then
                printf 'SKIP_500MA_CLEANUP reason=batt_temp_high val=%s\n' "$_wt_batt_t"
                return 0
            fi
            ;;
    esac

    _wt_iin=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charge_interface/iin_limit")
    case "$_wt_iin" in
        *"charge_guard"*"500"*|"500"|"500000")
            write_node "/sys/class/xm_power/charger/charge_interface/iin_limit" "charge_guard buck 4500" || true
            ;;
    esac
    _wt_ichg=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charge_interface/ichg_limit")
    case "$_wt_ichg" in
        *"charge_guard"*"500"*|"500"|"500000")
            write_node "/sys/class/xm_power/charger/charge_interface/ichg_limit" "charge_guard buck 18000" || true
            ;;
    esac
    _wt_wired=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    if [ "$_wt_wired" = "500000" ]; then
        write_node "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr" "18000000" || true
    fi
    _wt_ctrl=$(read_first_line "${SYS_ROOT}/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit")
    if [ "$_wt_ctrl" = "15" ]; then
        write_node "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit" "0" || true
    fi
}

show_status() {
    printf 'rcu_expedited=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/rcu_expedited")"
    printf 'thp_16k=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled")"
    printf 'thp_64k=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled")"
    printf 'thp_2m=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled")"
    printf 'compaction_proactiveness=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/vm/compaction_proactiveness")"
    printf 'mglru_min_ttl_ms=%s\n' "$(read_first_line "${SYS_ROOT}/sys/kernel/mm/lru_gen/min_ttl_ms")"
    printf 'l3_devfreq_governor=%s\n' "$(read_first_line "${SYS_ROOT}/sys/class/devfreq/l3_devfreq/governor")"
    printf 'tcp_cc=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/net/ipv4/tcp_congestion_control")"
    printf 'default_qdisc=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/net/core/default_qdisc")"
    printf 'walt_pp_temp=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/walt/task_pp_temp")"
    printf 'walt_pp_delay=%s\n' "$(read_first_line "${SYS_ROOT}/proc/sys/walt/task_pp_delay")"
    _ss_ud="none"
    _ss_us=""
    if resolve_userdata_parent; then
        _ss_ud="$RT_RESOLVED_DISK"
        _ss_us=$(read_first_line "${SYS_ROOT}/sys/block/${_ss_ud}/queue/scheduler")
    fi
    printf 'userdata_disk=%s\n' "$_ss_ud"
    printf 'userdata_scheduler=%s\n' "$_ss_us"
    printf 'RUNTIME_TUNE_STATUS_DONE\n'
}

run_selftest() {
    _st_dir=$(normalize_sys_root "$1")
    if [ -z "$_st_dir" ]; then
        echo "ERROR: --self-test requires a non-root mock directory" >&2
        return 2
    fi
    _st_real=$(readlink -f "$_st_dir" 2>/dev/null || printf '%s' "$_st_dir")
    if [ -z "$(normalize_sys_root "$_st_real")" ]; then
        echo "ERROR: --self-test target must not resolve to /" >&2
        return 2
    fi
    mkdir -p "$_st_dir/dev/block/by-name" \
             "$_st_dir/sys/class/block" \
             "$_st_dir/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" \
             "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB" \
             "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB" \
             "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB" \
             "$_st_dir/sys/kernel/mm/lru_gen" \
             "$_st_dir/sys/block/sda/queue" \
             "$_st_dir/sys/block/sdc/queue" \
             "$_st_dir/sys/block/sdd/queue" \
             "$_st_dir/sys/class/devfreq/l3_devfreq" \
             "$_st_dir/sys/class/power_supply/battery" \
             "$_st_dir/sys/class/xm_power/charger/charge_interface" \
             "$_st_dir/sys/class/xm_power/charger/charger_thermal" \
             "$_st_dir/proc/sys/kernel" \
             "$_st_dir/proc/sys/vm" \
             "$_st_dir/proc/sys/walt" \
             "$_st_dir/proc/sys/net/ipv4" \
             "$_st_dir/proc/sys/net/core" \
             "$_st_dir/proc/net"

    printf '1\n' > "$_st_dir/sys/kernel/rcu_expedited"
    printf 'always [madvise] never\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/enabled"
    printf 'always madvise [never]\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled"
    printf 'always madvise [never]\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled"
    printf 'always [madvise] never\n' > "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled"
    printf '20\n' > "$_st_dir/proc/sys/vm/compaction_proactiveness"
    printf '0\n' > "$_st_dir/sys/kernel/mm/lru_gen/enabled"
    printf '0\n' > "$_st_dir/sys/kernel/mm/lru_gen/min_ttl_ms"
    : > "$_st_dir/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86/partition"
    ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" "$_st_dir/sys/class/block/sdd86"
    ln -sf "/dev/block/sdd86" "$_st_dir/dev/block/by-name/userdata"
    printf 'mq-deadline kyber [none]\n' > "$_st_dir/sys/block/sda/queue/scheduler"
    printf 'mq-deadline kyber [none]\n' > "$_st_dir/sys/block/sdc/queue/scheduler"
    printf 'mq-deadline kyber [none]\n' > "$_st_dir/sys/block/sdd/queue/scheduler"
    printf 'npu_freq_qos userspace powersave performance simple_ondemand\n' > "$_st_dir/sys/class/devfreq/l3_devfreq/available_governors"
    printf 'performance\n' > "$_st_dir/sys/class/devfreq/l3_devfreq/governor"
    printf 'cubic bbr\n' > "$_st_dir/proc/sys/net/ipv4/tcp_available_congestion_control"
    printf 'cubic\n' > "$_st_dir/proc/sys/net/ipv4/tcp_congestion_control"
    printf 'pfifo_fast\n' > "$_st_dir/proc/sys/net/core/default_qdisc"
    printf '0\n' > "$_st_dir/proc/sys/net/ipv4/tcp_ecn"
    printf '1\n' > "$_st_dir/proc/sys/net/ipv4/tcp_fastopen"
    printf '1\n' > "$_st_dir/proc/net/psched"
    printf '7 4 1 7\n' > "$_st_dir/proc/sys/kernel/printk"
    printf '1\n' > "$_st_dir/proc/sys/kernel/sched_schedstats"
    printf '95000 90000\n' > "$_st_dir/proc/sys/walt/task_pp_temp"
    printf '0\n' > "$_st_dir/proc/sys/walt/task_pp_delay"
    printf '310\n' > "$_st_dir/sys/class/power_supply/battery/temp"
    printf 'charge_guard buck 500\n' > "$_st_dir/sys/class/xm_power/charger/charge_interface/iin_limit"
    printf 'charge_guard buck 500\n' > "$_st_dir/sys/class/xm_power/charger/charge_interface/ichg_limit"
    printf '500000\n' > "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"
    printf '15\n' > "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit"

    SYS_ROOT="$_st_dir"
    DRY_RUN=0
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        DRY_RUN=1
    fi

    tune_rcu_and_noise >/dev/null
    tune_memory_mthp_mglru >/dev/null
    tune_ufs_kyber >/dev/null
    tune_l3_devfreq_governor >/dev/null
    tune_net_bbr_cake >/dev/null
    tune_walt_thermal_and_boot_500ma >/dev/null

    if ! is_effective_dry; then
        [ "$(read_first_line "$_st_dir/sys/kernel/rcu_expedited")" = "0" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled")" = "always" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled")" = "always" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled")" = "madvise" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/vm/compaction_proactiveness")" = "0" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/kernel/mm/lru_gen/min_ttl_ms")" = "1000" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/block/sdc/queue/scheduler")" = "kyber" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/block/sdd/queue/scheduler")" = "kyber" ] || return 1
        resolve_userdata_parent || return 1
        [ "$RT_RESOLVED_DISK" = "sdd" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/devfreq/l3_devfreq/governor")" = "powersave" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/net/ipv4/tcp_congestion_control")" = "bbr" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/net/core/default_qdisc")" = "cake" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/net/ipv4/tcp_ecn")" = "2" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/walt/task_pp_temp")" = "88000 83000" ] || return 1
        [ "$(read_first_line "$_st_dir/proc/sys/walt/task_pp_delay")" = "100" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/xm_power/charger/charge_interface/iin_limit")" = "charge_guard buck 4500" ] || return 1
        [ "$(read_first_line "$_st_dir/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")" = "18000000" ] || return 1
    fi

    printf 'OPT4_RUNTIME_TUNE_SELFTEST_PASS dry=%s l3_gov=powersave\n' "$(is_effective_dry && echo 1 || echo 0)"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --apply)
            if [ "${FORCE_DRY_RUN:-0}" != "1" ]; then
                DRY_RUN=0
            fi
            shift
            ;;
        --sys-root=*)
            SYS_ROOT=$(normalize_sys_root "${1#--sys-root=}")
            shift
            ;;
        --sys-root)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            SYS_ROOT=$(normalize_sys_root "$2")
            shift 2
            ;;
        --apply-all)
            ACTION="apply_all"
            shift
            ;;
        --reapply-net)
            ACTION="reapply_net"
            shift
            ;;
        --status)
            ACTION="status"
            shift
            ;;
        --self-test=*)
            run_selftest "${1#--self-test=}"
            exit 0
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            run_selftest "$2"
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$ACTION" in
    apply_all)
        tune_rcu_and_noise
        tune_memory_mthp_mglru
        tune_ufs_kyber
        tune_l3_devfreq_governor
        tune_net_bbr_cake
        tune_walt_thermal_and_boot_500ma
        printf 'OPT4_RUNTIME_TUNE_DONE rc=0\n'
        ;;
    reapply_net)
        tune_net_bbr_cake
        printf 'OPT4_RUNTIME_TUNE_DONE rc=0\n'
        ;;
    status)
        show_status
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
