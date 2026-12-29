#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# probe_new_h_cgroup_freeze.sh - One-click NEW-H (13s SUSPEND_MSG freeze race)
# cgroup v1 (/dev/frz) + cgroup v2 (cgroup.freeze / cgroup.events) boundary probe.
#
# Distinguishes objectively:
#   H1_STUCK_FROZEN    : Target/timeout PID is actually FROZEN/FREEZING in cgroup v1 or v2
#   H2_THAWED_IPC_RACE : Target/timeout PID(s) are THAWED in all hierarchies despite 13s timeout evidence
#   INCONCLUSIVE       : No target PIDs or timeout evidence resolved (fail-closed)
#
# POSIX / OHOS Toybox strict: zero local/[[/awk/sed/perl/\|/10#.
# Supports --sysroot <dir> and --hilog-file <file> for offline mock testing.

set -eu

SYSROOT=""
HILOG_FILE=""
PID_LIST=""
WHITELIST_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --sysroot)
            [ $# -ge 2 ] || { echo "ERROR: --sysroot requires path" >&2; exit 2; }
            SYSROOT="$2"
            shift 2
            ;;
        --sysroot=*)
            SYSROOT="${1#--sysroot=}"
            shift
            ;;
        --hilog-file)
            [ $# -ge 2 ] || { echo "ERROR: --hilog-file requires path" >&2; exit 2; }
            HILOG_FILE="$2"
            shift 2
            ;;
        --hilog-file=*)
            HILOG_FILE="${1#--hilog-file=}"
            shift
            ;;
        --pids)
            [ $# -ge 2 ] || { echo "ERROR: --pids requires comma-separated pids" >&2; exit 2; }
            PID_LIST="$2"
            shift 2
            ;;
        --pids=*)
            PID_LIST="${1#--pids=}"
            shift
            ;;
        --whitelist)
            [ $# -ge 2 ] || { echo "ERROR: --whitelist requires path" >&2; exit 2; }
            WHITELIST_FILE="$2"
            shift 2
            ;;
        --whitelist=*)
            WHITELIST_FILE="${1#--whitelist=}"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--sysroot DIR] [--hilog-file FILE] [--pids P1,P2] [--whitelist JSON]"
            exit 0
            ;;
        *)
            echo "ERROR: unknown arg: $1" >&2
            exit 2
            ;;
    esac
done

# Normalize SYSROOT (strip trailing slashes; "/" -> "")
while [ -n "$SYSROOT" ]; do
    case "$SYSROOT" in
        */) SYSROOT="${SYSROOT%/}" ;;
        *) break ;;
    esac
done

if [ -z "$WHITELIST_FILE" ]; then
    if [ -f "${SYSROOT}/vendor/etc/dijun/freezer_whitelist.json" ]; then
        WHITELIST_FILE="${SYSROOT}/vendor/etc/dijun/freezer_whitelist.json"
    fi
fi

read_first_line() {
    _rfl_out=""
    if [ -f "$1" ] && [ ! -p "$1" ]; then
        IFS= read -r _rfl_out < "$1" 2>/dev/null || true
    fi
    printf '%s' "$_rfl_out"
}

is_uint() {
    case "$1" in
        ""|*[!0123456789]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_whitelisted_name() {
    _iwn_name="$1"
    [ -n "$_iwn_name" ] || return 1
    if [ -n "$WHITELIST_FILE" ] && [ -f "$WHITELIST_FILE" ]; then
        if grep -qaF -- "\"${_iwn_name}\"" "$WHITELIST_FILE" 2>/dev/null; then
            return 0
        fi
    fi
    case "$_iwn_name" in
        com.huawei.hmos.hiviewcare|com.huawei.hmos.clock|com.huawei.hmos.applock|\
        com.huawei.hmos.ailifesvc|com.huawei.hmos.accountcontactsservice|\
        com.huawei.hmos.ecaengine|com.huawei.hmos.spamshield|com.huawei.hmos.meetimeservice|\
        com.huawei.hmos.parentcontrol|com.huawei.hmos.mms|com.huawei.hmos.cellbroadcast|\
        com.huawei.hmos.screenshot|com.huawei.hmos.intelligent|com.huawei.hmos.thememanager|\
        com.huawei.hmos.trustedring|com.huawei.hmos.screenrecorder|\
        dha_service|batterycare_service|huks_service|foundation|samgr|render_service|\
        resource_schedule_service|dijun_*)
            return 0
            ;;
    esac
    return 1
}

append_pid_unique() {
    _apu_pid="$1"
    is_uint "$_apu_pid" || return 0
    case " $RESOLVED_PIDS " in
        *" $_apu_pid "*) return 0 ;;
    esac
    if [ -z "$RESOLVED_PIDS" ]; then
        RESOLVED_PIDS="$_apu_pid"
    else
        RESOLVED_PIDS="$RESOLVED_PIDS $_apu_pid"
    fi
}

# 1. Resolve target PIDs from --pids and/or --hilog-file (both pid= and pid: in any order!)
TIMEOUT_HITS=0
RESOLVED_PIDS=""
EXPLICIT_TARGET_MODE=0

if [ -n "$PID_LIST" ]; then
    EXPLICIT_TARGET_MODE=1
    _old_ifs="$IFS"
    IFS=","
    for _p in $PID_LIST; do
        append_pid_unique "$_p"
    done
    IFS="$_old_ifs"
fi

if [ -n "$HILOG_FILE" ]; then
    EXPLICIT_TARGET_MODE=1
    if [ -f "$HILOG_FILE" ]; then
        while IFS= read -r _hl; do
            case "$_hl" in
                *"LifecycleDetectTimeoutProc"*|*"SUSPEND_MSG"*"try to freeze"*|*"TerminateApplication"*"timeout"*)
                    TIMEOUT_HITS=$((TIMEOUT_HITS + 1))
                    # Tokenize line so both pid=<N> and pid:<N> are captured in any order
                    _norm=$(printf '%s' "$_hl" | tr ',;()[]' '      ')
                    for _tok in $_norm; do
                        case "$_tok" in
                            pid=*)
                                _cand="${_tok#pid=}"
                                _cand="${_cand%%[!0123456789]*}"
                                append_pid_unique "$_cand"
                                ;;
                            pid:*)
                                _cand="${_tok#pid:}"
                                _cand="${_cand%%[!0123456789]*}"
                                append_pid_unique "$_cand"
                                ;;
                        esac
                    done
                    ;;
            esac
        done < "$HILOG_FILE"
    fi
fi

# 2. Count background /dev/frz/Frozen* PIDs; ONLY add them to RESOLVED_PIDS when
#    NEITHER --pids NOR --hilog-file was supplied (prevents unrelated frozen apps
#    from causing H2 false-positive H1_STUCK_FROZEN verdicts!).
UNRELATED_V1_FROZEN=0
for _fdir in "${SYSROOT}/dev/frz/Frozen" "${SYSROOT}/dev/frz/DeepFrozen" "${SYSROOT}/dev/frz/DeepFrozenTemporary"; do
    if [ -f "${_fdir}/cgroup.procs" ] && [ ! -p "${_fdir}/cgroup.procs" ]; then
        while IFS= read -r _fp; do
            is_uint "$_fp" || continue
            if [ "$EXPLICIT_TARGET_MODE" -eq 0 ]; then
                append_pid_unique "$_fp"
            else
                case " $RESOLVED_PIDS " in
                    *" $_fp "*) ;;
                    *) UNRELATED_V1_FROZEN=$((UNRELATED_V1_FROZEN + 1)) ;;
                esac
            fi
        done < "${_fdir}/cgroup.procs"
    fi
done

echo "NEW_H_PROBE_START sysroot=${SYSROOT:-/} target_mode=${EXPLICIT_TARGET_MODE} hilog_timeout_hits=${TIMEOUT_HITS} unrelated_v1_frozen=${UNRELATED_V1_FROZEN}"

if [ -z "$RESOLVED_PIDS" ]; then
    echo "NEW_H_SUMMARY checked=0 frozen=0 thawed=0 missing=0 whitelisted_frozen=0 unrelated_v1_frozen=${UNRELATED_V1_FROZEN}"
    echo "NEW_H_VERDICT=INCONCLUSIVE"
    exit 0
fi

CHECKED_CNT=0
FROZEN_CNT=0
THAWED_CNT=0
MISSING_CNT=0
WHITELISTED_FROZEN_CNT=0

check_pid_in_v1_dir() {
    _v1_dir="$1"
    _v1_pid="$2"
    [ -f "${_v1_dir}/cgroup.procs" ] || return 1
    while IFS= read -r _lp; do
        if [ "$_lp" = "$_v1_pid" ]; then
            return 0
        fi
    done < "${_v1_dir}/cgroup.procs"
    return 1
}

for _pid in $RESOLVED_PIDS; do
    _pdir="${SYSROOT}/proc/${_pid}"
    if [ ! -d "$_pdir" ]; then
        MISSING_CNT=$((MISSING_CNT + 1))
        echo "NEW_H_PID pid=${_pid} state=EXITED_OR_MISSING"
        continue
    fi
    CHECKED_CNT=$((CHECKED_CNT + 1))
    _comm=$(read_first_line "${_pdir}/comm")
    _cmdline=""
    if [ -f "${_pdir}/cmdline" ] && [ ! -p "${_pdir}/cmdline" ]; then
        _cmdline=$(tr '\0' ' ' < "${_pdir}/cmdline" 2>/dev/null || true)
        _cmdline="${_cmdline%% *}"
    fi
    _name="${_cmdline:-$_comm}"
    _wl=0
    if is_whitelisted_name "$_name" || is_whitelisted_name "$_comm"; then
        _wl=1
    fi
    _wchan=$(read_first_line "${_pdir}/wchan")

    _v1_state="NONE"
    _v1_grp="NONE"
    _v2_freeze="NONE"
    _v2_events_frozen="NONE"
    _v2_grp="NONE"
    _is_frozen=0

    # Parse /proc/<pid>/cgroup for v2 unified (0::) and v1 freezer (including comma-joined controllers!)
    if [ -f "${_pdir}/cgroup" ] && [ ! -p "${_pdir}/cgroup" ]; then
        while IFS= read -r _cgl; do
            case "$_cgl" in
                0::*)
                    _v2_grp="${_cgl#0::}"
                    ;;
                *:*:*)
                    _cg_rest="${_cgl#*:}"
                    _cg_ctrl="${_cg_rest%%:*}"
                    _cg_path="${_cg_rest#*:}"
                    case ",${_cg_ctrl}," in
                        *,freezer,*)
                            _v1_grp="$_cg_path"
                            ;;
                    esac
                    ;;
            esac
        done < "${_pdir}/cgroup"
    fi

    # Check cgroup v1 (/dev/frz)
    if [ "$_v1_grp" != "NONE" ] && [ -n "$_v1_grp" ] && [ "$_v1_grp" != "/" ]; then
        _v1_full="${SYSROOT}/dev/frz${_v1_grp}"
        if [ -f "${_v1_full}/freezer.state" ]; then
            _v1_state=$(read_first_line "${_v1_full}/freezer.state")
        fi
    fi
    if [ "$_v1_state" = "NONE" ]; then
        for _gname in Frozen DeepFrozen DeepFrozenTemporary Thawed; do
            _cand="${SYSROOT}/dev/frz/${_gname}"
            if check_pid_in_v1_dir "$_cand" "$_pid"; then
                _v1_grp="/${_gname}"
                _v1_state=$(read_first_line "${_cand}/freezer.state")
                [ -n "$_v1_state" ] || _v1_state="UNKNOWN"
                break
            fi
        done
    fi
    case "$_v1_state" in
        FROZEN|FREEZING) _is_frozen=1 ;;
    esac

    # Check cgroup v2 (/sys/fs/cgroup/unified or /sys/fs/cgroup)
    if [ "$_v2_grp" != "NONE" ] && [ -n "$_v2_grp" ]; then
        for _v2r in "${SYSROOT}/sys/fs/cgroup/unified" "${SYSROOT}/sys/fs/cgroup"; do
            _v2_dir="${_v2r}${_v2_grp}"
            if [ -f "${_v2_dir}/cgroup.freeze" ] || [ -f "${_v2_dir}/cgroup.events" ]; then
                if [ -f "${_v2_dir}/cgroup.freeze" ]; then
                    _v2_freeze=$(read_first_line "${_v2_dir}/cgroup.freeze")
                fi
                if [ -f "${_v2_dir}/cgroup.events" ]; then
                    while IFS= read -r _evl; do
                        case "$_evl" in
                            "frozen "*) _v2_events_frozen="${_evl#frozen }" ;;
                        esac
                    done < "${_v2_dir}/cgroup.events"
                fi
                break
            fi
        done
    fi
    if [ "$_v2_freeze" = "1" ] || [ "$_v2_events_frozen" = "1" ]; then
        _is_frozen=1
    fi

    if [ "$_is_frozen" -eq 1 ]; then
        FROZEN_CNT=$((FROZEN_CNT + 1))
        if [ "$_wl" -eq 1 ]; then
            WHITELISTED_FROZEN_CNT=$((WHITELISTED_FROZEN_CNT + 1))
        fi
        _pstate="FROZEN"
    else
        THAWED_CNT=$((THAWED_CNT + 1))
        _pstate="THAWED"
    fi

    echo "NEW_H_PID pid=${_pid} name=${_name:-unknown} whitelisted=${_wl} state=${_pstate} v1_grp=${_v1_grp} v1_state=${_v1_state} v2_grp=${_v2_grp} v2_freeze=${_v2_freeze} v2_events_frozen=${_v2_events_frozen} wchan=${_wchan:-none}"
done

echo "NEW_H_SUMMARY checked=${CHECKED_CNT} frozen=${FROZEN_CNT} thawed=${THAWED_CNT} missing=${MISSING_CNT} whitelisted_frozen=${WHITELISTED_FROZEN_CNT} unrelated_v1_frozen=${UNRELATED_V1_FROZEN}"

if [ "$FROZEN_CNT" -gt 0 ]; then
    echo "NEW_H_VERDICT=H1_STUCK_FROZEN"
elif [ "$CHECKED_CNT" -gt 0 ] && [ "$THAWED_CNT" -eq "$CHECKED_CNT" ]; then
    if [ "$TIMEOUT_HITS" -gt 0 ] || [ -n "$PID_LIST" ]; then
        echo "NEW_H_VERDICT=H2_THAWED_IPC_RACE"
    else
        echo "NEW_H_VERDICT=INCONCLUSIVE"
    fi
else
    echo "NEW_H_VERDICT=INCONCLUSIVE"
fi
