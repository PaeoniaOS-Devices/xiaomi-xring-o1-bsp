#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# R4P8-TRACK-R1 R2: Dual-namespace transactional reversible hotbind script
# Target runtime: HarmonyOS NEXT 7.0 (.130 SP10) mksh R59 + toybox 0.8.12
# Strictly zero awk, zero tr, zero grep \|, zero recursive-remove, zero remount,ro,bind.
#
# Usage:
#   sh hotbind_r4p8_r1_ril.sh --mount   [--bin <dijun_ril_bridge>] [--helper <dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
#   sh hotbind_r4p8_r1_ril.sh --unmount [--helper <dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
#   sh hotbind_r4p8_r1_ril.sh --status  [--helper <dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
#   sh hotbind_r4p8_r1_ril.sh --help

set -u

EXPECTED_BUILD_ID="fix-r4p8-r1-r2-gate-and-hotbind-20261213"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
[ -n "$SCRIPT_DIR" ] || SCRIPT_DIR="."

STATE_DIR="${DIJUN_HOTBIND_STATE_DIR:-/data/vendor/dijun/r4p8_r1_hotbind}"
refresh_state_paths() {
    BACKUP_DIR="${STATE_DIR}/backup"
    STAGE_BIN="${STATE_DIR}/dijun_ril_bridge"
    STAGE_BIN_SIDECAR="${DIJUN_HOTBIND_SIDECAR_STAGE:-$STAGE_BIN}"
    META_FILE="${STATE_DIR}/meta.env"
    MOUNT_FLAG="${STATE_DIR}/mounted.flag"
    SNAPSHOT_FILE="${STATE_DIR}/pre_mount_snapshot.env"
    LOCK_DIR="${STATE_DIR}/.hotbind.lock"
    NSCTL_LOCK_FILE="${STATE_DIR}/.nsctl.flock"
}
refresh_state_paths

HOST_TARGET="${DIJUN_HOTBIND_HOST_TARGET:-/vendor/bin/dijun_ril_bridge}"
SIDECAR_TARGET="/vendor/bin/dijun_ril_bridge"
STATUS_FILE="${DIJUN_HOTBIND_STATUS_FILE:-/data/vendor/dijun/ril_bridge.status}"
PROC_ROOT="${DIJUN_HOTBIND_PROC_ROOT:-/proc}"
MOUNTS_FILE="${DIJUN_HOTBIND_MOUNTS_FILE:-/proc/mounts}"
HOST_MOUNTINFO_FILE="${DIJUN_HOTBIND_HOST_MOUNTINFO:-}"
WAIT_SECS="${DIJUN_HOTBIND_WAIT_SECS:-12}"

SRC_BIN="${DIJUN_HOTBIND_SRC_BIN:-${SCRIPT_DIR}/dijun_ril_bridge}"
HELPER_BIN="${DIJUN_HOTBIND_NSCTL:-}"
ACTION=""

_LOCK_HELD=0
_TX_ROLLBACK_ARMED=0
_TX_HOST_MOUNTED=0
_TX_SIDECAR_TOUCHED=0
_TX_COMMITTED=0
_TX_HLP=""
_TX_SCP=""
_TX_ORIG_SC_SHA=""
_TX_WAIT_PID=""

log_i() { echo "[R4P8-R1-R2-HOTBIND] $*"; }
log_w() { echo "[R4P8-R1-R2-HOTBIND][WARN] $*" >&2; }
log_e() { echo "[R4P8-R1-R2-HOTBIND][ERR] $*" >&2; }

usage() {
    cat <<EOF
R4P8-TRACK-R1 R2 dijun_ril_bridge transactional hotbind tool (${EXPECTED_BUILD_ID})
Usage:
  $0 --mount   [--bin <path/to/dijun_ril_bridge>] [--helper <path/to/dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
  $0 --unmount [--helper <path/to/dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
  $0 --status  [--helper <path/to/dijun_sidecar_ril_nsctl>] [--state-dir <dir>]
  $0 --help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --mount|mount)
            ACTION="mount"
            ;;
        --unmount|unmount)
            ACTION="unmount"
            ;;
        --status|status)
            ACTION="status"
            ;;
        --bin)
            shift
            [ $# -gt 0 ] || { log_e "--bin requires a path"; exit 1; }
            SRC_BIN="$1"
            ;;
        --helper)
            shift
            [ $# -gt 0 ] || { log_e "--helper requires a path"; exit 1; }
            HELPER_BIN="$1"
            ;;
        --state-dir)
            shift
            [ $# -gt 0 ] || { log_e "--state-dir requires a path"; exit 1; }
            STATE_DIR="$1"
            refresh_state_paths
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            log_e "unknown option: $1"
            usage
            exit 1
            ;;
    esac
    shift
done

if [ -z "$ACTION" ]; then
    usage
    exit 1
fi

resolve_helper() {
    if [ -n "$HELPER_BIN" ] && [ -x "$HELPER_BIN" ]; then
        echo "$HELPER_BIN"
        return 0
    fi
    if [ -x "${SCRIPT_DIR}/dijun_sidecar_ril_nsctl" ]; then
        echo "${SCRIPT_DIR}/dijun_sidecar_ril_nsctl"
        return 0
    fi
    if [ -x "${STATE_DIR}/dijun_sidecar_ril_nsctl" ]; then
        echo "${STATE_DIR}/dijun_sidecar_ril_nsctl"
        return 0
    fi
    echo ""
    return 1
}

helper_supports_verify() {
    _h="$1"
    [ -n "$_h" ] && [ -x "$_h" ] || return 1
    "$_h" --help 2>/dev/null | grep -qF "verify " && return 0
    return 1
}

file_sha256() {
    _f="$1"
    if [ ! -f "$_f" ]; then
        echo "MISSING"
        return 1
    fi
    _out="$(sha256sum "$_f" 2>/dev/null)" || { echo "ERR"; return 1; }
    set -- $_out
    echo "$1"
    return 0
}

probe_secon() {
    _f="$1"
    if [ ! -e "$_f" ]; then
        echo "ABSENT"
        return 0
    fi
    _lz="$(ls -Z "$_f" 2>/dev/null || true)"
    if [ -n "$_lz" ]; then
        set -- $_lz
        if [ $# -ge 2 ] && [ "$1" != "?" ] && [ -n "$1" ]; then
            echo "$1"
            return 0
        fi
    fi
    echo "UNAVAILABLE"
    return 0
}

read_env_kv() {
    _file="$1"
    _key="$2"
    _def="${3:-}"
    if [ ! -r "$_file" ]; then
        echo "$_def"
        return 1
    fi
    while IFS= read -r _ln || [ -n "$_ln" ]; do
        case "$_ln" in
            "${_key}="*)
                echo "${_ln#${_key}=}"
                return 0
                ;;
        esac
    done < "$_file"
    echo "$_def"
    return 1
}

extract_kv() {
    _line="$1"
    _key="$2"
    for _tok in $_line; do
        case "$_tok" in
            "${_key}="*)
                echo "${_tok#${_key}=}"
                return 0
                ;;
        esac
    done
    echo "N/A"
    return 1
}

extract_text_kv() {
    _text="$1"
    _key="$2"
    _def="${3:-}"
    _res="$(printf '%s\n' "$_text" | grep -F "${_key}=" | head -n 1 || true)"
    if [ -n "$_res" ]; then
        extract_kv "$_res" "$_key"
        return 0
    fi
    echo "$_def"
    return 1
}

file_has_mountinfo_target() {
    _mi="$1"
    _tgt="$2"
    [ -r "$_mi" ] || return 1
    while IFS= read -r _line || [ -n "$_line" ]; do
        set -- $_line
        [ $# -ge 6 ] || continue
        if [ "$5" = "$_tgt" ]; then
            return 0
        fi
    done < "$_mi"
    return 1
}

file_has_mounts_target() {
    _mf="$1"
    _tgt="$2"
    [ -r "$_mf" ] || return 1
    while IFS= read -r _line || [ -n "$_line" ]; do
        set -- $_line
        [ $# -ge 2 ] || continue
        if [ "$2" = "$_tgt" ]; then
            return 0
        fi
    done < "$_mf"
    return 1
}

is_host_mounted() {
    if [ -n "$HOST_MOUNTINFO_FILE" ] && [ -r "$HOST_MOUNTINFO_FILE" ]; then
        file_has_mountinfo_target "$HOST_MOUNTINFO_FILE" "$HOST_TARGET" && return 0
        return 1
    fi
    if [ "$MOUNTS_FILE" = "/proc/mounts" ] && [ -r /proc/self/mountinfo ]; then
        file_has_mountinfo_target /proc/self/mountinfo "$HOST_TARGET" && return 0
        return 1
    fi
    file_has_mounts_target "$MOUNTS_FILE" "$HOST_TARGET"
}

find_first_pid() {
    _name="$1"
    if [ -n "${DIJUN_HOTBIND_FAKE_SCP_PID:-}" ] && [ "$_name" = "dijun_sidecar_init" ]; then
        echo "$DIJUN_HOTBIND_FAKE_SCP_PID"
        return 0
    fi
    if [ -n "${DIJUN_HOTBIND_FAKE_RIL_PID:-}" ] && [ "$_name" = "dijun_ril_bridge" ]; then
        echo "$DIJUN_HOTBIND_FAKE_RIL_PID"
        return 0
    fi
    _pids="$(pidof "$_name" 2>/dev/null || true)"
    if [ -n "$_pids" ]; then
        set -- $_pids
        echo "$1"
        return 0
    fi
    echo ""
    return 1
}

probe_sidecar_mounted() {
    _scp_in="$1"
    _hlp_in="$2"
    _ril_in="$3"
    if [ -n "$_hlp_in" ] && [ -n "$_scp_in" ]; then
        _st_out="$("$_hlp_in" status "$_scp_in" "${_ril_in:-0}" 2>/dev/null || true)"
        _v="$(extract_text_kv "$_st_out" "SIDECAR_MOUNTED" "")"
        if [ "$_v" = "0" ] || [ "$_v" = "1" ]; then
            echo "$_v"
            return 0
        fi
    fi
    if [ -n "$_scp_in" ] && [ -r "${PROC_ROOT}/${_scp_in}/mountinfo" ]; then
        if file_has_mountinfo_target "${PROC_ROOT}/${_scp_in}/mountinfo" "$SIDECAR_TARGET"; then
            echo "1"
        else
            echo "0"
        fi
        return 0
    fi
    if [ -n "$_scp_in" ] && [ -r "${PROC_ROOT}/${_scp_in}/mounts" ]; then
        if file_has_mounts_target "${PROC_ROOT}/${_scp_in}/mounts" "$SIDECAR_TARGET"; then
            echo "1"
        else
            echo "0"
        fi
        return 0
    fi
    echo "-1"
    return 1
}

classify_dual_ns_state() {
    _flag_in="$1"
    _host_in="$2"
    _sc_in="$3"
    _mode_in="$4"
    _host_exp_in="$5"

    if [ "$_host_in" = "0" ] && [ "$_sc_in" != "1" ] && [ "$_flag_in" = "0" ]; then
        echo "CLEAN"
        return 0
    fi
    if [ "$_host_in" = "1" ] && [ "$_sc_in" = "1" ]; then
        if [ "$_flag_in" = "1" ]; then
            echo "ACTIVE"
        else
            echo "STALE_FLAG"
        fi
        return 0
    fi
    if [ "$_host_in" = "1" ] && [ "$_sc_in" != "1" ]; then
        if [ "$_flag_in" = "1" ] && [ "$_mode_in" = "nsenter_exec" ]; then
            echo "ACTIVE"
        else
            echo "HALF_HOST_ONLY"
        fi
        return 0
    fi
    if [ "$_host_in" = "0" ] && [ "$_sc_in" = "1" ]; then
        if [ "$_flag_in" = "1" ] && [ "$_host_exp_in" = "0" ]; then
            echo "ACTIVE"
        else
            echo "HALF_SIDECAR_ONLY"
        fi
        return 0
    fi
    echo "STALE_FLAG"
}

is_positive_int() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
        *) [ "$1" -gt 1 ] 2>/dev/null && return 0 ;;
    esac
    return 1
}

release_lock() {
    _rel_rc=$?
    if [ "$_LOCK_HELD" = "1" ]; then
        rm -f "${LOCK_DIR}/pid" "${LOCK_DIR}/pid.tmp" 2>/dev/null || true
        rmdir "$LOCK_DIR" 2>/dev/null || true
        _LOCK_HELD=0
    fi
    return "$_rel_rc"
}

acquire_lock() {
    mkdir -p "$STATE_DIR" || { log_e "mkdir ${STATE_DIR} failed"; exit 6; }
    chmod 0755 "$STATE_DIR" 2>/dev/null || true

    _try=0
    while [ "$_try" -lt 2 ]; do
        if mkdir "$LOCK_DIR" 2>/dev/null; then
            echo "$$" > "${LOCK_DIR}/pid.tmp" && mv "${LOCK_DIR}/pid.tmp" "${LOCK_DIR}/pid"
            _LOCK_HELD=1
            trap 'release_lock' EXIT
            return 0
        fi
        _owner=""
        if [ -r "${LOCK_DIR}/pid" ]; then
            read -r _owner < "${LOCK_DIR}/pid" 2>/dev/null || _owner=""
        else
            sleep 1
            if [ -r "${LOCK_DIR}/pid" ]; then
                read -r _owner < "${LOCK_DIR}/pid" 2>/dev/null || _owner=""
            fi
        fi
        if [ -n "$_owner" ] && is_positive_int "$_owner" && kill -0 "$_owner" 2>/dev/null; then
            echo "HOTBIND_LOCK_BUSY=1 OWNER_PID=${_owner}"
            log_e "hotbind transaction lock held by live pid=${_owner} (${LOCK_DIR})"
            exit 15
        fi
        log_w "recovering stale hotbind lock (owner=${_owner:-NONE})"
        rm -f "${LOCK_DIR}/pid" "${LOCK_DIR}/pid.tmp" 2>/dev/null || true
        rmdir "$LOCK_DIR" 2>/dev/null || {
            echo "HOTBIND_LOCK_BUSY=1 OWNER_PID=${_owner:-UNKNOWN}"
            log_e "cannot remove contended lock ${LOCK_DIR}"
            exit 15
        }
        _try=$(( _try + 1 ))
    done
    echo "HOTBIND_LOCK_BUSY=1 OWNER_PID=UNKNOWN"
    log_e "failed acquiring ${LOCK_DIR}"
    exit 15
}

hex_has_bit4() {
    _v="$1"
    case "$_v" in
        0x*|0X*)
            _masked=$(( (_v) & 4 )) 2>/dev/null || return 1
            if [ "$_masked" -ne 0 ]; then
                return 0
            fi
            ;;
    esac
    return 1
}

require_root() {
    if [ "${DIJUN_HOTBIND_ALLOW_NONROOT:-0}" = "1" ]; then
        return 0
    fi
    _uid="$(id -u 2>/dev/null || echo 1)"
    if [ "$_uid" != "0" ]; then
        log_e "root required for --${ACTION} (uid=${_uid})"
        exit 2
    fi
}

enroll_cgroups_shell() {
    _pid="$1"
    [ -n "$_pid" ] || return 0
    for _cg in /dev/frz/dijun_sidecar/cgroup.procs \
               /dev/pids/dijun_sidecar/cgroup.procs \
               /sys/fs/cgroup/dijun_sidecar/cgroup.procs \
               /dev/cg2_bpf/dijun_sidecar/cgroup.procs; do
        if [ -w "$_cg" ]; then
            echo "$_pid" > "$_cg" 2>/dev/null || true
        fi
    done
}

stop_pid_gentle() {
    _pid="$1"
    [ -n "$_pid" ] || return 0
    if ! kill -0 "$_pid" 2>/dev/null; then
        return 0
    fi
    kill -TERM "$_pid" 2>/dev/null || true
    _w=0
    while [ "$_w" -lt 6 ]; do
        if ! kill -0 "$_pid" 2>/dev/null; then
            return 0
        fi
        sleep 1
        _w=$(( _w + 1 ))
    done
    kill -KILL "$_pid" 2>/dev/null || true
    sleep 1
    return 0
}

binary_has_build_id() {
    _bin="$1"
    _id="$2"
    if command -v strings >/dev/null 2>&1; then
        strings "$_bin" 2>/dev/null | grep -qF "$_id" && return 0
        return 1
    fi
    grep -qaF "$_id" "$_bin" 2>/dev/null
}

print_ril_status_summary() {
    if [ ! -r "$STATUS_FILE" ]; then
        log_w "status file not readable: ${STATUS_FILE}"
        echo "RIL_STATUS_READABLE=0"
        return 1
    fi
    _hdr_line="$(grep -E '^build_id=' "$STATUS_FILE" 2>/dev/null | head -n 1 || true)"
    _s0_line="$(grep -E '^slot0_sim=' "$STATUS_FILE" 2>/dev/null | head -n 1 || true)"
    _s1_line="$(grep -E '^slot1_sim=' "$STATUS_FILE" 2>/dev/null | head -n 1 || true)"

    _bid="$(extract_kv "$_hdr_line" "build_id")"
    echo "RIL_STATUS_READABLE=1"
    echo "RIL_BUILD_ID=${_bid}"

    for _idx in 0 1; do
        if [ "$_idx" = "0" ]; then
            _ln="$_s0_line"
        else
            _ln="$_s1_line"
        fi
        [ -n "$_ln" ] || continue
        _sim="$(extract_kv "$_ln" "slot${_idx}_sim")"
        _cs="$(extract_kv "$_ln" "cs")"
        _ps="$(extract_kv "$_ln" "ps")"
        _ims="$(extract_kv "$_ln" "ims_reg")"
        _tech="$(extract_kv "$_ln" "ims_tech")"
        _vonr="$(extract_kv "$_ln" "vonr")"
        _vat="$(extract_kv "$_ln" "vonr_at")"
        _bar="$(extract_kv "$_ln" "vonr_bar")"
        _sip="$(extract_kv "$_ln" "sms_ip")"
        _xsms="$(extract_kv "$_ln" "xm_sms")"
        _prb="$(extract_kv "$_ln" "sms_probe")"
        _ext="$(extract_kv "$_ln" "xm_ext")"
        _sanc="$(extract_kv "$_ln" "sa_no_cs")"
        _sgate="$(extract_kv "$_ln" "sms_gate")"
        echo "SLOT${_idx}: sim=${_sim} cs=${_cs} ps=${_ps} ims_reg=${_ims} ims_tech=${_tech} vonr=${_vonr} vonr_at=${_vat} vonr_bar=${_bar} sms_ip=${_sip} xm_sms=${_xsms} sms_probe=${_prb} xm_ext=${_ext} sa_no_cs=${_sanc} sms_gate=${_sgate}"
        _is_sa_cs=0
        case "$_cs" in
            */0|*/12) _is_sa_cs=1 ;;
        esac
        if [ "$_sim" = "1" ] && { [ "$_ps" = "1/12" ] || [ "$_ps" = "5/12" ]; } && [ "$_is_sa_cs" = "1" ]; then
            _vonr_ok=0
            _sms_ok=0
            if [ "$_ims" = "1" ] && [ "$_vonr" = "1/1" ] && [ "$_vat" = "1" ]; then
                _vonr_ok=1
            fi
            if [ "$_sip" = "1" ] && [ "$_xsms" = "1" ] && hex_has_bit4 "$_ext"; then
                _sms_ok=1
            fi
            if [ "$_vonr_ok" = "1" ] && [ "$_sms_ok" = "1" ]; then
                echo "SLOT${_idx}_5GSA_VONR_SMS_VERIFY=PASS"
            else
                echo "SLOT${_idx}_5GSA_VONR_SMS_VERIFY=PENDING_OR_WARN (vonr_ok=${_vonr_ok} sms_ok=${_sms_ok})"
            fi
        elif [ "$_sim" = "1" ]; then
            if [ "$_xsms" = "0" ]; then
                echo "SLOT${_idx}_NON5GSA_CSFB_VERIFY=LEGACY_CS_PROTECTED (cs=${_cs} ps=${_ps} xm_sms=0)"
            else
                echo "SLOT${_idx}_NON5GSA_CSFB_VERIFY=WARN_STALE_XM_SMS (cs=${_cs} ps=${_ps} xm_sms=${_xsms})"
            fi
        fi
    done
    return 0
}

do_status() {
    # Strictly lock-free and read-only (never creates STATE_DIR or lock).
    _scp="$(find_first_pid dijun_sidecar_init || true)"
    _ril="$(find_first_pid dijun_ril_bridge || true)"
    _hlp="$(resolve_helper || true)"
    _host_mnt=0
    is_host_mounted && _host_mnt=1
    _flag_v="$( [ -f "$MOUNT_FLAG" ] && echo 1 || echo 0 )"
    _mode_v="$(read_env_kv "$META_FILE" "HOTBIND_MODE" "NONE")"
    _hb_exp="$(read_env_kv "$META_FILE" "HOTBIND_HOST_BOUND" "1")"
    _sc_mnt="$(probe_sidecar_mounted "$_scp" "$_hlp" "$_ril" || true)"
    _dual_st="$(classify_dual_ns_state "$_flag_v" "$_host_mnt" "$_sc_mnt" "$_mode_v" "$_hb_exp")"

    _lock_active=0
    if [ -d "$LOCK_DIR" ]; then
        _lpid=""
        [ -r "${LOCK_DIR}/pid" ] && read -r _lpid < "${LOCK_DIR}/pid" 2>/dev/null || _lpid=""
        if [ -n "$_lpid" ] && is_positive_int "$_lpid" && kill -0 "$_lpid" 2>/dev/null; then
            _lock_active=1
        fi
    fi

    echo "HOTBIND_STATE_DIR=${STATE_DIR}"
    echo "DUAL_NS_STATE=${_dual_st}"
    echo "HOTBIND_LOCK_ACTIVE=${_lock_active}"
    echo "HOTBIND_MOUNT_FLAG=${_flag_v}"
    echo "PRE_MOUNT_SNAPSHOT_PRESENT=$( [ -f "$SNAPSHOT_FILE" ] && echo 1 || echo 0 )"
    echo "HOST_TARGET=${HOST_TARGET}"
    echo "HOST_MOUNTED=${_host_mnt}"
    echo "HOST_TARGET_SHA256=$(file_sha256 "$HOST_TARGET" || true)"
    echo "HOST_TARGET_SECON=$(probe_secon "$HOST_TARGET")"
    echo "SIDECAR_INIT_PID=${_scp:-NONE}"
    echo "SIDECAR_RIL_PID=${_ril:-NONE}"
    echo "SIDECAR_MOUNTED_PROBE=${_sc_mnt}"
    if [ -n "$_scp" ] && [ -r "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}" ]; then
        echo "SIDECAR_TARGET_SHA256=$(file_sha256 "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}" || true)"
        echo "SIDECAR_TARGET_SECON=$(probe_secon "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}")"
    fi
    if [ -n "$_hlp" ] && [ -n "$_scp" ]; then
        "$_hlp" status "$_scp" "${_ril:-0}" || true
    fi
    if [ -f "$META_FILE" ]; then
        echo "META_PRESENT=1"
        cat "$META_FILE"
    else
        echo "META_PRESENT=0"
    fi
    print_ril_status_summary || true
}

rollback_mount_tx() {
    _TX_ROLLBACK_ARMED=0
    if [ -n "$_TX_WAIT_PID" ]; then
        kill -KILL "$_TX_WAIT_PID" 2>/dev/null || true
        wait "$_TX_WAIT_PID" 2>/dev/null || true
        _TX_WAIT_PID=""
    fi

    if [ "$_TX_SIDECAR_TOUCHED" = "1" ] && [ -n "$_TX_SCP" ]; then
        if [ -n "$_TX_HLP" ]; then
            if [ -n "$_TX_ORIG_SC_SHA" ] && [ "$_TX_ORIG_SC_SHA" != "ABSENT" ] && [ "$_TX_ORIG_SC_SHA" != "MISSING" ]; then
                "$_TX_HLP" unmount "$_TX_SCP" "0" --expect-orig-sha256 "$_TX_ORIG_SC_SHA" >/dev/null 2>&1 || \
                    "$_TX_HLP" unmount "$_TX_SCP" "0" >/dev/null 2>&1 || true
            else
                "$_TX_HLP" unmount "$_TX_SCP" "0" >/dev/null 2>&1 || true
            fi
        fi
    fi

    if [ "$_TX_HOST_MOUNTED" = "1" ] || is_host_mounted; then
        if [ "${DIJUN_HOTBIND_SKIP_HOST_MOUNT:-0}" != "1" ]; then
            umount "$HOST_TARGET" 2>/dev/null || umount -l "$HOST_TARGET" 2>/dev/null || true
        fi
    fi

    rm -f "$STAGE_BIN" "${STAGE_BIN}.tmp.$$" "${META_FILE}.tmp.$$" "$MOUNT_FLAG" "$META_FILE" 2>/dev/null || true

    _rb_ok=1
    if [ "${DIJUN_HOTBIND_SKIP_HOST_MOUNT:-0}" != "1" ] && is_host_mounted; then
        _rb_ok=0
    fi
    if [ "$_rb_ok" = "1" ]; then
        echo "HOTBIND_ROLLBACK_RESULT=PASS"
    else
        echo "HOTBIND_ROLLBACK_RESULT=FAIL"
    fi
}

tx_abort_signal() {
    _sig="$1"
    trap '' INT TERM HUP
    trap - EXIT
    log_e "received signal ${_sig} mid-transaction; rolling back cleanly"
    if [ "$_TX_ROLLBACK_ARMED" = "1" ] && [ "$_TX_COMMITTED" = "0" ]; then
        rollback_mount_tx
    fi
    release_lock
    case "$_sig" in
        INT)  exit 130 ;;
        HUP)  exit 129 ;;
        *)    exit 143 ;;
    esac
}

do_mount() {
    require_root
    if [ ! -e "$SRC_BIN" ] || [ -L "$SRC_BIN" ] || [ ! -f "$SRC_BIN" ]; then
        log_e "invalid source binary (missing, symlink, or non-regular): ${SRC_BIN}"
        exit 3
    fi

    _perm="$(stat -c '%a' "$SRC_BIN" 2>/dev/null || echo "")"
    case "$_perm" in
        *[2367])
            log_e "source binary is world-writable mode=${_perm}: ${SRC_BIN}"
            exit 3
            ;;
    esac

    _hlp="$(resolve_helper || true)"
    if helper_supports_verify "$_hlp"; then
        if ! "$_hlp" verify "$SRC_BIN" --expect-build-id "$EXPECTED_BUILD_ID"; then
            log_e "nsctl pre-mount snapshot verification failed for ${SRC_BIN}"
            exit 3
        fi
    else
        if [ ! -x "$SRC_BIN" ]; then
            log_e "source binary missing executable bits: ${SRC_BIN}"
            exit 3
        fi
        if ! binary_has_build_id "$SRC_BIN" "$EXPECTED_BUILD_ID"; then
            log_e "source binary missing expected build_id ${EXPECTED_BUILD_ID}: ${SRC_BIN}"
            exit 3
        fi
    fi

    _src_sha="$(file_sha256 "$SRC_BIN")"
    if [ -z "$_src_sha" ] || [ "$_src_sha" = "MISSING" ] || [ "$_src_sha" = "ERR" ]; then
        log_e "failed computing sha256 of ${SRC_BIN}"
        exit 3
    fi

    acquire_lock

    _scp="$(find_first_pid dijun_sidecar_init || true)"
    _old_ril="$(find_first_pid dijun_ril_bridge || true)"
    _host_mnt=0
    is_host_mounted && _host_mnt=1
    _flag_v="$( [ -f "$MOUNT_FLAG" ] && echo 1 || echo 0 )"
    _mode_v="$(read_env_kv "$META_FILE" "HOTBIND_MODE" "NONE")"
    _hb_exp="$(read_env_kv "$META_FILE" "HOTBIND_HOST_BOUND" "1")"
    _sc_mnt="$(probe_sidecar_mounted "$_scp" "$_hlp" "$_old_ril" || true)"
    _dual_st="$(classify_dual_ns_state "$_flag_v" "$_host_mnt" "$_sc_mnt" "$_mode_v" "$_hb_exp")"

    case "$_dual_st" in
        ACTIVE)
            log_e "hotbind already active (DUAL_NS_STATE=ACTIVE); run --unmount first"
            exit 4
            ;;
        HALF_HOST_ONLY|HALF_SIDECAR_ONLY|STALE_FLAG)
            log_e "inconsistent hotbind state DUAL_NS_STATE=${_dual_st}; run --unmount to recover cleanly first"
            exit 14
            ;;
        CLEAN)
            ;;
    esac

    if [ -z "$_scp" ]; then
        log_e "dijun_sidecar_init is not running; cannot enter Sidecar namespace"
        exit 5
    fi

    if [ "${DIJUN_HOTBIND_ALLOW_NONROOT:-0}" != "1" ]; then
        case "$STAGE_BIN_SIDECAR" in
            /data/vendor/dijun/*) ;;
            *) log_w "stage path ${STAGE_BIN_SIDECAR} is outside /data/vendor/dijun/ (Sidecar only bind-mounts /data/vendor/dijun)" ;;
        esac
    fi

    mkdir -p "$STATE_DIR" "$BACKUP_DIR" || { log_e "mkdir ${STATE_DIR} failed"; exit 6; }
    chmod 0755 "$STATE_DIR" "$BACKUP_DIR" 2>/dev/null || true

    _host_orig_sha="ABSENT"
    _host_orig_secon="ABSENT"
    _sc_orig_sha="ABSENT"
    _sc_orig_secon="ABSENT"

    if [ -f "$HOST_TARGET" ]; then
        _host_orig_sha="$(file_sha256 "$HOST_TARGET")"
        _host_orig_secon="$(probe_secon "$HOST_TARGET")"
        if [ ! -f "${BACKUP_DIR}/host_dijun_ril_bridge.orig" ]; then
            cp -p "$HOST_TARGET" "${BACKUP_DIR}/host_dijun_ril_bridge.orig" || {
                log_e "failed backing up host ${HOST_TARGET}"
                exit 6
            }
        fi
    fi
    if [ -f "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}" ]; then
        _sc_orig_sha="$(file_sha256 "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}")"
        _sc_orig_secon="$(probe_secon "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}")"
        if [ ! -f "${BACKUP_DIR}/sidecar_dijun_ril_bridge.orig" ]; then
            cp -p "${PROC_ROOT}/${_scp}/root${SIDECAR_TARGET}" "${BACKUP_DIR}/sidecar_dijun_ril_bridge.orig" || {
                log_e "failed backing up Sidecar ${SIDECAR_TARGET}"
                exit 6
            }
        fi
    fi

    cat > "${SNAPSHOT_FILE}.tmp.$$" <<EOF
PRE_MOUNT_BUILD_ID=${EXPECTED_BUILD_ID}
PRE_MOUNT_SRC_SHA256=${_src_sha}
PRE_MOUNT_SRC_MODE=${_perm:-0755}
PRE_MOUNT_SRC_SECON=$(probe_secon "$SRC_BIN")
HOST_ORIG_SHA256=${_host_orig_sha}
HOST_ORIG_SECON=${_host_orig_secon}
SIDECAR_ORIG_SHA256=${_sc_orig_sha}
SIDECAR_ORIG_SECON=${_sc_orig_secon}
SIDECAR_INIT_PID_AT_SNAP=${_scp}
EOF
    mv "${SNAPSHOT_FILE}.tmp.$$" "$SNAPSHOT_FILE" || { log_e "failed writing ${SNAPSHOT_FILE}"; exit 6; }

    _stage_tmp="${STAGE_BIN}.tmp.$$"
    cp "$SRC_BIN" "$_stage_tmp" || { rm -f "$_stage_tmp"; log_e "failed staging ${_stage_tmp}"; exit 6; }
    chmod 0755 "$_stage_tmp" || { rm -f "$_stage_tmp"; log_e "chmod 0755 ${_stage_tmp} failed"; exit 6; }
    chown 0:2000 "$_stage_tmp" 2>/dev/null || true
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:dijun_ril_bridge_exec:s0 "$_stage_tmp" 2>/dev/null || true
    fi
    _stage_sha="$(file_sha256 "$_stage_tmp")"
    if [ "$_stage_sha" != "$_src_sha" ]; then
        log_e "staged sha256 mismatch (src=${_src_sha} stage=${_stage_sha})"
        rm -f "$_stage_tmp"
        exit 6
    fi
    mv "$_stage_tmp" "$STAGE_BIN" || { rm -f "$_stage_tmp"; log_e "mv staged binary failed"; exit 6; }

    _TX_ROLLBACK_ARMED=1
    _TX_HLP="$_hlp"
    _TX_SCP="$_scp"
    _TX_ORIG_SC_SHA="$_sc_orig_sha"
    trap 'tx_abort_signal INT' INT
    trap 'tx_abort_signal TERM' TERM
    trap 'tx_abort_signal HUP' HUP

    _host_bound=0
    if [ "${DIJUN_HOTBIND_SKIP_HOST_MOUNT:-0}" != "1" ]; then
        if [ ! -f "$HOST_TARGET" ]; then
            log_e "host target missing: ${HOST_TARGET}"
            rollback_mount_tx
            exit 7
        fi
        if mount -o bind "$STAGE_BIN" "$HOST_TARGET"; then
            _host_bound=1
            _TX_HOST_MOUNTED=1
        else
            log_e "host mount -o bind ${HOST_TARGET} failed (fail-closed before Sidecar mount)"
            rollback_mount_tx
            exit 7
        fi
    fi

    _mode="nsctl_bind"
    if [ -n "$_hlp" ]; then
        if [ "$_hlp" != "${STATE_DIR}/dijun_sidecar_ril_nsctl" ]; then
            cp "$_hlp" "${STATE_DIR}/dijun_sidecar_ril_nsctl" 2>/dev/null || true
            chmod 0755 "${STATE_DIR}/dijun_sidecar_ril_nsctl" 2>/dev/null || true
        fi
        log_i "applying Sidecar MS_BIND + respawn via ${_hlp} (scp=${_scp} old_ril=${_old_ril:-0})"
        _TX_SIDECAR_TOUCHED=1
        _ns_rc=0
        if helper_supports_verify "$_hlp"; then
            if [ -n "$_sc_orig_sha" ] && [ "$_sc_orig_sha" != "ABSENT" ] && [ "$_sc_orig_sha" != "MISSING" ]; then
                "$_hlp" mount "$_scp" "$STAGE_BIN_SIDECAR" "${_old_ril:-0}" \
                    --expect-sha256 "$_stage_sha" \
                    --expect-build-id "$EXPECTED_BUILD_ID" \
                    --expect-orig-sha256 "$_sc_orig_sha" \
                    --lock-file "$NSCTL_LOCK_FILE" || _ns_rc=$?
            else
                "$_hlp" mount "$_scp" "$STAGE_BIN_SIDECAR" "${_old_ril:-0}" \
                    --expect-sha256 "$_stage_sha" \
                    --expect-build-id "$EXPECTED_BUILD_ID" \
                    --lock-file "$NSCTL_LOCK_FILE" || _ns_rc=$?
            fi
        else
            "$_hlp" mount "$_scp" "$STAGE_BIN_SIDECAR" "${_old_ril:-0}" || _ns_rc=$?
        fi
        if [ "$_ns_rc" -ne 0 ]; then
            log_e "helper Sidecar mount failed rc=${_ns_rc}; rolling back dual-namespace tx"
            rollback_mount_tx
            exit 7
        fi
    else
        _mode="nsenter_exec"
        log_w "dijun_sidecar_ril_nsctl not found; using pure-shell nsenter fallback (Sidecar lacks /system/bin/mount)"
        _nsenter_cmd="$(command -v nsenter 2>/dev/null || true)"
        _setsid_cmd="$(command -v setsid 2>/dev/null || true)"
        if [ -z "$_nsenter_cmd" ]; then
            log_e "neither dijun_sidecar_ril_nsctl nor nsenter available; rolling back"
            rollback_mount_tx
            exit 7
        fi
        stop_pid_gentle "${_old_ril:-}"
        if [ -n "$_setsid_cmd" ]; then
            PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                "$_setsid_cmd" "$_nsenter_cmd" -t "$_scp" -m -- "$STAGE_BIN_SIDECAR" </dev/null >/dev/null 2>&1 &
        else
            PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                "$_nsenter_cmd" -t "$_scp" -m -- "$STAGE_BIN_SIDECAR" </dev/null >/dev/null 2>&1 &
        fi
        _new_pid=$!
        enroll_cgroups_shell "$_new_pid"
        sleep 2
        if ! kill -0 "$_new_pid" 2>/dev/null; then
            log_e "nsenter fallback process exited early; restoring stock ${SIDECAR_TARGET} and rolling back host"
            if [ -n "$_setsid_cmd" ]; then
                PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                    "$_setsid_cmd" "$_nsenter_cmd" -t "$_scp" -m -- "$SIDECAR_TARGET" </dev/null >/dev/null 2>&1 &
            else
                PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                    "$_nsenter_cmd" -t "$_scp" -m -- "$SIDECAR_TARGET" </dev/null >/dev/null 2>&1 &
            fi
            enroll_cgroups_shell "$!"
            rollback_mount_tx
            exit 8
        fi
    fi

    if [ -n "${DIJUN_HOTBIND_HOLD_BEFORE_COMMIT_SECS:-}" ] && [ "${DIJUN_HOTBIND_HOLD_BEFORE_COMMIT_SECS}" -gt 0 ] 2>/dev/null; then
        log_i "HOLD_BEFORE_COMMIT=${DIJUN_HOTBIND_HOLD_BEFORE_COMMIT_SECS}s"
        sleep "${DIJUN_HOTBIND_HOLD_BEFORE_COMMIT_SECS}" &
        _TX_WAIT_PID=$!
        wait "$_TX_WAIT_PID" 2>/dev/null || true
        _TX_WAIT_PID=""
    fi

    cat > "${META_FILE}.tmp.$$" <<EOF
HOTBIND_MODE=${_mode}
HOTBIND_HOST_BOUND=${_host_bound}
HOTBIND_NEW_SHA256=${_stage_sha}
HOTBIND_HOST_ORIG_SHA256=${_host_orig_sha}
HOTBIND_SIDECAR_ORIG_SHA256=${_sc_orig_sha}
HOTBIND_BUILD_ID=${EXPECTED_BUILD_ID}
EOF
    mv "${META_FILE}.tmp.$$" "$META_FILE" || {
        log_e "failed committing ${META_FILE}; rolling back"
        rollback_mount_tx
        exit 6
    }
    echo "1" > "${MOUNT_FLAG}.tmp.$$" && mv "${MOUNT_FLAG}.tmp.$$" "$MOUNT_FLAG" || {
        log_e "failed committing ${MOUNT_FLAG}; rolling back"
        rollback_mount_tx
        exit 6
    }
    _TX_COMMITTED=1
    _TX_ROLLBACK_ARMED=0
    trap - INT TERM HUP

    _w=0
    _seen_new=0
    while [ "$_w" -lt "$WAIT_SECS" ]; do
        if [ -r "$STATUS_FILE" ] && grep -qF "build_id=${EXPECTED_BUILD_ID}" "$STATUS_FILE" 2>/dev/null; then
            _seen_new=1
            break
        fi
        sleep 1
        _w=$(( _w + 1 ))
    done
    if [ "$_seen_new" = "1" ]; then
        log_i "verified live status build_id=${EXPECTED_BUILD_ID}"
    else
        log_w "status file did not refresh build_id within ${WAIT_SECS}s (check --status after modem settles)"
    fi
    do_status
    echo "HOTBIND_MOUNT_RESULT=PASS"
}

do_unmount() {
    require_root
    acquire_lock

    _scp="$(find_first_pid dijun_sidecar_init || true)"
    _cur_ril="$(find_first_pid dijun_ril_bridge || true)"
    _hlp="$(resolve_helper || true)"
    _host_mnt=0
    is_host_mounted && _host_mnt=1
    _flag_v="$( [ -f "$MOUNT_FLAG" ] && echo 1 || echo 0 )"
    _mode_v="$(read_env_kv "$META_FILE" "HOTBIND_MODE" "NONE")"
    _hb_exp="$(read_env_kv "$META_FILE" "HOTBIND_HOST_BOUND" "1")"
    _sc_orig_sha="$(read_env_kv "$META_FILE" "HOTBIND_SIDECAR_ORIG_SHA256" "")"
    _host_orig_sha="$(read_env_kv "$META_FILE" "HOTBIND_HOST_ORIG_SHA256" "")"
    _sc_mnt="$(probe_sidecar_mounted "$_scp" "$_hlp" "$_cur_ril" || true)"
    _dual_st="$(classify_dual_ns_state "$_flag_v" "$_host_mnt" "$_sc_mnt" "$_mode_v" "$_hb_exp")"

    if [ "$_dual_st" = "CLEAN" ] && [ ! -e "$STAGE_BIN" ] && [ ! -e "$META_FILE" ]; then
        echo "HOTBIND_UNMOUNT_STATE=IDEMPOTENT_CLEAN"
        log_i "dual namespaces already CLEAN; preserving live stock dijun_ril_bridge (pid=${_cur_ril:-NONE})"
        do_status
        echo "HOTBIND_UNMOUNT_RESULT=PASS"
        return 0
    fi

    _umnt_label="RESTORED"
    case "$_dual_st" in
        HALF_HOST_ONLY|HALF_SIDECAR_ONLY|STALE_FLAG)
            _umnt_label="RECOVERED_HALF_MOUNT"
            log_w "recovering non-clean state DUAL_NS_STATE=${_dual_st}"
            ;;
    esac

    if [ -n "$_scp" ]; then
        if [ -n "$_hlp" ]; then
            if [ "$_sc_mnt" = "1" ] || [ "$_mode_v" != "nsenter_exec" ] || [ "$_dual_st" != "CLEAN" ]; then
                log_i "unmounting Sidecar + checking stock dijun_ril_bridge via ${_hlp} (scp=${_scp} cur_ril=${_cur_ril:-0})"
                if [ -n "$_sc_orig_sha" ] && [ "$_sc_orig_sha" != "ABSENT" ] && [ "$_sc_orig_sha" != "MISSING" ] && helper_supports_verify "$_hlp"; then
                    if ! "$_hlp" unmount "$_scp" "${_cur_ril:-0}" --expect-orig-sha256 "$_sc_orig_sha" --lock-file "$NSCTL_LOCK_FILE"; then
                        log_e "helper Sidecar unmount failed"
                        exit 7
                    fi
                elif helper_supports_verify "$_hlp"; then
                    if ! "$_hlp" unmount "$_scp" "${_cur_ril:-0}" --lock-file "$NSCTL_LOCK_FILE"; then
                        log_e "helper Sidecar unmount failed"
                        exit 7
                    fi
                else
                    if ! "$_hlp" unmount "$_scp" "${_cur_ril:-0}"; then
                        log_e "helper Sidecar unmount failed"
                        exit 7
                    fi
                fi
            fi
        else
            log_w "dijun_sidecar_ril_nsctl not found; using pure-shell nsenter restore"
            _nsenter_cmd="$(command -v nsenter 2>/dev/null || true)"
            _setsid_cmd="$(command -v setsid 2>/dev/null || true)"
            stop_pid_gentle "${_cur_ril:-}"
            if [ -n "$_nsenter_cmd" ]; then
                if [ -n "$_setsid_cmd" ]; then
                    PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                        "$_setsid_cmd" "$_nsenter_cmd" -t "$_scp" -m -- "$SIDECAR_TARGET" </dev/null >/dev/null 2>&1 &
                else
                    PATH="/system/bin:/vendor/bin:/odm/bin" MEMTAG_OPTIONS="off" \
                        "$_nsenter_cmd" -t "$_scp" -m -- "$SIDECAR_TARGET" </dev/null >/dev/null 2>&1 &
                fi
                enroll_cgroups_shell "$!"
                sleep 2
            else
                log_e "nsenter unavailable; cannot respawn stock dijun_ril_bridge"
                exit 7
            fi
        fi
    else
        log_w "dijun_sidecar_init not running; skipping Sidecar namespace unmount"
    fi

    if is_host_mounted; then
        if [ "${DIJUN_HOTBIND_SKIP_HOST_MOUNT:-0}" != "1" ]; then
            umount "$HOST_TARGET" 2>/dev/null || umount -l "$HOST_TARGET" 2>/dev/null || {
                log_e "failed unmounting host ${HOST_TARGET}"
                exit 8
            }
        fi
    fi

    if [ -n "$_host_orig_sha" ] && [ "$_host_orig_sha" != "ABSENT" ] && [ "$_host_orig_sha" != "MISSING" ] && [ -f "$HOST_TARGET" ]; then
        _cur_host_sha="$(file_sha256 "$HOST_TARGET" || true)"
        if [ "$_cur_host_sha" != "$_host_orig_sha" ]; then
            log_e "restored host ${HOST_TARGET} sha256 mismatch (got=${_cur_host_sha} expected=${_host_orig_sha})"
            exit 8
        fi
    fi

    rm -f "$STAGE_BIN" "${STAGE_BIN}.tmp.$$" "$MOUNT_FLAG" "$META_FILE" "${META_FILE}.tmp.$$"
    echo "HOTBIND_UNMOUNT_STATE=${_umnt_label}"
    log_i "hotbind reverted cleanly (backups preserved in ${BACKUP_DIR})"
    do_status
    echo "HOTBIND_UNMOUNT_RESULT=PASS"
}

case "$ACTION" in
    mount)
        do_mount
        ;;
    unmount)
        do_unmount
        ;;
    status)
        do_status
        ;;
esac
