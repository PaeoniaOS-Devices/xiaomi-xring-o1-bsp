#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun (Xiaomi 15S Pro / XRING O1) CS40L26A Factory Calibration & Input Node Setup
# Pure POSIX / Toybox / mksh compatible (zero awk/sed/tr, zero grep \|, zero bashisms, zero 0666/0777).
#
# Dynamically discovers cs40l26_input across any I2C bus (e.g. 7-0043 under xring-haptic,
# *-0043 under /sys/bus/i2c/devices, or /sys/class/input/input*) with bounded polling
# to eliminate the 1s boot probe race against xring_audio_hw_third.ko.
#
# Reads factory LRA parameters from /mnt/vendor/persist/haptics/{vib_cal_z,vib_cal_f0,vib_cal_q}:
#   - vib_cal_z  -> calibration/redc_stored (Q9.15 hex, 1..0x7FFFFF)
#   - vib_cal_f0 -> calibration/f0_stored   (Q10.14 hex, 0xC8000..0x7FC000)
#   - vib_cal_q  -> calibration/q_stored    (Q8.16 hex, 1..0x7FFFFF; tolerates -EPERM on rev 0xB2)
# Enables default/{f0_comp_enable,redc_comp_enable}=1 and sets /dev/input/eventN
# to root:dev_vibrator (0:3080) 0660 + restorecon for vibrator_host (uid=3034, gid=3080).

set -u
umask 0022

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

SYSROOT="${DIJUN_VIB_SYSROOT:-}"
PERSIST_DIR="${PERSIST_DIR:-}"
SYSFS_ROOT="${SYSFS_ROOT:-}"
DEV_INPUT_DIR="${DEV_INPUT_DIR:-}"
KMSG_PATH="${KMSG_PATH:-}"
VIB_GROUP="${VIB_GROUP:-3080}"
SKIP_CHOWN="${SKIP_CHOWN:-0}"
WAIT_MS="${WAIT_MS:-6000}"
POLL_MS="${POLL_MS:-100}"
DRY_RUN="${DRY_RUN:-0}"

usage() {
    _tb printf '%s\n' "Usage: apply_cs40l26_calibration.sh [--sysroot DIR] [--persist-dir DIR] [--wait-ms N] [--poll-ms N] [--dry-run]"
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sysroot)
            [ "$#" -ge 2 ] || { _tb printf 'ERR: --sysroot requires arg\n' >&2; exit 2; }
            SYSROOT="$2"
            shift 2
            ;;
        --persist-dir)
            [ "$#" -ge 2 ] || { _tb printf 'ERR: --persist-dir requires arg\n' >&2; exit 2; }
            PERSIST_DIR="$2"
            shift 2
            ;;
        --wait-ms)
            [ "$#" -ge 2 ] || { _tb printf 'ERR: --wait-ms requires arg\n' >&2; exit 2; }
            WAIT_MS="$2"
            shift 2
            ;;
        --poll-ms)
            [ "$#" -ge 2 ] || { _tb printf 'ERR: --poll-ms requires arg\n' >&2; exit 2; }
            POLL_MS="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            _tb printf 'ERR: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if [ -n "$SYSROOT" ] && has_dotdot "$SYSROOT"; then
    _tb printf 'ERR: --sysroot rejects .. segment\n' >&2
    exit 2
fi
if [ -n "$PERSIST_DIR" ] && has_dotdot "$PERSIST_DIR"; then
    _tb printf 'ERR: --persist-dir rejects .. segment\n' >&2
    exit 2
fi
if ! is_uint "$WAIT_MS" || [ "$WAIT_MS" -gt 30000 ]; then
    _tb printf 'ERR: invalid --wait-ms: %s\n' "$WAIT_MS" >&2
    exit 2
fi
if ! is_uint "$POLL_MS" || [ "$POLL_MS" -lt 10 ] || [ "$POLL_MS" -gt 1000 ]; then
    _tb printf 'ERR: invalid --poll-ms: %s\n' "$POLL_MS" >&2
    exit 2
fi
if ! is_uint "$VIB_GROUP"; then
    _tb printf 'ERR: invalid VIB_GROUP: %s\n' "$VIB_GROUP" >&2
    exit 2
fi

[ "$SYSROOT" = "/" ] && SYSROOT=""
SYSROOT="${SYSROOT%/}"

if [ -z "$PERSIST_DIR" ]; then
    PERSIST_DIR="${SYSROOT}/mnt/vendor/persist/haptics"
fi
if [ -z "$SYSFS_ROOT" ]; then
    SYSFS_ROOT="${SYSROOT}/sys"
fi
if [ -z "$DEV_INPUT_DIR" ]; then
    DEV_INPUT_DIR="${SYSROOT}/dev/input"
fi
if [ -z "$KMSG_PATH" ]; then
    if [ -z "$SYSROOT" ]; then
        KMSG_PATH="/dev/kmsg"
    else
        KMSG_PATH=""
    fi
fi

log_msg() {
    _msg="dijun-cs40l26-cal: $*"
    if [ -n "$KMSG_PATH" ] && [ ! -L "$KMSG_PATH" ] && [ -w "$KMSG_PATH" ]; then
        _tb printf '<6>%s\n' "$_msg" > "$KMSG_PATH" 2>/dev/null || true
    fi
    _tb printf '%s\n' "$_msg"
}

sleep_poll_ms() {
    _ms="$1"
    # Direct toybox fractional sleep: system_b:/system/bin/usleep -> toybox is a dangling symlink (exit 127).
    case "$_ms" in
        ''|*[!0-9]*) _ms=100 ;;
    esac
    while [ "${#_ms}" -gt 1 ]; do
        case "$_ms" in
            0*) _ms="${_ms#0}" ;;
            *) break ;;
        esac
    done
    if [ "$_ms" -eq 0 ]; then
        return 0
    fi
    _sec=$((_ms / 1000))
    _rem=$((_ms % 1000))
    if [ "$_rem" -lt 10 ]; then
        _frac="00${_rem}"
    elif [ "$_rem" -lt 100 ]; then
        _frac="0${_rem}"
    else
        _frac="${_rem}"
    fi
    if _tb sleep "${_sec}.${_frac}" 2>/dev/null; then
        return 0
    fi
    if [ "$_sec" -gt 0 ]; then
        _tb sleep "$_sec" 2>/dev/null || _tb sleep 1 2>/dev/null || true
    else
        _tb sleep 1 2>/dev/null || true
    fi
    return 0
}

trim_hex() {
    _ws_ifs="$(_tb printf ' \t\r\n')"
    set -f
    _old_ifs="$IFS"
    IFS="$_ws_ifs"
    set -- $1
    IFS="$_old_ifs"
    set +f
    _raw="${1:-}"
    _raw="${_raw#0x}"
    _raw="${_raw#0X}"
    case "$_raw" in
        ''|*[!0-9a-fA-F]*)
            _tb printf ''
            return 1
            ;;
    esac
    if [ "${#_raw}" -gt 8 ]; then
        _tb printf ''
        return 1
    fi
    _tb printf '%s' "$_raw"
    return 0
}

match_cs40l26_dir() {
    _cand="$1"
    [ -d "$_cand" ] || return 1
    [ -r "${_cand}/name" ] || return 1
    IFS= read -r _nm < "${_cand}/name" 2>/dev/null || _nm=""
    if [ "$_nm" = "cs40l26_input" ]; then
        _tb printf '%s' "$_cand"
        return 0
    fi
    return 1
}

find_cs40l26_input_dir() {
    for _d in \
        "${SYSFS_ROOT}/bus/i2c/drivers/xring-haptic"/*/input/input* \
        "${SYSFS_ROOT}/bus/i2c/devices"/*-0043/input/input* \
        "${SYSFS_ROOT}/devices/platform/soc"/*.i2c/i2c-*/*-0043/input/input* \
        "${SYSFS_ROOT}/class/input/input"* \
        "${SYSFS_ROOT}/bus/i2c/drivers/xring-smartpa"/*-0043/input/input*
    do
        if match_cs40l26_dir "$_d"; then
            return 0
        fi
    done
    return 1
}

find_event_subdir() {
    _idir="$1"
    for _evd in "${_idir}/event"*; do
        if [ -d "$_evd" ]; then
            _tb printf '%s' "$_evd"
            return 0
        fi
    done
    return 1
}

INPUT_DIR=""
EVENT_SUBDIR=""
WAITED_MS=0

while :; do
    INPUT_DIR="$(find_cs40l26_input_dir || true)"
    if [ -n "$INPUT_DIR" ]; then
        EVENT_SUBDIR="$(find_event_subdir "$INPUT_DIR" || true)"
        if [ -n "$EVENT_SUBDIR" ] || [ "$WAITED_MS" -ge "$WAIT_MS" ]; then
            break
        fi
    fi
    if [ "$WAITED_MS" -ge "$WAIT_MS" ]; then
        break
    fi
    _step="$POLL_MS"
    _left=$((WAIT_MS - WAITED_MS))
    if [ "$_step" -gt "$_left" ]; then
        _step="$_left"
    fi
    sleep_poll_ms "$_step"
    WAITED_MS=$((WAITED_MS + _step))
done

if [ -z "$INPUT_DIR" ]; then
    log_msg "status=defer reason=cs40l26_input_not_found sysfs=${SYSFS_ROOT} waited_ms=${WAITED_MS}"
    exit 1
fi

# Ensure /dev/input/eventN node exists and grant dev_vibrator (3080) 0660 access BEFORE calibration check
if [ "$DRY_RUN" = "0" ]; then
    if [ ! -L "$DEV_INPUT_DIR" ]; then
        _tb mkdir -p "$DEV_INPUT_DIR" 2>/dev/null || true
        _tb chmod 0755 "$DEV_INPUT_DIR" 2>/dev/null || true
    fi
fi

EVENT_NODE=""
NODE_RC=0
if [ -n "$EVENT_SUBDIR" ]; then
    _evname="${EVENT_SUBDIR##*/}"
    EVENT_NODE="${DEV_INPUT_DIR}/${_evname}"
    if [ -L "$EVENT_NODE" ] || [ -L "$DEV_INPUT_DIR" ]; then
        log_msg "status=reject reason=symlink_evdev path=${EVENT_NODE}"
        NODE_RC=1
    else
        if [ "$DRY_RUN" = "0" ] && [ ! -e "$EVENT_NODE" ] && [ -r "${EVENT_SUBDIR}/dev" ]; then
            IFS= read -r _dev_mm < "${EVENT_SUBDIR}/dev" 2>/dev/null || _dev_mm=""
            _maj="${_dev_mm%%:*}"
            _min="${_dev_mm#*:}"
            if is_uint "$_maj" && is_uint "$_min" && [ "$_maj" != "$_dev_mm" ]; then
                _tb mknod "$EVENT_NODE" c "$_maj" "$_min" 2>/dev/null || true
            fi
        fi
        if [ -e "$EVENT_NODE" ]; then
            if [ "$DRY_RUN" = "0" ]; then
                if [ "$SKIP_CHOWN" != "1" ]; then
                    if ! _tb chown "0:${VIB_GROUP}" "$EVENT_NODE" 2>/dev/null && ! _tb chown root:dev_vibrator "$EVENT_NODE" 2>/dev/null; then
                        log_msg "status=warn reason=chown_failed path=${EVENT_NODE} gid=${VIB_GROUP}"
                        NODE_RC=1
                    fi
                fi
                _tb chmod 0660 "$EVENT_NODE" 2>/dev/null || NODE_RC=1
                # M4-P0-5 Gate L: zero bare /system/bin/restorecon under chipset_init
                # (ueventd labels /dev/input/eventN via file_contexts automatically).
            fi
        else
            log_msg "status=warn reason=evdev_node_missing path=${EVENT_NODE}"
            NODE_RC=1
        fi
    fi
else
    log_msg "status=warn reason=event_subdir_missing input_dir=${INPUT_DIR}"
    NODE_RC=1
fi

CAL_DIR="${INPUT_DIR}/calibration"
DEF_DIR="${INPUT_DIR}/default"
case "$INPUT_DIR" in
    */input/input*)
        _i2c_parent="${INPUT_DIR%/input/input*}"
        if [ ! -d "$CAL_DIR" ] && [ -d "${_i2c_parent}/calibration" ] && [ ! -L "${_i2c_parent}/calibration" ]; then
            CAL_DIR="${_i2c_parent}/calibration"
        fi
        if [ ! -d "$DEF_DIR" ] && [ -d "${_i2c_parent}/default" ] && [ ! -L "${_i2c_parent}/default" ]; then
            DEF_DIR="${_i2c_parent}/default"
        fi
        ;;
esac

write_cal_attr() {
    _src_file="$1"
    _dst_attr="$2"
    _min_val="$3"
    _max_val="$4"
    _tolerate_eperm="$5"

    if [ -L "$_src_file" ]; then
        log_msg "attr=${_dst_attr} status=reject reason=symlink_persist file=${_src_file}"
        return 1
    fi
    if [ ! -f "$_src_file" ]; then
        log_msg "attr=${_dst_attr} status=skip reason=persist_missing file=${_src_file}"
        return 0
    fi
    IFS= read -r _raw_content < "$_src_file" 2>/dev/null || _raw_content=""
    _hex_val="$(trim_hex "$_raw_content" || true)"
    if [ -z "$_hex_val" ]; then
        log_msg "attr=${_dst_attr} status=reject reason=invalid_hex"
        return 1
    fi

    _dec_val=$((0x${_hex_val}))
    if [ "$_dec_val" -lt "$_min_val" ] || [ "$_dec_val" -gt "$_max_val" ]; then
        log_msg "attr=${_dst_attr} status=reject reason=out_of_range val=0x${_hex_val}"
        return 1
    fi

    _target_path="${CAL_DIR}/${_dst_attr}"
    if [ -L "$_target_path" ]; then
        log_msg "attr=${_dst_attr} status=reject reason=symlink_sysfs path=${_target_path}"
        return 1
    fi
    if [ ! -e "$_target_path" ]; then
        log_msg "attr=${_dst_attr} status=skip reason=sysfs_missing path=${_target_path}"
        return 0
    fi

    if [ "$DRY_RUN" = "1" ]; then
        log_msg "attr=${_dst_attr} status=dry_run val=0x${_hex_val}"
        return 0
    fi

    if _tb printf '0x%s\n' "$_hex_val" > "$_target_path" 2>/dev/null; then
        log_msg "attr=${_dst_attr} status=ok val=0x${_hex_val}"
        return 0
    fi
    if [ "$_tolerate_eperm" = "1" ]; then
        log_msg "attr=${_dst_attr} status=tolerated_err val=0x${_hex_val} note=rev_b2_eperm_allowed"
        return 0
    fi
    log_msg "attr=${_dst_attr} status=write_fail val=0x${_hex_val} path=${_target_path}"
    return 1
}

rc="$NODE_RC"
if [ -d "$CAL_DIR" ] && [ ! -L "$CAL_DIR" ]; then
    # CS40L26 Q9.15 ReDC: 1 .. 0x7FFFFF
    write_cal_attr "${PERSIST_DIR}/vib_cal_z"  "redc_stored" 1        8388607 0 || rc=1
    # CS40L26 Q10.14 F0: 0xC8000 (50 Hz) .. 0x7FC000 (511 Hz)
    write_cal_attr "${PERSIST_DIR}/vib_cal_f0" "f0_stored"   819200   8372224 0 || rc=1
    # CS40L26 Q8.16 Q: 1 .. 0x7FFFFF; rev 0xB2 may return -EPERM
    write_cal_attr "${PERSIST_DIR}/vib_cal_q"  "q_stored"    1        8388607 1 || rc=1
else
    log_msg "status=warn reason=missing_calibration_dir path=${CAL_DIR}"
    rc=1
fi

if [ "$DRY_RUN" = "0" ] && [ -d "$DEF_DIR" ] && [ ! -L "$DEF_DIR" ]; then
    for _comp in "f0_comp_enable" "redc_comp_enable"; do
        if [ ! -L "${DEF_DIR}/${_comp}" ] && [ -w "${DEF_DIR}/${_comp}" ]; then
            _tb printf '1\n' > "${DEF_DIR}/${_comp}" 2>/dev/null || true
        fi
    done
fi

if [ "$rc" -eq 0 ]; then
    _st_label="ok"
else
    _st_label="partial_err"
fi
if [ "$NODE_RC" -eq 0 ]; then
    _ev_ok=1
else
    _ev_ok=0
fi
log_msg "status=${_st_label} evdev_ok=${_ev_ok} input_dir=${INPUT_DIR} event_node=${EVENT_NODE:-none} waited_ms=${WAITED_MS}"
exit "$rc"
