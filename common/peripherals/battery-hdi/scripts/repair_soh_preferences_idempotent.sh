#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# repair_soh_preferences_idempotent.sh - Idempotent --keep-data SOH preferences validator & repair tool.
# Enforces soh_deploy_contract.json ownership/SELinux labels (T0 batterycare_service:system,
# T1 system:system, restorecon), rejects symlink attacks on parents/targets, uses atomic mktemp
# (O_CREAT|O_EXCL|O_NOFOLLOW), and parses top-level JSON object keys strictly (catches "SOH":null
# and nested fake keys without losing valid user sections).
# POSIX / OHOS Toybox strict: zero local/[[/awk/sed/perl/\|/10#.

set -eu

SYSROOT=""
SEED_PATH=""
CHOWN_BIN="${SOH_CHOWN_BIN:-chown}"
RESTORECON_BIN="${SOH_RESTORECON_BIN:-restorecon}"
ALLOW_NONROOT_MOCK=0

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
        --seed)
            [ $# -ge 2 ] || { echo "ERROR: --seed requires path" >&2; exit 2; }
            SEED_PATH="$2"
            shift 2
            ;;
        --seed=*)
            SEED_PATH="${1#--seed=}"
            shift
            ;;
        --chown-bin)
            [ $# -ge 2 ] || { echo "ERROR: --chown-bin requires path" >&2; exit 2; }
            CHOWN_BIN="$2"
            shift 2
            ;;
        --restorecon-bin)
            [ $# -ge 2 ] || { echo "ERROR: --restorecon-bin requires path" >&2; exit 2; }
            RESTORECON_BIN="$2"
            shift 2
            ;;
        --allow-nonroot-mock)
            ALLOW_NONROOT_MOCK=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--sysroot DIR] [--seed SEED_JSON] [--chown-bin BIN] [--restorecon-bin BIN] [--allow-nonroot-mock]"
            exit 0
            ;;
        *)
            echo "ERROR: unknown arg: $1" >&2
            exit 2
            ;;
    esac
done

while [ -n "$SYSROOT" ]; do
    case "$SYSROOT" in
        */) SYSROOT="${SYSROOT%/}" ;;
        *) break ;;
    esac
done

if [ -z "$SEED_PATH" ]; then
    SEED_PATH="${SYSROOT}/vendor/etc/battery/soh_shared_preferences.json.default"
fi

if [ ! -f "$SEED_PATH" ] || [ -L "$SEED_PATH" ] || [ -p "$SEED_PATH" ]; then
    echo "SOH_REPAIR_ERROR reason=missing_or_unsafe_seed path=${SEED_PATH}" >&2
    exit 1
fi

REQ_SECTIONS="ASW AswReminder CFSD Custpk DataCache ISCD IcmPolicy NightChargeAi SOH TurboCharge arbitrator persist.sys.offcharge reporthub system"
MY_UID=$(id -u 2>/dev/null || echo 1)

apply_owner_and_label() {
    _aol_path="$1"
    _aol_owner="$2"
    _aol_mode="$3"

    chmod "$_aol_mode" "$_aol_path"

    if [ "$MY_UID" -eq 0 ] || [ "$CHOWN_BIN" != "chown" ]; then
        "$CHOWN_BIN" "$_aol_owner" "$_aol_path" || {
            echo "SOH_REPAIR_ERROR reason=chown_failed owner=${_aol_owner} path=${_aol_path}" >&2
            return 1
        }
    elif [ -n "$SYSROOT" ] && [ "$ALLOW_NONROOT_MOCK" -eq 1 ]; then
        echo "SOH_REPAIR_NOTE skipped_chown_nonroot_mock owner=${_aol_owner} path=${_aol_path}"
    else
        echo "SOH_REPAIR_ERROR reason=nonroot_cannot_chown owner=${_aol_owner} path=${_aol_path}" >&2
        return 1
    fi

    if [ "$RESTORECON_BIN" != "restorecon" ]; then
        "$RESTORECON_BIN" "$_aol_path" || {
            echo "SOH_REPAIR_ERROR reason=restorecon_failed path=${_aol_path}" >&2
            return 1
        }
    elif command -v restorecon >/dev/null 2>&1; then
        restorecon "$_aol_path" || {
            echo "SOH_REPAIR_ERROR reason=restorecon_failed path=${_aol_path}" >&2
            return 1
        }
    elif [ -x "/system/bin/restorecon" ]; then
        /system/bin/restorecon "$_aol_path" || {
            echo "SOH_REPAIR_ERROR reason=restorecon_failed path=${_aol_path}" >&2
            return 1
        }
    elif [ -n "$SYSROOT" ] && [ "$ALLOW_NONROOT_MOCK" -eq 1 ]; then
        echo "SOH_REPAIR_NOTE skipped_restorecon_nonroot_mock path=${_aol_path}"
    else
        echo "SOH_REPAIR_ERROR reason=missing_restorecon path=${_aol_path}" >&2
        return 1
    fi
    return 0
}

# Reject any symlink along parent hierarchy under SYSROOT
check_and_prepare_dir() {
    _cpd_rel="$1"
    _cpd_dir_owner="$2"
    _cpd_cur="$SYSROOT"
    _old_ifs="$IFS"
    IFS="/"
    for _comp in $_cpd_rel; do
        [ -n "$_comp" ] || continue
        _cpd_cur="${_cpd_cur}/${_comp}"
        if [ -L "$_cpd_cur" ]; then
            IFS="$_old_ifs"
            echo "SOH_REPAIR_ERROR reason=parent_symlink_refused path=${_cpd_cur}" >&2
            return 1
        fi
        if [ ! -e "$_cpd_cur" ]; then
            mkdir "$_cpd_cur" || {
                IFS="$_old_ifs"
                echo "SOH_REPAIR_ERROR reason=mkdir_failed path=${_cpd_cur}" >&2
                return 1
            }
        elif [ ! -d "$_cpd_cur" ]; then
            IFS="$_old_ifs"
            echo "SOH_REPAIR_ERROR reason=parent_not_dir path=${_cpd_cur}" >&2
            return 1
        fi
    done
    IFS="$_old_ifs"
    apply_owner_and_label "$_cpd_cur" "$_cpd_dir_owner" "0770"
}

is_req_section() {
    case " $REQ_SECTIONS " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}

# Pure POSIX shell top-level JSON object parser/validator/repairer.
# Sets: PARSE_OK (1=valid top-level JSON object, 0=corrupt),
#       PARSE_NEEDS_WRITE (1=repaired/backfilled, 0=already clean),
#       PARSE_OUT (normalized JSON string when PARSE_NEEDS_WRITE=1).
J_REST=""
j_skip_ws() {
    while [ -n "$J_REST" ]; do
        case "$J_REST" in
            " "*|"	"*|"
"*) J_REST="${J_REST#?}" ;;
            *) break ;;
        esac
    done
}

# Reads one JSON string literal (starting at leading '"') into J_STR_RAW (with quotes) and J_STR_VAL (unescaped key).
j_read_string() {
    J_STR_RAW=""
    J_STR_VAL=""
    case "$J_REST" in
        '"'*) ;;
        *) return 1 ;;
    esac
    J_REST="${J_REST#?}"
    J_STR_RAW='"'
    _jrs_esc=0
    while [ -n "$J_REST" ]; do
        _jrs_t="${J_REST#?}"
        _jrs_c="${J_REST%"$_jrs_t"}"
        J_REST="$_jrs_t"
        J_STR_RAW="${J_STR_RAW}${_jrs_c}"
        if [ "$_jrs_esc" -eq 1 ]; then
            J_STR_VAL="${J_STR_VAL}${_jrs_c}"
            _jrs_esc=0
        elif [ "$_jrs_c" = '\' ]; then
            _jrs_esc=1
        elif [ "$_jrs_c" = '"' ]; then
            return 0
        else
            J_STR_VAL="${J_STR_VAL}${_jrs_c}"
        fi
    done
    return 1
}

# Reads one balanced JSON value into J_VAL_RAW and sets J_VAL_KIND (obj|arr|str|prim).
j_read_value() {
    J_VAL_RAW=""
    J_VAL_KIND=""
    j_skip_ws
    [ -n "$J_REST" ] || return 1
    case "$J_REST" in
        '"'*)
            j_read_string || return 1
            J_VAL_RAW="$J_STR_RAW"
            J_VAL_KIND="str"
            return 0
            ;;
        '{'*|'['*)
            _jrv_t="${J_REST#?}"
            _jrv_first="${J_REST%"$_jrv_t"}"
            J_REST="$_jrv_t"
            J_VAL_RAW="$_jrv_first"
            if [ "$_jrv_first" = '{' ]; then
                J_VAL_KIND="obj"
            else
                J_VAL_KIND="arr"
            fi
            _jrv_depth=1
            _jrv_in_str=0
            _jrv_esc=0
            while [ -n "$J_REST" ] && [ "$_jrv_depth" -gt 0 ]; do
                _jrv_t="${J_REST#?}"
                _jrv_c="${J_REST%"$_jrv_t"}"
                J_REST="$_jrv_t"
                J_VAL_RAW="${J_VAL_RAW}${_jrv_c}"
                if [ "$_jrv_in_str" -eq 1 ]; then
                    if [ "$_jrv_esc" -eq 1 ]; then
                        _jrv_esc=0
                    elif [ "$_jrv_c" = '\' ]; then
                        _jrv_esc=1
                    elif [ "$_jrv_c" = '"' ]; then
                        _jrv_in_str=0
                    fi
                else
                    case "$_jrv_c" in
                        '"') _jrv_in_str=1 ;;
                        '{'|'[') _jrv_depth=$((_jrv_depth + 1)) ;;
                        '}'|']') _jrv_depth=$((_jrv_depth - 1)) ;;
                    esac
                fi
            done
            [ "$_jrv_depth" -eq 0 ] && [ "$_jrv_in_str" -eq 0 ] || return 1
            return 0
            ;;
        *)
            J_VAL_KIND="prim"
            while [ -n "$J_REST" ]; do
                _jrv_t="${J_REST#?}"
                _jrv_c="${J_REST%"$_jrv_t"}"
                case "$_jrv_c" in
                    ","|"}"|"]"|" "|"	"|"
") break ;;
                esac
                J_REST="$_jrv_t"
                J_VAL_RAW="${J_VAL_RAW}${_jrv_c}"
            done
            [ -n "$J_VAL_RAW" ] || return 1
            case "$J_VAL_RAW" in
                null|true|false) return 0 ;;
                -*)
                    _num_r="${J_VAL_RAW#-}"
                    case "$_num_r" in
                        ""|*[!0123456789.eE+-]*) return 1 ;;
                        *) return 0 ;;
                    esac
                    ;;
                *[!0123456789.eE+-]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
    esac
}

parse_and_repair_top_level_json() {
    PARSE_OK=0
    PARSE_NEEDS_WRITE=0
    PARSE_OUT=""
    PARSE_REPAIRED=""

    J_REST=$(tr -d '\r' < "$1" 2>/dev/null || true)
    j_skip_ws
    case "$J_REST" in
        '{'*) J_REST="${J_REST#?}" ;;
        *) return 1 ;;
    esac

    _seen_keys=""
    _entries=""
    _first=1

    while :; do
        j_skip_ws
        [ -n "$J_REST" ] || return 1
        case "$J_REST" in
            '}'*)
                J_REST="${J_REST#?}"
                break
                ;;
        esac
        if [ "$_first" -eq 0 ]; then
            case "$J_REST" in
                ','*) J_REST="${J_REST#?}" ;;
                *) return 1 ;;
            esac
            j_skip_ws
        fi
        _first=0

        j_read_string || return 1
        _k_raw="$J_STR_RAW"
        _k_val="$J_STR_VAL"

        j_skip_ws
        case "$J_REST" in
            ':'*) J_REST="${J_REST#?}" ;;
            *) return 1 ;;
        esac

        j_read_value || return 1
        _v_raw="$J_VAL_RAW"
        _v_kind="$J_VAL_KIND"

        # Reject duplicate top-level required keys by keeping repaired object once
        case " $_seen_keys " in
            *" $_k_val "*)
                PARSE_NEEDS_WRITE=1
                continue
                ;;
        esac
        _seen_keys="${_seen_keys} ${_k_val}"

        if is_req_section "$_k_val"; then
            if [ "$_v_kind" != "obj" ]; then
                _v_raw="{}"
                PARSE_NEEDS_WRITE=1
                PARSE_REPAIRED="${PARSE_REPAIRED} ${_k_val}(bad_${_v_kind})"
            fi
        fi

        if [ -z "$_entries" ]; then
            _entries="    ${_k_raw}: ${_v_raw}"
        else
            _entries="${_entries},
    ${_k_raw}: ${_v_raw}"
        fi
    done

    j_skip_ws
    [ -z "$J_REST" ] || return 1

    for _sec in $REQ_SECTIONS; do
        case " $_seen_keys " in
            *" $_sec "*) ;;
            *)
                PARSE_NEEDS_WRITE=1
                PARSE_REPAIRED="${PARSE_REPAIRED} ${_sec}(missing)"
                if [ -z "$_entries" ]; then
                    _entries="    \"${_sec}\": {}"
                else
                    _entries="${_entries},
    \"${_sec}\": {}"
                fi
                ;;
        esac
    done

    PARSE_OUT="{
${_entries}
}
"
    PARSE_OK=1
    return 0
}

atomic_replace_from_seed() {
    _ars_dir="$1"
    _ars_tgt="$2"
    _ars_owner="$3"
    _ars_tmp=$(mktemp "${_ars_dir}/.soh_repair.XXXXXX") || return 1
    if ! cat "$SEED_PATH" > "$_ars_tmp"; then
        rm -f "$_ars_tmp"
        return 1
    fi
    if ! apply_owner_and_label "$_ars_tmp" "$_ars_owner" "0660"; then
        rm -f "$_ars_tmp"
        return 1
    fi
    mv -f "$_ars_tmp" "$_ars_tgt"
}

repair_one_target() {
    _rot_rel_dir="$1"
    _rot_dir_owner="$2"
    _rot_file_owner="$3"

    check_and_prepare_dir "$_rot_rel_dir" "$_rot_dir_owner" || return 1

    _dir="${SYSROOT}/${_rot_rel_dir}"
    _tgt="${_dir}/shared_preferences.json"

    if [ -L "$_tgt" ]; then
        echo "SOH_REPAIR_ERROR reason=target_symlink_refused path=${_tgt}" >&2
        return 1
    fi
    if [ -e "$_tgt" ] && { [ ! -f "$_tgt" ] || [ -p "$_tgt" ]; }; then
        echo "SOH_REPAIR_ERROR reason=target_not_regular path=${_tgt}" >&2
        return 1
    fi

    if [ ! -f "$_tgt" ] || [ ! -s "$_tgt" ]; then
        atomic_replace_from_seed "$_dir" "$_tgt" "$_rot_file_owner" || return 1
        echo "SOH_REPAIR_SEEDED path=${_tgt} owner=${_rot_file_owner}"
        return 0
    fi

    if ! parse_and_repair_top_level_json "$_tgt" || [ "$PARSE_OK" -ne 1 ]; then
        if [ ! -e "${_tgt}.corrupt" ] && [ ! -L "${_tgt}.corrupt" ]; then
            _bak=$(mktemp "${_dir}/.soh_corrupt.XXXXXX") || true
            if [ -n "$_bak" ]; then
                cat "$_tgt" > "$_bak" 2>/dev/null || true
                mv -f "$_bak" "${_tgt}.corrupt" 2>/dev/null || rm -f "$_bak"
            fi
        fi
        atomic_replace_from_seed "$_dir" "$_tgt" "$_rot_file_owner" || return 1
        echo "SOH_REPAIR_REPLACED_CORRUPT path=${_tgt} owner=${_rot_file_owner}"
        return 0
    fi

    if [ "$PARSE_NEEDS_WRITE" -eq 0 ]; then
        apply_owner_and_label "$_tgt" "$_rot_file_owner" "0660" || return 1
        echo "SOH_REPAIR_OK path=${_tgt} action=unchanged owner=${_rot_file_owner}"
        return 0
    fi

    _tmp=$(mktemp "${_dir}/.soh_repair.XXXXXX") || return 1
    if ! printf '%s' "$PARSE_OUT" > "$_tmp"; then
        rm -f "$_tmp"
        return 1
    fi
    if ! apply_owner_and_label "$_tmp" "$_rot_file_owner" "0660"; then
        rm -f "$_tmp"
        return 1
    fi
    mv -f "$_tmp" "$_tgt"
    echo "SOH_REPAIR_BACKFILLED path=${_tgt} owner=${_rot_file_owner} repaired=${PARSE_REPAIRED# }"
    return 0
}

# Exact soh_deploy_contract.json targets:
#   T0: dir 0770 batterycare_service:batterycare_service, file 0660 batterycare_service:system
#   T1: dir 0770 system:system,                           file 0660 system:system
repair_one_target "data/service/el1/public/batterycare_service" "batterycare_service:batterycare_service" "batterycare_service:system"
repair_one_target "data/service/el1/public/batterycare_service/log_soh" "system:system" "system:system"
echo "SOH_REPAIR_DONE=PASS"
