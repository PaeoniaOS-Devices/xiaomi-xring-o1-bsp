#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# batch2b_u1_batterysecret_90w.sh - Reversible U-1 (open-batterysecret) <70% SOC
# charging power, OCP guardrail, thermal rise sampling, and auto-rollback suite.
#
# Strict Hardware Safety Guardrails:
#   1. Live charging run strictly requires SOC < max_soc (default 70%).
#      Read-only sampling at SOC >= 70% requires explicit --allow-high-soc-readonly.
#   2. Thermal hard ceiling: aborts and rolls back immediately if batt_temp >= max_temp_dc
#      (default 450 = 45.0 C; hard max 480 = 48.0 C).
#   3. Mutual exclusion: saves & disables dijun_pps_smartfv_unlock/enable_pps_div4
#      and restores wired_chg_curr + enable_pps_div4 on EXIT/INT/TERM or rollback.
#   4. Pure POSIX / Toybox / mksh R59 (ZERO grep \|, awk, sed, tr, cut, [[, local, usleep, recursive-remove).

set -u
umask 0022

ACTION="preflight"
SYSROOT=""
BIN_PATH=""
KEY_FILE=""
FG_MODE="auto"
MAX_SOC=70
MAX_TEMP_DC=450
SAMPLES=5
INTERVAL_SEC=1
ALLOW_HIGH_SOC_RO=0
SKIP_EXEC=0
DRY_RUN=0
EVIDENCE_DIR=""
RESTORE_BSEC_HOOK=""

usage() {
    printf '%s\n' \
        "Usage: batch2b_u1_batterysecret_90w.sh <preflight|dry-run|sample|run|rollback|status> [options]" \
        "Options:" \
        "  --sysroot DIR               Optional sysroot prefix (default: /)" \
        "  --bin PATH                  Override open-batterysecret executable" \
        "  --key-file PATH             Optional local 0600 keyfile (outside git)" \
        "  --fg-mode MODE              auto|soft|strict (default: auto)" \
        "  --max-soc PCT               SOC ceiling for live run (default: 70, range 1..95)" \
        "  --max-temp-dc DECI_C        Battery thermal abort ceiling in 0.1C (default: 450, max 480)" \
        "  --samples N                 Telemetry samples to collect (default: 5, max 120)" \
        "  --interval-sec S            Seconds between samples (default: 1, range 0..30)" \
        "  --allow-high-soc-readonly   Allow read-only sample/preflight when SOC >= max-soc" \
        "  --restore-bsec-hook PATH    Optional executable hook invoked on rollback" \
        "  --evidence-dir DIR          Directory to save TSV power/OCP/thermal samples" \
        "  --skip-exec                 Skip executing open-batterysecret binary" \
        "  --dry-run                   Preview actions without mutating sysfs or state" \
        "  --help | -h                 Show this usage"
}

u1_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

u1_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

u1_is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

u1_is_sint() {
    case "$1" in
        -[0-9]*) u1_is_uint "${1#-}" ;;
        *) u1_is_uint "$1" ;;
    esac
}

u1_abs_int() {
    case "$1" in
        -*) printf '%s' "${1#-}" ;;
        *) printf '%s' "$1" ;;
    esac
}

u1_norm_dec() {
    _nd_v="$1"
    _nd_sign=""
    case "$_nd_v" in
        -*) _nd_sign="-"; _nd_v="${_nd_v#-}" ;;
    esac
    while [ "${#_nd_v}" -gt 1 ]; do
        case "$_nd_v" in
            0*) _nd_v="${_nd_v#0}" ;;
            *) break ;;
        esac
    done
    printf '%s%s' "$_nd_sign" "$_nd_v"
}

u1_read_sysfs() {
    _rs_p="$1"
    if [ -r "$_rs_p" ] && [ ! -p "$_rs_p" ]; then
        if IFS= read -r _rs_v < "$_rs_p" 2>/dev/null; then
            printf '%s' "$_rs_v"
            return 0
        fi
    fi
    printf 'missing'
    return 1
}

u1_write_sysfs() {
    _ws_p="$1"
    _ws_v="$2"
    if [ ! -e "$_ws_p" ] || [ ! -w "$_ws_p" ] || [ -p "$_ws_p" ]; then
        return 1
    fi
    if printf '%s\n' "$_ws_v" > "$_ws_p" 2>/dev/null; then
        return 0
    fi
    return 1
}

u1_atomic_write() {
    _aw_dst="$1"
    _aw_txt="$2"
    if [ -L "$_aw_dst" ] || [ -p "$_aw_dst" ] || [ -d "$_aw_dst" ]; then
        return 1
    fi
    _aw_tmp="${_aw_dst}.tmp.$$"
    if [ -L "$_aw_tmp" ] || [ -p "$_aw_tmp" ]; then
        return 1
    fi
    if ! printf '%s\n' "$_aw_txt" > "$_aw_tmp"; then
        rm -f "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv "$_aw_tmp" "$_aw_dst"; then
        rm -f "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    return 0
}

u1_norm_bool01() {
    case "$1" in
        1|Y|y|true|TRUE) printf '1' ;;
        0|N|n|false|FALSE) printf '0' ;;
        *) printf 'unknown' ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        preflight|--preflight) ACTION="preflight"; shift ;;
        sample|--sample) ACTION="sample"; shift ;;
        run|--run) ACTION="run"; shift ;;
        rollback|--rollback) ACTION="rollback"; shift ;;
        status|--status) ACTION="status"; shift ;;
        dry-run|--dry-run)
            if [ "$1" = "dry-run" ]; then
                ACTION="run"
            fi
            DRY_RUN=1
            shift
            ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --bin)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_bin_arg\n'; exit 2; }
            BIN_PATH="$2"; shift 2
            ;;
        --bin=*) BIN_PATH="${1#--bin=}"; shift ;;
        --key-file)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_key_file_arg\n'; exit 2; }
            KEY_FILE="$2"; shift 2
            ;;
        --key-file=*) KEY_FILE="${1#--key-file=}"; shift ;;
        --fg-mode)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_fg_mode_arg\n'; exit 2; }
            FG_MODE="$2"; shift 2
            ;;
        --fg-mode=*) FG_MODE="${1#--fg-mode=}"; shift ;;
        --max-soc)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_max_soc_arg\n'; exit 2; }
            MAX_SOC="$2"; shift 2
            ;;
        --max-soc=*) MAX_SOC="${1#--max-soc=}"; shift ;;
        --max-temp-dc)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_max_temp_arg\n'; exit 2; }
            MAX_TEMP_DC="$2"; shift 2
            ;;
        --max-temp-dc=*) MAX_TEMP_DC="${1#--max-temp-dc=}"; shift ;;
        --samples)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_samples_arg\n'; exit 2; }
            SAMPLES="$2"; shift 2
            ;;
        --samples=*) SAMPLES="${1#--samples=}"; shift ;;
        --interval-sec)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_interval_arg\n'; exit 2; }
            INTERVAL_SEC="$2"; shift 2
            ;;
        --interval-sec=*) INTERVAL_SEC="${1#--interval-sec=}"; shift ;;
        --evidence-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_evidence_dir_arg\n'; exit 2; }
            EVIDENCE_DIR="$2"; shift 2
            ;;
        --evidence-dir=*) EVIDENCE_DIR="${1#--evidence-dir=}"; shift ;;
        --restore-bsec-hook)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U1_RESULT=FAIL reason=missing_restore_hook_arg\n'; exit 2; }
            RESTORE_BSEC_HOOK="$2"; shift 2
            ;;
        --restore-bsec-hook=*) RESTORE_BSEC_HOOK="${1#--restore-bsec-hook=}"; shift ;;
        --allow-high-soc-readonly) ALLOW_HIGH_SOC_RO=1; shift ;;
        --skip-exec) SKIP_EXEC=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'BATCH2B_U1_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

for _chk in "$SYSROOT" "$BIN_PATH" "$KEY_FILE" "$EVIDENCE_DIR" "$RESTORE_BSEC_HOOK"; do
    if [ -n "$_chk" ]; then
        if u1_has_dotdot "$_chk" || u1_has_newline "$_chk"; then
            printf 'BATCH2B_U1_RESULT=FAIL reason=unsafe_path_rejected\n'
            exit 2
        fi
    fi
done

case "$FG_MODE" in
    auto|soft|strict) ;;
    *) printf 'BATCH2B_U1_RESULT=FAIL reason=invalid_fg_mode\n'; exit 2 ;;
esac

if ! u1_is_uint "$MAX_SOC" || [ "$MAX_SOC" -lt 1 ] || [ "$MAX_SOC" -gt 95 ]; then
    printf 'BATCH2B_U1_RESULT=FAIL reason=invalid_max_soc\n'
    exit 2
fi
if ! u1_is_uint "$MAX_TEMP_DC" || [ "$MAX_TEMP_DC" -lt 250 ] || [ "$MAX_TEMP_DC" -gt 480 ]; then
    printf 'BATCH2B_U1_RESULT=FAIL reason=invalid_max_temp_dc\n'
    exit 2
fi
if ! u1_is_uint "$SAMPLES" || [ "$SAMPLES" -lt 1 ] || [ "$SAMPLES" -gt 120 ]; then
    printf 'BATCH2B_U1_RESULT=FAIL reason=invalid_samples\n'
    exit 2
fi
if ! u1_is_uint "$INTERVAL_SEC" || [ "$INTERVAL_SEC" -gt 30 ]; then
    printf 'BATCH2B_U1_RESULT=FAIL reason=invalid_interval_sec\n'
    exit 2
fi

[ "$SYSROOT" = "/" ] && SYSROOT=""
SYSROOT="${SYSROOT%/}"
if [ -z "$BIN_PATH" ]; then
    BIN_PATH="${SYSROOT}/vendor/bin/open-batterysecret"
fi

# Real-silicon XRING O1 charging sysfs paths
SYS_BATT="${SYSROOT}/sys/class/power_supply/battery"
SYS_USB="${SYSROOT}/sys/class/power_supply/usb"
SYS_FG="${SYSROOT}/sys/class/xm_power/fuelgauge/strategy_fg"
SYS_PD="${SYSROOT}/sys/class/xm_power/typec/strategy_pd_auth"
SYS_THERM="${SYSROOT}/sys/class/xm_power/charger/charger_thermal"
SYS_TCPC="${SYSROOT}/sys/class/tcpc/type_c_port0"
SYS_PPS_MOD="${SYSROOT}/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4"

STATE_DIR="${SYSROOT}/data/vendor/dijun/uf_gray/open_batterysecret"
SNAP_PPS="${STATE_DIR}/orig_enable_pps_div4.snap"
SNAP_CURR="${STATE_DIR}/orig_wired_chg_curr.snap"
STATS_FILE="${STATE_DIR}/open_batterysecret.stats"
LOCK_FILE="${STATE_DIR}/open_batterysecret.lock"

u1_audit_nodes() {
    _an_exist=0
    for _an_p in \
        "${SYS_FG}/authentic" \
        "${SYS_FG}/verify_digest" \
        "${SYS_FG}/verify_slave_flag" \
        "${SYS_USB}/real_type" \
        "${SYS_USB}/online" \
        "${SYS_PD}/adapter_svid" \
        "${SYS_PD}/adapter_id" \
        "${SYS_PD}/current_state" \
        "${SYS_PD}/is_pd_adapter" \
        "${SYS_PD}/verify_process" \
        "${SYS_PD}/verified" \
        "${SYS_PD}/request_vdm_cmd" \
        "${SYS_TCPC}/caps_info" \
        "${SYS_THERM}/wired_chg_curr" \
        "${SYS_BATT}/capacity" \
        "${SYS_BATT}/temp" \
        "${SYS_BATT}/voltage_now"
    do
        if [ -e "$_an_p" ]; then
            _an_exist=$((_an_exist + 1))
        fi
    done
    printf '%s' "$_an_exist"
}

u1_classify_adapter() {
    _ca_svid="$1"
    _ca_real="$2"
    _ca_curr="$3"
    case "$_ca_svid" in
        0x2717|2717|10007)
            printf 'xiaomi_90w_0x2717'
            return 0
            ;;
    esac
    if [ "$_ca_real" = "USB_PD" ] || [ "$_ca_real" = "PD" ] || [ "$_ca_real" = "USB_PD_PPS" ]; then
        if u1_is_uint "$_ca_curr" && [ "$_ca_curr" -lt 20000000 ]; then
            printf 'generic_pps_ocp_capped'
        else
            printf 'generic_pd_pps'
        fi
        return 0
    fi
    printf 'standard_or_unknown'
}

u1_restore_state() {
    _ur_ok=0
    if [ -f "$SNAP_CURR" ] && [ ! -L "$SNAP_CURR" ] && [ ! -p "$SNAP_CURR" ]; then
        _ur_c="$(u1_read_sysfs "$SNAP_CURR")"
        if u1_is_uint "$_ur_c" && [ -w "${SYS_THERM}/wired_chg_curr" ]; then
            u1_write_sysfs "${SYS_THERM}/wired_chg_curr" "$_ur_c" || _ur_ok=1
        fi
        rm -f "$SNAP_CURR" 2>/dev/null || true
    fi
    if [ -f "$SNAP_PPS" ] && [ ! -L "$SNAP_PPS" ] && [ ! -p "$SNAP_PPS" ]; then
        _ur_p="$(u1_read_sysfs "$SNAP_PPS")"
        if [ "$_ur_p" = "0" ] || [ "$_ur_p" = "1" ]; then
            if [ -w "$SYS_PPS_MOD" ]; then
                u1_write_sysfs "$SYS_PPS_MOD" "$_ur_p" || _ur_ok=1
            fi
        fi
        rm -f "$SNAP_PPS" 2>/dev/null || true
    fi
    if [ -n "$RESTORE_BSEC_HOOK" ] && [ -x "$RESTORE_BSEC_HOOK" ] && [ ! -L "$RESTORE_BSEC_HOOK" ]; then
        "$RESTORE_BSEC_HOOK" >/dev/null 2>&1 || _ur_ok=1
    fi
    return "$_ur_ok"
}

u1_collect_samples() {
    _cs_tsv="$1"
    _cs_has_temp=0
    _cs_peak_temp=0
    _cs_peak_mw=0
    _cs_min_temp=0
    _cs_i=1
    if [ -n "$_cs_tsv" ]; then
        if [ -L "$_cs_tsv" ] || [ -p "$_cs_tsv" ]; then
            return 2
        fi
        printf 'tick\tcapacity_pct\tbatt_temp_dc\tvbat_mv\tibat_ma\tvbus_mv\tibus_ma\tpower_mw\twired_chg_curr_ua\tadapter_svid\tverified\tverify_process\tfg_authentic\treal_type\ttier\n' > "$_cs_tsv" || return 2
    fi
    while [ "$_cs_i" -le "$SAMPLES" ]; do
        _cs_soc="$(u1_read_sysfs "${SYS_BATT}/capacity")"
        _cs_temp="$(u1_read_sysfs "${SYS_BATT}/temp")"
        _cs_vbat_uv="$(u1_read_sysfs "${SYS_BATT}/voltage_now")"
        _cs_ibat_ua="$(u1_read_sysfs "${SYS_BATT}/current_now")"
        _cs_vbus_uv="$(u1_read_sysfs "${SYS_USB}/voltage_now")"
        _cs_ibus_ua="$(u1_read_sysfs "${SYS_USB}/current_now")"
        _cs_curr="$(u1_read_sysfs "${SYS_THERM}/wired_chg_curr")"
        _cs_svid="$(u1_read_sysfs "${SYS_PD}/adapter_svid")"
        _cs_ver="$(u1_read_sysfs "${SYS_PD}/verified")"
        _cs_vproc="$(u1_read_sysfs "${SYS_PD}/verify_process")"
        _cs_auth="$(u1_read_sysfs "${SYS_FG}/authentic")"
        _cs_rtype="$(u1_read_sysfs "${SYS_USB}/real_type")"

        if ! u1_is_sint "$_cs_temp"; then
            printf 'BATCH2B_U1_RESULT=FAIL reason=unreadable_batt_temp tick=%s\n' "$_cs_i"
            return 1
        fi
        _cs_temp="$(u1_norm_dec "$_cs_temp")"
        if [ "$_cs_temp" -ge "$MAX_TEMP_DC" ]; then
            printf 'U1_THERMAL_ABORT tick=%s batt_temp_dc=%s ceiling_dc=%s\n' "$_cs_i" "$_cs_temp" "$MAX_TEMP_DC"
            return 3
        fi
        if [ "$_cs_has_temp" -eq 0 ]; then
            _cs_peak_temp="$_cs_temp"
            _cs_min_temp="$_cs_temp"
            _cs_has_temp=1
        else
            if [ "$_cs_temp" -gt "$_cs_peak_temp" ]; then
                _cs_peak_temp="$_cs_temp"
            fi
            if [ "$_cs_temp" -lt "$_cs_min_temp" ]; then
                _cs_min_temp="$_cs_temp"
            fi
        fi

        _cs_vbat_mv=0
        _cs_ibat_ma=0
        _cs_vbus_mv=0
        _cs_ibus_ma=0
        _cs_mw=0
        if u1_is_sint "$_cs_vbat_uv"; then _cs_vbat_mv=$(( $(u1_norm_dec "$_cs_vbat_uv") / 1000 )); fi
        if u1_is_sint "$_cs_ibat_ua"; then _cs_ibat_ma=$(( $(u1_norm_dec "$(u1_abs_int "$_cs_ibat_ua")") / 1000 )); fi
        if u1_is_sint "$_cs_vbus_uv"; then _cs_vbus_mv=$(( $(u1_norm_dec "$_cs_vbus_uv") / 1000 )); fi
        if u1_is_sint "$_cs_ibus_ua"; then _cs_ibus_ma=$(( $(u1_norm_dec "$(u1_abs_int "$_cs_ibus_ua")") / 1000 )); fi
        if [ "$_cs_vbus_mv" -gt 0 ] && [ "$_cs_ibus_ma" -gt 0 ]; then
            _cs_mw=$(( (_cs_vbus_mv * _cs_ibus_ma) / 1000 ))
        elif [ "$_cs_vbat_mv" -gt 0 ] && [ "$_cs_ibat_ma" -gt 0 ]; then
            _cs_mw=$(( (_cs_vbat_mv * _cs_ibat_ma) / 1000 ))
        fi
        if [ "$_cs_mw" -gt "$_cs_peak_mw" ]; then
            _cs_peak_mw="$_cs_mw"
        fi

        _cs_tier="$(u1_classify_adapter "$_cs_svid" "$_cs_rtype" "$_cs_curr")"
        printf 'U1_SAMPLE tick=%s soc=%s temp_dc=%s vbus_mv=%s ibus_ma=%s power_mw=%s wired_chg_curr=%s svid=%s verified=%s tier=%s\n' \
            "$_cs_i" "$_cs_soc" "$_cs_temp" "$_cs_vbus_mv" "$_cs_ibus_ma" "$_cs_mw" "$_cs_curr" "$_cs_svid" "$_cs_ver" "$_cs_tier"
        if [ -n "$_cs_tsv" ]; then
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$_cs_i" "$_cs_soc" "$_cs_temp" "$_cs_vbat_mv" "$_cs_ibat_ma" "$_cs_vbus_mv" "$_cs_ibus_ma" \
                "$_cs_mw" "$_cs_curr" "$_cs_svid" "$_cs_ver" "$_cs_vproc" "$_cs_auth" "$_cs_rtype" "$_cs_tier" >> "$_cs_tsv"
        fi

        if [ "$_cs_i" -lt "$SAMPLES" ] && [ "$INTERVAL_SEC" -gt 0 ]; then
            sleep "$INTERVAL_SEC"
        fi
        _cs_i=$((_cs_i + 1))
    done
    U1_LAST_PEAK_TEMP="$_cs_peak_temp"
    U1_LAST_TEMP_DELTA=$((_cs_peak_temp - _cs_min_temp))
    U1_LAST_PEAK_MW="$_cs_peak_mw"
    return 0
}

U1_LAST_PEAK_TEMP=0
U1_LAST_TEMP_DELTA=0
U1_LAST_PEAK_MW=0

if [ "$ACTION" = "status" ]; then
    _st_nodes="$(u1_audit_nodes)"
    _st_soc="$(u1_read_sysfs "${SYS_BATT}/capacity")"
    _st_temp="$(u1_read_sysfs "${SYS_BATT}/temp")"
    _st_curr="$(u1_read_sysfs "${SYS_THERM}/wired_chg_curr")"
    _st_pps="$(u1_norm_bool01 "$(u1_read_sysfs "$SYS_PPS_MOD")")"
    printf 'U1_STATUS nodes=%s/17 soc=%s temp_dc=%s wired_chg_curr=%s enable_pps_div4=%s\n' \
        "$_st_nodes" "$_st_soc" "$_st_temp" "$_st_curr" "$_st_pps"
    printf 'BATCH2B_U1_RESULT=PASS action=status\n'
    exit 0
fi

if [ "$ACTION" = "rollback" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_RUN u1 rollback would restore wired_chg_curr and enable_pps_div4\n'
        printf 'BATCH2B_U1_RESULT=PASS action=rollback dry_run=1\n'
        exit 0
    fi
    if ! u1_restore_state; then
        printf 'BATCH2B_U1_RESULT=FAIL action=rollback reason=restore_sysfs_failed\n'
        exit 1
    fi
    printf 'BATCH2B_U1_RESULT=PASS action=rollback\n'
    exit 0
fi

_cur_nodes="$(u1_audit_nodes)"
_cur_soc="$(u1_read_sysfs "${SYS_BATT}/capacity")"
_cur_temp="$(u1_read_sysfs "${SYS_BATT}/temp")"

if ! u1_is_uint "$_cur_soc"; then
    printf 'BATCH2B_U1_RESULT=FAIL action=%s reason=missing_battery_capacity\n' "$ACTION"
    exit 1
fi
if ! u1_is_sint "$_cur_temp"; then
    printf 'BATCH2B_U1_RESULT=FAIL action=%s reason=missing_battery_temp\n' "$ACTION"
    exit 1
fi
if [ "$_cur_temp" -ge "$MAX_TEMP_DC" ]; then
    printf 'BATCH2B_U1_RESULT=FAIL action=%s reason=thermal_abort temp_dc=%s ceiling_dc=%s\n' "$ACTION" "$_cur_temp" "$MAX_TEMP_DC"
    exit 1
fi

if [ "$ACTION" = "preflight" ] || [ "$ACTION" = "sample" ]; then
    if [ "$_cur_soc" -ge "$MAX_SOC" ] && [ "$ALLOW_HIGH_SOC_RO" -eq 0 ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=%s reason=soc_above_limit soc=%s max_soc=%s\n' "$ACTION" "$_cur_soc" "$MAX_SOC"
        exit 1
    fi
    if [ "$ACTION" = "preflight" ]; then
        printf 'U1_PREFLIGHT nodes=%s/17 soc=%s temp_dc=%s max_soc=%s max_temp_dc=%s\n' \
            "$_cur_nodes" "$_cur_soc" "$_cur_temp" "$MAX_SOC" "$MAX_TEMP_DC"
        printf 'BATCH2B_U1_RESULT=PASS action=preflight nodes=%s/17 soc=%s\n' "$_cur_nodes" "$_cur_soc"
        exit 0
    fi
    _s_tsv=""
    if [ -n "$EVIDENCE_DIR" ]; then
        mkdir -p "$EVIDENCE_DIR" 2>/dev/null || { printf 'BATCH2B_U1_RESULT=FAIL action=sample reason=evidence_mkdir_failed\n'; exit 1; }
        _s_tsv="${EVIDENCE_DIR}/u1_power_ocp_thermal_samples.tsv"
    fi
    u1_collect_samples "$_s_tsv"
    _cs_rc=$?
    if [ "$_cs_rc" -eq 3 ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=sample reason=thermal_abort\n'
        exit 1
    elif [ "$_cs_rc" -ne 0 ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=sample reason=sample_error rc=%s\n' "$_cs_rc"
        exit 1
    fi
    printf 'BATCH2B_U1_RESULT=PASS action=sample samples=%s peak_mw=%s peak_temp_dc=%s temp_delta_dc=%s\n' \
        "$SAMPLES" "$U1_LAST_PEAK_MW" "$U1_LAST_PEAK_TEMP" "$U1_LAST_TEMP_DELTA"
    exit 0
fi

# ACTION == run (live reversible run: strictly requires SOC < MAX_SOC even if --allow-high-soc-readonly was set!)
if [ "$_cur_soc" -ge "$MAX_SOC" ]; then
    printf 'BATCH2B_U1_RESULT=FAIL action=run reason=soc_above_limit soc=%s max_soc=%s\n' "$_cur_soc" "$MAX_SOC"
    exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY_RUN u1: bin=%s soc=%s (<%s) temp_dc=%s (<%s) samples=%s interval=%s\n' \
        "$BIN_PATH" "$_cur_soc" "$MAX_SOC" "$_cur_temp" "$MAX_TEMP_DC" "$SAMPLES" "$INTERVAL_SEC"
    printf 'BATCH2B_U1_RESULT=PASS action=run dry_run=1 soc=%s\n' "$_cur_soc"
    exit 0
fi

if [ "$SKIP_EXEC" -eq 0 ]; then
    if [ ! -x "$BIN_PATH" ] || [ -L "$BIN_PATH" ] || [ -p "$BIN_PATH" ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=missing_or_unsafe_bin\n'
        exit 1
    fi
fi

if [ -n "$KEY_FILE" ]; then
    if [ ! -f "$KEY_FILE" ] || [ -L "$KEY_FILE" ] || [ -p "$KEY_FILE" ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=unsafe_key_file\n'
        exit 1
    fi
fi

mkdir -p "$STATE_DIR" 2>/dev/null || {
    printf 'BATCH2B_U1_RESULT=FAIL action=run reason=mkdir_state_failed\n'
    exit 1
}

_r_tsv=""
if [ -n "$EVIDENCE_DIR" ]; then
    mkdir -p "$EVIDENCE_DIR" 2>/dev/null || {
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=mkdir_evidence_failed\n'
        exit 1
    }
    _r_tsv="${EVIDENCE_DIR}/u1_power_ocp_thermal_samples.tsv"
fi

# Snapshot original wired_chg_curr and enable_pps_div4 before any write
_orig_curr="$(u1_read_sysfs "${SYS_THERM}/wired_chg_curr")"
if u1_is_uint "$_orig_curr" && [ ! -f "$SNAP_CURR" ]; then
    u1_atomic_write "$SNAP_CURR" "$_orig_curr" || {
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=snapshot_curr_failed\n'
        exit 1
    }
fi
_orig_pps="$(u1_norm_bool01 "$(u1_read_sysfs "$SYS_PPS_MOD")")"
if [ "$_orig_pps" = "0" ] || [ "$_orig_pps" = "1" ]; then
    if [ ! -f "$SNAP_PPS" ]; then
        u1_atomic_write "$SNAP_PPS" "$_orig_pps" || {
            printf 'BATCH2B_U1_RESULT=FAIL action=run reason=snapshot_pps_failed\n'
            exit 1
        }
    fi
fi

U1_NEED_RESTORE=1
U1_CHILD_PID=""
u1_on_exit() {
    if [ -n "$U1_CHILD_PID" ]; then
        kill "$U1_CHILD_PID" 2>/dev/null || true
        wait "$U1_CHILD_PID" 2>/dev/null || true
        U1_CHILD_PID=""
    fi
    if [ "$U1_NEED_RESTORE" -eq 1 ]; then
        U1_NEED_RESTORE=0
        u1_restore_state >/dev/null 2>&1 || true
    fi
}
u1_on_sig() {
    trap '' INT TERM
    u1_on_exit
    exit 130
}
trap u1_on_exit EXIT
trap u1_on_sig INT TERM

# Disable kernel polling fallback for clean mutual exclusion if writable
if [ -w "$SYS_PPS_MOD" ]; then
    u1_write_sysfs "$SYS_PPS_MOD" "0" || {
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=disable_pps_mod_failed\n'
        exit 1
    }
fi

# Run open-batterysecret single-shot pass (background + wait so SIGINT/SIGTERM
# interrupts immediately under POSIX sh without waiting for child exit)
if [ "$SKIP_EXEC" -eq 0 ]; then
    _obs_sysroot="$SYSROOT"
    [ -z "$_obs_sysroot" ] && _obs_sysroot="/"
    if [ -n "$KEY_FILE" ]; then
        "$BIN_PATH" --sysroot "$_obs_sysroot" --fg-mode "$FG_MODE" --key-file "$KEY_FILE" \
            --stats-file "$STATS_FILE" --lock-file "$LOCK_FILE" --once >/dev/null 2>&1 &
    else
        "$BIN_PATH" --sysroot "$_obs_sysroot" --fg-mode "$FG_MODE" \
            --stats-file "$STATS_FILE" --lock-file "$LOCK_FILE" --once >/dev/null 2>&1 &
    fi
    U1_CHILD_PID=$!
    wait "$U1_CHILD_PID"
    _obs_rc=$?
    U1_CHILD_PID=""
    if [ "$_obs_rc" -ne 0 ]; then
        printf 'BATCH2B_U1_RESULT=FAIL action=run reason=open_batterysecret_failed rc=%s\n' "$_obs_rc"
        exit 1
    fi
fi

# Collect power / OCP / thermal samples with live thermal abort check
u1_collect_samples "$_r_tsv"
_cs_rc=$?
if [ "$_cs_rc" -eq 3 ]; then
    u1_restore_state >/dev/null 2>&1 || true
    U1_NEED_RESTORE=0
    printf 'BATCH2B_U1_RESULT=FAIL action=run reason=thermal_abort restored=1\n'
    exit 1
elif [ "$_cs_rc" -ne 0 ]; then
    u1_restore_state >/dev/null 2>&1 || true
    U1_NEED_RESTORE=0
    printf 'BATCH2B_U1_RESULT=FAIL action=run reason=sample_error rc=%s restored=1\n' "$_cs_rc"
    exit 1
fi

# Automatic reversible rollback at end of test window
if ! u1_restore_state; then
    U1_NEED_RESTORE=0
    printf 'BATCH2B_U1_RESULT=FAIL action=run reason=post_restore_failed\n'
    exit 1
fi
U1_NEED_RESTORE=0

printf 'BATCH2B_U1_RESULT=PASS action=run samples=%s peak_mw=%s peak_temp_dc=%s temp_delta_dc=%s restored=1\n' \
    "$SAMPLES" "$U1_LAST_PEAK_MW" "$U1_LAST_PEAK_TEMP" "$U1_LAST_TEMP_DELTA"
exit 0
