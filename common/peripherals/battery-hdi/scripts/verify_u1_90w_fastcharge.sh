#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# verify_u1_90w_fastcharge.sh - One-click U-1 90W stock fast-charge live verification probe.
#
# Strict per-sysfs-node unit ABI:
#   - power_supply/{battery,bms,usb}/{voltage_now,current_now}: always uV / uA (no magnitude guess)
#   - xm_power/charger/charger_common/{vbus,ibus}: always mV / mA (* 1000 to uV / uA)
# Strips leading zeros before arithmetic to avoid POSIX/mksh octal parse errors.
# Fails closed (non-zero) on 0 valid samples or missing temperature telemetry.
#
# POSIX / OHOS Toybox strict: zero local/[[/awk/sed/perl/\|/10#.
# Supports --sysroot <dir> for deterministic offline mock testing.

set -eu

SYSROOT=""
SAMPLES=5
INTERVAL=1
MIN_PEAK_W=55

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
        --samples)
            [ $# -ge 2 ] || { echo "ERROR: --samples requires int" >&2; exit 2; }
            SAMPLES="$2"
            shift 2
            ;;
        --samples=*)
            SAMPLES="${1#--samples=}"
            shift
            ;;
        --interval)
            [ $# -ge 2 ] || { echo "ERROR: --interval requires int" >&2; exit 2; }
            INTERVAL="$2"
            shift 2
            ;;
        --interval=*)
            INTERVAL="${1#--interval=}"
            shift
            ;;
        --min-peak-w)
            [ $# -ge 2 ] || { echo "ERROR: --min-peak-w requires int" >&2; exit 2; }
            MIN_PEAK_W="$2"
            shift 2
            ;;
        --min-peak-w=*)
            MIN_PEAK_W="${1#--min-peak-w=}"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--sysroot DIR] [--samples N] [--interval SEC] [--min-peak-w W]"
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

is_int() {
    case "$1" in
        "") return 1 ;;
        -*)
            _ii_r="${1#-}"
            case "$_ii_r" in
                ""|*[!0123456789]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *[!0123456789]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_uint() {
    case "$1" in
        ""|*[!0123456789]*) return 1 ;;
        *) return 0 ;;
    esac
}

strip_leading_zeros() {
    _slz_s="$1"
    _slz_neg=""
    case "$_slz_s" in
        -*)
            _slz_neg="-"
            _slz_s="${_slz_s#-}"
            ;;
    esac
    while :; do
        case "$_slz_s" in
            0?) _slz_s="${_slz_s#0}" ;;
            0?*) _slz_s="${_slz_s#0}" ;;
            *) break ;;
        esac
    done
    if [ "$_slz_s" = "0" ]; then
        printf '0'
    else
        printf '%s%s' "$_slz_neg" "$_slz_s"
    fi
}

is_uint "$SAMPLES" || { echo "ERROR: invalid --samples: $SAMPLES" >&2; exit 2; }
SAMPLES=$(strip_leading_zeros "$SAMPLES")
[ "$SAMPLES" -ge 1 ] && [ "$SAMPLES" -le 120 ] || {
    echo "ERROR: invalid --samples: $SAMPLES" >&2
    exit 2
}

is_uint "$INTERVAL" || { echo "ERROR: invalid --interval: $INTERVAL" >&2; exit 2; }
INTERVAL=$(strip_leading_zeros "$INTERVAL")
[ "$INTERVAL" -le 30 ] || {
    echo "ERROR: invalid --interval: $INTERVAL" >&2
    exit 2
}

is_uint "$MIN_PEAK_W" || { echo "ERROR: invalid --min-peak-w: $MIN_PEAK_W" >&2; exit 2; }
MIN_PEAK_W=$(strip_leading_zeros "$MIN_PEAK_W")
[ "$MIN_PEAK_W" -ge 1 ] && [ "$MIN_PEAK_W" -le 120 ] || {
    echo "ERROR: invalid --min-peak-w: $MIN_PEAK_W" >&2
    exit 2
}

read_line_safe() {
    _rls_v=""
    if [ -f "$1" ] && [ ! -p "$1" ]; then
        _rls_v=$(tr -d '\r' < "$1" 2>/dev/null | head -n 1 || true)
    fi
    printf '%s' "$_rls_v"
}

read_first_str() {
    for _rfs_p in "$@"; do
        _rfs_val=$(read_line_safe "${SYSROOT}/${_rfs_p}")
        if [ -n "$_rfs_val" ]; then
            printf '%s' "$_rfs_val"
            return 0
        fi
    done
    printf ''
    return 1
}

read_first_int() {
    for _rfi_p in "$@"; do
        _rfi_val=$(read_line_safe "${SYSROOT}/${_rfi_p}")
        if is_int "$_rfi_val"; then
            strip_leading_zeros "$_rfi_val"
            return 0
        fi
    done
    printf '%s' "-999999"
    return 1
}

# Read first integer with explicit scale per node ("path:scale", e.g. scale=1 for uV/uA, 1000 for mV/mA)
read_first_scaled_int() {
    for _rfsc_spec in "$@"; do
        _rfsc_p="${_rfsc_spec%:*}"
        _rfsc_mul="${_rfsc_spec##*:}"
        _rfsc_val=$(read_line_safe "${SYSROOT}/${_rfsc_p}")
        if is_int "$_rfsc_val"; then
            _rfsc_clean=$(strip_leading_zeros "$_rfsc_val")
            if [ "$_rfsc_mul" = "1" ]; then
                printf '%s' "$_rfsc_clean"
            else
                printf '%s' "$((_rfsc_clean * _rfsc_mul))"
            fi
            return 0
        fi
    done
    printf '%s' "-999999"
    return 1
}

abs_int() {
    case "$1" in
        -*) printf '%s' "${1#-}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# 1. Read U-1 auth & negotiation attributes
FG_AUTHENTIC=$(read_first_int \
    "sys/class/xm_power/fuelgauge/strategy_fg/authentic" \
    "sys/class/subpmic-battery/authentic" || true)
PD_VERIFIED=$(read_first_int \
    "sys/class/xm_power/typec/strategy_pd_auth/verified" \
    "sys/class/subpmic-battery/pd_verifed" || true)
REAL_TYPE=$(read_first_str \
    "sys/class/xm_power/charger/charger_common/real_type" \
    "sys/class/subpmic-battery/real_type" \
    "sys/class/power_supply/usb/type" || true)
QUICK_CHARGE_TYPE=$(read_first_int \
    "sys/class/xm_power/charger/charger_common/quick_charge_type" \
    "sys/class/subpmic-battery/quick_charge_type" || true)

ADAPTER_MAX_W=0
for _ap in \
    "sys/class/xm_power/charger/charger_common/power_max" \
    "sys/class/xm_power/typec/apdo_max" \
    "sys/class/subpmic-battery/power_max"; do
    _av=$(read_line_safe "${SYSROOT}/${_ap}")
    if is_int "$_av"; then
        _av=$(strip_leading_zeros "$_av")
        if [ "$_av" -gt "$ADAPTER_MAX_W" ]; then
            ADAPTER_MAX_W="$_av"
        fi
    fi
done

# b000033 direct-read privacy invariant: local.keys in /data MUST NOT exist!
U1_LOCAL_KEYS_PATH="${SYSROOT}/data/vendor/dijun/uf_gray/open_batterysecret/local.keys"
U1_LOCAL_KEYS_EXISTS=0
if [ -e "$U1_LOCAL_KEYS_PATH" ] || [ -L "$U1_LOCAL_KEYS_PATH" ]; then
    U1_LOCAL_KEYS_EXISTS=1
fi

POLICY_BYPASS="0"
POLICY_CAP_PCT="100"
POLICY_FILE="${SYSROOT}/data/vendor/dijun/charge_policy.state"
if [ -f "$POLICY_FILE" ] && [ ! -p "$POLICY_FILE" ]; then
    while IFS= read -r _pl; do
        case "$_pl" in
            bypass=*) POLICY_BYPASS="${_pl#bypass=}" ;;
            cap_pct=*) POLICY_CAP_PCT="${_pl#cap_pct=}" ;;
        esac
    done < "$POLICY_FILE"
fi

echo "U1_90W_HANDSHAKE fg_authentic=${FG_AUTHENTIC} pd_verified=${PD_VERIFIED} real_type=${REAL_TYPE:-NONE} adapter_max_w=${ADAPTER_MAX_W} quick_charge_type=${QUICK_CHARGE_TYPE} policy_bypass=${POLICY_BYPASS} policy_cap_pct=${POLICY_CAP_PCT} u1_local_keys_exists=${U1_LOCAL_KEYS_EXISTS}"

# 2. Sample V/I/W curve across battery and VBUS rails with strict per-node unit ABI
PEAK_MW=0
PEAK_VBUS_MW=0
PEAK_BATT_MW=0
MAX_TEMP_DC=-999999
MAX_BATT_UV=0
MAX_VBUS_UV=0
MAX_IBUS_UA=0
VALID_SAMPLES=0
VALID_TEMP_SAMPLES=0

_idx=1
while [ "$_idx" -le "$SAMPLES" ]; do
    # Linux power_supply ABI is strictly uV / uA (scale=1)
    _bv=$(read_first_scaled_int \
        "sys/class/power_supply/battery/voltage_now:1" \
        "sys/class/power_supply/bms/voltage_now:1" || true)
    _bi=$(read_first_scaled_int \
        "sys/class/power_supply/battery/current_now:1" \
        "sys/class/power_supply/bms/current_now:1" || true)
    _bt=$(read_first_int "sys/class/power_supply/battery/temp" "sys/class/power_supply/bms/temp" || true)
    _bc=$(read_first_int "sys/class/power_supply/battery/capacity" "sys/class/power_supply/bms/capacity" || true)
    _bs=$(read_first_str "sys/class/power_supply/battery/status" || true)

    # power_supply/usb/{voltage_now,current_now} is uV/uA (scale=1); charger_common/{vbus,ibus} is mV/mA (scale=1000)
    _vv=$(read_first_scaled_int \
        "sys/class/power_supply/usb/voltage_now:1" \
        "sys/class/xm_power/charger/charger_common/vbus:1000" || true)
    _vi=$(read_first_scaled_int \
        "sys/class/power_supply/usb/current_now:1" \
        "sys/class/xm_power/charger/charger_common/ibus:1000" || true)

    _bi_abs=$(abs_int "$_bi")
    _vi_abs=$(abs_int "$_vi")

    _batt_mw=0
    if [ "$_bv" -gt 0 ] && [ "$_bi" != "-999999" ]; then
        VALID_SAMPLES=$((VALID_SAMPLES + 1))
        _bmv=$((_bv / 1000))
        _bma=$((_bi_abs / 1000))
        _batt_mw=$(( (_bmv * _bma) / 1000 ))
        if [ "$_bv" -gt "$MAX_BATT_UV" ]; then MAX_BATT_UV="$_bv"; fi
    fi

    _vbus_mw=0
    if [ "$_vv" -gt 0 ] && [ "$_vi" != "-999999" ]; then
        _vmv=$((_vv / 1000))
        _vma=$((_vi_abs / 1000))
        _vbus_mw=$(( (_vmv * _vma) / 1000 ))
        if [ "$_vv" -gt "$MAX_VBUS_UV" ]; then MAX_VBUS_UV="$_vv"; fi
        if [ "$_vi_abs" -gt "$MAX_IBUS_UA" ]; then MAX_IBUS_UA="$_vi_abs"; fi
    fi

    if [ "$_bt" != "-999999" ]; then
        VALID_TEMP_SAMPLES=$((VALID_TEMP_SAMPLES + 1))
        if [ "$_bt" -gt "$MAX_TEMP_DC" ]; then
            MAX_TEMP_DC="$_bt"
        fi
    fi
    if [ "$_batt_mw" -gt "$PEAK_BATT_MW" ]; then PEAK_BATT_MW="$_batt_mw"; fi
    if [ "$_vbus_mw" -gt "$PEAK_VBUS_MW" ]; then PEAK_VBUS_MW="$_vbus_mw"; fi
    _smw="$_batt_mw"
    if [ "$_vbus_mw" -gt "$_smw" ]; then _smw="$_vbus_mw"; fi
    if [ "$_smw" -gt "$PEAK_MW" ]; then PEAK_MW="$_smw"; fi

    echo "U1_90W_SAMPLE idx=${_idx} cap=${_bc} status=${_bs:-UNKNOWN} temp_dc=${_bt} batt_uv=${_bv} batt_ua=${_bi} batt_mw=${_batt_mw} vbus_uv=${_vv} ibus_ua=${_vi_abs} vbus_mw=${_vbus_mw}"

    if [ "$_idx" -lt "$SAMPLES" ] && [ "$INTERVAL" -gt 0 ]; then
        sleep "$INTERVAL"
    fi
    _idx=$((_idx + 1))
done

# 3. Safety ceilings check (Fail-Closed)
SAFETY_FAIL=""
if [ "$U1_LOCAL_KEYS_EXISTS" -ne 0 ]; then
    SAFETY_FAIL="${SAFETY_FAIL}local_keys_in_data;"
fi
if [ "$VALID_TEMP_SAMPLES" -gt 0 ] && [ "$MAX_TEMP_DC" -gt 480 ]; then
    SAFETY_FAIL="${SAFETY_FAIL}overtemp_dc=${MAX_TEMP_DC};"
fi
if [ "$MAX_BATT_UV" -gt 4650000 ]; then
    SAFETY_FAIL="${SAFETY_FAIL}batt_ov_uv=${MAX_BATT_UV};"
fi
if [ "$MAX_VBUS_UV" -gt 22000000 ]; then
    SAFETY_FAIL="${SAFETY_FAIL}vbus_ov_uv=${MAX_VBUS_UV};"
fi
if [ "$MAX_IBUS_UA" -gt 12000000 ]; then
    SAFETY_FAIL="${SAFETY_FAIL}ibus_oc_ua=${MAX_IBUS_UA};"
fi

AUTH_OK=0
case "$REAL_TYPE" in
    PD_PPS|PPS|USB_PD_PPS)
        if [ "$FG_AUTHENTIC" = "1" ] && [ "$PD_VERIFIED" = "1" ] && \
           [ "$ADAPTER_MAX_W" -ge 90 ] && [ "$QUICK_CHARGE_TYPE" -ge 3 ]; then
            AUTH_OK=1
        fi
        ;;
esac

MIN_PEAK_MW=$((MIN_PEAK_W * 1000))
echo "U1_90W_SUMMARY samples=${VALID_SAMPLES} temp_samples=${VALID_TEMP_SAMPLES} peak_mw=${PEAK_MW} peak_vbus_mw=${PEAK_VBUS_MW} peak_batt_mw=${PEAK_BATT_MW} max_temp_dc=${MAX_TEMP_DC} max_batt_uv=${MAX_BATT_UV} max_vbus_uv=${MAX_VBUS_UV} max_ibus_ua=${MAX_IBUS_UA} auth_ok=${AUTH_OK} safety_fail=${SAFETY_FAIL:-NONE}"

if [ -n "$SAFETY_FAIL" ]; then
    echo "U1_90W_VERDICT=FAIL_SAFETY"
    exit 3
fi
if [ "$VALID_SAMPLES" -eq 0 ] || [ "$VALID_TEMP_SAMPLES" -eq 0 ]; then
    echo "U1_90W_VERDICT=FAIL_TELEMETRY_MISSING"
    exit 4
fi
if [ "$AUTH_OK" -ne 1 ]; then
    echo "U1_90W_VERDICT=FAIL_AUTH_OR_NEGOTIATION"
    exit 1
fi
if [ "$PEAK_MW" -ge "$MIN_PEAK_MW" ]; then
    echo "U1_90W_VERDICT=PASS_90W_VERIFIED"
    exit 0
fi
echo "U1_90W_VERDICT=PASS_AUTH_POWER_LIMITED"
exit 0
