#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun_early_hw_once.sh - #00-C2 Idempotent One-Shot Hardware Register & Calibration Setup
# Strictly <= 115 lines, pure POSIX builtins + direct /system/bin/toybox (zero lnk_file symlinks, zero O_CREAT on sysfs_pg).
set -u
umask 0022
SYSROOT="${DIJUN_HW_ONCE_SYSROOT:-}"; MODE="daily"; BRI_ZERO="0"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --sysroot) SYSROOT="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-daily}"; shift 2 ;;
        --unattended-bri-zero) BRI_ZERO="1"; shift ;;
        *) shift ;;
    esac
done
[ "$SYSROOT" = "/" ] && SYSROOT=""
[ -z "$SYSROOT" ] && export PATH="/system/bin:/vendor/bin:/bin:/usr/bin"
TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"; [ -x "$TB" ] || TB=""
PB="${DIJUN_PARAM_BIN:-/system/bin/param}"
_tb() { if [ -n "$TB" ]; then "$TB" "$@"; else "$@"; fi; }
_w_atom() { _t="${2}.tmp.$$"; if echo "$1" > "$_t" 2>/dev/null; then _tb mv -f "$_t" "$2" 2>/dev/null || _tb rm -f "$_t" 2>/dev/null || true; else _tb rm -f "$_t" 2>/dev/null || true; fi; }

# 1. Raise shell-thermal passive trips (40C/45C, never trip2 critical; fallback mode=disabled), hand off 0:1000 0664 to thermd, clear cdev0..3
for _tz in "${SYSROOT}/sys/class/thermal"/thermal_zone*; do
    [ -r "${_tz}/type" ] || continue
    _tzt=""; IFS= read -r _tzt < "${_tz}/type" 2>/dev/null || true
    [ "$_tzt" = "shell-thermal" ] || continue
    _ok=1; _tp0=""; _tp1=""
    [ -r "${_tz}/trip_point_0_type" ] && IFS= read -r _tp0 < "${_tz}/trip_point_0_type" 2>/dev/null || true
    [ -r "${_tz}/trip_point_1_type" ] && IFS= read -r _tp1 < "${_tz}/trip_point_1_type" 2>/dev/null || true
    if [ -e "${_tz}/trip_point_0_type" ] && [ "$_tp0" != "passive" ]; then continue; fi
    if [ -e "${_tz}/trip_point_1_type" ] && [ "$_tp1" != "passive" ]; then continue; fi
    if [ ! -L "${_tz}/trip_point_0_temp" ] && [ -f "${_tz}/trip_point_0_temp" ] && [ -w "${_tz}/trip_point_0_temp" ]; then echo '40000' > "${_tz}/trip_point_0_temp" 2>/dev/null || _ok=0; else _ok=0; fi
    if [ ! -L "${_tz}/trip_point_1_temp" ] && [ -f "${_tz}/trip_point_1_temp" ] && [ -w "${_tz}/trip_point_1_temp" ]; then echo '45000' > "${_tz}/trip_point_1_temp" 2>/dev/null || _ok=0; else _ok=0; fi
    [ "$_ok" -eq 0 ] && [ ! -L "${_tz}/mode" ] && [ -f "${_tz}/mode" ] && [ -w "${_tz}/mode" ] && echo 'disabled' > "${_tz}/mode" 2>/dev/null || true
    for _sn in "${_tz}/trip_point_0_temp" "${_tz}/trip_point_1_temp" "${_tz}/mode"; do [ ! -L "$_sn" ] && [ -f "$_sn" ] && [ -w "$_sn" ] && _tb chown 0:1000 "$_sn" 2>/dev/null || true; [ ! -L "$_sn" ] && [ -f "$_sn" ] && [ -w "$_sn" ] && _tb chmod 0664 "$_sn" 2>/dev/null || true; done
done
for _ci in 0 1 2 3; do _cd="${SYSROOT}/sys/class/thermal/cooling_device${_ci}"; _cs="${_cd}/cur_state"; _ct=""; [ -r "${_cd}/type" ] && IFS= read -r _ct < "${_cd}/type" 2>/dev/null || true; case "$_ct" in ""|cpufreq-cpu*) if [ ! -e "${_cd}/type" ] || [ -n "$_ct" ]; then [ ! -L "$_cs" ] && [ -f "$_cs" ] && [ -w "$_cs" ] && echo '0' > "$_cs" 2>/dev/null || true; [ ! -L "$_cs" ] && [ -f "$_cs" ] && [ -w "$_cs" ] && _tb chown 0:1000 "$_cs" 2>/dev/null || true; [ ! -L "$_cs" ] && [ -f "$_cs" ] && [ -w "$_cs" ] && _tb chmod 0664 "$_cs" 2>/dev/null || true; fi ;; esac; done

# 2. Switch cpufreq policy0/2/4/8 to xres & restore cpuinfo_max_freq (never lock policy8 min_freq)
for _pol in policy0 policy2 policy4 policy8; do
    _pd="${SYSROOT}/sys/devices/system/cpu/cpufreq/${_pol}"
    [ -d "$_pd" ] || continue
    if [ -r "${_pd}/scaling_available_governors" ] && [ -f "${_pd}/scaling_governor" ] && [ -w "${_pd}/scaling_governor" ]; then
        _ag=""; IFS= read -r _ag < "${_pd}/scaling_available_governors" 2>/dev/null || true
        case " $_ag " in *" xres "*) echo 'xres' > "${_pd}/scaling_governor" 2>/dev/null || true ;; esac
    fi
    if [ -r "${_pd}/cpuinfo_max_freq" ] && [ -f "${_pd}/scaling_max_freq" ] && [ -w "${_pd}/scaling_max_freq" ]; then
        _mx=""; IFS= read -r _mx < "${_pd}/cpuinfo_max_freq" 2>/dev/null || true
        [ -n "$_mx" ] && echo "$_mx" > "${_pd}/scaling_max_freq" 2>/dev/null || true
    fi
done

# 3. Activate xr_gpufreq dynamic policy 0 & 240Hz touch sampling + LBP raw=0
if [ -r "${SYSROOT}/sys/class/devfreq/gpufreq/governor" ] && [ -f "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy" ] && [ -w "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy" ]; then
    _gg=""; IFS= read -r _gg < "${SYSROOT}/sys/class/devfreq/gpufreq/governor" 2>/dev/null || true
    if [ "$_gg" = "dynamic" ]; then
        echo '0:75:556800000:8,70:441600000:85:806400000:92' > "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy" 2>/dev/null || true
        [ -f "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy_index" ] && [ -w "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy_index" ] && echo '0' > "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy_index" 2>/dev/null || true
    fi
fi
[ -f "${SYSROOT}/sys/class/touch/touch_dev/enable_touch_raw" ] && [ -w "${SYSROOT}/sys/class/touch/touch_dev/enable_touch_raw" ] && echo '0' > "${SYSROOT}/sys/class/touch/touch_dev/enable_touch_raw" 2>/dev/null || true
if [ -z "$SYSROOT" ]; then
    [ -x /vendor/bin/dijun-touch-ctl ] && /vendor/bin/dijun-touch-ctl rate 240 >/dev/null 2>&1 || true
    [ -x /vendor/bin/apply_cs40l26_calibration.sh ] && PERSIST_DIR="/mnt/vendor/persist/haptics" WAIT_MS=4000 /system/bin/sh /vendor/bin/apply_cs40l26_calibration.sh >/dev/null 2>&1 || true
    [ -x /vendor/bin/clear_misc_bcb_safely.sh ] && /system/bin/sh /vendor/bin/clear_misc_bcb_safely.sh --apply >/dev/null 2>&1 || true
    [ -x /vendor/bin/dijun-sched-tune ] && /vendor/bin/dijun-sched-tune --apply >/dev/null 2>&1 || true
    [ -x /vendor/bin/fix_dijun_torch_coldboot.sh ] && /system/bin/sh /vendor/bin/fix_dijun_torch_coldboot.sh >/dev/null 2>&1 || true
    [ -x /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh ] && /system/bin/sh /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh --apply >/dev/null 2>&1 || true
fi

# 4. xm_power auth sysfs DAC (zero 0666) + clear stale 500mA MIN-votes
_xmp="${SYSROOT}/sys/class/xm_power"
if [ -d "$_xmp" ]; then
    _tb chmod 0755 "$_xmp" "$_xmp/fuelgauge" "$_xmp/fuelgauge/strategy_fg" "$_xmp/typec" "$_xmp/typec/strategy_pd_auth" \
        "$_xmp/charger" "$_xmp/charger/charge_interface" "$_xmp/charger/charger_thermal" "$_xmp/charger/smart_charge" 2>/dev/null || true
    for _an in "$_xmp/fuelgauge/strategy_fg/authentic" "$_xmp/fuelgauge/strategy_fg/batt_auth" \
        "$_xmp/typec/strategy_pd_auth/authentic" "$_xmp/typec/strategy_pd_auth/verified" \
        "$_xmp/typec/strategy_pd_auth/verify_process" "$_xmp/typec/strategy_pd_auth/request_vdm_cmd" \
        "$_xmp/typec/strategy_pd_auth/verify_slave_flag"; do
        [ -e "$_an" ] && _tb chown 0:1000 "$_an" 2>/dev/null || true
        [ -e "$_an" ] && _tb chmod 0664 "$_an" 2>/dev/null || true
    done
    for _vn in "$_xmp/charger/charge_interface/iin_limit" "$_xmp/charger/charge_interface/ichg_limit"; do
        if [ -f "$_vn" ] && [ -w "$_vn" ]; then
            echo 'charge_guard buck 0' > "$_vn" 2>/dev/null || true
            echo 'dijun_smart_chg buck 0' > "$_vn" 2>/dev/null || true
            echo 'dijun_smart_chg wl_buck 0' > "$_vn" 2>/dev/null || true
        fi
    done
fi

# 5. User Ruling #4: auto preserves persisted unattended_mode=1; daily=100%(5242896); unattended=80%(5242897) unless policy_source=user.
_um_dir="${SYSROOT}/data/vendor/dijun"; _tb mkdir -p "$_um_dir" 2>/dev/null || true; _auto_req=0; _um_det=""; _um_existed=0; [ -e "${_um_dir}/unattended_mode" ] && _um_existed=1
if [ "$MODE" = "auto" ]; then
    _auto_req=1
    [ -z "$SYSROOT" ] && [ -x "$PB" ] && case "$("$PB" get persist.dijun.unattended_mode 2>/dev/null || true)" in 1|true|enable) _um_det="1" ;; 0|false|disable) _um_det="0" ;; esac
    for _pp in "${SYSROOT}/data/service/el1/startup/parameters/public_persist_parameters" "${SYSROOT}/data/service/el1/startup/parameters/persist_parameters"; do
        [ -z "$_um_det" ] && [ -r "$_pp" ] || continue
        while IFS= read -r _pl || [ -n "$_pl" ]; do case "$_pl" in persist.dijun.unattended_mode=*) _pv="${_pl#persist.dijun.unattended_mode=}"; _pv="${_pv%\"}"; _pv="${_pv#\"}"; case "$_pv" in 1|true|enable) _um_det="1" ;; 0|false|disable) _um_det="0" ;; esac ;; esac; done < "$_pp"
    done
    if [ -z "$_um_det" ] && [ -r "${_um_dir}/unattended_mode" ]; then _uf=""; IFS= read -r _uf < "${_um_dir}/unattended_mode" 2>/dev/null || true; case "$_uf" in 1|true|enable) _um_det="1" ;; 0|false|disable) _um_det="0" ;; esac; fi
    if [ "$_um_det" = "1" ]; then MODE="unattended"; else MODE="daily"; fi
fi
if [ "$MODE" = "unattended" ]; then _w_atom '1' "${_um_dir}/unattended_mode"; elif [ "$_auto_req" -eq 0 ] || [ "$_um_det" = "0" ] || [ "$_um_existed" -eq 0 ]; then _w_atom '0' "${_um_dir}/unattended_mode"; fi
_sc="${SYSROOT}/sys/class/xm_power/charger/smart_charge/smart_chg"; _want80=0; [ "$MODE" = "unattended" ] && _want80=1; _u_dec=0
for _pf in "${_um_dir}/charging_policy.conf" "${_um_dir}/charge_policy.cfg"; do
    [ "$_u_dec" -eq 0 ] && [ -r "$_pf" ] || continue; _ps_u=0; _ps_s=0; _b80=0
    while IFS= read -r _cl || [ -n "$_cl" ]; do case "$_cl" in policy_source=user) _ps_u=1 ;; policy_source=seed) _ps_s=1 ;; bypass_80_enabled=1|auto_bypass=1) _b80=1 ;; esac; done < "$_pf"
    if [ "$_ps_u" -eq 1 ]; then _want80=$_b80; _u_dec=1; elif [ "$_ps_s" -eq 0 ] && [ "$_b80" -eq 1 ]; then _want80=1; _u_dec=1; fi
done
if [ -f "$_sc" ] && [ -w "$_sc" ]; then if [ "$_want80" -eq 1 ]; then echo '5242897' > "$_sc" 2>/dev/null || true; elif [ "$_auto_req" -eq 0 ] || [ "$_um_det" = "0" ] || [ "$_u_dec" -eq 1 ] || [ "$_um_existed" -eq 0 ]; then echo '5242896' > "$_sc" 2>/dev/null || true; fi; fi
if [ "$MODE" = "unattended" ] && [ "$BRI_ZERO" = "1" ]; then for _bn in "${SYSROOT}/sys/class/backlight/panel0-backlight/brightness" "${SYSROOT}/sys/class/leds/lcd-backlight/brightness"; do if [ -f "$_bn" ] && [ -w "$_bn" ]; then echo '0' > "$_bn" 2>/dev/null || true; break; fi; done; fi
exit 0
