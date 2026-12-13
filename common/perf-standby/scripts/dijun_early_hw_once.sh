#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun_early_hw_once.sh - #00-C2 Idempotent One-Shot Hardware Register & Calibration Setup
# Strictly <= 115 lines, pure Toybox POSIX sh (grep -qaE only, zero 0666/0777, zero sleep 3).
set -u
umask 0022
export PATH="/system/bin:/vendor/bin:/bin:/usr/bin"
SYSROOT="${DIJUN_HW_ONCE_SYSROOT:-}"
MODE="daily"
BRI_ZERO="0"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --sysroot) SYSROOT="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-daily}"; shift 2 ;;
        --unattended-bri-zero) BRI_ZERO="1"; shift ;;
        *) shift ;;
    esac
done
[ "$SYSROOT" = "/" ] && SYSROOT=""

# 1. Raise shell-thermal trip points (40C / 45C; fallback mode=disabled) & clear cooling_device0..3
for _tz in "${SYSROOT}/sys/class/thermal"/thermal_zone*; do
    [ -r "${_tz}/type" ] || continue
    IFS= read -r _tzt < "${_tz}/type" 2>/dev/null || _tzt=""
    [ "$_tzt" = "shell-thermal" ] || continue
    _ok=1
    printf '40000' > "${_tz}/trip_point_0_temp" 2>/dev/null || _ok=0
    printf '45000' > "${_tz}/trip_point_1_temp" 2>/dev/null || _ok=0
    [ "$_ok" -eq 0 ] && [ -w "${_tz}/mode" ] && printf 'disabled' > "${_tz}/mode" 2>/dev/null || true
done
for _ci in 0 1 2 3; do
    [ -w "${SYSROOT}/sys/class/thermal/cooling_device${_ci}/cur_state" ] && \
        printf '0' > "${SYSROOT}/sys/class/thermal/cooling_device${_ci}/cur_state" 2>/dev/null || true
done

# 2. Switch cpufreq policy0/2/4/8 to xres & restore cpuinfo_max_freq (never lock policy8 min_freq)
for _pol in policy0 policy2 policy4 policy8; do
    _pd="${SYSROOT}/sys/devices/system/cpu/cpufreq/${_pol}"
    [ -d "$_pd" ] || continue
    if [ -r "${_pd}/scaling_available_governors" ] && grep -qaE "xres" "${_pd}/scaling_available_governors" 2>/dev/null; then
        printf 'xres' > "${_pd}/scaling_governor" 2>/dev/null || true
    fi
    if [ -r "${_pd}/cpuinfo_max_freq" ] && [ -w "${_pd}/scaling_max_freq" ]; then
        IFS= read -r _mx < "${_pd}/cpuinfo_max_freq" 2>/dev/null || _mx=""
        [ -n "$_mx" ] && printf '%s' "$_mx" > "${_pd}/scaling_max_freq" 2>/dev/null || true
    fi
done

# 3. Activate xr_gpufreq dynamic policy 0 & 240Hz touch sampling + LBP raw=0
if [ -r "${SYSROOT}/sys/class/devfreq/gpufreq/governor" ] && [ -w "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy" ]; then
    IFS= read -r _gg < "${SYSROOT}/sys/class/devfreq/gpufreq/governor" 2>/dev/null || _gg=""
    if [ "$_gg" = "dynamic" ]; then
        printf '0:75:556800000:8,70:441600000:85:806400000:92' > "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy" 2>/dev/null || true
        [ -w "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy_index" ] && printf '0' > "${SYSROOT}/sys/class/devfreq/gpufreq/dynamic/policy_index" 2>/dev/null || true
    fi
fi
[ -w "${SYSROOT}/sys/class/touch/touch_dev/enable_touch_raw" ] && printf '0\n' > "${SYSROOT}/sys/class/touch/touch_dev/enable_touch_raw" 2>/dev/null || true
if [ -z "$SYSROOT" ]; then
    [ -x /vendor/bin/dijun-touch-ctl ] && /vendor/bin/dijun-touch-ctl rate 240 >/dev/null 2>&1 || true
    [ -x /vendor/bin/apply_cs40l26_calibration.sh ] && PERSIST_DIR="/mnt/vendor/persist/haptics" WAIT_MS=4000 /vendor/bin/apply_cs40l26_calibration.sh >/dev/null 2>&1 || true
    [ -x /vendor/bin/clear_misc_bcb_safely.sh ] && /system/bin/sh /vendor/bin/clear_misc_bcb_safely.sh --apply >/dev/null 2>&1 || true
    [ -x /vendor/bin/dijun-sched-tune ] && /vendor/bin/dijun-sched-tune --apply >/dev/null 2>&1 || true
    [ -x /vendor/bin/fix_dijun_torch_coldboot.sh ] && /system/bin/sh /vendor/bin/fix_dijun_torch_coldboot.sh >/dev/null 2>&1 || true
    [ -x /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh ] && /system/bin/sh /vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh --apply >/dev/null 2>&1 || true
fi

# 4. xm_power auth sysfs DAC (zero 0666) + clear stale 500mA MIN-votes
_xmp="${SYSROOT}/sys/class/xm_power"
if [ -d "$_xmp" ]; then
    chmod 0755 "$_xmp" "$_xmp/fuelgauge" "$_xmp/fuelgauge/strategy_fg" "$_xmp/typec" "$_xmp/typec/strategy_pd_auth" \
        "$_xmp/charger" "$_xmp/charger/charge_interface" "$_xmp/charger/charger_thermal" "$_xmp/charger/smart_charge" 2>/dev/null || true
    for _an in "$_xmp/fuelgauge/strategy_fg/authentic" "$_xmp/fuelgauge/strategy_fg/batt_auth" \
        "$_xmp/typec/strategy_pd_auth/authentic" "$_xmp/typec/strategy_pd_auth/verified" \
        "$_xmp/typec/strategy_pd_auth/verify_process" "$_xmp/typec/strategy_pd_auth/request_vdm_cmd" \
        "$_xmp/typec/strategy_pd_auth/verify_slave_flag"; do
        [ -e "$_an" ] && chown 0:1000 "$_an" 2>/dev/null || true
        [ -e "$_an" ] && chmod 0664 "$_an" 2>/dev/null || true
    done
    for _vn in "$_xmp/charger/charge_interface/iin_limit" "$_xmp/charger/charge_interface/ichg_limit"; do
        if [ -w "$_vn" ]; then
            printf 'charge_guard buck 0\n' > "$_vn" 2>/dev/null || true
            printf 'dijun_smart_chg buck 0\n' > "$_vn" 2>/dev/null || true
            printf 'dijun_smart_chg wl_buck 0\n' > "$_vn" 2>/dev/null || true
        fi
    done
fi

# 5. User Ruling #4: auto preserves persisted unattended_mode=1; daily=100%(5242896); unattended=80%(5242897) unless policy_source=user.
_um_dir="${SYSROOT}/data/vendor/dijun"; mkdir -p "$_um_dir" 2>/dev/null || true
if [ "$MODE" = "auto" ]; then
    _um_det=""
    [ -z "$SYSROOT" ] && command -v param >/dev/null 2>&1 && case "$(param get persist.dijun.unattended_mode 2>/dev/null || true)" in 1|true|enable) _um_det="1" ;; 0|false|disable) _um_det="0" ;; esac
    for _pp in "${SYSROOT}/data/service/el1/startup/parameters/public_persist_parameters" "${SYSROOT}/data/service/el1/startup/parameters/persist_parameters"; do
        [ -z "$_um_det" ] && [ -r "$_pp" ] || continue
        while IFS= read -r _pl || [ -n "$_pl" ]; do case "$_pl" in persist.dijun.unattended_mode=*) _pv="${_pl#persist.dijun.unattended_mode=}"; _pv="${_pv%\"}"; _pv="${_pv#\"}"; case "$_pv" in 1|true|enable) _um_det="1" ;; 0|false|disable) _um_det="0" ;; esac ;; esac; done < "$_pp"
    done
    if [ -z "$_um_det" ] && [ -r "${_um_dir}/unattended_mode" ]; then IFS= read -r _uf < "${_um_dir}/unattended_mode" 2>/dev/null || _uf=""; case "$_uf" in 1|true|enable) _um_det="1" ;; esac; fi
    if [ "$_um_det" = "1" ]; then MODE="unattended"; else MODE="daily"; fi
fi
if [ "$MODE" = "unattended" ]; then printf '1\n' > "${_um_dir}/unattended_mode" 2>/dev/null || true; else printf '0\n' > "${_um_dir}/unattended_mode" 2>/dev/null || true; fi
_sc="${SYSROOT}/sys/class/xm_power/charger/smart_charge/smart_chg"; _want80=0; [ "$MODE" = "unattended" ] && _want80=1; _u_dec=0
for _pf in "${_um_dir}/charging_policy.conf" "${_um_dir}/charge_policy.cfg"; do
    [ "$_u_dec" -eq 0 ] && [ -r "$_pf" ] || continue
    if grep -qaE '^policy_source=user$' "$_pf" 2>/dev/null; then
        if grep -qaE '^(bypass_80_enabled|auto_bypass)=1$' "$_pf" 2>/dev/null; then _want80=1; else _want80=0; fi; _u_dec=1
    elif ! grep -qaE '^policy_source=seed$' "$_pf" 2>/dev/null && grep -qaE '^(bypass_80_enabled|auto_bypass)=1$' "$_pf" 2>/dev/null; then _want80=1; _u_dec=1; fi
done
if [ -w "$_sc" ]; then if [ "$_want80" -eq 1 ]; then printf '5242897\n' > "$_sc" 2>/dev/null || true; else printf '5242896\n' > "$_sc" 2>/dev/null || true; fi; fi
if [ "$MODE" = "unattended" ] && [ "$BRI_ZERO" = "1" ]; then
    for _bn in "${SYSROOT}/sys/class/backlight/panel0-backlight/brightness" "${SYSROOT}/sys/class/leds/lcd-backlight/brightness"; do
        if [ -w "$_bn" ]; then printf '0\n' > "$_bn" 2>/dev/null || true; break; fi
    done
fi
exit 0
