#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track D Coldboot Fragment (Audio Halo DSP + 80% Bypass Charging + WiFi MT6639)
# Strictly POSIX sh / OHOS toybox compatible:
#   - NO awk, NO tr, NO sed -i, NO grep \|, NO bashisms, NO recursive-remove
#   - Strictly preserves Sta6gBw 6 + OS4 stock txpowerctrl.cfg (c9a8a118...)
#   - Zero binary modification to wlan_drv_gen4m*.ko

set -u

SYSROOT="${DIJUN_COLDBOOT_SYSROOT:-}"
LOG_TAG="w49d_t4_coldboot"

log_t4() {
    printf '[%s] %s\n' "$LOG_TAG" "$1"
    if [ -z "$SYSROOT" ] && [ -w /dev/kmsg ]; then
        printf '<6>%s: %s\n' "$LOG_TAG" "$1" > /dev/kmsg 2>/dev/null || true
    fi
}

mkdir_safe() {
    _d="$1"
    _m="$2"
    if [ ! -d "$_d" ]; then
        mkdir -p "$_d" 2>/dev/null || true
    fi
    chmod "$_m" "$_d" 2>/dev/null || true
}

# 1. Prepare /data/vendor/dijun runtime state dirs readable by DijunControl under Enforcing=1
VDIJUN="${SYSROOT}/data/vendor/dijun"
VESC="${VDIJUN}/escape_hatch"
mkdir_safe "$VDIJUN" 0755
mkdir_safe "$VESC" 0755

# 2. DEF-11: Ensure single authoritative charging guard (dijun_pd_jeita_guard) with 80% safe default
#    Stop legacy baseline.x dijun_smart_chg_daemon if running to prevent dual-voter 0x00500010 fighting!
if [ -z "$SYSROOT" ]; then
    if command -v param >/dev/null 2>&1; then
        param set ohos.ctl.stop dijun_smart_chg_daemon >/dev/null 2>&1 || true
    fi
    for _p in /proc/[0-9]*/comm; do
        [ -r "$_p" ] || continue
        read -r _cn < "$_p" 2>/dev/null || continue
        if [ "$_cn" = "dijun_smart_chg" ]; then
            _pid="${_p#/proc/}"
            _pid="${_pid%/comm}"
            kill -TERM "$_pid" 2>/dev/null || true
        fi
    done
fi

# Release any stale legacy dijun_smart_chg 500mA MIN-votes
for _vn in \
    "${SYSROOT}/sys/class/xm_power/charger/charge_interface/iin_limit" \
    "${SYSROOT}/sys/class/xm_power/charger/charge_interface/ichg_limit"; do
    if [ -w "$_vn" ]; then
        printf 'dijun_smart_chg buck 0\n' > "$_vn" 2>/dev/null || true
        printf 'dijun_smart_chg wl_buck 0\n' > "$_vn" 2>/dev/null || true
    fi
done

# Seed default 80% safe-guard config ONLY if user has not already configured a policy
CHG_CONF="${VDIJUN}/charging_policy.conf"
CHG_CFG="${VDIJUN}/charge_policy.cfg"
if [ ! -f "$CHG_CONF" ]; then
    cat > "$CHG_CONF" <<'EOF'
charge_limit_pct=80
bypass_80_enabled=1
pps_full_unlock=1
smart_fv=0
power_cap_w=90
night_temp_guard=1
reverse_10w_enabled=0
EOF
    chmod 0644 "$CHG_CONF" 2>/dev/null || true
fi
if [ ! -f "$CHG_CFG" ]; then
    cat > "$CHG_CFG" <<'EOF'
cap_pct=80
auto_bypass=1
ui_normalize=0
power_tier=90
revchg=0
EOF
    chmod 0644 "$CHG_CFG" 2>/dev/null || true
fi

# Arm kernel endurance_pro 80% (0x00500011 = enable=1, func_type=0x10, soc_limit=80)
# ONLY when user policy has NOT explicitly set 100% / bypass_80_enabled=0
SMART_CHG_NODE="${SYSROOT}/sys/class/xm_power/charger/smart_charge/smart_chg"
_want_b80=1
if [ -r "$CHG_CONF" ]; then
    if grep -qaE '^bypass_80_enabled=0$|^charge_limit_pct=100$' "$CHG_CONF" 2>/dev/null; then
        _want_b80=0
    fi
fi
if [ -w "$SMART_CHG_NODE" ]; then
    if [ "$_want_b80" -eq 1 ]; then
        printf '5242897\n' > "$SMART_CHG_NODE" 2>/dev/null || true
        log_t4 "smart_chg armed 0x00500011 (5242897) 80pct endurance_pro"
    else
        printf '5242896\n' > "$SMART_CHG_NODE" 2>/dev/null || true
        log_t4 "smart_chg user_override 0x00500010 (5242896) 100pct full"
    fi
fi

# Start dijun_pd_jeita_guard daemon if present and not already running
PD_GUARD_BIN="${SYSROOT}/vendor/bin/dijun_pd_jeita_guard"
if [ -z "$SYSROOT" ] && [ -x "$PD_GUARD_BIN" ]; then
    _guard_alive=0
    for _p in /proc/[0-9]*/comm; do
        [ -r "$_p" ] || continue
        read -r _cn < "$_p" 2>/dev/null || continue
        case "$_cn" in
            dijun_pd_jeita*)
                _guard_alive=1
                break
                ;;
        esac
    done
    if [ "$_guard_alive" -eq 0 ]; then
        umask 0022
        "$PD_GUARD_BIN" --daemon --mode auto --interval-ms 1000 >/dev/null 2>&1 &
        printf '%s\n' "$!" > "${VESC}/pd_jeita_guard.pid" 2>/dev/null || true
        chmod 0644 "${VESC}/pd_jeita_guard.pid" 2>/dev/null || true
        log_t4 "started dijun_pd_jeita_guard pid=$!"
    fi
fi

# 3. DEF-12 (baseline-R7): Seed valid non-empty WPA2-PSK in OHOS WifiConfigFileImpl<HotspotConfig>
#    format ([HotspotConfig_0] { <HotspotConfig> ... securityType=4 ... </HotspotConfig> })
#    whenever hotspot_config.conf is absent, malformed, or lacks a valid >=8-char PSK / HUKS cipher.
#    Fixes Settings 401 "PreSharedKey length error! invalid len: 0" and R6 indented-key miss.
t4_trim_ws() {
    _s="$1"
    _cr="$(printf '\r')"
    _tab="$(printf '\t')"
    while :; do
        case "$_s" in
            " "*|${_tab}*|${_cr}*) _s="${_s#?}" ;;
            *) break ;;
        esac
    done
    while :; do
        case "$_s" in
            *" "|*${_tab}|*${_cr}) _s="${_s%?}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_s"
}

WIFI_DIR="${SYSROOT}/data/service/el1/public/wifi"
HS_CONF="${WIFI_DIR}/hotspot_config.conf"
if [ -d "$WIFI_DIR" ]; then
    _need_hs_seed=0
    _hs_has_open=0
    _hs_has_close=0
    _hs_psk=""
    _hs_enc=""
    _hs_iv=""
    _hs_sec=""
    if [ ! -s "$HS_CONF" ]; then
        _need_hs_seed=1
    else
        while IFS= read -r _raw_line || [ -n "$_raw_line" ]; do
            _ln="$(t4_trim_ws "$_raw_line")"
            case "$_ln" in
                "<HotspotConfig>")
                    _hs_has_open=1
                    ;;
                "</HotspotConfig>")
                    _hs_has_close=1
                    ;;
                preSharedKey=*)
                    _hs_psk="$(t4_trim_ws "${_ln#preSharedKey=}")"
                    ;;
                encryptedData=*)
                    _hs_enc="$(t4_trim_ws "${_ln#encryptedData=}")"
                    ;;
                IV=*)
                    _hs_iv="$(t4_trim_ws "${_ln#IV=}")"
                    ;;
                securityType=*)
                    _hs_sec="$(t4_trim_ws "${_ln#securityType=}")"
                    ;;
            esac
        done < "$HS_CONF"
        if [ "$_hs_has_open" -ne 1 ] || [ "$_hs_has_close" -ne 1 ]; then
            _need_hs_seed=1
        elif [ "$_hs_sec" = "0" ] && [ -z "$_hs_psk" ]; then
            _need_hs_seed=0
        elif [ -n "$_hs_enc" ] && [ -n "$_hs_iv" ] && [ "$_hs_sec" != "0" ]; then
            _need_hs_seed=0
        elif [ "${#_hs_psk}" -ge 8 ] && { [ "$_hs_sec" = "1" ] || [ "$_hs_sec" = "4" ]; }; then
            _need_hs_seed=0
        else
            _need_hs_seed=1
        fi
    fi
    if [ "$_need_hs_seed" -eq 1 ]; then
        _rand_hex="84729163"
        if [ -r /proc/sys/kernel/random/uuid ]; then
            read -r _u < /proc/sys/kernel/random/uuid 2>/dev/null || _u=""
            case "$_u" in
                ????????-*)
                    _rand_hex="${_u%%-*}"
                    ;;
            esac
        fi
        _new_psk="Dijun${_rand_hex}"
        cat > "$HS_CONF" <<EOF
[HotspotConfig_0] {
    <HotspotConfig>
    ssid=Xiaomi_15S_Pro_Hotspot
    preSharedKey=${_new_psk}
    securityType=4
    band=1
    channel=6
    maxConn=8
    ipAddress=192.168.43.1
    leaseTime=21600
    randomMac=
    passwdDefault=0
    </HotspotConfig>
}
EOF
        if [ -z "$SYSROOT" ]; then
            chown wifi:wifi "$HS_CONF" 2>/dev/null || true
        fi
        chmod 0660 "$HS_CONF" 2>/dev/null || true
        log_t4 "seeded OHOS HotspotConfig WPA2_PSK(4) psk_len=${#_new_psk}"
    else
        log_t4 "hotspot_config.conf valid psk_len=${#_hs_psk} enc_len=${#_hs_enc}"
    fi
fi

# 4. DEF-12: Verify US 6GHz 320MHz invariant (NEVER weaken Sta6gBw 6)
WIFI_CFG="${SYSROOT}/vendor/firmware/wifi.cfg"
if [ -r "$WIFI_CFG" ]; then
    if grep -qaE '^Sta6gBw 6' "$WIFI_CFG" 2>/dev/null; then
        log_t4 "wifi.cfg Sta6gBw=6 (6GHz 320MHz) intact"
    else
        log_t4 "WARN wifi.cfg Sta6gBw 6 not found"
    fi
fi

log_t4 "w49d_t4_coldboot_done"
exit 0
