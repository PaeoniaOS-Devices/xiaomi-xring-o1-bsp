#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Strictly READ-ONLY SAR (_SAR_PwrLevel / hx9035) & Surge T2 (mi_t2_chip_gpio 12-GPIO) Probe
# Target device: dijun (Xiaomi 15S Pro / XRING O1 / o2s), MT6639 Wi-Fi 7 (gen4m)
# Compatibility: MIRBSD KSH R59 (32-bit signed arithmetic), POSIX sh, bash --posix, Toybox.
#
# HARD SAFETY CONTRACT:
#   - ZERO file/sysfs/procfs/debugfs/dev writes, ZERO register writes, ZERO privcmd setters.
#   - NEVER opens character devices (/dev/mi_t2_chip, /dev/app_router_hal); stat-only checks.
#   - NEVER executes t2_flash.sh or alters Lattice FPGA non-volatile firmware.
#   - NEVER outputs MAC addresses, device serial numbers, or credentials.
#   - Refuses symlinks on regular-file reads ([ ! -L ] && [ -f ] && [ -r ]).

set -eu
LC_ALL=C
export LC_ALL

SYSROOT="${DIJUN_PROBE_SYSROOT:-/}"
IFNAME="wlan0"
NO_EXEC=0
MAX_READ_LINES=4096
MAX_GPIO_CTRL_LINES=128

usage() {
    echo "Usage: $0 [--sysroot <dir>] [--ifname wlan0|wlan1|ap0|p2p0] [--no-exec]"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --sysroot)
            shift
            [ $# -gt 0 ] || { echo "ERR: --sysroot requires arg" >&2; exit 2; }
            SYSROOT="$1"
            ;;
        --ifname)
            shift
            [ $# -gt 0 ] || { echo "ERR: --ifname requires arg" >&2; exit 2; }
            IFNAME="$1"
            ;;
        --no-exec)
            NO_EXEC=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERR: unknown arg: $1" >&2
            exit 2
            ;;
    esac
    shift
done

case "$IFNAME" in
    wlan[0-9]|ap[0-9]|p2p[0-9]) ;;
    *) echo "ERR: invalid --ifname: $IFNAME" >&2; exit 2 ;;
esac

if [ -z "$SYSROOT" ] || [ -L "$SYSROOT" ] || [ ! -d "$SYSROOT" ]; then
    echo "ERR: invalid --sysroot directory: $SYSROOT" >&2
    exit 2
fi

# Normalize trailing slashes (keep "/" intact)
while :; do
    case "$SYSROOT" in
        /) break ;;
        */) SYSROOT="${SYSROOT%/}" ;;
        *) break ;;
    esac
done

# Never invoke live host kernel utilities when inspecting a non-root mock sysroot
if [ "$SYSROOT" != "/" ]; then
    NO_EXEC=1
fi

sjoin() {
    if [ "$SYSROOT" = "/" ]; then
        printf '%s' "$1"
    else
        printf '%s%s' "$SYSROOT" "$1"
    fi
}

strip_cr_ws() {
    _sc_s="$1"
    # Strip trailing/leading space (0x20), tab, CR, NUL, or non-printable bytes.
    # [!!-~] negates ASCII 0x21..0x7e without backslashes inside [...] (POSIX & mksh R59 safe).
    while :; do
        case "$_sc_s" in
            *[!!-~]) _sc_s="${_sc_s%?}" ;;
            *) break ;;
        esac
    done
    while :; do
        case "$_sc_s" in
            [!!-~]*) _sc_s="${_sc_s#?}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_sc_s"
}

# Truncate at first embedded NUL or control/non-ASCII byte while preserving internal ASCII spaces.
# Prevents raw NUL leaks on multi-string DT properties in binary-safe shells (e.g., zsh sh/ksh mode).
sanitize_line_ascii() {
    _sl_in="$1"
    _sl_out=""
    while [ -n "$_sl_in" ]; do
        _sl_tok="${_sl_in%%[!!-~]*}"
        if [ -n "$_sl_tok" ]; then
            _sl_out="${_sl_out}${_sl_tok}"
            _sl_in="${_sl_in#"$_sl_tok"}"
        else
            case "$_sl_in" in
                " "*)
                    _sl_out="${_sl_out} "
                    _sl_in="${_sl_in# }"
                    ;;
                *)
                    break
                    ;;
            esac
        fi
    done
    strip_cr_ws "$_sl_out"
}

# Parse non-negative small decimal integer (1..4 digits), safely stripping leading zeros
# so mksh R59 never interprets 051/091 as octal and never overflows 32-bit signed int.
parse_dec_u16() {
    _pd_s="$1"
    case "$_pd_s" in
        ""|*[!0-9]*) return 1 ;;
    esac
    while :; do
        case "$_pd_s" in
            0?*) _pd_s="${_pd_s#0}" ;;
            *) break ;;
        esac
    done
    case "$_pd_s" in
        ?????*) return 1 ;;
    esac
    printf '%s' "$_pd_s"
}

# Safe single-line read from a regular, non-symlink file (never touches FIFOs/char devs).
# Exit codes: 0 = read ok (value on stdout), 1 = absent/unreadable/non-regular, 2 = symlink rejected.
read_line_ro() {
    _rl_p="$1"
    if [ -L "$_rl_p" ]; then
        return 2
    fi
    if [ ! -f "$_rl_p" ] || [ ! -r "$_rl_p" ]; then
        return 1
    fi
    _rl_v=""
    if IFS= read -r _rl_v < "$_rl_p" 2>/dev/null || [ -n "$_rl_v" ]; then
        _rl_v=$(strip_cr_ws "$_rl_v")
        sanitize_line_ascii "$_rl_v"
        return 0
    fi
    return 1
}

read_line_or_status() {
    _rls_p="$1"
    _rls_def="$2"
    _rls_rc=0
    _rls_out=""
    _rls_out=$(read_line_ro "$_rls_p") || _rls_rc=$?
    if [ "$_rls_rc" -eq 0 ] && [ -n "$_rls_out" ]; then
        printf '%s' "$_rls_out"
    elif [ "$_rls_rc" -eq 2 ]; then
        printf 'symlink_rejected'
    else
        printf '%s' "$_rls_def"
    fi
}

# Read single wifi.cfg integer key (e.g., RegPwrLmtEn, RegPwrLmtMin) read-only.
read_wificfg_key() {
    _wk_p="$1"
    _wk_k="$2"
    if [ -L "$_wk_p" ]; then
        printf 'symlink_rejected'
        return 0
    fi
    if [ ! -f "$_wk_p" ] || [ ! -r "$_wk_p" ]; then
        printf 'missing'
        return 0
    fi
    _wk_val="unset"
    _wk_n=0
    _wk_cr=$(printf '\r')
    _wk_tab=$(printf '\t')
    while IFS= read -r _wk_ln || [ -n "$_wk_ln" ]; do
        _wk_n=$((_wk_n + 1))
        [ "$_wk_n" -le "$MAX_READ_LINES" ] || break
        _wk_ln="${_wk_ln%"$_wk_cr"}"
        while :; do
            case "$_wk_ln" in
                " "*|"${_wk_tab}"*) _wk_ln="${_wk_ln#?}" ;;
                *) break ;;
            esac
        done
        case "$_wk_ln" in
            ""|"#"*) continue ;;
            "${_wk_k} "*|"${_wk_k}${_wk_tab}"*)
                _wk_rest=$(strip_cr_ws "${_wk_ln#"$_wk_k"}")
                _wk_tok="${_wk_rest%% *}"
                _wk_tok="${_wk_tok%%"${_wk_tab}"*}"
                if [ -n "$_wk_tok" ]; then
                    _wk_val="$_wk_tok"
                fi
                ;;
        esac
    done < "$_wk_p"
    printf '%s' "$_wk_val"
}

echo "SAR_T2_PROBE_BEGIN readonly=1 ifname=$IFNAME sysroot=$SYSROOT no_exec=$NO_EXEC"
echo "SAR_SCOPE_BOUNDARY=mod06_readonly_probe_only_shub_bridge_in_mod07_cellular_sar_in_mod10"
echo "T2_FLASH_POLICY=READ_ONLY_NEVER_RUN_T2_FLASH_SH"

# ---------------------------------------------------------------------------
# Section 1: MT6639 Wi-Fi SAR / txpowerctrl.cfg / NVRAM / gen4m parameters
# ---------------------------------------------------------------------------
txpwr_p=$(sjoin "/vendor/firmware/txpowerctrl.cfg")
txpwr_status="missing"
txpwr_lines=0
txpwr_dsi=0
if [ -L "$txpwr_p" ]; then
    txpwr_status="symlink_rejected"
elif [ -f "$txpwr_p" ] && [ -r "$txpwr_p" ]; then
    txpwr_status="ok"
    _cr=$(printf '\r')
    while IFS= read -r _tl || [ -n "$_tl" ]; do
        txpwr_lines=$((txpwr_lines + 1))
        if [ "$txpwr_lines" -gt "$MAX_READ_LINES" ]; then
            txpwr_status="truncated"
            txpwr_lines="$MAX_READ_LINES"
            break
        fi
        _tl="${_tl%"$_cr"}"
        case "$_tl" in
            DSI-*) txpwr_dsi=$((txpwr_dsi + 1)) ;;
        esac
    done < "$txpwr_p"
elif [ -e "$txpwr_p" ]; then
    txpwr_status="non_regular_or_unreadable"
fi

nv_data_p=$(sjoin "/vendor/firmware/wfnv_desc_data_6639.bin")
nv_map_p=$(sjoin "/vendor/firmware/wfnv_desc_map_6639.bin")
nv_data_ok=0
nv_map_ok=0
[ ! -L "$nv_data_p" ] && [ -f "$nv_data_p" ] && [ -r "$nv_data_p" ] && nv_data_ok=1
[ ! -L "$nv_map_p" ] && [ -f "$nv_map_p" ] && [ -r "$nv_map_p" ] && nv_map_ok=1

wcfg_fw_p=$(sjoin "/vendor/firmware/wifi.cfg")
wcfg_etc_p=$(sjoin "/vendor/etc/wifi/wifi.cfg")
fw_pwrlmt_en=$(read_wificfg_key "$wcfg_fw_p" "RegPwrLmtEn")
fw_pwrlmt_min=$(read_wificfg_key "$wcfg_fw_p" "RegPwrLmtMin")
etc_pwrlmt_en=$(read_wificfg_key "$wcfg_etc_p" "RegPwrLmtEn")
etc_pwrlmt_min=$(read_wificfg_key "$wcfg_etc_p" "RegPwrLmtMin")

mod_dir=$(sjoin "/sys/module/wlan_drv_gen4m_eap_6639")
mod_loaded=0
[ ! -L "$mod_dir" ] && [ -d "$mod_dir" ] && mod_loaded=1
param_cn6g=$(read_line_or_status "$(sjoin "/sys/module/wlan_drv_gen4m_eap_6639/parameters/cn_6ghz_ext")" "absent")
param_fwus=$(read_line_or_status "$(sjoin "/sys/module/wlan_drv_gen4m_eap_6639/parameters/cn_fw_domain_us")" "absent")

proc_country_p=$(sjoin "/proc/net/wlan/country")
proc_txpwr_tbl_p=$(sjoin "/proc/net/wlan/get_txpwr_tbl")
proc_country=$(read_line_or_status "$proc_country_p" "absent")
proc_txpwr_tbl_present=0
[ ! -L "$proc_txpwr_tbl_p" ] && [ -f "$proc_txpwr_tbl_p" ] && [ -r "$proc_txpwr_tbl_p" ] && proc_txpwr_tbl_present=1

# _SAR_PwrLevel driver hook readiness (gen4m gl_wext_priv.c:11491 wlanoidTxPowerControl, read-only status only)
sar_hook_ready=0
if [ "$mod_loaded" -eq 1 ] && [ "$txpwr_dsi" -gt 0 ]; then
    if [ "$txpwr_status" = "ok" ] || [ "$txpwr_status" = "truncated" ]; then
        sar_hook_ready=1
    fi
fi

echo "SAR_WIFI_CFG txpowerctrl=$txpwr_status lines=$txpwr_lines dsi_rows=$txpwr_dsi wfnv_data=$nv_data_ok wfnv_map=$nv_map_ok"
echo "SAR_WIFI_PWRLMT fw_en=$fw_pwrlmt_en fw_min=$fw_pwrlmt_min etc_en=$etc_pwrlmt_en etc_min=$etc_pwrlmt_min"
echo "SAR_GEN4M mod_loaded=$mod_loaded cn_6ghz_ext=$param_cn6g cn_fw_domain_us=$param_fwus proc_country=$proc_country proc_txpwr_tbl_present=$proc_txpwr_tbl_present sar_pwrlevel_hook_ready=$sar_hook_ready"

# ---------------------------------------------------------------------------
# Section 2: TYHX hx9035 SAR proximity sensor (SensorHub I2C17 0x1B chip_id=0x2E)
# ---------------------------------------------------------------------------
shub_dev=0
shub_cls=0
shub_plat=0
_shub_dev_p=$(sjoin "/dev/app_router_hal")
[ ! -L "$_shub_dev_p" ] && [ -c "$_shub_dev_p" ] && shub_dev=1
[ -d "$(sjoin "/sys/class/shub_class")" ] && shub_cls=1
[ -d "$(sjoin "/sys/bus/platform/devices/sensorhub")" ] && shub_plat=1

sar_dt_drv="absent"
sar_dt_compat="absent"
sar_dt_status="absent"
_sar_dt_found=0
# XRING O1 base.dts places sensorhub at root (/sensorhub); keep /soc/sensorhub fallback.
for _dt_base in "/proc/device-tree" "/sys/firmware/devicetree/base"; do
    for _dt_rel in "sensorhub/sensordriver/sar/sar1" "soc/sensorhub/sensordriver/sar/sar1"; do
        _sdir=$(sjoin "${_dt_base}/${_dt_rel}")
        if [ ! -L "$_sdir" ] && [ -d "$_sdir" ]; then
            sar_dt_drv=$(read_line_or_status "${_sdir}/driver_id" "absent")
            sar_dt_compat=$(read_line_or_status "${_sdir}/compatible" "absent")
            sar_dt_status=$(read_line_or_status "${_sdir}/status" "absent")
            _sar_dt_found=1
            break
        fi
    done
    [ "$_sar_dt_found" -eq 1 ] && break
done

sar_state_src="absent"
sar_state_val="unknown"
for _sp in "/data/vendor/dijun/sar_state" "/sys/class/sar/sar0/state"; do
    _full=$(sjoin "$_sp")
    if [ -L "$_full" ]; then
        sar_state_src="$_sp"
        sar_state_val="symlink_rejected"
        break
    fi
    if [ -f "$_full" ] && [ -r "$_full" ]; then
        _sv=$(read_line_ro "$_full" 2>/dev/null || true)
        sar_state_src="$_sp"
        case "$_sv" in
            "") sar_state_val="empty" ;;
            *) sar_state_val="$_sv" ;;
        esac
        break
    fi
done

hx9035_present=0
if [ "$shub_dev" -eq 1 ] || [ "$shub_cls" -eq 1 ] || [ "$shub_plat" -eq 1 ]; then
    hx9035_present=1
fi
case "$sar_dt_drv" in
    *hx9035*) hx9035_present=1 ;;
esac

echo "SAR_HX9035 present=$hx9035_present dt_driver=$sar_dt_drv dt_compat=$sar_dt_compat dt_status=$sar_dt_status shub_dev=$shub_dev shub_class=$shub_cls shub_plat=$shub_plat state_src=$sar_state_src state_val=$sar_state_val"

# ---------------------------------------------------------------------------
# Section 3: Surge T2 RF tuner (mi_t2_chip_gpio, Lattice FPGA, 12 GPIOs + dw_i2c9)
# Exact pin map from o2s_phone_rf_chip_overlay.dtsi:11-22 (metadata & read-only only)
# ---------------------------------------------------------------------------
t2_dev=0
t2_cls=0
t2_drv=0
t2_dt=0
t2_i2c9=0
_t2_dev_p=$(sjoin "/dev/mi_t2_chip")
[ ! -L "$_t2_dev_p" ] && [ -c "$_t2_dev_p" ] && t2_dev=1
[ -d "$(sjoin "/sys/class/mi_t2_chip/mi_t2_chip")" ] && t2_cls=1
if [ -d "$(sjoin "/sys/bus/platform/drivers/gpio-mi-t2/mi_t2_chip_gpio")" ] || \
   [ -d "$(sjoin "/sys/bus/platform/drivers/mi_t2_chip_gpio")" ] || \
   [ -d "$(sjoin "/sys/devices/platform/soc/soc:mi_t2_chip_gpio")" ] || \
   [ -d "$(sjoin "/sys/devices/platform/mi_t2_chip_gpio")" ]; then
    t2_drv=1
fi
if [ -d "$(sjoin "/proc/device-tree/mi_t2_chip_gpio")" ] || \
   [ -d "$(sjoin "/proc/device-tree/soc/mi_t2_chip_gpio")" ] || \
   [ -e "$(sjoin "/proc/device-tree/__symbols__/mi_t2_chip_gpio")" ] || \
   [ -d "$(sjoin "/sys/firmware/devicetree/base/mi_t2_chip_gpio")" ] || \
   [ -e "$(sjoin "/sys/firmware/devicetree/base/__symbols__/mi_t2_chip_gpio")" ]; then
    t2_dt=1
fi
if [ -d "$(sjoin "/sys/bus/i2c/devices/i2c-9")" ] || \
   [ -e "$(sjoin "/proc/device-tree/__symbols__/dw_i2c9")" ] || \
   [ -e "$(sjoin "/sys/firmware/devicetree/base/__symbols__/dw_i2c9")" ]; then
    t2_i2c9=1
fi

t2_flash_bin_present=0
[ -e "$(sjoin "/odm/bin/t2_flash.sh")" ] && t2_flash_bin_present=1

proc_t2_p=$(sjoin "/proc/modem_t1_gpio_ctrl")
proc_t2_status="absent"
proc_t2_count="unknown"
proc_t2_parsed=0
proc_t2_states=" "

if [ -L "$proc_t2_p" ]; then
    proc_t2_status="symlink_rejected"
elif [ -f "$proc_t2_p" ] && [ -r "$proc_t2_p" ]; then
    proc_t2_status="ok"
    _gl=0
    _cr=$(printf '\r')
    while IFS= read -r _ln || [ -n "$_ln" ]; do
        _gl=$((_gl + 1))
        if [ "$_gl" -gt "$MAX_GPIO_CTRL_LINES" ]; then
            proc_t2_status="truncated"
            break
        fi
        _ln="${_ln%"$_cr"}"
        case "$_ln" in
            *"GPIO count="*)
                _rc="${_ln#*GPIO count=}"
                _rc="${_rc%%[!0-9]*}"
                if _dc=$(parse_dec_u16 "$_rc"); then
                    proc_t2_count="$_dc"
                fi
                ;;
        esac
        # Support both one-pin-per-line and multiple GPIO-N state=V entries on a single line;
        # avoid stealing state= across intervening GPIO- tokens, require clean delimiters,
        # and deduplicate per pin with deterministic last-wins semantics.
        _rem="$_ln"
        _gtab=$(printf '\t')
        while :; do
            case "$_rem" in
                *"GPIO-"*"state="*)
                    _gp="${_rem#*GPIO-}"
                    _between="${_gp%%state=*}"
                    _st="${_gp#*state=}"
                    case "$_between" in
                        *"GPIO-"*)
                            _rem="GPIO-${_between#*GPIO-}state=${_st}"
                            continue
                            ;;
                    esac
                    _gp_num="${_between%%[!0-9]*}"
                    _gp_after="${_between#"$_gp_num"}"
                    _st_num="${_st%%[!0-9]*}"
                    _st_after="${_st#"$_st_num"}"
                    _rem="$_st_after"
                    case "$_gp_after" in
                        " "*|"${_gtab}"*|":"*|","*|";"*) ;;
                        *) continue ;;
                    esac
                    case "$_st_after" in
                        ""|" "*|"${_gtab}"*|","*|";"*|":"*) ;;
                        *) continue ;;
                    esac
                    if _dp=$(parse_dec_u16 "$_gp_num") && _ds=$(parse_dec_u16 "$_st_num"); then
                        if [ "$_ds" -eq 0 ] || [ "$_ds" -eq 1 ]; then
                            case "$proc_t2_states" in
                                *" ${_dp}=0 "*)
                                    proc_t2_states="${proc_t2_states%%" ${_dp}=0 "*} ${proc_t2_states#*" ${_dp}=0 "}"
                                    ;;
                                *" ${_dp}=1 "*)
                                    proc_t2_states="${proc_t2_states%%" ${_dp}=1 "*} ${proc_t2_states#*" ${_dp}=1 "}"
                                    ;;
                            esac
                            proc_t2_states="${proc_t2_states}${_dp}=${_ds} "
                            proc_t2_parsed=$((proc_t2_parsed + 1))
                        fi
                    fi
                    ;;
                *) break ;;
            esac
        done
    done < "$proc_t2_p"
elif [ -e "$proc_t2_p" ]; then
    proc_t2_status="non_regular_or_unreadable"
fi

t2_present=0
if [ "$t2_dev" -eq 1 ] || [ "$t2_cls" -eq 1 ] || [ "$t2_drv" -eq 1 ] || \
   [ "$t2_dt" -eq 1 ] || [ "$proc_t2_status" = "ok" ] || [ "$proc_t2_status" = "truncated" ]; then
    t2_present=1
fi

echo "T2_SUMMARY present=$t2_present expected_gpios=12 dev=$t2_dev class=$t2_cls drv=$t2_drv dt=$t2_dt i2c9=$t2_i2c9 clk=clk_38m4_o5 proc_status=$proc_t2_status proc_count=$proc_t2_count proc_parsed=$proc_t2_parsed t2_flash_sh_present=$t2_flash_bin_present t2_flash_invoked=0"

# Lookup helper against proc_t2_states map (" 110=0 191=1 ... ")
lookup_gpio_state() {
    _lg_pin="$1"
    case "$proc_t2_states" in
        *" ${_lg_pin}=0 "*) printf '0' ;;
        *" ${_lg_pin}=1 "*) printf '1' ;;
        *) printf 'unknown' ;;
    esac
}

# Report all 12 mi_t2_chip_gpio pins in deterministic DTS index order (1..12)
t2_observed=0
for _entry in \
    "1:110:GPIO_110:dw_gpio3:29:active_high:T1" \
    "2:191:GPIO_191:dw_gpio6:8:active_high:T1" \
    "3:194:GPIO_194:dw_gpio6:11:active_high:T1" \
    "4:118:GPIO_118:dw_gpio4:5:active_high:T1" \
    "5:51:GPIO_051:dw_gpio1:19:active_high:T1" \
    "6:181:GPIO_181:dw_gpio5:30:active_high:T1" \
    "7:195:GPIO_195:dw_gpio6:12:active_high:T1" \
    "8:112:GPIO_112:dw_gpio3:31:active_high:T2_GPIO_1" \
    "9:188:GPIO_188:dw_gpio6:5:active_high:T2_GPIO_2" \
    "10:91:GPIO_091:dw_gpio3:10:active_high:T2_GPIO_3" \
    "11:207:GPIO_207:dw_gpio6:24:active_high:T2_GPIO_4" \
    "12:104:GPIO_104:dw_gpio3:23:active_low:T2_AP_WAKE"
do
    _idx="${_entry%%:*}"; _r="${_entry#*:}"
    _pin="${_r%%:*}"; _r="${_r#*:}"
    _lbl="${_r%%:*}"; _r="${_r#*:}"
    _bank="${_r%%:*}"; _r="${_r#*:}"
    _off="${_r%%:*}"; _r="${_r#*:}"
    _pol="${_r%%:*}"
    _role="${_r#*:}"
    _st=$(lookup_gpio_state "$_pin")
    if [ "$_st" = "0" ] || [ "$_st" = "1" ]; then
        t2_observed=$((t2_observed + 1))
    fi
    echo "T2_GPIO idx=$_idx label=$_lbl gpio=$_pin bank=$_bank offset=$_off polarity=$_pol role=$_role state=$_st"
done
echo "T2_GPIO_TOTAL expected=12 observed=$t2_observed"

# ---------------------------------------------------------------------------
# Section 4: Optional live read-only iw query (only on real device SYSROOT="/")
# Strictly filters out MAC address lines (addr) to preserve zero-PII discipline.
# ---------------------------------------------------------------------------
if [ "$NO_EXEC" -eq 0 ] && command -v iw >/dev/null 2>&1; then
    _iw_reg=""
    _iw_raw_reg=$(iw reg get 2>/dev/null || true)
    if [ -n "$_iw_raw_reg" ]; then
        _iw_reg=$(printf '%s\n' "$_iw_raw_reg" | while IFS= read -r _rl || [ -n "$_rl" ]; do
            case "$_rl" in
                "country "*) strip_cr_ws "$_rl"; break ;;
            esac
        done)
    fi
    [ -n "$_iw_reg" ] && echo "SAR_IW_REG $_iw_reg" || echo "SAR_IW_REG unavailable"
    _iw_raw_info=$(iw dev "$IFNAME" info 2>/dev/null || true)
    _iw_matched=0
    if [ -n "$_iw_raw_info" ]; then
        _iw_filtered=$(printf '%s\n' "$_iw_raw_info" | while IFS= read -r _il || [ -n "$_il" ]; do
            _il_t=$(strip_cr_ws "$_il")
            case "$_il_t" in
                "type "*|"wiphy "*|"channel "*|"txpower "*)
                    echo "SAR_IW_INFO $_il_t"
                    ;;
            esac
        done)
        if [ -n "$_iw_filtered" ]; then
            printf '%s\n' "$_iw_filtered"
            _iw_matched=1
        fi
    fi
    [ "$_iw_matched" -eq 1 ] || echo "SAR_IW_INFO unavailable"
else
    echo "SAR_IW_REG skipped"
    echo "SAR_IW_INFO skipped"
fi

echo "SAR_T2_PROBE_DONE rc=0 readonly=1"
