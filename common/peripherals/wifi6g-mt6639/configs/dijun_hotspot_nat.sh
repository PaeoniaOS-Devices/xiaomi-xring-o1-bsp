#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Personal Hotspot, Dual-RF Wi-Fi Relay & BT PAN NAT Helper (Pure Toybox POSIX / mksh R59)
# Supports concurrent MT6639 SoftAP interface wlan1 (plus legacy ap0), USB tethering
# (usb0/rndis0), and Bluetooth PAN tethering (bt-pan).
# Zero bashism, zero tr/awk/sed/grep\|/recursive-remove, zero 64-bit arithmetic, zero leading-zero octal.
# Defaults to --dry-run (respects FORCE_DRY_RUN=1).

set -eu
LC_ALL=C
export LC_ALL

MODE="start"
IFACE_DOWN="wlan1"
IFACE_UP="ccmni0"
SUBNET_CIDR=""
CIDR_EXPLICIT=0
PROFILE="coex2g"
DRY_RUN=1
DEFAULT_NETSHARE_CFG="/system/etc/communication/netmanager_ext/network_share_config.cfg"
NETSHARE_CFG="$DEFAULT_NETSHARE_CFG"
NETSHARE_CFG_EXPLICIT=0
MAX_CFG_LINES=1024

if [ -n "${DIJUN_NETSHARE_CFG+x}" ]; then
    NETSHARE_CFG="$DIJUN_NETSHARE_CFG"
    NETSHARE_CFG_EXPLICIT=1
fi

usage() {
    echo "Usage: $0 [--apply|--dry-run] [--start|--stop] [--down wlan1|ap0|usb0|rndis0|bt-pan] [--up ccmni0|ccmni1|wwan0|wwan1|wlan0] [--cidr <ipv4/8..30>] [--profile coex2g|5g|6g-eht|relay] [--netshare-cfg <path>]"
}

# Pure POSIX trim for trailing CR (CRLF) and leading/trailing ASCII space or tab.
trim_ws() {
    _tw_s="$1"
    _tw_cr=$(printf '\r')
    _tw_tab=$(printf '\t')
    while :; do
        case "$_tw_s" in
            " "*|"${_tw_tab}"*|"$_tw_cr"*) _tw_s="${_tw_s#?}" ;;
            *) break ;;
        esac
    done
    while :; do
        case "$_tw_s" in
            *" "|*"${_tw_tab}"|*"$_tw_cr") _tw_s="${_tw_s%?}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_tw_s"
}

validate_ipv4_octet() {
    _vo="$1"
    case "$_vo" in
        ""|*[!0-9]*) return 1 ;;
        0?*) return 1 ;;
        ????*) return 1 ;;
    esac
    [ "$_vo" -ge 0 ] && [ "$_vo" -le 255 ]
}

validate_ipv4_addr() {
    _va="$1"
    case "$_va" in
        *.*.*.*.*) return 1 ;;
        *.*.*.*) ;;
        *) return 1 ;;
    esac
    _va_o1="${_va%%.*}"
    _va_r="${_va#*.}"
    _va_o2="${_va_r%%.*}"
    _va_r="${_va_r#*.}"
    _va_o3="${_va_r%%.*}"
    _va_o4="${_va_r#*.}"
    validate_ipv4_octet "$_va_o1" || return 1
    validate_ipv4_octet "$_va_o2" || return 1
    validate_ipv4_octet "$_va_o3" || return 1
    validate_ipv4_octet "$_va_o4" || return 1
    # Reject unspecified (0.x.x.x), loopback (127.x.x.x), multicast/reserved (>=224.x.x.x)
    if [ "$_va_o1" -eq 0 ] || [ "$_va_o1" -eq 127 ] || [ "$_va_o1" -ge 224 ]; then
        return 1
    fi
    return 0
}

validate_ipv4_cidr() {
    _vc="$1"
    case "$_vc" in
        */*/*) return 1 ;;
        */*) ;;
        *) return 1 ;;
    esac
    _vc_ip="${_vc%%/*}"
    _vc_pfx="${_vc#*/}"
    validate_ipv4_addr "$_vc_ip" || return 1
    case "$_vc_pfx" in
        ""|*[!0-9]*) return 1 ;;
        0|0?*) return 1 ;;
        ???*) return 1 ;;
    esac
    # Tethering downstream interface requires a usable IPv4 subnet prefix in [8, 30]
    [ "$_vc_pfx" -ge 8 ] && [ "$_vc_pfx" -le 30 ] || return 1
    # Reject network (host==0) and broadcast (host==mask) addresses using positive 25-bit
    # arithmetic only (max 1<<24 = 16777216 << INT32_MAX, safe on 32-bit signed mksh R59).
    _vc_hbits=$((32 - _vc_pfx))
    _vc_mask=$(((1 << _vc_hbits) - 1))
    _vc_low24=$(((_va_o2 * 65536) + (_va_o3 * 256) + _va_o4))
    _vc_host=$((_vc_low24 & _vc_mask))
    if [ "$_vc_host" -eq 0 ] || [ "$_vc_host" -eq "$_vc_mask" ]; then
        return 1
    fi
    return 0
}

netmask_to_prefix() {
    case "$1" in
        255.0.0.0) echo "8" ;;
        255.128.0.0) echo "9" ;;
        255.192.0.0) echo "10" ;;
        255.224.0.0) echo "11" ;;
        255.240.0.0) echo "12" ;;
        255.248.0.0) echo "13" ;;
        255.252.0.0) echo "14" ;;
        255.254.0.0) echo "15" ;;
        255.255.0.0) echo "16" ;;
        255.255.128.0) echo "17" ;;
        255.255.192.0) echo "18" ;;
        255.255.224.0) echo "19" ;;
        255.255.240.0) echo "20" ;;
        255.255.248.0) echo "21" ;;
        255.255.252.0) echo "22" ;;
        255.255.254.0) echo "23" ;;
        255.255.255.0) echo "24" ;;
        255.255.255.128) echo "25" ;;
        255.255.255.192) echo "26" ;;
        255.255.255.224) echo "27" ;;
        255.255.255.240) echo "28" ;;
        255.255.255.248) echo "29" ;;
        255.255.255.252) echo "30" ;;
        *) return 1 ;;
    esac
}

while [ $# -gt 0 ]; do
    case "$1" in
        --apply) DRY_RUN=0 ;;
        --dry-run) DRY_RUN=1 ;;
        --start) MODE="start" ;;
        --stop) MODE="stop" ;;
        --down)
            shift
            [ $# -gt 0 ] || { echo "ERR: --down requires arg" >&2; exit 2; }
            IFACE_DOWN="$1"
            ;;
        --up)
            shift
            [ $# -gt 0 ] || { echo "ERR: --up requires arg" >&2; exit 2; }
            IFACE_UP="$1"
            ;;
        --cidr)
            shift
            [ $# -gt 0 ] || { echo "ERR: --cidr requires arg" >&2; exit 2; }
            SUBNET_CIDR="$1"
            CIDR_EXPLICIT=1
            ;;
        --profile)
            shift
            [ $# -gt 0 ] || { echo "ERR: --profile requires arg" >&2; exit 2; }
            PROFILE="$1"
            ;;
        --netshare-cfg)
            shift
            [ $# -gt 0 ] || { echo "ERR: --netshare-cfg requires arg" >&2; exit 2; }
            NETSHARE_CFG="$1"
            NETSHARE_CFG_EXPLICIT=1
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

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

case "$IFACE_DOWN" in
    wlan1|ap0|usb0|rndis0|bt-pan) ;;
    *) echo "ERR: unsupported downstream iface: $IFACE_DOWN" >&2; exit 2 ;;
esac

case "$IFACE_UP" in
    ccmni0|ccmni1|wwan0|wwan1|wlan0) ;;
    *) echo "ERR: unsupported upstream iface: $IFACE_UP" >&2; exit 2 ;;
esac

if [ "$IFACE_DOWN" = "$IFACE_UP" ]; then
    echo "ERR: downstream and upstream iface must differ: $IFACE_DOWN" >&2
    exit 2
fi

case "$PROFILE" in
    coex2g|5g|6g-eht|relay) ;;
    *) echo "ERR: unsupported hotspot profile: $PROFILE" >&2; exit 2 ;;
esac

if [ "$CIDR_EXPLICIT" = "1" ] || [ -n "$SUBNET_CIDR" ]; then
    if ! validate_ipv4_cidr "$SUBNET_CIDR"; then
        echo "ERR: invalid --cidr value: $SUBNET_CIDR" >&2
        exit 2
    fi
else
    if [ -z "$NETSHARE_CFG" ]; then
        if [ "$NETSHARE_CFG_EXPLICIT" = "1" ]; then
            echo "ERR: empty netshare config path" >&2
            exit 2
        fi
    elif [ -L "$NETSHARE_CFG" ]; then
        echo "ERR: refusing symlink netshare config: $NETSHARE_CFG" >&2
        exit 2
    elif [ -e "$NETSHARE_CFG" ]; then
        if [ ! -f "$NETSHARE_CFG" ]; then
            echo "ERR: netshare config is not a regular file: $NETSHARE_CFG" >&2
            exit 2
        fi
        if [ ! -r "$NETSHARE_CFG" ]; then
            echo "ERR: netshare config is not readable: $NETSHARE_CFG" >&2
            exit 2
        fi
        case "$IFACE_DOWN" in
            bt-pan) _key="bt_pan_ipv4_addr:" ;;
            usb0|rndis0) _key="usb_rndis_ipv4_addr:" ;;
            wlan1|ap0) _key="wifi_hotspot_ipv4_addr:" ;;
        esac
        _cfg_addr=""
        _cfg_bare_list=""
        _cfg_prefix="24"
        _cfg_lines=0
        _cr=$(printf '\r')
        _tab=$(printf '\t')
        while IFS= read -r _line || [ -n "$_line" ]; do
            _cfg_lines=$((_cfg_lines + 1))
            if [ "$_cfg_lines" -gt "$MAX_CFG_LINES" ]; then
                echo "ERR: netshare config exceeds $MAX_CFG_LINES lines: $NETSHARE_CFG" >&2
                exit 2
            fi
            _line="${_line%"$_cr"}"
            while :; do
                case "$_line" in
                    " "*|"${_tab}"*) _line="${_line#?}" ;;
                    *) break ;;
                esac
            done
            case "$_line" in
                ""|"#"*) continue ;;
                "${_key}"*)
                    _val=$(trim_ws "${_line#"$_key"}")
                    if [ -z "$_val" ]; then
                        echo "ERR: empty ${_key} in $NETSHARE_CFG" >&2
                        exit 2
                    fi
                    case "$_val" in
                        */*)
                            if ! validate_ipv4_cidr "$_val"; then
                                echo "ERR: invalid ${_key} CIDR in $NETSHARE_CFG: $_val" >&2
                                exit 2
                            fi
                            ;;
                        *)
                            if ! validate_ipv4_addr "$_val"; then
                                echo "ERR: invalid ${_key} IPv4 in $NETSHARE_CFG: $_val" >&2
                                exit 2
                            fi
                            _cfg_bare_list="${_cfg_bare_list} ${_val}"
                            ;;
                    esac
                    _cfg_addr="$_val"
                    ;;
                "default_mask:"*)
                    _mval=$(trim_ws "${_line#default_mask:}")
                    if ! _mpfx=$(netmask_to_prefix "$_mval"); then
                        echo "ERR: invalid default_mask in $NETSHARE_CFG: $_mval" >&2
                        exit 2
                    fi
                    _cfg_prefix="$_mpfx"
                    ;;
            esac
        done < "$NETSHARE_CFG"
        # Re-validate every seen bare IPv4 entry against the final prefix so duplicate
        # entries cannot hide an earlier network/broadcast address (IFS-independent loop).
        _bare_rem="${_cfg_bare_list# }"
        while [ -n "$_bare_rem" ]; do
            case "$_bare_rem" in
                *" "*)
                    _bare_ip="${_bare_rem%% *}"
                    _bare_rem="${_bare_rem#* }"
                    ;;
                *)
                    _bare_ip="$_bare_rem"
                    _bare_rem=""
                    ;;
            esac
            if ! validate_ipv4_cidr "${_bare_ip}/${_cfg_prefix}"; then
                echo "ERR: invalid ${_key} resolved CIDR in $NETSHARE_CFG: ${_bare_ip}/${_cfg_prefix}" >&2
                exit 2
            fi
        done
        if [ -n "$_cfg_addr" ]; then
            case "$_cfg_addr" in
                */*) SUBNET_CIDR="$_cfg_addr" ;;
                *) SUBNET_CIDR="${_cfg_addr}/${_cfg_prefix}" ;;
            esac
            if ! validate_ipv4_cidr "$SUBNET_CIDR"; then
                echo "ERR: invalid resolved CIDR from $NETSHARE_CFG: $SUBNET_CIDR" >&2
                exit 2
            fi
        fi
    elif [ "$NETSHARE_CFG_EXPLICIT" = "1" ]; then
        echo "ERR: netshare config not found: $NETSHARE_CFG" >&2
        exit 2
    fi
fi

run_cmd() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] $*"
    else
        "$@"
    fi
}

ensure_iptables() {
    _tbl=""
    if [ "$1" = "-t" ]; then
        _tbl="$2"
        shift 2
    fi
    _chain="$1"
    shift
    if [ "$DRY_RUN" = "1" ]; then
        if [ -n "$_tbl" ]; then
            echo "[DRY-RUN] iptables -t $_tbl -C $_chain $*"
            echo "[DRY-RUN] iptables -t $_tbl -A $_chain $*"
        else
            echo "[DRY-RUN] iptables -C $_chain $*"
            echo "[DRY-RUN] iptables -A $_chain $*"
        fi
    else
        if [ -n "$_tbl" ]; then
            iptables -t "$_tbl" -C "$_chain" "$@" 2>/dev/null || \
                iptables -t "$_tbl" -A "$_chain" "$@"
        else
            iptables -C "$_chain" "$@" 2>/dev/null || \
                iptables -A "$_chain" "$@"
        fi
    fi
}

_cidr_disp="${SUBNET_CIDR:-none}"

if [ "$MODE" = "start" ]; then
    echo "HOTSPOT_NAT mode=start down=$IFACE_DOWN up=$IFACE_UP profile=$PROFILE cidr=$_cidr_disp dry=$DRY_RUN"
    if [ "$IFACE_DOWN" = "wlan1" ] || [ "$IFACE_DOWN" = "ap0" ]; then
        run_cmd /vendor/bin/dijun_mt6639_ctl --ifname wlan0 hotspot-profile "$PROFILE"
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] write 1 > /proc/sys/net/ipv4/ip_forward"
    else
        if [ -L /proc/sys/net/ipv4/ip_forward ] || [ ! -f /proc/sys/net/ipv4/ip_forward ]; then
            echo "ERR: invalid /proc/sys/net/ipv4/ip_forward node" >&2
            exit 1
        fi
        printf '1\n' > /proc/sys/net/ipv4/ip_forward
    fi
    if [ -n "$SUBNET_CIDR" ]; then
        run_cmd ip addr replace "$SUBNET_CIDR" dev "$IFACE_DOWN"
    fi
    run_cmd ip link set "$IFACE_DOWN" up
    ensure_iptables -t nat POSTROUTING -o "$IFACE_UP" -j MASQUERADE
    ensure_iptables FORWARD -i "$IFACE_DOWN" -o "$IFACE_UP" -j ACCEPT
    ensure_iptables FORWARD -i "$IFACE_UP" -o "$IFACE_DOWN" -m state --state RELATED,ESTABLISHED -j ACCEPT
else
    echo "HOTSPOT_NAT mode=stop down=$IFACE_DOWN up=$IFACE_UP cidr=$_cidr_disp dry=$DRY_RUN"
    run_cmd iptables -D FORWARD -i "$IFACE_DOWN" -o "$IFACE_UP" -j ACCEPT 2>/dev/null || true
    run_cmd iptables -D FORWARD -i "$IFACE_UP" -o "$IFACE_DOWN" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] iptables -t nat -D POSTROUTING -o $IFACE_UP -j MASQUERADE # only if no sibling downstream iface forwards to $IFACE_UP"
    else
        _active_sib=""
        for _sib in wlan1 ap0 usb0 rndis0 bt-pan; do
            [ "$_sib" = "$IFACE_DOWN" ] && continue
            if iptables -C FORWARD -i "$_sib" -o "$IFACE_UP" -j ACCEPT 2>/dev/null; then
                _active_sib="$_sib"
                break
            fi
        done
        if [ -n "$_active_sib" ]; then
            echo "HOTSPOT_NAT keep_masquerade=1 up=$IFACE_UP active_sibling=$_active_sib"
        else
            iptables -t nat -D POSTROUTING -o "$IFACE_UP" -j MASQUERADE 2>/dev/null || true
        fi
    fi
    run_cmd ip addr flush dev "$IFACE_DOWN" 2>/dev/null || true
fi

echo "HOTSPOT_NAT_DONE rc=0"
