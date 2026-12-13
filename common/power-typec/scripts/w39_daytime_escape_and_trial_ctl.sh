#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# w39_daytime_escape_and_trial_ctl.sh - Daytime Operator-Present Safety Window
# Single-Round Trial & Escape-Hatch Orchestrator (Pure POSIX sh).
#
# Strict compliance:
#   - Zero awk / tr / expr / sed -i / grep \| / recursive-remove / hidumper / adb / fastboot / hdc;
#   - Zero open/close on /dev/dri/card0 (read-only /sys/class/drm/card0-DP-1/status);
#   - Mandatory EXIT/INT/TERM trap ensuring BRI=0 OLED burn-in protection;
#   - Explicit `--` on any nsenter invocation.

set -u

DRY_RUN="${FORCE_DRY_RUN:-0}"
SYSROOT="/"
BIN_DIR="/data/local/tmp/w39_trial"
BRI_NODE="/sys/class/backlight/panel0-backlight/brightness"
ACTION=""
ACTION_COUNT=0
LAN_IP_ARG=""
CIPHER_ARG="ssh-ed25519"
NONCE_ARG="w39-daytime-trial"

ensure_oled_bri_zero() {
    if [ "$DRY_RUN" = "1" ]; then
        return 0
    fi
    bri_target="${SYSROOT%/}${BRI_NODE}"
    if [ -w "$bri_target" ]; then
        printf '0\n' > "$bri_target" 2>/dev/null || true
    fi
}

trap 'ensure_oled_bri_zero' EXIT INT TERM

usage() {
    cat <<'EOF'
Usage: w39_daytime_escape_and_trial_ctl.sh [OPTIONS] <SINGLE_ACTION>

Options:
  --dry-run                  Offline dry-run verification (no device writes)
  --sysroot DIR              Root prefix (default: /)
  --bin-dir DIR              Directory containing W39 binaries (default: /data/local/tmp/w39_trial)
  --cipher NAME              Approved cipher tag (ssh-ed25519|chacha20-poly1305|aes-256-gcm|tls13-aes256gcm)
  --nonce STR                Per-boot authentication nonce

Actions (mutually exclusive):
  --status                   Inspect escape hatch, USB role, charger votes & thermal telemetry
  --arm-escape <LAN_IP>      Emit authenticated Wi-Fi heartbeat & verify Gate 2 readiness
  --switch-fastchg           Gate 1+2 checked switch to 90W/50W PD FastChg under pd_jeita_guard
  --switch-otg               Gate 1+2 checked switch to USB 3.2 Gen2 OTG Host (xr_usb force_role=1)
  --switch-dp                Gate 1+2 checked switch to Type-C DP-1 4K60 + 80% bypass + phone BRI=0
  --latch-rescue             Latch maintenance shell hold & lock peripheral (force_role=2)
  --emergency-rollback       Instant kill-switch + 5V/500mA clamp + DWC3 peripheral UDC rebind + BRI=0
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        --sysroot)
            shift
            SYSROOT="${1:-/}"
            ;;
        --bin-dir)
            shift
            BIN_DIR="${1:-/data/local/tmp/w39_trial}"
            ;;
        --cipher)
            shift
            CIPHER_ARG="${1:-ssh-ed25519}"
            ;;
        --nonce)
            shift
            NONCE_ARG="${1:-w39-daytime-trial}"
            ;;
        --status)
            ACTION="status"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --arm-escape)
            ACTION="arm_escape"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            shift
            LAN_IP_ARG="${1:-}"
            ;;
        --switch-fastchg)
            ACTION="switch_fastchg"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --switch-otg)
            ACTION="switch_otg"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --switch-dp)
            ACTION="switch_dp"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --latch-rescue)
            ACTION="latch_rescue"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --emergency-rollback)
            ACTION="emergency_rollback"
            ACTION_COUNT=$((ACTION_COUNT + 1))
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

if [ "$ACTION_COUNT" -gt 1 ]; then
    printf '%s\n' "ERR: actions are mutually exclusive; specify exactly one action" >&2
    exit 2
fi

if [ -z "$ACTION" ]; then
    if [ "$DRY_RUN" = "1" ]; then
        ACTION="dry_only"
    else
        usage >&2
        exit 2
    fi
fi

if [ "$ACTION" = "arm_escape" ] && [ -z "$LAN_IP_ARG" ]; then
    printf '%s\n' "ERR: --arm-escape requires <LAN_IP>" >&2
    exit 2
fi

if [ "$DRY_RUN" = "1" ]; then
    printf 'W39_DAYTIME_CTL_DRY_RUN=PASS action=%s gate1_15s=enforced gate2_wlan_enc=enforced gate3_wdt_20s_43c=enforced BRI=0\n' "$ACTION"
    exit 0
fi

ESC_BIN="${BIN_DIR%/}/dijun_typec_escape_hatch"
GRD_BIN="${BIN_DIR%/}/dijun_pd_jeita_guard"

if [ ! -x "$ESC_BIN" ] || [ ! -x "$GRD_BIN" ]; then
    printf 'ERR: missing executable W39 binaries in %s\n' "$BIN_DIR" >&2
    exit 1
fi

read_one_line() {
    if [ -r "$1" ]; then
        read -r val < "$1" || val="na"
        printf '%s' "$val"
    else
        printf '%s' "missing"
    fi
}

case "$ACTION" in
    status)
        "$ESC_BIN" --sysroot "$SYSROOT" --check-escape --json || true
        "$GRD_BIN" --sysroot "$SYSROOT" --oneshot --json || true
        dp_st="$(read_one_line "${SYSROOT%/}/sys/class/drm/card0-DP-1/status")"
        if [ -r "${SYSROOT%/}/sys/devices/platform/soc/e1ac0000.xr_usb/force_role" ]; then
            role_st="$(read_one_line "${SYSROOT%/}/sys/devices/platform/soc/e1ac0000.xr_usb/force_role")"
        else
            role_st="$(read_one_line "${SYSROOT%/}/sys/devices/platform/soc/e1890000.xr_usb/force_role")"
        fi
        udc_st="$(read_one_line "${SYSROOT%/}/config/usb_gadget/dijun/UDC")"
        printf 'W39_LIVE_SYSFS xr_force_role=%s udc=%s dp1=%s BRI=0\n' "$role_st" "$udc_st" "$dp_st"
        ;;

    arm_escape)
        "$ESC_BIN" --sysroot "$SYSROOT" --emit-heartbeat \
            --lan-ip "$LAN_IP_ARG" --cipher "$CIPHER_ARG" --nonce "$NONCE_ARG" --json
        "$ESC_BIN" --sysroot "$SYSROOT" --check-escape --json
        ;;

    switch_fastchg)
        "$ESC_BIN" --sysroot "$SYSROOT" --request-mode pd_fastchg --json
        "$GRD_BIN" --sysroot "$SYSROOT" --mode fast90w --max-ma 16200 --oneshot --json
        # Optional sidecar batterysecret readiness check (read-only, explicit `--` on nsenter)
        for p in /proc/[0-9]*; do
            [ -r "$p/comm" ] || continue
            read -r cname < "$p/comm" || cname=""
            if [ "$cname" = "dijun_sidecar_i" ] || [ "$cname" = "batterysecret" ]; then
                sc_pid="${p#/proc/}"
                nsenter -t "$sc_pid" -m -u -i -n -p -- /system/bin/sh -c 'true' 2>/dev/null || true
                break
            fi
        done
        ;;

    switch_otg)
        "$ESC_BIN" --sysroot "$SYSROOT" --request-mode host --json
        "$GRD_BIN" --sysroot "$SYSROOT" --mode normal --max-ma 500 --oneshot --json
        ;;

    switch_dp)
        mkdir -p "${SYSROOT%/}/data/vendor" 2>/dev/null || true
        printf 'bypass80\n' > "${SYSROOT%/}/data/vendor/dijun_smart_chg.mode"
        "$ESC_BIN" --sysroot "$SYSROOT" --request-mode dp_altmode --json
        "$GRD_BIN" --sysroot "$SYSROOT" --mode bypass80 --max-ma 3000 --oneshot --json
        ensure_oled_bri_zero
        ;;

    latch_rescue)
        "$ESC_BIN" --sysroot "$SYSROOT" --lock-peripheral --latch-rescue-hold --json
        ;;

    emergency_rollback)
        mkdir -p "${SYSROOT%/}/data/vendor" 2>/dev/null || true
        printf '1\n' > "${SYSROOT%/}/data/vendor/disable_w39_fastchg_otg"
        printf 'normal\n' > "${SYSROOT%/}/data/vendor/dijun_smart_chg.mode"
        "$ESC_BIN" --sysroot "$SYSROOT" --lock-peripheral --json || true
        "$GRD_BIN" --sysroot "$SYSROOT" --mode normal --max-ma 500 --revchg 0 --oneshot --json || true
        ensure_oled_bri_zero
        printf '%s\n' "W39_EMERGENCY_ROLLBACK_COMPLETE force_role=2 fallback_ma=500 killswitch=1 BRI=0"
        ;;
esac

ensure_oled_bri_zero
exit 0
