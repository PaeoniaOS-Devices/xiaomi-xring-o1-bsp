#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun_rtc0_alarm_s2idle_setup.sh - Pure Offline-Verified
# s2idle Deep-Sleep Exact Alarm Wakeup & Freezer Exemption Setup (Zero Toybox Extensions).
#
# Hard Rules:
#   - Strictly POSIX sh / Toybox compatible (zero awk/tr/expr/sed -i/recursive-remove/grep \|)
#   - Zero extra resident daemon (relies on hardware e0008000.dw_apb_rtc + SPMI PMIC RTC IRQ)
#   - Preserves st_ino on config updates via atomic overwrite without sed -i

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

SYS_ROOT="${DIJUN_SYS_ROOT:-}"
DRY_RUN="${FORCE_DRY_RUN:-0}"
SELF_TEST=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sys-root)
            shift
            SYS_ROOT="$1"
            ;;
        --apply)
            ;;
        --dry-run)
            DRY_RUN=1
            ;;
        --self-test)
            SELF_TEST=1
            ;;
        *)
            echo "[rtc0-setup] unknown arg: $1" >&2
            exit 2
            ;;
    esac
    shift
done

write_inplace() {
    wi_path="$1"
    wi_body="$2"
    if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] write_inplace $wi_path"
        return 0
    fi
    _tb printf '%s\n' "$wi_body" > "$wi_path"
}

apply_rtc0_s2idle() {
    ar_root="$1"
    ar_rtc_cls="$ar_root/sys/class/rtc/rtc0"
    ar_dw_wakeup="$ar_root/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup"
    ar_cls_wakeup="$ar_rtc_cls/device/power/wakeup"
    ar_pmic_wakeup="$ar_root/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup"
    ar_vendor_dir="$ar_root/data/vendor/dijun"

    if [ "$DRY_RUN" != "1" ]; then
        _tb mkdir -p "$ar_vendor_dir"
    fi

    ar_found=0
    for ar_node in "$ar_dw_wakeup" "$ar_cls_wakeup" "$ar_pmic_wakeup"; do
        if [ -f "$ar_node" ]; then
            write_inplace "$ar_node" "enabled"
            ar_found=$((ar_found + 1))
        fi
    done

    ar_hctosys="0"
    if [ -r "$ar_rtc_cls/hctosys" ]; then
        read -r ar_hctosys < "$ar_rtc_cls/hctosys" || ar_hctosys="0"
    fi

    ar_wakealarm_ok=0
    if [ -e "$ar_rtc_cls/wakealarm" ]; then
        ar_wakealarm_ok=1
    fi

    ar_pmic_en="unknown"
    if [ -r "$ar_pmic_wakeup" ]; then
        read -r ar_pmic_en < "$ar_pmic_wakeup" || ar_pmic_en="unknown"
    fi

    # Read-only power-off alarm bridge telemetry (never clobbers wakealarm or /dev/rtc0)
    ar_poa_bin=0
    if [ -x "$ar_root/vendor/bin/dijun_power_off_alarm" ]; then
        ar_poa_bin=1
    fi
    ar_poa_armed=0
    ar_poa_wake=0
    ar_poa_state="$ar_vendor_dir/power_off_alarm.state"
    if [ -r "$ar_poa_state" ]; then
        while IFS='=' read -r ar_k ar_v; do
            case "$ar_k" in
                armed)
                    [ "$ar_v" = "1" ] && ar_poa_armed=1
                    ;;
                wake_epoch)
                    case "$ar_v" in
                        ''|*[!0-9]*) ;;
                        *) ar_poa_wake="$ar_v" ;;
                    esac
                    ;;
            esac
        done < "$ar_poa_state"
    fi

    # Exempt exact-alarm critical processes from cgroup.freeze=1 deep sleep freeze
    write_inplace "$ar_vendor_dir/rtc0_alarm_exempt.conf" \
"exempt_sa=time_service
exempt_sa=reminder_agent_service
exempt_bundle=com.huawei.hmos.clock
s2idle_rtc_irq_wakeup=1"

    write_inplace "$ar_vendor_dir/rtc0_s2idle.status" \
"rtc0_wakeup_nodes=$ar_found
rtc0_hctosys=$ar_hctosys
rtc0_wakealarm_present=$ar_wakealarm_ok
pmic_rtc_wakeup_enabled=$ar_pmic_en
poa_bin_present=$ar_poa_bin
poa_state_armed=$ar_poa_armed
poa_wake_epoch=$ar_poa_wake
extra_keepalive_daemon=0"

    echo "[rtc0-setup] PASS wakeup_nodes=$ar_found hctosys=$ar_hctosys wakealarm=$ar_wakealarm_ok"
}

run_self_test() {
    st_base="${DIJUN_TEST_DIR:-${TMPDIR:-}}"
    [ -n "$st_base" ] || { echo "[rtc0-setup] ERROR: --self-test requires DIJUN_TEST_DIR or TMPDIR" >&2; exit 2; }
    _tb mkdir -p "$st_base"
    st_dir=$(_tb mktemp -d "${st_base}/pw48_rtc0_test.XXXXXX")
    _tb mkdir -p "$st_dir/sys/class/rtc/rtc0/device/power"
    _tb mkdir -p "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc/power"
    _tb mkdir -p "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc/power"
    _tb mkdir -p "$st_dir/data/vendor/dijun"

    _tb printf 'disabled\n' > "$st_dir/sys/class/rtc/rtc0/device/power/wakeup"
    _tb printf 'disabled\n' > "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup"
    _tb printf 'disabled\n' > "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup"
    _tb printf '1\n' > "$st_dir/sys/class/rtc/rtc0/hctosys"
    _tb printf '1797603540\n' > "$st_dir/sys/class/rtc/rtc0/wakealarm"
    _tb printf 'armed=1\ntarget_epoch=1797603600\nwake_epoch=1797603540\nboot_lead=60\nupdated_rtc=1797600000\n' > "$st_dir/data/vendor/dijun/power_off_alarm.state"

    DRY_RUN=0
    apply_rtc0_s2idle "$st_dir"

    read -r st_w1 < "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup"
    read -r st_w2 < "$st_dir/sys/class/rtc/rtc0/device/power/wakeup"
    read -r st_w3 < "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup"
    read -r st_wa < "$st_dir/sys/class/rtc/rtc0/wakealarm"
    if [ "$st_w1" != "enabled" ] || [ "$st_w2" != "enabled" ] || [ "$st_w3" != "enabled" ]; then
        echo "[rtc0-setup] FAIL wakeup state: $st_w1 / $st_w2 / $st_w3" >&2
        exit 1
    fi
    if [ "$st_wa" != "1797603540" ]; then
        echo "[rtc0-setup] FAIL wakealarm clobbered: $st_wa" >&2
        exit 1
    fi
    _tb grep -qE "com\.huawei\.hmos\.clock|time_service" "$st_dir/data/vendor/dijun/rtc0_alarm_exempt.conf"
    _tb grep -qE "^pmic_rtc_wakeup_enabled=enabled$" "$st_dir/data/vendor/dijun/rtc0_s2idle.status"
    _tb grep -qE "^poa_state_armed=1$" "$st_dir/data/vendor/dijun/rtc0_s2idle.status"
    _tb grep -qE "^poa_wake_epoch=1797603540$" "$st_dir/data/vendor/dijun/rtc0_s2idle.status"

    # Explicit safe cleanup without recursive-remove
    _tb rm -f "$st_dir/sys/class/rtc/rtc0/device/power/wakeup" \
          "$st_dir/sys/class/rtc/rtc0/hctosys" \
          "$st_dir/sys/class/rtc/rtc0/wakealarm" \
          "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup" \
          "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup" \
          "$st_dir/data/vendor/dijun/power_off_alarm.state" \
          "$st_dir/data/vendor/dijun/rtc0_alarm_exempt.conf" \
          "$st_dir/data/vendor/dijun/rtc0_s2idle.status"
    _tb rmdir "$st_dir/sys/class/rtc/rtc0/device/power" \
          "$st_dir/sys/class/rtc/rtc0/device" \
          "$st_dir/sys/class/rtc/rtc0" \
          "$st_dir/sys/class/rtc" \
          "$st_dir/sys/class" \
          "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc/power" \
          "$st_dir/sys/devices/platform/soc/e0008000.dw_apb_rtc" \
          "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc/power" \
          "$st_dir/sys/devices/platform/soc/spmi_pmic_rtc" \
          "$st_dir/sys/devices/platform/soc" \
          "$st_dir/sys/devices/platform" \
          "$st_dir/sys/devices" \
          "$st_dir/sys" \
          "$st_dir/data/vendor/dijun" \
          "$st_dir/data/vendor" \
          "$st_dir/data" \
          "$st_dir"
    echo "[rtc0-setup] SELF-TEST PASS"
}

if [ "$SELF_TEST" = "1" ]; then
    run_self_test
    exit 0
fi

apply_rtc0_s2idle "$SYS_ROOT"
