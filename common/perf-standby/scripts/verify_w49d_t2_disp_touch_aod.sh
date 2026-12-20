#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track B On-Device Automated Gate Verification Script
# Verifies DEF-01 (PaeoniaOS bootanim visibility), DEF-02 (coldboot touch health),
# DEF-15 (HGM LTPO 1-120Hz + zero VHDR_TAG width=0), and DEF-17 (Real Hardware 1Hz GRAM AOD
# vs zero FAKE_AOD), then enforces mandatory post-test BRI=0 / DOZE=0 / DPMS=Off / AOD=OFF seal.
# Toybox-safe: strictly grep -qaE (ERE), zero sed -i on watched configs, zero U+00B7.

set -u

FAILS=0
CHECKS=0
DO_AOD_LIVE=0
DO_SEAL_OFF=1

for ARG in "$@"; do
    case "$ARG" in
        --check-aod-live) DO_AOD_LIVE=1 ;;
        --no-seal-off)    DO_SEAL_OFF=0 ;;
        --seal-off-only)  DO_SEAL_OFF=1; DO_AOD_LIVE=0 ;;
    esac
done

pass_chk() {
    CHECKS=$((CHECKS + 1))
    echo "[PASS] $1"
}

fail_chk() {
    CHECKS=$((CHECKS + 1))
    FAILS=$((FAILS + 1))
    echo "[FAIL] $1"
}

seal_oled_bri0() {
    echo "[SEAL] Enforcing post-test OLED BRI=0 / DOZE=0 / DPMS=Off / AOD=OFF..."
    if [ -d /data/vendor/dijun ]; then
        cat > /data/vendor/dijun/aod.conf <<'EOF'
version=w49d_hw_aod_v1
enable=0
force_off=1
max_hw_bl=327
max_dwell_ms=180000
doze_mode=lbm
EOF
    fi
    if [ -x /vendor/bin/dijun_smart_aod_daemon ]; then
        /vendor/bin/dijun_smart_aod_daemon --force-off >/dev/null 2>&1 || true
    fi
    if command -v power-shell >/dev/null 2>&1; then
        power-shell suspend >/dev/null 2>&1 || true
    fi
    sleep 1
    if [ -w /sys/class/mi_display/disp-DSI-0/doze_brightness ]; then
        printf '0\n' > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true
    fi
    if [ -w /sys/class/backlight/panel0-backlight/brightness ]; then
        printf '0\n' > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true
    fi

    BRI=$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || echo "NA")
    ACT=$(cat /sys/class/backlight/panel0-backlight/actual_brightness 2>/dev/null || echo "NA")
    DOZE=$(cat /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || echo "NA")
    DPMS=$(cat /sys/class/drm/card0-DSI-1/dpms 2>/dev/null || echo "NA")
    ENA=$(cat /sys/class/drm/card0-DSI-1/enabled 2>/dev/null || echo "NA")
    echo "[SEAL-STATUS] BRI=${BRI} ACTUAL=${ACT} DOZE=${DOZE} DSI=${ENA} DPMS=${DPMS} AOD=OFF"
    if [ "$BRI" = "0" ] && [ "$ACT" = "0" ] && [ "$DOZE" = "0" ]; then
        pass_chk "SEAL: BRI=0 ACTUAL=0 DOZE=0 verified"
    else
        fail_chk "SEAL: expected BRI=0 ACTUAL=0 DOZE=0, got BRI=${BRI} ACTUAL=${ACT} DOZE=${DOZE}"
    fi
}

if [ "${1:-}" = "--seal-off-only" ]; then
    seal_oled_bri0
    exit "$FAILS"
fi

# ---- 1. DEF-01: Coldboot PaeoniaOS bootanimation & startup backlight ----
BOOT_READY=$(param get bootevent.bootanimation.ready 2>/dev/null || echo "")
if [ "$BOOT_READY" = "true" ]; then
    pass_chk "DEF-01: bootevent.bootanimation.ready=true"
else
    fail_chk "DEF-01: bootevent.bootanimation.ready expected true, got '${BOOT_READY}'"
fi

VDI_LOG=""
for P in /data/local/tmp/dijun-vdi.log /data/vendor/display/dijun-vdi.log; do
    if [ -r "$P" ]; then
        VDI_LOG="$P"
        break
    fi
done
if [ -n "$VDI_LOG" ] && grep -qaE "commit modeset seq=1|coldboot-bl-boost" "$VDI_LOG" 2>/dev/null; then
    pass_chk "DEF-01: composer_vdi modeset & coldboot-bl-boost logged in ${VDI_LOG}"
else
    fail_chk "DEF-01: missing modeset/coldboot-bl-boost evidence in VDI log"
fi

if [ -r /sys_prod/etc/graphics_game/config/graphics_game.json ] && \
   grep -qaE '"bootanimation"[[:space:]]*:[[:space:]]*\[\]' /sys_prod/etc/graphics_game/config/graphics_game.json 2>/dev/null; then
    pass_chk "DEF-01: graphics_game.json excludes bootanimation from EglWrapperHookLayer"
else
    fail_chk "DEF-01: graphics_game.json missing bootanimation empty hook_layer exclusion"
fi

# ---- 2. DEF-02: Coldboot touch health & /dev/xiaomi-touch dev_thp ----
RAW_VAL=""
if [ -r /sys/class/touch/touch_dev/enable_touch_raw ]; then
    read -r RAW_VAL < /sys/class/touch/touch_dev/enable_touch_raw 2>/dev/null || RAW_VAL=""
fi
if [ "$RAW_VAL" = "0" ]; then
    pass_chk "DEF-02: enable_touch_raw=0 (LBP normal touch mode)"
else
    fail_chk "DEF-02: enable_touch_raw expected 0, got '${RAW_VAL}'"
fi

XM_CTX=$(ls -Z /dev/xiaomi-touch 2>/dev/null || echo "")
if echo "$XM_CTX" | grep -qaE "u:object_r:dev_thp:s0"; then
    pass_chk "DEF-02: /dev/xiaomi-touch labeled u:object_r:dev_thp:s0"
else
    fail_chk "DEF-02: /dev/xiaomi-touch context mismatch: ${XM_CTX}"
fi

if [ -r /data/vendor/dijun/touch_aod.state ] && \
   grep -qaE "^coldboot_sync_done=1$" /data/vendor/dijun/touch_aod.state 2>/dev/null && \
   grep -qaE "^evdev_touch_fds=[1-9]" /data/vendor/dijun/touch_aod.state 2>/dev/null; then
    pass_chk "DEF-02: touch_aod.state confirms coldboot_sync_done=1 & evdev_touch_fds>=1"
else
    fail_chk "DEF-02: touch_aod.state missing coldboot_sync_done=1 or evdev_touch_fds>=1"
fi

# ---- 3. DEF-15: HGM LTPO 1-120Hz schema + zero VHDR_TAG width=0 ----
HGM_XML="/sys_prod/etc/graphic/hgm_policy_config.xml"
if [ -r "$HGM_XML" ] && \
   grep -qaE 'name="performance_config"' "$HGM_XML" 2>/dev/null && \
   grep -qaE 'name="pluseNum"[[:space:]]+value="2"' "$HGM_XML" 2>/dev/null && \
   grep -qaE 'name="supported_mode"' "$HGM_XML" 2>/dev/null && \
   grep -qaE 'name="32"[[:space:]]+min="1"[[:space:]]+max="120"' "$HGM_XML" 2>/dev/null; then
    pass_chk "DEF-15: hgm_policy_config.xml carries performance_config, pluseNum=2, supported_mode, Strategy 32 1-120Hz"
else
    fail_chk "DEF-15: hgm_policy_config.xml incomplete"
fi

if [ -r /data/vendor/dijun/ltpo_modes.conf ] && \
   grep -qaE "^mode_down_debounce_ms=0$" /data/vendor/dijun/ltpo_modes.conf 2>/dev/null; then
    pass_chk "DEF-15: ltpo_modes.conf mode_down_debounce_ms=0"
else
    fail_chk "DEF-15: ltpo_modes.conf missing mode_down_debounce_ms=0"
fi

CONTRAST_XML="/sys_prod/etc/display/effect/displayengine/featureprocessor/contrast.xml"
if [ -r "$CONTRAST_XML" ] && ! grep -qaE "MODE_POWER_SAVING_3" "$CONTRAST_XML" 2>/dev/null; then
    pass_chk "DEF-15: contrast.xml disables Kirin HIACE MODE_POWER_SAVING_3 (VHDR_TAG width=0 silenced)"
else
    fail_chk "DEF-15: contrast.xml still enables MODE_POWER_SAVING_3"
fi

# Check live hilog ring for HGM / VHDR regressions if hilog is available
if command -v hilog >/dev/null 2>&1; then
    HLOG_TMP=$(mktemp /data/local/tmp/w49d_t2_hilog.XXXXXX 2>/dev/null || echo "")
    if [ -n "$HLOG_TMP" ]; then
        hilog -x > "$HLOG_TMP" 2>/dev/null || true
        if grep -qaE "SetPerformanceConfig failed to find pluseNum_ strategy|VHDR_TAG.*param\[width\] is invalid 0" "$HLOG_TMP" 2>/dev/null; then
            fail_chk "DEF-15: live hilog still contains pluseNum_ missing or VHDR_TAG width=0"
        else
            pass_chk "DEF-15: live hilog clean of pluseNum_ missing & VHDR_TAG width=0"
        fi
        if grep -qaE "ENTER_MAIN_PAGE_FAKE_AOD" "$HLOG_TMP" 2>/dev/null; then
            fail_chk "DEF-17: live hilog detected FAKE_AOD fallback (ENTER_MAIN_PAGE_FAKE_AOD)"
        else
            pass_chk "DEF-17: zero ENTER_MAIN_PAGE_FAKE_AOD in live hilog"
        fi
        rm -f "$HLOG_TMP" 2>/dev/null || true
    fi
fi

# ---- 4. DEF-17: Real Hardware DOZE -> DOZE_SUSPEND 1Hz GRAM AOD Gate ----
if [ "$DO_AOD_LIVE" = "1" ]; then
    if [ -r /vendor/etc/dijun/aod_default.conf ]; then
        cat /vendor/etc/dijun/aod_default.conf > /data/vendor/dijun/aod.conf 2>/dev/null || true
    fi
    if command -v power-shell >/dev/null 2>&1; then
        power-shell suspend >/dev/null 2>&1 || true
    fi
    sleep 2
    AOD_BRI=$(cat /sys/class/backlight/panel0-backlight/actual_brightness 2>/dev/null || echo "NA")
    AOD_DOZE=$(cat /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || echo "NA")
    AOD_DPMS=$(cat /sys/class/drm/card0-DSI-1/dpms 2>/dev/null || echo "NA")
    AOD_ENA=$(cat /sys/class/drm/card0-DSI-1/enabled 2>/dev/null || echo "NA")
    # Strict Real Hardware 1Hz GRAM AOD invariant:
    #   CRTC_ACTIVE=0 (enabled=disabled or dpms=Off) AND panel0-backlight==0 AND doze_brightness in {1,2}
    if [ "$AOD_BRI" = "0" ] && \
       { [ "$AOD_DOZE" = "1" ] || [ "$AOD_DOZE" = "2" ]; } && \
       { [ "$AOD_ENA" = "disabled" ] || [ "$AOD_DPMS" = "Off" ]; }; then
        pass_chk "DEF-17: Real Hardware 1Hz GRAM AOD verified (CRTC_ACTIVE=0, actual_bl=0, doze_bl=${AOD_DOZE})"
    else
        fail_chk "DEF-17: Hardware 1Hz GRAM AOD mismatch (actual_bl=${AOD_BRI}, doze_bl=${AOD_DOZE}, dsi=${AOD_ENA}, dpms=${AOD_DPMS})"
    fi
    if [ -n "$VDI_LOG" ] && grep -qaE "aod-doze-suspend ok gram=1" "$VDI_LOG" 2>/dev/null; then
        pass_chk "DEF-17: composer_vdi logged aod-doze-suspend ok gram=1"
    else
        fail_chk "DEF-17: missing aod-doze-suspend ok gram=1 in ${VDI_LOG}"
    fi
fi

# ---- 5. Mandatory Post-Test Seal-Off ----
if [ "$DO_SEAL_OFF" = "1" ]; then
    seal_oled_bri0
fi

echo "SUMMARY suite=w49d_t2_on_device checks=${CHECKS} fails=${FAILS} status=$([ "$FAILS" -eq 0 ] && echo PASS || echo FAIL)"
exit "$FAILS"
