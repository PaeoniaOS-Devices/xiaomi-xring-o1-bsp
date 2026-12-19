#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track B (DEF-01 / DEF-02 / DEF-15 / DEF-17) Coldboot Fragment
# Designed to be sourced or merged into dijun_m4_coldboot.sh BEFORE Step 7z Enforcing.
# Toybox-safe: ERE grep -qaE only, zero sed -i on watched configs, zero U+00B7.

w49d_t2_coldboot_apply() {
    W49D_T2_ROOT="${W49D_T2_ROOT:-}"
    W49D_VDI_DIR="${W49D_T2_ROOT}/data/vendor/dijun"
    mkdir -p "$W49D_VDI_DIR" 2>/dev/null || true

    # 1. DEF-02: Relabel /dev/xiaomi-touch to u:object_r:dev_thp:s0 BEFORE Step 7z Enforcing
    #    so dijun_oled_guard (dijun_touch_gesture_guard) can open & ioctl DATA_MODE_62=240 cleanly.
    if [ -z "$W49D_T2_ROOT" ] && [ -c /dev/xiaomi-touch ]; then
        chmod 0660 /dev/xiaomi-touch 2>/dev/null || true
        chcon u:object_r:dev_thp:s0 /dev/xiaomi-touch 2>/dev/null || true
    fi

    # 2. DEF-17 (baseline-R7): Upgrade obsolete / legacy single-line enabled=0 or enable=0
    #    aod.conf seeds to hardware 1Hz GRAM AOD (enable=1, force_off=0, doze_mode=lbm),
    #    strictly preserving explicit force_off=1 / force_aod_off=1 / AOD=OFF override highest priority.
    W49D_AOD_CONF="$W49D_VDI_DIR/aod.conf"
    W49D_AOD_DEF="${W49D_T2_ROOT}/vendor/etc/dijun/aod_default.conf"
    _w49d_aod_upgrade=0
    if [ ! -s "$W49D_AOD_CONF" ]; then
        _w49d_aod_upgrade=1
    elif ! grep -qaE "^[[:space:]]*(force_off=1|force_aod_off=1|AOD=OFF)([[:space:]]|$)" "$W49D_AOD_CONF" 2>/dev/null; then
        if grep -qaE "wave43_aod_default_off|baseline\.3 Addon #2" "$W49D_AOD_CONF" 2>/dev/null; then
            _w49d_aod_upgrade=1
        elif grep -qaE "^[[:space:]]*enabled=0[[:space:]]*$" "$W49D_AOD_CONF" 2>/dev/null; then
            _w49d_aod_upgrade=1
        elif grep -qaE "^[[:space:]]*enable=0[[:space:]]*$" "$W49D_AOD_CONF" 2>/dev/null && \
             ! grep -qaE "^[[:space:]]*(force_off|version)=" "$W49D_AOD_CONF" 2>/dev/null; then
            _w49d_aod_upgrade=1
        fi
    fi
    if [ "$_w49d_aod_upgrade" -eq 1 ]; then
        if [ -r "$W49D_AOD_DEF" ]; then
            cat "$W49D_AOD_DEF" > "$W49D_AOD_CONF" 2>/dev/null || true
        else
            cat > "$W49D_AOD_CONF" <<'EOF'
version=w49d_hw_aod_v1
enable=1
force_off=0
max_hw_bl=327
max_dwell_ms=180000
doze_mode=lbm
EOF
        fi
    fi
    chmod 0644 "$W49D_AOD_CONF" 2>/dev/null || true

    # Seed smart_aod.conf & aod_gesture.conf if absent (preserving existing user or seal-off state)
    for PAIR in "smart_aod.conf:${W49D_T2_ROOT}/vendor/etc/dijun/smart_aod.conf.default" "aod_gesture.conf:${W49D_T2_ROOT}/vendor/etc/dijun/aod_gesture.conf.default"; do
        DST_NAME="${PAIR%%:*}"
        SRC_PATH="${PAIR#*:}"
        DST_PATH="$W49D_VDI_DIR/$DST_NAME"
        if [ ! -s "$DST_PATH" ] && [ -r "$SRC_PATH" ]; then
            cat "$SRC_PATH" > "$DST_PATH" 2>/dev/null || true
            chmod 0644 "$DST_PATH" 2>/dev/null || true
        fi
    done

    # 3. DEF-15 + R4P9 P1-01: Seed ltpo_modes.conf from synced default template if absent;
    #    for existing files, defer field-level safe migration to dijun_data_seed (preserves user keys).
    W49D_LTPO_CONF="$W49D_VDI_DIR/ltpo_modes.conf"
    W49D_LTPO_DEF="${W49D_T2_ROOT}/vendor/etc/dijun/ltpo_modes.conf.default"
    if [ ! -r "$W49D_LTPO_DEF" ]; then
        W49D_LTPO_DEF="${W49D_T2_ROOT}/vendor/etc/display/ltpo_modes.conf"
    fi
    if [ -r "$W49D_LTPO_DEF" ] && [ ! -s "$W49D_LTPO_CONF" ]; then
        cat "$W49D_LTPO_DEF" > "$W49D_LTPO_CONF" 2>/dev/null || true
        chmod 0644 "$W49D_LTPO_CONF" 2>/dev/null || true
    fi

    # 4. DEF-02: Unconditional post-boot enable_touch_raw=0 LBP activation guard
    #    (safe & idempotent; complements dijun_touch_gesture_guard DATA_MODE_62=240 and m3r8_timeline.inc).
    W49D_TOUCH_RAW="${W49D_T2_ROOT}/sys/class/touch/touch_dev/enable_touch_raw"
    if [ -w "$W49D_TOUCH_RAW" ]; then
        printf '0\n' > "$W49D_TOUCH_RAW" 2>/dev/null || true
    fi
}

# Allow standalone invocation or sourcing
if [ "${W49D_T2_FRAGMENT_SOURCE_ONLY:-0}" = "0" ]; then
    w49d_t2_coldboot_apply
fi
