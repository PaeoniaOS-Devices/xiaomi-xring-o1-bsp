#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track 5 (`w49b-t5-wifi320-loc-ril`) Coldboot Convergence Fragment
# Target consumer: `w49b-t6` single-point convergence into `dijun_m4_coldboot.sh`.
#
# Strict Toybox / POSIX Constraints:
#   - Zero `awk`, zero `tr`, zero `sed -i`, zero `grep \|` (only `grep -qaE "A|B"`).
#   - Does NOT emit `bootevent.dijun.step6d.ready=true` prematurely (per BUG-ENF-01,
#     `w49b-t6` emits final `bootevent.dijun.coldboot.ready=true` at Step 7z end).

t5_seed_one_settings_db() {
    _t5_db="$1"
    _t5_sql_bin="$2"
    [ -f "$_t5_db" ] || return 0
    [ -x "$_t5_sql_bin" ] || return 0

    _t5_has_tbl=$("$_t5_sql_bin" "$_t5_db" \
        "SELECT name FROM sqlite_master WHERE type='table' AND name='USER_SETTINGSDATA_SECURE_100';" 2>/dev/null || true)
    case "$_t5_has_tbl" in
        *USER_SETTINGSDATA_SECURE_100*) ;;
        *) return 0 ;;
    esac

    _t5_cols=$("$_t5_sql_bin" "$_t5_db" "PRAGMA table_info(USER_SETTINGSDATA_SECURE_100);" 2>/dev/null || true)
    _t5_kcol="KEYWORD"
    case "$_t5_cols" in
        *"|KEYWORD|"*) _t5_kcol="KEYWORD" ;;
        *"|KEY|"*)     _t5_kcol="KEY" ;;
    esac

    _t5_wl='{"ble":["com.yongyou.youpuhos","com.ss.feishu","com.dingtalk.hmos","com.tencent.wework.hmos"],"startScan":["com.huawei.hmos.location","com.ohos.locationdialog","com.ohos.sceneboard"]}'
    "$_t5_sql_bin" "$_t5_db" "BEGIN IMMEDIATE;
UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='$_t5_wl' WHERE $_t5_kcol='location_kit_api_control_white_list';
INSERT INTO USER_SETTINGSDATA_SECURE_100 ($_t5_kcol, VALUE)
  SELECT 'location_kit_api_control_white_list', '$_t5_wl'
  WHERE NOT EXISTS (SELECT 1 FROM USER_SETTINGSDATA_SECURE_100 WHERE $_t5_kcol='location_kit_api_control_white_list');
INSERT INTO USER_SETTINGSDATA_SECURE_100 ($_t5_kcol, VALUE)
  SELECT 'location_switch_enable', '1'
  WHERE NOT EXISTS (SELECT 1 FROM USER_SETTINGSDATA_SECURE_100 WHERE $_t5_kcol='location_switch_enable');
COMMIT;" >/dev/null 2>&1 || true
}

t5_maybe_seed_whitelisted_db() {
    _t5_f="$1"
    _t5_sql_bin="$2"
    [ -f "$_t5_f" ] && [ ! -L "$_t5_f" ] || return 0
    _t5_bn="${_t5_f##*/}"
    case "$_t5_bn" in
        settingsdata*.db|global_settings*.db) ;;
        *) return 0 ;;
    esac
    case "$_t5_bn" in
        *_bak.db|*.bak.db|*-bak.db|*_backup.db|*_tmp.db|*.tmp.db|*-tmp.db|*_temp.db|*_old.db|*_corrupt.db)
            return 0
            ;;
    esac
    t5_seed_one_settings_db "$_t5_f" "$_t5_sql_bin"
    "$_t5_sql_bin" -cmd ".timeout 3000" "$_t5_f" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
}

dijun_w49b_t5_coldboot_apply() {
    _t5_root="${DIJUN_T5_SYSROOT:-}"
    _t5_sql="${DIJUN_SQLITE3_BIN:-}"
    _t5_seeder="${DIJUN_LOC_EL2_SEED_BIN:-${_t5_root}/vendor/bin/dijun_loc_el2_seed}"
    _t5_ctl="${DIJUN_MT6639_CTL_BIN:-${_t5_root}/vendor/bin/dijun_mt6639_ctl}"
    _t5_param="${DIJUN_PARAM_BIN:-param}"

    # 1. WP-1 (BUG-SAP-01..04 + BUG-WIFI-01..07): Wi-Fi / hostapd directories,
    #    persistent ap0 (IFTYPE_AP), and full-blood 6GHz 320MHz (Sta6gBw=6, regdom=US)
    for _t5_wd in \
        "${_t5_root}/data/service/el1/public/wifi" \
        "${_t5_root}/data/service/el1/public/wifi/hostapd" \
        "${_t5_root}/data/service/el1/public/wifi/wpa_supplicant" \
        "${_t5_root}/data/service/el1/public/wifi/sockets" \
        "${_t5_root}/data/service/el1/public/wifi/sockets/wpa" \
        "${_t5_root}/data/service/el1/public/wifi/sockets/hostapd"
    do
        mkdir -p "$_t5_wd" 2>/dev/null || true
        chmod 0770 "$_t5_wd" 2>/dev/null || true
        chown 1010:1010 "$_t5_wd" 2>/dev/null || true
    done
    if [ -z "$_t5_root" ] && command -v restorecon >/dev/null 2>&1; then
        restorecon -R /data/service/el1/public/wifi 2>/dev/null || true
    fi

    if [ -x "$_t5_ctl" ]; then
        "$_t5_ctl" --ifname wlan0 ensure-ap ap0 >/dev/null 2>&1 || true
        "$_t5_ctl" --ifname wlan0 apply-6g-320 ap0 >/dev/null 2>&1 || true
        # BUG-WIFI-07: Optional explicit CN regdom override for legacy 2.4GHz Ch12/13 IoT onboarding
        if [ -f "${_t5_root}/data/vendor/dijun/wifi_regdom.conf" ]; then
            if grep -qaE "^CN$|^regdom=CN$" "${_t5_root}/data/vendor/dijun/wifi_regdom.conf" 2>/dev/null; then
                "$_t5_ctl" --ifname wlan0 set-reg CN >/dev/null 2>&1 || true
            fi
        fi
    fi

    # 2. WP-2 (BUG-LOC-01..06): Zero-Container Native Location & RDB WhiteList Seed
    for _t5_gd in \
        "${_t5_root}/data/vendor/gnss" \
        "${_t5_root}/data/dijun-sidecar/data_vendor/gnss"
    do
        mkdir -p "$_t5_gd" 2>/dev/null || true
        chmod 0775 "$_t5_gd" 2>/dev/null || true
    done

    if command -v "$_t5_param" >/dev/null 2>&1; then
        _t5_cur_sw=$("$_t5_param" get persist.location.switch_mode 2>/dev/null || true)
        case "$_t5_cur_sw" in
            *'{"100":0'*|*'{"100":1'*) ;;
            *) "$_t5_param" set persist.location.switch_mode '{"100":1}' 2>/dev/null || true ;;
        esac
        "$_t5_param" set persist.location.nlp_enable_state 1 2>/dev/null || true
        "$_t5_param" set persist.location.locationhub_state 1 2>/dev/null || true
    fi

    if [ -x "$_t5_seeder" ]; then
        if [ -n "$_t5_root" ]; then
            "$_t5_seeder" --seed-once --sysroot "$_t5_root" >/dev/null 2>&1 || true
        else
            "$_t5_seeder" --seed-once >/dev/null 2>&1 || true
        fi
    elif [ -n "$_t5_sql" ] && [ -x "$_t5_sql" ]; then
        # MOD07-W3: Strictly narrow fallback scan to exact whitelisted settingsdata dirs
        # and settingsdata*.db / global_settings*.db names (never touch unrelated app DBs).
        for _t5_db_base in \
            "${_t5_root}/data/service/el1/public/database/settingsdata" \
            "${_t5_root}/data/service/el1/public/database/com.ohos.settingsdata" \
            "${_t5_root}/data/app/el1/0/database/com.ohos.settingsdata" \
            "${_t5_root}/data/app/el1/public/database/com.ohos.settingsdata" \
            "${_t5_root}/data/app/el1/100/database/com.ohos.settingsdata" \
            "${_t5_root}/data/service/el2/100/database/settingsdata" \
            "${_t5_root}/data/service/el2/100/database/com.ohos.settingsdata" \
            "${_t5_root}/data/app/el2/100/database/com.ohos.settingsdata"
        do
            [ -d "$_t5_db_base" ] && [ ! -L "$_t5_db_base" ] || continue
            for _t5_f in "$_t5_db_base"/*.db; do
                t5_maybe_seed_whitelisted_db "$_t5_f" "$_t5_sql"
            done
            for _t5_d1 in "$_t5_db_base"/*; do
                [ -d "$_t5_d1" ] && [ ! -L "$_t5_d1" ] || continue
                for _t5_f in "$_t5_d1"/*.db; do
                    t5_maybe_seed_whitelisted_db "$_t5_f" "$_t5_sql"
                done
                for _t5_d2 in "$_t5_d1"/*; do
                    [ -d "$_t5_d2" ] && [ ! -L "$_t5_d2" ] || continue
                    for _t5_f in "$_t5_d2"/*.db; do
                        t5_maybe_seed_whitelisted_db "$_t5_f" "$_t5_sql"
                    done
                done
            done
        done
    fi

    # 3. WP-3 (BUG-RIL-01..05): Cellular pure-IPv6 SLAAC + 464XLAT / Hotspot NDP proxy sysctls
    for _t5_if in wwan0 wwan1; do
        _t5_ic="${_t5_root}/proc/sys/net/ipv6/conf/${_t5_if}"
        if [ -d "$_t5_ic" ]; then
            echo 0 > "${_t5_ic}/disable_ipv6" 2>/dev/null || true
            echo 2 > "${_t5_ic}/accept_ra" 2>/dev/null || true
            echo 1 > "${_t5_ic}/proxy_ndp" 2>/dev/null || true
        fi
    done
    if [ -f "${_t5_root}/proc/sys/net/ipv4/ip_forward" ]; then
        echo 1 > "${_t5_root}/proc/sys/net/ipv4/ip_forward" 2>/dev/null || true
    fi
    if [ -f "${_t5_root}/proc/sys/net/ipv6/conf/all/forwarding" ]; then
        echo 1 > "${_t5_root}/proc/sys/net/ipv6/conf/all/forwarding" 2>/dev/null || true
    fi
    return 0
}

t5_run_selftest() {
    _st_dir="$1"
    [ -n "$_st_dir" ] || return 1
    mkdir -p "$_st_dir/vendor/bin" \
             "$_st_dir/proc/sys/net/ipv6/conf/wwan1" \
             "$_st_dir/proc/sys/net/ipv4" \
             "$_st_dir/proc/sys/net/ipv6/conf/all" \
             "$_st_dir/data/service/el1/public/database/settingsdata/rdb"

    echo 0 > "$_st_dir/proc/sys/net/ipv6/conf/wwan1/proxy_ndp"
    echo 0 > "$_st_dir/proc/sys/net/ipv6/conf/wwan1/accept_ra"
    echo 1 > "$_st_dir/proc/sys/net/ipv6/conf/wwan1/disable_ipv6"
    echo 0 > "$_st_dir/proc/sys/net/ipv4/ip_forward"

    cat > "$_st_dir/vendor/bin/mock_ctl" <<'EOF_CTL'
#!/bin/sh
echo "$*" >> "${DIJUN_T5_SYSROOT}/ctl_calls.log"
exit 0
EOF_CTL
    chmod 0755 "$_st_dir/vendor/bin/mock_ctl"

    cat > "$_st_dir/vendor/bin/mock_param" <<'EOF_PRM'
#!/bin/sh
echo "$*" >> "${DIJUN_T5_SYSROOT}/param_calls.log"
exit 0
EOF_PRM
    chmod 0755 "$_st_dir/vendor/bin/mock_param"

    if [ -n "${DIJUN_SQLITE3_BIN:-}" ] && [ -x "${DIJUN_SQLITE3_BIN}" ]; then
        "$DIJUN_SQLITE3_BIN" "$_st_dir/data/service/el1/public/database/settingsdata/rdb/settingsdata.db" \
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY AUTOINCREMENT, KEYWORD TEXT NOT NULL, VALUE TEXT);"
    fi

    DIJUN_T5_SYSROOT="$_st_dir" \
    DIJUN_MT6639_CTL_BIN="$_st_dir/vendor/bin/mock_ctl" \
    DIJUN_PARAM_BIN="$_st_dir/vendor/bin/mock_param" \
    dijun_w49b_t5_coldboot_apply

    # Run a second time to verify strict idempotency
    DIJUN_T5_SYSROOT="$_st_dir" \
    DIJUN_MT6639_CTL_BIN="$_st_dir/vendor/bin/mock_ctl" \
    DIJUN_PARAM_BIN="$_st_dir/vendor/bin/mock_param" \
    dijun_w49b_t5_coldboot_apply

    [ -d "$_st_dir/data/service/el1/public/wifi/hostapd" ] || return 2
    [ -d "$_st_dir/data/vendor/gnss" ] || return 3
    grep -qaE "apply-6g-320 ap0" "$_st_dir/ctl_calls.log" || return 4
    grep -qaE "persist.location.locationhub_state 1" "$_st_dir/param_calls.log" || return 5
    grep -qaE "^1$" "$_st_dir/proc/sys/net/ipv6/conf/wwan1/proxy_ndp" || return 6
    grep -qaE "^2$" "$_st_dir/proc/sys/net/ipv6/conf/wwan1/accept_ra" || return 7

    if [ -n "${DIJUN_SQLITE3_BIN:-}" ] && [ -x "${DIJUN_SQLITE3_BIN}" ]; then
        _cnt=$("$DIJUN_SQLITE3_BIN" "$_st_dir/data/service/el1/public/database/settingsdata/rdb/settingsdata.db" \
            "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='location_kit_api_control_white_list';")
        [ "$_cnt" = "1" ] || return 8
        _sw=$("$DIJUN_SQLITE3_BIN" "$_st_dir/data/service/el1/public/database/settingsdata/rdb/settingsdata.db" \
            "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='location_switch_enable';")
        [ "$_sw" = "1" ] || return 9
    fi

    echo "COLDBOOT_FRAGMENT_T5_SELFTEST=PASS"
    return 0
}

if [ "${1:-}" = "--self-test" ]; then
    t5_run_selftest "${2:-}"
    exit $?
fi

if [ "${1:-}" = "--apply" ]; then
    dijun_w49b_t5_coldboot_apply
    exit $?
fi
