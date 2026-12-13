#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Mod06 Real-Device 6GHz 320MHz Throughput & Hotspot Verification Script (updated from W49D-T4)
# Strictly POSIX sh / OHOS toybox compatible (NO awk, NO tr, NO sed -i, NO grep \|)
# NEVER treats PHY negotiation alone as throughput PASS!
# Collects:
#   1. Sta6gBw 6 + dynamic PS wifi.cfg + native CN regdom + OS4 stock txpowerctrl.cfg integrity check
#   2. iw dev wlan0 link & station dump (freq, width=320MHz, RSSI, TX/RX PHY rate, retries, failed)
#   3. iperf3 multi-stream bidirectional TCP + UDP real throughput benchmark
#   4. Hotspot wlan1 / SetCountryCode / WLAN-off wpa_host timeout zero-regression check

set -u

IPERF_SERVER="${1:-}"
DURATION="${2:-15}"
STREAMS="${3:-4}"
OUT_DIR="${4:-/data/local/tmp/w49d_t4_wifi6g_verify}"

mkdir -p "$OUT_DIR" 2>/dev/null || true
REPORT="${OUT_DIR}/wifi6g_verify_report.txt"
: > "$REPORT"

log_w() {
    printf '%s\n' "$1" | tee -a "$REPORT"
}

PASS_CNT=0
FAIL_CNT=0
WARN_CNT=0

check_pass() { PASS_CNT=$((PASS_CNT + 1)); log_w "[PASS] $1"; }
check_fail() { FAIL_CNT=$((FAIL_CNT + 1)); log_w "[FAIL] $1"; }
check_warn() { WARN_CNT=$((WARN_CNT + 1)); log_w "[WARN] $1"; }

VERIFY_SYSROOT="${VERIFY_SYSROOT:-}"
EXPECT_REGDOM="${EXPECT_REGDOM:-CN}"
case "$EXPECT_REGDOM" in
    [A-Z][A-Z]) ;;
    *)
        check_fail "Invalid EXPECT_REGDOM='${EXPECT_REGDOM}' (expected 2-letter uppercase alpha2)"
        EXPECT_REGDOM="CN"
        ;;
esac
log_w "=== Mod06 6GHz 320MHz Throughput & Hotspot Verification (native regdom=${EXPECT_REGDOM}) ==="

# 1. Zero-compromise 6GHz 320MHz & dynamic PS configuration invariant check (BOTH vendor_b wifi.cfg copies)
_wcfg_fw="${VERIFY_SYSROOT}/vendor/firmware/wifi.cfg"
_wcfg_etc="${VERIFY_SYSROOT}/vendor/etc/wifi/wifi.cfg"
for _wcfg in "$_wcfg_fw" "$_wcfg_etc"; do
    if [ ! -r "$_wcfg" ]; then
        check_fail "Missing or unreadable ${_wcfg}!"
        continue
    fi
    if grep -qaE '^Sta6gBw[[:space:]]+6([[:space:]]|$)' "$_wcfg"; then
        check_pass "Sta6gBw 6 (6GHz 320MHz EHT) preserved in ${_wcfg}"
    else
        check_fail "Sta6gBw 6 missing from ${_wcfg}!"
    fi
    if grep -qaE '^(DbdcMode[[:space:]]+1|PowerSave[[:space:]]+0|TWTRequester[[:space:]]+0)([[:space:]]|$)' "$_wcfg"; then
        check_fail "Legacy forced CAM/DBDC keys remain in ${_wcfg}"
    else
        check_pass "Dynamic PS/TWT/on-demand DBDC preserved in ${_wcfg}"
    fi
done
if [ -r "$_wcfg_fw" ] && [ -r "$_wcfg_etc" ]; then
    _sha_fw=$(sha256sum "$_wcfg_fw" 2>/dev/null) || _sha_fw="ERR_FW"
    _sha_etc=$(sha256sum "$_wcfg_etc" 2>/dev/null) || _sha_etc="ERR_ETC"
    _sha_fw="${_sha_fw%% *}"
    _sha_etc="${_sha_etc%% *}"
    if [ -n "$_sha_fw" ] && [ "$_sha_fw" = "$_sha_etc" ] && [ "$_sha_fw" != "ERR_FW" ]; then
        check_pass "Dual wifi.cfg copies synchronized (sha256=${_sha_fw})"
    else
        check_fail "Dual wifi.cfg copies diverged (fw=${_sha_fw} vs etc=${_sha_etc})"
    fi
fi

if [ -r "${VERIFY_SYSROOT}/vendor/firmware/txpowerctrl.cfg" ]; then
    _tx_sha=$(sha256sum "${VERIFY_SYSROOT}/vendor/firmware/txpowerctrl.cfg" 2>/dev/null) || _tx_sha="ERR"
    case "$_tx_sha" in
        c9a8a118*)
            check_pass "OS4 stock txpowerctrl.cfg intact (c9a8a118...)"
            ;;
        *)
            check_fail "txpowerctrl.cfg SHA256 drift detected: ${_tx_sha}"
            ;;
    esac
fi

# 2. Regulatory domain & 6GHz 320MHz link / station dump telemetry
IW_BIN=""
for _iw in /vendor/bin/iw /system/bin/iw /data/local/tmp/iw; do
    if [ -x "$_iw" ]; then
        IW_BIN="$_iw"
        break
    fi
done

if [ -n "$IW_BIN" ]; then
    log_w "--- iw reg get ---"
    "$IW_BIN" reg get 2>&1 | tee -a "$REPORT"
    if "$IW_BIN" reg get 2>/dev/null | grep -qaE "country ${EXPECT_REGDOM}:"; then
        check_pass "Kernel cfg80211 regdom is ${EXPECT_REGDOM}"
    else
        check_fail "Kernel cfg80211 regdom is NOT ${EXPECT_REGDOM}"
    fi

    log_w "--- iw dev wlan0 link ---"
    LINK_OUT="${OUT_DIR}/iw_link.txt"
    "$IW_BIN" dev wlan0 link > "$LINK_OUT" 2>&1 || true
    cat "$LINK_OUT" | tee -a "$REPORT"

    log_w "--- iw dev wlan0 info ---"
    "$IW_BIN" dev wlan0 info 2>&1 | tee -a "$REPORT"

    log_w "--- iw dev wlan0 station dump (before iperf3) ---"
    STA_PRE="${OUT_DIR}/iw_station_pre.txt"
    "$IW_BIN" dev wlan0 station dump > "$STA_PRE" 2>&1 || true
    cat "$STA_PRE" | tee -a "$REPORT"

    if grep -qaE '320MHz|320 MHz' "$LINK_OUT" "$STA_PRE" 2>/dev/null; then
        check_pass "Active 320MHz channel width observed on wlan0"
    else
        check_warn "320MHz not currently negotiated (ensure AP is 6GHz Wi-Fi 7 320MHz)"
    fi
else
    check_fail "iw binary not available for link/station dump telemetry"
fi

# 3. Real multi-stream bidirectional TCP + UDP throughput via iperf3 (NEVER PHY-only PASS!)
IPERF_BIN=""
for _ip in /vendor/bin/iperf3 /system/bin/iperf3 /data/local/tmp/iperf3; do
    if [ -x "$_ip" ]; then
        IPERF_BIN="$_ip"
        break
    fi
done

if [ -z "$IPERF_SERVER" ]; then
    check_fail "Usage: $0 <iperf3_server_ip> [duration_s=15] [streams=4] (real iperf3 throughput required; PHY alone is NOT PASS)"
elif [ -z "$IPERF_BIN" ]; then
    check_fail "iperf3 binary not found; push ARM64 iperf3 to /data/local/tmp/iperf3"
else
    log_w "--- iperf3 TCP Upload (${STREAMS} streams, ${DURATION}s) ---"
    "$IPERF_BIN" -c "$IPERF_SERVER" -P "$STREAMS" -t "$DURATION" -J > "${OUT_DIR}/iperf3_tcp_ul.json" 2>&1 \
        && check_pass "iperf3 TCP UL completed (${OUT_DIR}/iperf3_tcp_ul.json)" \
        || check_fail "iperf3 TCP UL failed"

    log_w "--- iperf3 TCP Download Reverse (${STREAMS} streams, ${DURATION}s) ---"
    "$IPERF_BIN" -c "$IPERF_SERVER" -P "$STREAMS" -t "$DURATION" -R -J > "${OUT_DIR}/iperf3_tcp_dl.json" 2>&1 \
        && check_pass "iperf3 TCP DL completed (${OUT_DIR}/iperf3_tcp_dl.json)" \
        || check_fail "iperf3 TCP DL failed"

    log_w "--- iperf3 TCP Bidirectional (${STREAMS} streams, ${DURATION}s) ---"
    "$IPERF_BIN" -c "$IPERF_SERVER" -P "$STREAMS" -t "$DURATION" --bidir -J > "${OUT_DIR}/iperf3_tcp_bidir.json" 2>&1 \
        && check_pass "iperf3 TCP bidir completed (${OUT_DIR}/iperf3_tcp_bidir.json)" \
        || check_fail "iperf3 TCP bidir failed"

    log_w "--- iperf3 UDP 1Gbps Target (${STREAMS} streams, ${DURATION}s) ---"
    "$IPERF_BIN" -c "$IPERF_SERVER" -u -b 250M -P "$STREAMS" -t "$DURATION" -J > "${OUT_DIR}/iperf3_udp.json" 2>&1 \
        && check_pass "iperf3 UDP completed (${OUT_DIR}/iperf3_udp.json)" \
        || check_fail "iperf3 UDP failed"

    if [ -n "$IW_BIN" ]; then
        log_w "--- iw dev wlan0 station dump (after iperf3: retries/failed/signal/PHY) ---"
        "$IW_BIN" dev wlan0 station dump > "${OUT_DIR}/iw_station_post.txt" 2>&1 || true
        cat "${OUT_DIR}/iw_station_post.txt" | tee -a "$REPORT"
    fi
fi

# 4. Hotspot SetCountryCode & WLAN-off wpa_host timeout regression check in hilog
if command -v hilog >/dev/null 2>&1; then
    HL_WIFI="${OUT_DIR}/hilog_wifi_audit.txt"
    hilog -x > "$HL_WIFI" 2>/dev/null || true
    _cc_err=$(grep -cE 'SetCountryCode_ failed, error code is -1|set countryCode=.*failed' "$HL_WIFI" 2>/dev/null) || true
    _160_err=$(grep -cE 'CheckHostspot160MCountryCode Error countryCode [A-Z]{2}' "$HL_WIFI" 2>/dev/null) || true
    _wpa_tmo=$(grep -cE 'wait host\(wpa_host.*attach timeout' "$HL_WIFI" 2>/dev/null) || true
    _cc_err="${_cc_err:-0}"
    _160_err="${_160_err:-0}"
    _wpa_tmo="${_wpa_tmo:-0}"
    log_w "hilog_wifi_audit: set_cc_fail=${_cc_err} hs160m_cc_err=${_160_err} wpa_attach_tmo=${_wpa_tmo}"
    if [ "$_cc_err" -eq 0 ] && [ "$_160_err" -eq 0 ] && [ "$_wpa_tmo" -eq 0 ]; then
        check_pass "Zero SetCountryCode(-1), zero 160M countryCode error, zero wpa_host attach timeout"
    else
        check_fail "WiFi regression hits in hilog (cc=${_cc_err} hs160=${_160_err} wpa_tmo=${_wpa_tmo})"
    fi
fi

log_w "=== SUMMARY: PASS=${PASS_CNT} FAIL=${FAIL_CNT} WARN=${WARN_CNT} ==="
[ "$FAIL_CNT" -eq 0 ]
