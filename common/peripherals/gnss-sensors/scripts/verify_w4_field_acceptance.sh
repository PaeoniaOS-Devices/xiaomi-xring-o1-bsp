#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# verify_w4_field_acceptance.sh - Read-only 3-scenario GNSS/NLP field acceptance harness.
# Privacy: zero raw coordinates, BSSIDs, or API keys are written to logs or stdout.
# Remote commands executed on dijun only use POSIX sh / toybox builtins (no tr/awk/bash).
set -euo pipefail

SCENARIO="${1:-all}"
REF_LAT="${REF_LAT:-}"
REF_LON="${REF_LON:-}"
SAMPLE_SECS="${SAMPLE_SECS:-120}"
FRESH_MAX_S="${FRESH_MAX_S:-180}"
HDC_BIN="${HDC_BIN:-hdc}"

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
pass() { printf '[PASS] %s\n' "$*"; }

# Runs a remote command via hdc shell, strips CR strictly on host, verifies sentinel rc==0,
# and rejects empty payload when require_nonempty=1.
hdc_run_checked() {
    local cmd="$1"
    local require_nonempty="${2:-1}"
    local sentinel="__W4_RC__"
    local raw clean rc_line payload
    raw="$("$HDC_BIN" shell "$cmd; printf '\n%s=%d\n' '$sentinel' \$?")" || fail "hdc shell failed: $cmd"
    clean="${raw//$'\r'/}"
    [ -n "$clean" ] || fail "hdc shell returned empty output: $cmd"
    rc_line="$(printf '%s\n' "$clean" | sed -nE "s/^${sentinel}=([0-9]+)\$/\1/p" | tail -n1)"
    [ -n "$rc_line" ] || fail "missing remote sentinel for: $cmd"
    [ "$rc_line" = "0" ] || fail "remote command failed (rc=${rc_line}): $cmd"
    payload="$(printf '%s\n' "$clean" | sed "/^${sentinel}=/d")"
    if [ "$require_nonempty" -eq 1 ]; then
        printf '%s' "$payload" | grep -q '[^[:space:]]' || fail "remote command returned empty payload: $cmd"
    fi
    printf '%s\n' "$payload"
}

check_no_avc() {
    local src_label="$1"
    local cmd="$2"
    local log_txt
    log_txt="$(hdc_run_checked "$cmd" 1)"
    local match_rc=0
    local avc_hits=""
    avc_hits="$(printf '%s\n' "$log_txt" | grep -aE 'avc:[[:space:]]*denied.*(location_host|dijun_location|gnss_bridge)')" || match_rc=$?
    if [ "$match_rc" -eq 0 ] && [ -n "$avc_hits" ]; then
        fail "detected avc: denied in ${src_label}"
    elif [ "$match_rc" -ge 2 ]; then
        fail "grep error while checking avc in ${src_label} (rc=${match_rc})"
    fi
    pass "prereq: zero avc: denied in ${src_label}"
}

extract_kv_int() {
    local text="$1"
    local key="$2"
    printf '%s\n' "$text" | sed -nE "s/.*(^|[[:space:]])${key}=(-?[0-9]+).*/\2/p" | head -n1
}

check_prereqs() {
    command -v "$HDC_BIN" >/dev/null 2>&1 || fail "hdc binary not found"
    local raw_targets targets
    raw_targets="$("$HDC_BIN" list targets)" || fail "hdc list targets failed"
    targets="${raw_targets//$'\r'/}"
    [ -n "$targets" ] || fail "no hdc target online"
    printf '%s\n' "$targets" | grep -qvaE '^[[:space:]]*$|^[[:space:]]*\[Empty\][[:space:]]*$' || fail "hdc target list empty"

    local bm_out
    bm_out="$(hdc_run_checked 'bm dump -n com.dijun.location | grep -aE "versionCode"' 1)"
    printf '%s\n' "$bm_out" | grep -aE 'versionCode[^0-9]+1000003([^0-9]|$)' >/dev/null || fail "com.dijun.location versionCode != 1000003"
    pass "prereq: com.dijun.location versionCode == 1000003"

    local gnss_st
    gnss_st="$(hdc_run_checked 'test -r /data/vendor/dijun/gnss_bridge.status && cat /data/vendor/dijun/gnss_bridge.status' 1)"
    printf '%s\n' "$gnss_st" | grep -aE 'sv_tracked_cnt=[0-9]+' >/dev/null || fail "gnss_bridge.status missing sv_tracked_cnt"
    printf '%s\n' "$gnss_st" | grep -aE 'l5_tracked_cnt=[0-9]+' >/dev/null || fail "gnss_bridge.status missing l5_tracked_cnt"
    printf '%s\n' "$gnss_st" | grep -aE 'meas_sv_max=[0-9]+' >/dev/null || fail "gnss_bridge.status missing meas_sv_max"
    printf '%s\n' "$gnss_st" | grep -aE 'agps_ref_injected=[0-9]+' >/dev/null || fail "gnss_bridge.status missing agps_ref_injected"
    printf '%s\n' "$gnss_st" | grep -aE 'baro_alt_age_s=-?[0-9]+' >/dev/null || fail "gnss_bridge.status missing baro_alt_age_s"
    pass "prereq: gnss_bridge.status schema verified"

    local loc_st
    loc_st="$(hdc_run_checked 'test -r /data/vendor/dijun/location_engine.status && cat /data/vendor/dijun/location_engine.status' 1)"
    if printf '%s\n' "$loc_st" | grep -aE '(amap_web_key|tencent_web_key|baidu_web_ak|xm_sign_key)=' >/dev/null; then
        fail "location_engine.status leaked key field name"
    fi
    printf '%s\n' "$loc_st" | grep -aE 'multi_src_fused=[0-9]+' >/dev/null || fail "location_engine.status missing multi_src_fused"
    pass "prereq: location_engine.status redacted & W4 fields present"

    check_no_avc "hilog" "hilog -x"
    check_no_avc "dmesg" "dmesg"
}

run_scenario() {
    local name="$1"
    local dur="$2"
    local min_sv_tracked="$3"
    local min_meas="$4"
    local min_l5="$5"
    local need_hw="$6"
    local need_agps_ref="$7"
    local need_fresh="$8"

    printf '[INFO] scenario=%s duration=%ss (redacted telemetry only)\n' "$name" "$dur"
    local i=0
    local max_tracked=0 max_meas=0 max_l5=0 hw_ok=0 nlp_ok=0 agps_inj=0 min_baro_age=999999 saw_fresh=0
    while [ "$i" -lt "$dur" ]; do
        local gs
        gs="$(hdc_run_checked 'cat /data/vendor/dijun/gnss_bridge.status' 1)"
        local tv mv lv hv nv av bv
        tv="$(extract_kv_int "$gs" "sv_tracked_cnt")"
        mv="$(extract_kv_int "$gs" "meas_sv_max")"
        lv="$(extract_kv_int "$gs" "l5_tracked_cnt")"
        hv="$(extract_kv_int "$gs" "hw_fix_ok")"
        nv="$(extract_kv_int "$gs" "nlp_fix_ok")"
        av="$(extract_kv_int "$gs" "agps_ref_injected")"
        bv="$(extract_kv_int "$gs" "baro_alt_age_s")"

        [ -n "$tv" ] && [ -n "$mv" ] && [ -n "$lv" ] && [ -n "$hv" ] && [ -n "$av" ] && [ -n "$bv" ] || \
            fail "$name: incomplete telemetry fields in gnss_bridge.status"

        [ "$tv" -gt "$max_tracked" ] && max_tracked="$tv"
        [ "$mv" -gt "$max_meas" ] && max_meas="$mv"
        [ "$lv" -gt "$max_l5" ] && max_l5="$lv"
        [ "$hv" -eq 1 ] && hw_ok=1
        [ "${nv:-0}" -eq 1 ] && nlp_ok=1
        [ "$av" -gt "$agps_inj" ] && agps_inj="$av"
        if [ "$bv" -ge 0 ] && [ "$bv" -lt "$min_baro_age" ]; then
            min_baro_age="$bv"
        fi
        if [ "$bv" -ge 0 ] && [ "$bv" -le "$FRESH_MAX_S" ]; then
            saw_fresh=1
        fi
        i=$((i + 1))
        sleep 1
    done

    local hilog_txt ipc_fail=0 match_rc=0
    hilog_txt="$(hdc_run_checked 'hilog -x' 1)"
    ipc_fail="$(printf '%s\n' "$hilog_txt" | grep -caE 'loc_ipc_fail|stage=read_hdr rc=-110')" || match_rc=$?
    if [ "$match_rc" -ge 2 ]; then
        fail "$name: grep error checking loc_ipc_fail (rc=${match_rc})"
    fi
    case "$ipc_fail" in
        ''|*[!0-9]*) fail "$name: non-numeric ipc_fail count=${ipc_fail}" ;;
    esac
    [ "$ipc_fail" -eq 0 ] || fail "$name: loc_ipc_fail count=${ipc_fail}"

    if [ "$need_agps_ref" -eq 1 ] && [ "$agps_inj" -lt 1 ]; then
        fail "$name: agps_ref_injected=${agps_inj} < 1"
    fi
    if [ "$need_fresh" -eq 1 ]; then
        [ "$saw_fresh" -eq 1 ] || fail "$name: stale or missing baro_alt_age_s (min_valid=${min_baro_age}, limit=${FRESH_MAX_S})"
        [ "$hw_ok" -eq 1 ] || [ "$nlp_ok" -eq 1 ] || fail "$name: neither hw_fix_ok nor nlp_fix_ok became 1"
    fi
    if [ "$need_hw" -eq 1 ] && [ "$hw_ok" -ne 1 ]; then
        fail "$name: hw_fix_ok remained 0"
    fi
    [ "$max_tracked" -ge "$min_sv_tracked" ] || fail "$name: sv_tracked_cnt=${max_tracked} < ${min_sv_tracked}"
    [ "$max_meas" -ge "$min_meas" ] || fail "$name: meas_sv_max=${max_meas} < ${min_meas}"
    [ "$max_l5" -ge "$min_l5" ] || fail "$name: l5_tracked_cnt=${max_l5} < ${min_l5}"

    if [ -n "$REF_LAT" ] && [ -n "$REF_LON" ]; then
        printf '[INFO] %s: REF anchor provided (compute CEP50/CEP95 locally in memory without logging raw coords)\n' "$name"
    fi
    pass "scenario=${name} hw_ok=${hw_ok} nlp_ok=${nlp_ok} agps_inj=${agps_inj} min_baro_age=${min_baro_age} max_tracked=${max_tracked} max_meas=${max_meas} max_l5=${max_l5} ipc_fail=0"
}

check_prereqs
case "$SCENARIO" in
    indoor)  run_scenario "A_indoor_window" "$SAMPLE_SECS" 0 0 0 0 1 1 ;;
    canyon)  run_scenario "B_urban_canyon"  "$((SAMPLE_SECS < 180 ? 180 : SAMPLE_SECS))" 6 6 2 1 1 1 ;;
    opensky) run_scenario "C_open_sky"      "$SAMPLE_SECS" 16 12 4 1 1 1 ;;
    all)
        run_scenario "A_indoor_window" "$SAMPLE_SECS" 0 0 0 0 1 1
        run_scenario "B_urban_canyon"  180 6 6 2 1 1 1
        run_scenario "C_open_sky"      "$SAMPLE_SECS" 16 12 4 1 1 1
        ;;
    *) fail "usage: $0 {indoor|canyon|opensky|all}" ;;
esac
printf '[PASS] W4_FIELD_ACCEPTANCE_DONE scenario=%s\n' "$SCENARIO"
