#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# test_verify_w4_field_acceptance.sh - Offline positive & negative control tests for
# verify_w4_field_acceptance.sh using a mock hdc binary (zero real device touch).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET="${SCRIPT_DIR}/verify_w4_field_acceptance.sh"
BASE_TMP="${DIJUN_TEST_TMP:-$HOME/.cache/paeonia-tmp}"
mkdir -p "$BASE_TMP"
WORK="$(mktemp -d -p "$BASE_TMP" w4_mock_hdc_XXXXXX)"
PASS=0
FAIL=0

cleanup() {
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORK"
}
trap cleanup EXIT

MOCK_HDC="${WORK}/mock_hdc"
cat > "$MOCK_HDC" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
MODE="${MOCK_HDC_MODE:-ok}"
if [ "${1:-}" = "list" ] && [ "${2:-}" = "targets" ]; then
    case "$MODE" in
        empty_target) printf '[Empty]\r\n' ;;
        blank_target) printf '' ;;
        *) printf 'MOCK_DIJUN_001\r\n' ;;
    esac
    exit 0
fi
if [ "${1:-}" = "shell" ]; then
    cmd="${2:-}"
    case "$cmd" in
        *"bm dump -n com.dijun.location"*)
            if [ "$MODE" = "bm_empty" ]; then
                printf '\r\n__W4_RC__=0\r\n'
            elif [ "$MODE" = "bad_ver" ]; then
                printf '  "versionCode": 1000002,\r\n__W4_RC__=0\r\n'
            elif [ "$MODE" = "bad_ver_sub" ]; then
                printf '  "versionCode": 10000030,\r\n__W4_RC__=0\r\n'
            else
                printf '  "versionCode": 1000003,\r\n__W4_RC__=0\r\n'
            fi
            ;;
        *"gnss_bridge.status"*)
            case "$MODE" in
                remote_fail)
                    printf 'cat: not found\r\n__W4_RC__=1\r\n' ;;
                no_agps)
                    printf 'sv_tracked_cnt=18 meas_sv_max=14 l5_tracked_cnt=6 hw_fix_ok=0 nlp_fix_ok=1 agps_ref_injected=0 baro_alt_age_s=5\r\n__W4_RC__=0\r\n' ;;
                stale_baro)
                    printf 'sv_tracked_cnt=18 meas_sv_max=14 l5_tracked_cnt=6 hw_fix_ok=0 nlp_fix_ok=1 agps_ref_injected=1 baro_alt_age_s=999\r\n__W4_RC__=0\r\n' ;;
                neg_baro)
                    printf 'sv_tracked_cnt=18 meas_sv_max=14 l5_tracked_cnt=6 hw_fix_ok=0 nlp_fix_ok=1 agps_ref_injected=1 baro_alt_age_s=-1\r\n__W4_RC__=0\r\n' ;;
                no_fix)
                    printf 'sv_tracked_cnt=18 meas_sv_max=14 l5_tracked_cnt=6 hw_fix_ok=0 nlp_fix_ok=0 agps_ref_injected=1 baro_alt_age_s=5\r\n__W4_RC__=0\r\n' ;;
                *)
                    printf 'sv_tracked_cnt=18 meas_sv_max=14 l5_tracked_cnt=6 hw_fix_ok=1 nlp_fix_ok=1 agps_ref_injected=1 baro_alt_age_s=5\r\n__W4_RC__=0\r\n' ;;
            esac
            ;;
        *"location_engine.status"*)
            if [ "$MODE" = "key_leak" ]; then
                printf 'multi_src_fused=1 amap_web_key=LEAK\r\n__W4_RC__=0\r\n'
            else
                printf 'multi_src_fused=2 req_ok=5 last_err_stage=ok\r\n__W4_RC__=0\r\n'
            fi
            ;;
        *"hilog -x"*)
            case "$MODE" in
                hilog_empty) printf '\r\n__W4_RC__=0\r\n' ;;
                hilog_avc)   printf 'E selinux: avc: denied { read } comm="dijun_location_engine"\r\n__W4_RC__=0\r\n' ;;
                ipc_fail)    printf 'E loc: loc_ipc_fail stage=read_hdr rc=-110\r\n__W4_RC__=0\r\n' ;;
                *)           printf 'I gnss: normal tick ok\r\n__W4_RC__=0\r\n' ;;
            esac
            ;;
        *"dmesg"*)
            case "$MODE" in
                dmesg_empty) printf '\r\n__W4_RC__=0\r\n' ;;
                dmesg_avc)   printf '[10.0] audit: avc: denied { connectto } scontext=gnss_bridge\r\n__W4_RC__=0\r\n' ;;
                *)           printf '[10.0] xring gnss online\r\n__W4_RC__=0\r\n' ;;
            esac
            ;;
        *)
            printf 'unexpected cmd: %s\r\n__W4_RC__=99\r\n' "$cmd"
            ;;
    esac
    exit 0
fi
exit 2
EOF
chmod +x "$MOCK_HDC"

expect_rc() {
    local label="$1"
    local mode="$2"
    local scen="$3"
    local want="$4"
    local must_match="$5"
    local out rc=0
    out="$(env HDC_BIN="$MOCK_HDC" MOCK_HDC_MODE="$mode" SAMPLE_SECS=1 bash "$TARGET" "$scen" 2>&1)" || rc=$?
    if [ "$want" = "0" ] && [ "$rc" -ne 0 ]; then
        printf '[MOCK_HDC_FAIL] %s: expected rc=0 got rc=%d out=%s\n' "$label" "$rc" "$out" >&2
        FAIL=$((FAIL + 1))
        return
    fi
    if [ "$want" = "nz" ] && [ "$rc" -eq 0 ]; then
        printf '[MOCK_HDC_FAIL] %s: expected non-zero rc got rc=0 out=%s\n' "$label" "$out" >&2
        FAIL=$((FAIL + 1))
        return
    fi
    if [ -n "$must_match" ] && ! printf '%s\n' "$out" | grep -qE "$must_match"; then
        printf '[MOCK_HDC_FAIL] %s: output missing /%s/ out=%s\n' "$label" "$must_match" "$out" >&2
        FAIL=$((FAIL + 1))
        return
    fi
    PASS=$((PASS + 1))
}

expect_rc "positive_indoor_crlf" "ok"           "indoor"  "0"  "W4_FIELD_ACCEPTANCE_DONE scenario=indoor"
expect_rc "positive_opensky_crlf" "ok"          "opensky" "0"  "W4_FIELD_ACCEPTANCE_DONE scenario=opensky"
expect_rc "neg_empty_target"      "empty_target" "indoor" "nz" "target list empty"
expect_rc "neg_blank_target"      "blank_target" "indoor" "nz" "no hdc target online"
expect_rc "neg_bm_empty"          "bm_empty"     "indoor" "nz" "empty payload"
expect_rc "neg_bad_version"       "bad_ver"      "indoor" "nz" "versionCode != 1000003"
expect_rc "neg_bad_version_sub"   "bad_ver_sub"  "indoor" "nz" "versionCode != 1000003"
expect_rc "neg_remote_fail"       "remote_fail"  "indoor" "nz" "remote command failed"
expect_rc "neg_key_leak"          "key_leak"     "indoor" "nz" "leaked key field"
expect_rc "neg_hilog_empty"       "hilog_empty"  "indoor" "nz" "empty payload"
expect_rc "neg_dmesg_empty"       "dmesg_empty"  "indoor" "nz" "empty payload"
expect_rc "neg_hilog_avc"         "hilog_avc"    "indoor" "nz" "avc: denied in hilog"
expect_rc "neg_dmesg_avc"         "dmesg_avc"    "indoor" "nz" "avc: denied in dmesg"
expect_rc "neg_ipc_fail_110"      "ipc_fail"     "indoor" "nz" "loc_ipc_fail count=1"
expect_rc "neg_indoor_no_agps"    "no_agps"      "indoor" "nz" "agps_ref_injected=0 < 1"
expect_rc "neg_indoor_stale_baro" "stale_baro"   "indoor" "nz" "stale or missing baro_alt_age_s"
expect_rc "neg_indoor_neg_baro"   "neg_baro"     "indoor" "nz" "stale or missing baro_alt_age_s"
expect_rc "neg_indoor_no_fix"     "no_fix"       "indoor" "nz" "neither hw_fix_ok nor nlp_fix_ok"

# Also assert zero remote tr/awk/bash dependency inside verify_w4_field_acceptance.sh hdc_run_checked payloads
if grep -E "hdc_run_checked '.*\b(tr|awk|bash)\b" "$TARGET" >/dev/null; then
    printf '[MOCK_HDC_FAIL] remote command uses tr/awk/bash\n' >&2
    FAIL=$((FAIL + 1))
else
    PASS=$((PASS + 1))
fi

printf 'TEST_VERIFY_W4_FIELD_ACCEPTANCE pass=%d fail=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
