#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# run_dijun_12topics_bughunt.sh - POSIX / Toybox / MIRBSD KSH R59 compliant
# 12-topic automated health inspector, chaos bug-hunt runner, and OLED guard
# for dijun (XRING O1 / HarmonyOS NEXT 7.0).
#
# Strict Compliance Redlines:
#   - ZERO awk, ZERO tr, ZERO sed, ZERO grep escaped-pipe alternation,
#     ZERO bashisms ([[, local), ZERO recursive-remove, ZERO device host CLIs.
#   - STRICTLY FORBIDS invoking hidumper under ACM/serial consoles.
#   - Mandatory EXIT/INT/TERM trap unconditionally enforces BRI=0 / ACTUAL=0 / AOD=OFF.
#   - Supports DRY_RUN=1 / FORCE_DRY_RUN=1 / --dry-run for 100% offline poisoned-PATH rehearsal.

set -eu

MODE="full"
CHAOS_ROUND=0
DRY_RUN="${DRY_RUN:-0}"
if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi
SYS_ROOT="${DIJUN_SYS_ROOT:-/}"
BENCH_BIN="/vendor/bin/dijun_full_verify_and_bench"
OUT_DIR="/data/local/tmp/dijun_12topics_bughunt"
DMESG_FILE=""
HILOG_FILE=""
BASELINE_LOG=""
SELFTEST_DIR=""
KEEP_OLED_GUARD=1

# MIRBSD KSH R59 safe character constants (avoid raw parens in double-quoted expansion)
_LP='('
_RP=')'
_TAB="$(printf '\t')"
_CR="$(printf '\r')"
_NL='
'

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
TOPIC_SUMMARY=""
GUARD_VERIFIED=0

usage() {
    cat <<'EOF'
Usage: sh run_dijun_12topics_bughunt.sh [MODE] [OPTIONS]

Modes:
  --full                     Run full 12-topic verification, crash/FD/PSS/wakeup audit & bench
  --chaos-round <N>          Run Stage 5 chaos & boundary bug-hunt Round N with T0->T1 delta
  --dry-run                  Offline end-to-end rehearsal (no writes to real sysfs/device)
  --self-test <mock_dir>     Run self-contained synthetic 12-topic + fault-injection self-test

Options:
  --sys-root <dir>           Synthetic root prefix for offline audits (default: /)
  --bench-bin <path>         Path to dijun_full_verify_and_bench binary
  --out-dir <dir>            Directory for JSON/log evidence output
  --dmesg-file <path>        Optional captured dmesg file for offline AVC/oops scanning
  --hilog-file <path>        Optional captured hilog file for offline error scanning
  --baseline-log <path>      Optional T0 baseline dmesg for incremental AVC delta
  -h, --help                 Show this help
EOF
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

rpath() {
    if [ "$SYS_ROOT" = "/" ]; then
        RP_OUT="$1"
    else
        RP_OUT="${SYS_ROOT}$1"
    fi
}

read_first_line() {
    RFL_OUT="${2:-}"
    if [ -r "$1" ]; then
        # Bug-Hunt #13: Use buffered cat so procfs/sysctl (e.g. /proc/sys/walt/task_pp_temp)
        # never truncates at byte 1 under unbuffered mksh/toybox `read <`.
        _rfl_all="$(cat "$1" 2>/dev/null || true)"
        if [ -n "$_rfl_all" ]; then
            _rfl_line="${_rfl_all%%$_NL*}"
            RFL_OUT="${_rfl_line%$_CR}"
        fi
    fi
}

trim_ws() {
    _tw="$1"
    _tw="${_tw#"${_tw%%[! $_TAB]*}"}"
    _tw="${_tw%"${_tw##*[! $_TAB]}"}"
    TW_OUT="$_tw"
}

record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s: %s\n' "$1" "$2"
}

record_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s: %s\n' "$1" "$2"
}

record_warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '[WARN] %s: %s\n' "$1" "$2"
}

# Mandatory OLED Safety Guard: unconditionally force BRI=0 / ACTUAL=0 / AOD=OFF on every exit
enforce_oled_bri0_aod_off() {
    if [ "$KEEP_OLED_GUARD" -ne 1 ]; then
        return 0
    fi
    if [ "$DRY_RUN" = "1" ] || [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        GUARD_VERIFIED=1
        printf '[OLED_GUARD] DRY_RUN BRI=0 ACTUAL=0 AOD=OFF ACM_HIDUMPER_GUARD=ENFORCED\n'
        return 0
    fi

    _bri_val="0"
    _act_val="0"
    _aod_val="0"

    if [ "$SYS_ROOT" = "/" ]; then
        for _bf in /sys/class/backlight/*/brightness /sys/class/leds/lcd-backlight/brightness; do
            if [ -w "$_bf" ]; then
                printf '0\n' > "$_bf" 2>/dev/null || true
            fi
        done
        for _af in /sys/class/backlight/*/actual_brightness; do
            if [ -r "$_af" ]; then
                read_first_line "$_af" "0"
                trim_ws "$RFL_OUT"
                _act_val="$TW_OUT"
            fi
        done
        for _bl in /sys/class/backlight/*/brightness; do
            if [ -r "$_bl" ]; then
                read_first_line "$_bl" "0"
                trim_ws "$RFL_OUT"
                _bri_val="$TW_OUT"
            fi
        done
    else
        rpath "/sys/class/backlight/panel0-backlight/brightness"
        if [ -w "$RP_OUT" ]; then
            printf '0\n' > "$RP_OUT" 2>/dev/null || true
        fi
        read_first_line "$RP_OUT" "0"
        trim_ws "$RFL_OUT"
        _bri_val="$TW_OUT"

        rpath "/sys/class/backlight/panel0-backlight/actual_brightness"
        if [ -w "$RP_OUT" ]; then
            printf '0\n' > "$RP_OUT" 2>/dev/null || true
        fi
        read_first_line "$RP_OUT" "0"
        trim_ws "$RFL_OUT"
        _act_val="$TW_OUT"
    fi

    rpath "/sys/class/mi_display/disp-DSI-0/doze_brightness"
    if [ -w "$RP_OUT" ]; then
        printf '0\n' > "$RP_OUT" 2>/dev/null || true
    fi
    read_first_line "$RP_OUT" "0"
    trim_ws "$RFL_OUT"
    _aod_val="$TW_OUT"

    rpath "/data/vendor/dijun/aod.conf"
    if [ -w "$RP_OUT" ]; then
        printf 'enabled=0\n' > "$RP_OUT" 2>/dev/null || true
    fi

    GUARD_VERIFIED=1
    printf '[OLED_GUARD] BRI=%s ACTUAL=%s AOD=%s ACM_HIDUMPER_GUARD=ENFORCED\n' \
        "$_bri_val" "$_act_val" "$([ "$_aod_val" = "0" ] && printf 'OFF' || printf '%s' "$_aod_val")"
    return 0
}

on_exit_guard() {
    _rc="$?"
    enforce_oled_bri0_aod_off
    exit "$_rc"
}

on_int_guard() {
    enforce_oled_bri0_aod_off
    trap - EXIT INT TERM
    exit 130
}

on_term_guard() {
    enforce_oled_bri0_aod_off
    trap - EXIT INT TERM
    exit 143
}

trap on_exit_guard EXIT
trap on_int_guard INT
trap on_term_guard TERM

# ---------- Pure POSIX / Toybox Parsing Helpers ----------

is_real_avc_line() {
    _ln="$1"
    case "$_ln" in
        *"avc:"*"granted"*) return 1 ;;
    esac
    case "$_ln" in
        *"audit${_LP}"*"${_RP}: avc:"*"denied"*"{"*"}"*" for "*"scontext=u:"*"tcontext=u:"*"tclass="*)
            return 0
            ;;
    esac
    return 1
}

scan_dmesg_avc_and_errors() {
    _src="$1"
    _base="$2"
    AVC_REAL=0
    AVC_NEW=0
    DMESG_OOPS=0
    DMESG_HUNG=0
    DMESG_OOM=0
    DMESG_BINDER_ERR=0
    DMESG_AFBC_071=0
    DMESG_THERMAL_SPIKE=0
    _seen=" "

    if [ -n "$_base" ] && [ -r "$_base" ]; then
        while IFS= read -r _bl || [ -n "${_bl:-}" ]; do
            _bl="${_bl%$_CR}"
            if is_real_avc_line "$_bl"; then
                _tok="${_bl#*audit${_LP}}"
                _tok="${_tok%%${_RP}*}"
                _seen="${_seen}${_tok} "
            fi
        done < "$_base"
    fi

    if [ -z "$_src" ] || [ ! -r "$_src" ]; then
        return 0
    fi

    while IFS= read -r _dl || [ -n "${_dl:-}" ]; do
        _dl="${_dl%$_CR}"
        if is_real_avc_line "$_dl"; then
            AVC_REAL=$((AVC_REAL + 1))
            _tok="${_dl#*audit${_LP}}"
            _tok="${_tok%%${_RP}*}"
            if [ -n "$_base" ]; then
                case "$_seen" in
                    *" ${_tok} "*) ;;
                    *) AVC_NEW=$((AVC_NEW + 1)) ;;
                esac
            else
                AVC_NEW=$((AVC_NEW + 1))
            fi
        fi
        case "$_dl" in
            *"Unable to handle kernel"*|*"Internal error: Oops"*|*"BUG: KASAN"*|*"Call trace:"*)
                DMESG_OOPS=$((DMESG_OOPS + 1)) ;;
        esac
        case "$_dl" in
            *"blocked for more than"*|*"INFO: task"*"hung"*)
                DMESG_HUNG=$((DMESG_HUNG + 1)) ;;
        esac
        case "$_dl" in
            *"Out of memory: Killed"*|*"oom-kill:"*)
                DMESG_OOM=$((DMESG_OOM + 1)) ;;
        esac
        case "$_dl" in
            *"binder:"*"failed"*|*"binder_alloc:"*"failed"*)
                DMESG_BINDER_ERR=$((DMESG_BINDER_ERR + 1)) ;;
        esac
        case "$_dl" in
            *"AFBC 0x71"*|*"0x800000000000071"*)
                DMESG_AFBC_071=$((DMESG_AFBC_071 + 1)) ;;
        esac
        case "$_dl" in
            *"thermal_zone"*"critical"*|*"THERM_EMERG"*)
                DMESG_THERMAL_SPIKE=$((DMESG_THERMAL_SPIKE + 1)) ;;
        esac
    done < "$_src"
}

count_pattern_files() {
    _dir="$1"
    _prefix="$2"
    CPF_OUT=0
    if [ ! -d "$_dir" ]; then
        return 0
    fi
    for _f in "$_dir"/"$_prefix"*; do
        if [ -e "$_f" ]; then
            CPF_OUT=$((CPF_OUT + 1))
        fi
    done
}

snapshot_crash_counts() {
    rpath "/data/log/faultlog/faultlogger"
    _fl="$RP_OUT"
    count_pattern_files "$_fl" "cppcrash-"
    SNAP_CPP="$CPF_OUT"
    count_pattern_files "$_fl" "jscrash-"
    SNAP_JS="$CPF_OUT"
    count_pattern_files "$_fl" "appfreeze-"
    SNAP_FREEZE="$CPF_OUT"
    rpath "/sys/fs/pstore"
    _ps="$RP_OUT"
    count_pattern_files "$_ps" "dmesg-ramoops"
    _p1="$CPF_OUT"
    count_pattern_files "$_ps" "console-ramoops"
    _p2="$CPF_OUT"
    SNAP_PSTORE=$((_p1 + _p2))
}

check_module_in_proc() {
    _want="$1"
    rpath "/proc/modules"
    if [ -r "$RP_OUT" ]; then
        while IFS= read -r _ml || [ -n "${_ml:-}" ]; do
            _mn="${_ml%% *}"
            if [ "$_mn" = "$_want" ]; then
                return 0
            fi
        done < "$RP_OUT"
    fi
    rpath "/sys/module/${_want}"
    if [ -e "$RP_OUT" ]; then
        return 0
    fi
    return 1
}

find_proc_pid() {
    _target="$1"
    FPP_PID=""
    rpath "/proc"
    _pdir="$RP_OUT"
    if [ ! -d "$_pdir" ]; then
        return 1
    fi
    for _pe in "$_pdir"/[0-9]*; do
        [ -d "$_pe" ] || continue
        _pnum="${_pe##*/}"
        is_uint "$_pnum" || continue
        if [ -r "$_pe/comm" ]; then
            read_first_line "$_pe/comm" ""
            if [ "$RFL_OUT" = "$_target" ]; then
                FPP_PID="$_pnum"
                return 0
            fi
        fi
    done
    return 1
}

sample_proc_fd_pss() {
    _pid="$1"
    SP_FDS=0
    SP_PSS_KB=0
    rpath "/proc/${_pid}/fd"
    if [ -d "$RP_OUT" ]; then
        for _fde in "$RP_OUT"/*; do
            if [ -e "$_fde" ] || [ -L "$_fde" ]; then
                SP_FDS=$((SP_FDS + 1))
            fi
        done
    fi
    rpath "/proc/${_pid}/smaps_rollup"
    if [ -r "$RP_OUT" ]; then
        while IFS= read -r _sl || [ -n "${_sl:-}" ]; do
            case "$_sl" in
                Pss:*)
                    _val="${_sl#Pss:}"
                    trim_ws "$_val"
                    _val="${TW_OUT%% *}"
                    if is_uint "$_val"; then
                        SP_PSS_KB="$_val"
                    fi
                    break
                    ;;
            esac
        done < "$RP_OUT"
    else
        rpath "/proc/${_pid}/status"
        if [ -r "$RP_OUT" ]; then
            while IFS= read -r _sl || [ -n "${_sl:-}" ]; do
                case "$_sl" in
                    VmRSS:*)
                        _val="${_sl#VmRSS:}"
                        trim_ws "$_val"
                        _val="${TW_OUT%% *}"
                        if is_uint "$_val"; then
                            SP_PSS_KB="$_val"
                        fi
                        break
                        ;;
                esac
            done < "$RP_OUT"
        fi
    fi
}

# Single-pass O(N) wakeup_sources audit (zero per-line subshell fork storms)
audit_wakeup_sources_once() {
    _ws_path=""
    for _cand in "/sys/kernel/debug/wakeup_sources" "/d/wakeup_sources"; do
        rpath "$_cand"
        if [ -r "$RP_OUT" ]; then
            _ws_path="$RP_OUT"
            break
        fi
    done
    WS_ROWS=0
    WS_ACTIVE=0
    WS_TOP_NAME="none"
    WS_TOP_EVENTS=0
    if [ -n "$_ws_path" ]; then
        _ln_no=0
        while IFS="$_TAB" read -r _wn _wa _we _ww _we2 _wat _wtt _wmt _wlc _wpt || [ -n "${_wn:-}" ]; do
            _ln_no=$((_ln_no + 1))
            if [ "$_ln_no" -eq 1 ]; then
                continue
            fi
            _wn="${_wn%$_CR}"
            _we="${_we%$_CR}"
            _wat="${_wat%$_CR}"
            WS_ROWS=$((WS_ROWS + 1))
            if is_uint "$_wat" && [ "$_wat" -gt 0 ]; then
                WS_ACTIVE=$((WS_ACTIVE + 1))
            fi
            if is_uint "$_we" && [ "$_we" -gt "$WS_TOP_EVENTS" ]; then
                WS_TOP_EVENTS="$_we"
                WS_TOP_NAME="$_wn"
            fi
        done < "$_ws_path"
    fi
}

# ---------- 12-Topic Verification Suite ----------

audit_topic02_security_selinux_ufs8() {
    # 1. SELinux Enforcing
    rpath "/sys/fs/selinux/enforce"
    read_first_line "$RP_OUT" "-1"
    trim_ws "$RFL_OUT"
    if [ "$TW_OUT" = "1" ]; then
        record_pass "T02_SELINUX" "enforce=1 (Enforcing)"
    else
        record_fail "T02_SELINUX" "enforce=${TW_OUT} expected=1"
    fi

    # 2. 8/8 UFS calibration/baseband partitions strictly ro
    rpath "/proc/self/mountinfo"
    _mi="$RP_OUT"
    _ufs_ro=0
    _ufs_rw=0
    if [ -r "$_mi" ]; then
        while IFS= read -r _ml || [ -n "${_ml:-}" ]; do
            case "$_ml" in
                *nvdata*|*nvcfg*|*protect_f*|*protect_s*|*persist*|*modem*|*sap*|*mcf_ota*|*/mdota*)
                    case "$_ml" in
                        *" ro,"*|*" ro "*) _ufs_ro=$((_ufs_ro + 1)) ;;
                        *" rw,"*|*" rw "*) _ufs_rw=$((_ufs_rw + 1)) ;;
                    esac
                    ;;
            esac
        done < "$_mi"
    fi
    if [ "$_ufs_ro" -ge 8 ] && [ "$_ufs_rw" -eq 0 ]; then
        record_pass "T02_UFS_8_RO" "ro_mounts=${_ufs_ro}/8 rw_violations=0"
    else
        record_fail "T02_UFS_8_RO" "ro_mounts=${_ufs_ro}/8 rw_violations=${_ufs_rw}"
    fi

    # 3. Goodix ultrasonic FP Fail-Closed / userauth db
    rpath "/data/vendor/dijun/userauth_db.bin"
    _uadb="$RP_OUT"
    rpath "/vendor/bin/dijun_fp_bridge"
    _fpb="$RP_OUT"
    if [ -e "$_uadb" ] || [ -e "$_fpb" ] || find_proc_pid "mfp-daemon"; then
        record_pass "T02_GOODIX_FP" "fail_closed_fp_assets_present"
    else
        record_warn "T02_GOODIX_FP" "fp_bridge_or_userauth_db_missing"
    fi
}

audit_topic01_base_and_chip_prod() {
    rpath "/vendor/bin/dijun_xring_perf_daemon"
    _p1="$RP_OUT"
    rpath "/vendor/bin/dijun_sidecar_init"
    _p2="$RP_OUT"
    if [ -e "$_p1" ] && [ -e "$_p2" ]; then
        record_pass "T01_BASE_INFRA" "core_daemons_present"
    else
        record_fail "T01_BASE_INFRA" "missing_core_daemons"
    fi
}

audit_topic03_anco_container() {
    _frz="missing"
    rpath "/sys/fs/cgroup/anco_hmos/cgroup.freeze"
    if [ -r "$RP_OUT" ]; then
        read_first_line "$RP_OUT" "0"
        trim_ws "$RFL_OUT"
        _frz="$TW_OUT"
    else
        rpath "/sys/fs/cgroup/freezer/anco_hmos/freezer.state"
        if [ -r "$RP_OUT" ]; then
            read_first_line "$RP_OUT" "THAWED"
            trim_ws "$RFL_OUT"
            _frz="$TW_OUT"
        fi
    fi
    rpath "/data/virt_service/ipc_run/fuse_passthrough.conf"
    _fpt=0
    [ -r "$RP_OUT" ] && _fpt=1
    if [ "$_frz" = "1" ] || [ "$_frz" = "FROZEN" ] || [ "$_frz" = "0" ] || [ "$_frz" = "THAWED" ]; then
        record_pass "T03_ANCO" "freezer=${_frz} fuse_pt_conf=${_fpt}"
    else
        record_warn "T03_ANCO" "freezer=${_frz} fuse_pt_conf=${_fpt}"
    fi
}

audit_topic04_camera_hald8_color() {
    _cam_ok=0
    if find_proc_pid "camera_host" || find_proc_pid "dijun_cam_daemon"; then
        _cam_ok=1
    fi
    rpath "/vendor/lib64/libdijun_hald8_color_lut.so"
    _lut=0
    [ -e "$RP_OUT" ] && _lut=1
    rpath "/data/vendor/dijun/hald8_color_lut"
    [ -d "$RP_OUT" ] && _lut=1
    if [ "$_cam_ok" -eq 1 ]; then
        record_pass "T04_CAMERA_HALD8_COLOR" "camera_daemon_alive=1 hald8_color_lut=${_lut}"
    else
        record_fail "T04_CAMERA_HALD8_COLOR" "camera_daemon_alive=0 hald8_color_lut=${_lut}"
    fi
}

audit_topic05_audio_bt_dac() {
    _aud=0
    if find_proc_pid "audio_server" || find_proc_pid "dijun_sidecar_bridge"; then
        _aud=1
    fi
    rpath "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so"
    _lhdc=0
    if [ -e "$RP_OUT" ]; then
        _lhdc=1
    else
        rpath "/data/dijun-ext/bt-codecs/liblhdcv5.so"
        [ -e "$RP_OUT" ] && _lhdc=1
    fi
    rpath "/vendor/bin/dijun_typec_audio_router"
    _dac=0
    [ -e "$RP_OUT" ] && _dac=1
    if [ "$_aud" -eq 1 ] && [ "$_lhdc" -eq 1 ]; then
        record_pass "T05_AUDIO_BT_DAC" "audio_alive=1 lhdcv5=1 usb_dac_router=${_dac}"
    else
        record_fail "T05_AUDIO_BT_DAC" "audio_alive=${_aud} lhdcv5=${_lhdc} usb_dac_router=${_dac}"
    fi
}

audit_topic06_standby_nlp_nfc_uwb() {
    audit_wakeup_sources_once
    rpath "/sys/power/mem_sleep"
    read_first_line "$RP_OUT" "unknown"
    _ms="$RFL_OUT"
    rpath "/dev/nq-nci"
    _nfc=0
    [ -e "$RP_OUT" ] && _nfc=1
    rpath "/dev/xiaomi-nfcese"
    [ -e "$RP_OUT" ] && _nfc=1
    rpath "/dev/sr200"
    _uwb=0
    [ -e "$RP_OUT" ] && _uwb=1
    rpath "/vendor/bin/dijun_gnss_bridge"
    _gnss=0
    [ -e "$RP_OUT" ] && _gnss=1

    if [ "$WS_ROWS" -gt 0 ] && [ "$_nfc" -eq 1 ] && [ "$_uwb" -eq 1 ]; then
        record_pass "T06_STANDBY_NLP_NFC_UWB" "mem_sleep=${_ms} wakeup_rows=${WS_ROWS} active=${WS_ACTIVE} top=${WS_TOP_NAME}(${WS_TOP_EVENTS}) gnss=${_gnss} nfc=1 uwb=1"
    else
        record_fail "T06_STANDBY_NLP_NFC_UWB" "mem_sleep=${_ms} wakeup_rows=${WS_ROWS} gnss=${_gnss} nfc=${_nfc} uwb=${_uwb}"
    fi
}

audit_topic07_ir_haptics() {
    _ir=0
    rpath "/dev/lirc0"
    [ -e "$RP_OUT" ] && _ir=1
    rpath "/vendor/lib64/libconsumerir_driver.z.so"
    [ -e "$RP_OUT" ] && _ir=1
    _hap=0
    rpath "/sys/class/leds/vibrator/f0"
    [ -e "$RP_OUT" ] && _hap=1
    rpath "/vendor/lib64/libvibrator_driver.z.so"
    [ -e "$RP_OUT" ] && _hap=1
    if [ "$_ir" -eq 1 ] && [ "$_hap" -eq 1 ]; then
        record_pass "T07_IR_CS40L26A" "ir_ready=1 cs40l26a_ready=1"
    else
        record_fail "T07_IR_CS40L26A" "ir_ready=${_ir} cs40l26a_ready=${_hap}"
    fi
}

audit_topic08_gfx_dpu_vpu() {
    _mali=0
    rpath "/dev/mali0"
    [ -e "$RP_OUT" ] && _mali=1
    _fb=0
    rpath "/data/vendor/dijun/gpu_engine.conf"
    if [ -r "$RP_OUT" ]; then
        read_first_line "$RP_OUT" ""
        case "$RFL_OUT" in
            *panvk*) _fb=1 ;;
        esac
    fi
    rpath "/data/vendor/dijun/mali_hybris/fallback"
    if [ -d "$RP_OUT" ]; then
        for _fbf in "$RP_OUT"/*.so; do
            if [ -f "$_fbf" ] && [ -s "$_fbf" ]; then
                _fb=1
            fi
        done
    fi
    _cb1=0
    rpath "/vendor/lib64/libdijun_cb1_dyn_hdr.so"
    [ -e "$RP_OUT" ] && _cb1=1
    if [ "$_mali" -eq 1 ] && [ "$_fb" -eq 0 ] && [ "$_cb1" -eq 1 ]; then
        record_pass "T08_GFX_DPU_VPU" "mali0=1 fallback=0 cb1=1"
    else
        record_fail "T08_GFX_DPU_VPU" "mali0=${_mali} fallback=${_fb} cb1=${_cb1}"
    fi
}

audit_topic09_comm_charging_80bypass() {
    _ril=0
    if find_proc_pid "dijun_ril_bridge" || [ -e "${SYS_ROOT%/}/vendor/bin/dijun_ril_bridge" ]; then
        _ril=1
    fi
    _pdg=0
    if find_proc_pid "dijun_pd_jeita_guard" || [ -e "${SYS_ROOT%/}/vendor/bin/dijun_pd_jeita_guard" ]; then
        _pdg=1
    fi
    rpath "/sys/class/power_supply/battery/capacity"
    read_first_line "$RP_OUT" "-1"
    trim_ws "$RFL_OUT"
    _cap="$TW_OUT"
    rpath "/sys/class/power_supply/battery/temp"
    read_first_line "$RP_OUT" "-1"
    trim_ws "$RFL_OUT"
    _temp="$TW_OUT"
    rpath "/sys/class/xm_power/charger/charge_interface/charge_enable"
    read_first_line "$RP_OUT" "unknown"
    trim_ws "$RFL_OUT"
    _chg_en="$TW_OUT"

    # Battery protection check: if capacity <= 25% fail/warn immediately
    if is_uint "$_cap" && [ "$_cap" -le 25 ]; then
        record_fail "T09_COMM_CHG" "LOW_BATTERY_PAUSE cap=${_cap}% temp=${_temp} ril=${_ril} pd_guard=${_pdg}"
    elif [ "$_ril" -eq 1 ] && [ "$_pdg" -eq 1 ]; then
        record_pass "T09_COMM_CHG" "ril=1 pd_guard=1 cap=${_cap}% temp=${_temp} chg_en=${_chg_en}"
    else
        record_fail "T09_COMM_CHG" "ril=${_ril} pd_guard=${_pdg} cap=${_cap}% temp=${_temp}"
    fi
}

audit_topic10_ux_purity_and_apps() {
    _cad=0
    _qku=0
    rpath "/data/app/el1/bundle/public"
    _appdir="$RP_OUT"
    if [ -d "$_appdir" ]; then
        for _ad in "$_appdir"/*cadence*; do
            [ -e "$_ad" ] && _cad=1
        done
        for _ad in "$_appdir"/*qingku*; do
            [ -e "$_ad" ] && _qku=1
        done
    fi
    rpath "/data/vendor/dijun/installed_apps.status"
    if [ -r "$RP_OUT" ]; then
        while IFS= read -r _al || [ -n "${_al:-}" ]; do
            case "$_al" in
                *cadence*) _cad=1 ;;
                *qingku*)  _qku=1 ;;
            esac
        done < "$RP_OUT"
    fi
    rpath "/dev/rtc0"
    _rtc=0
    [ -e "$RP_OUT" ] && _rtc=1
    if [ "$_cad" -eq 1 ] && [ "$_qku" -eq 1 ] && [ "$_rtc" -eq 1 ]; then
        record_pass "T10_UX_APPS" "cadence_ohos=1 qingku_ohos=1 rtc0=1"
    else
        record_fail "T10_UX_APPS" "cadence_ohos=${_cad} qingku_ohos=${_qku} rtc0=${_rtc}"
    fi
}

audit_topic11_fs_v2_zram() {
    rpath "/sys/block/zram0/comp_algorithm"
    read_first_line "$RP_OUT" "unknown"
    _zcomp="$RFL_OUT"
    _z_ok=0
    case "$_zcomp" in
        *"[lz4p]"*) _z_ok=1 ;;
    esac
    _xr_conf=0
    if check_module_in_proc "xr_zram"; then
        _xr_conf=1
    fi
    rpath "/proc/self/mountinfo"
    _data_ok=0
    if [ -r "$RP_OUT" ]; then
        while IFS= read -r _ml || [ -n "${_ml:-}" ]; do
            case "$_ml" in
                *" /data "*" - f2fs "*)
                    case "$_ml" in
                        *inlinecrypt*nat_bits*|*nat_bits*inlinecrypt*)
                            case "$_ml" in
                                *compress_*) _data_ok=0 ;;
                                *) _data_ok=1 ;;
                            esac
                            ;;
                    esac
                    ;;
            esac
        done < "$RP_OUT"
    fi
    if [ "$_data_ok" -eq 1 ] && [ "$_z_ok" -eq 1 ] && [ "$_xr_conf" -eq 0 ]; then
        record_pass "T11_FS_V2_ZRAM" "data_f2fs_nocomp=1 zram_lz4p=1 xr_zram_conflict=0"
    else
        record_fail "T11_FS_V2_ZRAM" "data_f2fs_nocomp=${_data_ok} zram_lz4p=${_z_ok} xr_zram_conflict=${_xr_conf}"
    fi
}

audit_topic12_opt4_silicon() {
    rpath "/sys/kernel/rcu_expedited"
    read_first_line "$RP_OUT" "-1"
    trim_ws "$RFL_OUT"
    _rcu="$TW_OUT"
    rpath "/proc/sys/walt/task_pp_temp"
    read_first_line "$RP_OUT" "unknown"
    _walt="$RFL_OUT"
    while :; do
        case "$_walt" in
            *"$_TAB"*)
                _walt="${_walt%%$_TAB*} ${_walt#*$_TAB}"
                ;;
            *)
                break
                ;;
        esac
    done
    trim_ws "$_walt"
    _walt="$TW_OUT"
    _vip=0
    check_module_in_proc "dijun_hmos_vip_bridge" && _vip=1
    _rek=0
    check_module_in_proc "dijun_rekernel_hmos" && _rek=1
    if [ "$_rcu" = "0" ] && [ "$_walt" = "88000 83000" ] && [ "$_vip" -eq 1 ] && [ "$_rek" -eq 1 ]; then
        record_pass "T12_OPT4_SILICON" "rcu_exp=0 walt=88000/83000 vip=1 rekernel=1"
    else
        record_fail "T12_OPT4_SILICON" "rcu_exp=${_rcu} walt=${_walt} vip=${_vip} rekernel=${_rek}"
    fi
}

audit_fd_pss_daemons() {
    _phase="$1"
    _daemons="render_service composer_host camera_host audio_server foundation dijun_sidecar_init dijun_xring_perf_daemon dijun_pd_jeita_guard dijun_ril_bridge dijun_vpu_bridge"
    FD_PSS_SAMPLED=0
    FD_PSS_HIGH_FD=0
    for _dn in $_daemons; do
        if find_proc_pid "$_dn"; then
            sample_proc_fd_pss "$FPP_PID"
            FD_PSS_SAMPLED=$((FD_PSS_SAMPLED + 1))
            if [ "$SP_FDS" -gt 1024 ]; then
                FD_PSS_HIGH_FD=$((FD_PSS_HIGH_FD + 1))
            fi
            printf '[MEM_FD_%s] proc=%s pid=%s fds=%d pss_kb=%d\n' \
                "$_phase" "$_dn" "$FPP_PID" "$SP_FDS" "$SP_PSS_KB"
        fi
    done
    if [ "$FD_PSS_HIGH_FD" -eq 0 ]; then
        record_pass "FD_PSS_${_phase}" "sampled=${FD_PSS_SAMPLED} high_fd_leaks=0"
    else
        record_fail "FD_PSS_${_phase}" "sampled=${FD_PSS_SAMPLED} high_fd_leaks=${FD_PSS_HIGH_FD}"
    fi
}

run_full_12topics_audit() {
    printf '=== DIJUN 12-TOPIC BUGHUNT SUITE (mode=%s round=%d dry_run=%s) ===\n' \
        "$MODE" "$CHAOS_ROUND" "$DRY_RUN"

    if [ "$DRY_RUN" = "1" ] && [ "$SYS_ROOT" = "/" ]; then
        printf '[DRY_RUN] Rehearsing full 12-topic audit pipeline (zero device node touch)\n'
        printf '[DRY_RUN] Checks: T01..T12, Enforcing+AVC, 8/8 UFS ro, crash delta, FD/PSS, wakeup_sources, bench-bin=%s\n' "$BENCH_BIN"
        printf '[DRY_RUN] ACM_HIDUMPER_GUARD=ENFORCED\n'
        record_pass "DRY_RUN_PIPELINE" "12_topics_rehearsed_offline"
        return 0
    fi

    # Snapshot T0 crashes
    snapshot_crash_counts
    T0_CPP="$SNAP_CPP"
    T0_JS="$SNAP_JS"
    T0_FREEZE="$SNAP_FREEZE"
    T0_PSTORE="$SNAP_PSTORE"

    audit_topic01_base_and_chip_prod
    audit_topic02_security_selinux_ufs8
    audit_topic03_anco_container
    audit_topic04_camera_hald8_color
    audit_topic05_audio_bt_dac
    audit_topic06_standby_nlp_nfc_uwb
    audit_topic07_ir_haptics
    audit_topic08_gfx_dpu_vpu
    audit_topic09_comm_charging_80bypass
    audit_topic10_ux_purity_and_apps
    audit_topic11_fs_v2_zram
    audit_topic12_opt4_silicon
    audit_fd_pss_daemons "T0"

    # Chaos Round N probes (controlled non-destructive stress hooks)
    if [ "$MODE" = "chaos" ]; then
        printf '[CHAOS_ROUND_%d] Executing non-destructive chaos boundary checks (camera/audio/net/zram/anco)\n' "$CHAOS_ROUND"
        if [ -x "$BENCH_BIN" ] && [ "$SYS_ROOT" = "/" ]; then
            "$BENCH_BIN" --all --json > "${OUT_DIR}/bench_round_${CHAOS_ROUND}.json" 2>&1 || true
        fi
        audit_fd_pss_daemons "T1"
    elif [ -x "$BENCH_BIN" ] && [ "$SYS_ROOT" = "/" ]; then
        mkdir -p "$OUT_DIR" 2>/dev/null || true
        "$BENCH_BIN" --all --json > "${OUT_DIR}/bench_full.json" 2>&1 || true
    fi

    # Dmesg AVC + kernel error scan
    _dsrc="$DMESG_FILE"
    if [ -z "$_dsrc" ] && [ "$SYS_ROOT" != "/" ]; then
        rpath "/data/local/tmp/dmesg_snapshot.log"
        [ -r "$RP_OUT" ] && _dsrc="$RP_OUT"
    elif [ -z "$_dsrc" ] && [ "$DRY_RUN" != "1" ]; then
        mkdir -p "$OUT_DIR" 2>/dev/null || true
        _dsrc="${OUT_DIR}/dmesg_capture.log"
        dmesg > "$_dsrc" 2>/dev/null || true
    fi
    scan_dmesg_avc_and_errors "$_dsrc" "$BASELINE_LOG"
    if [ "$AVC_NEW" -eq 0 ] && [ "$DMESG_OOPS" -eq 0 ] && [ "$DMESG_HUNG" -eq 0 ] && [ "$DMESG_OOM" -eq 0 ] && [ "$DMESG_AFBC_071" -eq 0 ]; then
        record_pass "DMESG_AVC_OOPS" "avc_new=0 oops=0 hung=0 oom=0 afbc071=0 binder_err=${DMESG_BINDER_ERR}"
    else
        record_fail "DMESG_AVC_OOPS" "avc_new=${AVC_NEW} oops=${DMESG_OOPS} hung=${DMESG_HUNG} oom=${DMESG_OOM} afbc071=${DMESG_AFBC_071}"
    fi

    # Snapshot T1 crashes and compute incremental delta
    snapshot_crash_counts
    D_CPP=$((SNAP_CPP - T0_CPP))
    D_JS=$((SNAP_JS - T0_JS))
    D_FREEZE=$((SNAP_FREEZE - T0_FREEZE))
    D_PSTORE=$((SNAP_PSTORE - T0_PSTORE))
    if [ "$D_CPP" -eq 0 ] && [ "$D_JS" -eq 0 ] && [ "$D_FREEZE" -eq 0 ] && [ "$D_PSTORE" -eq 0 ] && \
       [ "$SNAP_CPP" -eq 0 ] && [ "$SNAP_JS" -eq 0 ] && [ "$SNAP_FREEZE" -eq 0 ] && [ "$SNAP_PSTORE" -eq 0 ]; then
        record_pass "CRASH_PSTORE_DELTA" "cpp=${SNAP_CPP}(+${D_CPP}) js=${SNAP_JS}(+${D_JS}) freeze=${SNAP_FREEZE}(+${D_FREEZE}) pstore=${SNAP_PSTORE}(+${D_PSTORE})"
    else
        record_fail "CRASH_PSTORE_DELTA" "cpp=${SNAP_CPP}(+${D_CPP}) js=${SNAP_JS}(+${D_JS}) freeze=${SNAP_FREEZE}(+${D_FREEZE}) pstore=${SNAP_PSTORE}(+${D_PSTORE})"
    fi

    printf 'SUMMARY mode=%s round=%d passed=%d failed=%d warnings=%d\n' \
        "$MODE" "$CHAOS_ROUND" "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
    [ "$FAIL_COUNT" -eq 0 ]
}

run_selftest_mock() {
    _md="$1"
    mkdir -p "$_md/sys/fs/selinux" \
             "$_md/sys/kernel/debug" \
             "$_md/sys/kernel" \
             "$_md/sys/power" \
             "$_md/sys/block/zram0" \
             "$_md/sys/class/power_supply/battery" \
             "$_md/sys/class/xm_power/charger/charge_interface" \
             "$_md/sys/class/backlight/panel0-backlight" \
             "$_md/sys/class/mi_display/disp-DSI-0" \
             "$_md/sys/class/leds/vibrator" \
             "$_md/sys/fs/cgroup/anco_hmos" \
             "$_md/sys/fs/pstore" \
             "$_md/proc/self" \
             "$_md/proc/sys/walt" \
             "$_md/proc/412/fd" \
             "$_md/proc/501/fd" \
             "$_md/proc/502/fd" \
             "$_md/dev" \
             "$_md/vendor/bin" \
             "$_md/vendor/lib64" \
             "$_md/vendor/etc/sidecar/bt-codecs" \
             "$_md/data/vendor/dijun/hald8_color_lut" \
             "$_md/data/dijun-ext/bt-codecs" \
             "$_md/data/virt_service/ipc_run" \
             "$_md/data/log/faultlog/faultlogger" \
             "$_md/data/app/el1/bundle/public/cadence-ohos" \
             "$_md/data/app/el1/bundle/public/qingku-ohos" \
             "$_md/data/local/tmp"

    printf '1\n' > "$_md/sys/fs/selinux/enforce"
    printf '0\n' > "$_md/sys/kernel/rcu_expedited"
    printf '88000 83000\n' > "$_md/proc/sys/walt/task_pp_temp"
    printf '[s2idle] deep\n' > "$_md/sys/power/mem_sleep"
    printf 'lzo-rle lzo lz4 [lz4p] zstd\n' > "$_md/sys/block/zram0/comp_algorithm"
    printf '80\n' > "$_md/sys/class/power_supply/battery/capacity"
    printf '275\n' > "$_md/sys/class/power_supply/battery/temp"
    printf '0\n' > "$_md/sys/class/xm_power/charger/charge_interface/charge_enable"
    printf '120\n' > "$_md/sys/class/backlight/panel0-backlight/brightness"
    printf '120\n' > "$_md/sys/class/backlight/panel0-backlight/actual_brightness"
    printf '30\n' > "$_md/sys/class/mi_display/disp-DSI-0/doze_brightness"
    printf 'enabled=1\n' > "$_md/data/vendor/dijun/aod.conf"
    printf '1\n' > "$_md/sys/fs/cgroup/anco_hmos/cgroup.freeze"
    printf '1700\n' > "$_md/sys/class/leds/vibrator/f0"

    cat <<'EOF' > "$_md/proc/modules"
dijun_hmos_vip_bridge 32768 0 - Live 0x0
dijun_rekernel_hmos 28672 0 - Live 0x0
EOF

    cat <<'EOF' > "$_md/proc/self/mountinfo"
35 1 259:18 / /data rw,noatime - f2fs /dev/block/by-name/userdata rw,discard,inlinecrypt,nat_bits
40 1 259:1 / /mnt/vendor/.ro_nvdata ro,nosuid - ext4 /dev/block/by-name/nvdata ro,norecovery
41 1 259:2 / /mnt/vendor/.ro_nvcfg ro,nosuid - ext4 /dev/block/by-name/nvcfg ro,norecovery
42 1 259:3 / /mnt/vendor/.ro_protect_f ro,nosuid - ext4 /dev/block/by-name/protect_f ro,norecovery
43 1 259:4 / /mnt/vendor/.ro_protect_s ro,nosuid - ext4 /dev/block/by-name/protect_s ro,norecovery
44 1 259:5 / /mnt/vendor/persist ro,nosuid - ext4 /dev/block/by-name/persist ro,norecovery
45 1 259:6 / /mnt/vendor/firmware/md ro,nosuid - ext4 /dev/block/by-name/modem ro,norecovery
46 1 259:7 / /mnt/vendor/firmware/sap ro,nosuid - ext4 /dev/block/by-name/sap ro,norecovery
47 1 259:8 / /mnt/vendor/mdota ro,nosuid - ext4 /dev/block/by-name/mcf_ota ro,norecovery
EOF

    printf 'name\tactive_count\tevent_count\twakeup_count\texpire_count\tactive_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time\n' > "$_md/sys/kernel/debug/wakeup_sources"
    printf 'alarmtimer\t1\t3\t0\t0\t0\t12\t4\t1000\t0\n' >> "$_md/sys/kernel/debug/wakeup_sources"
    printf 'PowerManagerService\t2\t5\t0\t0\t0\t20\t8\t1200\t0\n' >> "$_md/sys/kernel/debug/wakeup_sources"

    printf 'render_service\n' > "$_md/proc/412/comm"
    printf 'Pss:               45210 kB\n' > "$_md/proc/412/smaps_rollup"
    printf '' > "$_md/proc/412/fd/0"
    printf '' > "$_md/proc/412/fd/1"
    printf 'camera_host\n' > "$_md/proc/501/comm"
    printf 'Pss:               18400 kB\n' > "$_md/proc/501/smaps_rollup"
    printf '' > "$_md/proc/501/fd/0"
    printf 'audio_server\n' > "$_md/proc/502/comm"
    printf 'Pss:               12100 kB\n' > "$_md/proc/502/smaps_rollup"
    printf '' > "$_md/proc/502/fd/0"

    for _f in \
        "$_md/dev/mali0" "$_md/dev/lirc0" "$_md/dev/nq-nci" "$_md/dev/sr200" "$_md/dev/rtc0" \
        "$_md/vendor/bin/dijun_xring_perf_daemon" "$_md/vendor/bin/dijun_sidecar_init" \
        "$_md/vendor/bin/dijun_ril_bridge" "$_md/vendor/bin/dijun_pd_jeita_guard" \
        "$_md/vendor/bin/dijun_gnss_bridge" "$_md/vendor/bin/dijun_typec_audio_router" \
        "$_md/vendor/bin/dijun_fp_bridge" \
        "$_md/vendor/lib64/libdijun_cb1_dyn_hdr.so" "$_md/vendor/lib64/libconsumerir_driver.z.so" \
        "$_md/vendor/lib64/libvibrator_driver.z.so" \
        "$_md/vendor/etc/sidecar/bt-codecs/liblhdcv5.so" \
        "$_md/data/virt_service/ipc_run/fuse_passthrough.conf"; do
        printf '' > "$_f"
    done

    printf '[   12.345] audit(1764288000.100:1): avc:  granted  { read } for  pid=1 scontext=u:r:init:s0 tcontext=u:object_r:vendor_file:s0 tclass=file\n' \
        > "$_md/data/local/tmp/dmesg_snapshot.log"

    SYS_ROOT="$_md"
    MODE="chaos"
    CHAOS_ROUND=1
    DRY_RUN=0
    run_full_12topics_audit
    _nominal_rc=$?

    # Verify OLED safety guard writes 0 to brightness/actual/doze
    enforce_oled_bri0_aod_off
    read_first_line "$_md/sys/class/backlight/panel0-backlight/brightness" "99"
    [ "$RFL_OUT" = "0" ] || return 1
    read_first_line "$_md/sys/class/mi_display/disp-DSI-0/doze_brightness" "99"
    [ "$RFL_OUT" = "0" ] || return 1

    # Negative check: inject real AVC denied + cppcrash and confirm script catches FAIL
    printf '[   99.000] audit(1764288099.200:9): avc:  denied  { write } for  pid=412 scontext=u:r:render_service:s0 tcontext=u:object_r:vendor_file:s0 tclass=file\n' \
        >> "$_md/data/local/tmp/dmesg_snapshot.log"
    printf 'crash\n' > "$_md/data/log/faultlog/faultlogger/cppcrash-render_service-412-20261128"
    PASS_COUNT=0
    FAIL_COUNT=0
    WARN_COUNT=0
    if run_full_12topics_audit >/dev/null 2>&1; then
        printf 'SELFTEST_ERROR: negative AVC+cppcrash injection was not caught\n' >&2
        return 1
    fi

    # Reset so exit code reflects self-test pass
    KEEP_OLED_GUARD=0
    if [ "$_nominal_rc" -eq 0 ]; then
        printf 'RUN_DIJUN_12TOPICS_BUGHUNT_SELFTEST_PASS nominal=OK neg_caught=OK oled_guard=OK\n'
        return 0
    fi
    return 1
}

# ---------- CLI Argument Parsing ----------

while [ "$#" -gt 0 ]; do
    case "$1" in
        --full)
            MODE="full"
            shift
            ;;
        --chaos-round)
            shift
            if [ "$#" -lt 1 ] || ! is_uint "$1"; then
                printf 'ERROR: --chaos-round requires integer N\n' >&2
                exit 2
            fi
            MODE="chaos"
            CHAOS_ROUND="$1"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --sys-root)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --sys-root requires dir\n' >&2
                exit 2
            fi
            SYS_ROOT="$1"
            shift
            ;;
        --bench-bin)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --bench-bin requires path\n' >&2
                exit 2
            fi
            BENCH_BIN="$1"
            shift
            ;;
        --out-dir)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --out-dir requires dir\n' >&2
                exit 2
            fi
            OUT_DIR="$1"
            shift
            ;;
        --dmesg-file)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --dmesg-file requires path\n' >&2
                exit 2
            fi
            DMESG_FILE="$1"
            shift
            ;;
        --hilog-file)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --hilog-file requires path\n' >&2
                exit 2
            fi
            HILOG_FILE="$1"
            shift
            ;;
        --baseline-log)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --baseline-log requires path\n' >&2
                exit 2
            fi
            BASELINE_LOG="$1"
            shift
            ;;
        --self-test)
            shift
            if [ "$#" -lt 1 ]; then
                printf 'ERROR: --self-test requires mock dir\n' >&2
                exit 2
            fi
            MODE="selftest"
            SELFTEST_DIR="$1"
            shift
            ;;
        -h|--help)
            usage
            KEEP_OLED_GUARD=0
            exit 0
            ;;
        *)
            printf 'ERROR: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if [ "$SYS_ROOT" != "/" ]; then
    SYS_ROOT="${SYS_ROOT%/}"
fi
if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

if [ "$MODE" = "selftest" ]; then
    run_selftest_mock "$SELFTEST_DIR"
    exit $?
fi

run_full_12topics_audit
exit $?
