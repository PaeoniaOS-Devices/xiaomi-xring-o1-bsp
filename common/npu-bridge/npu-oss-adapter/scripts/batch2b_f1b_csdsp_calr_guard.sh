#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# batch2b_f1b_csdsp_calr_guard.sh - Reversible F-1b (xring-csdsp-ctl) playback
# live cal_r readback, stock .wmfw read-only invariance, VBST <= 64% / gain <= 0 dB
# guardrail verifier, and one-click rollback to stock.
#
# Strict Hardware Safety Rules:
#   1. NEVER writes, modifies, deletes, or bind-mounts any stock .wmfw protection engine.
#      Computes SHA-256 of stock .wmfw before and after to prove zero modification.
#   2. Enforces VBST <= 64% (<= 7040 mV), gain <= 0.0 dB, and checksum_valid=true
#      via xring-csdsp-ctl before activating any open .bin EQ overlay.
#   3. Live playback monitor enforces smartpa_protected=1, dsp_hw_verified=1,
#      smartpa_mode_reason=OK_HALO_DSP_ACTIVE, calr_valid=1, and
#      dsp_live_calr_{b,t} in [2797..44756] ([2000..32000] mOhm), auto-rolling back on breach.
#   4. Pure POSIX / Toybox / mksh R59 (ZERO grep \|, awk, sed, tr, cut, [[, local, usleep, recursive-remove).

set -u
umask 0022

ACTION="preflight"
SYSROOT=""
OVERLAY_DIR=""
CTL_BIN=""
PRESET="safe_flat"
SAMPLES=3
INTERVAL_SEC=1
SKIP_EXEC=0
DRY_RUN=0
EVIDENCE_DIR=""

usage() {
    printf '%s\n' \
        "Usage: batch2b_f1b_csdsp_calr_guard.sh <preflight|dry-run|run|monitor|rollback|status> [options]" \
        "Options:" \
        "  --sysroot DIR          Optional sysroot prefix (default: /)" \
        "  --overlay-dir DIR      Directory holding cs35l43_open_<preset>.bin overlays" \
        "  --ctl-bin PATH         Override xring-csdsp-ctl executable" \
        "  --preset NAME          safe_flat (default) | safe_voice | safe_warm_night" \
        "  --samples N            Live cal_r readback samples (default: 3, max 120)" \
        "  --interval-sec S       Seconds between samples (default: 1, range 0..30)" \
        "  --evidence-dir DIR     Directory to write cal_r telemetry TSV" \
        "  --skip-exec            Skip executing xring-csdsp-ctl binary" \
        "  --dry-run              Preview planned steps without mutating files" \
        "  --help | -h            Show this usage"
}

f1_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

f1_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

f1_is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

f1_is_sint() {
    case "$1" in
        -[0-9]*) f1_is_uint "${1#-}" ;;
        *) f1_is_uint "$1" ;;
    esac
}

f1_is_wmfw_path() {
    case "$1" in
        *.wmfw|*.WMFW) return 0 ;;
        *) return 1 ;;
    esac
}

f1_sha256_file() {
    _sh_p="$1"
    if [ ! -f "$_sh_p" ] || [ -L "$_sh_p" ] || [ -p "$_sh_p" ]; then
        printf 'missing'
        return 1
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        printf 'no_sha256sum'
        return 1
    fi
    _sh_raw="$(sha256sum "$_sh_p" 2>/dev/null || printf '')"
    set -f
    _sh_oldifs="$IFS"
    IFS="$(printf ' \t\r\n')"
    set -- $_sh_raw
    IFS="$_sh_oldifs"
    set +f
    if [ -n "${1:-}" ]; then
        printf '%s' "$1"
        return 0
    fi
    printf 'error'
    return 1
}

f1_extract_json_int() {
    _ji_json="$1"
    _ji_key="$2"
    case "$_ji_json" in
        *"\"${_ji_key}\""*)
            _ji_tail="${_ji_json#*\"${_ji_key}\"}"
            while [ -n "$_ji_tail" ]; do
                case "$_ji_tail" in
                    ' '*|'	'*) _ji_tail="${_ji_tail#?}" ;;
                    *) break ;;
                esac
            done
            case "$_ji_tail" in
                :*) _ji_tail="${_ji_tail#:}" ;;
                *) printf 'missing'; return 1 ;;
            esac
            while [ -n "$_ji_tail" ]; do
                case "$_ji_tail" in
                    ' '*|'	'*) _ji_tail="${_ji_tail#?}" ;;
                    *) break ;;
                esac
            done
            _ji_num=""
            case "$_ji_tail" in
                -*) _ji_num="-"; _ji_tail="${_ji_tail#-}" ;;
            esac
            while [ -n "$_ji_tail" ]; do
                _ji_rest="${_ji_tail#?}"
                _ji_ch="${_ji_tail%"$_ji_rest"}"
                case "$_ji_ch" in
                    [0-9]) _ji_num="${_ji_num}${_ji_ch}"; _ji_tail="$_ji_rest" ;;
                    .|e|E) printf 'invalid_float'; return 2 ;;
                    *) break ;;
                esac
            done
            if f1_is_sint "$_ji_num"; then
                printf '%s' "$_ji_num"
                return 0
            fi
            ;;
    esac
    printf 'missing'
    return 1
}

f1_check_json_guardrails() {
    _cg_j="$1"
    if ! printf '%s\n' "$_cg_j" | grep -qaE '"valid"[ 	]*:[ 	]*true'; then
        return 1
    fi
    if ! printf '%s\n' "$_cg_j" | grep -qaE '"checksum_valid"[ 	]*:[ 	]*true'; then
        return 1
    fi
    if ! printf '%s\n' "$_cg_j" | grep -qaE '"has_open_meta"[ 	]*:[ 	]*true'; then
        return 1
    fi
    _cg_vp="$(f1_extract_json_int "$_cg_j" "open_vbst_pct")"
    _cg_vprc=$?
    _cg_vm="$(f1_extract_json_int "$_cg_j" "open_vbst_mv")"
    _cg_vmrc=$?
    if [ "$_cg_vprc" -ne 0 ] || ! f1_is_uint "$_cg_vp" || [ "$_cg_vp" -gt 64 ]; then
        return 2
    fi
    if [ "$_cg_vmrc" -ne 0 ] || ! f1_is_uint "$_cg_vm" || [ "$_cg_vm" -gt 7040 ]; then
        return 2
    fi
    # Reject any optional positive or fractional gain_mdb field if emitted
    for _cg_gk in "master_gain_mdb" "max_gain_mdb" "open_gain_mdb" "gain_mdb"; do
        _cg_gv="$(f1_extract_json_int "$_cg_j" "$_cg_gk")"
        _cg_grc=$?
        if [ "$_cg_grc" -eq 2 ]; then
            return 3
        fi
        if [ "$_cg_grc" -eq 0 ] && f1_is_sint "$_cg_gv" && [ "$_cg_gv" -gt 0 ]; then
            return 3
        fi
    done
    return 0
}

f1_check_limits_json() {
    _cl_j="$1"
    _cl_vp="$(f1_extract_json_int "$_cl_j" "vbst_max_pct")"
    _cl_vprc=$?
    _cl_gm="$(f1_extract_json_int "$_cl_j" "gain_max_mdb")"
    _cl_gmrc=$?
    if [ "$_cl_vprc" -ne 0 ] || ! f1_is_uint "$_cl_vp" || [ "$_cl_vp" -gt 64 ]; then
        return 1
    fi
    if [ "$_cl_gmrc" -ne 0 ] || ! f1_is_sint "$_cl_gm" || [ "$_cl_gm" -gt 0 ]; then
        return 2
    fi
    return 0
}

f1_atomic_write() {
    _aw_dst="$1"
    _aw_txt="$2"
    if [ -L "$_aw_dst" ] || [ -p "$_aw_dst" ] || [ -d "$_aw_dst" ] || f1_is_wmfw_path "$_aw_dst"; then
        return 1
    fi
    _aw_tmp="${_aw_dst}.tmp.$$"
    if [ -L "$_aw_tmp" ] || [ -p "$_aw_tmp" ]; then
        return 1
    fi
    if ! printf '%s\n' "$_aw_txt" > "$_aw_tmp"; then
        rm -f "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv "$_aw_tmp" "$_aw_dst"; then
        rm -f "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    return 0
}

f1_atomic_copy() {
    _ac_src="$1"
    _ac_dst="$2"
    if [ ! -f "$_ac_src" ] || [ -L "$_ac_src" ] || [ -p "$_ac_src" ]; then
        return 1
    fi
    if [ -L "$_ac_dst" ] || [ -p "$_ac_dst" ] || [ -d "$_ac_dst" ] || f1_is_wmfw_path "$_ac_dst"; then
        return 1
    fi
    _ac_tmp="${_ac_dst}.tmp.$$"
    if [ -L "$_ac_tmp" ] || [ -p "$_ac_tmp" ]; then
        return 1
    fi
    if ! cp "$_ac_src" "$_ac_tmp"; then
        rm -f "$_ac_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv "$_ac_tmp" "$_ac_dst"; then
        rm -f "$_ac_tmp" 2>/dev/null || true
        return 1
    fi
    return 0
}

f1_read_state_kv() {
    _sk_file="$1"
    _sk_key="$2"
    if [ ! -f "$_sk_file" ] || [ -L "$_sk_file" ] || [ -p "$_sk_file" ]; then
        printf 'missing'
        return 1
    fi
    _sk_val="missing"
    while IFS= read -r _sk_line || [ -n "$_sk_line" ]; do
        case "$_sk_line" in
            "${_sk_key}="*) _sk_val="${_sk_line#${_sk_key}=}" ;;
        esac
    done < "$_sk_file"
    printf '%s' "$_sk_val"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        preflight|--preflight) ACTION="preflight"; shift ;;
        run|--run) ACTION="run"; shift ;;
        monitor|--monitor) ACTION="monitor"; shift ;;
        rollback|--rollback) ACTION="rollback"; shift ;;
        status|--status) ACTION="status"; shift ;;
        dry-run|--dry-run)
            if [ "$1" = "dry-run" ]; then
                ACTION="run"
            fi
            DRY_RUN=1
            shift
            ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --overlay-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_overlay_dir_arg\n'; exit 2; }
            OVERLAY_DIR="$2"; shift 2
            ;;
        --overlay-dir=*) OVERLAY_DIR="${1#--overlay-dir=}"; shift ;;
        --ctl-bin)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_ctl_bin_arg\n'; exit 2; }
            CTL_BIN="$2"; shift 2
            ;;
        --ctl-bin=*) CTL_BIN="${1#--ctl-bin=}"; shift ;;
        --preset)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_preset_arg\n'; exit 2; }
            PRESET="$2"; shift 2
            ;;
        --preset=*) PRESET="${1#--preset=}"; shift ;;
        --samples)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_samples_arg\n'; exit 2; }
            SAMPLES="$2"; shift 2
            ;;
        --samples=*) SAMPLES="${1#--samples=}"; shift ;;
        --interval-sec)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_interval_arg\n'; exit 2; }
            INTERVAL_SEC="$2"; shift 2
            ;;
        --interval-sec=*) INTERVAL_SEC="${1#--interval-sec=}"; shift ;;
        --evidence-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F1B_RESULT=FAIL reason=missing_evidence_dir_arg\n'; exit 2; }
            EVIDENCE_DIR="$2"; shift 2
            ;;
        --evidence-dir=*) EVIDENCE_DIR="${1#--evidence-dir=}"; shift ;;
        --skip-exec) SKIP_EXEC=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'BATCH2B_F1B_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

for _chk in "$SYSROOT" "$OVERLAY_DIR" "$CTL_BIN" "$EVIDENCE_DIR"; do
    if [ -n "$_chk" ]; then
        if f1_has_dotdot "$_chk" || f1_has_newline "$_chk"; then
            printf 'BATCH2B_F1B_RESULT=FAIL reason=unsafe_path_rejected\n'
            exit 2
        fi
    fi
done

case "$PRESET" in
    safe_flat|safe_voice|safe_warm_night) ;;
    *) printf 'BATCH2B_F1B_RESULT=FAIL reason=invalid_preset\n'; exit 2 ;;
esac
if ! f1_is_uint "$SAMPLES" || [ "$SAMPLES" -lt 1 ] || [ "$SAMPLES" -gt 120 ]; then
    printf 'BATCH2B_F1B_RESULT=FAIL reason=invalid_samples\n'
    exit 2
fi
if ! f1_is_uint "$INTERVAL_SEC" || [ "$INTERVAL_SEC" -gt 30 ]; then
    printf 'BATCH2B_F1B_RESULT=FAIL reason=invalid_interval_sec\n'
    exit 2
fi

[ "$SYSROOT" = "/" ] && SYSROOT=""
SYSROOT="${SYSROOT%/}"
if [ -z "$OVERLAY_DIR" ]; then
    OVERLAY_DIR="${SYSROOT}/vendor/etc/dijun/open_audio/overlays"
fi
if [ -z "$CTL_BIN" ]; then
    CTL_BIN="${SYSROOT}/vendor/bin/xring-csdsp-ctl"
fi

FW_SPK_WMFW="${SYSROOT}/vendor/firmware/cs35l43-dsp1-spk-prot.wmfw"
FW_HAP_WMFW="${SYSROOT}/vendor/firmware/cs40l26.wmfw"
FW_HAP_CAL_WMFW="${SYSROOT}/vendor/firmware/cs40l26-calib.wmfw"

OVL_SPK_BIN="${OVERLAY_DIR}/cs35l43_open_${PRESET}.bin"
AUDIO_STATE="${SYSROOT}/data/vendor/dijun/audio_runtime.state"
PRESET_FILE="${SYSROOT}/data/vendor/dijun/audio_csdsp_preset"
ACTIVE_DIR="${SYSROOT}/data/vendor/dijun/open_audio/active"
ACTIVE_SPK_BIN="${ACTIVE_DIR}/cs35l43_open_active.bin"
STATE_DIR="${SYSROOT}/data/vendor/dijun/batch2b_f1b"
PRESET_BAK="${STATE_DIR}/orig_audio_csdsp_preset.bak"

f1_capture_wmfw_hashes() {
    _wm_h1="$(f1_sha256_file "$FW_SPK_WMFW")" || return 1
    _wm_h2="$(f1_sha256_file "$FW_HAP_WMFW")" || return 1
    _wm_h3="$(f1_sha256_file "$FW_HAP_CAL_WMFW")" || return 1
    printf '%s:%s:%s' "$_wm_h1" "$_wm_h2" "$_wm_h3"
    return 0
}

f1_rollback_to_stock() {
    rm -f "$ACTIVE_SPK_BIN" 2>/dev/null || true
    mkdir -p "$(dirname -- "$PRESET_FILE")" 2>/dev/null || return 1
    if [ -f "$PRESET_BAK" ] && [ ! -L "$PRESET_BAK" ] && [ ! -p "$PRESET_BAK" ]; then
        _rb_prev=""
        IFS= read -r _rb_prev < "$PRESET_BAK" 2>/dev/null || _rb_prev="stock"
        [ -z "$_rb_prev" ] && _rb_prev="stock"
        f1_atomic_write "$PRESET_FILE" "$_rb_prev" || return 1
        rm -f "$PRESET_BAK" 2>/dev/null || true
        return 0
    fi
    f1_atomic_write "$PRESET_FILE" "stock"
}

f1_monitor_calr() {
    _mc_tsv="$1"
    if [ -n "$_mc_tsv" ]; then
        if [ -L "$_mc_tsv" ] || [ -p "$_mc_tsv" ]; then
            return 2
        fi
        printf 'tick\tsmartpa_protected\tdsp_hw_verified\tsmartpa_mode_reason\tcalr_valid\tdsp_live_calr_b\tdsp_live_calr_t\tb_amp_gain\tt_amp_gain\tcsdsp_preset\n' > "$_mc_tsv" || return 2
    fi
    _mc_i=1
    while [ "$_mc_i" -le "$SAMPLES" ]; do
        _mc_prot="$(f1_read_state_kv "$AUDIO_STATE" "smartpa_protected")"
        _mc_hwv="$(f1_read_state_kv "$AUDIO_STATE" "dsp_hw_verified")"
        _mc_rsn="$(f1_read_state_kv "$AUDIO_STATE" "smartpa_mode_reason")"
        _mc_cv="$(f1_read_state_kv "$AUDIO_STATE" "calr_valid")"
        _mc_cb="$(f1_read_state_kv "$AUDIO_STATE" "dsp_live_calr_b")"
        _mc_ct="$(f1_read_state_kv "$AUDIO_STATE" "dsp_live_calr_t")"
        _mc_gb="$(f1_read_state_kv "$AUDIO_STATE" "b_amp_gain")"
        _mc_gt="$(f1_read_state_kv "$AUDIO_STATE" "t_amp_gain")"
        _mc_pr="$(f1_read_state_kv "$AUDIO_STATE" "csdsp_preset")"

        if [ "$_mc_prot" != "1" ] || [ "$_mc_hwv" != "1" ] || [ "$_mc_rsn" != "OK_HALO_DSP_ACTIVE" ] || [ "$_mc_cv" != "1" ]; then
            printf 'F1B_GUARD_BREACH tick=%s protected=%s hwv=%s reason=%s calr_valid=%s\n' \
                "$_mc_i" "$_mc_prot" "$_mc_hwv" "$_mc_rsn" "$_mc_cv"
            return 3
        fi
        if ! f1_is_uint "$_mc_cb" || [ "$_mc_cb" -lt 2797 ] || [ "$_mc_cb" -gt 44756 ]; then
            printf 'F1B_GUARD_BREACH tick=%s calr_b_out_of_range=%s\n' "$_mc_i" "$_mc_cb"
            return 4
        fi
        if ! f1_is_uint "$_mc_ct" || [ "$_mc_ct" -lt 2797 ] || [ "$_mc_ct" -gt 44756 ]; then
            printf 'F1B_GUARD_BREACH tick=%s calr_t_out_of_range=%s\n' "$_mc_i" "$_mc_ct"
            return 4
        fi
        if ! f1_is_sint "$_mc_gb" || [ "$_mc_gb" -gt 18 ]; then
            printf 'F1B_GUARD_BREACH tick=%s b_amp_gain_invalid_or_exceeds_ceiling=%s\n' "$_mc_i" "$_mc_gb"
            return 5
        fi
        if ! f1_is_sint "$_mc_gt" || [ "$_mc_gt" -gt 18 ]; then
            printf 'F1B_GUARD_BREACH tick=%s t_amp_gain_invalid_or_exceeds_ceiling=%s\n' "$_mc_i" "$_mc_gt"
            return 5
        fi

        printf 'F1B_CALR_SAMPLE tick=%s calr_b=%s calr_t=%s b_gain=%s t_gain=%s preset=%s\n' \
            "$_mc_i" "$_mc_cb" "$_mc_ct" "$_mc_gb" "$_mc_gt" "$_mc_pr"
        if [ -n "$_mc_tsv" ]; then
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$_mc_i" "$_mc_prot" "$_mc_hwv" "$_mc_rsn" "$_mc_cv" "$_mc_cb" "$_mc_ct" "$_mc_gb" "$_mc_gt" "$_mc_pr" >> "$_mc_tsv"
        fi

        if [ "$_mc_i" -lt "$SAMPLES" ] && [ "$INTERVAL_SEC" -gt 0 ]; then
            sleep "$INTERVAL_SEC"
        fi
        _mc_i=$((_mc_i + 1))
    done
    return 0
}

if [ "$ACTION" = "status" ]; then
    _st_pr="stock"
    if [ -f "$PRESET_FILE" ] && [ ! -L "$PRESET_FILE" ] && [ ! -p "$PRESET_FILE" ]; then
        IFS= read -r _st_pr < "$PRESET_FILE" 2>/dev/null || _st_pr="stock"
    fi
    _st_cb="$(f1_read_state_kv "$AUDIO_STATE" "dsp_live_calr_b")"
    _st_ct="$(f1_read_state_kv "$AUDIO_STATE" "dsp_live_calr_t")"
    _st_rsn="$(f1_read_state_kv "$AUDIO_STATE" "smartpa_mode_reason")"
    printf 'F1B_STATUS preset=%s reason=%s calr_b=%s calr_t=%s\n' "$_st_pr" "$_st_rsn" "$_st_cb" "$_st_ct"
    printf 'BATCH2B_F1B_RESULT=PASS action=status\n'
    exit 0
fi

if [ "$ACTION" = "rollback" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_RUN f1b rollback would clear %s and restore %s to stock\n' "$ACTIVE_SPK_BIN" "$PRESET_FILE"
        printf 'BATCH2B_F1B_RESULT=PASS action=rollback dry_run=1\n'
        exit 0
    fi
    _wm_pre="$(f1_capture_wmfw_hashes)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=rollback reason=missing_stock_wmfw\n'
        exit 1
    }
    if ! f1_rollback_to_stock; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=rollback reason=restore_failed\n'
        exit 1
    fi
    _wm_post="$(f1_capture_wmfw_hashes)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=rollback reason=wmfw_post_missing\n'
        exit 1
    }
    if [ "$_wm_pre" != "$_wm_post" ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=rollback reason=stock_wmfw_modified\n'
        exit 1
    fi
    printf 'BATCH2B_F1B_RESULT=PASS action=rollback wmfw_invariant=1\n'
    exit 0
fi

# Capture stock .wmfw baseline hashes (read-only invariance guard)
WMFW_PRE_HASHES="$(f1_capture_wmfw_hashes)" || {
    printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=missing_or_unsafe_stock_wmfw\n' "$ACTION"
    exit 1
}

if [ "$ACTION" = "monitor" ]; then
    _m_tsv=""
    if [ -n "$EVIDENCE_DIR" ]; then
        mkdir -p -- "$EVIDENCE_DIR" 2>/dev/null || { printf 'BATCH2B_F1B_RESULT=FAIL action=monitor reason=mkdir_evidence_failed\n'; exit 1; }
        _m_tsv="${EVIDENCE_DIR}/f1b_calr_live_samples.tsv"
    fi
    f1_monitor_calr "$_m_tsv"
    _mc_rc=$?
    if [ "$_mc_rc" -ne 0 ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=monitor reason=calr_guardrail_breach rc=%s\n' "$_mc_rc"
        exit 1
    fi
    WMFW_POST_HASHES="$(f1_capture_wmfw_hashes)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=monitor reason=wmfw_post_missing\n'
        exit 1
    }
    if [ "$WMFW_PRE_HASHES" != "$WMFW_POST_HASHES" ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=monitor reason=stock_wmfw_modified\n'
        exit 1
    fi
    printf 'BATCH2B_F1B_RESULT=PASS action=monitor samples=%s wmfw_invariant=1\n' "$SAMPLES"
    exit 0
fi

# Validate open overlay .bin and VBST <= 64% / gain <= 0 dB
if [ ! -f "$OVL_SPK_BIN" ] || [ -L "$OVL_SPK_BIN" ] || [ -p "$OVL_SPK_BIN" ] || f1_is_wmfw_path "$OVL_SPK_BIN"; then
    printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=missing_or_unsafe_overlay_bin\n' "$ACTION"
    exit 1
fi

if [ "$SKIP_EXEC" -eq 0 ]; then
    if [ ! -x "$CTL_BIN" ] || [ -L "$CTL_BIN" ] || [ -p "$CTL_BIN" ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=missing_or_unsafe_ctl_bin\n' "$ACTION"
        exit 1
    fi
    _lim_json="$("$CTL_BIN" limits --json 2>&1)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=csdsp_limits_failed\n' "$ACTION"
        exit 1
    }
    if ! f1_check_limits_json "$_lim_json"; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=csdsp_limits_guardrail_rejected\n' "$ACTION"
        exit 1
    fi
    _val_json="$("$CTL_BIN" validate --in "$OVL_SPK_BIN" --target cs35l43 --require-open-meta --json 2>&1)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=csdsp_validate_failed\n' "$ACTION"
        exit 1
    }
    f1_check_json_guardrails "$_val_json"
    _gr_rc=$?
    if [ "$_gr_rc" -ne 0 ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=%s reason=vbst_or_gain_guardrail_rejected rc=%s\n' "$ACTION" "$_gr_rc"
        exit 1
    fi
fi

if [ "$ACTION" = "preflight" ]; then
    f1_monitor_calr ""
    _pf_rc=$?
    if [ "$_pf_rc" -ne 0 ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=preflight reason=calr_state_invalid rc=%s\n' "$_pf_rc"
        exit 1
    fi
    WMFW_POST_HASHES="$(f1_capture_wmfw_hashes)" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=preflight reason=wmfw_post_missing\n'
        exit 1
    }
    if [ "$WMFW_PRE_HASHES" != "$WMFW_POST_HASHES" ]; then
        printf 'BATCH2B_F1B_RESULT=FAIL action=preflight reason=stock_wmfw_modified\n'
        exit 1
    fi
    printf 'BATCH2B_F1B_RESULT=PASS action=preflight preset=%s wmfw_invariant=1\n' "$PRESET"
    exit 0
fi

# ACTION == run
if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY_RUN f1b: overlay=%s preset=%s samples=%s wmfw_guard=1\n' "$OVL_SPK_BIN" "$PRESET" "$SAMPLES"
    printf 'BATCH2B_F1B_RESULT=PASS action=run dry_run=1 preset=%s\n' "$PRESET"
    exit 0
fi

mkdir -p "$STATE_DIR" "$ACTIVE_DIR" "$(dirname -- "$PRESET_FILE")" 2>/dev/null || {
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=mkdir_failed\n'
    exit 1
}

_r_tsv=""
if [ -n "$EVIDENCE_DIR" ]; then
    mkdir -p "$EVIDENCE_DIR" 2>/dev/null || { printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=mkdir_evidence_failed\n'; exit 1; }
    _r_tsv="${EVIDENCE_DIR}/f1b_calr_live_samples.tsv"
fi

if [ ! -f "$PRESET_BAK" ]; then
    _orig_pr="stock"
    if [ -f "$PRESET_FILE" ] && [ ! -L "$PRESET_FILE" ] && [ ! -p "$PRESET_FILE" ]; then
        IFS= read -r _orig_pr < "$PRESET_FILE" 2>/dev/null || _orig_pr="stock"
    fi
    f1_atomic_write "$PRESET_BAK" "$_orig_pr" || {
        printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=snapshot_preset_failed\n'
        exit 1
    }
fi

F1_NEED_RESTORE=1
f1_on_exit() {
    if [ "$F1_NEED_RESTORE" -eq 1 ]; then
        F1_NEED_RESTORE=0
        f1_rollback_to_stock >/dev/null 2>&1 || true
    fi
}
f1_on_sig() {
    trap '' INT TERM
    f1_on_exit
    exit 130
}
trap f1_on_exit EXIT
trap f1_on_sig INT TERM

if ! f1_atomic_copy "$OVL_SPK_BIN" "$ACTIVE_SPK_BIN"; then
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=stage_overlay_failed\n'
    exit 1
fi
if ! f1_atomic_write "$PRESET_FILE" "open_${PRESET}"; then
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=write_preset_failed\n'
    exit 1
fi

# Live playback cal_r readback loop (auto-rollback on any violation)
f1_monitor_calr "$_r_tsv"
_mc_rc=$?
if [ "$_mc_rc" -ne 0 ]; then
    f1_rollback_to_stock >/dev/null 2>&1 || true
    F1_NEED_RESTORE=0
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=calr_guardrail_breach rc=%s restored=1\n' "$_mc_rc"
    exit 1
fi

# One-click automatic restore to stock
if ! f1_rollback_to_stock; then
    F1_NEED_RESTORE=0
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=post_restore_failed\n'
    exit 1
fi
F1_NEED_RESTORE=0

WMFW_POST_HASHES="$(f1_capture_wmfw_hashes)" || {
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=wmfw_post_missing\n'
    exit 1
}
if [ "$WMFW_PRE_HASHES" != "$WMFW_POST_HASHES" ]; then
    printf 'BATCH2B_F1B_RESULT=FAIL action=run reason=stock_wmfw_modified\n'
    exit 1
fi

printf 'BATCH2B_F1B_RESULT=PASS action=run preset=%s samples=%s wmfw_invariant=1 restored=1\n' "$PRESET" "$SAMPLES"
exit 0
