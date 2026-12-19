#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# batch2b_f3a_isp_open_imaging.sh - Reversible F-3a (xring-isp-ovl-ctl) 3-tier
# open LUT read-only verification under /vendor/etc/dijun/open_imaging/,
# live capture evidence ledger, and one-click zero-residue rollback.
#
# Strict Hardware Safety & Integrity Rules:
#   1. NEVER modifies, overwrites, or bind-mounts stock /vendor/firmware/isp_firmware
#      or /odm/firmware/isp_firmware; verifies SHA-256 invariance before & after.
#   2. Verifies all 3 open LUT tiers (open_warm_editorial, open_cool_cinema,
#      open_neutral_baseline): .cube (LUT_3D_SIZE 64, <=8 MiB), exact 786432B
#      _colorcube_rgb24.raw, and .xiso via xring-isp-ovl-ctl preset-validate.
#   3. Reversible hot deploy via /data/vendor/dijun/custom_luts/ + hald8_color_lut.conf
#      with one-click idempotent rollback.
#   4. Pure POSIX / Toybox / mksh R59 (ZERO grep \|, awk, sed, tr, cut, [[, local, usleep, recursive-remove).

set -u
umask 0022

ACTION="preflight"
SYSROOT=""
OPEN_IMG_DIR=""
ISP_CTL_BIN=""
PRESET="open_warm_editorial"
LUT_FORMAT="cube"
SKIP_EXEC=0
STRICT_HASHES=0
DRY_RUN=0
EVIDENCE_DIR=""

usage() {
    printf '%s\n' \
        "Usage: batch2b_f3a_isp_open_imaging.sh <preflight|dry-run|verify-all|deploy|capture-evidence|run|rollback|status> [options]" \
        "Options:" \
        "  --sysroot DIR          Optional sysroot prefix (default: /)" \
        "  --open-imaging-dir DIR Path to open_imaging root (default: /vendor/etc/dijun/open_imaging)" \
        "  --isp-ctl PATH         Override xring-isp-ovl-ctl executable" \
        "  --preset NAME          open_warm_editorial (default) | open_cool_cinema | open_neutral_baseline" \
        "  --lut-format cube|raw  Deploy .cube (default) or 786432B RGB24 .raw" \
        "  --strict-hashes        Enforce exact release golden SHA-256 hashes for all 3 tiers" \
        "  --evidence-dir DIR     Directory to write capture comparison evidence TSV" \
        "  --skip-exec            Skip executing xring-isp-ovl-ctl binary" \
        "  --dry-run              Preview planned steps without mutating files" \
        "  --help | -h            Show this usage"
}

f3_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

f3_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

f3_is_safe_reg() {
    _sr_p="$1"
    if [ -L "$_sr_p" ] || [ -p "$_sr_p" ] || [ -d "$_sr_p" ]; then
        return 1
    fi
    return 0
}

f3_file_size() {
    _fs_p="$1"
    if [ ! -f "$_fs_p" ] || [ -L "$_fs_p" ] || [ -p "$_fs_p" ]; then
        printf '0'
        return 1
    fi
    _fs_raw="$(wc -c < "$_fs_p" 2>/dev/null || printf '0')"
    set -f
    _fs_oldifs="$IFS"
    IFS="$(printf ' \t\r\n')"
    set -- $_fs_raw
    IFS="$_fs_oldifs"
    set +f
    printf '%s' "${1:-0}"
    return 0
}

f3_sha256_file() {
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

f3_atomic_write() {
    _aw_dst="$1"
    _aw_txt="$2"
    if ! f3_is_safe_reg "$_aw_dst"; then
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

f3_atomic_copy() {
    _ac_src="$1"
    _ac_dst="$2"
    if [ ! -f "$_ac_src" ] || [ -L "$_ac_src" ] || [ -p "$_ac_src" ]; then
        return 1
    fi
    if ! f3_is_safe_reg "$_ac_dst"; then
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

f3_expected_hash() {
    _eh_tier="$1"
    _eh_ext="$2"
    case "${_eh_tier}:${_eh_ext}" in
        open_warm_editorial:cube) printf '015585bee0908257b17f59eeda470a911e51c96787a1e85fa8d5e43ed244f47a' ;;
        open_warm_editorial:raw)  printf 'fa62bb5cb7e060727e3c62ecf70dda1a207dcd725c89b16cf4c4c9924e858a81' ;;
        open_warm_editorial:xiso) printf 'dcfd616ec4089f743a55dc8b40c867c39e3b18e0ba60ee72ffd6990131e85890' ;;
        open_cool_cinema:cube)    printf 'c8bee349e7cc455ba9b5817e55d7ef63b25b3e1c17b162342d73e308a656362e' ;;
        open_cool_cinema:raw)     printf '2ddf1a3295208cf3942bf259e961e48eb835c57d7ff6f205193ee8810b069414' ;;
        open_cool_cinema:xiso)    printf '7ec3ffb1eadfddef595130086561b43a044b30db4e6892ae9ae5120ac6f82522' ;;
        open_neutral_baseline:cube) printf 'bfa55534042e14de1c66919d93df183a9baa89902fcb64361be6e3964effbcf2' ;;
        open_neutral_baseline:raw)  printf '62944ff2312619a7b6f26e46d3bd2c6c93ff9fd5d863583b4aa3c831afff120b' ;;
        open_neutral_baseline:xiso) printf '752dd7dcac061037c388538b9bb507ca1c117deb80e3c360fec93e69840cfee0' ;;
        *) printf 'none' ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        preflight|--preflight) ACTION="preflight"; shift ;;
        verify-all|--verify-all) ACTION="verify-all"; shift ;;
        deploy|--deploy) ACTION="deploy"; shift ;;
        capture-evidence|--capture-evidence) ACTION="capture-evidence"; shift ;;
        run|--run) ACTION="run"; shift ;;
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
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --open-imaging-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_open_imaging_dir_arg\n'; exit 2; }
            OPEN_IMG_DIR="$2"; shift 2
            ;;
        --open-imaging-dir=*) OPEN_IMG_DIR="${1#--open-imaging-dir=}"; shift ;;
        --isp-ctl)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_isp_ctl_arg\n'; exit 2; }
            ISP_CTL_BIN="$2"; shift 2
            ;;
        --isp-ctl=*) ISP_CTL_BIN="${1#--isp-ctl=}"; shift ;;
        --preset)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_preset_arg\n'; exit 2; }
            PRESET="$2"; shift 2
            ;;
        --preset=*) PRESET="${1#--preset=}"; shift ;;
        --lut-format)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_lut_format_arg\n'; exit 2; }
            LUT_FORMAT="$2"; shift 2
            ;;
        --lut-format=*) LUT_FORMAT="${1#--lut-format=}"; shift ;;
        --evidence-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_F3A_RESULT=FAIL reason=missing_evidence_dir_arg\n'; exit 2; }
            EVIDENCE_DIR="$2"; shift 2
            ;;
        --evidence-dir=*) EVIDENCE_DIR="${1#--evidence-dir=}"; shift ;;
        --strict-hashes) STRICT_HASHES=1; shift ;;
        --skip-exec) SKIP_EXEC=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'BATCH2B_F3A_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

for _chk in "$SYSROOT" "$OPEN_IMG_DIR" "$ISP_CTL_BIN" "$EVIDENCE_DIR"; do
    if [ -n "$_chk" ]; then
        if f3_has_dotdot "$_chk" || f3_has_newline "$_chk"; then
            printf 'BATCH2B_F3A_RESULT=FAIL reason=unsafe_path_rejected\n'
            exit 2
        fi
    fi
done

case "$PRESET" in
    open_warm_editorial|open_cool_cinema|open_neutral_baseline) ;;
    *) printf 'BATCH2B_F3A_RESULT=FAIL reason=invalid_preset\n'; exit 2 ;;
esac
case "$LUT_FORMAT" in
    cube|raw) ;;
    *) printf 'BATCH2B_F3A_RESULT=FAIL reason=invalid_lut_format\n'; exit 2 ;;
esac

[ "$SYSROOT" = "/" ] && SYSROOT=""
SYSROOT="${SYSROOT%/}"
if [ -z "$OPEN_IMG_DIR" ]; then
    OPEN_IMG_DIR="${SYSROOT}/vendor/etc/dijun/open_imaging"
fi
if [ -z "$ISP_CTL_BIN" ]; then
    ISP_CTL_BIN="${SYSROOT}/vendor/bin/xring-isp-ovl-ctl"
fi
OPEN_IMG_DIR="${OPEN_IMG_DIR%/}"
OVL_ROOT="${OPEN_IMG_DIR}/overlays"

STOCK_ISP_FW="${SYSROOT}/vendor/firmware/isp_firmware"
if [ ! -f "$STOCK_ISP_FW" ] || [ -L "$STOCK_ISP_FW" ]; then
    if [ -f "${SYSROOT}/odm/firmware/isp_firmware" ] && [ ! -L "${SYSROOT}/odm/firmware/isp_firmware" ]; then
        STOCK_ISP_FW="${SYSROOT}/odm/firmware/isp_firmware"
    fi
fi

DIJUN_DATA="${SYSROOT}/data/vendor/dijun"
CUSTOM_LUT_DIR="${DIJUN_DATA}/custom_luts"
HALD8_COLOR_CONF="${DIJUN_DATA}/hald8_color_lut.conf"
SHARED_HALD8_COLOR_DIR="${SYSROOT}/dev/unix/socket/dijun"
SHARED_HALD8_COLOR_CONF="${SHARED_HALD8_COLOR_DIR}/hald8_color_lut.conf"
ACTIVE_OVL_DIR="${DIJUN_DATA}/open_imaging/active"

STATE_DIR="${DIJUN_DATA}/batch2b_f3a"
CONF_BAK="${STATE_DIR}/orig_hald8_color_lut.conf.bak"
CONF_ABSENT="${STATE_DIR}/orig_hald8_color_lut.absent"
SCONF_BAK="${STATE_DIR}/orig_shared_hald8_color_lut.conf.bak"
SCONF_ABSENT="${STATE_DIR}/orig_shared_hald8_color_lut.absent"
DEPLOYED_REC="${STATE_DIR}/deployed_lut.name"

f3_verify_one_tier() {
    _vt_name="$1"
    _vt_cube="${OVL_ROOT}/${_vt_name}.cube"
    _vt_raw="${OVL_ROOT}/${_vt_name}_colorcube_rgb24.raw"
    _vt_xiso="${OVL_ROOT}/${_vt_name}.xiso"

    if [ ! -f "$_vt_cube" ] || [ -L "$_vt_cube" ] || [ -p "$_vt_cube" ]; then
        printf 'F3A_TIER_FAIL tier=%s reason=missing_cube\n' "$_vt_name"
        return 1
    fi
    _vt_csz="$(f3_file_size "$_vt_cube")"
    if [ "$_vt_csz" -le 0 ] || [ "$_vt_csz" -gt 8388608 ]; then
        printf 'F3A_TIER_FAIL tier=%s reason=cube_size_out_of_bounds size=%s\n' "$_vt_name" "$_vt_csz"
        return 1
    fi
    if ! grep -qaE '^LUT_3D_SIZE[ ]+64$' "$_vt_cube"; then
        printf 'F3A_TIER_FAIL tier=%s reason=cube_missing_lut_3d_size_64\n' "$_vt_name"
        return 1
    fi

    if [ ! -f "$_vt_raw" ] || [ -L "$_vt_raw" ] || [ -p "$_vt_raw" ]; then
        printf 'F3A_TIER_FAIL tier=%s reason=missing_raw\n' "$_vt_name"
        return 1
    fi
    _vt_rsz="$(f3_file_size "$_vt_raw")"
    if [ "$_vt_rsz" -ne 786432 ]; then
        printf 'F3A_TIER_FAIL tier=%s reason=raw_size_not_786432 size=%s\n' "$_vt_name" "$_vt_rsz"
        return 1
    fi

    if [ ! -f "$_vt_xiso" ] || [ -L "$_vt_xiso" ] || [ -p "$_vt_xiso" ]; then
        printf 'F3A_TIER_FAIL tier=%s reason=missing_xiso\n' "$_vt_name"
        return 1
    fi

    _vt_ch="$(f3_sha256_file "$_vt_cube")" || return 1
    _vt_rh="$(f3_sha256_file "$_vt_raw")" || return 1
    _vt_xh="$(f3_sha256_file "$_vt_xiso")" || return 1

    if [ "$STRICT_HASHES" -eq 1 ]; then
        if [ "$_vt_ch" != "$(f3_expected_hash "$_vt_name" "cube")" ] || \
           [ "$_vt_rh" != "$(f3_expected_hash "$_vt_name" "raw")" ] || \
           [ "$_vt_xh" != "$(f3_expected_hash "$_vt_name" "xiso")" ]; then
            printf 'F3A_TIER_FAIL tier=%s reason=strict_sha256_mismatch\n' "$_vt_name"
            return 1
        fi
    fi

    if [ "$SKIP_EXEC" -eq 0 ]; then
        if [ ! -x "$ISP_CTL_BIN" ] || [ -L "$ISP_CTL_BIN" ] || [ -p "$ISP_CTL_BIN" ]; then
            printf 'F3A_TIER_FAIL tier=%s reason=missing_or_unsafe_isp_ctl\n' "$_vt_name"
            return 1
        fi
        _vt_out="$("$ISP_CTL_BIN" preset-validate --in "$_vt_xiso" --json 2>&1)" || {
            printf 'F3A_TIER_FAIL tier=%s reason=xiso_preset_validate_failed\n' "$_vt_name"
            return 1
        }
        if ! printf '%s\n' "$_vt_out" | grep -qaE '"(ok|valid)"[ ]*:[ ]*true' || \
            printf '%s\n' "$_vt_out" | grep -qaE '"(ok|valid|header_crc_ok|payload_crc_ok|sha256_ok)"[ ]*:[ ]*false'; then
            printf 'F3A_TIER_FAIL tier=%s reason=xiso_valid_not_true\n' "$_vt_name"
            return 1
        fi
    fi

    printf 'F3A_TIER_OK tier=%s cube_bytes=%s raw_bytes=%s cube_sha=%s raw_sha=%s xiso_sha=%s\n' \
        "$_vt_name" "$_vt_csz" "$_vt_rsz" "$_vt_ch" "$_vt_rh" "$_vt_xh"
    return 0
}

f3_verify_all_tiers() {
    _va_ok=0
    for _va_t in open_warm_editorial open_cool_cinema open_neutral_baseline; do
        if f3_verify_one_tier "$_va_t"; then
            _va_ok=$((_va_ok + 1))
        else
            return 1
        fi
    done
    [ "$_va_ok" -eq 3 ]
}

f3_write_hald8_color_conf() {
    _wl_dst="$1"
    _wl_lut="$2"
    if ! f3_is_safe_reg "$_wl_dst"; then
        return 1
    fi
    _wl_txt="$(printf 'enabled=1\ndefault_style=4\ncustom_lut=%s' "$_wl_lut")"
    f3_atomic_write "$_wl_dst" "$_wl_txt"
}

f3_restore_one_conf() {
    _rc_dst="$1"
    _rc_bak="$2"
    _rc_abs="$3"
    if [ -f "$_rc_bak" ] && [ ! -L "$_rc_bak" ] && [ ! -p "$_rc_bak" ]; then
        mkdir -p "$(dirname -- "$_rc_dst")" 2>/dev/null || return 1
        f3_atomic_copy "$_rc_bak" "$_rc_dst" || return 1
        rm -f "$_rc_bak" "$_rc_abs" 2>/dev/null || true
        return 0
    fi
    if [ -f "$_rc_abs" ] && [ ! -L "$_rc_abs" ]; then
        if [ -e "$_rc_dst" ] && ! f3_is_safe_reg "$_rc_dst"; then
            return 1
        fi
        rm -f "$_rc_dst" "$_rc_abs" 2>/dev/null || true
        return 0
    fi
    return 0
}

f3_rollback_all() {
    if [ -f "$DEPLOYED_REC" ] && [ ! -L "$DEPLOYED_REC" ] && [ ! -p "$DEPLOYED_REC" ]; then
        _rb_fn=""
        IFS= read -r _rb_fn < "$DEPLOYED_REC" 2>/dev/null || _rb_fn=""
        if [ -n "$_rb_fn" ] && ! f3_has_dotdot "$_rb_fn"; then
            case "$_rb_fn" in
                */*) ;;
                *) rm -f "${CUSTOM_LUT_DIR}/${_rb_fn}" 2>/dev/null || true ;;
            esac
        fi
        rm -f "$DEPLOYED_REC" 2>/dev/null || true
    fi
    for _rb_t in open_warm_editorial open_cool_cinema open_neutral_baseline; do
        rm -f "${CUSTOM_LUT_DIR}/${_rb_t}.cube" \
              "${CUSTOM_LUT_DIR}/${_rb_t}_colorcube_rgb24.raw" \
              "${ACTIVE_OVL_DIR}/${_rb_t}.xiso" 2>/dev/null || true
    done
    f3_restore_one_conf "$HALD8_COLOR_CONF" "$CONF_BAK" "$CONF_ABSENT" || return 1
    f3_restore_one_conf "$SHARED_HALD8_COLOR_CONF" "$SCONF_BAK" "$SCONF_ABSENT" || return 1
    return 0
}

f3_deploy_preset() {
    _dp_tier="$1"
    _dp_fmt="$2"
    if [ "$_dp_fmt" = "cube" ]; then
        _dp_src="${OVL_ROOT}/${_dp_tier}.cube"
        _dp_name="${_dp_tier}.cube"
    else
        _dp_src="${OVL_ROOT}/${_dp_tier}_colorcube_rgb24.raw"
        _dp_name="${_dp_tier}_colorcube_rgb24.raw"
    fi
    _dp_xiso="${OVL_ROOT}/${_dp_tier}.xiso"

    mkdir -p "$STATE_DIR" "$CUSTOM_LUT_DIR" "$ACTIVE_OVL_DIR" 2>/dev/null || return 1

    # Snapshot original hald8_color_lut.conf once (Fail-Closed on symlink!)
    if [ -L "$HALD8_COLOR_CONF" ] || [ -p "$HALD8_COLOR_CONF" ]; then
        return 1
    fi
    if [ ! -f "$CONF_BAK" ] && [ ! -f "$CONF_ABSENT" ]; then
        if [ -f "$HALD8_COLOR_CONF" ]; then
            f3_atomic_copy "$HALD8_COLOR_CONF" "$CONF_BAK" || return 1
        else
            : > "$CONF_ABSENT" || return 1
        fi
    fi
    if [ -d "$SHARED_HALD8_COLOR_DIR" ] && [ ! -f "$SCONF_BAK" ] && [ ! -f "$SCONF_ABSENT" ]; then
        if [ -L "$SHARED_HALD8_COLOR_CONF" ] || [ -p "$SHARED_HALD8_COLOR_CONF" ]; then
            return 1
        fi
        if [ -f "$SHARED_HALD8_COLOR_CONF" ]; then
            f3_atomic_copy "$SHARED_HALD8_COLOR_CONF" "$SCONF_BAK" || return 1
        else
            : > "$SCONF_ABSENT" || return 1
        fi
    fi

    f3_atomic_copy "$_dp_src" "${CUSTOM_LUT_DIR}/${_dp_name}" || return 1
    f3_atomic_copy "$_dp_xiso" "${ACTIVE_OVL_DIR}/${_dp_tier}.xiso" || return 1
    f3_atomic_write "$DEPLOYED_REC" "$_dp_name" || return 1
    f3_write_hald8_color_conf "$HALD8_COLOR_CONF" "$_dp_name" || return 1
    if [ -d "$SHARED_HALD8_COLOR_DIR" ]; then
        f3_write_hald8_color_conf "$SHARED_HALD8_COLOR_CONF" "$_dp_name" || return 1
    fi
    F3_LAST_DEPLOYED_NAME="$_dp_name"
    F3_LAST_DEPLOYED_SHA="$(f3_sha256_file "${CUSTOM_LUT_DIR}/${_dp_name}")"
    return 0
}

F3_LAST_DEPLOYED_NAME=""
F3_LAST_DEPLOYED_SHA=""

if [ "$ACTION" = "status" ]; then
    _st_fw="$(f3_sha256_file "$STOCK_ISP_FW" || printf 'missing')"
    _st_dep="none"
    if [ -f "$DEPLOYED_REC" ] && [ ! -L "$DEPLOYED_REC" ] && [ ! -p "$DEPLOYED_REC" ]; then
        IFS= read -r _st_dep < "$DEPLOYED_REC" 2>/dev/null || _st_dep="none"
    fi
    printf 'F3A_STATUS deployed=%s stock_isp_fw_sha=%s open_imaging_dir=%s\n' "$_st_dep" "$_st_fw" "$OPEN_IMG_DIR"
    printf 'BATCH2B_F3A_RESULT=PASS action=status\n'
    exit 0
fi

if [ "$ACTION" = "rollback" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_RUN f3a rollback would clear staged open LUTs and restore %s\n' "$HALD8_COLOR_CONF"
        printf 'BATCH2B_F3A_RESULT=PASS action=rollback dry_run=1\n'
        exit 0
    fi
    _fw_pre="$(f3_sha256_file "$STOCK_ISP_FW")" || {
        printf 'BATCH2B_F3A_RESULT=FAIL action=rollback reason=missing_stock_isp_firmware\n'
        exit 1
    }
    if ! f3_rollback_all; then
        printf 'BATCH2B_F3A_RESULT=FAIL action=rollback reason=rollback_failed\n'
        exit 1
    fi
    _fw_post="$(f3_sha256_file "$STOCK_ISP_FW")" || {
        printf 'BATCH2B_F3A_RESULT=FAIL action=rollback reason=post_stock_isp_firmware_missing\n'
        exit 1
    }
    if [ "$_fw_pre" != "$_fw_post" ]; then
        printf 'BATCH2B_F3A_RESULT=FAIL action=rollback reason=stock_isp_firmware_modified\n'
        exit 1
    fi
    printf 'BATCH2B_F3A_RESULT=PASS action=rollback isp_fw_invariant=1\n'
    exit 0
fi

# Capture stock isp_firmware read-only baseline hash
ISP_FW_PRE_SHA="$(f3_sha256_file "$STOCK_ISP_FW")" || {
    printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=missing_or_unsafe_stock_isp_firmware\n' "$ACTION"
    exit 1
}

if ! f3_verify_all_tiers; then
    printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=open_lut_tier_verification_failed\n' "$ACTION"
    exit 1
fi

if [ "$ACTION" = "preflight" ] || [ "$ACTION" = "verify-all" ]; then
    printf 'BATCH2B_F3A_RESULT=PASS action=%s tiers=3/3 isp_fw_invariant=1\n' "$ACTION"
    exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY_RUN f3a: action=%s preset=%s format=%s open_imaging_dir=%s\n' "$ACTION" "$PRESET" "$LUT_FORMAT" "$OPEN_IMG_DIR"
    printf 'BATCH2B_F3A_RESULT=PASS action=%s dry_run=1 tiers=3/3\n' "$ACTION"
    exit 0
fi

F3_NEED_RESTORE=1
f3_on_exit() {
    if [ "$F3_NEED_RESTORE" -eq 1 ]; then
        F3_NEED_RESTORE=0
        f3_rollback_all >/dev/null 2>&1 || true
    fi
}
f3_on_sig() {
    trap '' INT TERM
    f3_on_exit
    exit 130
}
trap f3_on_exit EXIT
trap f3_on_sig INT TERM

if [ "$ACTION" = "deploy" ]; then
    if ! f3_deploy_preset "$PRESET" "$LUT_FORMAT"; then
        f3_on_exit
        printf 'BATCH2B_F3A_RESULT=FAIL action=deploy reason=deploy_failed\n'
        exit 1
    fi
    ISP_FW_POST_SHA="$(f3_sha256_file "$STOCK_ISP_FW")"
    if [ "$ISP_FW_PRE_SHA" != "$ISP_FW_POST_SHA" ]; then
        f3_on_exit
        printf 'BATCH2B_F3A_RESULT=FAIL action=deploy reason=stock_isp_firmware_modified\n'
        exit 1
    fi
    F3_NEED_RESTORE=0
    printf 'BATCH2B_F3A_RESULT=PASS action=deploy preset=%s lut=%s sha=%s isp_fw_invariant=1\n' \
        "$PRESET" "$F3_LAST_DEPLOYED_NAME" "$F3_LAST_DEPLOYED_SHA"
    exit 0
fi

# ACTION == capture-evidence or run: reversible A/B cycle across preset(s) + automatic rollback

_ev_tsv=""
if [ -n "$EVIDENCE_DIR" ]; then
    mkdir -p "$EVIDENCE_DIR" 2>/dev/null || { printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=mkdir_evidence_failed\n' "$ACTION"; exit 1; }
    _ev_tsv="${EVIDENCE_DIR}/f3a_capture_evidence.tsv"
    if ! f3_is_safe_reg "$_ev_tsv"; then
        printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=unsafe_evidence_tsv\n' "$ACTION"
        exit 1
    fi
    printf 'phase\tpreset\tlut_format\tlut_file\tlut_sha256\tisp_fw_sha256\n' > "$_ev_tsv"
    printf 'baseline_stock\tstock\tnone\tnone\tnone\t%s\n' "$ISP_FW_PRE_SHA" >> "$_ev_tsv"
fi

if [ "$ACTION" = "capture-evidence" ]; then
    _tier_list="open_warm_editorial open_cool_cinema open_neutral_baseline"
else
    _tier_list="$PRESET"
fi

for _t_cur in $_tier_list; do
    if ! f3_deploy_preset "$_t_cur" "$LUT_FORMAT"; then
        printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=deploy_tier_failed tier=%s\n' "$ACTION" "$_t_cur"
        exit 1
    fi
    if [ ! -f "${CUSTOM_LUT_DIR}/${F3_LAST_DEPLOYED_NAME}" ] || ! grep -qaE "^custom_lut=${F3_LAST_DEPLOYED_NAME}$" "$HALD8_COLOR_CONF"; then
        printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=deploy_verify_failed tier=%s\n' "$ACTION" "$_t_cur"
        exit 1
    fi
    if [ -n "$_ev_tsv" ]; then
        printf 'deployed\t%s\t%s\t%s\t%s\t%s\n' \
            "$_t_cur" "$LUT_FORMAT" "$F3_LAST_DEPLOYED_NAME" "$F3_LAST_DEPLOYED_SHA" "$ISP_FW_PRE_SHA" >> "$_ev_tsv"
    fi
done

if ! f3_rollback_all; then
    F3_NEED_RESTORE=0
    printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=post_rollback_failed\n' "$ACTION"
    exit 1
fi
F3_NEED_RESTORE=0

ISP_FW_POST_SHA="$(f3_sha256_file "$STOCK_ISP_FW")"
if [ "$ISP_FW_PRE_SHA" != "$ISP_FW_POST_SHA" ]; then
    printf 'BATCH2B_F3A_RESULT=FAIL action=%s reason=stock_isp_firmware_modified\n' "$ACTION"
    exit 1
fi
if [ -n "$_ev_tsv" ]; then
    printf 'restored_stock\tstock\tnone\tnone\tnone\t%s\n' "$ISP_FW_POST_SHA" >> "$_ev_tsv"
fi

printf 'BATCH2B_F3A_RESULT=PASS action=%s tiers=3/3 isp_fw_invariant=1 restored=1\n' "$ACTION"
exit 0
