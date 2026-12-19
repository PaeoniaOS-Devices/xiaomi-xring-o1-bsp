#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun_readahead_stage.sh - Two-Stage Dynamic Block Read-Ahead Controller (FS P0-4)
#
# Resolves the userdata parent block device dynamically via:
#   readlink -f /dev/block/by-name/userdata (with bootdevice fallback & sysfs parent lookup)
# immune to async SCSI UFS LUN probe reordering (sdc <-> sdd).
#
# Stage A (`early-fs` / `fs`):
#   - `/sys/block/dm-*/queue/read_ahead_kb`        <= 2048 (2 MiB sequential cold-boot burst)
#   - `/sys/block/<userdata_disk>/queue/read_ahead_kb` <= 2048 (single write, no hardcoded sdc)
# Stage B (`param:bootevent.boot.completed=true`):
#   - `/sys/block/dm-*/queue/read_ahead_kb`        <= 128  (2 x 64 KiB pcluster, zero 16x read amp)
#   - `/sys/block/<userdata_disk>/queue/read_ahead_kb` <= 256  (single parent-queue write; invalid
#                                                               sdc86/sdd86 partition queues removed)
#   - `/sys/block/zram0/queue/read_ahead_kb`       <= 0    (single-page swapin)
#
# Strictly POSIX /bin/sh & Toybox compliant (zero awk/sed/tr/expr/perl/local/bashisms).

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

RA_SYS_ROOT="${DIJUN_SYS_ROOT:-}"
RA_DRY_RUN=1
RA_ACTION=""
RA_STAGE=""
RA_RESOLVED_PART=""
RA_RESOLVED_DISK=""

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    RA_DRY_RUN=1
fi

ra_usage() {
    _tb cat <<'EOF'
Usage:
  dijun_readahead_stage.sh [--dry-run|--apply] [--sys-root <dir>] --stage <early-fs|boot-completed>
  dijun_readahead_stage.sh [--sys-root <dir>] --status
  dijun_readahead_stage.sh --self-test <mock_dir>
EOF
}

ra_is_dry() {
    if [ "${FORCE_DRY_RUN:-0}" = "1" ] || [ "$RA_DRY_RUN" -eq 1 ]; then
        return 0
    fi
    return 1
}

ra_normalize_sys_root() {
    _nsr_v="$1"
    while :; do
        case "$_nsr_v" in
            "")
                _tb printf ''
                return 0
                ;;
            "/")
                _tb printf ''
                return 0
                ;;
            */)
                _nsr_v="${_nsr_v%/}"
                ;;
            *)
                _tb printf '%s' "$_nsr_v"
                return 0
                ;;
        esac
    done
}

ra_is_safe_token() {
    _rst_val="$1"
    case "$_rst_val" in
        ""|"."|".."|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
            return 1
            ;;
    esac
    return 0
}

ra_read_line() {
    _rrl_p="$1"
    if [ -r "$_rrl_p" ]; then
        IFS= read -r _rrl_v < "$_rrl_p" || true
        _tb printf '%s' "$_rrl_v"
    fi
}

ra_write_node() {
    _rwn_rel="$1"
    _rwn_val="$2"
    _rwn_full="${RA_SYS_ROOT}${_rwn_rel}"
    if ra_is_dry; then
        _tb printf 'DRY_WRITE %s <= %s\n' "$_rwn_full" "$_rwn_val"
        return 0
    fi
    if [ -w "$_rwn_full" ] || [ -f "$_rwn_full" ]; then
        { _tb printf '%s\n' "$_rwn_val" > "$_rwn_full"; } 2>/dev/null || return 1
        _tb printf 'WRITE_OK %s <= %s\n' "$_rwn_full" "$_rwn_val"
        return 0
    fi
    return 1
}

ra_strip_root_prefix() {
    _srp_path="$1"
    _srp_root="${RA_SYS_ROOT%/}"
    if [ -n "$_srp_root" ]; then
        case "$_srp_path" in
            "$_srp_root"/*)
                _tb printf '%s' "${_srp_path#"$_srp_root"}"
                return 0
                ;;
        esac
    fi
    _tb printf '%s' "$_srp_path"
}

ra_is_under_root() {
    _iur_path="$1"
    _iur_root="$2"
    [ -n "$_iur_root" ] || return 0
    case "$_iur_path" in
        "$_iur_root"/*|"$_iur_root")
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

ra_canon_within_root() {
    _cwr_path="$1"
    _cwr_root="$2"
    _cwr_dir="${_cwr_path%/*}"
    _cwr_base="${_cwr_path##*/}"
    [ -n "$_cwr_dir" ] || _cwr_dir="/"
    if [ -z "$_cwr_base" ] || [ "$_cwr_base" = "." ] || [ "$_cwr_base" = ".." ]; then
        _cwr_full=$(_tb readlink -f "$_cwr_path" 2>/dev/null || true)
        [ -n "$_cwr_full" ] || return 1
        ra_is_under_root "$_cwr_full" "$_cwr_root" || return 1
        _tb printf '%s' "$_cwr_full"
        return 0
    fi
    _cwr_cdir=$(_tb readlink -f "$_cwr_dir" 2>/dev/null || true)
    [ -n "$_cwr_cdir" ] || return 1
    _cwr_cdir="${_cwr_cdir%/}"
    if [ -z "$_cwr_cdir" ]; then
        _cwr_out="/${_cwr_base}"
    else
        _cwr_out="${_cwr_cdir}/${_cwr_base}"
    fi
    ra_is_under_root "$_cwr_out" "$_cwr_root" || return 1
    _tb printf '%s' "$_cwr_out"
    return 0
}

ra_resolve_dev_link() {
    _rdl_cur="$1"
    _rdl_hops=0
    _rdl_canon_root=""
    if [ -n "$RA_SYS_ROOT" ]; then
        _rdl_canon_root=$(_tb readlink -f "$RA_SYS_ROOT" 2>/dev/null || _tb printf '%s' "$RA_SYS_ROOT")
        _rdl_canon_root=$(ra_normalize_sys_root "$_rdl_canon_root")
    fi

    _rdl_cur=$(ra_canon_within_root "$_rdl_cur" "$_rdl_canon_root" 2>/dev/null || true)
    [ -n "$_rdl_cur" ] || return 1

    while [ "$_rdl_hops" -lt 8 ]; do
        if [ -L "$_rdl_cur" ]; then
            _rdl_raw=$(_tb readlink "$_rdl_cur" 2>/dev/null || true)
            [ -n "$_rdl_raw" ] || return 1
            case "$_rdl_raw" in
                */)
                    return 1
                    ;;
                /*)
                    _rdl_next="${_rdl_canon_root}${_rdl_raw}"
                    ;;
                *)
                    _rdl_dir="${_rdl_cur%/*}"
                    [ -n "$_rdl_dir" ] || _rdl_dir="/"
                    if [ "$_rdl_dir" = "/" ]; then
                        _rdl_next="/${_rdl_raw}"
                    else
                        _rdl_next="${_rdl_dir}/${_rdl_raw}"
                    fi
                    ;;
            esac
            _rdl_cur=$(ra_canon_within_root "$_rdl_next" "$_rdl_canon_root" 2>/dev/null || true)
            [ -n "$_rdl_cur" ] || return 1
            if [ -L "$_rdl_cur" ]; then
                _rdl_hops=$((_rdl_hops + 1))
                continue
            fi
            if [ -n "$_rdl_canon_root" ]; then
                _rdl_cur="${_rdl_cur#"$_rdl_canon_root"}"
            fi
            _tb printf '%s' "$_rdl_cur"
            return 0
        elif [ -e "$_rdl_cur" ]; then
            if [ -n "$_rdl_canon_root" ]; then
                _rdl_cur="${_rdl_cur#"$_rdl_canon_root"}"
            fi
            _tb printf '%s' "$_rdl_cur"
            return 0
        else
            return 1
        fi
    done
    return 1
}

ra_extract_dev_part() {
    _edp_norm="$1"
    _edp_part=""
    case "$_edp_norm" in
        /dev/block/*)
            _edp_part="${_edp_norm#/dev/block/}"
            ;;
        /dev/*)
            _edp_part="${_edp_norm#/dev/}"
            ;;
        *)
            return 1
            ;;
    esac
    case "$_edp_part" in
        */*)
            return 1
            ;;
    esac
    ra_is_safe_token "$_edp_part" || return 1
    _tb printf '%s' "$_edp_part"
    return 0
}

ra_parent_from_sysfs() {
    _pfs_part="$1"
    _pfs_cls="${RA_SYS_ROOT}/sys/class/block/${_pfs_part}"
    _pfs_bdir="${RA_SYS_ROOT}/sys/block"
    _pfs_canon_root=""
    if [ -n "$RA_SYS_ROOT" ]; then
        _pfs_canon_root=$(_tb readlink -f "$RA_SYS_ROOT" 2>/dev/null || _tb printf '%s' "${RA_SYS_ROOT%/}")
        _pfs_canon_root="${_pfs_canon_root%/}"
    fi

    # 1) Canonical sysfs partition symlink/path: /sys/class/block/<part> -> .../block/<disk>/<part>
    if [ -L "$_pfs_cls" ] || [ -d "$_pfs_cls" ]; then
        _pfs_target=""
        if [ -L "$_pfs_cls" ]; then
            _pfs_raw=$(_tb readlink "$_pfs_cls" 2>/dev/null || true)
            case "$_pfs_raw" in
                /*)
                    if [ -n "$RA_SYS_ROOT" ]; then
                        _pfs_cand_dir=$(_tb readlink -f "${_pfs_canon_root}${_pfs_raw}" 2>/dev/null || true)
                        if [ -n "$_pfs_cand_dir" ] && ra_is_under_root "$_pfs_cand_dir" "$_pfs_canon_root" && [ -d "$_pfs_cand_dir" ]; then
                            _pfs_target="$_pfs_cand_dir"
                        fi
                    else
                        _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || true)
                    fi
                    ;;
                *)
                    _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || true)
                    if [ -n "$_pfs_canon_root" ] && [ -n "$_pfs_target" ]; then
                        ra_is_under_root "$_pfs_target" "$_pfs_canon_root" || _pfs_target=""
                    fi
                    ;;
            esac
        else
            _pfs_target=$(_tb readlink -f "$_pfs_cls" 2>/dev/null || _tb printf '%s' "$_pfs_cls")
            if [ -n "$_pfs_canon_root" ] && [ -n "$_pfs_target" ]; then
                ra_is_under_root "$_pfs_target" "$_pfs_canon_root" || _pfs_target=""
            fi
        fi
        while :; do
            case "$_pfs_target" in
                ""|"/") break ;;
                */) _pfs_target="${_pfs_target%/}" ;;
                *) break ;;
            esac
        done
        if [ -n "$_pfs_target" ] && [ -f "${_pfs_target}/partition" ]; then
            _pfs_up="${_pfs_target%/*}"
            _pfs_cand="${_pfs_up##*/}"
            if ra_is_safe_token "$_pfs_cand" && [ "$_pfs_cand" != "block" ] && [ -d "${_pfs_bdir}/${_pfs_cand}/queue" ]; then
                _tb printf '%s' "$_pfs_cand"
                return 0
            fi
        fi
    fi

    # 2) Direct /sys/block/<disk>/<part> hierarchy check
    if [ -d "$_pfs_bdir" ]; then
        for _pfs_entry in "$_pfs_bdir"/*/"$_pfs_part"; do
            [ -d "$_pfs_entry" ] || continue
            _pfs_up="${_pfs_entry%/*}"
            _pfs_cand="${_pfs_up##*/}"
            if ra_is_safe_token "$_pfs_cand" && [ -d "${_pfs_bdir}/${_pfs_cand}/queue" ]; then
                _tb printf '%s' "$_pfs_cand"
                return 0
            fi
        done
    fi

    # 3) Whole block device (unpartitioned disk or dm-*)
    if [ -d "${_pfs_bdir}/${_pfs_part}/queue" ]; then
        _tb printf '%s' "$_pfs_part"
        return 0
    fi

    # 4) Conservative SCSI sd[a-z]+[0-9]+ suffix strip only if target queue dir exists
    case "$_pfs_part" in
        sd[a-z]*[0-9])
            _pfs_cand="$_pfs_part"
            while :; do
                case "$_pfs_cand" in
                    *[0-9]) _pfs_cand="${_pfs_cand%[0-9]}" ;;
                    *) break ;;
                esac
            done
            case "$_pfs_cand" in
                sd[a-z]|sd[a-z][a-z]|sd[a-z][a-z][a-z])
                    if [ -d "${_pfs_bdir}/${_pfs_cand}/queue" ]; then
                        _tb printf '%s' "$_pfs_cand"
                        return 0
                    fi
                    ;;
            esac
            ;;
    esac

    return 1
}

ra_resolve_userdata_parent() {
    RA_RESOLVED_PART=""
    RA_RESOLVED_DISK=""
    for _rup_rel in \
        "/dev/block/by-name/userdata" \
        "/dev/block/bootdevice/by-name/userdata" \
        "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"; do
        _rup_link="${RA_SYS_ROOT}${_rup_rel}"
        if [ -L "$_rup_link" ] || [ -e "$_rup_link" ]; then
            _rup_target=$(ra_resolve_dev_link "$_rup_link" 2>/dev/null || true)
            [ -n "$_rup_target" ] || continue
            _rup_norm=$(ra_strip_root_prefix "$_rup_target")
            _rup_part=$(ra_extract_dev_part "$_rup_norm" 2>/dev/null || true)
            [ -n "$_rup_part" ] || continue
            RA_RESOLVED_PART="$_rup_part"
            _rup_disk=$(ra_parent_from_sysfs "$_rup_part" 2>/dev/null || true)
            if [ -n "$_rup_disk" ]; then
                RA_RESOLVED_DISK="$_rup_disk"
                return 0
            fi
            continue
        fi
    done
    return 1
}

ra_apply_early_fs() {
    _bdir="${RA_SYS_ROOT}/sys/block"
    _dm_cnt=0
    _ud_disk="none"
    _ud_ra="skipped"
    _ud_is_dm=0

    if ra_resolve_userdata_parent; then
        _ud_disk="$RA_RESOLVED_DISK"
    fi

    if [ -d "$_bdir" ]; then
        for _dm in "$_bdir"/dm-*; do
            [ -d "$_dm" ] || continue
            _dm_bn="${_dm##*/}"
            ra_is_safe_token "$_dm_bn" || continue
            if ra_write_node "/sys/block/${_dm_bn}/queue/read_ahead_kb" "2048"; then
                _dm_cnt=$((_dm_cnt + 1))
                if [ "$_dm_bn" = "$_ud_disk" ]; then
                    _ud_is_dm=1
                    _ud_ra="2048"
                fi
            fi
        done
        if [ "$_ud_disk" != "none" ] && [ "$_ud_is_dm" -eq 0 ] && [ -d "${_bdir}/${_ud_disk}/queue" ]; then
            if ra_write_node "/sys/block/${_ud_disk}/queue/read_ahead_kb" "2048"; then
                _ud_ra="2048"
            fi
        fi
    elif ra_is_dry; then
        ra_write_node "/sys/block/dm-0/queue/read_ahead_kb" "2048" || true
        if [ "$_ud_disk" != "none" ]; then
            ra_write_node "/sys/block/${_ud_disk}/queue/read_ahead_kb" "2048" || true
            _ud_ra="2048"
        fi
    fi

    _tb printf 'DIJUN_RA_STAGE_DONE stage=early-fs dm_count=%s dm_ra=2048 userdata_disk=%s userdata_ra=%s\n' \
        "$_dm_cnt" "$_ud_disk" "$_ud_ra"
}

ra_apply_boot_completed() {
    _bdir="${RA_SYS_ROOT}/sys/block"
    _dm_cnt=0
    _ud_disk="none"
    _ud_ra="skipped"
    _ud_is_dm=0
    _zram_ra="skipped"

    if ra_resolve_userdata_parent; then
        _ud_disk="$RA_RESOLVED_DISK"
    fi

    if [ -d "$_bdir" ]; then
        for _dm in "$_bdir"/dm-*; do
            [ -d "$_dm" ] || continue
            _dm_bn="${_dm##*/}"
            ra_is_safe_token "$_dm_bn" || continue
            if [ "$_dm_bn" = "$_ud_disk" ]; then
                if ra_write_node "/sys/block/${_dm_bn}/queue/read_ahead_kb" "256"; then
                    _dm_cnt=$((_dm_cnt + 1))
                    _ud_is_dm=1
                    _ud_ra="256"
                fi
            elif ra_write_node "/sys/block/${_dm_bn}/queue/read_ahead_kb" "128"; then
                _dm_cnt=$((_dm_cnt + 1))
            fi
        done
        if [ "$_ud_disk" != "none" ] && [ "$_ud_is_dm" -eq 0 ] && [ -d "${_bdir}/${_ud_disk}/queue" ]; then
            if ra_write_node "/sys/block/${_ud_disk}/queue/read_ahead_kb" "256"; then
                _ud_ra="256"
            fi
        fi
        if [ -d "${_bdir}/zram0/queue" ]; then
            if ra_write_node "/sys/block/zram0/queue/read_ahead_kb" "0"; then
                _zram_ra="0"
            fi
        fi
    elif ra_is_dry; then
        ra_write_node "/sys/block/dm-0/queue/read_ahead_kb" "128" || true
        if [ "$_ud_disk" != "none" ]; then
            ra_write_node "/sys/block/${_ud_disk}/queue/read_ahead_kb" "256" || true
            _ud_ra="256"
        fi
        ra_write_node "/sys/block/zram0/queue/read_ahead_kb" "0" || true
        _zram_ra="0"
    fi

    _tb printf 'DIJUN_RA_STAGE_DONE stage=boot-completed dm_count=%s dm_ra=128 userdata_disk=%s userdata_ra=%s zram0_ra=%s\n' \
        "$_dm_cnt" "$_ud_disk" "$_ud_ra" "$_zram_ra"
}

ra_show_status() {
    _st_disk="none"
    _st_part="none"
    _st_ud_ra=""
    if ra_resolve_userdata_parent; then
        _st_disk="$RA_RESOLVED_DISK"
        _st_part="$RA_RESOLVED_PART"
        _st_ud_ra=$(ra_read_line "${RA_SYS_ROOT}/sys/block/${_st_disk}/queue/read_ahead_kb")
    elif [ -n "$RA_RESOLVED_PART" ]; then
        _st_part="$RA_RESOLVED_PART"
    fi
    _tb printf 'dm0_ra=%s\n' "$(ra_read_line "${RA_SYS_ROOT}/sys/block/dm-0/queue/read_ahead_kb")"
    _tb printf 'userdata_part=%s\n' "$_st_part"
    _tb printf 'userdata_disk=%s\n' "$_st_disk"
    _tb printf 'userdata_ra=%s\n' "$_st_ud_ra"
    _tb printf 'zram0_ra=%s\n' "$(ra_read_line "${RA_SYS_ROOT}/sys/block/zram0/queue/read_ahead_kb")"
    _tb printf 'DIJUN_RA_STATUS_DONE\n'
}

ra_selftest_one_disk() {
    _sod_root="$1"
    _sod_disk="$2"
    _sod_other="$3"
    _sod_part="${_sod_disk}86"

    _tb mkdir -p "$_sod_root/dev/block/by-name" \
             "$_sod_root/sys/block/dm-0/queue" \
             "$_sod_root/sys/block/dm-5/queue" \
             "$_sod_root/sys/block/${_sod_disk}/queue" \
             "$_sod_root/sys/block/${_sod_other}/queue" \
             "$_sod_root/sys/block/zram0/queue" \
             "$_sod_root/sys/devices/soc/e1a40000.dwc_ufs/block/${_sod_disk}/${_sod_part}" \
             "$_sod_root/sys/class/block"

    : > "$_sod_root/sys/devices/soc/e1a40000.dwc_ufs/block/${_sod_disk}/${_sod_part}/partition"
    _tb ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/${_sod_disk}/${_sod_part}" \
           "$_sod_root/sys/class/block/${_sod_part}"
    _tb ln -sf "/dev/block/${_sod_part}" "$_sod_root/dev/block/by-name/userdata"

    _tb printf '128\n' > "$_sod_root/sys/block/dm-0/queue/read_ahead_kb"
    _tb printf '128\n' > "$_sod_root/sys/block/dm-5/queue/read_ahead_kb"
    _tb printf '128\n' > "$_sod_root/sys/block/${_sod_disk}/queue/read_ahead_kb"
    _tb printf '999\n' > "$_sod_root/sys/block/${_sod_other}/queue/read_ahead_kb"
    _tb printf '128\n' > "$_sod_root/sys/block/zram0/queue/read_ahead_kb"

    RA_SYS_ROOT="$_sod_root"
    ra_apply_early_fs >/dev/null
    if ! ra_is_dry; then
        [ "$(ra_read_line "$_sod_root/sys/block/dm-0/queue/read_ahead_kb")" = "2048" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/dm-5/queue/read_ahead_kb")" = "2048" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/${_sod_disk}/queue/read_ahead_kb")" = "2048" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/${_sod_other}/queue/read_ahead_kb")" = "999" ] || return 1
    fi

    ra_apply_boot_completed >/dev/null
    if ! ra_is_dry; then
        [ "$(ra_read_line "$_sod_root/sys/block/dm-0/queue/read_ahead_kb")" = "128" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/dm-5/queue/read_ahead_kb")" = "128" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/${_sod_disk}/queue/read_ahead_kb")" = "256" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/${_sod_other}/queue/read_ahead_kb")" = "999" ] || return 1
        [ "$(ra_read_line "$_sod_root/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || return 1
    fi
    return 0
}

ra_run_selftest() {
    _st="$1"
    RA_DRY_RUN=0
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        RA_DRY_RUN=1
    fi

    ra_selftest_one_disk "$_st/case_sdc" "sdc" "sdd" || return 1
    ra_selftest_one_disk "$_st/case_sdd" "sdd" "sdc" || return 1

    # Fail-Safe when by-name/userdata is absent: touch neither sdc nor sdd
    _tb mkdir -p "$_st/case_missing/sys/block/dm-0/queue" \
             "$_st/case_missing/sys/block/sdc/queue" \
             "$_st/case_missing/sys/block/sdd/queue" \
             "$_st/case_missing/sys/block/zram0/queue"
    _tb printf '128\n' > "$_st/case_missing/sys/block/dm-0/queue/read_ahead_kb"
    _tb printf '777\n' > "$_st/case_missing/sys/block/sdc/queue/read_ahead_kb"
    _tb printf '888\n' > "$_st/case_missing/sys/block/sdd/queue/read_ahead_kb"
    _tb printf '128\n' > "$_st/case_missing/sys/block/zram0/queue/read_ahead_kb"
    RA_SYS_ROOT="$_st/case_missing"
    ra_apply_boot_completed >/dev/null
    if ! ra_is_dry; then
        [ "$(ra_read_line "$_st/case_missing/sys/block/sdc/queue/read_ahead_kb")" = "777" ] || return 1
        [ "$(ra_read_line "$_st/case_missing/sys/block/sdd/queue/read_ahead_kb")" = "888" ] || return 1
        [ "$(ra_read_line "$_st/case_missing/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || return 1
    fi

    _tb printf 'DIJUN_READAHEAD_STAGE_SELFTEST_PASS cases=sdc,sdd,missing stages=early-fs:2048->boot-completed:128,256,0\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            RA_DRY_RUN=1
            shift
            ;;
        --apply)
            if [ "${FORCE_DRY_RUN:-0}" != "1" ]; then
                RA_DRY_RUN=0
            fi
            shift
            ;;
        --sys-root=*)
            RA_SYS_ROOT="${1#--sys-root=}"
            shift
            ;;
        --sys-root)
            [ $# -ge 2 ] || { ra_usage >&2; exit 2; }
            RA_SYS_ROOT="$2"
            shift 2
            ;;
        --stage=*)
            RA_ACTION="stage"
            RA_STAGE="${1#--stage=}"
            shift
            ;;
        --stage)
            [ $# -ge 2 ] || { ra_usage >&2; exit 2; }
            RA_ACTION="stage"
            RA_STAGE="$2"
            shift 2
            ;;
        --status)
            RA_ACTION="status"
            shift
            ;;
        --self-test)
            [ $# -ge 2 ] || { ra_usage >&2; exit 2; }
            _st_arg=$(ra_normalize_sys_root "$2")
            if [ -z "$_st_arg" ]; then
                echo "Invalid --self-test directory: '$2'" >&2
                ra_usage >&2
                exit 2
            fi
            ra_run_selftest "$_st_arg"
            exit 0
            ;;
        -h|--help)
            ra_usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            ra_usage >&2
            exit 2
            ;;
    esac
done

RA_SYS_ROOT=$(ra_normalize_sys_root "$RA_SYS_ROOT")

case "$RA_ACTION" in
    stage)
        case "$RA_STAGE" in
            early-fs|fs|stage-a)
                ra_apply_early_fs
                ;;
            boot-completed|boot.completed|stage-b)
                ra_apply_boot_completed
                ;;
            *)
                echo "Unknown stage: $RA_STAGE" >&2
                ra_usage >&2
                exit 2
                ;;
        esac
        ;;
    status)
        ra_show_status
        ;;
    *)
        ra_usage >&2
        exit 2
        ;;
esac
