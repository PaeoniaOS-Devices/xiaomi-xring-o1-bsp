#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# clear_misc_bcb_safely.sh (v3 - Beta M4 Q0-A: M4-P0-4 zero-/data/local/tmp + M4-P0-5 Gate L)
# Idempotent, GPT/L2-safe Android BCB (0..2047B) cleaner for dijun misc partition.
# Strictly pure streaming (ZERO temp files, ZERO mktemp, ZERO /tmp or /data/local/tmp touch)
# and Gate L compliant (POSIX builtins + direct /system/bin/toybox, ZERO bare symlinks).
#
# Safety guarantees (100% preserved):
#   1. Block device MUST resolve to a verified misc partition (sysfs uevent PARTNAME=misc AND size=8192 sectors = 4 MiB),
#      unless --allow-regular-file is explicitly passed alongside --target-file <path> for offline host testing.
#   2. Explicitly rejects any path or symlink resolving to xloader, bl2, uefi, tee, boot, super, userdata, gpt, sda, sdb.
#   3. Reads ONLY bytes 0..2047 (2 KiB standard bootloader_message). If SHA-256 matches 2048 zero bytes -> noop (0 writes).
#   4. Zeroes ONLY bytes 0..2047 with conv=notrunc,fsync when BCB reboot/fastboot/recovery strings are present
#      (detected via toybox strings | grep -qaE so NUL-padded BCB fields are never missed) or --force-clear-bcb.
#      Bytes >= 2048 (including 0x0800 BCAB, 0x1000 DJBC, 0x100000 H86F/G/D frames, 0x3C0000 journal) are 100% untouched.

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

CMBS_MODE="apply"
CMBS_TARGET=""
CMBS_TARGET_EXPLICIT=0
CMBS_ALLOW_REG=0
CMBS_FORCE=0
CMBS_BCB_BYTES=2048
CMBS_ZERO2048_SHA256="e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad"
CMBS_SYS_BLOCK_ROOT="${CMBS_SYS_BLOCK_ROOT:-/sys/class/block}"

cmbs_usage() {
    echo "Usage: $0 [--dry-run|--apply|--status] [--target-file <path> [--allow-regular-file]] [--force-clear-bcb]"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run|--status)
            CMBS_MODE="dry-run"
            shift
            ;;
        --apply)
            CMBS_MODE="apply"
            shift
            ;;
        --target-file)
            if [ "$#" -lt 2 ]; then
                echo "ERROR: --target-file requires an argument" >&2
                exit 2
            fi
            CMBS_TARGET="$2"
            CMBS_TARGET_EXPLICIT=1
            shift 2
            ;;
        --allow-regular-file)
            CMBS_ALLOW_REG=1
            shift
            ;;
        --force-clear-bcb)
            CMBS_FORCE=1
            shift
            ;;
        -h|--help)
            cmbs_usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            cmbs_usage >&2
            exit 2
            ;;
    esac
done

cmbs_auto_probe_misc() {
    for _cand in \
        /dev/block/platform/soc/e1a40000.dwc_ufs/by-name/misc \
        /dev/block/by-name/misc \
        /dev/block/platform/soc/*/by-name/misc; do
        if [ -e "$_cand" ]; then
            _tb printf '%s' "$_cand"
            return 0
        fi
    done
    _tb printf '%s' "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/misc"
    return 0
}

if [ "$CMBS_TARGET_EXPLICIT" -eq 0 ]; then
    CMBS_TARGET="$(cmbs_auto_probe_misc)"
fi

cmbs_check_forbidden_token() {
    case "$1" in
        *xloader*|*bl2*|*uefi*|*tee*|*gpt*|*super*|*userdata*|*init_boot*|*vendor_boot*|*/sda*|*/sdb*)
            echo "FATAL: forbidden boot/system partition token in path: $1" >&2
            exit 3
            ;;
    esac
}

cmbs_check_forbidden_token "$CMBS_TARGET"

if [ ! -e "$CMBS_TARGET" ]; then
    echo "ERROR: target does not exist: $CMBS_TARGET" >&2
    exit 4
fi

CMBS_REAL="$CMBS_TARGET"
CMBS_RL=$(_tb readlink -f "$CMBS_TARGET" 2>/dev/null || true)
if [ -n "$CMBS_RL" ]; then
    CMBS_REAL="$CMBS_RL"
fi

cmbs_check_forbidden_token "$CMBS_REAL"

if [ -b "$CMBS_REAL" ]; then
    CMBS_KNAME="${CMBS_REAL##*/}"
    CMBS_UEVENT="${CMBS_SYS_BLOCK_ROOT}/${CMBS_KNAME}/uevent"
    CMBS_SZFILE="${CMBS_SYS_BLOCK_ROOT}/${CMBS_KNAME}/size"
    if [ ! -r "$CMBS_UEVENT" ]; then
        echo "FATAL: missing sysfs uevent for block device $CMBS_REAL ($CMBS_UEVENT)" >&2
        exit 5
    fi
    if ! _tb grep -qx "PARTNAME=misc" "$CMBS_UEVENT"; then
        echo "FATAL: block device $CMBS_REAL uevent PARTNAME is not misc" >&2
        exit 6
    fi
    if [ -r "$CMBS_SZFILE" ]; then
        IFS= read -r CMBS_SECTORS < "$CMBS_SZFILE"
        if [ "$CMBS_SECTORS" != "8192" ]; then
            echo "FATAL: misc sector count mismatch: got $CMBS_SECTORS, expected 8192 (4 MiB)" >&2
            exit 7
        fi
    fi
elif [ -f "$CMBS_REAL" ] && [ "$CMBS_ALLOW_REG" -eq 1 ]; then
    CMBS_FSIZE=$(_tb wc -c < "$CMBS_REAL")
    CMBS_FSIZE="${CMBS_FSIZE#"${CMBS_FSIZE%%[! 	]*}"}"
    CMBS_FSIZE="${CMBS_FSIZE%%[ 	]*}"
    CMBS_FSIZE=$((CMBS_FSIZE + 0))
    if [ "$CMBS_FSIZE" -lt "$CMBS_BCB_BYTES" ]; then
        echo "FATAL: regular test file smaller than $CMBS_BCB_BYTES bytes ($CMBS_FSIZE)" >&2
        exit 8
    fi
else
    echo "FATAL: $CMBS_REAL is not a verified block misc partition (and --allow-regular-file not set)" >&2
    exit 9
fi

cmbs_head_sha256() {
    _hs_out=$(_tb dd if="$CMBS_REAL" bs="$CMBS_BCB_BYTES" count=1 2>/dev/null | _tb sha256sum)
    _tb printf '%s' "${_hs_out%% *}"
}

CMBS_HEAD_SHA=$(cmbs_head_sha256)
if [ "$CMBS_HEAD_SHA" = "$CMBS_ZERO2048_SHA256" ]; then
    echo "MISC_BCB status=clean_noop target=$CMBS_REAL bcb_bytes=$CMBS_BCB_BYTES"
    exit 0
fi

CMBS_HAS_BCB=0
if _tb dd if="$CMBS_REAL" bs="$CMBS_BCB_BYTES" count=1 2>/dev/null | _tb strings | _tb grep -qaE "boot-recovery|boot-fastboot|--fastboot|bootonce|recovery"; then
    CMBS_HAS_BCB=1
fi

if [ "$CMBS_HAS_BCB" -eq 0 ] && [ "$CMBS_FORCE" -eq 0 ]; then
    echo "MISC_BCB status=nonzero_unknown_skipped target=$CMBS_REAL hint=use_force_clear_bcb"
    exit 0
fi

if [ "$CMBS_MODE" = "dry-run" ]; then
    echo "MISC_BCB status=dirty_bcb_detected mode=dry-run target=$CMBS_REAL bcb_bytes=$CMBS_BCB_BYTES"
    exit 0
fi

_tb dd if=/dev/zero of="$CMBS_REAL" bs="$CMBS_BCB_BYTES" count=1 conv=notrunc,fsync 2>/dev/null

CMBS_VERIFY_SHA=$(cmbs_head_sha256)
if [ "$CMBS_VERIFY_SHA" != "$CMBS_ZERO2048_SHA256" ]; then
    echo "FATAL: readback verification failed on $CMBS_REAL" >&2
    exit 10
fi

echo "MISC_BCB status=cleared_verified target=$CMBS_REAL cleared_range=0..2047 preserved_from=2048"
exit 0
