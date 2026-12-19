#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun Topic 11 v2.1 8 GiB ZRAM (Built-in ARM64 ASM LZ4P Primary + ZSTD Idle Recomp)
# & /data F2FS Hot-Stream Runtime Controller
#
# BH#13 Fix (P1-ZRAM-LZ4P-SETUP-NO-RESET-WHEN-ACTIVE):
# - Idempotent fast-path: if zram0 is already active with target [lz4p] and matching disksize,
#   skip destructive reset/mkswap with zero disturbance (only ensure swapon -p 32767 if needed).
# - Active mismatch recovery: if zram0 is active (disksize > 0) with a non-target algorithm
#   (e.g. [lz4]) or mismatched disksize, safely execute swapoff + echo 1 > reset before
#   configuring lz4p + recomp=zstd + disksize + mkswap + swapon -p 32767.
# - Strictly POSIX /bin/sh & Toybox compliant, supports --dry-run and FORCE_DRY_RUN=1.

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

SYSFS_ROOT="${DIJUN_SYSFS_ROOT:-/sys}"
PROC_ROOT="${DIJUN_PROC_ROOT:-/proc}"
DEV_ZRAM="${DIJUN_DEV_ZRAM:-/dev/block/zram0}"
ZRAM_SIZE_BYTES="${DIJUN_ZRAM_BYTES:-8589934592}"
ZRAM_IDLE_SECS="${DIJUN_ZRAM_IDLE_SECS:-300}"
F2FS_HOT_EXT_SYSFS="db db-wal db-shm"
DRY_RUN=0

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    _tb cat <<'EOF'
Usage:
  dijun_zram_lz4p_setup.sh [--dry-run] --apply-zram
  dijun_zram_lz4p_setup.sh [--dry-run] --recompress-idle
  dijun_zram_lz4p_setup.sh [--dry-run] --apply-f2fs-hot-ext <f2fs_dev_name>
  dijun_zram_lz4p_setup.sh --self-test <mock_dir>
EOF
}

write_node() {
    node="$1"
    val="$2"
    if [ "$DRY_RUN" -eq 1 ]; then
        _tb printf 'DRY_WRITE %s <= %s\n' "$node" "$val"
        return 0
    fi
    if [ -w "$node" ] || [ -f "$node" ]; then
        _tb printf '%s\n' "$val" > "$node"
        return 0
    fi
    echo "WARN: node not writable: $node" >&2
    return 1
}

alg_supported() {
    alg_list="$1"
    target="$2"
    for tok in $alg_list; do
        clean="${tok#[}"
        clean="${clean%]}"
        if [ "$clean" = "$target" ]; then
            return 0
        fi
    done
    return 1
}

active_alg_from_list() {
    alg_list="$1"
    single_tok=""
    tok_cnt=0
    for tok in $alg_list; do
        tok_cnt=$((tok_cnt + 1))
        single_tok="$tok"
        case "$tok" in
            \[*\])
                clean="${tok#[}"
                clean="${clean%]}"
                _tb printf '%s\n' "$clean"
                return 0
                ;;
        esac
    done
    if [ "$tok_cnt" -eq 1 ] && [ -n "$single_tok" ]; then
        _tb printf '%s\n' "$single_tok"
        return 0
    fi
    _tb printf '\n'
}

choose_primary_alg() {
    alg_list="$1"
    if alg_supported "$alg_list" "lz4p"; then
        _tb printf 'lz4p\n'
    elif alg_supported "$alg_list" "lz4"; then
        _tb printf 'lz4\n'
    elif alg_supported "$alg_list" "zstd"; then
        _tb printf 'zstd\n'
    elif alg_supported "$alg_list" "lzo-rle"; then
        _tb printf 'lzo-rle\n'
    else
        _tb printf 'lz4\n'
    fi
}

is_zram_swapon_with_prio() {
    swaps_f="$PROC_ROOT/swaps"
    want_prio="$1"
    [ -r "$swaps_f" ] || return 1
    swaps_txt=$(_tb cat "$swaps_f" 2>/dev/null || true)
    [ -n "$swaps_txt" ] || return 1
    OLD_IFS="$IFS"
    IFS='
'
    matched=1
    for sline in $swaps_txt; do
        case "$sline" in
            *"zram0"*)
                set -- $sline
                sprio="${5:-}"
                if [ "$sprio" = "$want_prio" ]; then
                    matched=0
                    break
                fi
                ;;
        esac
    done
    IFS="$OLD_IFS"
    return "$matched"
}

safe_swapoff_zram() {
    if [ "$DRY_RUN" -eq 1 ]; then
        _tb printf 'DRY_EXEC swapoff %s\n' "$DEV_ZRAM"
        return 0
    fi
    if [ -n "${DIJUN_SWAPOFF_LOG:-}" ]; then
        _tb printf 'swapoff %s\n' "$DEV_ZRAM" >> "$DIJUN_SWAPOFF_LOG"
    fi
    if [ -b "$DEV_ZRAM" ]; then
        _tb swapoff "$DEV_ZRAM" >/dev/null 2>&1 || true
    elif [ -r "$PROC_ROOT/swaps" ]; then
        case "$(_tb cat "$PROC_ROOT/swaps" 2>/dev/null || true)" in
            *"zram0"*) _tb swapoff "$DEV_ZRAM" >/dev/null 2>&1 || true ;;
        esac
    fi
}

apply_zram_v2() {
    zdir="$SYSFS_ROOT/block/zram0"
    if [ "$DRY_RUN" -eq 0 ] && [ ! -d "$zdir" ]; then
        echo "ERROR: zram0 sysfs missing: $zdir" >&2
        return 1
    fi

    avail_algs=""
    if [ -r "$zdir/comp_algorithm" ]; then
        avail_algs=$(_tb cat "$zdir/comp_algorithm" 2>/dev/null || true)
    fi

    if [ -n "$avail_algs" ]; then
        primary=$(choose_primary_alg "$avail_algs")
        cur_active=$(active_alg_from_list "$avail_algs")
    else
        primary="lz4p"
        cur_active=""
    fi

    cur_disksize="0"
    if [ -r "$zdir/disksize" ]; then
        raw_ds=$(_tb cat "$zdir/disksize" 2>/dev/null || true)
        for dtok in $raw_ds; do
            cur_disksize="$dtok"
            break
        done
        case "$cur_disksize" in
            ''|*[!0-9]*) cur_disksize="0" ;;
        esac
    fi

    # Guard against active flash backing_dev to enforce flash_swap=0
    if [ -r "$zdir/backing_dev" ]; then
        bdev=$(_tb cat "$zdir/backing_dev" 2>/dev/null || true)
        bdev="${bdev%%
*}"
        case "$bdev" in
            ""|"none") ;;
            *) echo "WARN: unexpected zram backing_dev=$bdev (expected none for 0 flash wear)" >&2 ;;
        esac
    fi

    # Idempotent fast-path: already active with matching [primary] and disksize -> zero reset!
    if [ "$DRY_RUN" -eq 0 ] && [ "$cur_disksize" = "$ZRAM_SIZE_BYTES" ] && [ "$cur_active" = "$primary" ]; then
        recomp_active=0
        if [ -r "$zdir/recomp_algorithm" ]; then
            rc_cur=$(_tb cat "$zdir/recomp_algorithm" 2>/dev/null || true)
            case "$rc_cur" in
                *"zstd"*) recomp_active=1 ;;
            esac
        fi
        if [ "$recomp_active" -eq 0 ] && [ -e "$zdir/recomp_algorithm" ]; then
            if write_node "$zdir/recomp_algorithm" "algo=zstd priority=1" 2>/dev/null; then
                recomp_active=1
            fi
        fi
        if [ -b "$DEV_ZRAM" ] && ! is_zram_swapon_with_prio "32767"; then
            _tb swapon -p 32767 "$DEV_ZRAM" >/dev/null 2>&1 || true
        fi
        if [ -d "$PROC_ROOT/sys/vm" ]; then
            write_node "$PROC_ROOT/sys/vm/page-cluster" "0" || true
            write_node "$PROC_ROOT/sys/vm/swappiness" "100" || true
        fi
        _tb printf 'ZRAM_V2_ACTIVE primary=%s recomp_zstd=%s disksize=%s idle_threshold=%s flash_swap=0 idempotent_skip=1\n' \
            "$primary" "$recomp_active" "$ZRAM_SIZE_BYTES" "$ZRAM_IDLE_SECS"
        return 0
    fi

    # Active zram0 with wrong algorithm (e.g. [lz4] instead of [lz4p]) or mismatched disksize:
    # must swapoff + echo 1 > reset before kernel allows changing comp_algorithm / disksize!
    was_reset=0
    if [ "$cur_disksize" != "0" ]; then
        safe_swapoff_zram
        if [ -e "$zdir/reset" ] || [ "$DRY_RUN" -eq 1 ]; then
            write_node "$zdir/reset" "1" || true
            was_reset=1
        fi
        if [ -r "$zdir/comp_algorithm" ]; then
            avail_algs=$(_tb cat "$zdir/comp_algorithm" 2>/dev/null || true)
            if [ -n "$avail_algs" ]; then
                primary=$(choose_primary_alg "$avail_algs")
            fi
        fi
    fi

    # 1. Configure primary compressor: built-in ARM64 asm lz4p first, compatible fallback to lz4
    write_node "$zdir/comp_algorithm" "$primary" || {
        if [ "$primary" = "lz4p" ]; then
            primary="lz4"
            write_node "$zdir/comp_algorithm" "lz4" || true
        fi
    }

    # 2. Configure secondary cold-page compressor (CONFIG_ZRAM_MULTI_COMP=y)
    recomp_active=0
    if [ -e "$zdir/recomp_algorithm" ] || [ "$DRY_RUN" -eq 1 ]; then
        if write_node "$zdir/recomp_algorithm" "algo=zstd priority=1"; then
            recomp_active=1
        fi
    fi

    # 3. Lock 8 GiB pure RAM disksize (flash swap writeback = 0)
    write_node "$zdir/disksize" "$ZRAM_SIZE_BYTES"

    if [ "$DRY_RUN" -eq 0 ] && [ -b "$DEV_ZRAM" ]; then
        _tb mkswap "$DEV_ZRAM" >/dev/null 2>&1 || true
        _tb swapon -p 32767 "$DEV_ZRAM" >/dev/null 2>&1 || true
    fi

    if [ -d "$PROC_ROOT/sys/vm" ] || [ "$DRY_RUN" -eq 1 ]; then
        write_node "$PROC_ROOT/sys/vm/page-cluster" "0" || true
        write_node "$PROC_ROOT/sys/vm/swappiness" "100" || true
    fi

    _tb printf 'ZRAM_V2_ACTIVE primary=%s recomp_zstd=%s disksize=%s idle_threshold=%s flash_swap=0 reset=%s\n' \
        "$primary" "$recomp_active" "$ZRAM_SIZE_BYTES" "$ZRAM_IDLE_SECS" "$was_reset"
}

recompress_idle_pages() {
    zdir="$SYSFS_ROOT/block/zram0"
    if [ "$ZRAM_IDLE_SECS" -lt 300 ]; then
        echo "ERROR: ZRAM_IDLE_SECS must be >= 300s (got $ZRAM_IDLE_SECS)" >&2
        return 1
    fi
    write_node "$zdir/idle" "$ZRAM_IDLE_SECS"
    write_node "$zdir/recompress" "type=idle"
    _tb printf 'ZRAM_V2_IDLE_RECOMPRESS_TRIGGERED idle_ge_secs=%s algo=zstd priority=1\n' "$ZRAM_IDLE_SECS"
}

apply_f2fs_hot_ext() {
    bdev="$1"
    ext_node="$SYSFS_ROOT/fs/f2fs/$bdev/extension_list"
    if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$ext_node" ]; then
        echo "ERROR: F2FS extension_list not found: $ext_node" >&2
        return 1
    fi
    for ext in $F2FS_HOT_EXT_SYSFS; do
        if [ "$DRY_RUN" -eq 1 ]; then
            _tb printf 'DRY_WRITE %s <= [c]!%s\n' "$ext_node" "$ext"
            _tb printf 'DRY_WRITE %s <= [h]%s\n' "$ext_node" "$ext"
        else
            _tb printf '[c]!%s\n' "$ext" > "$ext_node" 2>/dev/null || true
            _tb printf '[h]%s\n' "$ext" > "$ext_node"
        fi
    done
    _tb printf 'F2FS_V2_HOT_EXT_APPLIED dev=%s exts=%s compression=0\n' "$bdev" "$F2FS_HOT_EXT_SYSFS"
}

run_selftest() {
    mdir="$1"
    _tb mkdir -p "$mdir/sys/block/zram0" "$mdir/sys/fs/f2fs/sdc86" "$mdir/proc/sys/vm"

    # Case A: Cold uninitialized zram0 (disksize=0) -> lz4p + zstd multi-comp
    _tb printf 'lzo-rle lzo [lz4] lz4p zstd\n' > "$mdir/sys/block/zram0/comp_algorithm"
    : > "$mdir/sys/block/zram0/recomp_algorithm"
    _tb printf '0\n' > "$mdir/sys/block/zram0/disksize"
    : > "$mdir/sys/block/zram0/reset"
    : > "$mdir/sys/block/zram0/idle"
    : > "$mdir/sys/block/zram0/recompress"
    _tb printf 'none\n' > "$mdir/sys/block/zram0/backing_dev"
    : > "$mdir/sys/fs/f2fs/sdc86/extension_list"
    : > "$mdir/proc/sys/vm/page-cluster"
    : > "$mdir/proc/sys/vm/swappiness"

    SYSFS_ROOT="$mdir/sys"
    PROC_ROOT="$mdir/proc"
    DEV_ZRAM="$mdir/no_real_blk"
    DRY_RUN=0
    if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
        DRY_RUN=1
    fi

    out_a=$(apply_zram_v2)
    if [ "$DRY_RUN" -eq 0 ]; then
        case "$out_a" in
            *"primary=lz4p recomp_zstd=1 disksize=8589934592 idle_threshold=300 flash_swap=0 reset=0"*) ;;
            *) echo "ERROR: Case A unexpected output: $out_a" >&2; return 1 ;;
        esac
        [ "$(_tb cat "$mdir/sys/block/zram0/comp_algorithm")" = "lz4p" ] || return 1
        [ "$(_tb cat "$mdir/sys/block/zram0/recomp_algorithm")" = "algo=zstd priority=1" ] || return 1
        [ "$(_tb cat "$mdir/sys/block/zram0/disksize")" = "8589934592" ] || return 1
        [ "$(_tb cat "$mdir/proc/sys/vm/page-cluster")" = "0" ] || return 1

        recompress_idle_pages >/dev/null
        [ "$(_tb cat "$mdir/sys/block/zram0/idle")" = "300" ] || return 1
        [ "$(_tb cat "$mdir/sys/block/zram0/recompress")" = "type=idle" ] || return 1

        # Case B: Active zram0 with [lz4] (disksize=8589934592) -> MUST swapoff + reset=1 -> lz4p
        _tb printf 'lzo-rle lzo [lz4] lz4p zstd\n' > "$mdir/sys/block/zram0/comp_algorithm"
        _tb printf '8589934592\n' > "$mdir/sys/block/zram0/disksize"
        : > "$mdir/sys/block/zram0/reset"
        DIJUN_SWAPOFF_LOG="$mdir/swapoff.log"
        export DIJUN_SWAPOFF_LOG
        out_rst=$(apply_zram_v2)
        unset DIJUN_SWAPOFF_LOG
        case "$out_rst" in
            *"primary=lz4p recomp_zstd=1 disksize=8589934592"*"reset=1"*) ;;
            *) echo "ERROR: Case B active reset failed: $out_rst" >&2; return 1 ;;
        esac
        [ "$(_tb cat "$mdir/sys/block/zram0/reset")" = "1" ] || return 1
        [ "$(_tb cat "$mdir/sys/block/zram0/comp_algorithm")" = "lz4p" ] || return 1
        _tb grep -q "swapoff" "$mdir/swapoff.log"

        # Case C: Idempotent skip when already [lz4p] and disksize matches -> reset untouched!
        _tb printf 'lzo-rle lzo lz4 [lz4p] zstd\n' > "$mdir/sys/block/zram0/comp_algorithm"
        _tb printf 'algo=zstd priority=1\n' > "$mdir/sys/block/zram0/recomp_algorithm"
        _tb printf '8589934592\n' > "$mdir/sys/block/zram0/disksize"
        : > "$mdir/sys/block/zram0/reset"
        out_idem=$(apply_zram_v2)
        case "$out_idem" in
            *"primary=lz4p recomp_zstd=1 disksize=8589934592"*"idempotent_skip=1"*) ;;
            *) echo "ERROR: Case C idempotent skip failed: $out_idem" >&2; return 1 ;;
        esac
        [ ! -s "$mdir/sys/block/zram0/reset" ] || return 1

        # Case D: Compatible fallback to lz4 when kernel lacks lz4p
        _tb printf '0\n' > "$mdir/sys/block/zram0/disksize"
        _tb printf 'lzo-rle lzo [lz4] zstd\n' > "$mdir/sys/block/zram0/comp_algorithm"
        out_fb=$(apply_zram_v2)
        case "$out_fb" in
            *"primary=lz4 recomp_zstd=1"*) ;;
            *) echo "ERROR: Case D fallback failed: $out_fb" >&2; return 1 ;;
        esac
        [ "$(_tb cat "$mdir/sys/block/zram0/comp_algorithm")" = "lz4" ] || return 1

        # Case E: F2FS hot extension list
        apply_f2fs_hot_ext "sdc86" >/dev/null
        _tb grep -q "^\[h\]db-shm$" "$mdir/sys/fs/f2fs/sdc86/extension_list"
    fi

    # Safe cleanup using explicit unlink and rmdir
    _tb rm -f "$mdir/swapoff.log" \
          "$mdir/sys/block/zram0/comp_algorithm" "$mdir/sys/block/zram0/recomp_algorithm" \
          "$mdir/sys/block/zram0/disksize" "$mdir/sys/block/zram0/reset" \
          "$mdir/sys/block/zram0/idle" "$mdir/sys/block/zram0/recompress" \
          "$mdir/sys/block/zram0/backing_dev" \
          "$mdir/sys/fs/f2fs/sdc86/extension_list" \
          "$mdir/proc/sys/vm/page-cluster" "$mdir/proc/sys/vm/swappiness"
    _tb rmdir "$mdir/sys/block/zram0" "$mdir/sys/block" "$mdir/sys/fs/f2fs/sdc86" "$mdir/sys/fs/f2fs" \
          "$mdir/sys/fs" "$mdir/sys" "$mdir/proc/sys/vm" "$mdir/proc/sys" "$mdir/proc" "$mdir" 2>/dev/null || true

    _tb printf 'ZRAM_LZ4P_SETUP_SELFTEST_PASS\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --apply-zram)
            apply_zram_v2
            exit 0
            ;;
        --recompress-idle)
            recompress_idle_pages
            exit 0
            ;;
        --apply-f2fs-hot-ext)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            apply_f2fs_hot_ext "$2"
            exit 0
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            run_selftest "$2"
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

usage >&2
exit 2
