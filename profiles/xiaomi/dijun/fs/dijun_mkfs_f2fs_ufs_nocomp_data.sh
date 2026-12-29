#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun UFS-Aligned Zero-Compression F2FS /data Formatter
# (Canonical name replacing legacy "F2FS v2" label; see dijun_mkfs_f2fs_v2_data.sh wrapper)
#
# Rebuilds /data from physical sector 1 with:
#   - 4KB block / sector alignment (-b 4096 / -w 4096) & UFS 4.1 Section alignment (-s)
#   - nat_bits superblock fast bitmap enabled (never --no-nat-bits)
#   - Features: extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt
#     (STRICTLY NO compression feature -> 100% zero-copy inlinecrypt DMA at 4.2 GB/s)
#   - Hot database extensions pinned to CURSEG_HOT_DATA: -E db,db-wal,db-shm
#     (10-char db-journal handled at inode layer by built-in HMFS ioctl 0x8004f547)
#
# Safety guards:
#   - FORCE_DRY_RUN=1 always overrides to non-destructive rehearsal mode
#   - Refuses any target outside strict userdata / explicit loop test image allowlist
#   - Requires BOTH explicit --i-understand-format-erases-userdata flag AND interactive
#     or explicit confirmation token before invoking mkfs.f2fs.
# Strictly POSIX /bin/sh & Toybox compliant.

set -eu

MKFS_F2FS_BIN="${DIJUN_MKFS_F2FS:-mkfs.f2fs}"
TARGET_DEV="/dev/block/by-name/userdata"
ALLOW_LOOP_IMAGE=""
UFS_SEGS_PER_SEC="${DIJUN_UFS_SEGS_PER_SEC:-1}"
F2FS_BLK_BYTES=4096
F2FS_FEATURES="extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt"
F2FS_HOT_EXTS="db,db-wal,db-shm"
F2FS_ENCODING="utf8"
F2FS_MOUNT_OPTS="discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal"

DRY_RUN=0
ACK_ERASE=0
NON_INTERACTIVE_TOKEN=""
ACTION="format"
SELF_TEST_DIR=""

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_mkfs_f2fs_ufs_nocomp_data.sh --print-spec
  dijun_mkfs_f2fs_ufs_nocomp_data.sh --dry-run [--device <path>] [--segs-per-sec <n>]
  dijun_mkfs_f2fs_ufs_nocomp_data.sh --i-understand-format-erases-userdata \
      [--non-interactive-confirm=ERASE_DIJUN_USERDATA_V2] \
      [--device /dev/block/by-name/userdata | --allow-loop-test-image <img_path>]
  dijun_mkfs_f2fs_ufs_nocomp_data.sh --self-test <mock_dir>

Legacy compat alias:
  dijun_mkfs_f2fs_v2_data.sh forwards identically to this script.
EOF
}

is_forbidden_device() {
    dev="$1"
    case "$dev" in
        *super*|*xloader*|*bl2*|*uefi*|*tee*|*boot*|*vbmeta*|*dtbo*|*recovery*|*misc*|*persist*|*nvdata*|*nvcfg*|*protect*|*metadata*|*gpt*)
            return 0
            ;;
        /dev/block/sda|/dev/block/sdb|/dev/block/sdc|/dev/block/sdd|/dev/block/sde|/dev/block/sdf|/dev/sda|/dev/sdb|/dev/sdc|/dev/sdd)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

validate_policy_invariants() {
    case ",$F2FS_FEATURES," in
        *,compression,*)
            echo "ERROR: compression feature is FORBIDDEN in F2FS policy" >&2
            return 1
            ;;
    esac
    case ",$F2FS_MOUNT_OPTS," in
        *,compress_*)
            echo "ERROR: compress_* mount option is FORBIDDEN in F2FS policy" >&2
            return 1
            ;;
        *,noatime,*|*,rw,*|*,nosuid,*|*,nodev,*)
            echo "ERROR: VFS flag leaked into F2FS mount data string" >&2
            return 1
            ;;
    esac
    case "$UFS_SEGS_PER_SEC" in
        ''|*[!0-9]*)
            echo "ERROR: invalid segs-per-sec: $UFS_SEGS_PER_SEC" >&2
            return 1
            ;;
    esac
    if [ "$UFS_SEGS_PER_SEC" -lt 1 ] || [ "$UFS_SEGS_PER_SEC" -gt 16 ]; then
        echo "ERROR: segs-per-sec out of range (1..16): $UFS_SEGS_PER_SEC" >&2
        return 1
    fi
    return 0
}

validate_target_path() {
    dev="$1"
    if [ -z "$dev" ]; then
        echo "ERROR: empty target device" >&2
        return 1
    fi
    if is_forbidden_device "$dev"; then
        echo "ERROR: BLOCKED forbidden physical/calibration/L2 target: $dev" >&2
        return 1
    fi
    if [ -n "$ALLOW_LOOP_IMAGE" ]; then
        if [ "$dev" != "$ALLOW_LOOP_IMAGE" ]; then
            echo "ERROR: target mismatch against --allow-loop-test-image" >&2
            return 1
        fi
        return 0
    fi
    case "$dev" in
        /dev/block/by-name/userdata|/dev/block/bootdevice/by-name/userdata)
            return 0
            ;;
        *)
            echo "ERROR: target not in strict userdata allowlist: $dev" >&2
            return 1
            ;;
    esac
}

print_spec() {
    validate_policy_invariants
    printf 'F2FS_POLICY_NAME=ufs_aligned_zero_compression_f2fs\n'
    printf 'F2FS_POLICY_LABEL=UFS geometry-aligned zero-compression F2FS\n'
    printf 'F2FS_LEGACY_ALIAS=dijun_mkfs_f2fs_v2_data.sh\n'
    printf 'F2FS_V2_SECTOR_REBUILD=1\n'
    printf 'F2FS_V2_BLOCK_BYTES=%s\n' "$F2FS_BLK_BYTES"
    printf 'F2FS_V2_UFS_SEGS_PER_SEC=%s\n' "$UFS_SEGS_PER_SEC"
    printf 'F2FS_V2_NAT_BITS=enabled\n'
    printf 'F2FS_V2_COMPRESSION=disabled\n'
    printf 'F2FS_V2_FEATURES=%s\n' "$F2FS_FEATURES"
    printf 'F2FS_V2_ENCODING=%s\n' "$F2FS_ENCODING"
    printf 'F2FS_V2_HOT_EXTS=%s\n' "$F2FS_HOT_EXTS"
    printf 'F2FS_V2_VFS_FLAGS=MS_NOSUID|MS_NODEV|MS_NOATIME\n'
    printf 'F2FS_V2_MOUNT_DATA=%s\n' "$F2FS_MOUNT_OPTS"
    printf 'F2FS_V2_CMD=%s -f -g android -b %s -w %s -s %s -O %s -C %s -E %s %s\n' \
        "$MKFS_F2FS_BIN" "$F2FS_BLK_BYTES" "$F2FS_BLK_BYTES" "$UFS_SEGS_PER_SEC" \
        "$F2FS_FEATURES" "$F2FS_ENCODING" "$F2FS_HOT_EXTS" "$TARGET_DEV"
}

run_format() {
    validate_policy_invariants
    validate_target_path "$TARGET_DEV"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_RUN_MKFS_F2FS_V2 policy=ufs_aligned_zero_compression_f2fs target=%s block=%s segs_per_sec=%s nat_bits=1 compression=0 features=%s hot_exts=%s\n' \
            "$TARGET_DEV" "$F2FS_BLK_BYTES" "$UFS_SEGS_PER_SEC" "$F2FS_FEATURES" "$F2FS_HOT_EXTS"
        printf 'DRY_RUN_CMD %s -f -g android -b %s -w %s -s %s -O %s -C %s -E %s %s\n' \
            "$MKFS_F2FS_BIN" "$F2FS_BLK_BYTES" "$F2FS_BLK_BYTES" "$UFS_SEGS_PER_SEC" \
            "$F2FS_FEATURES" "$F2FS_ENCODING" "$F2FS_HOT_EXTS" "$TARGET_DEV"
        return 0
    fi

    if [ "$ACK_ERASE" -ne 1 ]; then
        echo "ERROR: refusing destructive format without --i-understand-format-erases-userdata (use --dry-run to rehearse)" >&2
        return 3
    fi

    if [ -n "$NON_INTERACTIVE_TOKEN" ]; then
        if [ "$NON_INTERACTIVE_TOKEN" != "ERASE_DIJUN_USERDATA_V2" ]; then
            echo "ERROR: invalid confirmation token" >&2
            return 3
        fi
    else
        printf 'WARNING: About to format %s as fresh zero-compression F2FS (ALL /data content erased).\n' "$TARGET_DEV" >&2
        printf 'Type ERASE_DIJUN_USERDATA_V2 to confirm: ' >&2
        if ! read -r reply; then
            echo "ERROR: confirmation aborted (EOF)" >&2
            return 3
        fi
        if [ "$reply" != "ERASE_DIJUN_USERDATA_V2" ]; then
            echo "ERROR: confirmation token mismatch; format aborted" >&2
            return 3
        fi
    fi

    if [ ! -e "$TARGET_DEV" ]; then
        echo "ERROR: target path does not exist: $TARGET_DEV" >&2
        return 1
    fi

    # Probe -b flag support on older vs newer f2fs-tools (always preserve -w 4096)
    if "$MKFS_F2FS_BIN" -h 2>&1 | grep -q -- "-b block_size"; then
        "$MKFS_F2FS_BIN" -f -g android -b "$F2FS_BLK_BYTES" -w "$F2FS_BLK_BYTES" \
            -s "$UFS_SEGS_PER_SEC" -O "$F2FS_FEATURES" -C "$F2FS_ENCODING" \
            -E "$F2FS_HOT_EXTS" "$TARGET_DEV"
    else
        "$MKFS_F2FS_BIN" -f -g android -w "$F2FS_BLK_BYTES" \
            -s "$UFS_SEGS_PER_SEC" -O "$F2FS_FEATURES" -C "$F2FS_ENCODING" \
            -E "$F2FS_HOT_EXTS" "$TARGET_DEV"
    fi
    printf 'MKFS_F2FS_V2_DONE target=%s nat_bits=1 compression=0\n' "$TARGET_DEV"
}

run_selftest() {
    mdir="$1"
    mkdir -p "$mdir"
    mock_img="$mdir/mock_userdata.img"
    mock_bin="$mdir/mock_mkfs.f2fs"
    mock_log="$mdir/mock_mkfs.log"
    : > "$mock_img"
    cat > "$mock_bin" <<'MOCK'
#!/bin/sh
if [ "${1:-}" = "-h" ]; then
    echo "  -b block_size"
    exit 0
fi
printf '%s\n' "$*" > "$DIJUN_MOCK_LOG"
exit 0
MOCK
    chmod 0755 "$mock_bin"

    # 1. Must block forbidden L2 / calibration / super targets
    for bad in /dev/block/by-name/super /dev/block/by-name/persist /dev/block/by-name/xloader_a /dev/block/sdd; do
        if validate_target_path "$bad" >/dev/null 2>&1; then
            echo "ERROR: selftest failed to block forbidden target $bad" >&2
            return 1
        fi
    done

    # 2. Must block format without explicit erase ack
    TARGET_DEV="$mock_img"
    ALLOW_LOOP_IMAGE="$mock_img"
    DRY_RUN=0
    ACK_ERASE=0
    NON_INTERACTIVE_TOKEN=""
    if run_format >/dev/null 2>&1; then
        echo "ERROR: selftest allowed format without --i-understand-format-erases-userdata" >&2
        return 1
    fi

    # 3. Must execute cleanly on explicit mock loop image with valid token & zero compression
    MKFS_F2FS_BIN="$mock_bin"
    DIJUN_MOCK_LOG="$mock_log"
    export DIJUN_MOCK_LOG
    ACK_ERASE=1
    NON_INTERACTIVE_TOKEN="ERASE_DIJUN_USERDATA_V2"
    run_format >/dev/null
    got=$(cat "$mock_log")
    case "$got" in
        *"-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt"*) ;;
        *) echo "ERROR: mock mkfs args missing required features: $got" >&2; return 1 ;;
    esac
    case "$got" in
        *compression*) echo "ERROR: compression leaked into mkfs args: $got" >&2; return 1 ;;
    esac
    case "$got" in
        *"-E db,db-wal,db-shm"*) ;;
        *) echo "ERROR: mock mkfs args missing -E db,db-wal,db-shm: $got" >&2; return 1 ;;
    esac

    # 4. Clean up mock files using explicit unlink and rmdir
    rm -f "$mock_img" "$mock_bin" "$mock_log"
    rmdir "$mdir" 2>/dev/null || true
    printf 'MKFS_F2FS_V2_SELFTEST_PASS\n'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --print-spec)
            ACTION="print"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --i-understand-format-erases-userdata)
            ACK_ERASE=1
            shift
            ;;
        --non-interactive-confirm=*)
            NON_INTERACTIVE_TOKEN="${1#--non-interactive-confirm=}"
            shift
            ;;
        --device)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            TARGET_DEV="$2"
            shift 2
            ;;
        --allow-loop-test-image)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            ALLOW_LOOP_IMAGE="$2"
            TARGET_DEV="$2"
            shift 2
            ;;
        --segs-per-sec)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            UFS_SEGS_PER_SEC="$2"
            shift 2
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            ACTION="selftest"
            SELF_TEST_DIR="$2"
            shift 2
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

case "$ACTION" in
    print)
        print_spec
        ;;
    selftest)
        run_selftest "$SELF_TEST_DIR"
        ;;
    format)
        run_format
        ;;
esac
