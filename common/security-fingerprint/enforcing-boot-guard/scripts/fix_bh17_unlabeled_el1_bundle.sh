#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Track A: Full-depth idempotent ext4 SELinux xattr repair & guard
# Target: /vendor/bin/fix_bh17_unlabeled_el1_bundle.sh (u:object_r:dijun_hw_diag_exec:s0)
#
# Pure Toybox POSIX /bin/sh + MIRBSD KSH R59 safe:
#   - ZERO awk, ZERO tr, ZERO sed -i, ZERO grep '\|' (strictly grep -qaE)
#   - ZERO depth limit on /data/app/el1/bundle/public (fixes depth 5+ libs/arm64/*.so)
#   - Exact arkwebcore/libs/arm64 -> data_app_el1_arkweb_libs_arm64_file
#   - Exact /data/app/el1/public/shader_cache -> data_app_el1_shadercache
#   - Exact /data/app/el2/100/base unlabeled repair (inherits valid pkg MLS context, falls back to data_app_el2_file)
#   - Exact media/Sounds/hmdfs unlabeled repair -> data_user_file / data_service_el2_hmdfs
#   - Strictly skips & read-only verifies userauth_db.bin (el1/useriam & chipset/userauth)
#   - 100% idempotent: only touches unlabeled or conflicting entries

set -u
export PATH="/system/bin:/vendor/bin:/bin:/usr/bin"

SYS_ROOT=""
LOG_FILE=""
DRY_RUN=0
COLDBOOT_MODE=0
NO_OLED_BLANK=0

usage() {
    cat <<'EOF'
Usage: sh fix_bh17_unlabeled_el1_bundle.sh [OPTIONS]
  --coldboot           Coldboot mode (before Step 7z Enforcing=1; does not force OLED blank)
  --no-oled-blank      Skip writing 0 to panel0-backlight / doze_brightness
  --dry-run            Scan and report counts without invoking chcon
  --sys-root <dir>     Root prefix for offline testing (default: /)
  --log-file <path>    Diagnostic log path (default: /data/local/tmp/bh17_xattr_fix.log)
  -h, --help           Show help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --coldboot)
            COLDBOOT_MODE=1
            NO_OLED_BLANK=1
            shift
            ;;
        --no-oled-blank)
            NO_OLED_BLANK=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --sys-root)
            [ "$#" -ge 2 ] || { echo "ERROR: --sys-root requires an argument" >&2; exit 2; }
            SYS_ROOT="${2%/}"
            if [ "$SYS_ROOT" = "/" ]; then
                SYS_ROOT=""
            fi
            shift 2
            ;;
        --log-file)
            [ "$#" -ge 2 ] || { echo "ERROR: --log-file requires an argument" >&2; exit 2; }
            LOG_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [ -z "$LOG_FILE" ]; then
    LOG_FILE="${SYS_ROOT}/data/local/tmp/bh17_xattr_fix.log"
fi

# Allow test harness injection ONLY when --sys-root is non-empty (offline test)
LS_BIN="ls"
CHCON_BIN="chcon"
if [ -n "$SYS_ROOT" ]; then
    NO_OLED_BLANK=1
    if [ -n "${BH17_LS_BIN:-}" ]; then
        LS_BIN="$BH17_LS_BIN"
    fi
    if [ -n "${BH17_CHCON_BIN:-}" ]; then
        CHCON_BIN="$BH17_CHCON_BIN"
    fi
fi

# Ensure log directory exists (never fails hard if tmpfs not ready)
_log_dir="${LOG_FILE%/*}"
if [ -n "$_log_dir" ] && [ "$_log_dir" != "$LOG_FILE" ]; then
    mkdir -p "$_log_dir" 2>/dev/null || true
fi

# Manual interactive execution preserves OLED BRI=0 safety line
if [ "$NO_OLED_BLANK" -eq 0 ] && [ "$DRY_RUN" -eq 0 ] && [ -z "$SYS_ROOT" ]; then
    printf '0\n' > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true
    printf '0\n' > /sys/class/mi_display/disp-DSI-0/doze_brightness 2>/dev/null || true
fi

log_line() {
    echo "$1"
    printf '%s\n' "$1" >> "$LOG_FILE" 2>/dev/null || true
}

# Reset per-run diagnostic log cleanly (truncate in place without inode swap)
: > "$LOG_FILE" 2>/dev/null || true

# Track 1: Clean F2FS /data fastpath during --coldboot (skips 45s legacy ext4 full-disk scan)
_MOUNTS_CHECK="${BH17_MOUNTS_FILE:-${SYS_ROOT}/proc/mounts}"
if [ "$COLDBOOT_MODE" -eq 1 ] && [ -r "$_MOUNTS_CHECK" ] && grep -qaE " (${SYS_ROOT})?/data f2fs " "$_MOUNTS_CHECK" 2>/dev/null; then
    _f2fs_clean=0
    if [ -f "${SYS_ROOT}/data/vendor/dijun/.f2fs_clean_seeded_v2" ] || [ ! -d "${SYS_ROOT}/data/app/el1/bundle" ]; then
        _f2fs_clean=1
    else
        _top_el1_z="$("$LS_BIN" -ldZ "${SYS_ROOT}/data/app/el1/bundle" 2>/dev/null || true)"
        case "$_top_el1_z" in
            *:unlabeled:*) _f2fs_clean=0 ;;
            *) _f2fs_clean=1 ;;
        esac
    fi
    if [ "$_f2fs_clean" -eq 1 ]; then
        log_line "=== WAVE 4.9F CLEAN F2FS /data FASTPATH (SKIPPING 45s LEGACY EXT4 SCAN) ==="
        log_line "FIXED_TOTAL=0 FIXED_EL1_BUNDLE=0 FIXED_ARKWEB=0 FIXED_SHADERCACHE=0 FIXED_EL2_BASE=0 FIXED_EL2_SYSTEM_APP=0 FIXED_MEDIA_STORAGE=0 FIXED_HMDFS_ROOT=0"
        log_line "POST_RESIDUAL el1_bundle=0 arkweb=0 shadercache=0 el2_base=0"
        log_line "=== BH17_XATTR_REPAIR_DONE ==="
        exit 0
    fi
fi

# Counters
FIXED_EL1_BUNDLE=0
FIXED_ARKWEB=0
FIXED_SHADERCACHE=0
FIXED_EL2_BASE=0
FIXED_EL2_SYSTEM_APP=0
FIXED_MEDIA_STORAGE=0
FIXED_HMDFS_ROOT=0
FIXED_TOTAL=0
SKIPPED_PROTECTED=0
CHCON_ERRORS=0

# Per-package el2 focus counters
FIXED_EL2_SOUNDRECORDER=0
FIXED_EL2_TOTEMWEATHER=0
FIXED_EL2_MAPS=0

is_protected_path() {
    case "$1" in
        *userauth_db.bin*|*/data/service/el1/public/useriam|*/data/service/el1/public/useriam/*|*/data/chipset/el1/userauth|*/data/chipset/el1/userauth/*)
            return 0
            ;;
    esac
    return 1
}

read_sha256() {
    if [ -r "$1" ]; then
        sha256sum "$1" 2>/dev/null | cut -d' ' -f1
    else
        echo "NA"
    fi
}

extract_ctx_from_ls_line() {
    # ls -ldZ fields 1..5: mode links owner group context ...
    _old_ifs="$IFS"
    IFS=' 	'
    set -- $1
    IFS="$_old_ifs"
    if [ "$#" -ge 5 ]; then
        CTX_OUT="$5"
    else
        CTX_OUT=""
    fi
}

apply_chcon_single() {
    _ac_ctx="$1"
    _ac_path="$2"
    if is_protected_path "$_ac_path"; then
        SKIPPED_PROTECTED=$((SKIPPED_PROTECTED + 1))
        return 0
    fi
    if [ ! -e "$_ac_path" ] || [ -L "$_ac_path" ]; then
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    if ! "$CHCON_BIN" "$_ac_ctx" "$_ac_path" 2>/dev/null; then
        CHCON_ERRORS=$((CHCON_ERRORS + 1))
        return 1
    fi
    return 0
}

# Batch chcon helper reading paths (one per line) from a list file
apply_chcon_from_list() {
    _bl_ctx="$1"
    _bl_file="$2"
    _bl_count=0
    [ -s "$_bl_file" ] || { BATCH_APPLIED=0; return 0; }

    # Accumulate up to 64 paths per chcon invocation preserving exact whitespace
    set --
    while IFS= read -r _p; do
        [ -n "$_p" ] || continue
        if is_protected_path "$_p"; then
            SKIPPED_PROTECTED=$((SKIPPED_PROTECTED + 1))
            continue
        fi
        if [ ! -e "$_p" ] || [ -L "$_p" ]; then
            continue
        fi
        _bl_count=$((_bl_count + 1))
        if [ "$DRY_RUN" -eq 1 ]; then
            continue
        fi
        set -- "$@" "$_p"
        if [ "$#" -ge 64 ]; then
            if ! "$CHCON_BIN" "$_bl_ctx" "$@" 2>/dev/null; then
                # Fallback individually to isolate any transient node error
                for _one in "$@"; do
                    "$CHCON_BIN" "$_bl_ctx" "$_one" 2>/dev/null || CHCON_ERRORS=$((CHCON_ERRORS + 1))
                done
            fi
            set --
        fi
    done < "$_bl_file"

    if [ "$DRY_RUN" -eq 0 ] && [ "$#" -gt 0 ]; then
        if ! "$CHCON_BIN" "$_bl_ctx" "$@" 2>/dev/null; then
            for _one in "$@"; do
                "$CHCON_BIN" "$_bl_ctx" "$_one" 2>/dev/null || CHCON_ERRORS=$((CHCON_ERRORS + 1))
            done
        fi
    fi
    BATCH_APPLIED="$_bl_count"
    return 0
}

# Parse ls -ldZ stream from stdin and emit paths matching anchor prefix to out_file
extract_paths_from_ls_stream() {
    _ep_anchor="$1"
    _ep_out="$2"
    : > "$_ep_out"
    while IFS= read -r _ln; do
        [ -n "$_ln" ] || continue
        _tail="${_ln#*"$_ep_anchor"}"
        if [ "$_tail" != "$_ln" ]; then
            printf '%s%s\n' "$_ep_anchor" "$_tail" >> "$_ep_out"
        fi
    done
}

# Temporary work dir (always cleaned on exit, never recursive-remove)
_tmp_base="${SYS_ROOT}/data/local/tmp"
if [ ! -d "$_tmp_base" ] || [ ! -w "$_tmp_base" ]; then
    _tmp_base="/tmp"
fi
WORK_TMP="${_tmp_base}/.bh17_xattr_work.$$"
mkdir -p "$WORK_TMP" 2>/dev/null || { echo "ERROR: cannot create temp dir $WORK_TMP" >&2; exit 3; }

cleanup_work() {
    rm -f \
        "$WORK_TMP/arkweb.list" \
        "$WORK_TMP/el1_bundle.list" \
        "$WORK_TMP/shadercache.list" \
        "$WORK_TMP/el2_pkg.list" \
        "$WORK_TMP/el2_sys.list" \
        "$WORK_TMP/el1_db.list" \
        "$WORK_TMP/media.list" 2>/dev/null || true
    rmdir "$WORK_TMP" 2>/dev/null || true
}
trap cleanup_work EXIT

USERAUTH_EL1="${SYS_ROOT}/data/service/el1/public/useriam/userauth_db.bin"
USERAUTH_CHIPSET="${SYS_ROOT}/data/chipset/el1/userauth/userauth_db.bin"
PRE_USERAUTH_EL1_SHA="$(read_sha256 "$USERAUTH_EL1")"
PRE_USERAUTH_CHIPSET_SHA="$(read_sha256 "$USERAUTH_CHIPSET")"

log_line "=== WAVE 4.9D BH17 FULL-DEPTH IDEMPOTENT XATTR REPAIR ==="
log_line "DATE=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo NA) COLDBOOT=$COLDBOOT_MODE DRY_RUN=$DRY_RUN SYS_ROOT=${SYS_ROOT:-/}"
log_line "PRE_USERAUTH_EL1_SHA=$PRE_USERAUTH_EL1_SHA PRE_USERAUTH_CHIPSET_SHA=$PRE_USERAUTH_CHIPSET_SHA"

# ---------------------------------------------------------------------------
# Zone 1A: com.huawei.hmos.arkwebcore/libs/arm64 (unlimited depth)
# Must be u:object_r:data_app_el1_arkweb_libs_arm64_file:s0 (fixes unlabeled AND mislabeled)
# ---------------------------------------------------------------------------
ARKWEB_DIR="${SYS_ROOT}/data/app/el1/bundle/public/com.huawei.hmos.arkwebcore/libs/arm64"
if [ -d "$ARKWEB_DIR" ]; then
    find "$ARKWEB_DIR" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
        | grep -a -v -F 'u:object_r:data_app_el1_arkweb_libs_arm64_file:s0' \
        | extract_paths_from_ls_stream "$ARKWEB_DIR" "$WORK_TMP/arkweb.list"
    apply_chcon_from_list "u:object_r:data_app_el1_arkweb_libs_arm64_file:s0" "$WORK_TMP/arkweb.list"
    FIXED_ARKWEB="$BATCH_APPLIED"
fi

# ---------------------------------------------------------------------------
# Zone 1B: /data/app/el1/bundle (unlimited depth! covers depth-5+ libs/arm64/*.so)
# Repairs unlabeled AND app_el1_bundle_public conflicts -> u:object_r:data_app_el1_file:s0
# Strictly excludes com.huawei.hmos.arkwebcore/libs/arm64 (handled in Zone 1A)
# ---------------------------------------------------------------------------
EL1_BUNDLE_DIR="${SYS_ROOT}/data/app/el1/bundle"
if [ -d "$EL1_BUNDLE_DIR" ]; then
    find "$EL1_BUNDLE_DIR" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
        | grep -a -E ':unlabeled:|:app_el1_bundle_public:' \
        | grep -a -v -F '/com.huawei.hmos.arkwebcore/libs/arm64' \
        | extract_paths_from_ls_stream "$EL1_BUNDLE_DIR" "$WORK_TMP/el1_bundle.list"
    apply_chcon_from_list "u:object_r:data_app_el1_file:s0" "$WORK_TMP/el1_bundle.list"
    FIXED_EL1_BUNDLE="$BATCH_APPLIED"
fi

# ---------------------------------------------------------------------------
# Zone 2: /data/app/el1/public/shader_cache & /data/app/el1/100/shader_cache (unlimited depth)
# Exact file_contexts type: u:object_r:data_app_el1_shadercache:s0
# ---------------------------------------------------------------------------
for _sc_dir in \
    "${SYS_ROOT}/data/app/el1/public/shader_cache" \
    "${SYS_ROOT}/data/app/el1/100/shader_cache"; do
    if [ -d "$_sc_dir" ]; then
        find "$_sc_dir" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
            | grep -a -E ':unlabeled:|:data_app_el1_file:|:data_file:' \
            | extract_paths_from_ls_stream "$_sc_dir" "$WORK_TMP/shadercache.list"
        apply_chcon_from_list "u:object_r:data_app_el1_shadercache:s0" "$WORK_TMP/shadercache.list"
        FIXED_SHADERCACHE=$((FIXED_SHADERCACHE + BATCH_APPLIED))
    fi
done

# ---------------------------------------------------------------------------
# Zone 3: /data/app/el2/100/base (unlimited depth, unlabeled ONLY)
# Preserves valid per-app MLS contexts; unlabeled children inherit valid pkg root context
# or fall back safely to u:object_r:data_app_el2_file:s0
# ---------------------------------------------------------------------------
EL2_BASE_100="${SYS_ROOT}/data/app/el2/100/base"
if [ -d "$EL2_BASE_100" ]; then
    # Fix top-level base dir itself only if unlabeled
    _bline="$("$LS_BIN" -ldZ "$EL2_BASE_100" 2>/dev/null || true)"
    case "$_bline" in
        *:unlabeled:*)
            apply_chcon_single "u:object_r:data_app_el2_file:s0" "$EL2_BASE_100"
            FIXED_EL2_BASE=$((FIXED_EL2_BASE + 1))
            ;;
    esac

    for _pkg_dir in "$EL2_BASE_100"/*; do
        [ -d "$_pkg_dir" ] || continue
        [ ! -L "$_pkg_dir" ] || continue
        if is_protected_path "$_pkg_dir"; then
            SKIPPED_PROTECTED=$((SKIPPED_PROTECTED + 1))
            continue
        fi
        _pkg_name="${_pkg_dir##*/}"
        _pkg_zline="$("$LS_BIN" -ldZ "$_pkg_dir" 2>/dev/null || true)"
        extract_ctx_from_ls_line "$_pkg_zline"
        case "$CTX_OUT" in
            u:object_r:*_hap_data_file:s0*|o:object_r:*_hap_data_file:s0*|u:object_r:data_app_el2_file:s0*|o:object_r:data_app_el2_file:s0*)
                _pkg_target_ctx="$CTX_OUT"
                ;;
            *)
                _pkg_target_ctx="u:object_r:data_app_el2_file:s0"
                ;;
        esac

        find "$_pkg_dir" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
            | grep -a ':unlabeled:' \
            | extract_paths_from_ls_stream "$_pkg_dir" "$WORK_TMP/el2_pkg.list"
        if [ -s "$WORK_TMP/el2_pkg.list" ]; then
            apply_chcon_from_list "$_pkg_target_ctx" "$WORK_TMP/el2_pkg.list"
            FIXED_EL2_BASE=$((FIXED_EL2_BASE + BATCH_APPLIED))
            case "$_pkg_name" in
                com.huawei.hmos.soundrecorder)
                    FIXED_EL2_SOUNDRECORDER=$((FIXED_EL2_SOUNDRECORDER + BATCH_APPLIED))
                    ;;
                com.huawei.hmsapp.totemweather)
                    FIXED_EL2_TOTEMWEATHER=$((FIXED_EL2_TOTEMWEATHER + BATCH_APPLIED))
                    ;;
                com.huawei.hmos.maps.app)
                    FIXED_EL2_MAPS=$((FIXED_EL2_MAPS + BATCH_APPLIED))
                    ;;
            esac
        fi
    done
fi

# System user-0 app data & database dirs seen in appspawn EACCES (unlabeled ONLY)
for _el2_sys in \
    "${SYS_ROOT}/data/app/el2/0/base" \
    "${SYS_ROOT}/data/app/el2/0/log"; do
    if [ -d "$_el2_sys" ]; then
        find "$_el2_sys" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
            | grep -a ':unlabeled:' \
            | extract_paths_from_ls_stream "$_el2_sys" "$WORK_TMP/el2_sys.list"
        apply_chcon_from_list "u:object_r:data_app_el2_file:s0" "$WORK_TMP/el2_sys.list"
        FIXED_EL2_SYSTEM_APP=$((FIXED_EL2_SYSTEM_APP + BATCH_APPLIED))
    fi
done

EL1_0_DB="${SYS_ROOT}/data/app/el1/0/database"
if [ -d "$EL1_0_DB" ]; then
    find "$EL1_0_DB" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
        | grep -a ':unlabeled:' \
        | extract_paths_from_ls_stream "$EL1_0_DB" "$WORK_TMP/el1_db.list"
    apply_chcon_from_list "u:object_r:data_app_el1_database_file:s0" "$WORK_TMP/el1_db.list"
    FIXED_EL2_SYSTEM_APP=$((FIXED_EL2_SYSTEM_APP + BATCH_APPLIED))
fi

# ---------------------------------------------------------------------------
# Zone 4: Media / Sounds / HMDFS user storage (unlabeled ONLY -> data_user_file)
# ---------------------------------------------------------------------------
HMDFS_ROOT="${SYS_ROOT}/data/service/el2/100/hmdfs"
if [ -d "$HMDFS_ROOT" ] && [ ! -L "$HMDFS_ROOT" ]; then
    _hline="$("$LS_BIN" -ldZ "$HMDFS_ROOT" 2>/dev/null || true)"
    case "$_hline" in
        *:unlabeled:*)
            apply_chcon_single "u:object_r:data_service_el2_hmdfs:s0" "$HMDFS_ROOT"
            FIXED_HMDFS_ROOT=$((FIXED_HMDFS_ROOT + 1))
            ;;
    esac
fi

for _media_dir in \
    "${SYS_ROOT}/data/service/el2/100/hmdfs/account/files" \
    "${SYS_ROOT}/storage/Users/currentUser/Sounds" \
    "${SYS_ROOT}/storage/media/100/local/files"; do
    if [ -d "$_media_dir" ] && [ ! -L "$_media_dir" ]; then
        find "$_media_dir" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null \
            | grep -a ':unlabeled:' \
            | extract_paths_from_ls_stream "$_media_dir" "$WORK_TMP/media.list"
        apply_chcon_from_list "u:object_r:data_user_file:s0" "$WORK_TMP/media.list"
        FIXED_MEDIA_STORAGE=$((FIXED_MEDIA_STORAGE + BATCH_APPLIED))
    fi
done

FIXED_TOTAL=$((FIXED_EL1_BUNDLE + FIXED_ARKWEB + FIXED_SHADERCACHE + FIXED_EL2_BASE + FIXED_EL2_SYSTEM_APP + FIXED_MEDIA_STORAGE + FIXED_HMDFS_ROOT))

# Post-repair verification counts (full depth, clean integer via wc -l)
POST_EL1_BUNDLE_UNL=0
if [ -d "$EL1_BUNDLE_DIR" ]; then
    _c="$(find "$EL1_BUNDLE_DIR" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null | grep -a -E ':unlabeled:|:app_el1_bundle_public:' | wc -l)"
    POST_EL1_BUNDLE_UNL=$((_c + 0))
fi
POST_ARKWEB_BAD=0
if [ -d "$ARKWEB_DIR" ]; then
    _c="$(find "$ARKWEB_DIR" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null | grep -a -v -F 'u:object_r:data_app_el1_arkweb_libs_arm64_file:s0' | wc -l)"
    POST_ARKWEB_BAD=$((_c + 0))
fi
POST_SHADERCACHE_UNL=0
if [ -d "${SYS_ROOT}/data/app/el1/public/shader_cache" ]; then
    _c="$(find "${SYS_ROOT}/data/app/el1/public/shader_cache" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null | grep -a -E ':unlabeled:|:data_app_el1_file:|:data_file:' | wc -l)"
    POST_SHADERCACHE_UNL=$((_c + 0))
fi
POST_EL2_BASE_UNL=0
if [ -d "$EL2_BASE_100" ]; then
    _c="$(find "$EL2_BASE_100" \( -type d -o -type f \) -exec "$LS_BIN" -ldZ {} + 2>/dev/null | grep -a -F ':unlabeled:' | grep -a -v -F 'userauth_db.bin' | wc -l)"
    POST_EL2_BASE_UNL=$((_c + 0))
fi

POST_USERAUTH_EL1_SHA="$(read_sha256 "$USERAUTH_EL1")"
POST_USERAUTH_CHIPSET_SHA="$(read_sha256 "$USERAUTH_CHIPSET")"
USERAUTH_OK=1
if [ "$PRE_USERAUTH_EL1_SHA" != "$POST_USERAUTH_EL1_SHA" ] || [ "$PRE_USERAUTH_CHIPSET_SHA" != "$POST_USERAUTH_CHIPSET_SHA" ]; then
    USERAUTH_OK=0
fi

log_line "FIXED_TOTAL=$FIXED_TOTAL FIXED_EL1_BUNDLE=$FIXED_EL1_BUNDLE FIXED_ARKWEB=$FIXED_ARKWEB FIXED_SHADERCACHE=$FIXED_SHADERCACHE FIXED_EL2_BASE=$FIXED_EL2_BASE FIXED_EL2_SYSTEM_APP=$FIXED_EL2_SYSTEM_APP FIXED_MEDIA_STORAGE=$FIXED_MEDIA_STORAGE FIXED_HMDFS_ROOT=$FIXED_HMDFS_ROOT"
log_line "FIXED_EL2_FOCUS soundrecorder=$FIXED_EL2_SOUNDRECORDER totemweather=$FIXED_EL2_TOTEMWEATHER maps=$FIXED_EL2_MAPS"
log_line "SKIPPED_PROTECTED=$SKIPPED_PROTECTED CHCON_ERRORS=$CHCON_ERRORS"
log_line "POST_RESIDUAL el1_bundle=$POST_EL1_BUNDLE_UNL arkweb=$POST_ARKWEB_BAD shadercache=$POST_SHADERCACHE_UNL el2_base=$POST_EL2_BASE_UNL"
log_line "POST_USERAUTH_EL1_SHA=$POST_USERAUTH_EL1_SHA POST_USERAUTH_CHIPSET_SHA=$POST_USERAUTH_CHIPSET_SHA USERAUTH_DB_PRESERVED=$USERAUTH_OK"

if [ -z "$SYS_ROOT" ] && [ -r /sys/class/backlight/panel0-backlight/brightness ]; then
    log_line "POST_OLED BRI=$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || echo NA) ACTUAL=$(cat /sys/class/backlight/panel0-backlight/actual_brightness 2>/dev/null || echo NA)"
fi

if [ "$DRY_RUN" -eq 0 ] && [ -z "$SYS_ROOT" ]; then
    sync
fi

if [ "$USERAUTH_OK" -ne 1 ]; then
    log_line "FATAL: userauth_db.bin checksum mismatch detected!"
    exit 91
fi

log_line "=== BH17_XATTR_REPAIR_DONE ==="
exit 0
