#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Module #07 (07.1): Idempotent, toybox-safe EL2 location whitelist & permission seeder.
#
# Guarantees:
#   1. Strictly POSIX sh + toybox compliant: ZERO tr, awk, sed, grep \|, heredoc (<<EOF),
#      bash [[ ]], local, function, pipefail, or recursive-remove.
#   2. Normalizes umask 0022 at entry so created dirs/files have deterministic modes
#      (bt_wifi_white_list.conf=0640 gps:gps 1021:1021, status=0644, gnss dirs=0770).
#   3. Safe to re-run repeatedly after boot or clean /data format (#08.4 / #12.4):
#      zero redundant writes when already valid (mtime preserved), self-heals truncated,
#      corrupt, or permission-drifted files, and refuses all symlinks.
#   4. Prefers /vendor/bin/dijun_loc_el2_seed (privilege-dropped fork + libsqlite.z.so,
#      zero /system/bin/sqlite3 invocation for system.cil:462 compliance). Optional
#      --allow-sqlite3-fallback is strictly limited to exact whitelisted settingsdata dirs.

set -eu
umask 0022

GPS_UID=1021
GPS_GID=1021
CANON_WL='{"ble":["com.yongyou.youpuhos","com.ss.feishu","com.dingtalk.hmos","com.tencent.wework.hmos"],"startScan":["com.huawei.hmos.location","com.ohos.locationdialog","com.ohos.sceneboard","com.ohos.settings","com.huawei.hmsapp.totemweather","com.huawei.hmsapp.compass","com.huawei.hmos.maps.app","com.huawei.hmos.browser"]}'
BUILD_TAG="mod07-el2-seed-sh-v1"

SYSROOT="${DIJUN_T5_SYSROOT:-}"
DATA_ROOT="${DATA_ROOT:-}"
SEEDER_BIN="${DIJUN_LOC_EL2_SEED_BIN:-}"
SQLITE_BIN="${DIJUN_SQLITE3_BIN:-}"
STATUS_FILE=""
ALLOW_SQLITE_FALLBACK=0
WATCH_SEC=0
POLL_MS=2000
DRY_RUN=0

DIRS_CREATED=0
CONF_WRITTEN=0
CONF_HEALED=0
CONF_UNCHANGED=0
DBS_SEEDED=0
DBS_UNCHANGED=0
SIDECARS_REPAIRED=0
SYMLINKS_REJECTED=0
EL2_LOCKED=0
SEEDER_RC=0
SEEDER_USED="none"

usage() {
    printf '%s\n' \
        "Usage: dijun_loc_el2_seed_idempotent.sh [OPTIONS]" \
        "  --apply                    Run idempotent seed and self-heal (default)" \
        "  --dry-run                  Check state without modifying files or DBs" \
        "  --sysroot DIR              Prefix root directory (env: DIJUN_T5_SYSROOT)" \
        "  --data-root DIR            Explicit /data root (default: <sysroot>/data)" \
        "  --seeder BIN               Explicit dijun_loc_el2_seed binary" \
        "  --sqlite3 BIN              Explicit sqlite3 binary (used with --allow-sqlite3-fallback)" \
        "  --allow-sqlite3-fallback   Allow whitelisted sqlite3 fallback (Recovery/offline)" \
        "  --status-file FILE         Override status file path" \
        "  --watch-sec N              Forward --watch-sec N to native seeder (0..3600)" \
        "  --poll-ms N                Forward --poll-ms N to native seeder (20..60000)" \
        "  -h, --help                 Show this help"
}

has_dotdot() {
    case "/$1/" in
        *"/../"*) return 0 ;;
        *) return 1 ;;
    esac
}

is_uint() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_root_uid() {
    _uid="$(id -u 2>/dev/null || printf '1')"
    [ "$_uid" = "0" ]
}

get_mode_oct() {
    _p="$1"
    _m="$(stat -c '%a' "$_p" 2>/dev/null || printf '')"
    case "$_m" in
        [0-7][0-7][0-7]) printf '0%s\n' "$_m" ;;
        [0-7][0-7][0-7][0-7]) printf '%s\n' "$_m" ;;
        *) printf '\n' ;;
    esac
}

get_owner_pair() {
    stat -c '%u:%g' "$1" 2>/dev/null || printf '\n'
}

sql_escape_quotes() {
    _in="$1"
    _out=""
    while :; do
        case "$_in" in
            *"'"*)
                _head="${_in%%\'*}"
                _out="${_out}${_head}''"
                _in="${_in#*\'}"
                ;;
            *)
                _out="${_out}${_in}"
                break
                ;;
        esac
    done
    printf '%s' "$_out"
}

check_no_symlink_under_root() {
    _root="$1"
    _target="$2"
    if [ -L "$_root" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    case "$_target" in
        "$_root") return 0 ;;
        "$_root"/*)
            _cur="$_root"
            _rest="${_target#"$_root"/}"
            ;;
        /*)
            _cur=""
            _rest="${_target#/}"
            ;;
        *)
            _cur="."
            _rest="$_target"
            ;;
    esac
    while [ -n "$_rest" ]; do
        case "$_rest" in
            */*) _seg="${_rest%%/*}"; _rest="${_rest#*/}" ;;
            *) _seg="$_rest"; _rest="" ;;
        esac
        [ -n "$_seg" ] || continue
        if [ -z "$_cur" ]; then
            _cur="/${_seg}"
        elif [ "$_cur" = "." ]; then
            _cur="$_seg"
        else
            _cur="${_cur}/${_seg}"
        fi
        if [ -L "$_cur" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            return 1
        fi
        [ -e "$_cur" ] || break
    done
    return 0
}

ensure_safe_dir() {
    _d="$1"
    _mode="$2"
    _owner="$3"
    if ! check_no_symlink_under_root "$DATA_ROOT" "$_d"; then
        return 1
    fi
    if [ -e "$_d" ] && [ ! -d "$_d" ]; then
        return 1
    fi
    if [ ! -d "$_d" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            DIRS_CREATED=$((DIRS_CREATED + 1))
            return 0
        fi
        mkdir -p "$_d" || return 1
        chmod "$_mode" "$_d" || return 1
        if [ -n "$_owner" ] && is_root_uid; then
            chown "$_owner" "$_d" 2>/dev/null || true
        fi
        DIRS_CREATED=$((DIRS_CREATED + 1))
        return 0
    fi
    _cur_m="$(get_mode_oct "$_d")"
    if [ -n "$_cur_m" ] && [ "$_cur_m" != "$_mode" ]; then
        if [ "$DRY_RUN" = "0" ]; then
            chmod "$_mode" "$_d" 2>/dev/null || true
        fi
    fi
    if [ -n "$_owner" ] && is_root_uid; then
        _cur_o="$(get_owner_pair "$_d")"
        if [ -n "$_cur_o" ] && [ "$_cur_o" != "$_owner" ]; then
            if [ "$DRY_RUN" = "0" ]; then
                chown "$_owner" "$_d" 2>/dev/null || true
            fi
        fi
    fi
    return 0
}

atomic_write_text_if_changed() {
    _dst="$1"
    _want="$2"
    _mode="$3"
    _owner="$4"
    _tag="$5"

    if [ -L "$_dst" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    _parent="${_dst%/*}"
    if [ -L "$_parent" ] || [ ! -d "$_parent" ]; then
        [ -L "$_parent" ] && SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi

    _need_write=0
    _was_existing=0
    if [ -f "$_dst" ]; then
        _was_existing=1
        if command -v cmp >/dev/null 2>&1; then
            if ! printf '%s\n' "$_want" | cmp -s - "$_dst" 2>/dev/null; then
                _need_write=1
            fi
        else
            _cur_content="$(cat "$_dst" 2>/dev/null || printf '__READ_ERR__')"
            _want_nl="$(printf '%s\n' "$_want")"
            _cur_sz="$(stat -c '%s' "$_dst" 2>/dev/null || printf '-1')"
            _want_sz="$(printf '%s\n' "$_want" | wc -c)"
            _want_sz="${_want_sz#"${_want_sz%%[! ]*}"}"
            _want_sz="${_want_sz%"${_want_sz##*[! ]}"}"
            if [ "$_cur_sz" != "$_want_sz" ] || [ "$_cur_content" != "$_want_nl" ]; then
                _need_write=1
            fi
        fi
    elif [ -e "$_dst" ]; then
        return 1
    else
        _need_write=1
    fi

    _need_meta=0
    if [ "$_was_existing" = "1" ] && [ "$_need_write" = "0" ]; then
        _cm="$(get_mode_oct "$_dst")"
        if [ -n "$_cm" ] && [ "$_cm" != "$_mode" ]; then
            _need_meta=1
        fi
        if [ -n "$_owner" ] && is_root_uid; then
            _co="$(get_owner_pair "$_dst")"
            if [ -n "$_co" ] && [ "$_co" != "$_owner" ]; then
                _need_meta=1
            fi
        fi
    fi

    if [ "$_need_write" = "0" ] && [ "$_need_meta" = "0" ]; then
        if [ "$_tag" = "conf" ]; then
            CONF_UNCHANGED=$((CONF_UNCHANGED + 1))
        fi
        return 0
    fi

    if [ "$DRY_RUN" = "1" ]; then
        if [ "$_tag" = "conf" ]; then
            if [ "$_was_existing" = "1" ]; then
                CONF_HEALED=$((CONF_HEALED + 1))
            else
                CONF_WRITTEN=$((CONF_WRITTEN + 1))
            fi
        fi
        return 0
    fi

    if [ "$_need_write" = "1" ]; then
        _tmp="${_parent}/.dijun_seed_tmp.$$"
        if [ -L "$_tmp" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            return 1
        fi
        rm -f "$_tmp" 2>/dev/null || true
        (umask 0077 && printf '%s\n' "$_want" > "$_tmp") || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
        chmod "$_mode" "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
        if [ -n "$_owner" ] && is_root_uid; then
            chown "$_owner" "$_tmp" 2>/dev/null || true
        fi
        if [ -L "$_dst" ]; then
            rm -f "$_tmp" 2>/dev/null || true
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            return 1
        fi
        mv -f "$_tmp" "$_dst" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    else
        chmod "$_mode" "$_dst" || return 1
        if [ -n "$_owner" ] && is_root_uid; then
            chown "$_owner" "$_dst" 2>/dev/null || true
        fi
    fi

    if [ "$_tag" = "conf" ]; then
        if [ "$_was_existing" = "1" ]; then
            CONF_HEALED=$((CONF_HEALED + 1))
        else
            CONF_WRITTEN=$((CONF_WRITTEN + 1))
        fi
    fi
    return 0
}

looks_like_fscrypt_locked() {
    _parent="$1"
    [ -d "$_parent" ] && [ ! -L "$_parent" ] || return 1
    for _known in database base bundle location settingsdata public; do
        if [ -d "${_parent}/${_known}" ] && [ ! -L "${_parent}/${_known}" ]; then
            return 1
        fi
    done
    for _ent in "$_parent"/*; do
        [ -e "$_ent" ] || continue
        _bn="${_ent##*/}"
        case "$_bn" in
            0|100|public|database|base|bundle|location|settingsdata|com.*|*.*) continue ;;
        esac
        case "$_bn" in
            *[!a-z0-9_-]*) ;;
            *) continue ;;
        esac
        case "$_bn" in
            *[!A-Z0-9_-]*) ;;
            *) continue ;;
        esac
        if printf '%s' "$_bn" | grep -qaE '^[A-Za-z0-9+,_-]{22,}$'; then
            return 0
        fi
    done
    return 1
}

is_whitelisted_db_name() {
    _bn="$1"
    case "$_bn" in
        ""|.*|*"/"*|*".."*) return 1 ;;
        settingsdata*.db|global_settings*.db) ;;
        *) return 1 ;;
    esac
    case "$_bn" in
        *[!A-Za-z0-9._-]*) return 1 ;;
        *_bak.db|*.bak.db|*-bak.db|*_backup.db|*backup*.db|*clone*.db|*_tmp.db|*.tmp.db|*-tmp.db|*_temp.db|*_old.db|*_corrupt.db)
            return 1
            ;;
    esac
    return 0
}

repair_sidecars_owner() {
    _db="$1"
    is_root_uid || return 0
    _du="$(stat -c '%u' "$_db" 2>/dev/null || printf '0')"
    _dg="$(stat -c '%g' "$_db" 2>/dev/null || printf '0')"
    if [ "$_du" = "0" ] || [ "$_dg" = "0" ] || [ -z "$_du" ] || [ -z "$_dg" ]; then
        return 0
    fi
    for _sfx in -wal -shm -journal; do
        _sf="${_db}${_sfx}"
        [ -L "$_sf" ] && { SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1)); continue; }
        [ -f "$_sf" ] || continue
        _nl="$(stat -c '%h' "$_sf" 2>/dev/null || printf '0')"
        [ "$_nl" = "1" ] || continue
        _su="$(stat -c '%u' "$_sf" 2>/dev/null || printf '')"
        _sg="$(stat -c '%g' "$_sf" 2>/dev/null || printf '')"
        if [ "$_su" != "$_du" ] || [ "$_sg" != "$_dg" ]; then
            if [ "$DRY_RUN" = "0" ]; then
                chown "${_du}:${_dg}" "$_sf" 2>/dev/null || true
                chmod 0660 "$_sf" 2>/dev/null || true
            fi
            SIDECARS_REPAIRED=$((SIDECARS_REPAIRED + 1))
        fi
    done
}

run_sql_retry() {
    _db="$1"
    _sql="$2"
    _ro="$3"
    _try=0
    while [ "$_try" -lt 3 ]; do
        _rc=0
        if [ "$_ro" = "1" ]; then
            _out="$("$SQLITE_BIN" -readonly -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
            if [ "$_rc" -ne 0 ]; then
                # Fallback if older sqlite3 CLI lacks -readonly flag
                _rc=0
                _out="$("$SQLITE_BIN" -cmd ".timeout 3000" "file:${_db}?mode=ro" "$_sql" 2>/dev/null)" || _rc=$?
            fi
        else
            _out="$("$SQLITE_BIN" -cmd ".timeout 3000" "$_db" "$_sql" 2>/dev/null)" || _rc=$?
        fi
        if [ "$_rc" -eq 0 ]; then
            printf '%s\n' "$_out"
            return 0
        fi
        _try=$((_try + 1))
        sleep 1 2>/dev/null || true
    done
    return 1
}

seed_one_db_sqlite3() {
    _db="$1"
    if [ -L "$_db" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 0
    fi
    [ -f "$_db" ] || return 0
    _nl="$(stat -c '%h' "$_db" 2>/dev/null || printf '0')"
    [ "$_nl" = "1" ] || return 0
    repair_sidecars_owner "$_db"

    _ewl="$(sql_escape_quotes "$CANON_WL")"
    _db_dirty=0
    _db_matched=0
    for _tbl in SETTINGSDATA USER_SETTINGSDATA_100 USER_SETTINGSDATA_SECURE_100 USER_SETTINGSDATA USER_SETTINGSDATA_SECURE USER_SETTINGSDATA_SECURE_0; do
        _has="$(run_sql_retry "$_db" "SELECT name FROM sqlite_master WHERE type='table' AND name='${_tbl}';" 1 || printf '')"
        [ "$_has" = "$_tbl" ] || continue
        _cols="$(run_sql_retry "$_db" "PRAGMA table_info(${_tbl});" 1 || printf '')"
        _kcol=""
        case "$_cols" in
            *"|KEYWORD|"*) _kcol="KEYWORD" ;;
            *"|KEY|"*) _kcol="KEY" ;;
            *) continue ;;
        esac
        _db_matched=1
        _wl_ok="$(run_sql_retry "$_db" "SELECT COUNT(*) FROM ${_tbl} WHERE ${_kcol}='location_kit_api_control_white_list' AND instr(VALUE,'\"startScan\"')>0 AND instr(VALUE,'\"com.huawei.hmsapp.compass\"')>0 AND instr(VALUE,'\"com.huawei.hmsapp.totemweather\"')>0 AND instr(VALUE,'\"com.huawei.hmos.maps.app\"')>0;" 1 || printf '0')"
        _sw_cnt="$(run_sql_retry "$_db" "SELECT COUNT(*) FROM ${_tbl} WHERE ${_kcol}='location_switch_enable';" 1 || printf '0')"
        if [ "$_wl_ok" = "1" ] && [ "${_sw_cnt:-0}" -ge 1 ] 2>/dev/null; then
            continue
        fi
        _db_dirty=1
        if [ "$DRY_RUN" = "0" ]; then
            run_sql_retry "$_db" "BEGIN IMMEDIATE;
UPDATE ${_tbl} SET VALUE='${_ewl}' WHERE ${_kcol}='location_kit_api_control_white_list';
INSERT INTO ${_tbl} (${_kcol}, VALUE)
  SELECT 'location_kit_api_control_white_list', '${_ewl}'
  WHERE NOT EXISTS (SELECT 1 FROM ${_tbl} WHERE ${_kcol}='location_kit_api_control_white_list');
INSERT INTO ${_tbl} (${_kcol}, VALUE)
  SELECT 'location_switch_enable', '1'
  WHERE NOT EXISTS (SELECT 1 FROM ${_tbl} WHERE ${_kcol}='location_switch_enable');
COMMIT;" 0 >/dev/null || return 1
        fi
    done

    if [ "$_db_matched" = "0" ]; then
        repair_sidecars_owner "$_db"
        return 0
    fi
    if [ "$_db_dirty" = "1" ]; then
        if [ "$DRY_RUN" = "0" ]; then
            run_sql_retry "$_db" "PRAGMA wal_checkpoint(TRUNCATE);" 0 >/dev/null || true
            repair_sidecars_owner "$_db"
        fi
        DBS_SEEDED=$((DBS_SEEDED + 1))
    else
        repair_sidecars_owner "$_db"
        DBS_UNCHANGED=$((DBS_UNCHANGED + 1))
    fi
    return 0
}

maybe_seed_cand_db() {
    _cand="$1"
    [ -e "$_cand" ] || [ -L "$_cand" ] || return 0
    if [ -L "$_cand" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 0
    fi
    [ -f "$_cand" ] || return 0
    _bn="${_cand##*/}"
    is_whitelisted_db_name "$_bn" || return 0
    seed_one_db_sqlite3 "$_cand" || SEEDER_RC=1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --apply) DRY_RUN=0 ;;
        --dry-run) DRY_RUN=1 ;;
        --sysroot|--root)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: $1 requires DIR" >&2; exit 2; }
            SYSROOT="$2"
            shift
            ;;
        --data-root)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --data-root requires DIR" >&2; exit 2; }
            DATA_ROOT="$2"
            shift
            ;;
        --seeder)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --seeder requires BIN" >&2; exit 2; }
            SEEDER_BIN="$2"
            shift
            ;;
        --sqlite3)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --sqlite3 requires BIN" >&2; exit 2; }
            SQLITE_BIN="$2"
            shift
            ;;
        --allow-sqlite3-fallback) ALLOW_SQLITE_FALLBACK=1 ;;
        --status-file)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --status-file requires FILE" >&2; exit 2; }
            STATUS_FILE="$2"
            shift
            ;;
        --watch-sec)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --watch-sec requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 3600 ] || { printf '%s\n' "ERR: invalid --watch-sec: $2" >&2; exit 2; }
            WATCH_SEC="$2"
            shift
            ;;
        --poll-ms)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --poll-ms requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -ge 20 ] && [ "$2" -le 60000 ] || { printf '%s\n' "ERR: invalid --poll-ms: $2" >&2; exit 2; }
            POLL_MS="$2"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'ERR: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

if [ -n "$SYSROOT" ] && has_dotdot "$SYSROOT"; then
    printf '%s\n' "ERR: --sysroot rejects .. segment" >&2
    exit 2
fi
if [ -n "$DATA_ROOT" ] && has_dotdot "$DATA_ROOT"; then
    printf '%s\n' "ERR: --data-root rejects .. segment" >&2
    exit 2
fi
if [ -n "$STATUS_FILE" ] && has_dotdot "$STATUS_FILE"; then
    printf '%s\n' "ERR: --status-file rejects .. segment" >&2
    exit 2
fi

SYSROOT="${SYSROOT%/}"
if [ -z "$DATA_ROOT" ]; then
    if [ -n "$SYSROOT" ]; then
        DATA_ROOT="${SYSROOT}/data"
    else
        DATA_ROOT="/data"
    fi
else
    DATA_ROOT="${DATA_ROOT%/}"
fi

# Derive effective sysroot for native seeder so --data-root without --sysroot
# can NEVER silently target live /data!
NATIVE_SYSROOT="$SYSROOT"
NATIVE_SAFE=1
if [ -z "$NATIVE_SYSROOT" ] && [ "$DATA_ROOT" != "/data" ]; then
    case "$DATA_ROOT" in
        */data)
            NATIVE_SYSROOT="${DATA_ROOT%/data}"
            [ -n "$NATIVE_SYSROOT" ] || NATIVE_SAFE=0
            ;;
        *)
            NATIVE_SAFE=0
            ;;
    esac
fi

if [ -z "$SEEDER_BIN" ]; then
    if [ "$NATIVE_SAFE" = "1" ]; then
        SEEDER_BIN="${NATIVE_SYSROOT}/vendor/bin/dijun_loc_el2_seed"
    fi
fi
if [ -z "$STATUS_FILE" ]; then
    STATUS_FILE="${DATA_ROOT}/vendor/gnss/el2_rdb_seed.status"
fi

if [ -L "$DATA_ROOT" ]; then
    printf '%s\n' "MOD07_EL2_SEED_RESULT=FAIL_SYMLINK_DATA_ROOT"
    exit 1
fi

# 1. Ensure GNSS runtime directories (0770 gps:gps when root), rejecting ancestor symlinks
if ensure_safe_dir "${DATA_ROOT}/vendor" 0755 ""; then
    ensure_safe_dir "${DATA_ROOT}/vendor/gnss" 0770 "${GPS_UID}:${GPS_GID}" || true
fi
if [ -d "${DATA_ROOT}/dijun-sidecar/data_vendor" ] && check_no_symlink_under_root "$DATA_ROOT" "${DATA_ROOT}/dijun-sidecar/data_vendor"; then
    ensure_safe_dir "${DATA_ROOT}/dijun-sidecar/data_vendor/gnss" 0770 "${GPS_UID}:${GPS_GID}" || true
fi

# 2. Detect fscrypt-locked EL2 state gracefully without aborting
if looks_like_fscrypt_locked "${DATA_ROOT}/service/el2" || \
   looks_like_fscrypt_locked "${DATA_ROOT}/service/el2/100" || \
   looks_like_fscrypt_locked "${DATA_ROOT}/app/el2" || \
   looks_like_fscrypt_locked "${DATA_ROOT}/app/el2/100"
then
    EL2_LOCKED=1
fi

# 3. Ensure bt_wifi_white_list.conf (0640 1021:1021) when EL2 public exists and is unlocked
EL2_PUB="${DATA_ROOT}/service/el2/public"
if [ -d "$EL2_PUB" ] && check_no_symlink_under_root "$DATA_ROOT" "$EL2_PUB"; then
    if ! looks_like_fscrypt_locked "$EL2_PUB"; then
        if ensure_safe_dir "${EL2_PUB}/location" 0755 "${GPS_UID}:${GPS_GID}"; then
            atomic_write_text_if_changed \
                "${EL2_PUB}/location/bt_wifi_white_list.conf" \
                "$CANON_WL" \
                0640 \
                "${GPS_UID}:${GPS_GID}" \
                "conf" || true
        fi
    fi
fi

# 4. Seed settingsdata RDBs: prefer native privilege-dropped dijun_loc_el2_seed
if [ "$NATIVE_SAFE" = "1" ] && [ -n "$SEEDER_BIN" ] && [ -x "$SEEDER_BIN" ] && [ ! -L "$SEEDER_BIN" ]; then
    SEEDER_USED="native"
    if [ "$DRY_RUN" = "0" ]; then
        _rc=0
        if [ -n "$NATIVE_SYSROOT" ]; then
            "$SEEDER_BIN" --sysroot "$NATIVE_SYSROOT" --watch-sec "$WATCH_SEC" --poll-ms "$POLL_MS" --status-file "$STATUS_FILE" >/dev/null 2>&1 || _rc=$?
        else
            "$SEEDER_BIN" --watch-sec "$WATCH_SEC" --poll-ms "$POLL_MS" --status-file "$STATUS_FILE" >/dev/null 2>&1 || _rc=$?
        fi
        SEEDER_RC="$_rc"
    fi
elif [ "$ALLOW_SQLITE_FALLBACK" = "1" ] && [ -n "$SQLITE_BIN" ] && [ -x "$SQLITE_BIN" ]; then
    SEEDER_USED="sqlite3_fallback"
    for _dir in \
        "${DATA_ROOT}/service/el1/public/database/settingsdata" \
        "${DATA_ROOT}/service/el1/public/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/app/el1/0/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/app/el1/public/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/app/el1/100/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/service/el2/100/database/settingsdata" \
        "${DATA_ROOT}/service/el2/100/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/app/el2/0/database/com.ohos.settingsdata" \
        "${DATA_ROOT}/app/el2/100/database/com.ohos.settingsdata"
    do
        if ! check_no_symlink_under_root "$DATA_ROOT" "$_dir"; then
            continue
        fi
        [ -d "$_dir" ] || continue
        for _cand in "$_dir"/*.db; do
            maybe_seed_cand_db "$_cand"
        done
        for _d1 in "$_dir"/*; do
            [ -e "$_d1" ] || [ -L "$_d1" ] || continue
            if [ -L "$_d1" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_d1" ] || continue
            for _cand in "$_d1"/*.db; do
                maybe_seed_cand_db "$_cand"
            done
            for _d2 in "$_d1"/*; do
                [ -e "$_d2" ] || [ -L "$_d2" ] || continue
                if [ -L "$_d2" ]; then
                    SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                    continue
                fi
                [ -d "$_d2" ] || continue
                for _cand in "$_d2"/*.db; do
                    maybe_seed_cand_db "$_cand"
                done
                for _d3 in "$_d2"/*; do
                    [ -e "$_d3" ] || [ -L "$_d3" ] || continue
                    if [ -L "$_d3" ]; then
                        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                        continue
                    fi
                    [ -d "$_d3" ] || continue
                    for _cand in "$_d3"/*.db; do
                        maybe_seed_cand_db "$_cand"
                    done
                done
            done
        done
    done
fi

# 5. Write deterministic 0644 status file only when native seeder did not already write it
if [ "$SEEDER_USED" != "native" ]; then
    _st_state="PENDING"
    if [ "$EL2_LOCKED" = "1" ]; then
        _st_state="EL2_LOCKED"
    elif [ "$DBS_SEEDED" -gt 0 ] || [ "$DBS_UNCHANGED" -gt 0 ] || [ "$CONF_WRITTEN" -gt 0 ] || [ "$CONF_HEALED" -gt 0 ] || [ "$CONF_UNCHANGED" -gt 0 ]; then
        _st_state="READY"
    fi
    _st_line="status=${_st_state} mode=${SEEDER_USED} conf_ok=$((CONF_WRITTEN + CONF_HEALED + CONF_UNCHANGED)) dbs_ok=$((DBS_SEEDED + DBS_UNCHANGED)) el2_locked=${EL2_LOCKED} build=${BUILD_TAG}"
    _st_dir="${STATUS_FILE%/*}"
    if [ -d "$_st_dir" ] && [ ! -L "$_st_dir" ]; then
        atomic_write_text_if_changed "$STATUS_FILE" "$_st_line" 0644 "" "status" || true
    fi
    if [ "$STATUS_FILE" = "${DATA_ROOT}/vendor/gnss/el2_rdb_seed.status" ] && \
       [ -d "${DATA_ROOT}/vendor/dijun" ] && \
       check_no_symlink_under_root "$DATA_ROOT" "${DATA_ROOT}/vendor/dijun"; then
        atomic_write_text_if_changed "${DATA_ROOT}/vendor/dijun/el2_rdb_seed.status" "$_st_line" 0644 "" "status_mirror" || true
    fi
fi

printf 'EL2_FSCRYPT_LOCKED=%s\n' "$EL2_LOCKED"
printf 'MOD07_EL2_SEED_RESULT=%s mode=%s rc=%s dirs=%s conf_written=%s conf_healed=%s conf_unchanged=%s dbs_seeded=%s dbs_unchanged=%s sidecars_repaired=%s symlinks_rejected=%s\n' \
    "$([ "$SEEDER_RC" = "0" ] && printf 'PASS' || printf 'FAIL')" \
    "$SEEDER_USED" "$SEEDER_RC" "$DIRS_CREATED" "$CONF_WRITTEN" "$CONF_HEALED" \
    "$CONF_UNCHANGED" "$DBS_SEEDED" "$DBS_UNCHANGED" "$SIDECARS_REPAIRED" "$SYMLINKS_REJECTED"

[ "$SEEDER_RC" = "0" ]
