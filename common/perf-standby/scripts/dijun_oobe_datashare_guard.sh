#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# ALPHA-R2-TRACK1: Deterministic, idempotent OOBE + SettingsData StoreMetaData self-heal guard.
#
# Solves BOTH empirically verified OOBE regressions WITHOUT touching stock SceneBoard.hap:
#   1. Boot-1 Empty-/data Desktop Lock (distributeddata err:27394093 + ConnectExtension ret:22):
#      When com.ohos.settingsdata creates settingsdata.db before distributeddata finishes first-boot
#      BMS/meta initialization, distributeddata's service_meta (gen_natural_store.db -> sync_data &
#      local_data) lacks KvStoreMetaData###...com.ohos.settingsdata...settingsdata (binary-verified
#      in libdistributeddatasvcfwk.z.so StoreMetaData::GetKey @0x69400 and libdistributeddatasvc.z.so
#      SaveMetaData @0x21a7a8..0x21a890), while SettingsDBHelper caches its rdbStore singleton and
#      never re-emits RdbServiceImpl::AfterOpen().
#      In --heal-boot mode, this guard verifies via zero-side-effect SQLite WAL snapshot reads that
#      settingsdata.db exists while KvStoreMetaData for com.ohos.settingsdata is absent from
#      distributeddata/meta (skipping meta/backup), then cleanly signals com.ohos.settingsdata
#      (SIGTERM, verified exact argv0 in /proc/<pid>/cmdline via NUL-safe cmp -n without temp files,
#      bounded max 2 restarts with cooldown) so subsequent non-proxy DataAbility reconnect respawns
#      it, invoking RdbServiceImpl::AfterOpen() to heal DataShare silent-proxy and unlock desktop.
#   2. Boot-2 Double OOBE Loop (stale OobePreferences_OobeManager="0" + SettingsData DB not ready):
#      In --sync-prefs-only mode (post-fs-data, <50 ms, before SceneBoard launches) and during
#      --heal-boot, if settingsdata.db ALREADY records BOTH device_provisioned='1' AND
#      user_setup_complete='1', this guard atomically syncs SceneBoard's EL1
#      OobePreferences_OobeManager XML (both haps/*/preferences and ApplicationContext preferences/,
#      handling multiline, minified single-line, self-closing tags, and stale .bak files) while
#      preserving non-root uid:gid, file mode, and all sibling keys so SCBOobeManager reads "1"
#      on Boot 2 and never re-enables HwStartupGuide.
#
# Hard Engineering Guarantees:
#   - ZERO unbounded `while :;` or `while true` loops; every loop has explicit numeric bounds.
#   - ZERO mksh-unsafe `\'` / `\"` / `\}` inside double-quoted `${...}` expansions.
#   - Strictly POSIX sh + toybox compliant: ZERO tr, awk, sed, grep \|, heredoc (<<EOF),
#     bash [[ ]], local, function, pipefail, or recursive-remove.
#   - Symlink-safe under DATA_ROOT; zero-side-effect SQLite WAL snapshot reads NEVER create
#     root-owned (0:0) -wal/-shm files in live distributeddata or settingsdata directories.

set -eu
umask 0022

CH_SQ="'"
CH_PIPE='|'
CH_SLASH='/'
_nl_init="$(printf '\n_')"
CH_NL="${_nl_init%_}"

MAX_LOOP_CAP=4096
MAX_PATH_SEGS=64
MAX_XML_LINES=1024
MAX_PROC_SCAN=4096
MAX_WATCH_TICKS_CAP=600

MODE="heal-boot"
DRY_RUN=0
DATA_ROOT="${DATA_ROOT:-/data}"
PROC_ROOT="/proc"
SQLITE_BIN="${SQLITE3_BIN:-${DIJUN_SQLITE3_BIN:-}}"
STATUS_FILE=""
KILL_CMD=""
KICK_CMD=""
LS_CMD=""
CHCON_CMD=""
WATCH_SEC=0
POLL_MS=2000
MAX_RESTARTS=2
COOLDOWN_SEC=6
MIN_TICKS_EMPTY_META=5
NO_SDB_HEAL_SEC=15

META_STATE="unknown"
PREFS_SYNCED=0
PREFS_UNCHANGED=0
RESTARTS_SENT=0
SYMLINKS_REJECTED=0
SIDECARS_REPAIRED=0
DIRS_RELABELED=0
OOBE_DIRS_ALL_LABELED=0
LABELED_OOBE_DIRS="$CH_PIPE"
OOBE_DONE_IN_DB=0
MONO_BASE_SEC=""
MONO_SEC_OUT=0
MONO_MS_OUT=0
SQL_RO_OUT=""
SQL_ESC_OUT=""
FOUND_PID=""
FOUND_SDB=""
FOUND_MDB=""
LS_CTX_OUT=""
META_HAS_SCHEMA_OUT=0
META_OK_OUT=0
META_ANY_OUT=0
RESOLVED_UID=""
RESOLVED_GID=""
ACTIVE_SNAP_DIR=""

cleanup_snap_dir() {
    if [ -n "${ACTIVE_SNAP_DIR:-}" ] && [ -d "$ACTIVE_SNAP_DIR" ] && [ ! -L "$ACTIVE_SNAP_DIR" ]; then
        rm -f \
            "${ACTIVE_SNAP_DIR}/snap.db" \
            "${ACTIVE_SNAP_DIR}/snap.db-wal" \
            "${ACTIVE_SNAP_DIR}/snap.db-shm" \
            "${ACTIVE_SNAP_DIR}/snap.db-journal" 2>/dev/null || true
        rmdir "$ACTIVE_SNAP_DIR" 2>/dev/null || true
    fi
    ACTIVE_SNAP_DIR=""
}

trap cleanup_snap_dir EXIT HUP INT TERM

usage() {
    printf '%s\n' \
        "Usage: dijun_oobe_datashare_guard.sh [OPTIONS]" \
        "  --sync-prefs-only     Sync SceneBoard OobePreferences to '1' only if settingsdata confirms OOBE done" \
        "  --heal-boot           Verify/heal distributeddata KvStoreMetaData for com.ohos.settingsdata + sync prefs" \
        "  --dry-run             Inspect state without writing under DATA_ROOT or signaling processes" \
        "  --data-root DIR       Override /data root (default: /data)" \
        "  --proc-root DIR       Override /proc root for isolated tests (default: /proc)" \
        "  --sqlite3 BIN         Explicit sqlite3 binary path" \
        "  --status-file FILE    Override status output path" \
        "  --kill-cmd BIN        Override signal command for isolated tests (default: built-in kill -TERM)" \
        "  --kick-cmd BIN        Optional custom wake helper command after restart (disabled by default)" \
        "  --ls-cmd BIN          Override ls binary for non-recursive SELinux context inspection in tests" \
        "  --chcon-cmd BIN       Override chcon binary for non-recursive single-dir relabel in tests" \
        "  --watch-sec N         Bounded poll window in seconds for --heal-boot (0..300)" \
        "  --poll-ms N           Poll interval in ms (100..30000, default: 2000)" \
        "  --max-restarts N      Max com.ohos.settingsdata restarts per boot (0..5, default: 2)" \
        "  --cooldown-sec N      Minimum seconds between restarts (0..60, default: 6)" \
        "  --no-sdb-heal-sec N   Seconds _mdb may lack settingsdata meta without _sdb before restart (0..300, default: 15)" \
        "  -h, --help            Show this help"
}

has_dotdot() {
    case "/$1/" in
        *"/../"*) return 0 ;;
        *) return 1 ;;
    esac
}

is_uint() {
    case "$1" in
        ""|*[!0-9]*|0[0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_root_uid() {
    _u="$(id -u 2>/dev/null || printf '1')"
    [ "$_u" = "0" ]
}

read_mono_sec_into() {
    MONO_SEC_OUT=0
    if [ -r /proc/uptime ]; then
        _up_raw=""
        _up_idle=""
        if read -r _up_raw _up_idle < /proc/uptime 2>/dev/null; then
            _up_int="${_up_raw%%.*}"
            if is_uint "$_up_int"; then
                MONO_SEC_OUT="$_up_int"
                return 0
            fi
        fi
    fi
    _d_sec="$(date +%s 2>/dev/null || printf '0')"
    if is_uint "$_d_sec"; then
        MONO_SEC_OUT="$_d_sec"
    fi
    return 0
}

# Read monotonic elapsed milliseconds relative to first observation (10 ms resolution from
# /proc/uptime centiseconds). Relative offset stays in 0..86400990 ms, immune to mksh R59
# 32-bit signed int overflow and octal 08/09 parsing traps.
read_mono_ms_into() {
    MONO_MS_OUT=0
    _rm_sec=""
    _rm_ms=0
    if [ -r /proc/uptime ]; then
        _rm_raw=""
        _rm_idle=""
        if read -r _rm_raw _rm_idle < /proc/uptime 2>/dev/null; then
            _rm_int="${_rm_raw%%.*}"
            if is_uint "$_rm_int"; then
                _rm_sec="$_rm_int"
                case "$_rm_raw" in
                    *.*)
                        _rm_frac="${_rm_raw#*.}"
                        if [ "${#_rm_frac}" -ge 2 ]; then
                            _rm_rest="${_rm_frac#??}"
                            _rm_f2="${_rm_frac%"$_rm_rest"}"
                        elif [ "${#_rm_frac}" -eq 1 ]; then
                            _rm_f2="${_rm_frac}0"
                        else
                            _rm_f2="00"
                        fi
                        case "$_rm_f2" in
                            [0-9][0-9])
                                case "$_rm_f2" in
                                    0?) _rm_f2="${_rm_f2#0}" ;;
                                esac
                                _rm_ms=$((_rm_f2 * 10))
                                ;;
                        esac
                        ;;
                esac
            fi
        fi
    fi
    if [ -z "$_rm_sec" ]; then
        _rm_dsec="$(date +%s 2>/dev/null || printf '0')"
        if is_uint "$_rm_dsec"; then
            _rm_sec="$_rm_dsec"
        else
            _rm_sec=0
        fi
    fi
    if [ -z "$MONO_BASE_SEC" ]; then
        MONO_BASE_SEC="$_rm_sec"
    fi
    _rm_rel=$((_rm_sec - MONO_BASE_SEC))
    if [ "$_rm_rel" -lt 0 ]; then
        MONO_BASE_SEC="$_rm_sec"
        _rm_rel=0
    elif [ "$_rm_rel" -gt 86400 ]; then
        _rm_rel=86400
    fi
    MONO_MS_OUT=$((_rm_rel * 1000 + _rm_ms))
    return 0
}

find_sqlite3() {
    if [ -n "$SQLITE_BIN" ] && [ -x "$SQLITE_BIN" ]; then
        printf '%s\n' "$SQLITE_BIN"
        return 0
    fi
    for _cand in \
        /system/bin/sqlite3 \
        /vendor/bin/sqlite3 \
        /usr/bin/sqlite3 \
        /bin/sqlite3
    do
        if [ -x "$_cand" ]; then
            printf '%s\n' "$_cand"
            return 0
        fi
    done
    command -v sqlite3 2>/dev/null || return 1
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
    _p_iter=0
    _p_truncated=0
    while [ -n "$_rest" ] && [ "$_p_iter" -lt "$MAX_PATH_SEGS" ]; do
        _p_iter=$((_p_iter + 1))
        _p_prev="$_rest"
        case "$_rest" in
            *"$CH_SLASH"*)
                _seg="${_rest%%"$CH_SLASH"*}"
                _rest="${_rest#*"$CH_SLASH"}"
                if [ "$_rest" = "$_p_prev" ]; then
                    _p_truncated=1
                    break
                fi
                ;;
            *)
                _seg="$_rest"
                _rest=""
                ;;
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
    if [ "$_p_truncated" = "1" ] || { [ -n "$_rest" ] && [ "$_p_iter" -ge "$MAX_PATH_SEGS" ]; }; then
        if [ -L "$_target" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        fi
        return 1
    fi
    return 0
}

resolve_nonroot_owner() {
    _rno_target="$1"
    _rno_du="$(stat -c '%u' "$_rno_target" 2>/dev/null || printf '')"
    _rno_dg="$(stat -c '%g' "$_rno_target" 2>/dev/null || printf '')"
    if [ -z "$_rno_du" ] || [ -z "$_rno_dg" ] || [ "$_rno_du" = "0" ] || [ "$_rno_dg" = "0" ]; then
        _rno_pdir="${_rno_target%/*}"
        if [ -n "$_rno_pdir" ] && [ -d "$_rno_pdir" ] && [ ! -L "$_rno_pdir" ]; then
            _rno_pu="$(stat -c '%u' "$_rno_pdir" 2>/dev/null || printf '')"
            _rno_pg="$(stat -c '%g' "$_rno_pdir" 2>/dev/null || printf '')"
            if [ -n "$_rno_pu" ] && [ -n "$_rno_pg" ] && [ "$_rno_pu" != "0" ] && [ "$_rno_pg" != "0" ]; then
                _rno_du="$_rno_pu"
                _rno_dg="$_rno_pg"
            fi
        fi
    fi
    RESOLVED_UID="$_rno_du"
    RESOLVED_GID="$_rno_dg"
}

repair_sidecars_owner_only() {
    _rp_db="$1"
    _rp_ou="$2"
    _rp_og="$3"
    if is_root_uid && [ -n "$_rp_ou" ] && [ -n "$_rp_og" ] && [ "$_rp_ou" != "0" ] && [ "$_rp_og" != "0" ]; then
        for _rp_sfx in -wal -shm -journal; do
            _rp_sf="${_rp_db}${_rp_sfx}"
            [ -L "$_rp_sf" ] && { SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1)); continue; }
            [ -f "$_rp_sf" ] || continue
            _rp_nl="$(stat -c '%h' "$_rp_sf" 2>/dev/null || printf '0')"
            [ "$_rp_nl" = "1" ] || continue
            _rp_su="$(stat -c '%u' "$_rp_sf" 2>/dev/null || printf '')"
            _rp_sg="$(stat -c '%g' "$_rp_sf" 2>/dev/null || printf '')"
            if [ "$_rp_su" != "$_rp_ou" ] || [ "$_rp_sg" != "$_rp_og" ]; then
                if [ "$DRY_RUN" = "0" ]; then
                    chown "${_rp_ou}:${_rp_og}" "$_rp_sf" 2>/dev/null || true
                    chmod 0660 "$_rp_sf" 2>/dev/null || true
                fi
                SIDECARS_REPAIRED=$((SIDECARS_REPAIRED + 1))
            fi
        done
    fi
}

# Zero-side-effect SQLite read-only query (runs in parent shell via run_sql_ro_into so
# SYMLINKS_REJECTED, SIDECARS_REPAIRED, and ACTIVE_SNAP_DIR trap state propagate cleanly):
# - Never creates root-owned (0:0) -wal/-shm files inside live distributeddata or settingsdata dirs.
# - Copies .db + optional .db-wal into a private 0700 per-PID snapshot directory so uncheckpointed
#   WAL transactions are visible with zero lock contention against running daemons.
# - In --dry-run, NEVER writes under DATA_ROOT (uses immutable=1 when -wal is empty/absent, or
#   $TMPDIR snapshot when explicitly set, or -readonly only when -shm already exists).
run_sql_ro_into() {
    SQL_RO_OUT=""
    _rs_db="$1"
    _rs_sql="$2"
    [ -f "$_rs_db" ] && [ ! -L "$_rs_db" ] || return 1

    _rs_snap_base=""
    if [ "$DRY_RUN" = "0" ]; then
        _rs_vdir="${DATA_ROOT}/vendor/dijun"
        if check_no_symlink_under_root "$DATA_ROOT" "$_rs_vdir" && mkdir -p "$_rs_vdir" 2>/dev/null; then
            _rs_snap_base="$_rs_vdir"
        fi
    elif [ -n "${TMPDIR:-}" ] && [ -d "${TMPDIR}" ] && [ ! -L "${TMPDIR}" ] && ! has_dotdot "${TMPDIR}"; then
        case "${TMPDIR%/}" in
            "${DATA_ROOT}"|"${DATA_ROOT}"/*) ;;
            *) _rs_snap_base="${TMPDIR%/}" ;;
        esac
    fi

    if [ -n "$_rs_snap_base" ]; then
        _rs_try=0
        while [ "$_rs_try" -lt 2 ]; do
            _rs_sdir="${_rs_snap_base}/.oobe_guard_snap.$$"
            if [ -L "$_rs_sdir" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                return 1
            fi
            ACTIVE_SNAP_DIR="$_rs_sdir"
            if mkdir -p "$_rs_sdir" 2>/dev/null; then
                chmod 0700 "$_rs_sdir" 2>/dev/null || true
                _rs_copy="${_rs_sdir}/snap.db"
                rm -f "$_rs_copy" "${_rs_copy}-wal" "${_rs_copy}-shm" "${_rs_copy}-journal" 2>/dev/null || true
                if cp "$_rs_db" "$_rs_copy" 2>/dev/null; then
                    if [ -f "${_rs_db}-wal" ] && [ ! -L "${_rs_db}-wal" ]; then
                        cp "${_rs_db}-wal" "${_rs_copy}-wal" 2>/dev/null || true
                    fi
                    _rs_rc=0
                    _rs_res="$("$SQLITE_BIN" -cmd ".timeout 2000" "$_rs_copy" "$_rs_sql" 2>/dev/null)" || _rs_rc=$?
                    cleanup_snap_dir
                    if [ "$_rs_rc" -eq 0 ]; then
                        SQL_RO_OUT="$_rs_res"
                        return 0
                    fi
                else
                    cleanup_snap_dir
                fi
            else
                cleanup_snap_dir
            fi
            _rs_try=$((_rs_try + 1))
        done
        return 1
    fi

    # Dry-run without external TMPDIR (or non-writable vendor dir): never create -wal/-shm in live dir
    if [ ! -s "${_rs_db}-wal" ]; then
        _rs_rc=0
        _rs_res="$("$SQLITE_BIN" -cmd ".timeout 2000" "file:${_rs_db}?mode=ro&immutable=1" "$_rs_sql" 2>/dev/null)" || _rs_rc=$?
        if [ "$_rs_rc" -eq 0 ]; then
            SQL_RO_OUT="$_rs_res"
            return 0
        fi
    fi

    if [ -f "${_rs_db}-shm" ] && [ ! -L "${_rs_db}-shm" ]; then
        resolve_nonroot_owner "$_rs_db"
        _rs_ou="$RESOLVED_UID"
        _rs_og="$RESOLVED_GID"
        _rs_rc=0
        _rs_res="$("$SQLITE_BIN" -readonly -cmd ".timeout 2000" "$_rs_db" "$_rs_sql" 2>/dev/null)" || _rs_rc=$?
        repair_sidecars_owner_only "$_rs_db" "$_rs_ou" "$_rs_og"
        if [ "$_rs_rc" -eq 0 ]; then
            SQL_RO_OUT="$_rs_res"
            return 0
        fi
    fi

    # Last-resort immutable read so --dry-run never drops root-owned sidecars in live dir
    _rs_rc=0
    _rs_res="$("$SQLITE_BIN" -cmd ".timeout 2000" "file:${_rs_db}?mode=ro&immutable=1" "$_rs_sql" 2>/dev/null)" || _rs_rc=$?
    if [ "$_rs_rc" -eq 0 ]; then
        SQL_RO_OUT="$_rs_res"
        return 0
    fi
    return 1
}

run_sql_ro() {
    if run_sql_ro_into "$1" "$2"; then
        printf '%s\n' "$SQL_RO_OUT"
        return 0
    fi
    return 1
}

# Locate live settingsdata.db (no subshell when called via find_settingsdata_db_into so
# SYMLINKS_REJECTED propagates cleanly to the parent shell).
# Order: OHOS 7.0 Stage-model entry/rdb first, legacy 3 paths next, then bounded single-level
# glob under app/el1/0/database/com.ohos.settingsdata/*/rdb/settingsdata.db (skip backup & hidden, reject symlinks).
find_settingsdata_db_into() {
    FOUND_SDB=""
    for _cand in \
        "${DATA_ROOT}/app/el1/0/database/com.ohos.settingsdata/entry/rdb/settingsdata.db" \
        "${DATA_ROOT}/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db" \
        "${DATA_ROOT}/service/el1/public/database/settingsdata/rdb/settingsdata.db" \
        "${DATA_ROOT}/service/el1/public/database/com.ohos.settingsdata/rdb/settingsdata.db"
    do
        if ! check_no_symlink_under_root "$DATA_ROOT" "$_cand"; then
            continue
        fi
        if [ -f "$_cand" ] && [ ! -L "$_cand" ]; then
            FOUND_SDB="$_cand"
            return 0
        fi
    done

    _sd_root="${DATA_ROOT}/app/el1/0/database/com.ohos.settingsdata"
    if check_no_symlink_under_root "$DATA_ROOT" "$_sd_root" && [ -d "$_sd_root" ] && [ ! -L "$_sd_root" ]; then
        _sd_iter=0
        for _sd_sub in "$_sd_root"/*; do
            _sd_iter=$((_sd_iter + 1))
            [ "$_sd_iter" -le "$MAX_LOOP_CAP" ] || break
            [ -e "$_sd_sub" ] || [ -L "$_sd_sub" ] || continue
            if [ -L "$_sd_sub" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_sd_sub" ] || continue
            case "${_sd_sub##*/}" in
                backup|entry|rdb|.*) continue ;;
            esac
            _cand="${_sd_sub}/rdb/settingsdata.db"
            if ! check_no_symlink_under_root "$DATA_ROOT" "$_cand"; then
                continue
            fi
            if [ -f "$_cand" ] && [ ! -L "$_cand" ]; then
                FOUND_SDB="$_cand"
                return 0
            fi
        done
    fi
    return 1
}

find_settingsdata_db() {
    if find_settingsdata_db_into; then
        printf '%s\n' "$FOUND_SDB"
        return 0
    fi
    return 1
}

# Extract field 5 (SELinux context) from a single `ls -ldZ` line without globbing or forks.
extract_ls_ctx_into() {
    LS_CTX_OUT=""
    _ls_rem="$1"
    _ls_fld=0
    while [ -n "$_ls_rem" ] && [ "$_ls_fld" -lt 6 ]; do
        _ls_ws=0
        while [ "$_ls_ws" -lt 64 ]; do
            _ls_ws=$((_ls_ws + 1))
            case "$_ls_rem" in
                " "*) _ls_rem="${_ls_rem# }" ;;
                "	"*) _ls_rem="${_ls_rem#	}" ;;
                *) break ;;
            esac
        done
        [ -n "$_ls_rem" ] || break
        _ls_fld=$((_ls_fld + 1))
        _ls_tok="${_ls_rem%%[ 	]*}"
        if [ "$_ls_fld" -eq 5 ]; then
            LS_CTX_OUT="$_ls_tok"
            return 0
        fi
        if [ "$_ls_tok" = "$_ls_rem" ]; then
            break
        fi
        _ls_rem="${_ls_rem#"$_ls_tok"}"
    done
    return 0
}

# Strictly NON-RECURSIVE single-inode SELinux relabel for the 6 OOBE/SettingsData directories
# when labeled `unlabeled:s0` after clean F2FS bring-up.
# IMPORTANT (binary-verified on R2 system_b.img):
#   - OHOS /system/bin/restorecon (0x16a0) calls RestoreconRecurse@plt unconditionally.
#   - PID 1 init libselinuxadp.z.so imports only RestoreconRecurse / RestoreconCommon.
#   - Both would recurse and overwrite child appdat:s0 labels!
#   - /system/bin/chcon -> toybox (chcon_main @0x5e874 / do_chcon @0x5e8c4) calls setfilecon@plt
#     and returns 0 (non-recursive dirtree callback). Because setfilecon dereferences symlinks,
#     we enforce check_no_symlink_under_root + [ ! -L ] right before invoking chcon (NO -R).
# Exact contexts from system_b:/system/etc/selinux/targeted/contexts/file_contexts:
#   L166: /data/app/el1(/.*)?                 -> u:object_r:data_app_el1_file:s0
#   L389: /data/app/el1/[0-9]+/database(/.*)? -> u:object_r:data_app_el1_database_file:s0
#   L523: /data/app/el1/bundle/public(/.*)?   -> u:object_r:app_el1_bundle_public:s0
#   L167: /data/app/el2(/.*)?                 -> u:object_r:data_app_el2_file:s0
#   L390: /data/app/el2/[0-9]+/database(/.*)? -> u:object_r:data_app_el2_database_file:s0
relabel_unlabeled_oobe_dirs_nonrecursive() {
    _ls_bin="$LS_CMD"
    if [ -z "$_ls_bin" ]; then
        if [ -x /system/bin/ls ]; then
            _ls_bin="/system/bin/ls"
        else
            _ls_bin="$(command -v ls 2>/dev/null || printf '')"
        fi
    fi
    [ -n "$_ls_bin" ] && [ -x "$_ls_bin" ] || return 0

    _chcon_bin="$CHCON_CMD"
    if [ -z "$_chcon_bin" ]; then
        if [ -x /system/bin/chcon ]; then
            _chcon_bin="/system/bin/chcon"
        else
            _chcon_bin="$(command -v chcon 2>/dev/null || printf '')"
        fi
    fi

    _all_ok=1
    for _spec in \
        "app/el1/0|u:object_r:data_app_el1_file:s0" \
        "app/el1/0/base|u:object_r:data_app_el1_file:s0" \
        "app/el1/0/database|u:object_r:data_app_el1_database_file:s0" \
        "app/el1/bundle/public/com.ohos.settingsdata|u:object_r:app_el1_bundle_public:s0" \
        "app/el2/0|u:object_r:data_app_el2_file:s0" \
        "app/el2/0/database|u:object_r:data_app_el2_database_file:s0"
    do
        _rel="${_spec%%"$CH_PIPE"*}"
        _want_ctx="${_spec#*"$CH_PIPE"}"
        case "$LABELED_OOBE_DIRS" in
            *"${CH_PIPE}${_rel}${CH_PIPE}"*) continue ;;
        esac
        _udir="${DATA_ROOT}/${_rel}"
        if ! check_no_symlink_under_root "$DATA_ROOT" "$_udir"; then
            _all_ok=0
            continue
        fi
        if [ -L "$_udir" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            _all_ok=0
            continue
        fi
        if [ ! -d "$_udir" ]; then
            _all_ok=0
            continue
        fi
        _ls_line="$("$_ls_bin" -ldZ "$_udir" 2>/dev/null || printf '')"
        _ls_line="${_ls_line%%"$CH_NL"*}"
        extract_ls_ctx_into "$_ls_line"
        case "$LS_CTX_OUT" in
            *:unlabeled:*)
                if [ "$DRY_RUN" = "1" ]; then
                    DIRS_RELABELED=$((DIRS_RELABELED + 1))
                    _all_ok=0
                elif [ -n "$_chcon_bin" ] && [ -x "$_chcon_bin" ]; then
                    if [ -L "$_udir" ] || [ ! -d "$_udir" ] || ! check_no_symlink_under_root "$DATA_ROOT" "$_udir"; then
                        [ -L "$_udir" ] && SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                        _all_ok=0
                    elif "$_chcon_bin" "$_want_ctx" "$_udir" >/dev/null 2>&1; then
                        DIRS_RELABELED=$((DIRS_RELABELED + 1))
                        LABELED_OOBE_DIRS="${LABELED_OOBE_DIRS}${_rel}${CH_PIPE}"
                    else
                        _all_ok=0
                    fi
                else
                    _all_ok=0
                fi
                ;;
            [a-zA-Z]*:[a-zA-Z]*:[a-zA-Z]*:?*)
                LABELED_OOBE_DIRS="${LABELED_OOBE_DIRS}${_rel}${CH_PIPE}"
                ;;
            *)
                # Empty, '?', timestamp, or malformed ls -ldZ output: do NOT cache as labeled; retry next tick.
                _all_ok=0
                ;;
        esac
    done
    OOBE_DIRS_ALL_LABELED="$_all_ok"
    return 0
}

# Inspect distributeddata service_meta DB without creating root-owned sidecars.
eval_distributeddata_meta_into() {
    META_HAS_SCHEMA_OUT=0
    META_OK_OUT=0
    META_ANY_OUT=0
    _em_db="$1"

    _has_sync="0"
    if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sync_data';"; then
        _has_sync="${SQL_RO_OUT%%"$CH_NL"*}"
    fi
    is_uint "$_has_sync" || _has_sync=0

    _has_local="0"
    if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='local_data';"; then
        _has_local="${SQL_RO_OUT%%"$CH_NL"*}"
    fi
    is_uint "$_has_local" || _has_local=0

    if [ "$_has_sync" -eq 0 ] && [ "$_has_local" -eq 0 ]; then
        return 0
    fi
    META_HAS_SCHEMA_OUT=1

    _sd_sync=0
    _any_sync=0
    if [ "$_has_sync" -ge 1 ]; then
        if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM sync_data WHERE (flag & 1) = 0 AND CAST(key AS TEXT) LIKE 'KvStoreMetaData###%com.ohos.settingsdata%settingsdata%';"; then
            _sd_sync="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
        is_uint "$_sd_sync" || _sd_sync=0
        if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM sync_data WHERE (flag & 1) = 0 AND CAST(key AS TEXT) LIKE 'KvStoreMetaData###%';"; then
            _any_sync="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
        is_uint "$_any_sync" || _any_sync=0
    fi

    _sd_local=0
    _any_local=0
    if [ "$_has_local" -ge 1 ]; then
        if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM local_data WHERE CAST(key AS TEXT) LIKE 'KvStoreMetaData###%com.ohos.settingsdata%settingsdata%';"; then
            _sd_local="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
        is_uint "$_sd_local" || _sd_local=0
        if run_sql_ro_into "$_em_db" "SELECT COUNT(*) FROM local_data WHERE CAST(key AS TEXT) LIKE 'KvStoreMetaData###%';"; then
            _any_local="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
        is_uint "$_any_local" || _any_local=0
    fi

    META_ANY_OUT=$((_any_sync + _any_local))
    if [ "$_has_sync" -ge 1 ] && [ "$_has_local" -ge 1 ]; then
        # SaveMetaData writes both GetKeyWithoutPath() -> sync_data (isLocal=0)
        # and GetKey() -> local_data (isLocal=1). Require sync_data present, and also
        # local_data present whenever local_data holds KvStoreMetaData records.
        if [ "$_sd_sync" -ge 1 ] && { [ "$_sd_local" -ge 1 ] || [ "$_any_local" -eq 0 ]; }; then
            META_OK_OUT=1
        fi
    elif [ "$_has_sync" -ge 1 ]; then
        [ "$_sd_sync" -ge 1 ] && META_OK_OUT=1
    elif [ "$_has_local" -ge 1 ]; then
        [ "$_sd_local" -ge 1 ] && META_OK_OUT=1
    fi
    return 0
}

# Read-only check: returns 0 (and sets OOBE_DONE_IN_DB=1) ONLY when BOTH
# device_provisioned='1' AND user_setup_complete='1' are stored in settingsdata.db.
check_oobe_done_in_settingsdata() {
    OOBE_DONE_IN_DB=0
    _co_sdb="$1"
    [ -n "$_co_sdb" ] && [ -f "$_co_sdb" ] && [ ! -L "$_co_sdb" ] || return 1

    _co_dp=""
    if run_sql_ro_into "$_co_sdb" "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEYWORD='device_provisioned' LIMIT 1;"; then
        _co_dp="${SQL_RO_OUT%%"$CH_NL"*}"
    fi
    if [ "$_co_dp" != "1" ]; then
        if run_sql_ro_into "$_co_sdb" "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEY='device_provisioned' LIMIT 1;"; then
            _co_dp="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
    fi
    if [ "$_co_dp" != "1" ]; then
        if run_sql_ro_into "$_co_sdb" "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEYWORD='device_provisioned' LIMIT 1;"; then
            _co_dp="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
    fi
    [ "$_co_dp" = "1" ] || return 1

    _co_usc=""
    if run_sql_ro_into "$_co_sdb" "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='user_setup_complete' LIMIT 1;"; then
        _co_usc="${SQL_RO_OUT%%"$CH_NL"*}"
    fi
    if [ "$_co_usc" != "1" ]; then
        if run_sql_ro_into "$_co_sdb" "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='user_setup_complete' LIMIT 1;"; then
            _co_usc="${SQL_RO_OUT%%"$CH_NL"*}"
        fi
    fi
    [ "$_co_usc" = "1" ] || return 1

    OOBE_DONE_IN_DB=1
    return 0
}

# Atomically sync a single OobePreferences_OobeManager XML file so
# <string key="device_provisioned">1</string> is set while preserving sibling keys & owner.
# Handles multiline XML, minified single-line XML, self-closing tags, and stale .bak files.
sync_one_oobe_prefs_file() {
    _pf="$1"
    _pdir="${_pf%/*}"
    if ! check_no_symlink_under_root "$DATA_ROOT" "$_pdir"; then
        return 0
    fi
    [ -d "$_pdir" ] || return 0
    if [ -L "$_pf" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 0
    fi

    _bak="${_pf}.bak"
    _has_stale_bak=0
    if [ -L "$_bak" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
    elif [ -f "$_bak" ]; then
        if ! grep -qaE '<string[[:space:]]+key="device_provisioned">1</string>' "$_bak" 2>/dev/null; then
            _has_stale_bak=1
        fi
    fi

    _ou=""
    _og=""
    _om="0660"
    if [ -f "$_pf" ]; then
        _nl="$(stat -c '%h' "$_pf" 2>/dev/null || printf '0')"
        [ "$_nl" = "1" ] || return 0
        resolve_nonroot_owner "$_pf"
        _ou="$RESOLVED_UID"
        _og="$RESOLVED_GID"
        _cur_m="$(stat -c '%a' "$_pf" 2>/dev/null || printf '')"
        case "$_cur_m" in
            [0-7][0-7][0-7]) _om="0${_cur_m}" ;;
            [0-7][0-7][0-7][0-7]) _om="$_cur_m" ;;
        esac
        if grep -qaE '<string[[:space:]]+key="device_provisioned">1</string>' "$_pf" 2>/dev/null; then
            if [ "$_has_stale_bak" = "1" ]; then
                if [ "$DRY_RUN" = "0" ]; then
                    _bnl="$(stat -c '%h' "$_bak" 2>/dev/null || printf '0')"
                    [ "$_bnl" = "1" ] && rm -f "$_bak" 2>/dev/null || true
                fi
                PREFS_SYNCED=$((PREFS_SYNCED + 1))
            else
                PREFS_UNCHANGED=$((PREFS_UNCHANGED + 1))
            fi
            return 0
        fi
    else
        resolve_nonroot_owner "$_pdir"
        _ou="$RESOLVED_UID"
        _og="$RESOLVED_GID"
    fi

    if [ "$DRY_RUN" = "1" ]; then
        PREFS_SYNCED=$((PREFS_SYNCED + 1))
        return 0
    fi

    _tmp="${_pdir}/.oobe_prefs_sync_tmp.$$"
    if [ -L "$_tmp" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    rm -f "$_tmp" 2>/dev/null || true

    _tag_open='<string key="device_provisioned">'
    _tag_self1='<string key="device_provisioned"/>'
    _tag_self2='<string key="device_provisioned" />'
    _tag_close='</string>'
    _pref_close='</preferences>'
    if [ -f "$_pf" ]; then
        _found_key=0
        _wrote_pref_close=0
        _xml_l=0
        {
            while [ "$_xml_l" -lt "$MAX_XML_LINES" ] && { IFS= read -r _ln || [ -n "$_ln" ]; }; do
                _xml_l=$((_xml_l + 1))
                case "$_ln" in
                    *"$_tag_open"*"$_tag_close"*)
                        _pre="${_ln%%"$_tag_open"*}"
                        _after="${_ln#*"$_tag_open"}"
                        _post="${_after#*"$_tag_close"}"
                        printf '%s%s1%s%s\n' "$_pre" "$_tag_open" "$_tag_close" "$_post"
                        _found_key=1
                        case "$_post" in
                            *"$_pref_close"*) _wrote_pref_close=1 ;;
                        esac
                        ;;
                    *"$_tag_self1"*)
                        _pre="${_ln%%"$_tag_self1"*}"
                        _post="${_ln#*"$_tag_self1"}"
                        printf '%s%s1%s%s\n' "$_pre" "$_tag_open" "$_tag_close" "$_post"
                        _found_key=1
                        case "$_post" in
                            *"$_pref_close"*) _wrote_pref_close=1 ;;
                        esac
                        ;;
                    *"$_tag_self2"*)
                        _pre="${_ln%%"$_tag_self2"*}"
                        _post="${_ln#*"$_tag_self2"}"
                        printf '%s%s1%s%s\n' "$_pre" "$_tag_open" "$_tag_close" "$_post"
                        _found_key=1
                        case "$_post" in
                            *"$_pref_close"*) _wrote_pref_close=1 ;;
                        esac
                        ;;
                    *"$_pref_close"*)
                        if [ "$_found_key" = "0" ]; then
                            _pre="${_ln%%"$_pref_close"*}"
                            _post="${_ln#*"$_pref_close"}"
                            printf '%s    %s1%s\n%s%s\n' "$_pre" "$_tag_open" "$_tag_close" "$_pref_close" "$_post"
                            _found_key=1
                        else
                            printf '%s\n' "$_ln"
                        fi
                        _wrote_pref_close=1
                        ;;
                    *)
                        printf '%s\n' "$_ln"
                        ;;
                esac
            done < "$_pf"
            if [ "$_wrote_pref_close" = "0" ]; then
                if [ "$_xml_l" = "0" ]; then
                    printf '<?xml version="1.0" encoding="UTF-8"?>\n'
                    printf '<preferences version="1.0">\n'
                fi
                if [ "$_found_key" = "0" ]; then
                    printf '    %s1%s\n' "$_tag_open" "$_tag_close"
                fi
                printf '%s\n' "$_pref_close"
            fi
        } > "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    else
        {
            printf '<?xml version="1.0" encoding="UTF-8"?>\n'
            printf '<preferences version="1.0">\n'
            printf '    <string key="device_provisioned">1</string>\n'
            printf '</preferences>\n'
        } > "$_tmp" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    fi

    chmod "$_om" "$_tmp" 2>/dev/null || true
    if is_root_uid && [ -n "$_ou" ] && [ -n "$_og" ] && [ "$_ou" != "0" ] && [ "$_og" != "0" ]; then
        chown "${_ou}:${_og}" "$_tmp" 2>/dev/null || true
    fi
    if [ -L "$_pf" ]; then
        rm -f "$_tmp" 2>/dev/null || true
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 1
    fi
    mv -f "$_tmp" "$_pf" || { rm -f "$_tmp" 2>/dev/null || true; return 1; }
    if [ "$_has_stale_bak" = "1" ] && [ -f "$_bak" ] && [ ! -L "$_bak" ]; then
        _bnl="$(stat -c '%h' "$_bak" 2>/dev/null || printf '0')"
        [ "$_bnl" = "1" ] && rm -f "$_bak" 2>/dev/null || true
    fi
    PREFS_SYNCED=$((PREFS_SYNCED + 1))
    return 0
}

sync_all_sceneboard_oobe_prefs() {
    _synced_paths="$CH_PIPE"
    for _uid_slot in 0 100; do
        _base_sb="${DATA_ROOT}/app/el1/${_uid_slot}/base/com.ohos.sceneboard"
        if ! check_no_symlink_under_root "$DATA_ROOT" "$_base_sb"; then
            continue
        fi
        [ -d "$_base_sb" ] || continue

        # 1. ApplicationContext preferences directory (if created)
        _app_pdir="${_base_sb}/preferences"
        if [ -L "$_app_pdir" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        elif [ -d "$_app_pdir" ]; then
            _sa_app_pf="${_app_pdir}/OobePreferences_OobeManager"
            case "$_synced_paths" in
                *"${CH_PIPE}${_sa_app_pf}${CH_PIPE}"*) ;;
                *)
                    _synced_paths="${_synced_paths}${_sa_app_pf}${CH_PIPE}"
                    sync_one_oobe_prefs_file "$_sa_app_pf" || return 1
                    ;;
            esac
        fi

        # 2. Module-scoped preferences directories (e.g. haps/phone_sceneboard/preferences)
        _haps_root="${_base_sb}/haps"
        if [ -L "$_haps_root" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            continue
        fi
        [ -d "$_haps_root" ] || continue
        _sa_mod_iter=0
        for _mod_dir in "$_haps_root"/*; do
            _sa_mod_iter=$((_sa_mod_iter + 1))
            [ "$_sa_mod_iter" -le "$MAX_LOOP_CAP" ] || break
            [ -e "$_mod_dir" ] || [ -L "$_mod_dir" ] || continue
            if [ -L "$_mod_dir" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_mod_dir" ] || continue
            _sa_pdir="${_mod_dir}/preferences"
            if [ -L "$_sa_pdir" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_sa_pdir" ] || continue
            _sa_pf="${_sa_pdir}/OobePreferences_OobeManager"
            case "$_synced_paths" in
                *"${CH_PIPE}${_sa_pf}${CH_PIPE}"*) continue ;;
            esac
            _synced_paths="${_synced_paths}${_sa_pf}${CH_PIPE}"
            sync_one_oobe_prefs_file "$_sa_pf" || return 1
        done
    done
    return 0
}

# Locate live distributeddata service_meta SQLite DB (parent-shell _into variant so
# SYMLINKS_REJECTED propagates cleanly; bounded depth 0..3 walk, skips backup/ & hidden dirs).
find_distributeddata_meta_db_into() {
    FOUND_MDB=""
    _fm_root="${DATA_ROOT}/service/el1/public/database/distributeddata/meta"
    if ! check_no_symlink_under_root "$DATA_ROOT" "$_fm_root"; then
        return 1
    fi
    [ -d "$_fm_root" ] || return 1

    _fm_direct="${_fm_root}/single_ver/main/gen_natural_store.db"
    if [ -f "$_fm_direct" ] && [ ! -L "$_fm_direct" ] && check_no_symlink_under_root "$DATA_ROOT" "$_fm_direct"; then
        FOUND_MDB="$_fm_direct"
        return 0
    fi
    _fm_i1=0
    for _fm_d1 in "$_fm_root"/*; do
        _fm_i1=$((_fm_i1 + 1))
        [ "$_fm_i1" -le "$MAX_LOOP_CAP" ] || break
        [ -e "$_fm_d1" ] || [ -L "$_fm_d1" ] || continue
        if [ -L "$_fm_d1" ]; then
            SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
            continue
        fi
        [ -d "$_fm_d1" ] || continue
        case "${_fm_d1##*/}" in
            backup|.*) continue ;;
        esac
        _fm_c1="${_fm_d1}/single_ver/main/gen_natural_store.db"
        if [ -f "$_fm_c1" ] && [ ! -L "$_fm_c1" ] && check_no_symlink_under_root "$DATA_ROOT" "$_fm_c1"; then
            FOUND_MDB="$_fm_c1"
            return 0
        fi
        _fm_i2=0
        for _fm_d2 in "$_fm_d1"/*; do
            _fm_i2=$((_fm_i2 + 1))
            [ "$_fm_i2" -le "$MAX_LOOP_CAP" ] || break
            [ -e "$_fm_d2" ] || [ -L "$_fm_d2" ] || continue
            if [ -L "$_fm_d2" ]; then
                SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                continue
            fi
            [ -d "$_fm_d2" ] || continue
            case "${_fm_d2##*/}" in
                backup|.*) continue ;;
            esac
            _fm_c2="${_fm_d2}/single_ver/main/gen_natural_store.db"
            if [ -f "$_fm_c2" ] && [ ! -L "$_fm_c2" ] && check_no_symlink_under_root "$DATA_ROOT" "$_fm_c2"; then
                FOUND_MDB="$_fm_c2"
                return 0
            fi
            _fm_i3=0
            for _fm_d3 in "$_fm_d2"/*; do
                _fm_i3=$((_fm_i3 + 1))
                [ "$_fm_i3" -le "$MAX_LOOP_CAP" ] || break
                [ -e "$_fm_d3" ] || [ -L "$_fm_d3" ] || continue
                if [ -L "$_fm_d3" ]; then
                    SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
                    continue
                fi
                [ -d "$_fm_d3" ] || continue
                case "${_fm_d3##*/}" in
                    backup|.*) continue ;;
                esac
                _fm_c3="${_fm_d3}/single_ver/main/gen_natural_store.db"
                if [ -f "$_fm_c3" ] && [ ! -L "$_fm_c3" ] && check_no_symlink_under_root "$DATA_ROOT" "$_fm_c3"; then
                    FOUND_MDB="$_fm_c3"
                    return 0
                fi
            done
        done
    done
    return 1
}

find_distributeddata_meta_db() {
    if find_distributeddata_meta_db_into; then
        printf '%s\n' "$FOUND_MDB"
        return 0
    fi
    return 1
}

# Find PID of exact process name via zero-fork /proc/<pid>/comm pre-filter + zero-temp-file
# NUL-safe byte comparison (`cmp -s -n`, supported by both toybox cmp and GNU diffutils cmp).
find_process_pid_by_name() {
    _want="$1"
    _want_len="${#_want}"
    _want_plus1=$((_want_len + 1))
    FOUND_PID=""
    _scanned=0
    for _pdir in "${PROC_ROOT}"/[0-9]*; do
        _scanned=$((_scanned + 1))
        [ "$_scanned" -le "$MAX_PROC_SCAN" ] || break
        [ -d "$_pdir" ] || continue
        _pid="${_pdir##*/}"
        is_uint "$_pid" || continue
        [ "$_pid" -gt 1 ] || continue
        [ "$_pid" != "$$" ] || continue
        _cmdf="${_pdir}/cmdline"
        [ -r "$_cmdf" ] || continue
        # Optional fast zero-fork pre-filter via /proc/<pid>/comm when present
        if [ -r "${_pdir}/comm" ]; then
            _comm=""
            IFS= read -r _comm < "${_pdir}/comm" 2>/dev/null || true
            case "$_comm" in
                ""|*settingsda*|*com.ohos.settin*) ;;
                *) continue ;;
            esac
        fi
        # Exact single-arg match (zero-fork)
        _first_tok=""
        IFS= read -r _first_tok < "$_cmdf" 2>/dev/null || true
        if [ "$_first_tok" = "$_want" ]; then
            FOUND_PID="$_pid"
            return 0
        fi
        # Exact NUL-terminated argv0 match for multi-arg cmdline (zero temp files, dry-run safe)
        if printf '%s\000' "$_want" | cmp -s -n "$_want_plus1" - "$_cmdf" 2>/dev/null; then
            FOUND_PID="$_pid"
            return 0
        fi
    done
    return 1
}

send_term_to_settingsdata() {
    _pid="$1"
    is_uint "$_pid" && [ "$_pid" -gt 1 ] && [ "$_pid" != "$$" ] || return 1
    if [ "$DRY_RUN" = "1" ]; then
        RESTARTS_SENT=$((RESTARTS_SENT + 1))
        return 0
    fi
    if [ -n "$KILL_CMD" ]; then
        "$KILL_CMD" "$_pid" >/dev/null 2>&1 || return 1
    else
        kill -TERM "$_pid" 2>/dev/null || return 1
    fi
    RESTARTS_SENT=$((RESTARTS_SENT + 1))
    # Optional custom wake helper if explicitly configured (disabled by default because
    # stock /system/bin/aa start rejects dataShare extensions; normal respawn is driven by
    # ongoing non-proxy datashare:///com.ohos.settingsdata.DataAbility clients).
    if [ -n "$KICK_CMD" ] && [ -x "$KICK_CMD" ]; then
        "$KICK_CMD" >/dev/null 2>&1 || true
    fi
    return 0
}

write_status_file() {
    [ "$DRY_RUN" = "0" ] || return 0
    [ -n "$STATUS_FILE" ] || return 0
    case "$STATUS_FILE" in
        */*)
            _sdir="${STATUS_FILE%/*}"
            [ -n "$_sdir" ] || _sdir="/"
            ;;
        *)
            _sdir="."
            ;;
    esac
    if ! check_no_symlink_under_root "$DATA_ROOT" "$_sdir"; then
        return 0
    fi
    if [ -L "$STATUS_FILE" ]; then
        SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1))
        return 0
    fi
    mkdir -p "$_sdir" 2>/dev/null || return 0
    _tmp="${_sdir}/.oobe_guard_status_tmp.$$"
    [ -L "$_tmp" ] && { SYMLINKS_REJECTED=$((SYMLINKS_REJECTED + 1)); return 0; }
    {
        printf 'mode=%s\n' "$MODE"
        printf 'meta_state=%s\n' "$META_STATE"
        printf 'oobe_done_in_db=%s\n' "$OOBE_DONE_IN_DB"
        printf 'prefs_synced=%s\n' "$PREFS_SYNCED"
        printf 'prefs_unchanged=%s\n' "$PREFS_UNCHANGED"
        printf 'restarts_sent=%s\n' "$RESTARTS_SENT"
        printf 'symlinks_rejected=%s\n' "$SYMLINKS_REJECTED"
        printf 'sidecars_repaired=%s\n' "$SIDECARS_REPAIRED"
        printf 'dirs_relabeled=%s\n' "$DIRS_RELABELED"
    } > "$_tmp" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null || true; return 0; }
    chmod 0644 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$STATUS_FILE" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null || true; return 0; }
}

sleep_poll_interval() {
    _sp_sec=$((POLL_MS / 1000))
    _sp_rem=$((POLL_MS % 1000))
    if [ "$_sp_rem" -eq 0 ]; then
        sleep "$_sp_sec" 2>/dev/null || sleep 1
    else
        _sp_dec="$(printf '%d.%03d' "$_sp_sec" "$_sp_rem")"
        if [ "$_sp_sec" -gt 0 ]; then
            sleep "$_sp_dec" 2>/dev/null || sleep "$_sp_sec" 2>/dev/null || sleep 1
        else
            sleep "$_sp_dec" 2>/dev/null || sleep 1
        fi
    fi
}

_arg_iter=0
while [ $# -gt 0 ] && [ "$_arg_iter" -lt 64 ]; do
    _arg_iter=$((_arg_iter + 1))
    case "$1" in
        --sync-prefs-only) MODE="sync-prefs-only" ;;
        --heal-boot) MODE="heal-boot" ;;
        --dry-run) DRY_RUN=1 ;;
        --data-root)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --data-root requires DIR" >&2; exit 2; }
            DATA_ROOT="$2"
            shift
            ;;
        --proc-root)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --proc-root requires DIR" >&2; exit 2; }
            PROC_ROOT="$2"
            shift
            ;;
        --sqlite3)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --sqlite3 requires BIN" >&2; exit 2; }
            SQLITE_BIN="$2"
            shift
            ;;
        --status-file)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --status-file requires FILE" >&2; exit 2; }
            STATUS_FILE="$2"
            shift
            ;;
        --kill-cmd)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --kill-cmd requires BIN" >&2; exit 2; }
            KILL_CMD="$2"
            shift
            ;;
        --kick-cmd)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --kick-cmd requires BIN" >&2; exit 2; }
            KICK_CMD="$2"
            shift
            ;;
        --ls-cmd)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --ls-cmd requires BIN" >&2; exit 2; }
            LS_CMD="$2"
            shift
            ;;
        --chcon-cmd)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --chcon-cmd requires BIN" >&2; exit 2; }
            CHCON_CMD="$2"
            shift
            ;;
        --watch-sec)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --watch-sec requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 300 ] || { printf '%s\n' "ERR: invalid --watch-sec: $2" >&2; exit 2; }
            WATCH_SEC="$2"
            shift
            ;;
        --poll-ms)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --poll-ms requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -ge 100 ] && [ "$2" -le 30000 ] || { printf '%s\n' "ERR: invalid --poll-ms: $2" >&2; exit 2; }
            POLL_MS="$2"
            shift
            ;;
        --max-restarts)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --max-restarts requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 5 ] || { printf '%s\n' "ERR: invalid --max-restarts: $2" >&2; exit 2; }
            MAX_RESTARTS="$2"
            shift
            ;;
        --cooldown-sec)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --cooldown-sec requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 60 ] || { printf '%s\n' "ERR: invalid --cooldown-sec: $2" >&2; exit 2; }
            COOLDOWN_SEC="$2"
            shift
            ;;
        --no-sdb-heal-sec)
            [ $# -ge 2 ] || { printf '%s\n' "ERR: --no-sdb-heal-sec requires N" >&2; exit 2; }
            is_uint "$2" && [ "$2" -le 300 ] || { printf '%s\n' "ERR: invalid --no-sdb-heal-sec: $2" >&2; exit 2; }
            NO_SDB_HEAL_SEC="$2"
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

for _chk in "$DATA_ROOT" "$PROC_ROOT" "$STATUS_FILE"; do
    if [ -n "$_chk" ] && has_dotdot "$_chk"; then
        printf '%s\n' "ERR: path traversal (..) rejected" >&2
        exit 2
    fi
done

_trim_i=0
while [ "$_trim_i" -lt "$MAX_PATH_SEGS" ]; do
    _trim_i=$((_trim_i + 1))
    case "$DATA_ROOT" in
        */*/) DATA_ROOT="${DATA_ROOT%/}" ;;
        */) DATA_ROOT="${DATA_ROOT%/}" ; break ;;
        *) break ;;
    esac
done
_trim_i=0
while [ "$_trim_i" -lt "$MAX_PATH_SEGS" ]; do
    _trim_i=$((_trim_i + 1))
    case "$PROC_ROOT" in
        */*/) PROC_ROOT="${PROC_ROOT%/}" ;;
        */) PROC_ROOT="${PROC_ROOT%/}" ; break ;;
        *) break ;;
    esac
done
[ -n "$STATUS_FILE" ] || STATUS_FILE="${DATA_ROOT}/vendor/dijun/oobe_datashare_guard.status"

if [ -L "$DATA_ROOT" ]; then
    printf '%s\n' "DIJUN_OOBE_GUARD=FAIL_SYMLINK_DATA_ROOT"
    exit 1
fi

SQLITE_BIN="$(find_sqlite3 || true)"
if [ -z "$SQLITE_BIN" ]; then
    printf '%s\n' "DIJUN_OOBE_GUARD=FAIL_NO_SQLITE3"
    exit 1
fi

if [ "$MODE" = "sync-prefs-only" ]; then
    META_STATE="skipped_sync_only"
    relabel_unlabeled_oobe_dirs_nonrecursive || true
    _sdb=""
    if find_settingsdata_db_into; then
        _sdb="$FOUND_SDB"
    fi
    if [ -n "$_sdb" ] && check_oobe_done_in_settingsdata "$_sdb"; then
        sync_all_sceneboard_oobe_prefs || true
    fi
    write_status_file
    printf 'DIJUN_OOBE_GUARD=PASS mode=%s meta=%s oobe_done=%s prefs_synced=%s prefs_unchanged=%s restarts=%s ticks=1 symlinks_rejected=%s sidecars_repaired=%s dirs_relabeled=%s\n' \
        "$MODE" "$META_STATE" "$OOBE_DONE_IN_DB" "$PREFS_SYNCED" "$PREFS_UNCHANGED" "$RESTARTS_SENT" "$SYMLINKS_REJECTED" "$SIDECARS_REPAIRED" "$DIRS_RELABELED"
    exit 0
fi

# --heal-boot mode: bounded watch loop healing distributeddata KvStoreMetaData race + syncing OobePreferences
read_mono_ms_into
_start_ms="$MONO_MS_OUT"
_deadline_ms=$((_start_ms + WATCH_SEC * 1000))
_cooldown_ms=$((COOLDOWN_SEC * 1000))
_no_sdb_heal_ms=$((NO_SDB_HEAL_SEC * 1000))
_last_restart_ms=-1
_mdb_no_sdb_since_ms=-1
if [ "$WATCH_SEC" = "0" ]; then
    _max_ticks=1
else
    _max_ticks=$(( (WATCH_SEC * 1000 + POLL_MS - 1) / POLL_MS + 1 ))
    [ "$_max_ticks" -lt 1 ] && _max_ticks=1
    [ "$_max_ticks" -gt "$MAX_WATCH_TICKS_CAP" ] && _max_ticks="$MAX_WATCH_TICKS_CAP"
fi
_ticks=0

try_bounded_settingsdata_restart() {
    META_STATE="missing_settingsdata_meta"
    if [ "$RESTARTS_SENT" -lt "$MAX_RESTARTS" ]; then
        read_mono_ms_into
        _cd_ok=0
        if [ "$_last_restart_ms" -lt 0 ] || [ "$MONO_MS_OUT" -lt "$_last_restart_ms" ]; then
            _cd_ok=1
        else
            _elapsed_cd_ms=$((MONO_MS_OUT - _last_restart_ms))
            if [ "$_elapsed_cd_ms" -ge "$_cooldown_ms" ]; then
                _cd_ok=1
            fi
        fi
        if [ "$_cd_ok" = "1" ]; then
            if find_process_pid_by_name "com.ohos.settingsdata"; then
                if send_term_to_settingsdata "$FOUND_PID"; then
                    _last_restart_ms="$MONO_MS_OUT"
                    META_STATE="restarted_settingsdata"
                fi
            fi
        fi
    fi
}

while [ "$_ticks" -lt "$_max_ticks" ]; do
    _ticks=$((_ticks + 1))

    if [ "$OOBE_DIRS_ALL_LABELED" = "0" ]; then
        if [ "$DRY_RUN" = "0" ] || [ "$_ticks" -eq 1 ]; then
            relabel_unlabeled_oobe_dirs_nonrecursive || true
        fi
    fi

    _sdb=""
    if find_settingsdata_db_into; then
        _sdb="$FOUND_SDB"
    fi
    if [ -n "$_sdb" ] && check_oobe_done_in_settingsdata "$_sdb"; then
        sync_all_sceneboard_oobe_prefs || true
    fi

    _mdb=""
    if find_distributeddata_meta_db_into; then
        _mdb="$FOUND_MDB"
    fi
    if [ -z "$_sdb" ]; then
        if [ -z "$_mdb" ]; then
            _mdb_no_sdb_since_ms=-1
            META_STATE="waiting_settingsdata_db"
        else
            eval_distributeddata_meta_into "$_mdb"
            if [ "$META_OK_OUT" = "1" ]; then
                if [ "$RESTARTS_SENT" -gt 0 ]; then
                    META_STATE="healed"
                else
                    META_STATE="healthy"
                fi
                break
            fi
            read_mono_ms_into
            _now_ms="$MONO_MS_OUT"
            if [ "$_mdb_no_sdb_since_ms" -lt 0 ] || [ "$_now_ms" -lt "$_mdb_no_sdb_since_ms" ]; then
                _mdb_no_sdb_since_ms="$_now_ms"
            fi
            _no_sdb_elapsed_ms=$((_now_ms - _mdb_no_sdb_since_ms))
            if [ "$_no_sdb_elapsed_ms" -ge "$_no_sdb_heal_ms" ]; then
                try_bounded_settingsdata_restart
            else
                META_STATE="waiting_settingsdata_db"
            fi
        fi
    elif [ -z "$_mdb" ]; then
        _mdb_no_sdb_since_ms=-1
        META_STATE="waiting_distributeddata_meta"
    else
        _mdb_no_sdb_since_ms=-1
        eval_distributeddata_meta_into "$_mdb"
        if [ "$META_HAS_SCHEMA_OUT" = "0" ]; then
            META_STATE="waiting_meta_schema"
        elif [ "$META_OK_OUT" = "1" ]; then
            if [ "$RESTARTS_SENT" -gt 0 ]; then
                META_STATE="healed"
            else
                META_STATE="healthy"
            fi
            break
        elif [ "$META_ANY_OUT" -ge 1 ] || [ "$_ticks" -ge "$MIN_TICKS_EMPTY_META" ] || [ "$WATCH_SEC" = "0" ]; then
            try_bounded_settingsdata_restart
        else
            META_STATE="waiting_meta_warmup"
        fi
    fi

    if [ "$WATCH_SEC" = "0" ] || [ "$_ticks" -ge "$_max_ticks" ]; then
        break
    fi
    read_mono_ms_into
    if [ "$MONO_MS_OUT" -ge "$_deadline_ms" ]; then
        break
    fi
    sleep_poll_interval
done

write_status_file
printf 'DIJUN_OOBE_GUARD=PASS mode=%s meta=%s oobe_done=%s prefs_synced=%s prefs_unchanged=%s restarts=%s ticks=%s symlinks_rejected=%s sidecars_repaired=%s dirs_relabeled=%s\n' \
    "$MODE" "$META_STATE" "$OOBE_DONE_IN_DB" "$PREFS_SYNCED" "$PREFS_UNCHANGED" "$RESTARTS_SENT" "$_ticks" "$SYMLINKS_REJECTED" "$SIDECARS_REPAIRED" "$DIRS_RELABELED"
exit 0
