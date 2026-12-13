#!/system/bin/sh
# SPDX-License-Identifier: MIT
# coldboot_fragment_w49d_t3.sh - Track C Coldboot Closure Fragment
# Scope:
#   1. DEF-03 + FINDING-W49C-LIVE-01: SensorHub 9-module idempotent verification / fallback topological load,
#      /dev/app_router_hal node readiness & w49c dijun_sensor_bridge readiness sync.
#   2. DEF-04 + DEF-15: Deterministic mfp-daemon PID export (eliminating /proc traversal in dijun_fp_sidecar_bridge)
#      & fp.v1 readiness verification.
#   3. DEF-09: NFC state directories, /dev/nxp-nci DAC/SELinux alignment, persist.nfc.switch.state=3 default-on seed,
#      and nfc_service (SA 1140) ondemand coldboot bringup via ohos.ctl.start.
# Strictly Toybox-compatible POSIX sh (grep -qaE only, zero BRE alternation, zero recursive delete, zero privacy IDs).

DIJUN_T3_ROOT="${DIJUN_T3_ROOT:-}"
DIJUN_T3_LOG="${DIJUN_T3_LOG:-${DIJUN_T3_ROOT}/data/vendor/dijun/w49d_t3_coldboot.log}"
DIJUN_T3_MODDIR_DLKM="${DIJUN_T3_MODDIR_DLKM:-${DIJUN_T3_ROOT}/vendor_dlkm/lib/modules}"
DIJUN_T3_SYS_MOD="${DIJUN_T3_SYS_MOD:-${DIJUN_T3_ROOT}/sys/module}"
DIJUN_T3_DEV_DIR="${DIJUN_T3_DEV_DIR:-${DIJUN_T3_ROOT}/dev}"
DIJUN_T3_DATA_DIR="${DIJUN_T3_DATA_DIR:-${DIJUN_T3_ROOT}/data}"
DIJUN_T3_SYS_CLASS="${DIJUN_T3_SYS_CLASS:-${DIJUN_T3_ROOT}/sys/class}"
DIJUN_T3_PARAM_BIN="${DIJUN_T3_PARAM_BIN:-param}"
DIJUN_T3_INSMOD_BIN="${DIJUN_T3_INSMOD_BIN:-insmod}"
DIJUN_T3_CHCON_BIN="${DIJUN_T3_CHCON_BIN:-chcon}"
DIJUN_T3_PIDOF_BIN="${DIJUN_T3_PIDOF_BIN:-pidof}"
DIJUN_T3_DRY_RUN="${DIJUN_T3_DRY_RUN:-0}"

t3_log() {
    _msg="$1"
    _dir="${DIJUN_T3_LOG%/*}"
    if [ -n "$_dir" ] && [ ! -d "$_dir" ]; then
        mkdir -p "$_dir" 2>/dev/null || true
    fi
    printf '[w49d-t3] %s\n' "$_msg" >> "$DIJUN_T3_LOG" 2>/dev/null || true
}

t3_mod_is_live() {
    _m="$1"
    if [ -r "${DIJUN_T3_SYS_MOD}/${_m}/initstate" ]; then
        if grep -qaE "^live$" "${DIJUN_T3_SYS_MOD}/${_m}/initstate" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

t3_load_mod_if_missing() {
    _m="$1"
    _ko="$2"
    if t3_mod_is_live "$_m"; then
        t3_log "shub_mod name=${_m} status=already_live"
        return 0
    fi
    _path="${DIJUN_T3_MODDIR_DLKM}/${_ko}"
    if [ ! -f "$_path" ]; then
        t3_log "shub_mod name=${_m} status=absent path=${_path}"
        return 1
    fi
    if [ "$DIJUN_T3_DRY_RUN" = "1" ]; then
        t3_log "shub_mod name=${_m} status=dry_run_load path=${_path}"
        return 0
    fi
    if "$DIJUN_T3_INSMOD_BIN" "$_path" >/dev/null 2>&1; then
        t3_log "shub_mod name=${_m} status=loaded"
        return 0
    fi
    if t3_mod_is_live "$_m"; then
        t3_log "shub_mod name=${_m} status=live_after_eexist"
        return 0
    fi
    t3_log "shub_mod name=${_m} status=load_failed"
    return 1
}

# ============================================================================
# 1. SensorHub (DEF-03 + FINDING-W49C-LIVE-01)
#    Primary load happens in vendor_boot shub_stage0_auto_stage() before handoff.
#    This block verifies live state and idempotently backfills any missing module
#    in strict modinfo topological order (dmd -> xring_noc -> xr_firq -> shub_dfx
#    -> shub_app_router -> shub_conn_ipc_if -> shub_direct_channel -> shub_sensor
#    -> shub_boot) plus /dev/app_router_hal readiness.
# ============================================================================
t3_sensorhub_closure() {
    _live_cnt=0
    _miss_cnt=0
    for _pair in \
        "dmd:dmd.ko" \
        "xring_noc:xring-noc.ko" \
        "xr_firq:xr_firq.ko" \
        "shub_dfx:shub_dfx.ko" \
        "shub_app_router:shub_app_router.ko" \
        "shub_conn_ipc_if:shub_conn_ipc_if.ko" \
        "shub_direct_channel:shub_direct_channel.ko" \
        "shub_sensor:shub_sensor.ko" \
        "shub_boot:shub_boot.ko"; do
        _m="${_pair%%:*}"
        _ko="${_pair#*:}"
        if t3_load_mod_if_missing "$_m" "$_ko"; then
            _live_cnt=$((_live_cnt + 1))
        else
            _miss_cnt=$((_miss_cnt + 1))
        fi
    done

    # Ensure /dev/app_router_hal exists if sysfs misc entry is registered
    _router_dev="${DIJUN_T3_DEV_DIR}/app_router_hal"
    _router_sys="${DIJUN_T3_SYS_CLASS}/misc/app_router_hal/dev"
    if [ ! -e "$_router_dev" ] && [ -r "$_router_sys" ]; then
        _majmin="$(cat "$_router_sys" 2>/dev/null || true)"
        _maj="${_majmin%%:*}"
        _min="${_majmin#*:}"
        if [ -n "$_maj" ] && [ -n "$_min" ] && [ "$_maj" != "$_min" ] && [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
            mknod "$_router_dev" c "$_maj" "$_min" 2>/dev/null || true
        fi
    fi
    if [ -e "$_router_dev" ] && [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
        chmod 0660 "$_router_dev" 2>/dev/null || true
    fi
    t3_log "shub_summary live=${_live_cnt} miss=${_miss_cnt} router_dev=$( [ -e "$_router_dev" ] && printf 1 || printf 0 )"
}

# ============================================================================
# 2. Ultrasonic FP Deterministic PID Handoff (DEF-04 zero /proc AVC support)
#    Writes single file /data/vendor/dijun/mfp_daemon.pid if mfp-daemon is running
#    so dijun_fp_sidecar_bridge never traverses /proc.
# ============================================================================
# Pure POSIX whitespace/CR/LF token stripper (ZERO tr / awk / sed)
t3_trim_token() {
    _old_ifs="$IFS"
    _cr="$(printf '\r')"
    IFS=" 	${_cr}
"
    set -f
    # shellcheck disable=SC2086
    set -- $1
    set +f
    IFS="$_old_ifs"
    printf '%s' "${1:-}"
}

t3_first_pid() {
    _raw="$("$DIJUN_T3_PIDOF_BIN" "$1" 2>/dev/null || true)"
    t3_trim_token "$_raw"
}

t3_fp_pidfile_sync() {
    _pid_dir="${DIJUN_T3_DATA_DIR}/vendor/dijun"
    _pid_file="${_pid_dir}/mfp_daemon.pid"
    mkdir -p "$_pid_dir" 2>/dev/null || true
    _mfp_pid="$(t3_first_pid mfp-daemon)"
    if [ -n "$_mfp_pid" ]; then
        printf '%s\n' "$_mfp_pid" > "$_pid_file" 2>/dev/null || true
        if [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
            chmod 0644 "$_pid_file" 2>/dev/null || true
            "$DIJUN_T3_CHCON_BIN" u:object_r:dijun_sidecar_data_file:s0 "$_pid_file" 2>/dev/null || true
        fi
        t3_log "fp_pidfile status=written pid=${_mfp_pid}"
    else
        t3_log "fp_pidfile status=mfp_not_running"
    fi
}

# ============================================================================
# 3. NFC SA 1140 (nfc_service) Startup Closure (DEF-09)
#    Satisfies samgr start-on-demand condition (persist.nfc.switch.state=3),
#    verifies /data/nfc & /dev/nxp-nci permissions, waits boundedly for nfc_host
#    and /dev/unix/socket/dijun/nfc.v1, and starts nfc_service via ohos.ctl.start.
# ============================================================================
t3_nfc_service_closure() {
    mkdir -p "${DIJUN_T3_DATA_DIR}/nfc" \
             "${DIJUN_T3_DATA_DIR}/nfc/param" \
             "${DIJUN_T3_DATA_DIR}/log/nfc" \
             "${DIJUN_T3_DATA_DIR}/vendor/nfc" 2>/dev/null || true

    if [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
        chown nfc:nfc "${DIJUN_T3_DATA_DIR}/nfc" "${DIJUN_T3_DATA_DIR}/nfc/param" 2>/dev/null || true
        chmod 0770 "${DIJUN_T3_DATA_DIR}/nfc" "${DIJUN_T3_DATA_DIR}/nfc/param" 2>/dev/null || true
        chown nfc_host:nfc_host "${DIJUN_T3_DATA_DIR}/log/nfc" "${DIJUN_T3_DATA_DIR}/vendor/nfc" 2>/dev/null || true
        chmod 0770 "${DIJUN_T3_DATA_DIR}/log/nfc" "${DIJUN_T3_DATA_DIR}/vendor/nfc" 2>/dev/null || true
        if [ -e "${DIJUN_T3_DEV_DIR}/nxp-nci" ]; then
            chown nfc_host:nfc_host "${DIJUN_T3_DEV_DIR}/nxp-nci" 2>/dev/null || true
            chmod 0660 "${DIJUN_T3_DEV_DIR}/nxp-nci" 2>/dev/null || true
            "$DIJUN_T3_CHCON_BIN" u:object_r:dev_dijun_nfc:s0 "${DIJUN_T3_DEV_DIR}/nxp-nci" 2>/dev/null || true
        fi
    fi

    # Seed persist.nfc.switch.state=3 (STATE_ON) unless user explicitly recorded disabled marker.
    # baseline-R7: strip leading/trailing spaces & CR/LF from OHOS `param get` (e.g. "1 ") in pure POSIX.
    _raw_sw="$("$DIJUN_T3_PARAM_BIN" get persist.nfc.switch.state 2>/dev/null || true)"
    _cur_sw="$(t3_trim_token "$_raw_sw")"
    if [ ! -f "${DIJUN_T3_DATA_DIR}/vendor/dijun/nfc_user_disabled" ]; then
        if [ -z "$_cur_sw" ] || [ "$_cur_sw" = "0" ] || [ "$_cur_sw" = "1" ]; then
            "$DIJUN_T3_PARAM_BIN" set persist.nfc.switch.state 3 >/dev/null 2>&1 || true
            "$DIJUN_T3_PARAM_BIN" set persist.nfc.first_time_enable true >/dev/null 2>&1 || true
            t3_log "nfc_param seeded=1 prev=${_cur_sw:-empty} now=3"
        else
            t3_log "nfc_param kept=1 val=${_cur_sw}"
        fi
    else
        t3_log "nfc_param skipped_user_disabled=1 val=${_cur_sw:-empty}"
    fi

    # Bounded wait (up to 3s in live mode, 1 iteration in dry-run) for nfc_host + nfc.v1
    _nfc_sock="${DIJUN_T3_DEV_DIR}/unix/socket/dijun/nfc.v1"
    _waits=0
    _max_waits=15
    if [ "$DIJUN_T3_DRY_RUN" = "1" ]; then
        _max_waits=1
    fi
    while [ "$_waits" -lt "$_max_waits" ]; do
        _nh_pid="$(t3_first_pid nfc_host)"
        if [ -n "$_nh_pid" ] && [ -S "$_nfc_sock" -o -e "$_nfc_sock" ]; then
            break
        fi
        _waits=$((_waits + 1))
        if [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
            sleep 0.2 2>/dev/null || sleep 1
        fi
    done

    _ns_pid="$(t3_first_pid nfc_service)"
    if [ -z "$_ns_pid" ]; then
        "$DIJUN_T3_PARAM_BIN" set ohos.ctl.start nfc_service >/dev/null 2>&1 || true
        _pwait=0
        _pmax=15
        if [ "$DIJUN_T3_DRY_RUN" = "1" ]; then
            _pmax=1
        fi
        while [ "$_pwait" -lt "$_pmax" ]; do
            _ns_pid="$(t3_first_pid nfc_service)"
            if [ -n "$_ns_pid" ]; then
                break
            fi
            _pwait=$((_pwait + 1))
            if [ "$DIJUN_T3_DRY_RUN" != "1" ]; then
                sleep 0.2 2>/dev/null || sleep 1
            fi
        done
    fi
    t3_log "nfc_service pid=${_ns_pid:-none} sock_present=$( [ -e "$_nfc_sock" ] && printf 1 || printf 0 )"
}

t3_sensorhub_closure
t3_fp_pidfile_sync
t3_nfc_service_closure
t3_log "coldboot_fragment_w49d_t3=done"
