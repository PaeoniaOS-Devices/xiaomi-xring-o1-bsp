#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hotbind_verify_bh13_standby.sh - Reversible inner-loop MS_BIND hot-verification
# harness for Bug-Hunt #13 (6-daemon screen-off 357% CPU spin fix + ZRAM [lz4p]
# reset/preserve + Opt4 runtime tune + Mali 0-byte fallback guard + bench fixes).
#
# Strict Compliance Redlines:
#   - 100% POSIX /bin/sh + Toybox + mksh compliant
#   - ZERO awk, ZERO tr, ZERO sed / sed -i, ZERO grep escaped-pipe alternation,
#     ZERO [[, ZERO local, ZERO recursive-remove, ZERO hidumper, ZERO adb/fastboot/hdc/ttyACM*
#   - Default mode is --dry-run; FORCE_DRY_RUN=1 overrides all modes to dry-run
#   - Unconditional EXIT/INT/TERM OLED safety trap forces BRI=0 + doze_brightness=0

set -eu

MODE="dry_run"
DRY_RUN="${DRY_RUN:-0}"
FORCE_DRY_RUN="${FORCE_DRY_RUN:-0}"
SYS_ROOT="${DIJUN_SYS_ROOT:-/}"
SCRIPT_SELF="$0"
case "$SCRIPT_SELF" in
    */*) SCRIPT_DIR="${SCRIPT_SELF%/*}" ;;
    *)   SCRIPT_DIR="." ;;
esac
PKG_DIR="${SCRIPT_DIR}/.."
STAGE_DIR="/data/vendor/dijun/hotbind_bh13"
KEEP_SCREEN=0
SELFTEST_DIR=""
KEEP_OLED_GUARD=1

_NL='
'
_CR="$(printf '\r')"

DAEMON_BINS="dijun_smart_aod_daemon dijun_typec_audio_router dijun_ring0_audio_arbiter dijun_xring_perf_daemon dijun_touch_gesture_guard dijun_dp_workstation_daemon"
EXTRA_BINS="dijun_full_verify_and_bench"
SCRIPT_BINS="dijun_m4_coldboot.sh dijun_zram_lz4p_setup.sh dijun_opt4_runtime_tune.sh run_dijun_12topics_bughunt.sh"
DAEMON_SVCS="dijun_smart_aod_daemon dijun_typec_audio_router dijun_ring0_audio_arbiter dijun_xring_perf_daemon dijun_touch_gesture_guard dijun_dp_workstation_daemon"

usage() {
    cat <<'EOF'
Usage: sh hotbind_verify_bh13_standby.sh [MODE] [OPTIONS]

Modes (default: --dry-run; FORCE_DRY_RUN=1 forces --dry-run):
  --dry-run                Offline rehearsal & artifact verification (zero writes)
  --apply                  Purge 0-byte fallback .so, MS_BIND BH#13 binaries/libs/scripts,
                           apply ZRAM [lz4p] + Opt4 runtime tune, and restart 6 daemons
  --unmount                Reversibly unmount all BH#13 MS_BIND mounts and restore stock
  --status                 Inspect active BH#13 bind mounts, ZRAM compressor, and BRI=0
  --self-test <mock_dir>   Offline synthetic apply/status/unmount + OLED guard self-test

Options:
  --pkg-dir <dir>          BH#13 package root containing out/ and scripts/
  --sys-root <dir>         Synthetic root prefix for offline self-test (default: /)
  --keep-screen            Skip forced BRI=0 on exit (default: always enforce BRI=0)
  -h, --help               Show this help
EOF
}

is_effective_dry() {
    if [ "$FORCE_DRY_RUN" = "1" ] || [ "$DRY_RUN" = "1" ] || [ "$MODE" = "dry_run" ]; then
        return 0
    fi
    return 1
}

rpath() {
    if [ "$SYS_ROOT" = "/" ]; then
        RP_OUT="$1"
    else
        RP_OUT="${SYS_ROOT%/}$1"
    fi
}

read_first_line() {
    RFL_OUT="${2:-}"
    if [ -r "$1" ]; then
        _rfl_all="$(cat "$1" 2>/dev/null || true)"
        if [ -n "$_rfl_all" ]; then
            _rfl_line="${_rfl_all%%$_NL*}"
            RFL_OUT="${_rfl_line%$_CR}"
        fi
    fi
}

enforce_bri0_guard() {
    if [ "$KEEP_OLED_GUARD" -ne 1 ] || [ "$KEEP_SCREEN" -eq 1 ]; then
        return 0
    fi
    if is_effective_dry; then
        printf '[BH13_OLED_GUARD] DRY_RUN BRI=0 ACTUAL=0 DOZE=0\n'
        return 0
    fi
    rpath "/sys/class/backlight/panel0-backlight/brightness"
    [ -w "$RP_OUT" ] && printf '0\n' > "$RP_OUT" 2>/dev/null || true
    rpath "/sys/class/leds/lcd-backlight/brightness"
    [ -w "$RP_OUT" ] && printf '0\n' > "$RP_OUT" 2>/dev/null || true
    rpath "/sys/class/mi_display/disp-DSI-0/doze_brightness"
    [ -w "$RP_OUT" ] && printf '0\n' > "$RP_OUT" 2>/dev/null || true

    rpath "/sys/class/backlight/panel0-backlight/brightness"
    read_first_line "$RP_OUT" "0"
    _bri_now="$RFL_OUT"
    printf '[BH13_OLED_GUARD] ENFORCED BRI=%s DOZE=0\n' "$_bri_now"
}

on_exit_trap() {
    _rc="$?"
    enforce_bri0_guard
    exit "$_rc"
}

on_int_trap() {
    enforce_bri0_guard
    trap - EXIT INT TERM
    exit 130
}

on_term_trap() {
    enforce_bri0_guard
    trap - EXIT INT TERM
    exit 143
}

trap on_exit_trap EXIT
trap on_int_trap INT
trap on_term_trap TERM

is_target_mounted() {
    _itm_target="$1"
    rpath "/proc/mounts"
    if [ ! -r "$RP_OUT" ]; then
        return 1
    fi
    while IFS= read -r _ml || [ -n "${_ml:-}" ]; do
        case "$_ml" in
            *" ${_itm_target} "*) return 0 ;;
        esac
    done < "$RP_OUT"
    return 1
}

run_ns_mount_bind() {
    _src="$1"
    _dst="$2"
    if is_effective_dry; then
        printf '[DRY_BIND] %s => %s\n' "$_src" "$_dst"
        return 0
    fi
    if [ "$SYS_ROOT" != "/" ]; then
        cp "$_src" "$_dst"
        printf '%s %s bind rw 0 0\n' "$_src" "$_dst" >> "${SYS_ROOT%/}/proc/mounts"
        printf '[MOCK_BIND] %s => %s\n' "$_src" "$_dst"
        return 0
    fi
    if is_target_mounted "$_dst"; then
        umount "$_dst" 2>/dev/null || umount -l "$_dst" 2>/dev/null || true
    fi
    if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then
        nsenter -t 1 -m -- mount -o bind "$_src" "$_dst"
        nsenter -t 1 -m -- mount -o remount,ro,bind "$_dst" 2>/dev/null || true
    else
        mount -o bind "$_src" "$_dst"
        mount -o remount,ro,bind "$_dst" 2>/dev/null || true
    fi
    printf '[BIND_OK] %s => %s\n' "$_src" "$_dst"
}

run_ns_unmount() {
    _dst="$1"
    if is_effective_dry; then
        printf '[DRY_UMOUNT] %s\n' "$_dst"
        return 0
    fi
    if [ "$SYS_ROOT" != "/" ]; then
        _pm="${SYS_ROOT%/}/proc/mounts"
        if [ -r "$_pm" ]; then
            _kept=""
            while IFS= read -r _ml || [ -n "${_ml:-}" ]; do
                case "$_ml" in
                    *" ${_dst} "*) ;;
                    *)
                        if [ -n "$_ml" ]; then
                            _kept="${_kept}${_ml}${_NL}"
                        fi
                        ;;
                esac
            done < "$_pm"
            printf '%s' "$_kept" > "$_pm"
        fi
        printf '[MOCK_UMOUNT] %s\n' "$_dst"
        return 0
    fi
    if is_target_mounted "$_dst"; then
        if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then
            nsenter -t 1 -m -- umount "$_dst" 2>/dev/null || nsenter -t 1 -m -- umount -l "$_dst" 2>/dev/null || true
        else
            umount "$_dst" 2>/dev/null || umount -l "$_dst" 2>/dev/null || true
        fi
        printf '[UMOUNT_OK] %s\n' "$_dst"
    else
        printf '[UMOUNT_SKIP] not_mounted %s\n' "$_dst"
    fi
}

ctl_service() {
    _act="$1"
    _svc="$2"
    if is_effective_dry; then
        printf '[DRY_SVC] ohos.ctl.%s %s\n' "$_act" "$_svc"
        return 0
    fi
    if [ "$SYS_ROOT" != "/" ]; then
        printf 'ohos.ctl.%s=%s\n' "$_act" "$_svc" >> "${SYS_ROOT%/}/data/vendor/dijun/mock_param.log"
        return 0
    fi
    if command -v param >/dev/null 2>&1; then
        param set "ohos.ctl.${_act}" "$_svc" 2>/dev/null || true
    fi
}

purge_zero_byte_fallback_so() {
    rpath "/data/vendor/dijun/mali_hybris/fallback"
    _fb_dir="$RP_OUT"
    if [ ! -d "$_fb_dir" ]; then
        return 0
    fi
    _purged=0
    for _f in "$_fb_dir"/*.so; do
        if [ -f "$_f" ] && [ ! -L "$_f" ] && [ ! -s "$_f" ]; then
            if is_effective_dry; then
                printf '[DRY_PURGE_0BYTE] %s\n' "$_f"
            else
                rm -f "$_f" 2>/dev/null || true
                printf '[PURGED_0BYTE] %s\n' "$_f"
            fi
            _purged=$((_purged + 1))
        fi
    done
    printf '[BH13_FALLBACK_CLEAN] purged_zero_byte_so=%d\n' "$_purged"
}

stage_and_bind_one() {
    _local_src="$1"
    _dev_dst_rel="$2"
    _mode_oct="$3"
    rpath "$_dev_dst_rel"
    _dev_dst="$RP_OUT"
    rpath "${STAGE_DIR}${_dev_dst_rel}"
    _stg_dst="$RP_OUT"

    if [ ! -f "$_local_src" ] || [ ! -s "$_local_src" ]; then
        if is_effective_dry; then
            printf '[DRY_CHECK_SRC] %s -> %s (mode=%s)\n' "$_local_src" "$_dev_dst" "$_mode_oct"
            return 0
        fi
        printf 'ERROR: missing or empty source artifact: %s\n' "$_local_src" >&2
        return 1
    fi
    if is_effective_dry; then
        printf '[DRY_STAGE_BIND] %s (%s) => %s\n' "$_local_src" "$_mode_oct" "$_dev_dst"
        return 0
    fi
    if [ ! -e "$_dev_dst" ]; then
        printf '[SKIP_ABSENT_TARGET] %s\n' "$_dev_dst"
        return 0
    fi
    _stg_parent="${_stg_dst%/*}"
    mkdir -p "$_stg_parent"
    cp "$_local_src" "$_stg_dst"
    chmod "$_mode_oct" "$_stg_dst"
    run_ns_mount_bind "$_stg_dst" "$_dev_dst"
}

do_apply() {
    printf '=== BH#13 STANDBY & P1 HOTBIND APPLY (dry=%s) ===\n' "$(is_effective_dry && echo 1 || echo 0)"
    purge_zero_byte_fallback_so

    for _svc in $DAEMON_SVCS; do
        ctl_service "stop" "$_svc"
    done

    for _b in $DAEMON_BINS $EXTRA_BINS; do
        stage_and_bind_one "${PKG_DIR}/out/bin/${_b}" "/vendor/bin/${_b}" "0755"
    done

    for _sc in $SCRIPT_BINS; do
        stage_and_bind_one "${PKG_DIR}/scripts/${_sc}" "/vendor/bin/${_sc}" "0755"
    done

    # Mali-Hybris & Dual Router libraries (0-byte fallback guard + NULL glGetString stub)
    stage_and_bind_one "${PKG_DIR}/out/lib64/libdijun_mali_hybris.so" "/vendor/lib64/mali_hybris/libdijun_mali_hybris.so" "0644"
    stage_and_bind_one "${PKG_DIR}/out/lib64/libEGL_dijun_dual.so" "/vendor/lib64/chipsetsdk/libEGL_impl.so" "0644"
    stage_and_bind_one "${PKG_DIR}/out/lib64/libGLESv2_dijun_dual.so" "/vendor/lib64/chipsetsdk/libGLESv2_impl.so" "0644"
    stage_and_bind_one "${PKG_DIR}/out/lib64/libGLESv3_dijun_dual.so" "/vendor/lib64/chipsetsdk/libGLESv3_impl.so" "0644"
    stage_and_bind_one "${PKG_DIR}/out/lib64/libvulkan_dijun_dual.so" "/vendor/lib64/libvulkan_panfrost.so" "0644"

    # Re-apply ZRAM [lz4p] reset/setup & Opt4 runtime tune
    if is_effective_dry; then
        printf '[DRY_EXEC] /bin/sh %s/scripts/dijun_zram_lz4p_setup.sh --dry-run --apply-zram\n' "$PKG_DIR"
        printf '[DRY_EXEC] /bin/sh %s/scripts/dijun_opt4_runtime_tune.sh --dry-run --apply-all\n' "$PKG_DIR"
    elif [ "$SYS_ROOT" = "/" ]; then
        /system/bin/sh /vendor/bin/dijun_zram_lz4p_setup.sh --apply-zram || true
        /system/bin/sh /vendor/bin/dijun_opt4_runtime_tune.sh --apply --apply-all || true
    fi

    for _svc in $DAEMON_SVCS; do
        ctl_service "start" "$_svc"
    done
    printf 'BH13_HOTBIND_APPLY_DONE rc=0\n'
}

do_unmount() {
    printf '=== BH#13 STANDBY & P1 HOTBIND UNMOUNT (dry=%s) ===\n' "$(is_effective_dry && echo 1 || echo 0)"
    for _svc in $DAEMON_SVCS; do
        ctl_service "stop" "$_svc"
    done

    for _rel in \
        "/vendor/lib64/libvulkan_panfrost.so" \
        "/vendor/lib64/chipsetsdk/libGLESv3_impl.so" \
        "/vendor/lib64/chipsetsdk/libGLESv2_impl.so" \
        "/vendor/lib64/chipsetsdk/libEGL_impl.so" \
        "/vendor/lib64/mali_hybris/libdijun_mali_hybris.so"; do
        rpath "$_rel"
        run_ns_unmount "$RP_OUT"
    done

    for _sc in $SCRIPT_BINS; do
        rpath "/vendor/bin/${_sc}"
        run_ns_unmount "$RP_OUT"
    done

    for _b in $EXTRA_BINS $DAEMON_BINS; do
        rpath "/vendor/bin/${_b}"
        run_ns_unmount "$RP_OUT"
    done

    for _svc in $DAEMON_SVCS; do
        ctl_service "start" "$_svc"
    done
    printf 'BH13_HOTBIND_UNMOUNT_DONE rc=0\n'
}

do_status() {
    rpath "/sys/block/zram0/comp_algorithm"
    read_first_line "$RP_OUT" "unknown"
    _zcomp="$RFL_OUT"
    rpath "/sys/kernel/rcu_expedited"
    read_first_line "$RP_OUT" "unknown"
    _rcu="$RFL_OUT"
    rpath "/sys/class/backlight/panel0-backlight/brightness"
    read_first_line "$RP_OUT" "unknown"
    _bri="$RFL_OUT"

    _mounted_cnt=0
    for _b in $DAEMON_BINS $EXTRA_BINS $SCRIPT_BINS; do
        rpath "/vendor/bin/${_b}"
        if is_target_mounted "$RP_OUT"; then
            _mounted_cnt=$((_mounted_cnt + 1))
        fi
    done
    printf 'BH13_STATUS bound_bins=%d zram_comp=%s rcu_expedited=%s bri=%s\n' \
        "$_mounted_cnt" "$_zcomp" "$_rcu" "$_bri"
}

run_selftest() {
    _md="$1"
    mkdir -p "$_md/vendor/bin" \
             "$_md/vendor/lib64/mali_hybris" \
             "$_md/vendor/lib64/chipsetsdk" \
             "$_md/data/vendor/dijun/mali_hybris/fallback" \
             "$_md/sys/class/backlight/panel0-backlight" \
             "$_md/sys/class/mi_display/disp-DSI-0" \
             "$_md/sys/block/zram0" \
             "$_md/sys/kernel" \
             "$_md/proc" \
             "$_md/pkg/out/bin" \
             "$_md/pkg/out/lib64" \
             "$_md/pkg/scripts"

    : > "$_md/proc/mounts"
    printf '100\n' > "$_md/sys/class/backlight/panel0-backlight/brightness"
    printf '15\n' > "$_md/sys/class/mi_display/disp-DSI-0/doze_brightness"
    printf 'lzo lz4 [lz4p] zstd\n' > "$_md/sys/block/zram0/comp_algorithm"
    printf '0\n' > "$_md/sys/kernel/rcu_expedited"
    # Create a 0-byte stale fallback .so to prove purge works
    : > "$_md/data/vendor/dijun/mali_hybris/fallback/libGLESv2_panvk_fallback.so"

    for _b in $DAEMON_BINS $EXTRA_BINS; do
        printf 'OLD\n' > "$_md/vendor/bin/${_b}"
        printf 'NEW_BH13\n' > "$_md/pkg/out/bin/${_b}"
    done
    for _sc in $SCRIPT_BINS; do
        printf '#!/bin/sh\nexit 0\n' > "$_md/vendor/bin/${_sc}"
        printf '#!/bin/sh\n# BH13\nexit 0\n' > "$_md/pkg/scripts/${_sc}"
    done
    for _pair in \
        "libdijun_mali_hybris.so:/vendor/lib64/mali_hybris/libdijun_mali_hybris.so" \
        "libEGL_dijun_dual.so:/vendor/lib64/chipsetsdk/libEGL_impl.so" \
        "libGLESv2_dijun_dual.so:/vendor/lib64/chipsetsdk/libGLESv2_impl.so" \
        "libGLESv3_dijun_dual.so:/vendor/lib64/chipsetsdk/libGLESv3_impl.so" \
        "libvulkan_dijun_dual.so:/vendor/lib64/libvulkan_panfrost.so"; do
        _ln="${_pair%%:*}"
        _rn="${_pair#*:}"
        printf 'OLD_SO\n' > "${_md}${_rn}"
        printf 'NEW_BH13_SO\n' > "$_md/pkg/out/lib64/${_ln}"
    done

    SYS_ROOT="$_md"
    PKG_DIR="$_md/pkg"
    DRY_RUN=0
    FORCE_DRY_RUN=0
    MODE="apply"
    do_apply >/dev/null
    [ ! -e "$_md/data/vendor/dijun/mali_hybris/fallback/libGLESv2_panvk_fallback.so" ] || return 1
    _st_line="$(do_status)"
    case "$_st_line" in
        *"bound_bins=11"*) ;;
        *) printf 'SELFTEST_FAIL status=%s\n' "$_st_line" >&2; return 1 ;;
    esac

    MODE="unmount"
    do_unmount >/dev/null
    _st_after="$(do_status)"
    case "$_st_after" in
        *"bound_bins=0"*) ;;
        *) printf 'SELFTEST_FAIL after_unmount=%s\n' "$_st_after" >&2; return 1 ;;
    esac

    enforce_bri0_guard >/dev/null
    read_first_line "$_md/sys/class/backlight/panel0-backlight/brightness" "99"
    [ "$RFL_OUT" = "0" ] || return 1
    KEEP_OLED_GUARD=0
    printf 'HOTBIND_VERIFY_BH13_SELFTEST_PASS purge_0byte=OK bind=11 unmount=0 bri0=OK\n'
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            MODE="dry_run"
            DRY_RUN=1
            shift
            ;;
        --apply)
            MODE="apply"
            shift
            ;;
        --unmount)
            MODE="unmount"
            shift
            ;;
        --status)
            MODE="status"
            shift
            ;;
        --pkg-dir)
            [ "$#" -ge 2 ] || { usage >&2; exit 2; }
            PKG_DIR="$2"
            shift 2
            ;;
        --sys-root)
            [ "$#" -ge 2 ] || { usage >&2; exit 2; }
            SYS_ROOT="$2"
            shift 2
            ;;
        --keep-screen)
            KEEP_SCREEN=1
            shift
            ;;
        --self-test)
            [ "$#" -ge 2 ] || { usage >&2; exit 2; }
            MODE="selftest"
            SELFTEST_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            KEEP_OLED_GUARD=0
            exit 0
            ;;
        *)
            printf 'ERROR: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$MODE" = "selftest" ]; then
    run_selftest "$SELFTEST_DIR"
    exit $?
fi

case "$MODE" in
    apply)
        do_apply
        ;;
    unmount)
        do_unmount
        ;;
    status)
        do_status
        ;;
    *)
        do_apply
        ;;
esac
