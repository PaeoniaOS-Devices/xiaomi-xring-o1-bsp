#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# fix_dijun_torch_coldboot.sh (v3 - #05 camera flash LED DAC coldboot fallback)
# 1) Pre-creates /data/service/el1/public/dijun_torch (eliminates APPSPAWN errno:2)
# 2) Uses HMOS .115 compatible restorecon syntax (NO -R flag, fixing coldboot "invalid args!")
# 3) Checks /vendor_dlkm/lib/modules/xr_isp.ko before /vendor/lib/modules/xr_isp.ko
# 4) Fixes /sys/kernel/xrisp/xrisp_flash init timing & permissions (eliminates sysfs_ok=0)
#    and applies symlink-safe chown -h system:camera_host + chmod 0664 (never 0666) to
#    xrisp_flash_{leds_en,leds_curr,timeout} as a bounded wave-6 async race fallback
# 5) Runs read-only status probe (never turns flashlight LED on)
# Strictly toybox / mksh R59 POSIX sh: zero awk/tr/expr/sed -i/grep \|/recursive-remove.

set -eu

SYS_ROOT="${DIJUN_TORCH_ROOT:-}"
while :; do
    case "$SYS_ROOT" in
        */) SYS_ROOT="${SYS_ROOT%/}" ;;
        *) break ;;
    esac
done

DRY_RUN="${FORCE_DRY_RUN:-0}"
for _arg; do
    case "$_arg" in
        --dry-run) DRY_RUN=1 ;;
    esac
done

DATA_DIR="${SYS_ROOT}/data"
DATA_VENDOR_DIR="${SYS_ROOT}/data/vendor"
DATA_SVC_DIR="${SYS_ROOT}/data/service"
DATA_EL1_DIR="${SYS_ROOT}/data/service/el1"
DATA_PUB_DIR="${SYS_ROOT}/data/service/el1/public"
LOG="${DATA_VENDOR_DIR}/dijun_torch_coldboot_fix.log"
TORCH_DIR="${DATA_PUB_DIR}/dijun_torch"
SYS_DIR="${SYS_ROOT}/sys"
SYS_KERNEL_DIR="${SYS_ROOT}/sys/kernel"
XRISP_DIR="${SYS_ROOT}/sys/kernel/xrisp"
FLASH_DIR="${SYS_ROOT}/sys/kernel/xrisp/xrisp_flash"

if [ -n "${DIJUN_TORCH_CTL_BIN:-}" ]; then
    CTL_BIN="$DIJUN_TORCH_CTL_BIN"
elif [ -n "$SYS_ROOT" ]; then
    CTL_BIN="${SYS_ROOT}/vendor/bin/dijun-torch-ctl"
else
    CTL_BIN="/vendor/bin/dijun-torch-ctl"
fi

if [ -n "${DIJUN_RESTORECON_BIN:-}" ]; then
    RESTORECON_BIN="$DIJUN_RESTORECON_BIN"
elif [ -n "$SYS_ROOT" ]; then
    RESTORECON_BIN=""
else
    RESTORECON_BIN="restorecon"
fi

if [ "$DRY_RUN" = "1" ]; then
    sh -n "$0"
    echo "[w43-torch-fix] DRY_RUN_PASS torch_dir=$TORCH_DIR flash_dir=$FLASH_DIR restorecon_mode=no_dash_R flash_leds_mode=0664"
    exit 0
fi

sys_root_is_symlink() {
    [ -n "$SYS_ROOT" ] && [ -L "$SYS_ROOT" ]
}

data_vendor_is_safe() {
    ! sys_root_is_symlink \
        && [ ! -L "$DATA_DIR" ] \
        && [ ! -L "$DATA_VENDOR_DIR" ] \
        && [ -d "$DATA_VENDOR_DIR" ]
}

torch_dir_ancestors_safe() {
    ! sys_root_is_symlink \
        && [ ! -L "$DATA_DIR" ] \
        && [ ! -L "$DATA_SVC_DIR" ] \
        && [ ! -L "$DATA_EL1_DIR" ] \
        && [ ! -L "$DATA_PUB_DIR" ] \
        && [ ! -L "$TORCH_DIR" ]
}

is_safe_writable_reg() {
    [ ! -L "$1" ] && [ ! -d "$1" ] && [ ! -p "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }
}

log_msg() {
    if data_vendor_is_safe && is_safe_writable_reg "$LOG"; then
        printf "%s\n" "$1" >> "$LOG" 2>/dev/null || true
    fi
    printf "%s\n" "$1"
}

flash_dir_has_symlink() {
    sys_root_is_symlink \
        || [ -L "$SYS_DIR" ] \
        || [ -L "$SYS_KERNEL_DIR" ] \
        || [ -L "$XRISP_DIR" ] \
        || [ -L "$FLASH_DIR" ]
}

flash_dir_is_safe() {
    ! flash_dir_has_symlink && [ -d "$FLASH_DIR" ]
}

if ! sys_root_is_symlink && [ ! -L "$DATA_DIR" ] && [ ! -L "$DATA_VENDOR_DIR" ]; then
    mkdir -p "$DATA_VENDOR_DIR" 2>/dev/null || true
fi
if data_vendor_is_safe && is_safe_writable_reg "$LOG"; then
    : > "$LOG" 2>/dev/null || true
fi
log_msg "[w42-torch-fix] start"

# Step 1: Create /data/service/el1/public/dijun_torch so appspawn never hits errno:2
if torch_dir_ancestors_safe; then
    mkdir -p "$DATA_PUB_DIR" 2>/dev/null || true
    mkdir -p "$TORCH_DIR" 2>/dev/null || true
    if torch_dir_ancestors_safe && [ -d "$TORCH_DIR" ]; then
        chown -h system:system "$TORCH_DIR" 2>/dev/null || true
        chmod 0777 "$TORCH_DIR" 2>/dev/null || true
        _gear_state="$TORCH_DIR/torch_gear_state"
        if [ ! -L "$_gear_state" ] && [ ! -e "$_gear_state" ]; then
            printf "0\n" > "$_gear_state" 2>/dev/null || true
        fi
        if [ ! -L "$_gear_state" ] && [ -f "$_gear_state" ] && [ ! -p "$_gear_state" ]; then
            chmod 0666 "$_gear_state" 2>/dev/null || true
        fi
        # HMOS .115 /system/bin/restorecon does NOT accept -R (prints "invalid args!").
        # Relabel directory and state file individually without -R.
        if [ -n "$RESTORECON_BIN" ] && command -v "$RESTORECON_BIN" >/dev/null 2>&1; then
            "$RESTORECON_BIN" "$TORCH_DIR" >/dev/null 2>&1 || true
            if [ ! -L "$_gear_state" ] && [ -f "$_gear_state" ]; then
                "$RESTORECON_BIN" "$_gear_state" >/dev/null 2>&1 || true
            fi
        fi
    fi
fi

if torch_dir_ancestors_safe && [ -d "$TORCH_DIR" ]; then
    log_msg "[w42-torch-fix] dir_ready=$TORCH_DIR ok=1"
else
    log_msg "[w42-torch-fix] dir_ready=$TORCH_DIR ok=0"
fi

# Step 2: Prepare /data/vendor torch coordination files with safe 0666 mode (symlink/FIFO guarded)
if data_vendor_is_safe; then
    for f in \
        "${DATA_VENDOR_DIR}/dijun_torch.lock" \
        "${DATA_VENDOR_DIR}/torch_diag.log" \
        "${DATA_VENDOR_DIR}/dijun_torch_gear"; do
        if [ ! -L "$f" ] && [ ! -e "$f" ]; then
            : > "$f" 2>/dev/null || true
        fi
        if [ ! -L "$f" ] && [ -f "$f" ] && [ ! -p "$f" ]; then
            chmod 0666 "$f" 2>/dev/null || true
        fi
    done
fi

# Step 3: Ensure xr_isp.ko is loaded before exposing xrisp_flash sysfs nodes
if [ -z "$SYS_ROOT" ] && ! flash_dir_has_symlink && [ ! -L "$FLASH_DIR/xrisp_flash_torch_en" ] && [ ! -e "$FLASH_DIR/xrisp_flash_torch_en" ]; then
    if [ -f /proc/modules ]; then
        if ! grep -qaE "^xr_isp " /proc/modules 2>/dev/null; then
            for _ko in /vendor_dlkm/lib/modules/xr_isp.ko /vendor/lib/modules/xr_isp.ko; do
                if [ ! -L "$_ko" ] && [ -f "$_ko" ]; then
                    insmod "$_ko" 2>/dev/null || true
                    log_msg "[w42-torch-fix] insmod $_ko attempted"
                    break
                fi
            done
        fi
    fi
fi

# Wait up to 10 seconds for /sys/kernel/xrisp/xrisp_flash torch nodes to appear
wait_i=0
max_wait=20
if [ -n "$SYS_ROOT" ]; then
    max_wait=1
fi
while [ "$wait_i" -lt "$max_wait" ]; do
    if flash_dir_has_symlink; then
        break
    fi
    if flash_dir_is_safe; then
        if [ -L "$FLASH_DIR/xrisp_flash_torch_en" ] || [ -L "$FLASH_DIR/xrisp_flash_torch_curr" ]; then
            break
        fi
        if [ -f "$FLASH_DIR/xrisp_flash_torch_en" ] && [ ! -p "$FLASH_DIR/xrisp_flash_torch_en" ] \
            && [ -f "$FLASH_DIR/xrisp_flash_torch_curr" ] && [ ! -p "$FLASH_DIR/xrisp_flash_torch_curr" ]; then
            break
        fi
    fi
    wait_i=$((wait_i + 1))
    if [ "$wait_i" -lt "$max_wait" ]; then
        sleep 0.5 2>/dev/null || sleep 1
    fi
done

# Bounded extra wait (<= 1.5s on device) for #05 camera flash LED sysfs nodes;
# skip immediately if FLASH_DIR never appeared during the primary wait.
if flash_dir_is_safe; then
    leds_wait_i=0
    leds_max_wait=4
    if [ -n "$SYS_ROOT" ]; then
        leds_max_wait=1
    fi
    while [ "$leds_wait_i" -lt "$leds_max_wait" ]; do
        if flash_dir_has_symlink; then
            break
        fi
        if [ -L "$FLASH_DIR/xrisp_flash_leds_en" ] \
            || [ -L "$FLASH_DIR/xrisp_flash_leds_curr" ] \
            || [ -L "$FLASH_DIR/xrisp_flash_timeout" ]; then
            break
        fi
        if [ -f "$FLASH_DIR/xrisp_flash_leds_en" ] && [ ! -p "$FLASH_DIR/xrisp_flash_leds_en" ] \
            && [ -f "$FLASH_DIR/xrisp_flash_leds_curr" ] && [ ! -p "$FLASH_DIR/xrisp_flash_leds_curr" ] \
            && [ -f "$FLASH_DIR/xrisp_flash_timeout" ] && [ ! -p "$FLASH_DIR/xrisp_flash_timeout" ]; then
            break
        fi
        leds_wait_i=$((leds_wait_i + 1))
        if [ "$leds_wait_i" -lt "$leds_max_wait" ]; then
            sleep 0.5 2>/dev/null || sleep 1
        fi
    done
fi

# Step 4: Set deterministic permissions on xrisp_flash sysfs directory and control nodes
sysfs_ready=0
flash_leds_ok=0
flash_leds_skip=0
flash_leds_chown_fail=0
flash_leds_chmod_fail=0
if flash_dir_is_safe; then
    chmod 0755 "$FLASH_DIR" 2>/dev/null || true
    for node in xrisp_flash_power xrisp_flash_torch_en xrisp_flash_torch_curr; do
        if [ ! -L "$FLASH_DIR/$node" ] && [ -f "$FLASH_DIR/$node" ] && [ ! -p "$FLASH_DIR/$node" ]; then
            chown -h system:camera_host "$FLASH_DIR/$node" 2>/dev/null || true
            chmod 0666 "$FLASH_DIR/$node" 2>/dev/null || true
        fi
    done
    for node in xrisp_flash_leds_en xrisp_flash_leds_curr xrisp_flash_timeout; do
        if [ -L "$FLASH_DIR/$node" ]; then
            flash_leds_skip=$((flash_leds_skip + 1))
        elif [ -f "$FLASH_DIR/$node" ] && [ ! -p "$FLASH_DIR/$node" ]; then
            _chown_ok=0
            _chmod_ok=0
            if chown -h system:camera_host "$FLASH_DIR/$node" 2>/dev/null; then
                _chown_ok=1
            else
                flash_leds_chown_fail=$((flash_leds_chown_fail + 1))
            fi
            if chmod 0664 "$FLASH_DIR/$node" 2>/dev/null; then
                _chmod_ok=1
            else
                flash_leds_chmod_fail=$((flash_leds_chmod_fail + 1))
            fi
            if [ "$_chown_ok" -eq 1 ] && [ "$_chmod_ok" -eq 1 ]; then
                flash_leds_ok=$((flash_leds_ok + 1))
            fi
        fi
    done
    if [ ! -L "$FLASH_DIR/xrisp_flash_torch_en" ] && [ -f "$FLASH_DIR/xrisp_flash_torch_en" ] \
        && [ ! -p "$FLASH_DIR/xrisp_flash_torch_en" ] && [ -w "$FLASH_DIR/xrisp_flash_torch_en" ] \
        && [ ! -L "$FLASH_DIR/xrisp_flash_torch_curr" ] && [ -f "$FLASH_DIR/xrisp_flash_torch_curr" ] \
        && [ ! -p "$FLASH_DIR/xrisp_flash_torch_curr" ] && [ -w "$FLASH_DIR/xrisp_flash_torch_curr" ]; then
        sysfs_ready=1
    fi
elif flash_dir_has_symlink; then
    flash_leds_skip=3
fi
log_msg "[w42-torch-fix] flash_dir=$FLASH_DIR sysfs_ready=$sysfs_ready flash_leds_ok=$flash_leds_ok/3 flash_leds_skip=$flash_leds_skip flash_leds_chown_fail=$flash_leds_chown_fail flash_leds_chmod_fail=$flash_leds_chmod_fail"

# Step 5: Read-only probe via dijun-torch-ctl (never illuminates LED)
if [ -n "$CTL_BIN" ] && [ ! -d "$CTL_BIN" ] && [ -x "$CTL_BIN" ]; then
    probe_out="$("$CTL_BIN" --status 2>&1 || true)"
    log_msg "[w42-torch-fix] ctl_status=$probe_out"
else
    log_msg "[w42-torch-fix] ctl_status=not_present"
fi

log_msg "[w42-torch-fix] done"
exit 0
