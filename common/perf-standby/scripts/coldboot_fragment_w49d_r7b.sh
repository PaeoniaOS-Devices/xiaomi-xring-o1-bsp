#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# baseline-R7B Display VDI Log & Wait-State Directory Ownership Repair Fragment
# Designed to be sourced or invoked from dijun_m4_coldboot.sh BEFORE Step 7z Enforcing.
# Toybox-safe: 100% pure POSIX sh, numeric UID:GID (composer_host=3036, graphics=1003),
# zero awk / tr / sed -i / grep '\|', zero CRLF, zero U+00B7.

w49d_r7b_coldboot_apply() {
    W49D_R7B_ROOT="${W49D_R7B_ROOT:-}"
    W49D_R7B_CHOWN_BIN="${W49D_R7B_CHOWN_BIN:-chown}"
    W49D_R7B_CHMOD_BIN="${W49D_R7B_CHMOD_BIN:-chmod}"
    W49D_R7B_RESTORECON_BIN="${W49D_R7B_RESTORECON_BIN:-restorecon}"

    W49D_DISP_DIR="${W49D_R7B_ROOT}/data/vendor/display"
    W49D_DIJUN_DIR="${W49D_R7B_ROOT}/data/vendor/dijun"
    mkdir -p "$W49D_DISP_DIR" "$W49D_DIJUN_DIR" 2>/dev/null || true

    # 1. Repair /data/vendor/display DAC ownership (composer_host=3036 : graphics=1003, mode 0775)
    #    Previously init.dijun.m4.cfg:59 overwrote displayengine.cfg (composer_host:graphics)
    #    with 0775 root:system, denying composer_host (not in group system) write access and
    #    leaving /data/vendor/display/dijun-vdi.log empty (0 B) while triggering dac_override AVCs.
    "$W49D_R7B_CHOWN_BIN" 3036:1003 "$W49D_DISP_DIR" 2>/dev/null || \
        "$W49D_R7B_CHOWN_BIN" composer_host:graphics "$W49D_DISP_DIR" 2>/dev/null || true
    "$W49D_R7B_CHMOD_BIN" 0775 "$W49D_DISP_DIR" 2>/dev/null || true
    if [ -z "$W49D_R7B_ROOT" ]; then
        "$W49D_R7B_RESTORECON_BIN" "$W49D_DISP_DIR" 2>/dev/null || true
    fi

    # 2. Pre-create dijun-vdi.log if absent (preserving existing content if composer_host already opened it)
    #    and repair DAC ownership/mode (3036:1003, 0664) on all VDI diagnostic & wait-state files on dirty /data.
    if [ ! -e "$W49D_DISP_DIR/dijun-vdi.log" ]; then
        : >> "$W49D_DISP_DIR/dijun-vdi.log" 2>/dev/null || true
    fi

    for _vdi_f in \
        "$W49D_DISP_DIR/dijun-vdi.log" \
        "$W49D_DISP_DIR/dijun-vdi-wait.state" \
        "$W49D_DISP_DIR/buffer_vdi_s2_diag.log"
    do
        if [ -e "$_vdi_f" ]; then
            "$W49D_R7B_CHOWN_BIN" 3036:1003 "$_vdi_f" 2>/dev/null || \
                "$W49D_R7B_CHOWN_BIN" composer_host:graphics "$_vdi_f" 2>/dev/null || true
            "$W49D_R7B_CHMOD_BIN" 0664 "$_vdi_f" 2>/dev/null || true
            if [ -z "$W49D_R7B_ROOT" ]; then
                "$W49D_R7B_RESTORECON_BIN" "$_vdi_f" 2>/dev/null || true
            fi
        fi
    done

    printf 'w49d_r7b_disp_dir=%s owner=3036:1003 mode=0775 log_exists=%d\n' \
        "$W49D_DISP_DIR" "$( [ -f "$W49D_DISP_DIR/dijun-vdi.log" ] && printf '1' || printf '0' )" \
        > "$W49D_DIJUN_DIR/w49d_r7b_coldboot.state" 2>/dev/null || true
    "$W49D_R7B_CHMOD_BIN" 0644 "$W49D_DIJUN_DIR/w49d_r7b_coldboot.state" 2>/dev/null || true
}

if [ "${W49D_R7B_SOURCE_ONLY:-0}" != "1" ]; then
    w49d_r7b_coldboot_apply
fi
