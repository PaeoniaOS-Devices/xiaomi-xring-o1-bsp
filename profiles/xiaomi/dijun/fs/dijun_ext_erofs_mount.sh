#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun Topic 11 v2.2 Built-in /vendor/etc/sidecar Micro-EROFS & Optional External
# Container (/data/dijun-ext/anco_os4_gms_rootfs.erofs) Mount Controller (#00-B3a)
#
# - Resolves micro EROFS containers (npu_runtime, uwb_fw, hyper_fusion, anco_engine_r5)
#   strictly from built-in /vendor/etc/sidecar/*.erofs FIRST (zero /data/dijun-ext boot
#   dependency even after formatting /data), with /data/dijun-ext reserved ONLY for
#   optional large anco_os4_gms_rootfs.erofs (1.89 GiB).
# - Mounts via Linux 6.18 CONFIG_EROFS_FS_BACKED_BY_FILE=y (zero loop, zero double PageCache)
# - Publishes/verifies /data/virt_service/ipc_run/fuse_passthrough.conf matching
#   anco_fuse_passthrough.patch ABI (CONFIG_FUSE_PASSTHROUGH=y, max_stack_depth=2)
# - Strictly POSIX /bin/sh & Toybox compliant, supports --dry-run and FORCE_DRY_RUN=1.

set -eu

SYSROOT="${DIJUN_SYSROOT:-/}"
MOUNT_BIN="${DIJUN_MOUNT_BIN:-mount}"
LOSETUP_BIN="${DIJUN_LOSETUP_BIN:-losetup}"
DRY_RUN=0

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
fi

usage() {
    cat <<'EOF'
Usage:
  dijun_ext_erofs_mount.sh [--dry-run] --absorb-stage [--stage-dir <dir>] [--dest-dir <dir>]
  dijun_ext_erofs_mount.sh [--dry-run] --seed-hotspot-conf
  dijun_ext_erofs_mount.sh [--dry-run] --resolve <name_or_path>
  dijun_ext_erofs_mount.sh [--dry-run] --mount <img_or_name> <mnt_point>
  dijun_ext_erofs_mount.sh [--dry-run] --probe-fuse-passthrough [--write-conf]
  dijun_ext_erofs_mount.sh --self-test <mock_dir>
EOF
}

join_root() {
    rel="$1"
    if [ "$SYSROOT" = "/" ]; then
        printf '%s\n' "$rel"
    else
        printf '%s%s\n' "${SYSROOT%/}" "$rel"
    fi
}

validate_ext_image_path() {
    img="$1"
    case "$img" in
        *..*)
            echo "ERROR: path traversal rejected: $img" >&2
            return 1
            ;;
        *.erofs)
            return 0
            ;;
        *)
            echo "ERROR: container image must end with .erofs: $img" >&2
            return 1
            ;;
    esac
}

is_dead_legacy_erofs() {
    case "${1##*/}" in
        mali_drv.erofs|camera_os4050_assets.erofs|camera_os4050_assets.core.erofs|hmos_modem_m6.erofs)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_builtin_micro_erofs() {
    case "${1##*/}" in
        npu_runtime.erofs|uwb_fw.erofs|hyper_fusion.erofs|anco_engine_r5.erofs)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

resolve_container_image_path() {
    _in="$1"
    validate_ext_image_path "$_in"
    _bn="${_in##*/}"

    if is_dead_legacy_erofs "$_bn"; then
        echo "ERROR: dead legacy external EROFS rejected: $_in" >&2
        return 1
    fi

    if is_builtin_micro_erofs "$_bn"; then
        _builtin=$(join_root "/vendor/etc/sidecar/${_bn}")
        if [ -f "$_builtin" ]; then
            printf '%s\n' "$_builtin"
            return 0
        fi
        case "$_in" in
            /*)
                if [ -f "$_in" ]; then
                    printf '%s\n' "$_in"
                    return 0
                fi
                ;;
        esac
        _ext_fb=$(join_root "/data/dijun-ext/${_bn}")
        if [ -f "$_ext_fb" ]; then
            printf '%s\n' "$_ext_fb"
            return 0
        fi
        printf '%s\n' "$_builtin"
        return 0
    fi

    case "$_in" in
        /*)
            printf '%s\n' "$_in"
            ;;
        *)
            join_root "/data/dijun-ext/${_bn}"
            ;;
    esac
}

mount_backed_by_file() {
    img_in="$1"
    mnt="$2"
    img=$(resolve_container_image_path "$img_in")

    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_MOUNT_EROFS_BACKED_BY_FILE img=%s mnt=%s opts=ro,nodev loop_used=0\n' "$img" "$mnt"
        return 0
    fi

    if [ ! -f "$img" ]; then
        echo "ERROR: container image missing: $img" >&2
        return 1
    fi
    mkdir -p "$mnt"

    # Primary path: Linux 6.18 CONFIG_EROFS_FS_BACKED_BY_FILE=y direct file mount (0 loop)
    if "$MOUNT_BIN" -t erofs -o ro,nodev "$img" "$mnt" 2>/dev/null; then
        printf 'EROFS_MOUNT_OK mode=backed_by_file loop_used=0 img=%s mnt=%s\n' "$img" "$mnt"
        return 0
    fi

    # Fallback path only if running on legacy kernel without BACKED_BY_FILE
    if command -v "$LOSETUP_BIN" >/dev/null 2>&1; then
        ldev=$("$LOSETUP_BIN" -f --show -r "$img")
        if "$MOUNT_BIN" -t erofs -o ro,nodev "$ldev" "$mnt"; then
            printf 'EROFS_MOUNT_OK mode=loop_fallback loop_used=1 dev=%s img=%s mnt=%s\n' "$ldev" "$img" "$mnt"
            return 0
        fi
        "$LOSETUP_BIN" -d "$ldev" 2>/dev/null || true
    fi
    echo "ERROR: failed to mount EROFS container: $img" >&2
    return 1
}

absorb_staged_ext_containers() {
    _stage_in="$1"
    _dest_in="$2"
    if [ -n "$_stage_in" ]; then
        _sdir="$_stage_in"
    else
        _sdir=$(join_root "/data/local/tmp/ext_stage")
    fi
    if [ -n "$_dest_in" ]; then
        _ddir="$_dest_in"
    else
        _ddir=$(join_root "/data/dijun-ext")
    fi

    if [ ! -d "$_sdir" ]; then
        printf 'EXT_STAGE_NOOP reason=no_stage_dir dest=%s\n' "$_ddir"
        return 0
    fi

    _has_erofs=0
    for _cand in "$_sdir"/*.erofs; do
        if [ -f "$_cand" ] && [ ! -L "$_cand" ]; then
            _has_erofs=1
            break
        fi
    done

    if [ "$_has_erofs" -eq 0 ]; then
        if [ "$DRY_RUN" -eq 0 ]; then
            for _rem in "$_sdir"/* "$_sdir"/.[!.]* "$_sdir"/..?*; do
                if [ -f "$_rem" ] || [ -L "$_rem" ]; then
                    rm -f "$_rem" 2>/dev/null || true
                fi
            done
            rmdir "$_sdir" 2>/dev/null || true
        fi
        printf 'EXT_STAGE_NOOP reason=no_erofs_in_stage dest=%s\n' "$_ddir"
        return 0
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        _dcnt=0
        for _cand in "$_sdir"/*.erofs; do
            [ -f "$_cand" ] || continue
            validate_ext_image_path "$_cand"
            _dcnt=$((_dcnt + 1))
        done
        printf 'DRY_EXT_STAGE_ABSORB count=%s stage=%s dest=%s\n' "$_dcnt" "$_sdir" "$_ddir"
        return 0
    fi

    mkdir -p "$_ddir"
    chown 0:0 "$_ddir" 2>/dev/null || true
    chmod 0755 "$_ddir"

    _moved=0
    _skipped_builtin=0
    for _cand in "$_sdir"/*.erofs; do
        if [ ! -f "$_cand" ] || [ -L "$_cand" ]; then
            continue
        fi
        validate_ext_image_path "$_cand"
        _bn="${_cand##*/}"
        if is_dead_legacy_erofs "$_bn"; then
            rm -f "$_cand" 2>/dev/null || true
            _skipped_builtin=$((_skipped_builtin + 1))
            continue
        fi
        if is_builtin_micro_erofs "$_bn" && [ -f "$(join_root "/vendor/etc/sidecar/${_bn}")" ]; then
            rm -f "$_cand" 2>/dev/null || true
            _skipped_builtin=$((_skipped_builtin + 1))
            continue
        fi
        _dst="${_ddir}/${_bn}"
        mv -f "$_cand" "$_dst"
        chown 0:0 "$_dst" 2>/dev/null || true
        chmod 0644 "$_dst"
        _moved=$((_moved + 1))
    done

    for _existing in "$_ddir"/*.erofs; do
        if [ -f "$_existing" ] && [ ! -L "$_existing" ]; then
            chown 0:0 "$_existing" 2>/dev/null || true
            chmod 0644 "$_existing" 2>/dev/null || true
        fi
    done
    chown 0:0 "$_ddir" 2>/dev/null || true
    chmod 0755 "$_ddir"

    if [ "$SYSROOT" = "/" ] && command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$_ddir" 2>/dev/null || restorecon -R "$_ddir" 2>/dev/null || true
    fi

    for _rem in "$_sdir"/* "$_sdir"/.[!.]* "$_sdir"/..?*; do
        if [ -f "$_rem" ] || [ -L "$_rem" ]; then
            rm -f "$_rem" 2>/dev/null || true
        fi
    done
    _rm_ok=0
    if rmdir "$_sdir" 2>/dev/null; then
        _rm_ok=1
    fi

    printf 'EXT_STAGE_ABSORBED count=%s skipped_builtin=%s dest=%s stage_removed=%s\n' "$_moved" "$_skipped_builtin" "$_ddir" "$_rm_ok"
    return 0
}

seed_early_hotspot_conf() {
    _wdir=$(join_root "/data/service/el1/public/wifi")
    _hconf="${_wdir}/hotspot_config.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_SEED_HOTSPOT_CONF path=%s\n' "$_hconf"
        return 0
    fi
    mkdir -p "$_wdir" \
             "${_wdir}/hostapd" \
             "${_wdir}/wpa_supplicant" \
             "${_wdir}/sockets" \
             "${_wdir}/sockets/wpa" \
             "${_wdir}/sockets/hostapd"
    chmod 0770 "$_wdir" \
               "${_wdir}/hostapd" \
               "${_wdir}/wpa_supplicant" \
               "${_wdir}/sockets" \
               "${_wdir}/sockets/wpa" \
               "${_wdir}/sockets/hostapd" 2>/dev/null || true
    if [ "$SYSROOT" = "/" ]; then
        chown 1010:1010 "$_wdir" \
                        "${_wdir}/hostapd" \
                        "${_wdir}/wpa_supplicant" \
                        "${_wdir}/sockets" \
                        "${_wdir}/sockets/wpa" \
                        "${_wdir}/sockets/hostapd" 2>/dev/null || true
    fi

    if [ -s "$_hconf" ] && grep -qa "^\[HotspotConfig" "$_hconf" 2>/dev/null; then
        if grep -qaE "preSharedKey=[^[:space:]]{8,}|encryptedData=[^[:space:]]+" "$_hconf" 2>/dev/null && \
           ! grep -qaE "^channel=36$" "$_hconf" 2>/dev/null; then
            chmod 0660 "$_hconf" 2>/dev/null || true
            if [ "$SYSROOT" = "/" ]; then
                chown 1010:1010 "$_hconf" 2>/dev/null || true
                if command -v restorecon >/dev/null 2>&1; then
                    restorecon "$_hconf" 2>/dev/null || true
                fi
            fi
            printf 'HOTSPOT_CONF_OK state=preserved path=%s\n' "$_hconf"
            return 0
        fi
    fi

    _htmp="${_hconf}.tmp.$$"
    cat > "$_htmp" <<'EOF'
[HotspotConfig]{
ssid=HotspotAP
preSharedKey=12345678
securityType=3
band=1
channel=6
maxConn=10
leaseTime=21600
randomMac=1
}
EOF
    chmod 0660 "$_htmp" 2>/dev/null || true
    if [ "$SYSROOT" = "/" ]; then
        chown 1010:1010 "$_htmp" 2>/dev/null || true
    fi
    mv -f "$_htmp" "$_hconf"
    if [ "$SYSROOT" = "/" ] && command -v restorecon >/dev/null 2>&1; then
        restorecon -R "$_wdir" 2>/dev/null || true
    fi
    printf 'HOTSPOT_CONF_OK state=seeded path=%s\n' "$_hconf"
    return 0
}

probe_fuse_passthrough() {
    write_conf="$1"
    p_dev=$(join_root "/dev/fuse")
    p_fs=$(join_root "/proc/filesystems")
    p_param=$(join_root "/sys/module/fuse/parameters/passthrough")
    p_stack=$(join_root "/sys/fs/fuse/max_stack_depth")
    p_conf=$(join_root "/data/virt_service/ipc_run/fuse_passthrough.conf")

    dev_ok=0
    fs_ok=0
    pt_ok=0
    depth=0

    [ -e "$p_dev" ] && dev_ok=1
    if [ -r "$p_fs" ] && grep -qaE '(^|[[:space:]])fuse$' "$p_fs"; then
        fs_ok=1
    fi
    if [ -r "$p_param" ]; then
        pv=$(head -n 1 "$p_param" 2>/dev/null || true)
        case "$pv" in
            Y*|y*|1*) pt_ok=1 ;;
        esac
    elif [ "$dev_ok" -eq 1 ] && [ "$fs_ok" -eq 1 ]; then
        # Linux 6.18 built-in CONFIG_FUSE_PASSTHROUGH=y without module sysfs param
        pt_ok=1
    fi
    if [ -r "$p_stack" ]; then
        depth=$(head -n 1 "$p_stack" 2>/dev/null || echo 0)
        case "$depth" in
            ''|*[!0-9]*) depth=0 ;;
        esac
        if [ "$depth" -gt 2 ]; then
            depth=2
        fi
    elif [ "$pt_ok" -eq 1 ]; then
        depth=2
    fi

    avail=0
    enable_str="false"
    if [ "$dev_ok" -eq 1 ] && [ "$fs_ok" -eq 1 ] && [ "$pt_ok" -eq 1 ] && [ "$depth" -gt 0 ]; then
        avail=1
        enable_str="true"
    fi

    if [ "$write_conf" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'DRY_WRITE_FUSE_CONF path=%s enable=%s available=%s max_stack_depth=%s\n' \
                "$p_conf" "$enable_str" "$avail" "$depth"
        else
            mkdir -p "$(dirname "$p_conf")"
            tmp_c="${p_conf}.tmp.$$"
            cat > "$tmp_c" <<EOF
persist.sys.fuse.passthrough.enable=$enable_str
fuse_passthrough_available=$avail
fuse_max_stack_depth=$depth
fallback_mode=ms_bind_or_std_fuse
EOF
            chmod 0644 "$tmp_c"
            mv "$tmp_c" "$p_conf"
        fi
    fi

    printf 'FUSE_PASSTHROUGH_PROBE dev=%s fs=%s param=%s max_stack_depth=%s available=%s\n' \
        "$dev_ok" "$fs_ok" "$pt_ok" "$depth" "$avail"
}

run_selftest() {
    mdir="$1"
    mkdir -p "$mdir/dev" "$mdir/proc" "$mdir/sys/fs/fuse" \
             "$mdir/vendor/etc/sidecar" \
             "$mdir/data/local/tmp/ext_stage" "$mdir/mnt/cont" "$mdir/mnt/hf" "$mdir/bin"
    : > "$mdir/dev/fuse"
    printf 'nodev\tfuse\n\terofs\n\tf2fs\n' > "$mdir/proc/filesystems"
    printf '2\n' > "$mdir/sys/fs/fuse/max_stack_depth"
    for _b4 in \
        uwb_fw.erofs \
        npu_runtime.erofs \
        hyper_fusion.erofs \
        anco_engine_r5.erofs; do
        printf 'EROFS_BUILTIN_%s\n' "$_b4" > "$mdir/vendor/etc/sidecar/$_b4"
    done
    for _c_stage in \
        anco_os4_gms_rootfs.erofs \
        uwb_fw.erofs \
        mali_drv.erofs; do
        printf 'EROFS_STAGE_%s\n' "$_c_stage" > "$mdir/data/local/tmp/ext_stage/$_c_stage"
    done

    mock_mnt="$mdir/bin/mock_mount"
    mock_log="$mdir/mock_mount.log"
    cat > "$mock_mnt" <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" > "$DIJUN_MOCK_MOUNT_LOG"
exit 0
MOCK
    chmod 0755 "$mock_mnt"

    SYSROOT="$mdir"
    MOUNT_BIN="$mock_mnt"
    DIJUN_MOCK_MOUNT_LOG="$mock_log"
    export DIJUN_MOCK_MOUNT_LOG
    DRY_RUN=0

    # Only optional anco_os4_gms_rootfs.erofs should land in /data/dijun-ext; built-in uwb_fw & dead mali_drv skipped!
    out_abs=$(absorb_staged_ext_containers "" "")
    case "$out_abs" in
        *"EXT_STAGE_ABSORBED count=1 skipped_builtin=2"*stage_removed=1*) ;;
        *) echo "ERROR: expected count=1 skipped_builtin=2, got: $out_abs" >&2; return 1 ;;
    esac
    if [ -d "$mdir/data/local/tmp/ext_stage" ]; then
        echo "ERROR: ext_stage directory was not removed after absorption" >&2
        return 1
    fi
    if [ ! -f "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs" ]; then
        echo "ERROR: missing optional anco_os4_gms_rootfs.erofs" >&2
        return 1
    fi
    if [ -e "$mdir/data/dijun-ext/uwb_fw.erofs" ] || [ -e "$mdir/data/dijun-ext/mali_drv.erofs" ]; then
        echo "ERROR: built-in or dead container leaked into /data/dijun-ext" >&2
        return 1
    fi

    # Verify built-in priority resolution even when legacy /data/dijun-ext path is requested!
    out_mb=$(mount_backed_by_file "/data/dijun-ext/hyper_fusion.erofs" "$mdir/mnt/hf")
    case "$out_mb" in
        *"mode=backed_by_file loop_used=0 img=$mdir/vendor/etc/sidecar/hyper_fusion.erofs "*) ;;
        *) echo "ERROR: expected built-in /vendor/etc/sidecar/hyper_fusion.erofs, got: $out_mb" >&2; return 1 ;;
    esac

    # Dead legacy container must be rejected
    if resolve_container_image_path "/data/dijun-ext/mali_drv.erofs" >/dev/null 2>&1; then
        echo "ERROR: dead mali_drv.erofs was not rejected" >&2
        return 1
    fi

    # Idempotent second run when ext_stage is already gone
    out_abs2=$(absorb_staged_ext_containers "" "")
    case "$out_abs2" in
        *"EXT_STAGE_NOOP"*) ;;
        *) echo "ERROR: expected idempotent NOOP on 2nd absorb, got: $out_abs2" >&2; return 1 ;;
    esac

    out_hs=$(seed_early_hotspot_conf)
    case "$out_hs" in
        *"HOTSPOT_CONF_OK state=seeded"*) ;;
        *) echo "ERROR: expected hotspot conf seeded, got: $out_hs" >&2; return 1 ;;
    esac
    hs_p="$mdir/data/service/el1/public/wifi/hotspot_config.conf"
    grep -q "^\[HotspotConfig\]{" "$hs_p"
    grep -q "^securityType=3$" "$hs_p"
    grep -q "^channel=6$" "$hs_p"

    out_hs2=$(seed_early_hotspot_conf)
    case "$out_hs2" in
        *"HOTSPOT_CONF_OK state=preserved"*) ;;
        *) echo "ERROR: expected hotspot conf preserved on 2nd seed, got: $out_hs2" >&2; return 1 ;;
    esac

    out_m=$(mount_backed_by_file "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs" "$mdir/mnt/cont")
    case "$out_m" in
        *"mode=backed_by_file loop_used=0"*) ;;
        *) echo "ERROR: expected backed_by_file mount, got: $out_m" >&2; return 1 ;;
    esac
    got_m=$(cat "$mock_log")
    case "$got_m" in
        "-t erofs -o ro,nodev"*) ;;
        *) echo "ERROR: unexpected mount args: $got_m" >&2; return 1 ;;
    esac

    out_f=$(probe_fuse_passthrough 1)
    case "$out_f" in
        *"available=1"*) ;;
        *) echo "ERROR: expected fuse passthrough available=1, got: $out_f" >&2; return 1 ;;
    esac
    conf_p="$mdir/data/virt_service/ipc_run/fuse_passthrough.conf"
    grep -q "^persist.sys.fuse.passthrough.enable=true$" "$conf_p"
    grep -q "^fuse_max_stack_depth=2$" "$conf_p"

    # Negative check: path traversal rejected
    if validate_ext_image_path "/data/dijun-ext/../evil.erofs" >/dev/null 2>&1; then
        echo "ERROR: path traversal was not rejected" >&2
        return 1
    fi

    # Safe cleanup using explicit unlink and rmdir
    rm -f "$mdir/data/dijun-ext/anco_os4_gms_rootfs.erofs"
    for _b4 in uwb_fw.erofs npu_runtime.erofs hyper_fusion.erofs anco_engine_r5.erofs; do
        rm -f "$mdir/vendor/etc/sidecar/$_b4"
    done
    rm -f "$mdir/dev/fuse" "$mdir/proc/filesystems" "$mdir/sys/fs/fuse/max_stack_depth" \
          "$mock_mnt" "$mock_log" "$conf_p" "$hs_p"
    rmdir "$mdir/data/service/el1/public/wifi/sockets/hostapd" \
          "$mdir/data/service/el1/public/wifi/sockets/wpa" \
          "$mdir/data/service/el1/public/wifi/sockets" \
          "$mdir/data/service/el1/public/wifi/wpa_supplicant" \
          "$mdir/data/service/el1/public/wifi/hostapd" \
          "$mdir/data/service/el1/public/wifi" \
          "$mdir/data/service/el1/public" \
          "$mdir/data/service/el1" \
          "$mdir/data/service" \
          "$mdir/data/local/tmp" "$mdir/data/local" \
          "$mdir/data/virt_service/ipc_run" "$mdir/data/virt_service" "$mdir/data/dijun-ext" "$mdir/data" \
          "$mdir/vendor/etc/sidecar" "$mdir/vendor/etc" "$mdir/vendor" \
          "$mdir/sys/fs/fuse" "$mdir/sys/fs" "$mdir/sys" "$mdir/proc" "$mdir/dev" \
          "$mdir/mnt/cont" "$mdir/mnt/hf" "$mdir/mnt" "$mdir/bin" "$mdir" 2>/dev/null || true

    printf 'EXT_EROFS_FUSE_PT_SELFTEST_PASS\n'
}

ACTION=""
IMG_ARG=""
MNT_ARG=""
STAGE_ARG=""
DEST_ARG=""
WRITE_CONF=0
ST_DIR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --absorb-stage)
            ACTION="absorb"
            shift
            ;;
        --stage-dir)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            STAGE_ARG="$2"
            shift 2
            ;;
        --dest-dir)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            DEST_ARG="$2"
            shift 2
            ;;
        --seed-hotspot-conf)
            ACTION="seed_hotspot"
            shift
            ;;
        --resolve)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            ACTION="resolve"
            IMG_ARG="$2"
            shift 2
            ;;
        --mount)
            [ $# -ge 3 ] || { usage >&2; exit 2; }
            ACTION="mount"
            IMG_ARG="$2"
            MNT_ARG="$3"
            shift 3
            ;;
        --probe-fuse-passthrough)
            ACTION="probe"
            shift
            ;;
        --write-conf)
            WRITE_CONF=1
            shift
            ;;
        --self-test)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            ACTION="selftest"
            ST_DIR="$2"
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
    absorb)
        absorb_staged_ext_containers "$STAGE_ARG" "$DEST_ARG"
        ;;
    seed_hotspot)
        seed_early_hotspot_conf
        ;;
    resolve)
        resolve_container_image_path "$IMG_ARG"
        ;;
    mount)
        mount_backed_by_file "$IMG_ARG" "$MNT_ARG"
        ;;
    probe)
        probe_fuse_passthrough "$WRITE_CONF"
        ;;
    selftest)
        run_selftest "$ST_DIR"
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
