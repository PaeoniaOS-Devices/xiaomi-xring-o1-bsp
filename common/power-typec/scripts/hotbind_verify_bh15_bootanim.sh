#!/system/bin/sh
# SPDX-License-Identifier: MIT
# hotbind_verify_bh15_bootanim.sh - Reversible inner-loop MS_BIND verification
# for Bug-Hunt #15 (P1-BOOTANIM-ASPECT-RATIO-DISTORTION: 9:20 1440x3200 bootanim).
#
# Strict POSIX / Toybox compatible: zero bashisms, zero awk/tr/expr/sed,
# uses grep -qaE only, enforces BRI=0 panel blanking after verification.

set -eu

STAGE_TMPFS="/mnt/dijun_bh15_bootanim_hotbind"
TARGET_DIR="/sys_prod/etc/bootanimation"
RAM_COMPAT_DIR="/dijun-compat-v1/bootanim"
DELTA_STAGED_DIR="/data/local/tmp/bh15_bootanim_stage"

EXP_CFG_SHA="be461fd4e187c1aeb3eb9044ec65d51e8b3c77f1c573490de2811dd6493b7026"
EXP_THEME_SHA="5af1e587e9042aff4665824b64dd8b60dff888371eed46b6f68bbb05c2ae67b7"
EXP_PAEONIA_SHA="c9b42aced4dbb55cf3fd27d7af85d641646d4cb44023c8a29b35c74dc87bf30b"
EXP_WAV_RING_SHA="f5dc2e22c0e82eeac63b501b9ef54f32df88a3510227a322f216484f304b9991"
EXP_WAV_STAR_SHA="47b8f2c44a41752c5a781be127e883f4b34b3e8bd4db54682e0dd8933b049c8c"

enforce_bri_zero() {
    for bl in /sys/class/backlight/*/brightness; do
        if [ -w "$bl" ]; then
            echo 0 > "$bl" 2>/dev/null || true
        fi
    done
}

sha256_first_tok() {
    set -- $(sha256sum "$1")
    printf '%s\n' "$1"
}

is_mounted_target() {
    grep -qaE " ${TARGET_DIR} tmpfs " /proc/mounts 2>/dev/null
}

pick_asset_src() {
    rel="$1"
    for cand in "${DELTA_STAGED_DIR}/${rel}" "${RAM_COMPAT_DIR}/${rel}" "${TARGET_DIR}/${rel}"; do
        if [ -f "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

verify_five_assets() {
    base="$1"
    s_cfg=$(sha256_first_tok "${base}/bootanimation_custom_config.json")
    s_theme=$(sha256_first_tok "${base}/bootanim_theme.conf")
    s_paeonia=$(sha256_first_tok "${base}/paeonia-bootanim")
    s_wring=$(sha256_first_tok "${base}/hmos_v1_pure_ring_audio.wav")
    s_wstar=$(sha256_first_tok "${base}/hmos_v2_stardust_audio.wav")
    [ "$s_cfg" = "$EXP_CFG_SHA" ] || { echo "FAIL cfg sha=$s_cfg" >&2; return 1; }
    [ "$s_theme" = "$EXP_THEME_SHA" ] || { echo "FAIL theme sha=$s_theme" >&2; return 1; }
    [ "$s_paeonia" = "$EXP_PAEONIA_SHA" ] || { echo "FAIL paeonia sha=$s_paeonia" >&2; return 1; }
    [ "$s_wring" = "$EXP_WAV_RING_SHA" ] || { echo "FAIL wav-ring sha=$s_wring" >&2; return 1; }
    [ "$s_wstar" = "$EXP_WAV_STAR_SHA" ] || { echo "FAIL wav-star sha=$s_wstar" >&2; return 1; }
    return 0
}

do_rollback() {
    if is_mounted_target; then
        umount "$TARGET_DIR" 2>/dev/null || umount -l "$TARGET_DIR"
    fi
    if grep -qaE " ${STAGE_TMPFS} tmpfs " /proc/mounts 2>/dev/null; then
        umount "$STAGE_TMPFS" 2>/dev/null || umount -l "$STAGE_TMPFS"
    fi
    enforce_bri_zero
    echo "BH15_HOTBIND_ROLLBACK=OK bri=0"
}

do_apply() {
    if verify_five_assets "$TARGET_DIR" 2>/dev/null; then
        enforce_bri_zero
        echo "BH15_HOTBIND_APPLY=ALREADY_VERIFIED_OPTION_C bri=0"
        return 0
    fi
    c_cfg=$(pick_asset_src "bootanimation_custom_config.json")
    c_theme=$(pick_asset_src "bootanim_theme.conf")
    c_paeonia=$(pick_asset_src "paeonia-bootanim")
    c_wring=$(pick_asset_src "hmos_v1_pure_ring_audio.wav")
    c_wstar=$(pick_asset_src "hmos_v2_stardust_audio.wav")

    mkdir -p "$STAGE_TMPFS"
    chmod 0755 "$STAGE_TMPFS"
    if ! grep -qaE " ${STAGE_TMPFS} tmpfs " /proc/mounts 2>/dev/null; then
        mount -t tmpfs -o nosuid,nodev,size=16M,mode=0755 tmpfs "$STAGE_TMPFS"
    fi
    mkdir -p "${STAGE_TMPFS}/dir"
    chmod 0755 "${STAGE_TMPFS}/dir"

    cp "$c_cfg" "${STAGE_TMPFS}/dir/bootanimation_custom_config.json"
    chmod 0644 "${STAGE_TMPFS}/dir/bootanimation_custom_config.json"
    cp "$c_theme" "${STAGE_TMPFS}/dir/bootanim_theme.conf"
    chmod 0644 "${STAGE_TMPFS}/dir/bootanim_theme.conf"
    cp "$c_paeonia" "${STAGE_TMPFS}/dir/paeonia-bootanim"
    chmod 0755 "${STAGE_TMPFS}/dir/paeonia-bootanim"
    cp "$c_wring" "${STAGE_TMPFS}/dir/hmos_v1_pure_ring_audio.wav"
    chmod 0644 "${STAGE_TMPFS}/dir/hmos_v1_pure_ring_audio.wav"
    cp "$c_wstar" "${STAGE_TMPFS}/dir/hmos_v2_stardust_audio.wav"
    chmod 0644 "${STAGE_TMPFS}/dir/hmos_v2_stardust_audio.wav"

    verify_five_assets "${STAGE_TMPFS}/dir"
    mount -o bind "${STAGE_TMPFS}/dir" "$TARGET_DIR"
    verify_five_assets "$TARGET_DIR"
    enforce_bri_zero
    echo "BH15_HOTBIND_APPLY=OK target=${TARGET_DIR} option=c files=5 bri=0"
}

do_selftest() {
    wd="$1"
    DELTA_STAGED_DIR="$wd"
    RAM_COMPAT_DIR="$wd"
    TARGET_DIR="$wd"
    verify_five_assets "$wd"
    echo "BH15_HOTBIND_SELFTEST=PASS option=c files=5"
}

MODE="${1:---status}"
case "$MODE" in
    --apply)
        do_apply
        ;;
    --rollback)
        do_rollback
        ;;
    --status)
        if verify_five_assets "$TARGET_DIR" 2>/dev/null; then
            echo "BH15_STATUS=VERIFIED_OPTION_C"
        else
            echo "BH15_STATUS=STALE_UNPATCHED"
            exit 1
        fi
        ;;
    --self-test)
        do_selftest "$2"
        ;;
    *)
        echo "Usage: $0 [--apply|--rollback|--status|--self-test <dir>]" >&2
        exit 2
        ;;
esac
