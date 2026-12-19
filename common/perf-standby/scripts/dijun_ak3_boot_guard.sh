#!/system/bin/sh
# SPDX-License-Identifier: MIT
# dijun_ak3_boot_guard.sh (v2 - Beta M4 Q0-A: M4-P0-4 zero-/data/local/tmp + M4-P0-5 Gate L)
# 纯 POSIX / Toybox 启动计数与连续 2 次未完成启动写 DJBC 自动回滚守护
# 保留 /data/unencrypted/kernel-lkg 合法写路径，零触碰 /data/local/tmp，
# 全部外部命令直调 /system/bin/toybox（Gate L 零裸软链）。

set -eu

TB="${DIJUN_TOYBOX_BIN:-/system/bin/toybox}"
_tb() {
    if [ -x "$TB" ]; then
        "$TB" "$@"
    else
        "$@"
    fi
}

LKG_DIR="${DIJUN_LKG_DIR:-/data/unencrypted/kernel-lkg}"
MISC_DEV="${DIJUN_MISC_DEV:-/dev/block/by-name/misc}"
SYSFS_GUARD="${DIJUN_SYSFS_GUARD:-/sys/kernel/dijun_opt4_guard}"
ROLLBACK_SOTA="$LKG_DIR/rb.sota"
ATTEMPT_FILE="$LKG_DIR/boot_attempts"
ROLLBACK_ARMED="$LKG_DIR/lvgl_rollback_10s.armed"
TEST_DIR="${DIJUN_TEST_DIR:-}"

ACTION="early-boot"
DRY_RUN="${FORCE_DRY_RUN:-0}"

while [ $# -gt 0 ]; do
    case "$1" in
        --early-boot) ACTION="early-boot"; shift ;;
        --mark-good) ACTION="mark-good"; shift ;;
        --self-test) ACTION="self-test"; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --lkg-dir)
            LKG_DIR="$2"
            ROLLBACK_SOTA="$LKG_DIR/rb.sota"
            ATTEMPT_FILE="$LKG_DIR/boot_attempts"
            ROLLBACK_ARMED="$LKG_DIR/lvgl_rollback_10s.armed"
            shift 2
            ;;
        --misc-dev) MISC_DEV="$2"; shift 2 ;;
        --test-dir) TEST_DIR="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

# 纯 POSIX 算术构造 64 字节 Little-Endian DJBC v1 控制块并计算 IEEE 802.3 CRC32
# 布局对齐 dijun_boot_ctrl.h:
#   [0..4)   "DJBC" (0x44 0x4A 0x42 0x43)
#   [4..6)   version = 1
#   [6..8)   flags = 3 (ONESHOT | SAFE_BRI25)
#   [8..12)  target_mode (1=RECOVERY, 3=AUTO_OTA)
#   [12..16) "_b\0\0"
#   [16..20) nonce
#   [20..60) ota_pkg_path (<=39 ASCII bytes, NUL-padded)
#   [60..64) CRC32 over [0..60)
write_djbc_oneshot_to_file() {
    _out_bin="$1"
    _mode="$2"
    _nonce="$3"
    _pkg="$4"

    _bytes="68 74 66 67 1 0 3 0"
    _b0=$((_mode & 255))
    _b1=$(((_mode >> 8) & 255))
    _b2=$(((_mode >> 16) & 255))
    _b3=$(((_mode >> 24) & 255))
    _bytes="$_bytes $_b0 $_b1 $_b2 $_b3 95 98 0 0"

    _n0=$((_nonce & 255))
    _n1=$(((_nonce >> 8) & 255))
    _n2=$(((_nonce >> 16) & 255))
    _n3=$(((_nonce >> 24) & 255))
    _bytes="$_bytes $_n0 $_n1 $_n2 $_n3"

    _rem="$_pkg"
    _idx=0
    while [ "$_idx" -lt 40 ]; do
        if [ -n "$_rem" ] && [ "$_idx" -lt 39 ]; then
            _rest="${_rem#?}"
            _ch="${_rem%"$_rest"}"
            _rem="$_rest"
            _ord=$(_tb printf '%d' "'$_ch")
        else
            _ord=0
        fi
        _bytes="$_bytes $_ord"
        _idx=$((_idx + 1))
    done

    # Split 16-bit unsigned CRC32 (IEEE 802.3 poly 0xEDB88320 => hi=60856, lo=33568)
    # Immune to 32-bit signed int32_t arithmetic right-shift in mksh R59!
    _hi=65535
    _lo=65535
    for _bv in $_bytes; do
        _lo=$((_lo ^ _bv))
        _bit=0
        while [ "$_bit" -lt 8 ]; do
            _lsb=$((_lo & 1))
            _carry=$((_hi & 1))
            _lo=$(( (_lo >> 1) | (_carry << 15) ))
            _hi=$(( _hi >> 1 ))
            if [ "$_lsb" -ne 0 ]; then
                _hi=$((_hi ^ 60856))
                _lo=$((_lo ^ 33568))
            fi
            _bit=$((_bit + 1))
        done
    done
    _hi=$((_hi ^ 65535))
    _lo=$((_lo ^ 65535))

    _c0=$((_lo & 255))
    _c1=$(((_lo >> 8) & 255))
    _c2=$((_hi & 255))
    _c3=$(((_hi >> 8) & 255))
    _all_bytes="$_bytes $_c0 $_c1 $_c2 $_c3"

    : > "$_out_bin"
    _fmt=""
    for _bv in $_all_bytes; do
        _oct=$(_tb printf '%03o' "$_bv")
        _fmt="${_fmt}\\${_oct}"
    done
    # shellcheck disable=SC2059
    _tb printf "$_fmt" > "$_out_bin"
}

safe_write_misc_0x1000() {
    _djbc_bin="$1"
    if [ "$DRY_RUN" = "1" ]; then
        echo "DRY_RUN: would write 64B DJBC block to $MISC_DEV at offset 4096"
        return 0
    fi
    [ -e "$MISC_DEV" ] || { echo "WARN: misc device missing: $MISC_DEV" >&2; return 1; }
    # 校验 misc+0x1000 现存魔数：仅允许全零或已有 DJBC，绝不覆盖未知厂商字节，绝不触碰 0x0000 BCB 与 0x0800 BCAB
    _tmp_cur="$LKG_DIR/.misc_peek_4b"
    _tmp_z4="$LKG_DIR/.misc_zero_4b"
    _tmp_d4="$LKG_DIR/.misc_djbc_4b"
    _tb dd if="$MISC_DEV" of="$_tmp_cur" bs=1 skip=4096 count=4 2>/dev/null || return 1
    if [ -s "$_tmp_cur" ]; then
        _tb printf '\000\000\000\000' > "$_tmp_z4"
        _tb printf 'DJBC' > "$_tmp_d4"
        if ! _tb cmp -s "$_tmp_cur" "$_tmp_z4" && ! _tb cmp -s "$_tmp_cur" "$_tmp_d4"; then
            _tb rm -f "$_tmp_cur" "$_tmp_z4" "$_tmp_d4"
            echo "BLOCKED: misc+0x1000 holds non-zero non-DJBC data" >&2
            return 2
        fi
        _tb rm -f "$_tmp_z4" "$_tmp_d4"
    fi
    _tb rm -f "$_tmp_cur"
    _tb dd if="$_djbc_bin" of="$MISC_DEV" bs=1 seek=4096 count=64 conv=notrunc 2>/dev/null
    _tb sync
}

read_attempt_count() {
    if [ ! -f "$ATTEMPT_FILE" ]; then
        echo 0
        return
    fi
    _val=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            ''|*[!0-9]*) ;;
            *) _val="$_line" ;;
        esac
        break
    done < "$ATTEMPT_FILE"
    echo "$_val"
}

if [ "$ACTION" = "self-test" ]; then
    _tbase="${TEST_DIR:-${TMPDIR:-}}"
    if [ -z "$_tbase" ]; then
        echo "ERROR: --self-test requires --test-dir <dir> or DIJUN_TEST_DIR/TMPDIR (zero /data/local/tmp fallback)" >&2
        exit 2
    fi
    _tb mkdir -p "$_tbase"
    _tdir=$(_tb mktemp -d "${_tbase}/ak3_guard_test.XXXXXX")
    _tmisc="$_tdir/misc.img"
    _tb dd if=/dev/zero of="$_tmisc" bs=1024 count=8 2>/dev/null
    # 预置 BCAB 哨兵在 0x0800，验证写入 0x1000 绝不破坏 0x0800
    _tb printf 'BCAB' | _tb dd of="$_tmisc" bs=1 seek=2048 count=4 conv=notrunc 2>/dev/null

    _sh_exec="${DIJUN_SH_BIN:-/system/bin/sh}"
    if [ ! -x "$_sh_exec" ]; then
        _sh_exec="/bin/sh"
    fi
    "$_sh_exec" "$0" --lkg-dir "$_tdir/lkg" --misc-dev "$_tmisc" --early-boot >/dev/null
    IFS= read -r _att1 < "$_tdir/lkg/boot_attempts"
    [ "$_att1" = "1" ] || { echo "FAIL: attempt 1 (got $_att1)"; exit 1; }
    "$_sh_exec" "$0" --lkg-dir "$_tdir/lkg" --misc-dev "$_tmisc" --early-boot >/dev/null
    [ -f "$_tdir/lkg/lvgl_rollback_10s.armed" ] || { echo "FAIL: rollback not armed on attempt 2"; exit 1; }

    # 验证 0x0800 BCAB 完好、0x1000 写入了 DJBC 且尾 4B IEEE 802.3 CRC32 精确等于 0xc5f92c7e (LE: 7e 2c f9 c5)
    _bcab=$(_tb dd if="$_tmisc" bs=1 skip=2048 count=4 2>/dev/null)
    _djbc=$(_tb dd if="$_tmisc" bs=1 skip=4096 count=4 2>/dev/null)
    [ "$_bcab" = "BCAB" ] || { echo "FAIL: BCAB corrupted"; exit 1; }
    [ "$_djbc" = "DJBC" ] || { echo "FAIL: DJBC magic missing at 0x1000"; exit 1; }
    _tb dd if="$_tmisc" of="$_tdir/crc_got" bs=1 skip=4156 count=4 2>/dev/null
    _tb printf '\176\054\371\305' > "$_tdir/crc_exp"
    if ! _tb cmp -s "$_tdir/crc_got" "$_tdir/crc_exp"; then
        echo "FAIL: DJBC CRC32 mismatch (32-bit signed shift corruption)"
        exit 1
    fi
    _tb rm -f "$_tdir/crc_got" "$_tdir/crc_exp"

    "$_sh_exec" "$0" --lkg-dir "$_tdir/lkg" --misc-dev "$_tmisc" --mark-good >/dev/null
    IFS= read -r _att0 < "$_tdir/lkg/boot_attempts"
    [ "$_att0" = "0" ] || { echo "FAIL: mark-good did not reset counter (got $_att0)"; exit 1; }

    _tb rm -f "$_tdir/lkg/boot_attempts" "$_tdir/lkg/lvgl_rollback_10s.armed" "$_tdir/lkg/.djbc_oneshot.bin" "$_tmisc"
    _tb rmdir "$_tdir/lkg" "$_tdir"
    echo "AK3_BOOT_GUARD_SELFTEST_PASS"
    exit 0
fi

_tb mkdir -p "$LKG_DIR"

if [ "$ACTION" = "mark-good" ]; then
    echo '0' > "$ATTEMPT_FILE"
    _tb rm -f "$ROLLBACK_ARMED"
    if [ "$DRY_RUN" = "0" ] && [ -f "$SYSFS_GUARD/boot_completed" ] && [ -w "$SYSFS_GUARD/boot_completed" ]; then
        echo '1' > "$SYSFS_GUARD/boot_completed"
    fi
    _tb sync
    echo "BOOT_GUARD_MARKED_GOOD attempts=0"
    exit 0
fi

# early-boot 分支：递增计数，若连续 >= 2 次未完成启动则写 DJBC 拉起 LVGL Recovery 10s 免电脑回滚
CUR=$(read_attempt_count)
NEXT=$((CUR + 1))
echo "$NEXT" > "$ATTEMPT_FILE"
_tb sync

if [ "$NEXT" -ge 2 ]; then
    DJBC_TMP="$LKG_DIR/.djbc_oneshot.bin"
    if [ -f "$ROLLBACK_SOTA" ]; then
        write_djbc_oneshot_to_file "$DJBC_TMP" 3 "$NEXT" "$ROLLBACK_SOTA"
    else
        write_djbc_oneshot_to_file "$DJBC_TMP" 1 "$NEXT" ""
    fi
    safe_write_misc_0x1000 "$DJBC_TMP"
    _tb printf 'armed_countdown_sec=10\nlkg_image=%s/boot_b_lkg.img\nattempts=%s\n' "$LKG_DIR" "$NEXT" > "$ROLLBACK_ARMED"
    _tb sync
    echo "BOOT_GUARD_TRIGGER_LVGL_RECOVERY_10S_ROLLBACK attempts=$NEXT"
    exit 0
fi

echo "BOOT_GUARD_ATTEMPT_RECORDED attempts=$NEXT"
