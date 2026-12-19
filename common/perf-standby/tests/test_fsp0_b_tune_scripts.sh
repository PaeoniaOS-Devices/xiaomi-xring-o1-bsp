#!/bin/sh
# SPDX-License-Identifier: MIT
# Comprehensive POSIX / Toybox compatibility & mock-sysfs test suite for FS P0-4 scripts:
#   - dijun_opt4_v331_tune_ae.sh (port + kernel repo sync check)
#   - dijun_opt4_runtime_tune.sh
# Usage: sh test_fsp0_b_tune_scripts.sh <scratch_dir> [kdt_tune_ae_path]

set -eu

if [ $# -lt 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <scratch_dir> [kdt_tune_ae_path]" >&2
    exit 2
fi

mkdir -p "$1"
SCRATCH=$(cd "$1" && pwd)
KDT_AE="${2:-}"
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
AE_SH="${SCRIPT_DIR}/../scripts/dijun_opt4_v331_tune_ae.sh"
RT_SH="${SCRIPT_DIR}/../scripts/dijun_opt4_runtime_tune.sh"
KMOD_CFG="${SCRIPT_DIR}/../configs/00c/init.dijun.kmod.cfg"

[ -f "$AE_SH" ] || { echo "FAIL: missing $AE_SH" >&2; exit 1; }
[ -f "$RT_SH" ] || { echo "FAIL: missing $RT_SH" >&2; exit 1; }

PASS_CNT=0
SH_BIN="${FSP0B_SH_BIN:-sh}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    PASS_CNT=$((PASS_CNT + 1))
    echo "PASS [$PASS_CNT]: $*"
}

read_val() {
    _rv=""
    IFS= read -r _rv < "$1" || true
    printf '%s' "$_rv"
}

count_substr() {
    _cs_hay="$1"
    _cs_needle="$2"
    _cs_cnt=0
    while IFS= read -r _cs_ln; do
        case "$_cs_ln" in
            *"$_cs_needle"*) _cs_cnt=$((_cs_cnt + 1)) ;;
        esac
    done <<EOF
$_cs_hay
EOF
    printf '%s' "$_cs_cnt"
}

run_shell() {
    if [ "$SH_BIN" = "bash-posix" ]; then
        bash --posix "$@"
    else
        "$SH_BIN" "$@"
    fi
}

make_ae_mock() {
    _r="$1"
    _disk="$2"
    _other="$3"
    _part="$4"
    _link_rel="$5"
    _link_tgt="$6"
    mkdir -p "$_r/dev/block/by-name" \
             "$_r/dev/block/bootdevice/by-name" \
             "$_r/dev/block/platform/soc/e1a40000.dwc_ufs/by-name" \
             "$_r/sys/class/block" \
             "$_r/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}" \
             "$_r/sys/block/${_disk}/queue/iosched" \
             "$_r/sys/block/${_other}/queue/iosched" \
             "$_r/sys/block/dm-0/queue" \
             "$_r/sys/block/dm-1/queue" \
             "$_r/sys/block/zram0/queue" \
             "$_r/sys/block/sdc/sdc86/queue" \
             "$_r/sys/block/sdd/sdd86/queue" \
             "$_r/sys/class/block/sdc86/queue" \
             "$_r/sys/class/block/sdd86/queue" \
             "$_r/sys/fs/f2fs/${_part}" \
             "$_r/dev/cpuset/system-background" \
             "$_r/proc/sys/vm" \
             "$_r/proc/sys/net/core" \
             "$_r/proc/sys/net/ipv4" \
             "$_r/proc/401" \
             "$_r/proc/402"
    : > "$_r/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}/partition"
    rm -f "$_r/sys/class/block/${_part}/queue/read_ahead_kb" 2>/dev/null || true
    rmdir "$_r/sys/class/block/${_part}/queue" "$_r/sys/class/block/${_part}" 2>/dev/null || true
    ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/${_disk}/${_part}" "$_r/sys/class/block/${_part}"
    if [ -n "$_link_rel" ]; then
        ln -sf "$_link_tgt" "${_r}${_link_rel}"
    fi
    printf 'mq-deadline kyber [none]\n' > "$_r/sys/block/${_disk}/queue/scheduler"
    printf '2000000\n' > "$_r/sys/block/${_disk}/queue/iosched/read_lat_nsec"
    printf '10000000\n' > "$_r/sys/block/${_disk}/queue/iosched/write_lat_nsec"
    printf 'mq-deadline kyber [none]\n' > "$_r/sys/block/${_other}/queue/scheduler"
    printf '2000000\n' > "$_r/sys/block/${_other}/queue/iosched/read_lat_nsec"
    printf '10000000\n' > "$_r/sys/block/${_other}/queue/iosched/write_lat_nsec"
    printf '2048\n' > "$_r/sys/block/${_disk}/queue/read_ahead_kb"
    printf '555\n' > "$_r/sys/block/${_other}/queue/read_ahead_kb"
    printf '2048\n' > "$_r/sys/block/dm-0/queue/read_ahead_kb"
    printf '2048\n' > "$_r/sys/block/dm-1/queue/read_ahead_kb"
    printf '128\n' > "$_r/sys/block/zram0/queue/read_ahead_kb"
    printf '999\n' > "$_r/sys/block/sdc/sdc86/queue/read_ahead_kb"
    printf '999\n' > "$_r/sys/block/sdd/sdd86/queue/read_ahead_kb"
    printf '0\n' > "$_r/sys/block/zram0/disksize"
    : > "$_r/sys/block/zram0/recomp_algorithm"
    : > "$_r/sys/block/zram0/algorithm_params"
    : > "$_r/dev/cpuset/system-background/tasks"
    printf '1\n' > "$_r/sys/fs/f2fs/${_part}/gc_urgent"
    printf '/dev/block/%s /data f2fs rw,noatime,discard_unit=segment 0 0\n' "$_part" > "$_r/proc/mounts"
    printf 'erofs_worker/0\n' > "$_r/proc/401/comm"
    printf '401 (erofs_worker/0) S 2 0 0 0 -1 69206016 0 0 0 0\n' > "$_r/proc/401/stat"
    printf 'erofs_worker/u16:1\n' > "$_r/proc/402/comm"
    printf '402 (erofs_worker/u16:1) S 2 0 0 0 -1 2097152 0 0 0 0\n' > "$_r/proc/402/stat"
}

# T1: POSIX syntax check + Toybox static hygiene scan
run_shell -n "$AE_SH" || fail "syntax failed: $AE_SH"
run_shell -n "$RT_SH" || fail "syntax failed: $RT_SH"
for _f in "$AE_SH" "$RT_SH"; do
    if grep -nE '\blocal\b|\[\[|\bawk\b|\bsed\b|\bperl\b|\\\||sdc86/queue|sdd86/queue|\btaskset\b|\brenice\b|10#' "$_f" | grep -vE '^[0-9]+:[[:space:]]*#' >/dev/null 2>&1; then
        fail "forbidden bashism or legacy command in $_f"
    fi
done
if grep -qE '/sys/block/sdc|/sys/block/dm-[0-9]/queue/read_ahead_kb' "$KMOD_CFG"; then
    fail "legacy hardcoded read_ahead_kb write in $KMOD_CFG"
fi
if [ -n "$KDT_AE" ]; then
    cmp "$AE_SH" "$KDT_AE" || fail "port vs kernel repo tune_ae mismatch"
fi
pass "POSIX syntax, Toybox hygiene, kmod cfg clean, and kernel repo sync"

# T2: Built-in --self-test for both scripts
mkdir -p "$SCRATCH/t2_ae" "$SCRATCH/t2_rt"
O_AE=$(run_shell "$AE_SH" --self-test "$SCRATCH/t2_ae")
case "$O_AE" in
    *"OPT4_V331_TUNE_AE_SELFTEST_PASS"*"pcpu_erofs_skip=1"*) ;;
    *) fail "AE self-test bad output: $O_AE" ;;
esac
O_RT=$(run_shell "$RT_SH" --self-test "$SCRATCH/t2_rt")
case "$O_RT" in
    *"OPT4_RUNTIME_TUNE_SELFTEST_PASS"*) ;;
    *) fail "RT self-test bad output: $O_RT" ;;
esac
pass "Built-in --self-test PASS for tune_ae and runtime_tune"

# T3: Reject empty or root --self-test target
for _bad in "" "/" "///"; do
    if run_shell "$AE_SH" --self-test "$_bad" >/dev/null 2>&1; then
        fail "AE accepted unsafe --self-test '$_bad'"
    fi
    if run_shell "$RT_SH" --self-test "$_bad" >/dev/null 2>&1; then
        fail "RT accepted unsafe --self-test '$_bad'"
    fi
done
pass "Reject unsafe --self-test targets ('', '/', '///')"

# T4: Normal sdc86 -> sdc mapping, sdd untouched, invalid partition queues untouched, erofs_worker skipped
T4="$SCRATCH/t4_sdc"
make_ae_mock "$T4" "sdc" "sdd" "sdc86" "/dev/block/by-name/userdata" "/dev/block/sdc86"
O4=$(run_shell "$AE_SH" --apply --sys-root "$T4" --apply-boot)
[ "$(read_val "$T4/sys/block/sdc/queue/read_ahead_kb")" = "256" ] || fail "T4 sdc ra != 256"
[ "$(read_val "$T4/sys/block/sdd/queue/read_ahead_kb")" = "555" ] || fail "T4 sdd modified"
[ "$(read_val "$T4/sys/block/dm-0/queue/read_ahead_kb")" = "128" ] || fail "T4 dm-0 != 128"
[ "$(read_val "$T4/sys/block/zram0/queue/read_ahead_kb")" = "0" ] || fail "T4 zram0 != 0"
[ "$(read_val "$T4/sys/block/sdc/sdc86/queue/read_ahead_kb")" = "999" ] || fail "T4 sdc86 partition queue modified"
[ "$(read_val "$T4/sys/block/sdd/sdd86/queue/read_ahead_kb")" = "999" ] || fail "T4 sdd86 partition queue modified"
[ -z "$(read_val "$T4/dev/cpuset/system-background/tasks")" ] || fail "T4 cpuset tasks touched"
[ "$(count_substr "$O4" "WRITE_OK ${T4}/sys/block/sdc/queue/read_ahead_kb <= 256")" -eq 1 ] || fail "T4 sdc write count != 1"
case "$O4" in
    *"AE_EROFS_AFFINITY_SKIPPED reason=config_erofs_fs_pcpu_kthread_y"*) ;;
    *) fail "T4 missing PCPU skip marker" ;;
esac
pass "Normal sdc86 -> sdc single write, partition queues untouched, PCPU erofs skip"

# T5: Idempotent second run emits SKIP_UNCHANGED (zero redundant read_ahead_kb writes)
O5=$(run_shell "$AE_SH" --apply --sys-root "$T4" --apply-boot)
[ "$(count_substr "$O5" "WRITE_OK ${T4}/sys/block/sdc/queue/read_ahead_kb")" -eq 0 ] || fail "T5 duplicate sdc write"
[ "$(count_substr "$O5" "SKIP_UNCHANGED ${T4}/sys/block/sdc/queue/read_ahead_kb == 256")" -eq 1 ] || fail "T5 missing SKIP_UNCHANGED"
[ "$(count_substr "$O5" "SKIP_UNCHANGED ${T4}/sys/block/dm-0/queue/read_ahead_kb == 128")" -eq 1 ] || fail "T5 missing dm-0 SKIP_UNCHANGED"
pass "Idempotent second run skips unchanged read_ahead_kb writes"

# T6: Reversed LUN order sdd86 -> sdd (sdc untouched)
T6="$SCRATCH/t6_sdd"
make_ae_mock "$T6" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
O6=$(run_shell "$AE_SH" --apply --sys-root "${T6}///" --apply-boot)
[ "$(read_val "$T6/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T6 sdd != 256"
[ "$(read_val "$T6/sys/block/sdc/queue/read_ahead_kb")" = "555" ] || fail "T6 sdc modified"
[ "$(read_val "$T6/sys/block/sdd/queue/scheduler")" = "kyber" ] || fail "T6 sdd sched != kyber"
case "$O6" in
    *"AE_IO_RA_SUMMARY userdata_disk=sdd userdata_ra=256"*) ;;
    *) fail "T6 summary mismatch: $O6" ;;
esac
pass "Reversed LUN sdd86 -> sdd with trailing-slash --sys-root normalization"

# T7: Dangling primary link falls back to bootdevice/by-name/userdata
T7="$SCRATCH/t7_fb_bootdev"
make_ae_mock "$T7" "sdd" "sdc" "sdd86" "/dev/block/bootdevice/by-name/userdata" "/dev/sdd86"
ln -sf "/dev/block/nonexistent99" "$T7/dev/block/by-name/userdata"
run_shell "$AE_SH" --apply --sys-root "$T7" --apply-boot >/dev/null
[ "$(read_val "$T7/sys/block/sdd/queue/read_ahead_kb")" = "256" ] || fail "T7 fallback bootdevice failed"
[ "$(read_val "$T7/sys/block/sdc/queue/read_ahead_kb")" = "555" ] || fail "T7 sdc touched"
pass "Dangling primary link falls back to bootdevice/by-name/userdata (/dev/sdd86 form)"

# T8: Fallback to platform/soc/e1a40000.dwc_ufs/by-name/userdata with multi-hop relative->absolute symlink
T8="$SCRATCH/t8_fb_plat"
make_ae_mock "$T8" "sde" "sdc" "sde86" "" ""
ln -sf "hop1" "$T8/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata"
ln -sf "hop2" "$T8/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/hop1"
ln -sf "/dev/block/sde86" "$T8/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/hop2"
run_shell "$AE_SH" --apply --sys-root "$T8" --apply-boot >/dev/null
[ "$(read_val "$T8/sys/block/sde/queue/read_ahead_kb")" = "256" ] || fail "T8 platform/soc multi-hop failed"
[ "$(read_val "$T8/sys/block/sdc/queue/read_ahead_kb")" = "555" ] || fail "T8 sdc touched"
pass "3rd-tier platform/soc fallback with relative->absolute multi-hop symlink"

# T9: Symlink loop rejected safely (under --sys-root)
T9="$SCRATCH/t9_loop"
make_ae_mock "$T9" "sdc" "sdd" "sdc86" "" ""
ln -sf "loop_b" "$T9/dev/block/by-name/userdata"
ln -sf "loop_a" "$T9/dev/block/by-name/loop_b"
ln -sf "loop_b" "$T9/dev/block/by-name/loop_a"
O9=$(run_shell "$AE_SH" --apply --sys-root "$T9" --apply-boot)
[ "$(read_val "$T9/sys/block/sdc/queue/read_ahead_kb")" = "2048" ] || fail "T9 loop should skip sdc"
[ "$(read_val "$T9/sys/block/sdd/queue/read_ahead_kb")" = "555" ] || fail "T9 loop should skip sdd"
case "$O9" in
    *"userdata_disk=none userdata_ra=skipped"*) ;;
    *) fail "T9 unexpected summary" ;;
esac
pass "Symlink loop intercepted without hang or wrong-disk write"

# T10: --sys-root escape via by-name relative/absolute '..', sysfs class symlink, and write symlink
T10="$SCRATCH/t10_escape"
OUTSIDE="$SCRATCH/t10_outside_secret"
printf 'UNTOUCHED\n' > "$OUTSIDE"
make_ae_mock "$T10" "sdc" "sdd" "sdc86" "" ""
ln -sf "../../../../../../../../dev/block/sdc86" "$T10/dev/block/by-name/userdata"
ln -sf "/../../../../../dev/block/sdc86" "$T10/dev/block/bootdevice/by-name/userdata"
O10=$(run_shell "$AE_SH" --apply --sys-root "$T10" --apply-boot)
[ "$(read_val "$T10/sys/block/sdc/queue/read_ahead_kb")" = "2048" ] || fail "T10 by-name escape not blocked"

# Now link sys/class/block/sdc86 outside root and remove /sys/block/sdc/sdc86
rm -f "$T10/sys/class/block/sdc86" "$T10/sys/block/sdc/sdc86/queue/read_ahead_kb"
rmdir "$T10/sys/block/sdc/sdc86/queue" "$T10/sys/block/sdc/sdc86"
mkdir -p "$SCRATCH/t10_ext_sys/sdc/sdc86"
: > "$SCRATCH/t10_ext_sys/sdc/sdc86/partition"
ln -sf "$SCRATCH/t10_ext_sys/sdc/sdc86" "$T10/sys/class/block/sdc86"
# Also replace read_ahead_kb with symlink to OUTSIDE file
ln -sf "$OUTSIDE" "$T10/sys/block/dm-0/queue/read_ahead_kb"
ln -sf "/dev/block/sdc86" "$T10/dev/block/by-name/userdata"
O10B=$(run_shell "$AE_SH" --apply --sys-root "$T10" --apply-boot)
case "$O10B" in
    *"userdata_disk=none userdata_ra=skipped"*) ;;
    *) fail "T10 escaped sys/class/block/sdc86 fell through to disk: $O10B" ;;
esac
[ "$(read_val "$T10/sys/block/sdc/queue/read_ahead_kb")" = "2048" ] || fail "T10 escaped sys/class/block/sdc86 modified sdc!"
ln -sf "$OUTSIDE" "$T10/sys/block/sdc/queue/read_ahead_kb"
run_shell "$AE_SH" --apply --sys-root "$T10" --apply-boot >/dev/null 2>&1
[ "$(read_val "$OUTSIDE")" = "UNTOUCHED" ] || fail "T10 write escaped --sys-root!"
pass "--sys-root symlink escape blocked for both resolution and writes"

# T11: Read-only sysfs nodes produce zero stderr leakage
T11="$SCRATCH/t11_ro"
make_ae_mock "$T11" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
chmod 0444 "$T11/sys/block/sdd/queue/read_ahead_kb" "$T11/sys/block/dm-0/queue/read_ahead_kb" "$T11/sys/block/sdd/queue/scheduler"
ERR11=$(run_shell "$AE_SH" --apply --sys-root "$T11" --apply-boot 2>&1 >/dev/null)
chmod 0644 "$T11/sys/block/sdd/queue/read_ahead_kb" "$T11/sys/block/dm-0/queue/read_ahead_kb" "$T11/sys/block/sdd/queue/scheduler"
[ -z "$ERR11" ] || fail "T11 leaked stderr on ro sysfs: $ERR11"
[ "$(read_val "$T11/sys/block/sdd/queue/read_ahead_kb")" = "2048" ] || fail "T11 ro file altered"
pass "Read-only sysfs nodes fail-safe with zero stderr leakage"

# T12: userdata on dm-0 deduplication (single write 256, never 128 then 256)
T12="$SCRATCH/t12_dm_ud"
make_ae_mock "$T12" "sdc" "sdd" "sdc86" "/dev/block/by-name/userdata" "/dev/block/dm-0"
O12=$(run_shell "$AE_SH" --apply --sys-root "$T12" --apply-boot)
[ "$(read_val "$T12/sys/block/dm-0/queue/read_ahead_kb")" = "256" ] || fail "T12 dm-0 != 256"
[ "$(read_val "$T12/sys/block/dm-1/queue/read_ahead_kb")" = "128" ] || fail "T12 dm-1 != 128"
[ "$(count_substr "$O12" "WRITE_OK ${T12}/sys/block/dm-0/queue/read_ahead_kb")" -eq 1 ] || fail "T12 dm-0 written more than once"
pass "dm-0 userdata single-write deduplication (256, dm-1=128)"

# T13: --dry-run with missing /sys/block does not hardcode sdc
T13="$SCRATCH/t13_empty_dry"
mkdir -p "$T13"
O13=$(run_shell "$AE_SH" --dry-run --sys-root "$T13" --apply-boot)
case "$O13" in
    *"/sys/block/sdc/"*) fail "T13 dry-run hardcoded sdc: $O13" ;;
    *"userdata_disk=none"*) ;;
    *) fail "T13 dry-run missing userdata_disk=none" ;;
esac
pass "--dry-run with missing /sys/block avoids hardcoded sdc"

# T14: Triple-gate malformed smart_chg inputs + leading-zero decimal 0017 (octal trap)
T14="$SCRATCH/t14_tg"
make_ae_mock "$T14" "sdc" "sdd" "sdc86" "/dev/block/by-name/userdata" "/dev/block/sdc86"
mkdir -p "$T14/sys/class/drm/card0-DSI-1" "$T14/sys/class/leds/lcd-backlight" \
         "$T14/sys/devices/platform/smart_charge" "$T14/sys/class/power_supply/battery"
printf 'disabled\n' > "$T14/sys/class/drm/card0-DSI-1/enabled"
printf '0\n' > "$T14/sys/class/leds/lcd-backlight/brightness"
printf '280\n' > "$T14/sys/class/power_supply/battery/temp"
for _badsc in "foo1" "0x" "0xZZ" "16" "0x00500010"; do
    printf '%s\n' "$_badsc" > "$T14/sys/devices/platform/smart_charge/smart_chg"
    printf '2\n' > "$T14/sys/fs/f2fs/sdc86/gc_urgent"
    run_shell "$AE_SH" --apply --sys-root "$T14" --force-maint --idle-maint >/dev/null
    [ "$(read_val "$T14/sys/fs/f2fs/sdc86/gc_urgent")" = "0" ] || fail "T14 bad smart_chg '$_badsc' unlocked GC"
done
printf '0017\n' > "$T14/sys/devices/platform/smart_charge/smart_chg"
printf '0\n' > "$T14/sys/fs/f2fs/sdc86/gc_urgent"
run_shell "$AE_SH" --apply --sys-root "$T14" --force-maint --idle-maint >/dev/null
[ "$(read_val "$T14/sys/fs/f2fs/sdc86/gc_urgent")" = "2" ] || fail "T14 decimal 0017 (0x11) failed"
pass "Triple-gate resists malformed smart_chg and leading-zero decimal octal trap"

# T15: runtime_tune.sh reversed sdd status, read-only silence, and write escape block
T15="$SCRATCH/t15_rt"
RT_OUT="$SCRATCH/t15_outside"
printf 'SAFE\n' > "$RT_OUT"
mkdir -p "$T15/dev/block/by-name" "$T15/sys/class/block" \
         "$T15/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" \
         "$T15/sys/block/sdd/queue" "$T15/sys/block/sde/queue" \
         "$T15/sys/kernel"
: > "$T15/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86/partition"
ln -sf "/sys/devices/soc/e1a40000.dwc_ufs/block/sdd/sdd86" "$T15/sys/class/block/sdd86"
ln -sf "/dev/block/sdd86" "$T15/dev/block/by-name/userdata"
printf 'mq-deadline kyber [none]\n' > "$T15/sys/block/sdd/queue/scheduler"
printf 'mq-deadline kyber [none]\n' > "$T15/sys/block/sde/queue/scheduler"
chmod 0444 "$T15/sys/block/sde/queue/scheduler"
ln -sf "$RT_OUT" "$T15/sys/kernel/rcu_expedited"
ERR15=$(run_shell "$RT_SH" --apply --sys-root="$T15///" --apply-all 2>&1 >/dev/null)
chmod 0644 "$T15/sys/block/sde/queue/scheduler"
[ -z "$ERR15" ] || fail "T15 runtime_tune leaked stderr: $ERR15"
[ "$(read_val "$RT_OUT")" = "SAFE" ] || fail "T15 runtime_tune write escaped --sys-root!"
[ "$(read_val "$T15/sys/block/sdd/queue/scheduler")" = "kyber" ] || fail "T15 sdd sched != kyber"
ST15=$(run_shell "$RT_SH" --sys-root="$T15" --status)
case "$ST15" in
    *"userdata_disk=sdd"*"userdata_scheduler=kyber"*) ;;
    *) fail "T15 status mismatch: $ST15" ;;
esac
pass "runtime_tune.sh reversed sdd status, ro silence, and symlink escape block"

# T16: Production empty AE_SYS_ROOT symlink loop rejection (sourced function test via isolated dir)
T16="$SCRATCH/t16_empty_root_loop"
mkdir -p "$T16"
ln -sf "$T16/b" "$T16/a"
ln -sf "$T16/a" "$T16/b"
if run_shell -c "
set -eu
AE_SYS_ROOT=''
$(sed -n '/^ae_normalize_sys_root()/,/^ae_extract_dev_part()/p' "$AE_SH" | sed '$d')
ae_resolve_dev_link '$T16/a'
" >/dev/null 2>&1; then
    fail "T16 empty AE_SYS_ROOT accepted symlink loop"
fi
pass "Production empty AE_SYS_ROOT rejects symlink loop"

# T17: Spaces in --sys-root + rogue FIFO non-blocking + malformed battery temp ('-', '12-3', '--5') + outside symlink read block
T17="$SCRATCH/t17 with spaces"
make_ae_mock "$T17" "sdd" "sdc" "sdd86" "/dev/block/by-name/userdata" "/dev/block/sdd86"
rm -f "$T17/sys/block/dm-1/queue/read_ahead_kb"
mkfifo "$T17/sys/block/dm-1/queue/read_ahead_kb"
OUT17="$SCRATCH/t17_outside_256"
printf '256\n' > "$OUT17"
rm -f "$T17/sys/block/sdd/queue/read_ahead_kb"
ln -sf "$OUT17" "$T17/sys/block/sdd/queue/read_ahead_kb"
O17=$(run_shell "$AE_SH" --apply --sys-root "$T17" --apply-boot)
case "$O17" in
    *"SKIP_UNCHANGED"*"sdd/queue/read_ahead_kb"*) fail "T17 read escaped --sys-root via symlink" ;;
    *"userdata_disk=sdd userdata_ra=skipped"*) ;;
    *) fail "T17 expected userdata_ra=skipped on escaped symlink: $O17" ;;
esac
mkdir -p "$T17/sys/class/drm/card0-DSI-1" "$T17/sys/class/leds/lcd-backlight" \
         "$T17/sys/devices/platform/smart_charge" "$T17/sys/class/power_supply/battery"
printf 'disabled\n' > "$T17/sys/class/drm/card0-DSI-1/enabled"
printf '0\n' > "$T17/sys/class/leds/lcd-backlight/brightness"
printf '0x00500011\n' > "$T17/sys/devices/platform/smart_charge/smart_chg"
for _badt in "-" "12-3" "--5" "abc"; do
    printf '%s\n' "$_badt" > "$T17/sys/class/power_supply/battery/temp"
    printf '2\n' > "$T17/sys/fs/f2fs/sdd86/gc_urgent"
    run_shell "$AE_SH" --apply --sys-root "$T17" --force-maint --idle-maint >/dev/null
    [ "$(read_val "$T17/sys/fs/f2fs/sdd86/gc_urgent")" = "0" ] || fail "T17 bad temp '$_badt' did not block GC"
    run_shell "$RT_SH" --apply --sys-root "$T17" --apply-all >/dev/null
done
pass "Spaces in --sys-root, rogue FIFO non-block, read-escape block, and malformed temp guards"

# T18: Adversarial FIFO non-blocking across ae_read_line, /proc/mounts, status, stamp, and runtime_tune --status
T18="$SCRATCH/t18_fifo_all"
mkdir -p "$T18/sys/class/drm/card0-DSI-1" "$T18/sys/class/power_supply/battery" \
         "$T18/sys/devices/platform/smart_charge" "$T18/sys/kernel" \
         "$T18/proc" "$T18/data/vendor/dijun"
printf 'disabled\n' > "$T18/sys/class/drm/card0-DSI-1/enabled"
printf '0x00500011\n' > "$T18/sys/devices/platform/smart_charge/smart_chg"
mkfifo "$T18/sys/class/power_supply/battery/temp"
mkfifo "$T18/proc/mounts"
mkfifo "$T18/data/vendor/dijun/pd_jeita_guard.status"
mkfifo "$T18/sys/kernel/rcu_expedited"
run_shell "$AE_SH" --apply --sys-root "$T18" --force-maint --idle-maint >/dev/null
run_shell "$AE_SH" --apply --sys-root "$T18" --apply-boot >/dev/null
ST18=$(run_shell "$RT_SH" --sys-root "$T18" --status)
case "$ST18" in
    *"RUNTIME_TUNE_STATUS_DONE"*) ;;
    *) fail "T18 runtime_tune --status did not complete on FIFO" ;;
esac
rm -f "$T18/sys/class/power_supply/battery/temp"
printf '250\n' > "$T18/sys/class/power_supply/battery/temp"
mkfifo "$T18/data/vendor/dijun/v331_f2fs_maint.stamp"
O18_IDLE=$(run_shell "$AE_SH" --apply --sys-root "$T18" --force-maint --idle-maint)
case "$O18_IDLE" in
    *"SKIP_FSTRIM reason=mock_sys_root"*) ;;
    *) fail "T18 expected SKIP_FSTRIM under mock --sys-root: $O18_IDLE" ;;
esac
case "$O18_IDLE" in
    *"FSTRIM_OK"*) fail "T18 falsely printed FSTRIM_OK under mock --sys-root" ;;
esac
pass "FIFO non-blocking on read/mounts/status/stamp and no mock fstrim false OK"

# T19: Stamp symlink write escape, ancestor dir escape, read-only stderr silence, octal '08', and clock rollback
T19="$SCRATCH/t19_stamp"
OUT19="$SCRATCH/t19_victim"
printf 'DO_NOT_TOUCH\n' > "$OUT19"
mkdir -p "$T19/sys/class/drm/card0-DSI-1" "$T19/sys/devices/platform/smart_charge" \
         "$T19/sys/class/power_supply/battery" "$T19/data/vendor/dijun"
printf 'disabled\n' > "$T19/sys/class/drm/card0-DSI-1/enabled"
printf '0x00500011\n' > "$T19/sys/devices/platform/smart_charge/smart_chg"
printf '250\n' > "$T19/sys/class/power_supply/battery/temp"
ln -sf "$OUT19" "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
ERR19A=$(run_shell "$AE_SH" --apply --force-maint --sys-root "$T19" --idle-maint 2>&1 >/dev/null)
[ "$(read_val "$OUT19")" = "DO_NOT_TOUCH" ] || fail "T19 stamp symlink write escaped --sys-root!"
[ -z "$ERR19A" ] || fail "T19A unexpected stderr: $ERR19A"
rm -f "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
printf '08\n' > "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
ERR19B=$(run_shell "$AE_SH" --apply --sys-root "$T19" --idle-maint 2>&1 >/dev/null)
[ -z "$ERR19B" ] || fail "T19B octal '08' stamp caused error: $ERR19B"
printf '9999999999\n' > "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
O19C=$(run_shell "$AE_SH" --apply --sys-root "$T19" --idle-maint)
case "$O19C" in
    *"AE_F2FS_IDLE_MAINT_ACTIVE"*) ;;
    *) fail "T19C future stamp locked out maintenance: $O19C" ;;
esac
chmod 0444 "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
ERR19D=$(run_shell "$AE_SH" --apply --force-maint --sys-root "$T19" --idle-maint 2>&1 >/dev/null)
chmod 0644 "$T19/data/vendor/dijun/v331_f2fs_maint.stamp"
[ -z "$ERR19D" ] || fail "T19D read-only stamp leaked stderr: $ERR19D"
pass "Stamp symlink escape blocked, ro silent, octal '08' & clock rollback safe"

# T20: Symlink read escape blocked across runtime_tune --status, tune_ae scheduler/status, and sys/block/<disk>
T20="$SCRATCH/t20_read_esc"
OUT20_SEC="$SCRATCH/t20_secret"
OUT20_ST="$SCRATCH/t20_status.json"
OUT20_SCHED="$SCRATCH/t20_sched"
OUT20_DISK="$SCRATCH/t20_outside_disk"
printf 'TOP_SECRET\n' > "$OUT20_SEC"
printf '{"bypass_active":1}\n' > "$OUT20_ST"
printf 'kyber\n' > "$OUT20_SCHED"
mkdir -p "$OUT20_DISK/queue" "$OUT20_DISK/sdc86"
printf 'SECRET_SCHED\n' > "$OUT20_DISK/queue/scheduler"
mkdir -p "$T20/sys/kernel" "$T20/sys/block/sdd/queue/iosched" "$T20/dev/block/by-name" \
         "$T20/sys/class/drm/card0-DSI-1" "$T20/sys/class/power_supply/battery" \
         "$T20/data/vendor/dijun"
ln -sf "$OUT20_SEC" "$T20/sys/kernel/rcu_expedited"
ln -sf "$OUT20_DISK" "$T20/sys/block/sdc"
ln -sf "/dev/block/sdc86" "$T20/dev/block/by-name/userdata"
ln -sf "$OUT20_SCHED" "$T20/sys/block/sdd/queue/scheduler"
printf '9999\n' > "$T20/sys/block/sdd/queue/iosched/read_lat_nsec"
printf 'disabled\n' > "$T20/sys/class/drm/card0-DSI-1/enabled"
printf '250\n' > "$T20/sys/class/power_supply/battery/temp"
ln -sf "$OUT20_ST" "$T20/data/vendor/dijun/pd_jeita_guard.status"
ST20=$(run_shell "$RT_SH" --sys-root "$T20" --status)
case "$ST20" in
    *"TOP_SECRET"*|*"SECRET_SCHED"*) fail "T20 runtime_tune --status leaked host data: $ST20" ;;
    *"userdata_disk=none"*) ;;
    *) fail "T20 escaped sys/block/sdc not rejected: $ST20" ;;
esac
run_shell "$AE_SH" --apply --sys-root "$T20" --apply-boot >/dev/null
[ "$(read_val "$T20/sys/block/sdd/queue/iosched/read_lat_nsec")" = "9999" ] || fail "T20 scheduler read escaped --sys-root!"
O20_IDLE=$(run_shell "$AE_SH" --apply --force-maint --sys-root "$T20" --idle-maint)
case "$O20_IDLE" in
    *"IDLE_MAINT_BLOCKED"*) ;;
    *) fail "T20 pd_jeita_guard.status symlink read escape bypassed triple gate: $O20_IDLE" ;;
esac
pass "Read escapes blocked across status, scheduler, triple-gate, and sys/block"

# T21: Directory node zero stderr/unbound-var, dm-0 missing single attempt, notkyber token guard
T21="$SCRATCH/t21_misc"
mkdir -p "$T21/sys/class/power_supply/battery/temp" "$T21/dev/block/by-name" \
         "$T21/sys/block/dm-0/queue" "$T21/sys/block/sdc/queue/iosched"
ln -sf "/dev/block/dm-0" "$T21/dev/block/by-name/userdata"
printf 'mq-deadline notkyber [none]\n' > "$T21/sys/block/sdc/queue/scheduler"
printf '9999\n' > "$T21/sys/block/sdc/queue/iosched/read_lat_nsec"
ERR21=$(run_shell "$AE_SH" --apply --sys-root "$T21" --idle-maint 2>&1 >/dev/null)
[ -z "$ERR21" ] || fail "T21 dir temp leaked stderr/unbound: $ERR21"
O21=$(run_shell "$AE_SH" --apply --sys-root "$T21" --apply-boot)
[ "$(count_substr "$O21" "dm-0/queue/read_ahead_kb")" -eq 1 ] || fail "T21 dm-0 missing emitted duplicate attempts: $O21"
[ "$(read_val "$T21/sys/block/sdc/queue/iosched/read_lat_nsec")" = "9999" ] || fail "T21 substring 'notkyber' matched!"
pass "Dir node clean, dm-0 single attempt, and exact kyber token matching"

# T22: 32-bit mksh safe huge temp/smart_chg (zero stderr), --self-test= & symlink-to-'/' rejection
T22="$SCRATCH/t22_bounds"
mkdir -p "$T22/sys/class/drm/card0-DSI-1" "$T22/sys/devices/platform/smart_charge" \
         "$T22/sys/class/power_supply/battery" "$T22/sys/class/xm_power/charger/charger_thermal"
printf 'disabled\n' > "$T22/sys/class/drm/card0-DSI-1/enabled"
printf '0x99999999999999999999999999999\n' > "$T22/sys/devices/platform/smart_charge/smart_chg"
printf '999999999999999999999999999999999\n' > "$T22/sys/class/power_supply/battery/temp"
printf '500000\n' > "$T22/sys/class/xm_power/charger/charger_thermal/wired_chg_curr"
ERR22A=$(run_shell "$AE_SH" --apply --force-maint --sys-root "$T22" --idle-maint 2>&1 >/dev/null)
[ -z "$ERR22A" ] || fail "T22A huge hex/temp stderr in tune_ae: $ERR22A"
ERR22B=$(run_shell "$RT_SH" --apply --sys-root "$T22" --apply-all 2>&1 >/dev/null)
[ -z "$ERR22B" ] || fail "T22B huge temp stderr in runtime_tune: $ERR22B"
[ "$(read_val "$T22/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")" = "500000" ] || fail "T22B huge temp did not fail-safe skip 500mA cleanup!"
# 64-bit decimal smart_chg (0x0000000100500011 = 4300210193) safe on 32-bit mksh
printf '4300210193\n' > "$T22/sys/devices/platform/smart_charge/smart_chg"
printf '00280\n' > "$T22/sys/class/power_supply/battery/temp"
O22C=$(run_shell "$AE_SH" --apply --force-maint --sys-root "$T22" --idle-maint)
case "$O22C" in
    *"IDLE_MAINT_ACTIVE"*) ;;
    *) fail "T22C 64-bit decimal smart_chg + 00280 temp failed: $O22C" ;;
esac
ROOT_LINK="$SCRATCH/t22_root_alias"
ln -sfn "/" "$ROOT_LINK"
for _bad22 in "" "/" "$ROOT_LINK"; do
    if run_shell "$AE_SH" --self-test="$_bad22" >/dev/null 2>&1; then
        fail "T22 AE accepted unsafe --self-test='$_bad22'"
    fi
    if run_shell "$RT_SH" --self-test="$_bad22" >/dev/null 2>&1; then
        fail "T22 RT accepted unsafe --self-test='$_bad22'"
    fi
done
pass "32-bit mksh safe huge temp/smart_chg, --self-test=, and symlink-to-root rejection"

# T23: ae_run_fstrim_data prefers native dijun_fstrim, rejects symlink helper, falls back to PATH fstrim, and reports missing tool
T23="$SCRATCH/t23_fstrim"
mkdir -p "$T23/bin_empty" "$T23/bin_fb" "$T23/bin_bad"
cat > "$T23/mock_dijun_fstrim_ok" <<'EOF'
#!/bin/sh
[ "$1" = "/data" ] || exit 99
printf 'dijun_fstrim: status=ok path=/data fs=f2fs trimmed=67108864\n'
EOF
cat > "$T23/mock_dijun_fstrim_notsup" <<'EOF'
#!/bin/sh
exit 4
EOF
cat > "$T23/bin_fb/fstrim" <<'EOF'
#!/bin/sh
[ "$1" = "/data" ] || exit 99
exit 0
EOF
cat > "$T23/bin_bad/fstrim" <<'EOF'
#!/bin/sh
exit 127
EOF
chmod 0755 "$T23/mock_dijun_fstrim_ok" "$T23/mock_dijun_fstrim_notsup" "$T23/bin_fb/fstrim" "$T23/bin_bad/fstrim"
: > "$T23/mock_dijun_fstrim_noexec"
chmod 0644 "$T23/mock_dijun_fstrim_noexec"
ln -sf "$T23/mock_dijun_fstrim_ok" "$T23/mock_dijun_fstrim_link"
ln -sf "$T23/dangling_target" "$T23/mock_dijun_fstrim_dangling"
AE_FT_FN=$(sed -n '/^ae_run_fstrim_data()/,/^}/p' "$AE_SH")
O23_OK=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_ok'")
[ "$O23_OK" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=67108864" ] || fail "T23 helper OK mismatch: $O23_OK"
O23_ERR=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_notsup'")
[ "$O23_ERR" = "FSTRIM_SKIP /data tool=dijun_fstrim rc=4" ] || fail "T23 helper rc mismatch: $O23_ERR"
O23_LNK=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_link'")
[ "$O23_LNK" = "FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper" ] || fail "T23 symlink helper did not fail-closed: $O23_LNK"
O23_DLNK=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_dangling'")
[ "$O23_DLNK" = "FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper" ] || fail "T23 dangling symlink helper did not fail-closed: $O23_DLNK"
O23_NX=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_noexec'")
[ "$O23_NX" = "FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper" ] || fail "T23 non-exec helper did not fail-closed: $O23_NX"
O23_FB=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/absent'")
[ "$O23_FB" = "FSTRIM_OK /data tool=fstrim" ] || fail "T23 fallback fstrim OK mismatch: $O23_FB"
O23_FBBAD=$(run_shell -c "set -eu; PATH='$T23/bin_bad'; $AE_FT_FN; ae_run_fstrim_data '$T23/absent'")
[ "$O23_FBBAD" = "FSTRIM_SKIP /data tool=fstrim rc=127" ] || fail "T23 fallback fstrim rc=127 mismatch: $O23_FBBAD"
O23_NONE=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/absent'")
[ "$O23_NONE" = "FSTRIM_SKIP /data reason=no_fstrim_tool" ] || fail "T23 no-tool mismatch: $O23_NONE"
# R2 adversarial: malformed trimmed= under set -eu must NOT trip errexit via case exit status; FIFO/dir helper fail-closed
cat > "$T23/mock_dijun_fstrim_badtok" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data fs=f2fs trimmed=abc\n'
EOF
cat > "$T23/mock_dijun_fstrim_empty" <<'EOF'
#!/bin/sh
printf 'trimmed=\n'
EOF
cat > "$T23/mock_dijun_fstrim_extra" <<'EOF'
#!/bin/sh
printf 'foo_trimmed=999 trimmed=4096 extra=1\n'
EOF
chmod 0755 "$T23/mock_dijun_fstrim_badtok" "$T23/mock_dijun_fstrim_empty" "$T23/mock_dijun_fstrim_extra"
mkfifo "$T23/mock_dijun_fstrim_fifo"
mkdir -p "$T23/mock_dijun_fstrim_dir"
O23_BT=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_badtok'")
[ "$O23_BT" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=unknown" ] || fail "T23 badtok mismatch: $O23_BT"
O23_EM=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_empty'")
[ "$O23_EM" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=unknown" ] || fail "T23 empty trimmed mismatch: $O23_EM"
O23_EX=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_extra'")
[ "$O23_EX" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=4096" ] || fail "T23 extra token mismatch: $O23_EX"
O23_FF=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_fifo'")
[ "$O23_FF" = "FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper" ] || fail "T23 FIFO helper mismatch: $O23_FF"
O23_DR=$(run_shell -c "set -eu; PATH='$T23/bin_fb'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_dir'")
[ "$O23_DR" = "FSTRIM_SKIP /data tool=dijun_fstrim reason=unsafe_helper" ] || fail "T23 dir helper mismatch: $O23_DR"
# R3 adversarial: reject partial-digit tokens (123abc), take final trimmed= token, allow CRLF/tab/0, handle empty helper arg
cat > "$T23/mock_dijun_fstrim_partial" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data fs=f2fs trimmed=123abc\n'
EOF
cat > "$T23/mock_dijun_fstrim_lead_partial" <<'EOF'
#!/bin/sh
printf 'trimmed=555xyz\n'
EOF
cat > "$T23/mock_dijun_fstrim_multi" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data trimmed=999 trimmed=4096\n'
EOF
cat > "$T23/mock_dijun_fstrim_multi_bad" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data trimmed=4096 trimmed=bad\n'
EOF
cat > "$T23/mock_dijun_fstrim_crlf_zero" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data fs=f2fs trimmed=0\r\n'
EOF
cat > "$T23/mock_dijun_fstrim_tab" <<'EOF'
#!/bin/sh
printf 'dijun_fstrim: status=ok path=/data trimmed=8192\textra=1\n'
EOF
chmod 0755 "$T23/mock_dijun_fstrim_partial" "$T23/mock_dijun_fstrim_lead_partial" \
    "$T23/mock_dijun_fstrim_multi" "$T23/mock_dijun_fstrim_multi_bad" \
    "$T23/mock_dijun_fstrim_crlf_zero" "$T23/mock_dijun_fstrim_tab"
O23_PT=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_partial'")
[ "$O23_PT" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=unknown" ] || fail "T23 partial-digit mismatch: $O23_PT"
O23_LP=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_lead_partial'")
[ "$O23_LP" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=unknown" ] || fail "T23 lead partial-digit mismatch: $O23_LP"
O23_MU=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_multi'")
[ "$O23_MU" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=4096" ] || fail "T23 multi trimmed mismatch: $O23_MU"
O23_MB=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_multi_bad'")
[ "$O23_MB" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=unknown" ] || fail "T23 multi bad trimmed mismatch: $O23_MB"
O23_CZ=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_crlf_zero'")
[ "$O23_CZ" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=0" ] || fail "T23 CRLF zero mismatch: $O23_CZ"
O23_TB=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data '$T23/mock_dijun_fstrim_tab'")
[ "$O23_TB" = "FSTRIM_OK /data tool=dijun_fstrim trimmed=8192" ] || fail "T23 tab delimiter mismatch: $O23_TB"
O23_EA=$(run_shell -c "set -eu; PATH='$T23/bin_empty'; $AE_FT_FN; ae_run_fstrim_data ''")
[ "$O23_EA" = "FSTRIM_SKIP /data reason=no_fstrim_tool" ] || fail "T23 empty helper arg mismatch: $O23_EA"
pass "ae_run_fstrim_data prefers native helper, blocks symlink/FIFO/dir, falls back cleanly, parses exact trimmed token, and resists set -e trap"

echo "TEST_FSP0_B_TUNE_SCRIPTS_PASS shell=${SH_BIN} passed=${PASS_CNT}/23"
