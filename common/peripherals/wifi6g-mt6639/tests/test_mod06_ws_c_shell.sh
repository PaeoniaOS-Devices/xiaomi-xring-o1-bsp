#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Host Automated & Adversarial Test Suite for MOD06 WS-C Shell Scripts
# Covers:
#   1. bsp/peripherals/wifi6g-mt6639/configs/dijun_hotspot_nat.sh
#   2. bsp/peripherals/wifi6g-mt6639/tools/dijun_sar_t2_probe.sh
# Runs under POSIX sh, bash --posix, and LC_ALL=C. Uses NVMe .build_tmp (never /tmp or /dev/shm).

set -eu

export LC_ALL=C

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PORT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../../.." && pwd)
WS_ROOT=$(CDPATH= cd -- "$PORT_ROOT/../.." && pwd)

NAT_SH="$PORT_ROOT/bsp/peripherals/wifi6g-mt6639/configs/dijun_hotspot_nat.sh"
PROBE_SH="$PORT_ROOT/bsp/peripherals/wifi6g-mt6639/tools/dijun_sar_t2_probe.sh"

TEST_SHELL="${TEST_SHELL:-/bin/sh}"
TEST_SHELL_FLAG="${TEST_SHELL_FLAG:-}"

WORK_BASE="${DIJUN_TEST_TMPDIR:-$WS_ROOT/.build_tmp/mod06_wsc/shell_tests}"
mkdir -p "$WORK_BASE"
WORK_DIR="$WORK_BASE/run_$$"
mkdir -p "$WORK_DIR"

cleanup() {
    python3 -B -c '
import os, shutil, stat, sys
p = sys.argv[1]
if os.path.isdir(p):
    for root, dirs, files in os.walk(p, topdown=True, followlinks=False):
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        for d in dirs:
            dp = os.path.join(root, d)
            if not os.path.islink(dp):
                try:
                    os.chmod(dp, 0o700)
                except OSError:
                    pass
    shutil.rmtree(p)
' "$WORK_DIR"
}
trap cleanup EXIT

PASS_CNT=0
FAIL_CNT=0

run_sh() {
    if [ -n "$TEST_SHELL_FLAG" ]; then
        "$TEST_SHELL" "$TEST_SHELL_FLAG" "$@"
    else
        "$TEST_SHELL" "$@"
    fi
}

pass() {
    PASS_CNT=$((PASS_CNT + 1))
    echo "PASS [$PASS_CNT]: $1"
}

fail() {
    FAIL_CNT=$((FAIL_CNT + 1))
    echo "FAIL: $1" >&2
    exit 1
}

assert_contains() {
    _hay="$1"
    _needle="$2"
    _label="$3"
    case "$_hay" in
        *"$_needle"*) pass "$_label" ;;
        *) echo "OUTPUT WAS:\n$_hay" >&2; fail "$_label (missing: $_needle)" ;;
    esac
}

assert_not_contains() {
    _hay="$1"
    _needle="$2"
    _label="$3"
    case "$_hay" in
        *"$_needle"*) echo "OUTPUT WAS:\n$_hay" >&2; fail "$_label (unexpected: $_needle)" ;;
        *) pass "$_label" ;;
    esac
}

assert_rc() {
    _got="$1"
    _exp="$2"
    _label="$3"
    if [ "$_got" -eq "$_exp" ]; then
        pass "$_label"
    else
        fail "$_label (got rc=$_got, want rc=$_exp)"
    fi
}

echo "=== MOD06 WS-C Shell Test Suite (shell=$TEST_SHELL $TEST_SHELL_FLAG LC_ALL=$LC_ALL) ==="

# 0. Syntax check (-n)
run_sh -n "$NAT_SH" || fail "syntax check $NAT_SH"
pass "syntax -n dijun_hotspot_nat.sh"
run_sh -n "$PROBE_SH" || fail "syntax check $PROBE_SH"
pass "syntax -n dijun_sar_t2_probe.sh"

# Build fixture network_share_config.cfg (matching real system_b layout)
CFG_REAL="$WORK_DIR/network_share_config.cfg"
cat > "$CFG_REAL" <<'EOF'
share_support:true
usb_regexs:usb\d,rndis\d,ncm\d
wifi_regexs:ap\d,wlan1,wlan\d,softap\d
bluetooth_regexs:bt-pan
bt_pan_ipv4_addr:192.168.44.1
wifi_hotspot_ipv4_addr:192.168.62.2
usb_rndis_ipv4_addr:192.168.11.1
bt_pan_dhcp_server_name:bluetooth_share
wifi_hotspot_dhcp_server_name:wifi_share
usb_rndis_dhcp_server_name:usb_share
usb_iface_name:usb0
route_suffix:.0/24
dhcp_endip:254
default_mask:255.255.255.0
wifi_hotspot_set_dhcp:false
EOF

# 1. NAT: --dry-run --down bt-pan (default up=ccmni0)
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --netshare-cfg "$CFG_REAL")
assert_contains "$out" "HOTSPOT_NAT mode=start down=bt-pan up=ccmni0 profile=coex2g cidr=192.168.44.1/24 dry=1" "bt-pan header & subnet 192.168.44.1/24"
assert_contains "$out" "[DRY-RUN] ip addr replace 192.168.44.1/24 dev bt-pan" "bt-pan ip addr replace"
assert_contains "$out" "[DRY-RUN] ip link set bt-pan up" "bt-pan ip link up"
assert_contains "$out" "[DRY-RUN] iptables -t nat -A POSTROUTING -o ccmni0 -j MASQUERADE" "bt-pan MASQUERADE"
assert_contains "$out" "[DRY-RUN] iptables -A FORWARD -i bt-pan -o ccmni0 -j ACCEPT" "bt-pan FORWARD out"
assert_contains "$out" "[DRY-RUN] iptables -A FORWARD -i ccmni0 -o bt-pan -m state --state RELATED,ESTABLISHED -j ACCEPT" "bt-pan FORWARD in"
assert_not_contains "$out" "dijun_mt6639_ctl" "bt-pan must NOT call dijun_mt6639_ctl"
assert_contains "$out" "HOTSPOT_NAT_DONE rc=0" "bt-pan rc=0 marker"

# 2. NAT: --dry-run --down bt-pan --up wlan0
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --up wlan0 --netshare-cfg "$CFG_REAL")
assert_contains "$out" "down=bt-pan up=wlan0" "bt-pan over wlan0"
assert_contains "$out" "iptables -t nat -A POSTROUTING -o wlan0 -j MASQUERADE" "bt-pan over wlan0 MASQUERADE"

# 3. NAT: --dry-run --down wlan1 --up wlan0 (Wi-Fi DBDC relay)
out=$(run_sh "$NAT_SH" --dry-run --down wlan1 --up wlan0 --profile relay --netshare-cfg "$CFG_REAL")
assert_contains "$out" "HOTSPOT_NAT mode=start down=wlan1 up=wlan0 profile=relay cidr=192.168.62.2/24 dry=1" "wlan1->wlan0 relay header"
assert_contains "$out" "[DRY-RUN] /vendor/bin/dijun_mt6639_ctl --ifname wlan0 hotspot-profile relay" "wlan1->wlan0 calls mt6639_ctl relay"
assert_contains "$out" "[DRY-RUN] ip addr replace 192.168.62.2/24 dev wlan1" "wlan1->wlan0 subnet"
assert_contains "$out" "[DRY-RUN] iptables -A FORWARD -i wlan1 -o wlan0 -j ACCEPT" "wlan1->wlan0 FORWARD"

# 4. NAT: --dry-run --down wlan1 --up ccmni0 (5G cellular hotspot)
out=$(run_sh "$NAT_SH" --dry-run --down wlan1 --up ccmni0 --profile 5g --netshare-cfg "$CFG_REAL")
assert_contains "$out" "down=wlan1 up=ccmni0 profile=5g cidr=192.168.62.2/24 dry=1" "wlan1->ccmni0 5g header"
assert_contains "$out" "hotspot-profile 5g" "wlan1->ccmni0 5g profile"

# 5. NAT: --dry-run --down wlan1 --up wwan1 --profile 6g-eht
out=$(run_sh "$NAT_SH" --dry-run --down wlan1 --up wwan1 --profile 6g-eht --netshare-cfg "$CFG_REAL")
assert_contains "$out" "down=wlan1 up=wwan1 profile=6g-eht cidr=192.168.62.2/24 dry=1" "wlan1->wwan1 6g-eht"

# 6. NAT: usb0 and rndis0 resolve usb_rndis_ipv4_addr
out=$(run_sh "$NAT_SH" --dry-run --down usb0 --up ccmni1 --netshare-cfg "$CFG_REAL")
assert_contains "$out" "cidr=192.168.11.1/24" "usb0 resolves 192.168.11.1/24"
assert_not_contains "$out" "dijun_mt6639_ctl" "usb0 skips mt6639_ctl"

out=$(run_sh "$NAT_SH" --dry-run --down rndis0 --up wwan0 --netshare-cfg "$CFG_REAL")
assert_contains "$out" "cidr=192.168.11.1/24" "rndis0 resolves 192.168.11.1/24"

# 7. NAT: --stop mode for bt-pan
out=$(run_sh "$NAT_SH" --dry-run --stop --down bt-pan --up ccmni0 --netshare-cfg "$CFG_REAL")
assert_contains "$out" "HOTSPOT_NAT mode=stop down=bt-pan up=ccmni0" "bt-pan stop header"
assert_contains "$out" "[DRY-RUN] iptables -D FORWARD -i bt-pan -o ccmni0 -j ACCEPT" "bt-pan stop FORWARD del"
assert_contains "$out" "[DRY-RUN] ip addr flush dev bt-pan" "bt-pan stop flush"

# 8. NAT: FORCE_DRY_RUN=1 overrides --apply
out=$(FORCE_DRY_RUN=1 run_sh "$NAT_SH" --apply --down bt-pan --cidr 10.0.0.1/8)
assert_contains "$out" "dry=1" "FORCE_DRY_RUN=1 overrides --apply"
assert_contains "$out" "cidr=10.0.0.1/8" "explicit --cidr 10.0.0.1/8 boundary"

# 9. NAT: Boundary valid CIDR /30 and valid .0/.255 host IPs inside wider subnets
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --cidr 172.16.44.1/30)
assert_contains "$out" "cidr=172.16.44.1/30" "explicit --cidr /30 boundary"
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --cidr 10.0.1.0/16)
assert_contains "$out" "cidr=10.0.1.0/16" "valid .0 host IP inside /16"
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --cidr 172.16.0.255/20)
assert_contains "$out" "cidr=172.16.0.255/20" "valid .255 host IP inside /20"

# 9b. NAT: Pre-CIDR value in netshare config
CFG_CIDR="$WORK_DIR/precidr.cfg"
printf 'bt_pan_ipv4_addr:192.168.44.1/25\n' > "$CFG_CIDR"
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --netshare-cfg "$CFG_CIDR")
assert_contains "$out" "cidr=192.168.44.1/25" "pre-CIDR bt_pan_ipv4_addr preserved"

# 10. NAT: CRLF + whitespace (incl. trailing space after CR & leading key indent) + missing trailing newline + /26 mask
CFG_CRLF="$WORK_DIR/crlf.cfg"
printf '# comment line\r\n  default_mask: \t 255.255.255.192 \r \n\tbt_pan_ipv4_addr:  192.168.55.1 \t\r\t' > "$CFG_CRLF"
out=$(DIJUN_NETSHARE_CFG="$CFG_CRLF" run_sh "$NAT_SH" --dry-run --down bt-pan)
assert_contains "$out" "cidr=192.168.55.1/26" "CRLF + CR-space + key indent + no-EOF-newline + /26 mask"

# 10b. NAT: Real system_b network_share_config.cfg integration check
DUMP_EROFS_NS="$WS_ROOT/tools/erofs-utils-1.9.4/dump.erofs"
SYS_IMG_NS="$WS_ROOT/local-build/mod02-1to5-build-20261202/out/system_b_mod02_fit.img"
if [ -x "$DUMP_EROFS_NS" ] && [ -f "$SYS_IMG_NS" ]; then
    CFG_SYS_REAL="$WORK_DIR/sys_network_share_config.cfg"
    "$DUMP_EROFS_NS" --cat --path=/system/etc/communication/netmanager_ext/network_share_config.cfg "$SYS_IMG_NS" > "$CFG_SYS_REAL"
    out=$(run_sh "$NAT_SH" --dry-run --down bt-pan --netshare-cfg "$CFG_SYS_REAL")
    assert_contains "$out" "cidr=192.168.44.1/24" "real system_b cfg bt-pan=192.168.44.1/24"
    out=$(run_sh "$NAT_SH" --dry-run --down wlan1 --netshare-cfg "$CFG_SYS_REAL")
    assert_contains "$out" "cidr=192.168.62.2/24" "real system_b cfg wlan1=192.168.62.2/24"
fi

# 10c. NAT: Real --apply --stop concurrent sibling MASQUERADE preservation (mock stateful iptables + ip)
MOCK_BIN="$WORK_DIR/mock_bin"
MOCK_RULES="$WORK_DIR/mock_ipt_rules.txt"
MOCK_IP_LOG="$WORK_DIR/mock_ip_log.txt"
mkdir -p "$MOCK_BIN"
cat > "$MOCK_BIN/iptables" <<'EOF'
#!/bin/sh
set -eu
rules_file="$MOCK_IPT_RULES"
tbl="filter"
if [ "${1:-}" = "-t" ]; then
    tbl="$2"
    shift 2
fi
act="$1"
shift
key="${tbl}|$*"
case "$act" in
    -C)
        if [ -f "$rules_file" ] && grep -Fxq -- "$key" "$rules_file"; then
            exit 0
        fi
        exit 1
        ;;
    -A)
        printf '%s\n' "$key" >> "$rules_file"
        exit 0
        ;;
    -D)
        if [ -f "$rules_file" ] && grep -Fxq -- "$key" "$rules_file"; then
            grep -Fxv -- "$key" "$rules_file" > "${rules_file}.tmp" || true
            mv "${rules_file}.tmp" "$rules_file"
            exit 0
        fi
        exit 1
        ;;
    *)
        exit 2
        ;;
esac
EOF
cat > "$MOCK_BIN/ip" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_IP_LOG"
exit 0
EOF
chmod 0755 "$MOCK_BIN/iptables" "$MOCK_BIN/ip"
cat > "$MOCK_RULES" <<'EOF'
nat|POSTROUTING -o ccmni0 -j MASQUERADE
filter|FORWARD -i wlan1 -o ccmni0 -j ACCEPT
filter|FORWARD -i ccmni0 -o wlan1 -m state --state RELATED,ESTABLISHED -j ACCEPT
filter|FORWARD -i bt-pan -o ccmni0 -j ACCEPT
filter|FORWARD -i ccmni0 -o bt-pan -m state --state RELATED,ESTABLISHED -j ACCEPT
EOF
: > "$MOCK_IP_LOG"
out=$(PATH="$MOCK_BIN:$PATH" MOCK_IPT_RULES="$MOCK_RULES" MOCK_IP_LOG="$MOCK_IP_LOG" \
    run_sh "$NAT_SH" --apply --stop --down bt-pan --up ccmni0 --netshare-cfg "$CFG_REAL")
assert_contains "$out" "HOTSPOT_NAT keep_masquerade=1 up=ccmni0 active_sibling=wlan1" "apply --stop bt-pan keeps shared MASQUERADE while wlan1 active"
grep -Fxq "nat|POSTROUTING -o ccmni0 -j MASQUERADE" "$MOCK_RULES" || fail "shared MASQUERADE was wrongly deleted!"
pass "stateful mock iptables confirms shared MASQUERADE retained"
if grep -Fq "bt-pan" "$MOCK_RULES"; then
    fail "bt-pan FORWARD rule was not removed!"
fi
pass "stateful mock iptables confirms bt-pan FORWARD rules removed"
grep -Fxq "filter|FORWARD -i wlan1 -o ccmni0 -j ACCEPT" "$MOCK_RULES" || fail "wlan1 FORWARD rule corrupted!"
pass "stateful mock iptables confirms wlan1 FORWARD rule intact"
grep -Fxq "addr flush dev bt-pan" "$MOCK_IP_LOG" || fail "bt-pan addr flush not called!"
pass "apply --stop flushed bt-pan address"
# Now stop last remaining downstream wlan1 -> MASQUERADE must be removed
out=$(PATH="$MOCK_BIN:$PATH" MOCK_IPT_RULES="$MOCK_RULES" MOCK_IP_LOG="$MOCK_IP_LOG" \
    run_sh "$NAT_SH" --apply --stop --down wlan1 --up ccmni0 --netshare-cfg "$CFG_REAL")
assert_not_contains "$out" "keep_masquerade=1" "apply --stop last sibling removes MASQUERADE"
if grep -Fxq "nat|POSTROUTING -o ccmni0 -j MASQUERADE" "$MOCK_RULES"; then
    fail "MASQUERADE leaked after stopping last downstream iface!"
fi
pass "stateful mock iptables confirms MASQUERADE deleted when no sibling remains"

# 11. NAT: Missing default config on host gracefully yields cidr=none
out=$(run_sh "$NAT_SH" --dry-run --down bt-pan)
assert_contains "$out" "cidr=none" "missing default host cfg yields cidr=none"
assert_not_contains "$out" "ip addr replace" "no ip addr replace when cidr=none"

# 12. NAT: Help exits 0
out=$(run_sh "$NAT_SH" --help)
assert_contains "$out" "bt-pan" "--help mentions bt-pan"

# 13. NAT: Negative / Injection / Malformed inputs must fail with exit 2
expect_nat_fail2() {
    _desc="$1"
    shift
    set +e
    _eo=$(run_sh "$NAT_SH" --dry-run "$@" 2>&1)
    _rc=$?
    set -e
    assert_rc "$_rc" 2 "NAT reject: $_desc"
}

expect_nat_fail2 "unknown flag" --bogus
expect_nat_fail2 "missing --down arg" --down
expect_nat_fail2 "missing --up arg" --up
expect_nat_fail2 "missing --cidr arg" --cidr
expect_nat_fail2 "explicit empty --cidr" --cidr ""
expect_nat_fail2 "missing --profile arg" --profile
expect_nat_fail2 "missing --netshare-cfg arg" --netshare-cfg
expect_nat_fail2 "unsupported down eth0" --down eth0
expect_nat_fail2 "down injection semicolon" --down 'bt-pan;id'
expect_nat_fail2 "down injection cmdsub" --down '$(id)'
expect_nat_fail2 "down injection backtick" --down '`id`'
expect_nat_fail2 "down flag injection" --down '-j'
expect_nat_fail2 "down trailing space" --down 'bt-pan '
expect_nat_fail2 "down empty" --down ''
expect_nat_fail2 "unsupported up eth0" --up eth0
expect_nat_fail2 "up injection pipe" --up 'wlan0|id'
expect_nat_fail2 "up injection newline" --up "$(printf 'wlan0\nid')"
expect_nat_fail2 "bad profile injection" --profile 'coex2g;id'
expect_nat_fail2 "cidr missing prefix" --cidr 192.168.44.1
expect_nat_fail2 "cidr double slash" --cidr 192.168.44.1/24/24
expect_nat_fail2 "cidr prefix /0" --cidr 192.168.44.1/0
expect_nat_fail2 "cidr prefix /7 (<8)" --cidr 10.0.0.1/7
expect_nat_fail2 "cidr prefix /31 (>30)" --cidr 192.168.44.1/31
expect_nat_fail2 "cidr prefix /32 (>30)" --cidr 192.168.44.1/32
expect_nat_fail2 "cidr prefix /33" --cidr 192.168.44.1/33
expect_nat_fail2 "cidr prefix leading zero /08" --cidr 10.0.0.1/08
expect_nat_fail2 "cidr octet 256" --cidr 192.168.256.1/24
expect_nat_fail2 "cidr octet leading zero 010" --cidr 010.0.0.1/24
expect_nat_fail2 "cidr octet leading zero 08" --cidr 192.168.08.1/24
expect_nat_fail2 "cidr octet 00" --cidr 192.168.00.1/24
expect_nat_fail2 "cidr 32-bit overflow octet" --cidr 999999999999999.1.1.1/24
expect_nat_fail2 "cidr 3 octets" --cidr 192.168.44/24
expect_nat_fail2 "cidr 5 octets" --cidr 192.168.44.1.2/24
expect_nat_fail2 "cidr trailing dot" --cidr 192.168.44.1./24
expect_nat_fail2 "cidr empty octet" --cidr 192.168..1/24
expect_nat_fail2 "cidr loopback 127" --cidr 127.0.0.1/24
expect_nat_fail2 "cidr unspecified 0" --cidr 0.0.0.1/24
expect_nat_fail2 "cidr multicast 224" --cidr 224.0.0.1/24
expect_nat_fail2 "cidr broadcast 255" --cidr 255.255.255.255/24
expect_nat_fail2 "cidr negative octet" --cidr -1.0.0.1/24
expect_nat_fail2 "cidr network addr /24" --cidr 192.168.44.0/24
expect_nat_fail2 "cidr broadcast addr /24" --cidr 192.168.44.255/24
expect_nat_fail2 "cidr network addr /8" --cidr 10.0.0.0/8
expect_nat_fail2 "cidr broadcast addr /8" --cidr 10.255.255.255/8
expect_nat_fail2 "cidr network addr /30" --cidr 192.168.44.4/30
expect_nat_fail2 "cidr broadcast addr /30" --cidr 192.168.44.3/30
expect_nat_fail2 "cidr embedded CR" --cidr "$(printf '192.168\r.44.1/24')"
expect_nat_fail2 "cidr injection" --cidr '192.168.44.1/24;id'
expect_nat_fail2 "cidr newline injection" --cidr "$(printf '192.168.44.1/24\nid')"
expect_nat_fail2 "explicit missing netshare cfg" --netshare-cfg "$WORK_DIR/does_not_exist.cfg"
expect_nat_fail2 "explicit empty netshare cfg" --netshare-cfg ""

# 14. NAT: Symlink, dangling symlink, FIFO, directory, malformed addr, >1024 lines
ln -s "$CFG_REAL" "$WORK_DIR/link.cfg"
expect_nat_fail2 "symlink netshare cfg" --down bt-pan --netshare-cfg "$WORK_DIR/link.cfg"

ln -s "$WORK_DIR/no_such_target" "$WORK_DIR/dangling.cfg"
expect_nat_fail2 "dangling symlink netshare cfg" --down bt-pan --netshare-cfg "$WORK_DIR/dangling.cfg"

mkfifo "$WORK_DIR/fifo.cfg"
expect_nat_fail2 "FIFO netshare cfg (must not hang)" --down bt-pan --netshare-cfg "$WORK_DIR/fifo.cfg"

mkdir -p "$WORK_DIR/dir.cfg"
expect_nat_fail2 "directory netshare cfg" --down bt-pan --netshare-cfg "$WORK_DIR/dir.cfg"

CFG_BAD_IP="$WORK_DIR/bad_ip.cfg"
printf 'bt_pan_ipv4_addr:192.168.44.1;id\n' > "$CFG_BAD_IP"
expect_nat_fail2 "malformed bt_pan_ipv4_addr injection" --down bt-pan --netshare-cfg "$CFG_BAD_IP"

CFG_DUP_BAD="$WORK_DIR/dup_bad.cfg"
printf 'bt_pan_ipv4_addr:999.999.999.999\nbt_pan_ipv4_addr:192.168.44.1\n' > "$CFG_DUP_BAD"
expect_nat_fail2 "duplicate key earlier malformed rejected atomically" --down bt-pan --netshare-cfg "$CFG_DUP_BAD"

CFG_DUP_NET="$WORK_DIR/dup_net.cfg"
printf 'bt_pan_ipv4_addr:192.168.44.0\nbt_pan_ipv4_addr:192.168.44.1\ndefault_mask:255.255.255.0\n' > "$CFG_DUP_NET"
expect_nat_fail2 "duplicate key earlier network addr rejected against final mask" --down bt-pan --netshare-cfg "$CFG_DUP_NET"

CFG_EMPTY_IP="$WORK_DIR/empty_ip.cfg"
printf 'bt_pan_ipv4_addr:   \n' > "$CFG_EMPTY_IP"
expect_nat_fail2 "empty bt_pan_ipv4_addr" --down bt-pan --netshare-cfg "$CFG_EMPTY_IP"

CFG_BAD_MASK="$WORK_DIR/bad_mask.cfg"
printf 'default_mask:255.255.255.255\nbt_pan_ipv4_addr:192.168.44.1\n' > "$CFG_BAD_MASK"
expect_nat_fail2 "invalid default_mask /32" --down bt-pan --netshare-cfg "$CFG_BAD_MASK"

CFG_HUGE="$WORK_DIR/huge.cfg"
python3 -B -c '
import sys
with open(sys.argv[1], "w") as f:
    for i in range(1030):
        f.write(f"# line {i}\n")
' "$CFG_HUGE"
expect_nat_fail2 "oversized >1024-line netshare cfg" --down bt-pan --netshare-cfg "$CFG_HUGE"

# 15. SAR & T2 Probe: Build rich mock sysroot matching real XRING O1 root /sensorhub DT path
MOCK_ROOT="$WORK_DIR/mock_sysroot"
mkdir -p \
    "$MOCK_ROOT/vendor/firmware" \
    "$MOCK_ROOT/vendor/etc/wifi" \
    "$MOCK_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters" \
    "$MOCK_ROOT/proc/net/wlan" \
    "$MOCK_ROOT/proc/device-tree/sensorhub/sensordriver/sar/sar1" \
    "$MOCK_ROOT/proc/device-tree/mi_t2_chip_gpio" \
    "$MOCK_ROOT/proc/device-tree/__symbols__" \
    "$MOCK_ROOT/sys/class/shub_class" \
    "$MOCK_ROOT/sys/bus/platform/drivers/gpio-mi-t2/mi_t2_chip_gpio" \
    "$MOCK_ROOT/sys/bus/i2c/devices/i2c-9" \
    "$MOCK_ROOT/data/vendor/dijun" \
    "$MOCK_ROOT/odm/bin"

printf 'DSI-0;1;2;1;[2G4,LEGACY,24]\nDSI-1;1;2;1;[2G4,LEGACY,18]\n# comment\r\n' > "$MOCK_ROOT/vendor/firmware/txpowerctrl.cfg"
printf 'NVDATA' > "$MOCK_ROOT/vendor/firmware/wfnv_desc_data_6639.bin"
printf 'NVMAP' > "$MOCK_ROOT/vendor/firmware/wfnv_desc_map_6639.bin"
printf '  RegPwrLmtEn 1\n\tRegPwrLmtMin 12\n' > "$MOCK_ROOT/vendor/firmware/wifi.cfg"
printf 'RegPwrLmtEn 1\nRegPwrLmtMin 12\n' > "$MOCK_ROOT/vendor/etc/wifi/wifi.cfg"
printf '1\n' > "$MOCK_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters/cn_6ghz_ext"
printf '0\n' > "$MOCK_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters/cn_fw_domain_us"
printf 'CN\n' > "$MOCK_ROOT/proc/net/wlan/country"
printf 'mock_tbl\n' > "$MOCK_ROOT/proc/net/wlan/get_txpwr_tbl"
printf 'hx9035\0' > "$MOCK_ROOT/proc/device-tree/sensorhub/sensordriver/sar/sar1/driver_id"
printf 'hx,hx9035\0' > "$MOCK_ROOT/proc/device-tree/sensorhub/sensordriver/sar/sar1/compatible"
printf 'okay\0' > "$MOCK_ROOT/proc/device-tree/sensorhub/sensordriver/sar/sar1/status"
printf '0\n' > "$MOCK_ROOT/data/vendor/dijun/sar_state"
printf '/mi_t2_chip_gpio\0' > "$MOCK_ROOT/proc/device-tree/__symbols__/mi_t2_chip_gpio"
printf '#!/bin/sh\necho MUST_NEVER_RUN >&2; exit 99\n' > "$MOCK_ROOT/odm/bin/t2_flash.sh"
chmod 0755 "$MOCK_ROOT/odm/bin/t2_flash.sh"

cat > "$MOCK_ROOT/proc/modem_t1_gpio_ctrl" <<'EOF'
GPIO count=12
GPIO-110 state=1
GPIO-191 state=0
GPIO-194 state=1
GPIO-118 state=0
GPIO-051 state=1
GPIO-181 state=0
GPIO-195 state=1
GPIO-112 state=0
GPIO-188 state=1
GPIO-091 state=0
GPIO-207 state=1
GPIO-104 state=1
EOF

# Snapshot all files + SHA-256 before making sysroot read-only (0555/0444)
snap_before=$(python3 -B -c '
import hashlib, os, sys
root = sys.argv[1]
items = []
for r, ds, fs in os.walk(root, followlinks=False):
    ds.sort(); fs.sort()
    for f in fs:
        p = os.path.join(r, f)
        rel = os.path.relpath(p, root)
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        items.append(f"{rel}:{h}")
print("\n".join(items))
' "$MOCK_ROOT")

chmod -R a-w "$MOCK_ROOT"
pout=$(run_sh "$PROBE_SH" --sysroot "$MOCK_ROOT/")
assert_contains "$pout" "SAR_T2_PROBE_BEGIN readonly=1 ifname=wlan0 sysroot=$MOCK_ROOT no_exec=1" "probe header & trailing slash norm"
assert_contains "$pout" "T2_FLASH_POLICY=READ_ONLY_NEVER_RUN_T2_FLASH_SH" "probe T2 flash policy"
assert_contains "$pout" "SAR_WIFI_CFG txpowerctrl=ok lines=3 dsi_rows=2 wfnv_data=1 wfnv_map=1" "probe txpowerctrl & NVRAM"
assert_contains "$pout" "SAR_WIFI_PWRLMT fw_en=1 fw_min=12 etc_en=1 etc_min=12" "probe dual wifi.cfg RegPwrLmt"
assert_contains "$pout" "SAR_GEN4M mod_loaded=1 cn_6ghz_ext=1 cn_fw_domain_us=0 proc_country=CN proc_txpwr_tbl_present=1 sar_pwrlevel_hook_ready=1" "probe gen4m params"
assert_contains "$pout" "SAR_HX9035 present=1 dt_driver=hx9035 dt_compat=hx,hx9035 dt_status=okay" "probe hx9035 DT (NUL-terminated)"
assert_contains "$pout" "state_src=/data/vendor/dijun/sar_state state_val=0" "probe sar_state"
assert_contains "$pout" "T2_SUMMARY present=1 expected_gpios=12 dev=0 class=0 drv=1 dt=1 i2c9=1 clk=clk_38m4_o5 proc_status=ok proc_count=12 proc_parsed=12 t2_flash_sh_present=1 t2_flash_invoked=0" "probe T2 summary & t2_flash_invoked=0"
assert_contains "$pout" "T2_GPIO idx=5 label=GPIO_051 gpio=51 bank=dw_gpio1 offset=19 polarity=active_high role=T1 state=1" "probe GPIO_051 octal-safe"
assert_contains "$pout" "T2_GPIO idx=10 label=GPIO_091 gpio=91 bank=dw_gpio3 offset=10 polarity=active_high role=T2_GPIO_3 state=0" "probe GPIO_091 octal-safe"
assert_contains "$pout" "T2_GPIO idx=12 label=GPIO_104 gpio=104 bank=dw_gpio3 offset=23 polarity=active_low role=T2_AP_WAKE state=1" "probe GPIO_104 active_low"
assert_contains "$pout" "T2_GPIO_TOTAL expected=12 observed=12" "probe 12/12 GPIOs observed"
assert_contains "$pout" "SAR_IW_REG skipped" "probe skips host iw on mock sysroot"
assert_contains "$pout" "SAR_T2_PROBE_DONE rc=0 readonly=1" "probe done rc=0"

snap_after=$(python3 -B -c '
import hashlib, os, sys
root = sys.argv[1]
items = []
for r, ds, fs in os.walk(root, followlinks=False):
    ds.sort(); fs.sort()
    for f in fs:
        p = os.path.join(r, f)
        rel = os.path.relpath(p, root)
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        items.append(f"{rel}:{h}")
print("\n".join(items))
' "$MOCK_ROOT")
[ "$snap_before" = "$snap_after" ] || fail "mock sysroot modified during probe!"
pass "mock sysroot immutable byte-exact (zero writes)"

# 16. SAR & T2 Probe: Empty sysroot succeeds gracefully with absent/unknown
EMPTY_ROOT="$WORK_DIR/empty_sysroot"
mkdir -p "$EMPTY_ROOT"
pout_empty=$(run_sh "$PROBE_SH" --sysroot "$EMPTY_ROOT")
assert_contains "$pout_empty" "txpowerctrl=missing lines=0 dsi_rows=0" "probe empty sysroot txpowerctrl"
assert_contains "$pout_empty" "SAR_HX9035 present=0" "probe empty sysroot hx9035=0"
assert_contains "$pout_empty" "T2_SUMMARY present=0 expected_gpios=12" "probe empty sysroot T2=0"
assert_contains "$pout_empty" "T2_GPIO_TOTAL expected=12 observed=0" "probe empty sysroot 0/12 GPIOs"
assert_contains "$pout_empty" "SAR_T2_PROBE_DONE rc=0 readonly=1" "probe empty sysroot rc=0"

# 17. SAR & T2 Probe: Symlink (incl. wifi.cfg & sysfs/proc params single-line) & FIFO rejected
SYM_ROOT="$WORK_DIR/sym_sysroot"
mkdir -p "$SYM_ROOT/vendor/firmware" "$SYM_ROOT/vendor/etc/wifi" "$SYM_ROOT/data/vendor/dijun" \
    "$SYM_ROOT/proc/net/wlan" "$SYM_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters"
printf 'SECRET_HOST_DATA\nRegPwrLmtEn 99\n' > "$WORK_DIR/secret_outside"
ln -s "$WORK_DIR/secret_outside" "$SYM_ROOT/vendor/firmware/txpowerctrl.cfg"
ln -s "$WORK_DIR/secret_outside" "$SYM_ROOT/vendor/etc/wifi/wifi.cfg"
ln -s "$WORK_DIR/secret_outside" "$SYM_ROOT/data/vendor/dijun/sar_state"
ln -s "$WORK_DIR/secret_outside" "$SYM_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters/cn_6ghz_ext"
ln -s "$WORK_DIR/secret_outside" "$SYM_ROOT/proc/net/wlan/country"
mkfifo "$SYM_ROOT/proc/modem_t1_gpio_ctrl"
pout_sym=$(run_sh "$PROBE_SH" --sysroot "$SYM_ROOT")
assert_contains "$pout_sym" "txpowerctrl=symlink_rejected" "probe rejects symlink txpowerctrl.cfg"
assert_contains "$pout_sym" "etc_en=symlink_rejected etc_min=symlink_rejected" "probe rejects symlink wifi.cfg"
assert_contains "$pout_sym" "state_val=symlink_rejected" "probe rejects symlink sar_state"
assert_contains "$pout_sym" "cn_6ghz_ext=symlink_rejected cn_fw_domain_us=absent proc_country=symlink_rejected" "probe symlink param single-line no concat"
assert_contains "$pout_sym" "proc_status=non_regular_or_unreadable" "probe skips FIFO modem_t1_gpio_ctrl without hang"
assert_not_contains "$pout_sym" "SECRET_HOST_DATA" "probe never leaks symlink target content"
assert_not_contains "$pout_sym" "etc_en=99" "probe never leaks symlink wifi.cfg value"

# 17a. SAR & T2 Probe: /soc/sensorhub fallback + multi-string NUL-separated DT compatible (zero raw NUL)
NUL_ROOT="$WORK_DIR/nul_sysroot"
mkdir -p "$NUL_ROOT/proc/device-tree/soc/sensorhub/sensordriver/sar/sar1"
printf 'hx9035\0' > "$NUL_ROOT/proc/device-tree/soc/sensorhub/sensordriver/sar/sar1/driver_id"
printf 'hx,hx9035\0tyhx,hx9035\0' > "$NUL_ROOT/proc/device-tree/soc/sensorhub/sensordriver/sar/sar1/compatible"
printf 'okay\0' > "$NUL_ROOT/proc/device-tree/soc/sensorhub/sensordriver/sar/sar1/status"
NUL_OUT="$WORK_DIR/nul_probe.out"
run_sh "$PROBE_SH" --sysroot "$NUL_ROOT" > "$NUL_OUT"
python3 -B -c '
import sys
b = open(sys.argv[1], "rb").read()
assert b"\x00" not in b, f"Raw NUL byte leaked in stdout: {b!r}"
assert b"SAR_HX9035 present=1 dt_driver=hx9035 dt_compat=hx,hx9035" in b, f"Unexpected DT line: {b!r}"
' "$NUL_OUT" || fail "multi-string NUL DT property check failed"
pass "probe /soc/sensorhub fallback & zero raw NUL byte on multi-string DT compatible"

# 17b. SAR & T2 Probe: Multi-GPIO per line, cross-pin misattribution guard, bad delimiters, duplicate last-wins, truncated >128 lines
MULTI_ROOT="$WORK_DIR/multi_sysroot"
mkdir -p "$MULTI_ROOT/proc"
cat > "$MULTI_ROOT/proc/modem_t1_gpio_ctrl" <<'EOF'
GPIO count=12 : 
GPIO-110 bad_entry GPIO-112 state=1 
GPIO-191 state=255 
GPIO-194 state=-1 
GPIO-118foo state=1 
GPIO-181 state=1abc 
GPIO-195 state=0, GPIO-051 state=1, GPIO-195 state=1
EOF
pout_multi=$(run_sh "$PROBE_SH" --sysroot "$MULTI_ROOT")
assert_contains "$pout_multi" "T2_GPIO idx=1 label=GPIO_110 gpio=110 bank=dw_gpio3 offset=29 polarity=active_high role=T1 state=unknown" "probe does NOT steal GPIO-112 state for incomplete GPIO-110"
assert_contains "$pout_multi" "T2_GPIO idx=8 label=GPIO_112 gpio=112 bank=dw_gpio3 offset=31 polarity=active_high role=T2_GPIO_1 state=1" "probe still parses GPIO-112 state=1 after incomplete GPIO-110"
assert_contains "$pout_multi" "T2_GPIO idx=2 label=GPIO_191 gpio=191 bank=dw_gpio6 offset=8 polarity=active_high role=T1 state=unknown" "probe rejects unsigned char -1 (255) as unknown"
assert_contains "$pout_multi" "T2_GPIO idx=3 label=GPIO_194 gpio=194 bank=dw_gpio6 offset=11 polarity=active_high role=T1 state=unknown" "probe rejects negative state=-1 as unknown"
assert_contains "$pout_multi" "T2_GPIO idx=4 label=GPIO_118 gpio=118 bank=dw_gpio4 offset=5 polarity=active_high role=T1 state=unknown" "probe rejects GPIO-118foo garbage delimiter"
assert_contains "$pout_multi" "T2_GPIO idx=6 label=GPIO_181 gpio=181 bank=dw_gpio5 offset=30 polarity=active_high role=T1 state=unknown" "probe rejects state=1abc trailing garbage"
assert_contains "$pout_multi" "T2_GPIO idx=7 label=GPIO_195 gpio=195 bank=dw_gpio6 offset=12 polarity=active_high role=T1 state=1" "probe multi-per-line duplicate GPIO-195 last-wins 0->1"
assert_contains "$pout_multi" "T2_GPIO idx=5 label=GPIO_051 gpio=51 bank=dw_gpio1 offset=19 polarity=active_high role=T1 state=1" "probe multi-per-line GPIO-051"
assert_contains "$pout_multi" "T2_GPIO_TOTAL expected=12 observed=3" "probe multi-per-line exact count=3"

TRUNC_ROOT="$WORK_DIR/trunc_sysroot"
mkdir -p "$TRUNC_ROOT/proc"
python3 -B -c '
import sys
with open(sys.argv[1], "w") as f:
    f.write("GPIO count=12\nGPIO-110 state=1\n")
    for i in range(140):
        f.write(f"# pad {i}\n")
' "$TRUNC_ROOT/proc/modem_t1_gpio_ctrl"
pout_trunc=$(run_sh "$PROBE_SH" --sysroot "$TRUNC_ROOT")
assert_contains "$pout_trunc" "T2_SUMMARY present=1 expected_gpios=12" "probe truncated modem_t1_gpio_ctrl still marks present=1"
assert_contains "$pout_trunc" "proc_status=truncated" "probe reports proc_status=truncated"

# 17c. Real vendor_b txpowerctrl.cfg (no trailing newline: 9 DSI rows)
DUMP_EROFS="$WS_ROOT/tools/erofs-utils-1.9.4/dump.erofs"
VEN_IMG="$WS_ROOT/local-build/mod04-r4-build-20261204/pack/out/vendor_b_mod04_r4_fastdev.img"
if [ -x "$DUMP_EROFS" ] && [ -f "$VEN_IMG" ]; then
    REAL_TX_ROOT="$WORK_DIR/real_tx_root"
    mkdir -p "$REAL_TX_ROOT/vendor/firmware" "$REAL_TX_ROOT/vendor/etc/wifi" \
        "$REAL_TX_ROOT/sys/module/wlan_drv_gen4m_eap_6639/parameters"
    "$DUMP_EROFS" --cat --path=/firmware/txpowerctrl.cfg "$VEN_IMG" > "$REAL_TX_ROOT/vendor/firmware/txpowerctrl.cfg"
    cp "$PORT_ROOT/bsp/peripherals/wifi6g-mt6639/configs/wifi.cfg" "$REAL_TX_ROOT/vendor/firmware/wifi.cfg"
    cp "$PORT_ROOT/bsp/peripherals/wifi6g-mt6639/configs/wifi.cfg" "$REAL_TX_ROOT/vendor/etc/wifi/wifi.cfg"
    pout_rtx=$(run_sh "$PROBE_SH" --sysroot "$REAL_TX_ROOT")
    assert_contains "$pout_rtx" "txpowerctrl=ok lines=9 dsi_rows=9" "probe real vendor_b txpowerctrl.cfg (9 DSI rows, no EOF LF)"
    assert_contains "$pout_rtx" "SAR_WIFI_PWRLMT fw_en=1 fw_min=12 etc_en=1 etc_min=12" "probe real dual wifi.cfg RegPwrLmt"
    assert_contains "$pout_rtx" "sar_pwrlevel_hook_ready=1" "probe real txpowerctrl hook_ready=1"
fi

# 18. SAR & T2 Probe: Bad args & symlink --sysroot rejected with exit 2 (properly quoted, no word-split)
expect_probe_fail2() {
    _pdesc="$1"
    _perr_tok="$2"
    shift 2
    set +e
    _peo=$(run_sh "$PROBE_SH" "$@" 2>&1)
    _prc=$?
    set -e
    assert_rc "$_prc" 2 "probe reject rc=2: $_pdesc"
    assert_contains "$_peo" "$_perr_tok" "probe reject msg: $_pdesc"
}

ln -s "$EMPTY_ROOT" "$WORK_DIR/sym_root_link"
expect_probe_fail2 "unknown flag" "unknown arg" --bogus
expect_probe_fail2 "missing --sysroot arg" "--sysroot requires arg" --sysroot
expect_probe_fail2 "missing --ifname arg" "--ifname requires arg" --ifname
expect_probe_fail2 "invalid --ifname eth0" "invalid --ifname" --ifname eth0
expect_probe_fail2 "invalid --ifname injection" "invalid --ifname" --ifname 'wlan0;id'
expect_probe_fail2 "invalid --ifname empty" "invalid --ifname" --ifname ""
expect_probe_fail2 "missing --sysroot dir" "invalid --sysroot" --sysroot "$WORK_DIR/no_such_dir"
expect_probe_fail2 "empty --sysroot" "invalid --sysroot" --sysroot ""
expect_probe_fail2 "symlink --sysroot" "invalid --sysroot" --sysroot "$WORK_DIR/sym_root_link"

echo "=== ALL SHELL TESTS PASSED: $PASS_CNT passed, $FAIL_CNT failed ==="
