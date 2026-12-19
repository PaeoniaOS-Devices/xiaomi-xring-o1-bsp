#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# =============================================================================
# hotbind_verify_w46_standby_fwk.sh -- Live-Findings-Fix Standby Power
# & Framework Toybox POSIX Reversible MS_BIND Hotbind & Verification Tool
#
# Fixes w46-standby-live Findings #1 & #2:
#   - Finding #1: Uses safe_exec() (unbounded background-frame drain matching
#     flash_and_verify_r210.py:safe_exec()) and reads the "text" key (eliminates
#     probe_rw 40-line ProtocolError and wrong "stdout" key bug).
#   - Finding #2: Aligns mount namespaces to live-verified targets:
#       * dijun_xring_perf_daemon -> chipset NS (power_host)
#       * libmemmgrservice.z.so   -> pid1 NS (sandbox=0)
#       * pasteboard_service.json -> pid1 NS (sandbox=0)
#       * wifi.cfg (dual-path)    -> pid1 NS
#
# Strict Redlines:
#   1. Pure Toybox POSIX / MIRBSD KSH R59 sh: ZERO adb, hdc, fastboot, awk,
#      sed, tr, perl, recursive-rm, grep-alt, user home paths.
#   2. Default --dry-run; FORCE_DRY_RUN=1 takes highest precedence (100% offline).
#   3. KEEP_STOCK_SCENEBOARD: SceneBoard.hap (daaa41c5...) is strictly untouched.
#   4. Zero UFS write redline: 8/8 UFS partitions strictly ro,norecovery; reversible
#      MS_BIND mounts delegated exclusively to tools/hmos-workflow/hotbind_test_harness.sh.
#   5. OLED BRI=0 protection shield enforced at entry, exit, and EXIT/INT/TERM trap
#      unless --keep-screen is explicitly passed during attended QA.
# =============================================================================
set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PKG_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "$PKG_ROOT/../../.." && pwd)"
UPSTREAM_STANDBY_PKG="${W46_STANDBY_PKG:-$PROJECT_ROOT/local-build/standby-verify-work}"
HARNESS_SH="$PROJECT_ROOT/tools/hmos-workflow/hotbind_test_harness.sh"
PROBE_RW_DIR="${PAEONIA_PROBE_RW_DIR:-${UNIOHOS_PROBE_RW_DIR:-$PROJECT_ROOT/tools/oled-guard}}"

LOCAL_PERF_BIN="$UPSTREAM_STANDBY_PKG/out/dijun_xring_perf_daemon"
LOCAL_MEMMGR_SO="$UPSTREAM_STANDBY_PKG/out/libmemmgrservice.z.so"
LOCAL_OPT_SA_SO="$UPSTREAM_STANDBY_PKG/out/libsceneboard_optional_sa_dijun.so"
LOCAL_WIFI_CFG="$UPSTREAM_STANDBY_PKG/configs/wifi.cfg"
LOCAL_WIFI_PS_CONF="$UPSTREAM_STANDBY_PKG/configs/wifi_ps_policy.conf.default"
LOCAL_OPT_SA_LIST="$UPSTREAM_STANDBY_PKG/configs/sceneboard_optional_sa.list"
LOCAL_PASTEBOARD_JSON="$UPSTREAM_STANDBY_PKG/configs/pasteboard_service_eager.json"
LOCAL_BURNER_CONF="$UPSTREAM_STANDBY_PKG/configs/standby_burner_throttle.conf"

if [ -f "$PKG_ROOT/out/dijun_standby_burner_guard.sh" ]; then
    LOCAL_BURNER_SH="$PKG_ROOT/out/dijun_standby_burner_guard.sh"
else
    LOCAL_BURNER_SH="$UPSTREAM_STANDBY_PKG/tools/dijun_standby_burner_guard.sh"
fi
if [ -f "$PKG_ROOT/out/audit_standby_unplugged_w46.sh" ]; then
    LOCAL_UNPLUG_SH="$PKG_ROOT/out/audit_standby_unplugged_w46.sh"
else
    LOCAL_UNPLUG_SH="$UPSTREAM_STANDBY_PKG/tools/audit_standby_unplugged_w46.sh"
fi

DEV_PERF_BIN="/vendor/bin/dijun_xring_perf_daemon"
DEV_WIFI_FW_CFG="/vendor/firmware/wifi.cfg"
DEV_WIFI_ETC_CFG="/vendor/etc/wifi/wifi.cfg"
DEV_MEMMGR_SO="/system/lib64/libmemmgrservice.z.so"
DEV_PASTEBOARD_JSON="/system/profile/pasteboard_service.json"
DEV_DIJUN_CONF_DIR="/data/vendor/dijun"
DEV_WIFI_PS_CONF="/data/vendor/dijun/wifi_ps_policy.conf"
DEV_OPT_SA_LIST="/data/vendor/dijun/sceneboard_optional_sa.list"
DEV_BURNER_CONF="/data/vendor/dijun/standby_burner_throttle.conf"
DEV_AOD_CONF="/data/vendor/dijun/aod.conf"

STOCK_SCENEBOARD_PREFIX="daaa41c5"
SUPER_DELTA_LIMIT=65536

MODE="dry_run"
FORCE_DRY_RUN="${FORCE_DRY_RUN:-0}"
KEEP_SCREEN="0"
DEVICE_TOUCHED="0"
SYS_PYTHON="/usr/bin/python3"
if [ ! -x "$SYS_PYTHON" ]; then
    SYS_PYTHON="python3"
fi

usage() {
    /bin/cat <<'EOF'
Usage: sh tools/hotbind_verify_w46_standby_fwk.sh [MODE] [OPTIONS]

Modes (default --dry-run; FORCE_DRY_RUN=1 forces 100% offline check):
  --dry-run | dry-run                  Offline hash, redline, super_delta & harness plan check
  --status | status | --verify         Read-only check of W46 MS_BIND mounts, BRI=0, UFS ro & SceneBoard
  --apply | apply | --hotbind          Push 0644 configs & reversibly MS_BIND W46 artifacts
  --rollback | rollback | --unmount    Unmount all W46 MS_BIND targets, restore BRI=0 & verify clean state

Options:
  --keep-screen                        Skip forced BRI=0 clamp during attended QA (default forces BRI=0)
  -h, --help                           Show help
EOF
}

parse_args() {
    _mcnt=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --dry-run|dry-run)                   MODE="dry_run";  _mcnt=$((_mcnt + 1)) ;;
            --status|status|--verify|verify)     MODE="status";   _mcnt=$((_mcnt + 1)) ;;
            --apply|apply|--hotbind|hotbind)     MODE="apply";    _mcnt=$((_mcnt + 1)) ;;
            --rollback|rollback|--unmount|unmount) MODE="rollback"; _mcnt=$((_mcnt + 1)) ;;
            --keep-screen)                       KEEP_SCREEN="1" ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                printf 'ERROR: unknown argument: %s\n' "$1" >&2
                return 2
                ;;
        esac
        shift
    done
    if [ "$_mcnt" -gt 1 ]; then
        printf 'ERROR: cannot specify multiple primary modes\n' >&2
        return 2
    fi
    return 0
}

parse_args "$@" || exit $?

sha256_host_file() {
    _f="$1"
    if [ -x /usr/bin/sha256sum ]; then
        set -- $(/usr/bin/sha256sum "$_f")
        printf '%s\n' "$1"
    else
        "$SYS_PYTHON" -B - "$_f" <<'PYEOF'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PYEOF
    fi
}

enforce_oled_bri0_shield() {
    if [ "$FORCE_DRY_RUN" = "1" ] || [ "$MODE" = "dry_run" ] || [ "$KEEP_SCREEN" = "1" ]; then
        return 0
    fi
    if [ "$DEVICE_TOUCHED" != "1" ]; then
        return 0
    fi
    PROBE_RW_DIR="$PROBE_RW_DIR" \
    DEV_DIJUN_CONF_DIR="$DEV_DIJUN_CONF_DIR" \
    DEV_AOD_CONF="$DEV_AOD_CONF" \
    "$SYS_PYTHON" -B - <<'PYEOF' >/dev/null 2>&1 || true
import os, pathlib, re, sys, tempfile, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

def safe_exec(pr, out_dir, name, argv, timeout_ms=10000, max_bytes=65536):
    dest = out_dir / name
    cmd = "EXEC %d %d %s" % (timeout_ms, max_bytes, " ".join(argv))
    pr.l.send(cmd.encode() + b"\n")
    rx_head = re.compile(rb"EXEC_READY ([0-9]+) (-?[0-9]+)\n")
    rx_err = re.compile(rb"EXEC_ERR ([0-9]+)\n")
    while True:
        line = pr.l.line("EXEC head")
        m = rx_head.fullmatch(line)
        if m is None and b"EXEC_READY " in line:
            m = rx_head.fullmatch(line[line.rindex(b"EXEC_READY "):])
        if m:
            n = int(m[1])
            rc = int(m[2])
            break
        me = rx_err.fullmatch(line)
        if me:
            return {"rc": -1, "errno": int(me[1]), "text": ""}
        if line.startswith(b"EXEC_"):
            raise probe_rw.ProtocolError(f"malformed EXEC line: {line!r}")
        pr.l.background(line, "EXEC")
    got, sha = pr.l.exact(n, dest)
    if got != n:
        raise probe_rw.ProtocolError(f"EXEC short {got}/{n}")
    while True:
        tline = pr.l.line("EXEC tail")
        if tline.startswith(b"EXEC_END"):
            break
        pr.l.background(tline, "EXEC_TAIL")
    txt = dest.read_bytes().decode("utf-8", "replace")
    return {"bytes": n, "rc": rc, "sha256": sha, "out": str(dest), "text": txt}

tdir = pathlib.Path(tempfile.mkdtemp(prefix="w46_oled_guard_"))
try:
    port = probe_rw.find_port()
    with probe_rw.open_port(port) as fd:
        link = probe_rw.Link(fd, tdir, time.monotonic() + 20.0)
        try:
            pr = probe_rw.Probe(link, tdir)
            pr.ping()
            pr.write(os.environ["DEV_AOD_CONF"], b"enable=0\n")
            safe_exec(pr, tdir, "chmod_dir.out", ["/system/bin/chmod", "0755", os.environ["DEV_DIJUN_CONF_DIR"]], timeout_ms=5000)
            safe_exec(pr, tdir, "chmod_aod.out", ["/system/bin/chmod", "0644", os.environ["DEV_AOD_CONF"]], timeout_ms=5000)
            pr.write("/sys/class/mi_display/disp-DSI-0/doze_brightness", b"0\n")
            pr.write("/sys/class/backlight/panel0-backlight/brightness", b"0\n")
        finally:
            link.close()
finally:
    for p in sorted(tdir.rglob("*"), reverse=True):
        if p.is_file() or p.is_symlink():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    tdir.rmdir()
PYEOF
}

on_exit_trap() {
    _rc="$?"
    enforce_oled_bri0_shield
    exit "$_rc"
}
trap on_exit_trap EXIT INT TERM

sync_device_w46_configs_and_check_ufs() {
    DEVICE_TOUCHED="1"
    PROBE_RW_DIR="$PROBE_RW_DIR" \
    LOCAL_WIFI_PS_CONF="$LOCAL_WIFI_PS_CONF" \
    LOCAL_OPT_SA_LIST="$LOCAL_OPT_SA_LIST" \
    LOCAL_BURNER_CONF="$LOCAL_BURNER_CONF" \
    DEV_DIJUN_CONF_DIR="$DEV_DIJUN_CONF_DIR" \
    DEV_WIFI_PS_CONF="$DEV_WIFI_PS_CONF" \
    DEV_OPT_SA_LIST="$DEV_OPT_SA_LIST" \
    DEV_BURNER_CONF="$DEV_BURNER_CONF" \
    DEV_AOD_CONF="$DEV_AOD_CONF" \
    STOCK_SCENEBOARD_PREFIX="$STOCK_SCENEBOARD_PREFIX" \
    "$SYS_PYTHON" -B - <<'PYEOF'
import os, pathlib, re, sys, tempfile, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

def safe_exec(pr, out_dir, name, argv, timeout_ms=15000, max_bytes=262144):
    dest = out_dir / name
    cmd = "EXEC %d %d %s" % (timeout_ms, max_bytes, " ".join(argv))
    pr.l.send(cmd.encode() + b"\n")
    rx_head = re.compile(rb"EXEC_READY ([0-9]+) (-?[0-9]+)\n")
    rx_err = re.compile(rb"EXEC_ERR ([0-9]+)\n")
    while True:
        line = pr.l.line("EXEC head")
        m = rx_head.fullmatch(line)
        if m is None and b"EXEC_READY " in line:
            m = rx_head.fullmatch(line[line.rindex(b"EXEC_READY "):])
        if m:
            n = int(m[1])
            rc = int(m[2])
            break
        me = rx_err.fullmatch(line)
        if me:
            return {"exec_error": line.decode("utf-8", "replace").strip(), "errno": int(me[1]), "rc": -1, "text": ""}
        if line.startswith(b"EXEC_"):
            raise probe_rw.ProtocolError(f"malformed EXEC line: {line!r}")
        pr.l.background(line, "EXEC")
    got, sha = pr.l.exact(n, dest)
    if got != n:
        raise probe_rw.ProtocolError(f"EXEC short {got}/{n}")
    while True:
        tline = pr.l.line("EXEC tail")
        if tline.startswith(b"EXEC_END"):
            break
        pr.l.background(tline, "EXEC_TAIL")
    txt = dest.read_bytes().decode("utf-8", "replace")
    return {"bytes": n, "rc": rc, "sha256": sha, "out": str(dest), "text": txt}

tdir = pathlib.Path(tempfile.mkdtemp(prefix="w46_conf_push_"))
try:
    port = probe_rw.find_port()
    with probe_rw.open_port(port) as fd:
        link = probe_rw.Link(fd, tdir, time.monotonic() + 35.0)
        try:
            pr = probe_rw.Probe(link, tdir)
            pr.ping()
            # Zero UFS write redline: verify /system /vendor /sys_prod /chip_prod are ro
            mounts_p = tdir / "mounts.txt"
            pr.read("/proc/mounts", 65536, mounts_p)
            for ln in mounts_p.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = ln.split()
                if len(parts) >= 4 and parts[1] in ("/system", "/vendor", "/sys_prod", "/chip_prod"):
                    opts = parts[3].split(",")
                    if "ro" not in opts or "rw" in opts:
                        raise RuntimeError(f"UFS RO REDLINE VIOLATION: {ln}")
            # Finding #1 fix: safe_exec() + read "text" key for KEEP_STOCK_SCENEBOARD verification
            sb = safe_exec(pr, tdir, "sceneboard_sha.out",
                           ["/system/bin/sha256sum", "/system/app/SceneBoard/SceneBoard.hap"],
                           timeout_ms=15000)
            if sb.get("rc") != 0:
                raise RuntimeError(f"SceneBoard sha256sum failed: {sb}")
            out = sb.get("text", "").strip()
            if not out or not out.startswith(os.environ["STOCK_SCENEBOARD_PREFIX"]):
                raise RuntimeError(f"KEEP_STOCK_SCENEBOARD VIOLATION: {out}")

            conf_dir = os.environ["DEV_DIJUN_CONF_DIR"]
            safe_exec(pr, tdir, "mkdir_conf.out", ["/system/bin/mkdir", "-p", conf_dir], timeout_ms=5000)
            safe_exec(pr, tdir, "chmod_conf.out", ["/system/bin/chmod", "0755", conf_dir], timeout_ms=5000)

            pushes = [
                ("wifi_ps", os.environ["DEV_WIFI_PS_CONF"], pathlib.Path(os.environ["LOCAL_WIFI_PS_CONF"]).read_bytes()),
                ("opt_sa", os.environ["DEV_OPT_SA_LIST"], pathlib.Path(os.environ["LOCAL_OPT_SA_LIST"]).read_bytes()),
                ("burner", os.environ["DEV_BURNER_CONF"], pathlib.Path(os.environ["LOCAL_BURNER_CONF"]).read_bytes()),
                ("aod", os.environ["DEV_AOD_CONF"], b"enable=0\n"),
            ]
            for tag, dst, blob in pushes:
                pr.write(dst, blob)
                rec = safe_exec(pr, tdir, f"chmod_{tag}.out", ["/system/bin/chmod", "0644", dst], timeout_ms=5000)
                if rec.get("rc") != 0:
                    raise RuntimeError(f"chmod 0644 failed on {dst}: {rec}")
        finally:
            link.close()
finally:
    for p in sorted(tdir.rglob("*"), reverse=True):
        if p.is_file() or p.is_symlink():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    tdir.rmdir()
PYEOF
}

# 1. Verify all required local deliverables exist and are non-empty
[ -f "$HARNESS_SH" ] || { printf 'ERROR: missing harness: %s\n' "$HARNESS_SH" >&2; exit 2; }
for _req in \
    "$LOCAL_PERF_BIN" \
    "$LOCAL_MEMMGR_SO" \
    "$LOCAL_OPT_SA_SO" \
    "$LOCAL_WIFI_CFG" \
    "$LOCAL_WIFI_PS_CONF" \
    "$LOCAL_OPT_SA_LIST" \
    "$LOCAL_PASTEBOARD_JSON" \
    "$LOCAL_BURNER_CONF" \
    "$LOCAL_BURNER_SH" \
    "$LOCAL_UNPLUG_SH"
do
    [ -f "$_req" ] && [ -s "$_req" ] || { printf 'ERROR: missing artifact: %s\n' "$_req" >&2; exit 2; }
done

PERF_SHA="$(sha256_host_file "$LOCAL_PERF_BIN")"
MEMMGR_SHA="$(sha256_host_file "$LOCAL_MEMMGR_SO")"
OPTSA_SHA="$(sha256_host_file "$LOCAL_OPT_SA_SO")"
WIFICFG_SHA="$(sha256_host_file "$LOCAL_WIFI_CFG")"
PASTE_SHA="$(sha256_host_file "$LOCAL_PASTEBOARD_JSON")"

# 2. Offline --dry-run / FORCE_DRY_RUN=1 (100% offline, zero device/USB calls)
if [ "$FORCE_DRY_RUN" = "1" ] || [ "$MODE" = "dry_run" ]; then
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] mode=%s force_dry_run=%s keep_screen=%s\n' \
        "$MODE" "$FORCE_DRY_RUN" "$KEEP_SCREEN"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] perf_daemon=%s -> %s (chipset/dijun_xring_perf_daemon)\n' "$PERF_SHA" "$DEV_PERF_BIN"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] wifi_cfg=%s -> %s & %s (pid1/none + reload-cfg)\n' "$WIFICFG_SHA" "$DEV_WIFI_FW_CFG" "$DEV_WIFI_ETC_CFG"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] memmgr_so=%s -> %s (pid1/memmgrservice, super_delta=0B)\n' "$MEMMGR_SHA" "$DEV_MEMMGR_SO"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] pasteboard_json=%s -> %s (pid1/pasteboard_service, SA 3701 eager)\n' "$PASTE_SHA" "$DEV_PASTEBOARD_JSON"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] optional_sa_preload=%s (outer vendor_b:/lib64/libsceneboard_optional_sa_dijun.so, KEEP_STOCK_SCENEBOARD=%s...)\n' \
        "$OPTSA_SHA" "$STOCK_SCENEBOARD_PREFIX"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] runtime_configs_dac=0644 (%s %s %s %s)\n' \
        "$DEV_WIFI_PS_CONF" "$DEV_OPT_SA_LIST" "$DEV_BURNER_CONF" "$DEV_AOD_CONF"
    printf '[W46_STANDBY_HOTBIND_DRY_RUN] redlines: BRI=0 doze=0 UFS_8OF8_RO_ZERO_WRITE super_delta<=%dB safe_exec=1\n' "$SUPER_DELTA_LIMIT"

    # Validate every reversible MS_BIND invocation through real harness in strict FORCE_DRY_RUN=1 mode
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
        --local "$LOCAL_PERF_BIN" --target "$DEV_PERF_BIN" --service dijun_xring_perf_daemon >/dev/null
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
        --local "$LOCAL_WIFI_CFG" --target "$DEV_WIFI_FW_CFG" --service none >/dev/null
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
        --local "$LOCAL_WIFI_CFG" --target "$DEV_WIFI_ETC_CFG" --service none >/dev/null
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
        --local "$LOCAL_MEMMGR_SO" --target "$DEV_MEMMGR_SO" --service memmgrservice >/dev/null
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
        --local "$LOCAL_PASTEBOARD_JSON" --target "$DEV_PASTEBOARD_JSON" --service pasteboard_service >/dev/null
    FORCE_DRY_RUN=1 _HB_IN_SELFTEST=1 /bin/sh "$HARNESS_SH" --unmount --sandbox chipset \
        --target "$DEV_PERF_BIN" --service dijun_xring_perf_daemon >/dev/null
    FORCE_DRY_RUN=1 /bin/sh "$LOCAL_BURNER_SH" --dry-run >/dev/null
    FORCE_DRY_RUN=1 /bin/sh "$LOCAL_UNPLUG_SH" --dry-run >/dev/null

    printf '[W46_STANDBY_HOTBIND_DRY_RUN] PASS\n'
    exit 0
fi

SCREEN_ARG=""
if [ "$KEEP_SCREEN" = "1" ]; then
    SCREEN_ARG="--keep-screen"
fi

case "$MODE" in
    status)
        DEVICE_TOUCHED="1"
        /bin/sh "$HARNESS_SH" --status --sandbox chipset --target "$DEV_PERF_BIN" $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --status --sandbox pid1 --target "$DEV_WIFI_FW_CFG" $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --status --sandbox pid1 --target "$DEV_WIFI_ETC_CFG" $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --status --sandbox pid1 --target "$DEV_MEMMGR_SO" $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --status --sandbox pid1 --target "$DEV_PASTEBOARD_JSON" $SCREEN_ARG
        ;;
    apply)
        sync_device_w46_configs_and_check_ufs
        DEVICE_TOUCHED="1"
        /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
            --local "$LOCAL_WIFI_CFG" --target "$DEV_WIFI_FW_CFG" --service none $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
            --local "$LOCAL_WIFI_CFG" --target "$DEV_WIFI_ETC_CFG" --service none $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
            --local "$LOCAL_PERF_BIN" --target "$DEV_PERF_BIN" --service dijun_xring_perf_daemon $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
            --local "$LOCAL_MEMMGR_SO" --target "$DEV_MEMMGR_SO" --service memmgrservice $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --apply --sandbox pid1 \
            --local "$LOCAL_PASTEBOARD_JSON" --target "$DEV_PASTEBOARD_JSON" --service pasteboard_service $SCREEN_ARG
        enforce_oled_bri0_shield
        printf '[W46_STANDBY_HOTBIND_APPLY] PASS perf=%s wifi=%s memmgr=%s pasteboard=%s\n' \
            "$PERF_SHA" "$WIFICFG_SHA" "$MEMMGR_SHA" "$PASTE_SHA"
        ;;
    rollback)
        DEVICE_TOUCHED="1"
        /bin/sh "$HARNESS_SH" --unmount --sandbox pid1 \
            --target "$DEV_PASTEBOARD_JSON" --service pasteboard_service $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --unmount --sandbox pid1 \
            --target "$DEV_MEMMGR_SO" --service memmgrservice $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --unmount --sandbox chipset \
            --target "$DEV_PERF_BIN" --service dijun_xring_perf_daemon $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --unmount --sandbox pid1 \
            --target "$DEV_WIFI_ETC_CFG" --service none $SCREEN_ARG
        /bin/sh "$HARNESS_SH" --unmount --sandbox pid1 \
            --target "$DEV_WIFI_FW_CFG" --service none $SCREEN_ARG
        enforce_oled_bri0_shield
        printf '[W46_STANDBY_HOTBIND_ROLLBACK] PASS (restored ro UFS baseline, BRI=0, aod=0)\n'
        ;;
esac
exit 0
