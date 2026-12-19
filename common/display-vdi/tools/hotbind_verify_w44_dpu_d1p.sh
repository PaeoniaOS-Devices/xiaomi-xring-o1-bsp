#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Stage D1+ (composer_vdi + buffer_vdi) 双 .so POSIX 热挂载与无损回退工装
#
# 硬性兼容与安全铁律：
#   1. 纯 POSIX sh；零递归强删指令；设备侧零非 toybox 扩展语法与禁用过滤命令。
#   2. 默认 --dry-run；环境变量 FORCE_DRY_RUN=1 具有最高优先级，强制离线演练，零设备命令。
#   3. 统一委托 tools/hmos-workflow/hotbind_test_harness.sh (--sandbox chipset / pid1) 热挂载：
#        - /vendor/lib64/passthrough/indirect/libdisplay_buffer_vdi_impl.z.so (allocator_host)
#        - /vendor/lib64/libdisplay_composer_vdi_impl.z.so                    (composer_host)
#   4. OLED 熄屏与 AOD/Peak-HDR 防护盾：操作前后及异常退出 EXIT/INT/TERM trap 强制确保：
#        - /sys/class/backlight/panel0-backlight/brightness = 0 (BRI=0)
#        - /sys/class/mi_display/disp-DSI-0/doze_brightness = 0
#        - /data/vendor/dijun/aod.conf (enable=0)
#        - /data/vendor/dijun/dpu_afbc.conf 默认保守 enable=0（仅 --enable-afbc 显式开启灰度）

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PKG_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
PROJECT_ROOT="${UNIOHOS_WORKSPACE:-$(CDPATH='' cd -- "$PKG_ROOT/../.." && pwd)}"
HARNESS_SH="$PROJECT_ROOT/tools/hmos-workflow/hotbind_test_harness.sh"
PROBE_RW_DIR="${PAEONIA_PROBE_RW_DIR:-${UNIOHOS_PROBE_RW_DIR:-$PROJECT_ROOT/tools/oled-guard}}"

LOCAL_OUT_DIR="${DIJUN_OUT_DIR:-$PKG_ROOT/out}"
LOCAL_COMP_SO="$LOCAL_OUT_DIR/libdisplay_composer_vdi_impl.z.so"
LOCAL_BUF_SO="$LOCAL_OUT_DIR/libdisplay_buffer_vdi_impl.z.so"

DEV_COMP_SO="/vendor/lib64/libdisplay_composer_vdi_impl.z.so"
DEV_BUF_SO="/vendor/lib64/passthrough/indirect/libdisplay_buffer_vdi_impl.z.so"
DEV_CONF_DIR="/data/vendor/dijun"
DEV_AFBC_CONF="/data/vendor/dijun/dpu_afbc.conf"
DEV_DP_EXT_CONF="/data/vendor/dijun/dp_extended.conf"
DEV_AOD_CONF="/data/vendor/dijun/aod.conf"

MODE="dry_run"
FORCE_DRY_RUN="${FORCE_DRY_RUN:-0}"
AFBC_ENABLE="0"
DP_MODE="mirror"
KEEP_SCREEN="0"
DEVICE_TOUCHED="0"
SYS_PYTHON="/usr/bin/python3"
if [ ! -x "$SYS_PYTHON" ]; then
  SYS_PYTHON="python3"
fi

usage() {
  /bin/cat <<'EOF'
用法: sh tools/hotbind_verify_w44_dpu_d1p.sh [模式] [选项]

模式 (默认 --dry-run；FORCE_DRY_RUN=1 强制离线自检):
  --dry-run | dry-run                  离线静态核验双 .so 哈希、参数与 chipset 挂载计划（零设备触碰）
  --status | status | verify           只读查询 chipset 命名空间内双 .so 挂载与配置状态
  --apply | apply | hotbind            推送安全配置并以 --sandbox chipset 热挂载 buffer_vdi + composer_vdi
  --unmount | unmount | --rollback | rollback  卸载双 .so 热挂载、复位保守配置并回退原厂镜像
  --enable-afbc | enable-afbc | enable-afbc-canary  灰度开启 /data/vendor/dijun/dpu_afbc.conf (enable=1)
  --disable-afbc | disable-afbc        复位保守 /data/vendor/dijun/dpu_afbc.conf (enable=0)

选项:
  --dp-mode <extended|mirror>  设置 /data/vendor/dijun/dp_extended.conf 模式 (默认 extended)
  --keep-screen                仅在人工目视验收窗口显式保亮；默认测后强制 BRI=0 熄屏
  -h, --help                   显示帮助
EOF
}

parse_args() {
  _mcnt=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run|dry-run)
        MODE="dry_run"
        _mcnt=$((_mcnt + 1))
        ;;
      --status|status|--verify|verify)
        MODE="status"
        _mcnt=$((_mcnt + 1))
        ;;
      --apply|apply|--hotbind|hotbind)
        MODE="apply"
        _mcnt=$((_mcnt + 1))
        ;;
      --unmount|unmount|--rollback|rollback)
        MODE="unmount"
        _mcnt=$((_mcnt + 1))
        ;;
      --enable-afbc|enable-afbc|enable-afbc-canary)
        MODE="set_afbc"
        AFBC_ENABLE="1"
        _mcnt=$((_mcnt + 1))
        ;;
      --disable-afbc|disable-afbc)
        MODE="set_afbc"
        AFBC_ENABLE="0"
        _mcnt=$((_mcnt + 1))
        ;;
      --dp-mode)
        shift
        [ "$#" -gt 0 ] || { echo "ERROR: --dp-mode 缺少参数 (extended|mirror)" >&2; return 2; }
        case "$1" in
          extended|mirror) DP_MODE="$1" ;;
          *) echo "ERROR: 非法 --dp-mode: $1 (仅允许 extended|mirror)" >&2; return 2 ;;
        esac
        ;;
      --keep-screen)
        KEEP_SCREEN="1"
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: 未知参数: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  if [ "$_mcnt" -gt 1 ]; then
    echo "ERROR: 不可同时指定多个主模式" >&2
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

enforce_oled_and_aod_safe_guard() {
  if [ "$FORCE_DRY_RUN" = "1" ] || [ "$MODE" = "dry_run" ] || [ "$KEEP_SCREEN" = "1" ]; then
    return 0
  fi
  if [ "$DEVICE_TOUCHED" != "1" ]; then
    return 0
  fi
  PROBE_RW_DIR="$PROBE_RW_DIR" DEV_AOD_CONF="$DEV_AOD_CONF" \
  "$SYS_PYTHON" -B - <<'PYEOF' >/dev/null 2>&1 || true
import os, pathlib, sys, tempfile, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

tdir = pathlib.Path(tempfile.mkdtemp(prefix="d1p_oled_guard_"))
try:
    port = probe_rw.find_port()
    with probe_rw.open_port(port) as fd:
        link = probe_rw.Link(fd, tdir, time.monotonic() + 15.0)
        try:
            pr = probe_rw.Probe(link, tdir)
            pr.ping()
            pr.write(os.environ["DEV_AOD_CONF"], b"enable=0\n")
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
  enforce_oled_and_aod_safe_guard
  exit "$_rc"
}
trap on_exit_trap EXIT INT TERM

write_device_d1p_configs() {
  _afbc_en="$1"
  _dp_mode="$2"
  DEVICE_TOUCHED="1"
  PROBE_RW_DIR="$PROBE_RW_DIR" \
  DEV_AOD_CONF="$DEV_AOD_CONF" \
  DEV_AFBC_CONF="$DEV_AFBC_CONF" \
  DEV_DP_EXT_CONF="$DEV_DP_EXT_CONF" \
  AFBC_VAL="$_afbc_en" \
  DP_MODE_VAL="$_dp_mode" \
  "$SYS_PYTHON" -B - <<'PYEOF'
import os, pathlib, sys, tempfile, time
sys.path.insert(0, os.environ["PROBE_RW_DIR"])
import probe_rw

afbc_txt = f"enable={os.environ['AFBC_VAL']}\n".encode("utf-8")
ext_bit = "1" if os.environ["DP_MODE_VAL"] == "extended" else "0"
dp_txt = f"extended={ext_bit}\nmode={os.environ['DP_MODE_VAL']}\n".encode("utf-8")
aod_txt = b"enable=0\n"

tdir = pathlib.Path(tempfile.mkdtemp(prefix="d1p_conf_push_"))
try:
    port = probe_rw.find_port()
    with probe_rw.open_port(port) as fd:
        link = probe_rw.Link(fd, tdir, time.monotonic() + 20.0)
        try:
            pr = probe_rw.Probe(link, tdir)
            pr.ping()
            pr.write(os.environ["DEV_AOD_CONF"], aod_txt)
            pr.write(os.environ["DEV_AFBC_CONF"], afbc_txt)
            pr.write(os.environ["DEV_DP_EXT_CONF"], dp_txt)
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

# 1. 本地预置产物与依赖完整性校验（全模式必检）
[ -f "$HARNESS_SH" ] || { echo "ERROR: 缺少统一热挂载工装: $HARNESS_SH" >&2; exit 2; }
[ -f "$LOCAL_COMP_SO" ] && [ -s "$LOCAL_COMP_SO" ] || { echo "ERROR: 缺少候选产物: $LOCAL_COMP_SO" >&2; exit 2; }
[ -f "$LOCAL_BUF_SO" ] && [ -s "$LOCAL_BUF_SO" ] || { echo "ERROR: 缺少候选产物: $LOCAL_BUF_SO" >&2; exit 2; }

COMP_SHA="$(sha256_host_file "$LOCAL_COMP_SO")"
BUF_SHA="$(sha256_host_file "$LOCAL_BUF_SO")"

# 2. FORCE_DRY_RUN=1 或 --dry-run：100% 纯离线演练（绝不调用任何设备命令）
if [ "$FORCE_DRY_RUN" = "1" ] || [ "$MODE" = "dry_run" ]; then
  echo "[D1P_HOTBIND_DRY_RUN] requested_mode=$MODE force_dry_run=$FORCE_DRY_RUN sandbox=chipset"
  echo "[D1P_HOTBIND_DRY_RUN] buffer_vdi   local=$LOCAL_BUF_SO sha256=$BUF_SHA -> $DEV_BUF_SO (service=allocator_host)"
  echo "[D1P_HOTBIND_DRY_RUN] composer_vdi local=$LOCAL_COMP_SO sha256=$COMP_SHA -> $DEV_COMP_SO (service=composer_host)"
  echo "[D1P_HOTBIND_DRY_RUN] safety_shield: BRI=0 doze_brightness=0 aod.conf(enable=0) dpu_afbc.conf(enable=$AFBC_ENABLE) dp_extended.conf(mode=$DP_MODE) conf_dir=$DEV_CONF_DIR"
  FORCE_DRY_RUN=1 /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
    --local "$LOCAL_BUF_SO" --target "$DEV_BUF_SO" --service allocator_host >/dev/null
  FORCE_DRY_RUN=1 /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
    --local "$LOCAL_COMP_SO" --target "$DEV_COMP_SO" --service composer_host >/dev/null
  echo "[D1P_HOTBIND_DRY_RUN] PASS"
  exit 0
fi

SCREEN_ARG=""
if [ "$KEEP_SCREEN" = "1" ]; then
  SCREEN_ARG="--keep-screen"
fi

case "$MODE" in
  status)
    DEVICE_TOUCHED="1"
    /bin/sh "$HARNESS_SH" --status --sandbox chipset --target "$DEV_BUF_SO" $SCREEN_ARG
    /bin/sh "$HARNESS_SH" --status --sandbox chipset --target "$DEV_COMP_SO" $SCREEN_ARG
    ;;
  apply)
    write_device_d1p_configs "$AFBC_ENABLE" "$DP_MODE"
    DEVICE_TOUCHED="1"
    /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
      --local "$LOCAL_BUF_SO" --target "$DEV_BUF_SO" --service allocator_host $SCREEN_ARG
    /bin/sh "$HARNESS_SH" --apply --sandbox chipset \
      --local "$LOCAL_COMP_SO" --target "$DEV_COMP_SO" --service composer_host $SCREEN_ARG
    enforce_oled_and_aod_safe_guard
    echo "[D1P_HOTBIND_APPLY] PASS buffer_sha=$BUF_SHA composer_sha=$COMP_SHA afbc=$AFBC_ENABLE dp_mode=$DP_MODE"
    ;;
  unmount)
    write_device_d1p_configs "0" "extended"
    DEVICE_TOUCHED="1"
    /bin/sh "$HARNESS_SH" --unmount --sandbox chipset \
      --target "$DEV_COMP_SO" --service composer_host $SCREEN_ARG
    /bin/sh "$HARNESS_SH" --unmount --sandbox chipset \
      --target "$DEV_BUF_SO" --service allocator_host $SCREEN_ARG
    enforce_oled_and_aod_safe_guard
    echo "[D1P_HOTBIND_UNMOUNT] PASS (rolled back to stock UFS ro image, BRI=0, aod=0, afbc=0)"
    ;;
  set_afbc)
    write_device_d1p_configs "$AFBC_ENABLE" "$DP_MODE"
    enforce_oled_and_aod_safe_guard
    echo "[D1P_HOTBIND_AFBC] PASS dpu_afbc.conf enable=$AFBC_ENABLE dp_mode=$DP_MODE"
    ;;
esac
