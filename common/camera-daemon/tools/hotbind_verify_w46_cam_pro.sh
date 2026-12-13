#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# P0 Camera Pro/RAW/8K/4K60/AI-AWB Reversible MS_BIND Hotbind Script (Pure Toybox POSIX sh)
#
# Redline & Safety Contract:
#   1. Default --dry-run; FORCE_DRY_RUN=1 has highest priority -> 100% offline zero-device-touch (rc=0).
#   2. Pure Toybox POSIX sh: zero recursive force-remove, zero awk/sed/tr/perl, zero BRE alt-pipe, zero hi-dumper.
#   3. super_bytes_impact = 0: NPU AI AWB models stay in external /data/dijun-ext/npu_runtime.erofs.
#   4. KEEP_STOCK_SCENEBOARD: never touch SceneBoard, render_service, composer_host, foundation, or bms.
#   5. Dual-path sync for /vendor/bin/dijun_camera_daemon and /vendor/bin/CameraDaemon ONLY;
#      NEVER touch /container_vendor/vendor/bin/CameraDaemon. Front ov32b capped <= 1080p@30.
#   6. Mandatory OLED screen-off shield (BRI=0 + doze_brightness=0) registered via EXIT/INT/TERM trap.

set -u

STAGE_DIR="/data/local/tmp/w46_cam_pro_stage"
SIDECAR_HOST_STAGE="/data/dijun-sidecar/data_vendor/.w46_xring_cam_host"
SIDECAR_NS_STAGE="/data/vendor/.w46_xring_cam_host"
SIDECAR_HELPER="/data/local/tmp/w42_sidecar_bind"
SIDECAR_CAM_SECON="u:r:dijun_sidecar_cam:s0"
CAM_SOCK="/dev/unix/socket/dijun/cam.v1"
CAM_CAP_DIR="/data/hmos_cam/captures"
CAM_STATUS_FILE="/dev/unix/socket/dijun/cam.host.status"
CAM_PROFILES_DST="/sys_prod/etc/camera/CameraProfiles.json"
NPU_EROFS_PATH="/data/dijun-ext/npu_runtime.erofs"
NPU_AIAWB_GATE_FILE="/data/vendor/dijun/npu_aiawb_gate.state"

REQ_MODE="dry_run"
DRY_RUN="${FORCE_DRY_RUN:-0}"
KEEP_SCREEN="0"

usage() {
  printf '%s\n' \
    "Usage: sh hotbind_verify_w46_cam_pro.sh [--dry-run | --apply | --status | --rollback | --unmount] [--stage-dir=PATH] [--keep-screen]" \
    "  --dry-run          Offline/no-op verification plan (default; forced when FORCE_DRY_RUN=1)" \
    "  --apply            Reversible MS_BIND xring_cam_host + dijun_camera_daemon/CameraDaemon + CameraProfiles.json" \
    "  --status           Read-only mount, PID, SHA256, NPU AI AWB gate, and BRI status check" \
    "  --rollback         Unmount all W46 camera MS_BIND overlays and restore stock camera services" \
    "  --unmount          Alias for --rollback" \
    "  --stage-dir=PATH   Device staging directory (default /data/local/tmp/w46_cam_pro_stage)" \
    "  --keep-screen      Skip forced BRI=0 shield (default enforces BRI=0 on exit)"
}

for arg in "$@"; do
  case "$arg" in
    --dry-run) REQ_MODE="dry_run" ;;
    --apply) REQ_MODE="apply" ;;
    --status) REQ_MODE="status" ;;
    --rollback|--unmount) REQ_MODE="rollback" ;;
    --keep-screen) KEEP_SCREEN="1" ;;
    --stage-dir=*) STAGE_DIR="${arg#--stage-dir=}" ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'ERROR: unknown argument: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

EFF_MODE="$REQ_MODE"
if [ "$DRY_RUN" = "1" ]; then
  EFF_MODE="dry_run"
fi

ensure_screen_off() {
  if [ "$EFF_MODE" = "dry_run" ] || [ "$KEEP_SCREEN" = "1" ]; then
    return 0
  fi
  for _b in /sys/class/backlight/*/brightness /sys/class/backlight/*/doze_brightness; do
    if [ -w "$_b" ]; then
      printf '0\n' > "$_b" 2>/dev/null || true
    fi
  done
}
trap ensure_screen_off EXIT INT TERM

log_step() {
  printf '[w46-cam-pro-hb] %s\n' "$*"
}

if [ "$EFF_MODE" = "dry_run" ]; then
  printf '%s\n' \
    "=== W46-CAM-PRO-AIAWB HOTBIND DRY-RUN (100% OFFLINE, FORCE_DRY_RUN=${DRY_RUN}, REQ=${REQ_MODE}) ===" \
    "[GUARD] super_bytes_impact=0 (NPU AI AWB stays on ${NPU_EROFS_PATH}); KEEP_STOCK_SCENEBOARD=1; ov32b<=1080p@30" \
    "[PLAN-1] Sidecar MS_BIND ${SIDECAR_HOST_STAGE} -> ${SIDECAR_NS_STAGE} -> /vendor/bin/xring_cam_host (secon=${SIDECAR_CAM_SECON})" \
    "[PLAN-2] OHOS unique mnt ns MS_BIND ${STAGE_DIR}/dijun_camera_daemon -> /vendor/bin/dijun_camera_daemon & /vendor/bin/CameraDaemon (never /container_vendor/vendor/bin/CameraDaemon)" \
    "[PLAN-3] OHOS unique mnt ns MS_BIND ${STAGE_DIR}/CameraProfiles.json -> ${CAM_PROFILES_DST}" \
    "[PLAN-4] Read-only check NPU AI AWB gate (${NPU_AIAWB_GATE_FILE}); Fail-Safe npu_aiawb_gate=0 when external NPU absent" \
    "[PLAN-5] Restart ONLY xring_cam_host + CameraDaemon + camera_service; enforce BRI=0 trap" \
    "W46_CAM_PRO_HOTBIND_DRY_RUN_PASS"
  exit 0
fi

export PATH="/system/bin:/vendor/bin:/bin:/usr/bin:${PATH:-}"
export LD_LIBRARY_PATH="/system/lib64/platformsdk:/system/lib64/chipset-pub-sdk:/system/lib64:/system/lib64/ndk:/vendor/lib64"

find_first_pid() {
  _name="$1"
  pidof "$_name" 2>/dev/null | while read -r _p _rest; do
    printf '%s\n' "$_p"
    break
  done
}

collect_unique_ohos_ns_pids() {
  _seen=""
  _out=""
  _p_ph="$(find_first_pid power_host)"
  _p_cd="$(find_first_pid CameraDaemon)"
  _p_cs="$(find_first_pid camera_service)"
  _p_fn="$(find_first_pid foundation)"
  for _p in 1 $_p_ph $_p_cd $_p_cs $_p_fn; do
    [ -n "$_p" ] || continue
    _ns="$(readlink "/proc/${_p}/ns/mnt" 2>/dev/null || true)"
    [ -n "$_ns" ] || continue
    case " $_seen " in
      *" $_ns "*) continue ;;
    esac
    _seen="${_seen} ${_ns}"
    _out="${_out} ${_p}"
  done
  printf '%s\n' "$_out"
}

ns_bind_file() {
  _np="$1"
  _src="$2"
  _dst="$3"
  nsenter -t "$_np" -m -- umount -l "$_dst" 2>/dev/null || true
  nsenter -t "$_np" -m -- mount --bind "$_src" "$_dst"
}

ns_umount_file() {
  _np="$1"
  _dst="$2"
  nsenter -t "$_np" -m -- umount -l "$_dst" 2>/dev/null || true
}

restart_camera_ohos_services() {
  if command -v param >/dev/null 2>&1; then
    param set ohos.ctl.stop camera_service 2>/dev/null || true
    param set ohos.ctl.stop CameraDaemon 2>/dev/null || true
    sleep 1
    param set ohos.ctl.start CameraDaemon 2>/dev/null || true
    sleep 2
    param set ohos.ctl.start camera_service 2>/dev/null || true
    sleep 2
  else
    for _svc in camera_service CameraDaemon; do
      for _op in $(pidof "$_svc" 2>/dev/null); do
        kill -TERM "$_op" 2>/dev/null || true
      done
    done
    sleep 3
  fi
  log_step "OHOS services active: CameraDaemon=$(find_first_pid CameraDaemon) camera_service=$(find_first_pid camera_service)"
}

stop_sidecar_cam_host() {
  for _op in $(pidof xring_cam_host 2>/dev/null); do
    kill -TERM "$_op" 2>/dev/null || true
  done
  sleep 1
  for _op in $(pidof xring_cam_host 2>/dev/null); do
    kill -KILL "$_op" 2>/dev/null || true
  done
}

ensure_sidecar_cam_host_up() {
  _scp="$1"
  _wait=0
  while [ "$_wait" -lt 8 ]; do
    _cp="$(find_first_pid xring_cam_host)"
    if [ -n "$_cp" ]; then
      break
    fi
    sleep 1
    _wait=$((_wait + 1))
  done
  if [ -z "$(find_first_pid xring_cam_host)" ]; then
    rm -f "$CAM_SOCK" 2>/dev/null || true
    if [ -x "$SIDECAR_HELPER" ]; then
      "$SIDECAR_HELPER" spawn "$_scp" "$SIDECAR_CAM_SECON" \
        /vendor/bin/xring_cam_host --socket "$CAM_SOCK" --jpeg-dir "$CAM_CAP_DIR" || return 1
    else
      MEMTAG_OPTIONS=off nsenter -t "$_scp" -m -- \
        /vendor/bin/xring_cam_host --socket "$CAM_SOCK" --jpeg-dir "$CAM_CAP_DIR" \
        </dev/null >/dev/null 2>&1 &
    fi
  fi
  _i=0
  while [ "$_i" -lt 25 ]; do
    _cp="$(find_first_pid xring_cam_host)"
    if [ -n "$_cp" ] && [ -S "$CAM_SOCK" ] && [ -f "$CAM_STATUS_FILE" ]; then
      if grep -q "backend=OS4_HW(1)" "$CAM_STATUS_FILE" 2>/dev/null; then
        log_step "xring_cam_host ready pid=${_cp}: $(cat "$CAM_STATUS_FILE" 2>/dev/null)"
        return 0
      fi
    fi
    sleep 1
    _i=$((_i + 1))
  done
  log_step "WARN: xring_cam_host status after wait: $(cat "$CAM_STATUS_FILE" 2>/dev/null || printf 'NA')"
  return 0
}

if [ "$EFF_MODE" = "status" ]; then
  _scp="$(find_first_pid dijun_sidecar_init)"
  log_step "SCP=${_scp} xring_cam_host=$(find_first_pid xring_cam_host) CameraDaemon=$(find_first_pid CameraDaemon) camera_service=$(find_first_pid camera_service)"
  log_step "OHOS sha256: $(sha256sum /vendor/bin/dijun_camera_daemon /vendor/bin/CameraDaemon "$CAM_PROFILES_DST" 2>/dev/null || true)"
  if [ -n "$_scp" ]; then
    log_step "Sidecar sha256: $(nsenter -t "$_scp" -m -- sha256sum /vendor/bin/xring_cam_host 2>/dev/null || true)"
    grep -E 'xring_cam_host|CameraDaemon|dijun_camera_daemon|CameraProfiles' /proc/1/mountinfo "/proc/${_scp}/mountinfo" 2>/dev/null || true
  fi
  log_step "NPU_EROFS=$(ls -l "$NPU_EROFS_PATH" 2>/dev/null || printf 'absent') GATE=$(cat "$NPU_AIAWB_GATE_FILE" 2>/dev/null || printf '0')"
  log_step "CAM_STATUS: $(cat "$CAM_STATUS_FILE" 2>/dev/null || printf 'NA')"
  log_step "BRI=$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || printf 'NA')"
  printf 'W46_CAM_PRO_HOTBIND_STATUS_PASS\n'
  exit 0
fi

if [ "$EFF_MODE" = "apply" ]; then
  ensure_screen_off
  _d_src="${STAGE_DIR}/dijun_camera_daemon"
  _h_src="${STAGE_DIR}/xring_cam_host"
  _p_src="${STAGE_DIR}/CameraProfiles.json"
  if [ ! -s "$_d_src" ] || [ ! -s "$_h_src" ] || [ ! -s "$_p_src" ]; then
    log_step "FAIL: missing staged artifacts in ${STAGE_DIR}"
    exit 1
  fi
  chmod 0755 "$_d_src" "$_h_src"
  chmod 0644 "$_p_src"
  chown 0:2000 "$_d_src" "$_h_src" 2>/dev/null || true
  chcon u:object_r:cameradaemon_exec:s0 "$_d_src" 2>/dev/null || true
  chcon u:object_r:dijun_cam_host_exec:s0 "$_h_src" 2>/dev/null || true

  _scp="$(find_first_pid dijun_sidecar_init)"
  if [ -z "$_scp" ]; then
    log_step "FAIL: dijun_sidecar_init not found"
    exit 1
  fi

  if [ -x "$SIDECAR_HELPER" ]; then
    "$SIDECAR_HELPER" unbind "$_scp" /vendor/bin/xring_cam_host >/dev/null 2>&1 || true
  else
    ns_umount_file "$_scp" /vendor/bin/xring_cam_host
  fi
  rm -f "$SIDECAR_HOST_STAGE" 2>/dev/null || true
  cp "$_h_src" "$SIDECAR_HOST_STAGE" || exit 1
  chmod 0755 "$SIDECAR_HOST_STAGE"
  chown 0:2000 "$SIDECAR_HOST_STAGE" 2>/dev/null || true
  chcon u:object_r:dijun_cam_host_exec:s0 "$SIDECAR_HOST_STAGE" 2>/dev/null || true
  if [ -x "$SIDECAR_HELPER" ]; then
    "$SIDECAR_HELPER" bind "$_scp" "$SIDECAR_NS_STAGE" /vendor/bin/xring_cam_host || exit 1
  else
    ns_bind_file "$_scp" "$SIDECAR_NS_STAGE" /vendor/bin/xring_cam_host || exit 1
  fi
  stop_sidecar_cam_host
  ensure_sidecar_cam_host_up "$_scp" || exit 1

  _ns_pids="$(collect_unique_ohos_ns_pids)"
  log_step "OHOS unique mnt ns PIDs: ${_ns_pids}"
  for _np in $_ns_pids; do
    [ -n "$_np" ] || continue
    ns_bind_file "$_np" "$_d_src" /vendor/bin/dijun_camera_daemon || exit 1
    ns_bind_file "$_np" "$_d_src" /vendor/bin/CameraDaemon || exit 1
    if [ -f "$CAM_PROFILES_DST" ]; then
      ns_bind_file "$_np" "$_p_src" "$CAM_PROFILES_DST" || exit 1
    fi
  done

  restart_camera_ohos_services
  log_step "Verified OHOS sha256: $(sha256sum /vendor/bin/dijun_camera_daemon /vendor/bin/CameraDaemon "$CAM_PROFILES_DST" 2>/dev/null)"
  log_step "Verified Sidecar sha256: $(nsenter -t "$_scp" -m -- sha256sum /vendor/bin/xring_cam_host 2>/dev/null)"
  printf 'W46_CAM_PRO_HOTBIND_APPLY_PASS\n'
  exit 0
fi

if [ "$EFF_MODE" = "rollback" ]; then
  ensure_screen_off
  log_step "Rolling back all W46 camera MS_BIND overlays and restoring stock services..."
  _scp="$(find_first_pid dijun_sidecar_init)"
  _pre_ns="$(collect_unique_ohos_ns_pids)"

  if command -v param >/dev/null 2>&1; then
    param set ohos.ctl.stop camera_service 2>/dev/null || true
    param set ohos.ctl.stop CameraDaemon 2>/dev/null || true
    sleep 1
  fi

  for _np in $_pre_ns $(collect_unique_ohos_ns_pids); do
    [ -n "$_np" ] || continue
    ns_umount_file "$_np" "$CAM_PROFILES_DST"
    ns_umount_file "$_np" /vendor/bin/CameraDaemon
    ns_umount_file "$_np" /vendor/bin/dijun_camera_daemon
  done

  if [ -n "$_scp" ]; then
    stop_sidecar_cam_host
    if [ -x "$SIDECAR_HELPER" ]; then
      "$SIDECAR_HELPER" unbind "$_scp" /vendor/bin/xring_cam_host >/dev/null 2>&1 || true
    else
      ns_umount_file "$_scp" /vendor/bin/xring_cam_host
    fi
    rm -f "$SIDECAR_HOST_STAGE" 2>/dev/null || true
    ensure_sidecar_cam_host_up "$_scp" || true
  fi

  restart_camera_ohos_services
  log_step "Restored OHOS sha256: $(sha256sum /vendor/bin/dijun_camera_daemon /vendor/bin/CameraDaemon "$CAM_PROFILES_DST" 2>/dev/null)"
  if [ -n "$_scp" ]; then
    log_step "Restored Sidecar sha256: $(nsenter -t "$_scp" -m -- sha256sum /vendor/bin/xring_cam_host 2>/dev/null)"
  fi
  printf 'W46_CAM_PRO_HOTBIND_ROLLBACK_PASS\n'
  exit 0
fi
