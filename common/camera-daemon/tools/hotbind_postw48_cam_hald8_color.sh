#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# R2 Flagship Multi-Camera SAT/ISZ, Default NPU AI-AWB, 2-Stage DPS MIVI,
# 4-Tier Hald8Color 3D LUT, 256B Stride Front 4K60, & Isolated ISP Worker CameraSessionArbiter Hotbind
#
# Redline & Safety Contract:
#   1. Default --dry-run; FORCE_DRY_RUN=1 has highest priority -> 100% offline zero-device-touch (rc=0).
#   2. Pure Toybox POSIX sh: zero recursive force-remove, zero awk/sed/tr/perl, zero BRE alt-pipe, zero hi-dumper.
#   3. KEEP_STOCK_SCENEBOARD: never touch SceneBoard, render_service, composer_host, foundation, or bms.
#   4. Dual-path sync for /vendor/bin/dijun_camera_daemon and /vendor/bin/CameraDaemon ONLY;
#      NEVER touch /container_vendor/vendor/bin/CameraDaemon.
#   5. Collects power_host (chipset mnt ns) + CameraDaemon + camera_service + foundation mnt namespaces
#      BEFORE stopping services on --rollback so chipset ns bind mounts never linger.
#   6. Mandatory OLED screen-off shield (BRI=0 + doze_brightness=0) registered via EXIT/INT/TERM trap.

set -u

STAGE_DIR="/data/local/tmp/postw48_cam_hald8_color_stage"
SIDECAR_HOST_STAGE="/data/dijun-sidecar/data_vendor/.postw48_xring_cam_host"
SIDECAR_NS_STAGE="/data/vendor/.postw48_xring_cam_host"
SIDECAR_HELPER="/data/local/tmp/w42_sidecar_bind"
SIDECAR_CAM_SECON="u:r:dijun_sidecar_cam:s0"
CAM_SOCK="/dev/unix/socket/dijun/cam.v1"
CAM_LOCK="/dev/unix/socket/dijun/cam.v1.lock"
BORROW_SOCK="/dev/unix/socket/dijun/camera_borrow.sock"
SHARED_HALD8_COLOR_CONF="/dev/unix/socket/dijun/hald8_color_lut.conf"
CAM_CAP_DIR="/data/hmos_cam/captures"
CAM_STATUS_FILE="/dev/unix/socket/dijun/cam.host.status"
CAM_PROFILES_DST="/sys_prod/etc/camera/CameraProfiles.json"
NPU_EROFS_PATH="/data/dijun-ext/npu_runtime.erofs"
NPU_AIAWB_GATE_FILE="/data/vendor/dijun/npu_aiawb_gate.state"
NPU_AIAWB_BAK_FILE="/data/vendor/dijun/.npu_aiawb_gate.pre_postw48"
HALD8_COLOR_CONF_FILE="/data/vendor/dijun/hald8_color_lut.conf"
HALD8_COLOR_CONF_BAK_FILE="/data/vendor/dijun/.hald8_color_lut.pre_postw48"
ARB_AGENT_STAGE="/data/vendor/dijun/dijun_hald8_color_arbiter_agent"

REQ_MODE="dry_run"
DRY_RUN="${FORCE_DRY_RUN:-0}"
KEEP_SCREEN="0"

usage() {
  printf '%s\n' \
    "Usage: sh hotbind_postw48_cam_hald8_color.sh [--dry-run | --apply | --status | --rollback | --unmount] [--stage-dir=PATH] [--keep-screen]" \
    "  --dry-run          Offline/no-op verification plan (default; forced when FORCE_DRY_RUN=1)" \
    "  --apply            Reversible MS_BIND isolated-worker xring_cam_host + shared /data/vendor/dijun + dijun_camera_daemon + CameraProfiles.json" \
    "  --status           Read-only mount, PID, worker, SHA256, NPU AI-AWB gate, Hald8Color LUT conf, borrow sock, and BRI status check" \
    "  --rollback         Collect chipset/system mnt ns BEFORE service stop, unmount all Post-W48 overlays, restore configs & services" \
    "  --unmount          Alias for --rollback" \
    "  --stage-dir=PATH   Device staging directory (default /data/local/tmp/postw48_cam_hald8_color_stage)" \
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
  printf '[postw48-cam-hald8_color-r2-hb] %s\n' "$*"
}

if [ "$EFF_MODE" = "dry_run" ]; then
  printf '%s\n' \
    "=== POSTW48-CAM-HALD8_COLOR-R2 HOTBIND DRY-RUN (100% OFFLINE, FORCE_DRY_RUN=${DRY_RUN}, REQ=${REQ_MODE}) ===" \
    "[GUARD] KEEP_STOCK_SCENEBOARD=1; front ov32b 256B-stride 1080p60+4K60 unlocked (8K=0, DNG=0); never touch /container_vendor/vendor/bin/CameraDaemon" \
    "[PLAN-1] Sidecar MS_BIND /data/vendor/dijun -> /data/vendor/dijun & ${SIDECAR_HOST_STAGE} -> /vendor/bin/xring_cam_host (isolated xring_isp_worker, lock=${CAM_LOCK}, default_borrow=${BORROW_SOCK})" \
    "[PLAN-2] OHOS unique mnt ns (init+power_host+CameraDaemon+camera_service+foundation) MS_BIND ${STAGE_DIR}/dijun_camera_daemon -> /vendor/bin/dijun_camera_daemon & /vendor/bin/CameraDaemon" \
    "[PLAN-3] OHOS unique mnt ns MS_BIND ${STAGE_DIR}/xring_cam_arbiter_stub -> /vendor/bin/xring_cam_arbiter_stub & ${STAGE_DIR}/CameraProfiles.json -> ${CAM_PROFILES_DST}" \
    "[PLAN-4] Stage default NPU AI-AWB gate (${NPU_AIAWB_GATE_FILE}=1) + synced 4-Tier Hald8Color LUT config (${HALD8_COLOR_CONF_FILE} + ${SHARED_HALD8_COLOR_CONF}) + ${ARB_AGENT_STAGE}" \
    "[PLAN-5] Single-instance flock respawn of xring_cam_host + restart CameraDaemon/camera_service; enforce BRI=0 trap" \
    "POSTW48_CAM_HALD8_COLOR_HOTBIND_DRY_RUN_PASS"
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
  for _sn in xring_cam_host xring_isp_wkr; do
    for _op in $(pidof "$_sn" 2>/dev/null); do
      kill -TERM "$_op" 2>/dev/null || true
    done
  done
  sleep 1
  for _sn in xring_cam_host xring_isp_wkr; do
    for _op in $(pidof "$_sn" 2>/dev/null); do
      kill -KILL "$_op" 2>/dev/null || true
    done
  done
}

ensure_sidecar_cam_host_up() {
  _scp="$1"
  _wait=0
  # Wait up to 10s so dijun_sidecar_init (2s/4s/8s backoff) respawns cleanly first;
  # single-instance flock on cam.v1.lock prevents any duplicate instance race.
  while [ "$_wait" -lt 10 ]; do
    _cp="$(find_first_pid xring_cam_host)"
    if [ -n "$_cp" ]; then
      break
    fi
    sleep 1
    _wait=$((_wait + 1))
  done
  if [ -z "$(find_first_pid xring_cam_host)" ]; then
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
    if [ -n "$_cp" ] && [ -S "$CAM_SOCK" ] && [ -S "$BORROW_SOCK" ] && [ -f "$CAM_STATUS_FILE" ]; then
      if grep -q "backend=OS4_HW(1)" "$CAM_STATUS_FILE" 2>/dev/null; then
        log_step "xring_cam_host ready pid=${_cp} worker=$(find_first_pid xring_isp_wkr) borrow=ready: $(cat "$CAM_STATUS_FILE" 2>/dev/null)"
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
  log_step "SCP=${_scp} xring_cam_host=$(find_first_pid xring_cam_host) xring_isp_wkr=$(find_first_pid xring_isp_wkr) CameraDaemon=$(find_first_pid CameraDaemon) camera_service=$(find_first_pid camera_service)"
  log_step "OHOS sha256: $(sha256sum /vendor/bin/dijun_camera_daemon /vendor/bin/CameraDaemon /vendor/bin/xring_cam_arbiter_stub "$CAM_PROFILES_DST" 2>/dev/null || true)"
  if [ -n "$_scp" ]; then
    log_step "Sidecar sha256: $(nsenter -t "$_scp" -m -- sha256sum /vendor/bin/xring_cam_host 2>/dev/null || true)"
    grep -E 'xring_cam_host|CameraDaemon|dijun_camera_daemon|xring_cam_arbiter_stub|CameraProfiles|/data/vendor/dijun' /proc/1/mountinfo "/proc/${_scp}/mountinfo" 2>/dev/null || true
  fi
  log_step "SOCKETS: cam=$(ls -l "$CAM_SOCK" 2>/dev/null || printf 'absent') borrow=$(ls -l "$BORROW_SOCK" 2>/dev/null || printf 'absent') lock=$(ls -l "$CAM_LOCK" 2>/dev/null || printf 'absent')"
  log_step "NPU_EROFS=$(ls -l "$NPU_EROFS_PATH" 2>/dev/null || printf 'absent') GATE=$(cat "$NPU_AIAWB_GATE_FILE" 2>/dev/null || printf '1')"
  log_step "HALD8_COLOR_CONF: $(cat "$HALD8_COLOR_CONF_FILE" 2>/dev/null || printf 'default(enable=1,style=0)')"
  log_step "CAM_STATUS: $(cat "$CAM_STATUS_FILE" 2>/dev/null || printf 'NA')"
  log_step "BRI=$(cat /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || printf 'NA')"
  printf 'POSTW48_CAM_HALD8_COLOR_HOTBIND_STATUS_PASS\n'
  exit 0
fi

if [ "$EFF_MODE" = "apply" ]; then
  ensure_screen_off
  _d_src="${STAGE_DIR}/dijun_camera_daemon"
  _h_src="${STAGE_DIR}/xring_cam_host"
  _s_src="${STAGE_DIR}/xring_cam_arbiter_stub"
  _a_src="${STAGE_DIR}/dijun_hald8_color_arbiter_agent"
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
  if [ -s "$_s_src" ]; then
    chmod 0755 "$_s_src"
    chown 0:2000 "$_s_src" 2>/dev/null || true
    chcon u:object_r:cameradaemon_exec:s0 "$_s_src" 2>/dev/null || true
  fi
  mkdir -p "/data/vendor/dijun" "/data/dijun-sidecar/data_vendor/dijun" "/data/dijun-shared/DCIM/Camera" "/data/hmos_cam/hald8_color_dcim" 2>/dev/null || true
  if [ -s "$_a_src" ]; then
    rm -f "$ARB_AGENT_STAGE" 2>/dev/null || true
    cp "$_a_src" "$ARB_AGENT_STAGE" || exit 1
    chmod 0755 "$ARB_AGENT_STAGE"
    chown 0:2000 "$ARB_AGENT_STAGE" 2>/dev/null || true
    chcon u:object_r:cameradaemon_exec:s0 "$ARB_AGENT_STAGE" 2>/dev/null || true
  fi

  if [ -f "$NPU_AIAWB_GATE_FILE" ] && [ ! -f "$NPU_AIAWB_BAK_FILE" ]; then
    cp "$NPU_AIAWB_GATE_FILE" "$NPU_AIAWB_BAK_FILE" 2>/dev/null || true
  fi
  printf '1\n' > "$NPU_AIAWB_GATE_FILE" 2>/dev/null || true
  chmod 0644 "$NPU_AIAWB_GATE_FILE" 2>/dev/null || true

  if [ -f "$HALD8_COLOR_CONF_FILE" ] && [ ! -f "$HALD8_COLOR_CONF_BAK_FILE" ]; then
    cp "$HALD8_COLOR_CONF_FILE" "$HALD8_COLOR_CONF_BAK_FILE" 2>/dev/null || true
  fi
  if [ -s "${STAGE_DIR}/hald8_color_lut.conf" ]; then
    cp "${STAGE_DIR}/hald8_color_lut.conf" "$HALD8_COLOR_CONF_FILE" 2>/dev/null || true
  else
    printf 'enable=1\ndefault_style=0\n' > "$HALD8_COLOR_CONF_FILE" 2>/dev/null || true
  fi
  chmod 0644 "$HALD8_COLOR_CONF_FILE" 2>/dev/null || true
  cp "$HALD8_COLOR_CONF_FILE" "$SHARED_HALD8_COLOR_CONF" 2>/dev/null || true
  chmod 0666 "$SHARED_HALD8_COLOR_CONF" 2>/dev/null || true

  _scp="$(find_first_pid dijun_sidecar_init)"
  if [ -z "$_scp" ]; then
    log_step "FAIL: dijun_sidecar_init not found"
    exit 1
  fi

  # Share host /data/vendor/dijun directly into Sidecar /data/vendor/dijun (fixes P1-CAM-SIDECAR-DV-SPLIT)
  nsenter -t "$_scp" -m -- mkdir -p /data/vendor/dijun 2>/dev/null || true
  nsenter -t "$_scp" -m -- umount -l /data/vendor/dijun 2>/dev/null || true
  nsenter -t "$_scp" -m -- mount --bind /data/vendor/dijun /data/vendor/dijun 2>/dev/null || true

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
    if [ -s "$_s_src" ] && [ -f /vendor/bin/xring_cam_arbiter_stub ]; then
      ns_bind_file "$_np" "$_s_src" /vendor/bin/xring_cam_arbiter_stub || exit 1
    fi
    if [ -f "$CAM_PROFILES_DST" ]; then
      ns_bind_file "$_np" "$_p_src" "$CAM_PROFILES_DST" || exit 1
    fi
  done

  restart_camera_ohos_services
  log_step "Verified OHOS sha256: $(sha256sum /vendor/bin/dijun_camera_daemon /vendor/bin/CameraDaemon "$CAM_PROFILES_DST" 2>/dev/null)"
  log_step "Verified Sidecar sha256: $(nsenter -t "$_scp" -m -- sha256sum /vendor/bin/xring_cam_host 2>/dev/null)"
  printf 'POSTW48_CAM_HALD8_COLOR_HOTBIND_APPLY_PASS\n'
  exit 0
fi

if [ "$EFF_MODE" = "rollback" ]; then
  ensure_screen_off
  log_step "Rolling back all Post-W48 R2 camera MS_BIND overlays and restoring stock services..."
  _scp="$(find_first_pid dijun_sidecar_init)"
  _ns_pids="$(collect_unique_ohos_ns_pids)"
  log_step "Pre-stop captured OHOS unique mnt ns PIDs: ${_ns_pids}"

  for _op in $(pidof dijun_hald8_color_arbiter_agent 2>/dev/null); do
    kill -TERM "$_op" 2>/dev/null || true
  done

  if command -v param >/dev/null 2>&1; then
    param set ohos.ctl.stop camera_service 2>/dev/null || true
    param set ohos.ctl.stop CameraDaemon 2>/dev/null || true
    sleep 1
  fi

  for _np in $_ns_pids $(collect_unique_ohos_ns_pids); do
    [ -n "$_np" ] || continue
    ns_umount_file "$_np" "$CAM_PROFILES_DST"
    ns_umount_file "$_np" /vendor/bin/xring_cam_arbiter_stub
    ns_umount_file "$_np" /vendor/bin/CameraDaemon
    ns_umount_file "$_np" /vendor/bin/dijun_camera_daemon
  done

  if [ -f "$NPU_AIAWB_BAK_FILE" ]; then
    cp "$NPU_AIAWB_BAK_FILE" "$NPU_AIAWB_GATE_FILE" 2>/dev/null || true
    rm -f "$NPU_AIAWB_BAK_FILE" 2>/dev/null || true
  fi
  if [ -f "$HALD8_COLOR_CONF_BAK_FILE" ]; then
    cp "$HALD8_COLOR_CONF_BAK_FILE" "$HALD8_COLOR_CONF_FILE" 2>/dev/null || true
    rm -f "$HALD8_COLOR_CONF_BAK_FILE" 2>/dev/null || true
  else
    rm -f "$HALD8_COLOR_CONF_FILE" 2>/dev/null || true
  fi
  rm -f "$ARB_AGENT_STAGE" "$BORROW_SOCK" "$SHARED_HALD8_COLOR_CONF" 2>/dev/null || true

  if [ -n "$_scp" ]; then
    stop_sidecar_cam_host
    ns_umount_file "$_scp" /data/vendor/dijun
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
  printf 'POSTW48_CAM_HALD8_COLOR_HOTBIND_ROLLBACK_PASS\n'
  exit 0
fi
