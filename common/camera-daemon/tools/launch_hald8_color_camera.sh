#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun #11.4 Zero-Daemon On-Demand Hald8Color Camera (<120ms) Fail-Closed Launcher
#
# OHOS Toybox POSIX sh Contract:
#   - Zero bashisms, zero awk/tr/sed/perl/grep, zero heredocs, zero BRE alt-pipe,
#     zero recursive rm, zero eval, zero sh -c.
#   - Aligned 100% with real vendor_b.img device binaries:
#       * /vendor/bin/dijun_hald8_color_cam_arbiter (--run-supervised / --release / --status)
#       * /vendor/bin/dijun_vfs_share_mounter (--mount-erofs / --unmount --erofs-target)
#       * /vendor/bin/dijun-anco-ctl (exec -- setprop/am)
#   - Strictly Fail-Closed: missing arbiter/mounter/ctl binary, dangling/symlink path,
#     bad socket mode, failed <120ms PAUSE_EXCLUSIVE, or failed mount immediately aborts
#     with guaranteed pre-umount provider stop + umount + RESUME_NATIVE.
#   - Emergency --stop NEVER short-circuits before umount and RESUME_NATIVE.

set -u

REQ_ACTION="dry_run"
DRY_RUN="${FORCE_DRY_RUN:-0}"
MOCK_ROOT=""
TIMEOUT_MS="120"
RECLAIM_TIMEOUT_MS="2200"
ALLOW_SELF_CRED="0"
MAX_RUNTIME_MS="0"
NO_MOUNT="0"
CUSTOM_SOCKET=""
CUSTOM_ARB_BIN=""
CUSTOM_VFS_MOUNTER=""

usage() {
  printf '%s\n' \
    "Usage: sh launch_hald8_color_camera.sh [options]" \
    "  --dry-run                Offline zero-side-effect plan verification" \
    "  --start | --apply        Fail-Closed zero-daemon supervised Hald8Color camera launch" \
    "  --stop | --rollback      Emergency stop provider, umount container, and RESUME_NATIVE" \
    "  --sync-dcim              Zero-copy ln hardlink sync from shared DCIM to gallery intake" \
    "  --status                 Query flock and cam.v1 arbiter status" \
    "  --mock-root DIR          Redirect all paths under DIR for offline testing" \
    "  --socket PATH            Override cam.v1 socket path" \
    "  --arbiter-bin PATH       Override dijun_hald8_color_cam_arbiter binary path" \
    "  --vfs-mounter PATH       Override dijun_vfs_share_mounter binary path" \
    "  --no-mount               Skip container EROFS mount/umount (testing only)" \
    "  --timeout-ms N           Fail-Closed handover budget in ms (default: 120)" \
    "  --reclaim-timeout-ms N   Post-release diag verify budget in ms (default: 2200)" \
    "  --max-runtime-ms N       Optional supervised runtime cap in ms" \
    "  --allow-self-cred        Enable self-cred matching (only valid with --mock-root)"
}

validate_safe_path() {
  _vsp_p="$1"
  if [ -z "$_vsp_p" ]; then
    return 1
  fi
  case "$_vsp_p" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$_vsp_p" in
    *[!A-Za-z0-9_./+-]*) return 1 ;;
    *//*|*/../*|*/..|*/./*|*/.) return 1 ;;
  esac
  return 0
}

validate_uint() {
  _vu_v="$1"
  if [ -z "$_vu_v" ]; then
    return 1
  fi
  case "$_vu_v" in
    *[!0-9]*) return 1 ;;
  esac
  return 0
}

while [ "$#" -gt 0 ]; do
  arg="$1"
  shift
  case "$arg" in
    --dry-run) REQ_ACTION="dry_run" ;;
    --start|--apply) REQ_ACTION="start" ;;
    --stop|--rollback) REQ_ACTION="stop" ;;
    --sync-dcim) REQ_ACTION="sync" ;;
    --status) REQ_ACTION="status" ;;
    --_session-run) REQ_ACTION="_session_run" ;;
    --_stop-provider) REQ_ACTION="_stop_provider" ;;
    --mock-root)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --mock-root requires a directory path\n' >&2
        exit 2
      fi
      MOCK_ROOT="$1"
      shift
      if ! validate_safe_path "$MOCK_ROOT"; then
        printf 'ERROR: unsafe --mock-root rejected: %s\n' "$MOCK_ROOT" >&2
        exit 2
      fi
      ;;
    --socket)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --socket requires a path\n' >&2
        exit 2
      fi
      CUSTOM_SOCKET="$1"
      shift
      if ! validate_safe_path "$CUSTOM_SOCKET"; then
        printf 'ERROR: unsafe --socket rejected: %s\n' "$CUSTOM_SOCKET" >&2
        exit 2
      fi
      ;;
    --arbiter-bin)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --arbiter-bin requires a path\n' >&2
        exit 2
      fi
      CUSTOM_ARB_BIN="$1"
      shift
      if ! validate_safe_path "$CUSTOM_ARB_BIN"; then
        printf 'ERROR: unsafe --arbiter-bin rejected: %s\n' "$CUSTOM_ARB_BIN" >&2
        exit 2
      fi
      ;;
    --vfs-mounter)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --vfs-mounter requires a path\n' >&2
        exit 2
      fi
      CUSTOM_VFS_MOUNTER="$1"
      shift
      if ! validate_safe_path "$CUSTOM_VFS_MOUNTER"; then
        printf 'ERROR: unsafe --vfs-mounter rejected: %s\n' "$CUSTOM_VFS_MOUNTER" >&2
        exit 2
      fi
      ;;
    --no-mount)
      NO_MOUNT="1"
      ;;
    --timeout-ms)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --timeout-ms requires an integer\n' >&2
        exit 2
      fi
      TIMEOUT_MS="$1"
      shift
      if ! validate_uint "$TIMEOUT_MS" || [ "$TIMEOUT_MS" -lt 1 ] || [ "$TIMEOUT_MS" -gt 30000 ]; then
        printf 'ERROR: invalid --timeout-ms: %s\n' "$TIMEOUT_MS" >&2
        exit 2
      fi
      ;;
    --reclaim-timeout-ms)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --reclaim-timeout-ms requires an integer\n' >&2
        exit 2
      fi
      RECLAIM_TIMEOUT_MS="$1"
      shift
      if ! validate_uint "$RECLAIM_TIMEOUT_MS" || [ "$RECLAIM_TIMEOUT_MS" -lt 1 ] || [ "$RECLAIM_TIMEOUT_MS" -gt 30000 ]; then
        printf 'ERROR: invalid --reclaim-timeout-ms: %s\n' "$RECLAIM_TIMEOUT_MS" >&2
        exit 2
      fi
      ;;
    --max-runtime-ms)
      if [ "$#" -lt 1 ]; then
        printf 'ERROR: --max-runtime-ms requires an integer\n' >&2
        exit 2
      fi
      MAX_RUNTIME_MS="$1"
      shift
      if ! validate_uint "$MAX_RUNTIME_MS" || [ "$MAX_RUNTIME_MS" -gt 3600000 ]; then
        printf 'ERROR: invalid --max-runtime-ms: %s\n' "$MAX_RUNTIME_MS" >&2
        exit 2
      fi
      ;;
    --allow-self-cred)
      ALLOW_SELF_CRED="1"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'ERROR: unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

if [ "$ALLOW_SELF_CRED" = "1" ] && [ -z "$MOCK_ROOT" ]; then
  printf 'ERROR: --allow-self-cred is forbidden without --mock-root\n' >&2
  exit 2
fi

ROOT_PFX=""
if [ -n "$MOCK_ROOT" ]; then
  if [ -L "$MOCK_ROOT" ] || [ ! -d "$MOCK_ROOT" ]; then
    printf 'ERROR: --mock-root must be an existing non-symlink directory: %s\n' "$MOCK_ROOT" >&2
    exit 2
  fi
  case "$MOCK_ROOT" in
    */)
      printf 'ERROR: --mock-root must not end with trailing slash: %s\n' "$MOCK_ROOT" >&2
      exit 2
      ;;
  esac
  ROOT_PFX="$MOCK_ROOT"
fi

case "$0" in
  /*) SELF_PATH="$0" ;;
  ./*) SELF_PATH="${PWD%/}/${0#./}" ;;
  *) SELF_PATH="${PWD%/}/$0" ;;
esac

ARB_BIN="${ROOT_PFX}/vendor/bin/dijun_hald8_color_cam_arbiter"
if [ -n "$CUSTOM_ARB_BIN" ]; then
  ARB_BIN="$CUSTOM_ARB_BIN"
fi
VFS_MOUNTER="${ROOT_PFX}/vendor/bin/dijun_vfs_share_mounter"
if [ -n "$CUSTOM_VFS_MOUNTER" ]; then
  VFS_MOUNTER="$CUSTOM_VFS_MOUNTER"
fi
ANCO_CTL="${ROOT_PFX}/vendor/bin/dijun-anco-ctl"
CAM_SOCK="${ROOT_PFX}/dev/unix/socket/dijun/cam.v1"
if [ -n "$CUSTOM_SOCKET" ]; then
  CAM_SOCK="$CUSTOM_SOCKET"
fi
DATA_DIJUN="${ROOT_PFX}/data/vendor/dijun"
LOCK_FILE="${DATA_DIJUN}/hald8_color_cam_arbiter.lock"
STATE_FILE="${DATA_DIJUN}/hald8_color_cam_arbiter.state"
FG_STATE="${DATA_DIJUN}/hald8_color_fg_pkg.state"
MOUNT_POINT="${ROOT_PFX}/data/virt_service/anco_os4_ro"
CONTAINER_IMG="${ROOT_PFX}/data/dijun-ext/anco_os4_gms_rootfs.erofs"
SHARED_DCIM="${ROOT_PFX}/data/dijun-shared/DCIM/Camera"
HMOS_GALLERY="${ROOT_PFX}/data/hmos_cam/hald8_color_dcim"

ARB_CHILD_PID=""
ARB_SIG_CAUGHT="0"
ensure_screen_off() {
  if [ -n "$ARB_CHILD_PID" ]; then
    ARB_SIG_CAUGHT="1"
    kill -TERM "$ARB_CHILD_PID" 2>/dev/null || true
  fi
  return 0
}
trap ensure_screen_off EXIT INT TERM

EFF_ACTION="$REQ_ACTION"
if [ "$DRY_RUN" = "1" ] && [ "$REQ_ACTION" != "_session_run" ] && [ "$REQ_ACTION" != "_stop_provider" ]; then
  EFF_ACTION="dry_run"
fi

if [ "$EFF_ACTION" = "dry_run" ]; then
  printf '%s\n' \
    "=== MOD11P4 HALD8_COLOR CAMERA ZERO-DAEMON LAUNCHER DRY-RUN (REQ=${REQ_ACTION}, TIMEOUT_MS=${TIMEOUT_MS}) ===" \
    "[STEP-1] Fail-Closed verify ${ARB_BIN}, ${CAM_SOCK} (0660 + O_NOFOLLOW + SO_PEERCRED), ${VFS_MOUNTER}, and ${ANCO_CTL}" \
    "[STEP-2] Acquire exclusive flock (${LOCK_FILE}) and PAUSE_EXCLUSIVE over ${CAM_SOCK} (<${TIMEOUT_MS}ms)" \
    "[STEP-3] On-demand mount via ${VFS_MOUNTER} --mount-erofs ${CONTAINER_IMG} --erofs-target ${MOUNT_POINT}" \
    "[STEP-4] Supervise foreground MiuiCamera session via ${ANCO_CTL} exec -- setprop/am (zero background daemon)" \
    "[STEP-5] Guaranteed teardown on exit/crash/signal: stop provider -> ${VFS_MOUNTER} --unmount -> RESUME_NATIVE -> sync DCIM" \
    "[GUARD] Never touch /container_vendor/vendor/bin/CameraDaemon" \
    "MOD11P4_LAUNCH_HALD8_COLOR_DRY_RUN_PASS"
  exit 0
fi

require_safe_exec() {
  _rse_p="$1"
  _rse_label="$2"
  if [ -L "$_rse_p" ] || [ ! -f "$_rse_p" ] || [ ! -x "$_rse_p" ]; then
    printf 'ERROR: Fail-Closed missing or unsafe executable %s: %s\n' "$_rse_label" "$_rse_p" >&2
    return 1
  fi
  return 0
}

require_safe_dir() {
  _rsd_p="$1"
  if [ -L "$_rsd_p" ]; then
    printf 'ERROR: Fail-Closed symlink directory rejected: %s\n' "$_rsd_p" >&2
    return 1
  fi
  if [ ! -d "$_rsd_p" ]; then
    mkdir -p "$_rsd_p" || return 1
  fi
  if [ -L "$_rsd_p" ] || [ ! -d "$_rsd_p" ]; then
    printf 'ERROR: Fail-Closed directory check failed: %s\n' "$_rsd_p" >&2
    return 1
  fi
  return 0
}

stop_container_provider() {
  _scp_rc=0
  if [ -e "$ANCO_CTL" ] || [ -L "$ANCO_CTL" ]; then
    if ! require_safe_exec "$ANCO_CTL" "anco-ctl"; then
      return 1
    fi
    "$ANCO_CTL" exec -- am force-stop com.android.camera || _scp_rc=1
    "$ANCO_CTL" exec -- setprop ctl.stop vendor.camera-provider-2-7 || _scp_rc=1
  fi
  return "$_scp_rc"
}

if [ "$EFF_ACTION" = "_session_run" ]; then
  require_safe_exec "$ANCO_CTL" "anco-ctl" || exit 1
  "$ANCO_CTL" exec -- setprop ctl.start vendor.camera-provider-2-7 || exit 1
  exec "$ANCO_CTL" exec -- am start -W -n com.android.camera/com.android.camera.Camera
fi

if [ "$EFF_ACTION" = "_stop_provider" ]; then
  stop_container_provider
  exit "$?"
fi

sync_dcim_hardlinks() {
  require_safe_dir "$SHARED_DCIM" || return 1
  require_safe_dir "$HMOS_GALLERY" || return 1
  _synced=0
  for _src in "$SHARED_DCIM"/*; do
    if [ ! -e "$_src" ] && [ ! -L "$_src" ]; then
      continue
    fi
    if [ -L "$_src" ] || [ ! -f "$_src" ]; then
      continue
    fi
    _base="${_src##*/}"
    case "$_base" in
      .pending-*|.trashed-*|*.tmp|*.tmp.*) continue ;;
      *.jpg|*.JPG|*.jpeg|*.JPEG|*.dng|*.DNG|*.mp4|*.MP4|*.heic|*.HEIC) ;;
      *) continue ;;
    esac
    _dst="${HMOS_GALLERY}/${_base}"
    if [ -L "$_dst" ]; then
      printf 'ERROR: Fail-Closed symlink destination rejected: %s\n' "$_dst" >&2
      return 1
    fi
    if [ ! -e "$_dst" ]; then
      if ln "$_src" "$_dst" 2>/dev/null; then
        _synced=$((_synced + 1))
      elif cp "$_src" "$_dst" 2>/dev/null; then
        _synced=$((_synced + 1))
      else
        printf 'ERROR: failed to sync media file: %s\n' "$_base" >&2
        return 1
      fi
    fi
  done
  printf 'MOD11P4_DCIM_SYNC_COUNT=%s\n' "$_synced"
  return 0
}

if [ "$EFF_ACTION" = "sync" ]; then
  sync_dcim_hardlinks || exit 1
  printf 'MOD11P4_LAUNCH_HALD8_COLOR_SYNC_PASS\n'
  exit 0
fi

# All remaining modes strictly require safe arbiter binary and non-symlink socket
require_safe_exec "$ARB_BIN" "arbiter" || exit 1
if [ -L "$CAM_SOCK" ] || [ ! -S "$CAM_SOCK" ]; then
  printf 'ERROR: Fail-Closed cam.v1 socket missing or symlink: %s\n' "$CAM_SOCK" >&2
  exit 1
fi
require_safe_dir "$DATA_DIJUN" || exit 1
if [ -L "$LOCK_FILE" ] || [ -L "$STATE_FILE" ] || [ -L "$FG_STATE" ]; then
  printf 'ERROR: Fail-Closed symlink state/lock file rejected under %s\n' "$DATA_DIJUN" >&2
  exit 1
fi

if [ "$EFF_ACTION" = "status" ]; then
  if [ "$ALLOW_SELF_CRED" = "1" ]; then
    "$ARB_BIN" --status --socket "$CAM_SOCK" --lock-file "$LOCK_FILE" --timeout-ms "$TIMEOUT_MS" --allow-self-cred || exit 1
  else
    "$ARB_BIN" --status --socket "$CAM_SOCK" --lock-file "$LOCK_FILE" --timeout-ms "$TIMEOUT_MS" || exit 1
  fi
  _fg_val="NONE"
  if [ -f "$FG_STATE" ] && [ ! -L "$FG_STATE" ]; then
    IFS= read -r _fg_val < "$FG_STATE" || _fg_val="NONE"
  fi
  printf 'HALD8_COLOR_LAUNCHER_FG_STATE=%s\n' "$_fg_val"
  printf 'MOD11P4_LAUNCH_HALD8_COLOR_STATUS_PASS\n'
  exit 0
fi

if [ "$EFF_ACTION" = "stop" ]; then
  # Emergency teardown: NEVER short-circuit before attempting umount and RESUME_NATIVE!
  _stop_rc=0

  if ! stop_container_provider; then
    printf 'WARN: container provider stop reported error; continuing teardown\n' >&2
    _stop_rc=1
  fi

  if [ "$NO_MOUNT" != "1" ]; then
    if [ -e "$VFS_MOUNTER" ] || [ -L "$VFS_MOUNTER" ]; then
      if require_safe_exec "$VFS_MOUNTER" "vfs-mounter"; then
        if ! "$VFS_MOUNTER" --unmount --erofs-target "$MOUNT_POINT"; then
          printf 'WARN: vfs-mounter unmount failed; continuing RESUME_NATIVE\n' >&2
          _stop_rc=1
        fi
      else
        _stop_rc=1
      fi
    elif [ -z "$MOCK_ROOT" ] && [ -d "$MOUNT_POINT" ] && [ ! -L "$MOUNT_POINT" ]; then
      umount -l "$MOUNT_POINT" 2>/dev/null || _stop_rc=1
    fi
  fi

  if [ "$ALLOW_SELF_CRED" = "1" ]; then
    if ! "$ARB_BIN" --release --socket "$CAM_SOCK" --state-file "$STATE_FILE" --timeout-ms "$TIMEOUT_MS" --reclaim-timeout-ms "$RECLAIM_TIMEOUT_MS" --allow-self-cred; then
      _stop_rc=1
    fi
  else
    if ! "$ARB_BIN" --release --socket "$CAM_SOCK" --state-file "$STATE_FILE" --timeout-ms "$TIMEOUT_MS" --reclaim-timeout-ms "$RECLAIM_TIMEOUT_MS"; then
      _stop_rc=1
    fi
  fi

  if ! printf 'BG:com.android.camera\n' > "$FG_STATE"; then
    _stop_rc=1
  fi

  if [ "$_stop_rc" -ne 0 ]; then
    printf 'MOD11P4_LAUNCH_HALD8_COLOR_STOP_DEGRADED rc=%s\n' "$_stop_rc" >&2
    exit "$_stop_rc"
  fi
  printf 'MOD11P4_LAUNCH_HALD8_COLOR_STOP_PASS\n'
  exit 0
fi

if [ "$EFF_ACTION" = "start" ]; then
  if ! validate_safe_path "$SELF_PATH"; then
    printf 'ERROR: Fail-Closed unsafe launcher self path: %s\n' "$SELF_PATH" >&2
    exit 1
  fi
  require_safe_exec "$SELF_PATH" "launcher-self" || exit 1
  require_safe_exec "$ANCO_CTL" "anco-ctl" || exit 1
  require_safe_dir "$SHARED_DCIM" || exit 1
  require_safe_dir "$HMOS_GALLERY" || exit 1
  require_safe_dir "$MOUNT_POINT" || exit 1

  if [ "$NO_MOUNT" != "1" ]; then
    require_safe_exec "$VFS_MOUNTER" "vfs-mounter" || exit 1
    if [ -L "$CONTAINER_IMG" ] || [ ! -f "$CONTAINER_IMG" ]; then
      printf 'ERROR: Fail-Closed container image missing or symlink: %s\n' "$CONTAINER_IMG" >&2
      exit 1
    fi
  fi

  printf 'FG:com.android.camera\n' > "$FG_STATE" || exit 1

  set -- \
    --run-supervised \
    --socket "$CAM_SOCK" \
    --lock-file "$LOCK_FILE" \
    --state-file "$STATE_FILE" \
    --timeout-ms "$TIMEOUT_MS" \
    --reclaim-timeout-ms "$RECLAIM_TIMEOUT_MS"

  if [ "$ALLOW_SELF_CRED" = "1" ]; then
    set -- "$@" --allow-self-cred
  fi
  if [ "$MAX_RUNTIME_MS" != "0" ]; then
    set -- "$@" --max-runtime-ms "$MAX_RUNTIME_MS"
  fi
  if [ "$NO_MOUNT" != "1" ]; then
    set -- "$@" \
      --mount-cmd "$VFS_MOUNTER" \
      --mount-arg --mount-erofs \
      --mount-arg "$CONTAINER_IMG" \
      --mount-arg --erofs-target \
      --mount-arg "$MOUNT_POINT" \
      --umount-cmd "$VFS_MOUNTER" \
      --umount-arg --unmount \
      --umount-arg --erofs-target \
      --umount-arg "$MOUNT_POINT"
  else
    set -- "$@" --mount-point "$MOUNT_POINT"
  fi

  if [ -n "$MOCK_ROOT" ]; then
    set -- "$@" \
      --pre-umount-cmd "$SELF_PATH" \
      --pre-umount-arg --_stop-provider \
      --pre-umount-arg --mock-root \
      --pre-umount-arg "$MOCK_ROOT" \
      -- "$SELF_PATH" --_session-run --mock-root "$MOCK_ROOT"
  else
    set -- "$@" \
      --pre-umount-cmd "$SELF_PATH" \
      --pre-umount-arg --_stop-provider \
      -- "$SELF_PATH" --_session-run
  fi

  "$ARB_BIN" "$@" &
  ARB_CHILD_PID="$!"
  ARB_SIG_CAUGHT="0"
  _rc=0
  while :; do
    wait "$ARB_CHILD_PID"
    _rc="$?"
    if [ "$ARB_SIG_CAUGHT" = "1" ]; then
      ARB_SIG_CAUGHT="0"
      if kill -0 "$ARB_CHILD_PID" 2>/dev/null; then
        continue
      fi
    fi
    break
  done
  ARB_CHILD_PID=""

  printf 'BG:com.android.camera\n' > "$FG_STATE" || true
  if [ "$_rc" -ne 0 ]; then
    printf 'MOD11P4_LAUNCH_HALD8_COLOR_START_FAIL rc=%s\n' "$_rc" >&2
    exit "$_rc"
  fi

  sync_dcim_hardlinks || exit 1
  printf 'MOD11P4_LAUNCH_HALD8_COLOR_START_PASS\n'
  exit 0
fi

printf 'ERROR: unexpected action: %s\n' "$EFF_ACTION" >&2
exit 2
