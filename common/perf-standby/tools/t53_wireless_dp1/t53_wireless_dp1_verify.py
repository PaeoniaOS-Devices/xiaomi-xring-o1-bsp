#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""P0-8 (T53) Wireless hdc Physical DP-1 Acceptance Verifier (Wave L1 Plan 1A R2).

Hardening (R2):
  - _hdc_shell appends a random echo sentinel and checks both subprocess rc==0 and sentinel rc==0.
  - T53_PROBE_SCRIPT is 100% pure POSIX/toybox (zero awk, paste, tr, GNU \\b; safe grep -c).
  - Independent verification of DP_Speaker_Out, DEVICE_TYPE_DP, PIN_OUT_DP; MI2S0 matches On|1.
  - collect_live_bundle measures real monotonic unplug_exit_ms from connected->disconnected edge
    to DP_WS_ALIVE==0 (fails with -1 if daemon was never seen active while connected).
  - bri_zero_write_disabled is strictly fail-closed AND verifies live BRI_NOW > 0.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
DEFAULT_MOCK_FILE = HERE / "t53_mock_fixtures.json"
STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_BLOCKED_HW = "BLOCKED_HW"

STAGE_ORDER = (
    "escape_hatch",
    "hotplug_drm",
    "edid_and_hmos7_params",
    "dp_audio_mi2s0",
    "bypass_and_zero_resident",
)

T53_PROBE_SCRIPT = r"""
_safe_cnt() {
  _v="$1"
  case "$_v" in ''|*[!0-9]*) _v=0 ;; esac
  printf '%s' "$_v"
}
printf 'MODEL=%s\n' "$(param get const.product.model 2>/dev/null || printf 'unknown')"
printf 'WLAN_OPER=%s\n' "$(head -n 1 /sys/class/net/wlan0/operstate 2>/dev/null || printf 'down')"
_tcp_c="$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -aE ' 0A ' | grep -acE ':15B3 |:2206 |:0016 |:1F56 |:46A8 ' || true)"
printf 'TCP_LISTEN_DBG=%s\n' "$(_safe_cnt "$_tcp_c")"
_dc=''
for _p in /sys/class/drm/card*-DP-1; do if [ -d "$_p" ]; then _dc="$_p"; break; fi; done
if [ -n "$_dc" ]; then
  printf 'DP_CONN=%s\n' "${_dc##*/}"
  printf 'DP_STATUS=%s\n' "$(head -n 1 "$_dc/status" 2>/dev/null || printf 'unknown')"
  printf 'DP_ENABLED=%s\n' "$(head -n 1 "$_dc/enabled" 2>/dev/null || printf 'unknown')"
  _modes=''
  _mn=0
  if [ -r "$_dc/modes" ]; then
    while IFS= read -r _m; do
      [ -n "$_m" ] || continue
      if [ -n "$_modes" ]; then _modes="${_modes},${_m}"; else _modes="$_m"; fi
      _mn=$((_mn + 1))
      [ "$_mn" -ge 8 ] && break
    done < "$_dc/modes"
  fi
  printf 'DP_MODES=%s\n' "$_modes"
  _eb="$(wc -c < "$_dc/edid" 2>/dev/null || printf '0')"
  _eb="${_eb##* }"
  printf 'DP_EDID_BYTES=%s\n' "$(_safe_cnt "$_eb")"
  _eh='none'
  if [ -r "$_dc/edid" ] && command -v sha256sum >/dev/null 2>&1; then
    _raw_h="$(sha256sum "$_dc/edid" 2>/dev/null || true)"
    _eh="${_raw_h%% *}"
    [ -n "$_eh" ] || _eh='none'
  fi
  printf 'DP_EDID_SHA256=%s\n' "$_eh"
else
  printf 'DP_CONN=missing\nDP_STATUS=missing\nDP_ENABLED=disabled\nDP_MODES=\nDP_EDID_BYTES=0\nDP_EDID_SHA256=none\n'
fi
_dcnt="$(ps -eo stat 2>/dev/null | grep -acE '^D' || true)"
printf 'D_STATE_CNT=%s\n' "$(_safe_cnt "$_dcnt")"
_ocnt="$(dmesg 2>/dev/null | grep -acE 'Kernel panic|Oops|Internal error|BUG:|CFI failure' || true)"
printf 'OOPS_CNT=%s\n' "$(_safe_cnt "$_ocnt")"
_dpcd="$(dmesg 2>/dev/null | grep -acE 'drm_dp_dpcd_read_link_status.*(fail|err)|dpcd.*-[0-9]+|link training failed' || true)"
printf 'DPCD_ERR_CNT=%s\n' "$(_safe_cnt "$_dpcd")"
_fto="$(dmesg 2>/dev/null | grep -acE 'flip_done timed out|vblank wait timed out' || true)"
printf 'FLIP_TIMEOUT_CNT=%s\n' "$(_safe_cnt "$_fto")"
_hcb="$(hilog -x 2>/dev/null | grep -acE 'HotPlugCallback.*dev=1|dev=1.*HotPlug' || true)"
printf 'HOTPLUG_CB_DEV1=%s\n' "$(_safe_cnt "$_hcb")"
printf 'SYS_CAST_BUNDLE=%s\n' "$(grep -aE '<castBundleName>' /system/etc/window/resources/display_manager_config.xml 2>/dev/null | head -n 1 || true)"
printf 'SYSPROD_CAST_BUNDLE=%s\n' "$(grep -aE '<castBundleName>' /sys_prod/etc/window/resources/display_manager_config.xml 2>/dev/null | head -n 1 || true)"
printf 'SYS_CAST_ABILITY=%s\n' "$(grep -aE '<castAbilityName>' /system/etc/window/resources/display_manager_config.xml 2>/dev/null | head -n 1 || true)"
printf 'SYSPROD_CAST_ABILITY=%s\n' "$(grep -aE '<castAbilityName>' /sys_prod/etc/window/resources/display_manager_config.xml 2>/dev/null | head -n 1 || true)"
printf 'P_EXPAND=%s\n' "$(param get persist.display.expand.enabled 2>/dev/null || printf 'unset')"
printf 'P_PCMODE_SW=%s\n' "$(param get const.window.support_window_pcmode_switch 2>/dev/null || printf 'unset')"
printf 'P_EXT_LIST=%s\n' "$(param get const.settings.extend_display_function_list 2>/dev/null || printf 'unset')"
printf 'P_SUPPORT_EXPAND=%s\n' "$(param get const.settings.support_expand 2>/dev/null || printf 'unset')"
printf 'P_VTP_ENABLED=%s\n' "$(param get const.systemui.virtualtouchpad_enabled 2>/dev/null || printf 'unset')"
printf 'P_VTP_ISEXPAND=%s\n' "$(param get persist.virtualtouchpad.isexpand 2>/dev/null || printf 'unset')"
printf 'PKG_HUAWEICAST=%s\n' "$([ -f /system/app/HuaweiCast/HuaweiCast.hap ] && printf '1' || printf '0')"
printf 'PKG_PCMODE=%s\n' "$([ -f /system/app/SceneBoard/pcmode.hsp ] && printf '1' || printf '0')"
printf 'PKG_VTP=%s\n' "$([ -f /system/app/SceneBoard/virtualtouchpad.hsp ] && printf '1' || printf '0')"
_an="$(grep -acE 'DP_Speaker_Out' /vendor/etc/audio/audio_policy_config.xml 2>/dev/null || true)"
_at="$(grep -acE 'DEVICE_TYPE_DP' /vendor/etc/audio/audio_policy_config.xml 2>/dev/null || true)"
_ap="$(grep -acE 'PIN_OUT_DP' /vendor/etc/audio/audio_policy_config.xml 2>/dev/null || true)"
printf 'DP_AUDIO_DEV_NAME=%s\n' "$(_safe_cnt "$_an")"
printf 'DP_AUDIO_DEV_TYPE=%s\n' "$(_safe_cnt "$_at")"
printf 'DP_AUDIO_PIN=%s\n' "$(_safe_cnt "$_ap")"
_dstate=''
if [ -r /data/vendor/dijun/dp_audio.state ]; then
  while IFS= read -r _s; do
    [ -n "$_s" ] || continue
    if [ -n "$_dstate" ]; then _dstate="${_dstate},${_s}"; else _dstate="$_s"; fi
  done < /data/vendor/dijun/dp_audio.state
fi
[ -n "$_dstate" ] || _dstate='missing'
printf 'DP_AUDIO_STATE=%s\n' "$_dstate"
printf 'DP_AUDIO_POLICY_CONF=%s\n' "$([ -f /data/vendor/dijun/dp_audio_policy.conf ] && printf '1' || printf '0')"
_m2s="$(tinymix 2>/dev/null | grep -aE 'XR_MI2S0_RX' | grep -acE '(>(On|1)([[:space:]]|$)|^[^>]*[[:space:]:](On|1)([[:space:]]|$))' || true)"
printf 'MI2S0_ACTIVE=%s\n' "$(_safe_cnt "$_m2s")"
printf 'SMART_CHG_MODE=%s\n' "$(head -n 1 /data/vendor/dijun_smart_chg.mode 2>/dev/null || printf 'missing')"
printf 'DP_WS_STATUS=%s\n' "$(head -n 1 /data/vendor/dijun/fusion/dp_workstation.status 2>/dev/null || printf 'missing')"
_wsa="$(ps -ef 2>/dev/null | grep -aE 'dijun_dp_workstation_daemon' | grep -vacE 'grep' || true)"
printf 'DP_WS_ALIVE=%s\n' "$(_safe_cnt "$_wsa")"
printf 'BRI_NOW=%s\n' "$(head -n 1 /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || printf '-1')"
"""


def is_wireless_hdc_serial(serial: str) -> bool:
    s = serial.strip()
    if ":" not in s:
        return False
    host, port = s.rsplit(":", 1)
    host = host.strip("[]")
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.match(r"^[A-Za-z0-9.-]+$", host))


def redact_serial(serial: str) -> str:
    h = hashlib.sha256(serial.encode("utf-8")).hexdigest()[:10]
    return f"redacted-{h}"


def _kv_to_dict(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _safe_int(val: Any, default: int = -1) -> int:
    s = str(val).strip()
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s)
    return default


def _is_allowed_pcmode_switch_ep(ep: dict[str, Any]) -> bool:
    if "const.window.support_window_pcmode_switch" not in ep:
        return True
    raw = ep["const.window.support_window_pcmode_switch"]
    if not isinstance(raw, str):
        return False
    if raw == "unset":
        return True
    s = raw.strip()
    while len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s == "false"


def evaluate_t53_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Evaluate all 6 T53 stages strictly against a structured measurement bundle."""
    serial = str(bundle.get("serial", ""))
    wireless = is_wireless_hdc_serial(serial)
    allow_usb_preflight = bool(bundle.get("allow_usb_preflight", False))
    stages: dict[str, dict[str, Any]] = {}
    hard_fails: list[str] = []
    blockers: list[str] = []

    def rec(name: str, verdict: str, checks: list[tuple[str, bool, str]], reason: str = "") -> None:
        failed = [m for _k, ok, m in checks if not ok]
        stages[name] = {
            "verdict": verdict,
            "reason": reason or (";".join(failed) if failed else "ok"),
            "passed": sum(1 for _k, ok, _m in checks if ok),
            "total": len(checks),
            "failed_checks": failed,
        }
        if verdict == STATUS_FAIL:
            hard_fails.append(f"{name}:{stages[name]['reason']}")
        elif verdict == STATUS_BLOCKED_HW:
            blockers.append(f"{name}:{stages[name]['reason']}")

    # Stage 1: escape_hatch
    esc = bundle.get("escape_hatch", {})
    esc_checks = [
        ("wlan0_up", esc.get("wlan0_operstate") == "up", "wlan0_not_up"),
        ("tcp_dbg_listener", _safe_int(esc.get("tcp_dbg_listeners", 0), 0) >= 1, "no_debug_tcp_listener_5555_8710_22"),
        ("wireless_serial", wireless, "requires_wireless_hdc_serial"),
    ]
    if not wireless and not allow_usb_preflight:
        rec("escape_hatch", STATUS_BLOCKED_HW, esc_checks, "requires_wireless_hdc_for_typec_dp1")
    elif not wireless and allow_usb_preflight:
        rec("escape_hatch", STATUS_BLOCKED_HW, esc_checks, "usb_preflight_only")
    else:
        ok = all(c[1] for c in esc_checks)
        rec("escape_hatch", STATUS_PASS if ok else STATUS_FAIL, esc_checks)

    # Stage 2: hotplug_drm
    hp = bundle.get("hotplug_drm", {})
    states = list(hp.get("states", []))
    transitions = sum(1 for a, b in zip(states, states[1:]) if a != b)
    any_connected = any(s == "connected" for s in states)
    hp_checks = [
        ("connector_dp1", str(hp.get("connector", "")).endswith("-DP-1"), "missing_dp1_connector"),
        ("oops_zero", _safe_int(hp.get("oops_count", -1)) == 0, f"oops_nonzero:{hp.get('oops_count')}"),
        ("d_state_zero", _safe_int(hp.get("d_state_count", -1)) == 0, f"d_state_nonzero:{hp.get('d_state_count')}"),
        ("dpcd_err_zero", _safe_int(hp.get("dpcd_err_count", -1)) == 0, f"dpcd_err:{hp.get('dpcd_err_count')}"),
        ("flip_timeout_zero", _safe_int(hp.get("flip_timeout_count", -1)) == 0, f"flip_timeout:{hp.get('flip_timeout_count')}"),
        ("hotplug_cb_dev1", _safe_int(hp.get("hotplug_cb_dev1_count", 0), 0) >= 1, "missing_HotPlugCallback_dev1"),
        ("connected_enabled", bool(hp.get("connected_enabled", False)), "dp1_not_enabled_when_connected"),
        ("transitions_ge2", transitions >= 2, f"hotplug_transitions_lt_2:{transitions}"),
    ]
    if not any_connected and _safe_int(hp.get("oops_count", 0)) == 0 and _safe_int(hp.get("dpcd_err_count", 0)) == 0:
        rec("hotplug_drm", STATUS_BLOCKED_HW, hp_checks, "dp1_monitor_not_attached")
    else:
        ok = all(c[1] for c in hp_checks)
        rec("hotplug_drm", STATUS_PASS if ok else STATUS_FAIL, hp_checks)

    # Stage 3: edid_and_hmos7_params
    ep = bundle.get("edid_and_hmos7_params", {})
    modes = list(ep.get("modes", []))
    ep_checks = [
        ("edid_bytes_ge128", _safe_int(ep.get("edid_bytes", 0), 0) >= 128, "edid_len_lt_128"),
        ("edid_no_raw_blob", "edid_raw_b64" not in ep and "edid_raw_hex" not in ep, "raw_edid_blob_forbidden"),
        ("mode_4k60_present", any("3840x2160" in m for m in modes), "missing_3840x2160_mode"),
        ("pkg_huaweicast", bool(ep.get("pkg_huaweicast", False)), "missing_HuaweiCast_hap"),
        ("pkg_pcmode", bool(ep.get("pkg_pcmode", False)), "missing_pcmode_hsp"),
        ("pkg_vtp", bool(ep.get("pkg_virtualtouchpad", False)), "missing_virtualtouchpad_hsp"),
        ("sys_cast_bundle", ep.get("sys_cast_bundle") == "com.huawei.hmos.huaweicast", "sys_missing_castBundleName"),
        ("sysprod_cast_bundle", ep.get("sysprod_cast_bundle") == "com.huawei.hmos.huaweicast", "sysprod_missing_castBundleName"),
        ("sys_cast_ability", ep.get("sys_cast_ability") == "CastSourceServiceAbility", "sys_missing_castAbilityName"),
        ("sysprod_cast_ability", ep.get("sysprod_cast_ability") == "CastSourceServiceAbility", "sysprod_missing_castAbilityName"),
        ("expand_eq_1", ep.get("persist.display.expand.enabled") == "1", f"expand_bad:{ep.get('persist.display.expand.enabled')}"),
        ("pcmode_sw_strict_allowlist", _is_allowed_pcmode_switch_ep(ep), f"forbidden_pcmode_switch:{ep.get('const.window.support_window_pcmode_switch')}"),
        ("ext_list_4", ep.get("const.settings.extend_display_function_list") == "4", f"ext_list_bad:{ep.get('const.settings.extend_display_function_list')}"),
        ("support_expand_true", ep.get("const.settings.support_expand") == "true", "support_expand_not_true"),
        ("vtp_enabled_true", ep.get("const.systemui.virtualtouchpad_enabled") == "true", "vtp_enabled_not_true"),
        ("vtp_isexpand_not_false", ep.get("persist.virtualtouchpad.isexpand") != "false", "vtp_isexpand_stuck_false"),
    ]
    rec("edid_and_hmos7_params", STATUS_PASS if all(c[1] for c in ep_checks) else STATUS_FAIL, ep_checks)

    # Stage 4: dp_audio_mi2s0
    au = bundle.get("dp_audio_mi2s0", {})
    au_checks = [
        ("dp_speaker_out_policy", bool(au.get("policy_has_dp_speaker_out", False)), "missing_DP_Speaker_Out_in_audio_policy"),
        ("dp_device_type", au.get("policy_device_type") == "DEVICE_TYPE_DP", "missing_DEVICE_TYPE_DP"),
        ("dp_pin_out", au.get("policy_pin", "PIN_OUT_DP") == "PIN_OUT_DP", "missing_PIN_OUT_DP"),
        ("dp_audio_policy_conf", bool(au.get("dp_audio_policy_conf_present", False)), "missing_dp_audio_policy_conf"),
        ("dp_audio_connected", _safe_int(au.get("state_connected", 0), 0) == 1, "dp_audio_state_not_connected"),
        ("dp_audio_sink", _safe_int(au.get("state_audio_sink", 0), 0) == 1, "dp_audio_sink_not_1"),
        ("mi2s0_active", bool(au.get("mi2s0_rx_active", False)), "XR_MI2S0_RX_not_active"),
    ]
    rec("dp_audio_mi2s0", STATUS_PASS if all(c[1] for c in au_checks) else STATUS_FAIL, au_checks)

    # Stage 5: bypass_and_zero_resident (fail-closed on bri_zero, plugged BRI, and min BRI across all snapshots)
    bp = bundle.get("bypass_and_zero_resident", {})
    bri_now = _safe_int(bp.get("bri_now", -1), -1)
    bri_plugged = _safe_int(bp.get("bri_plugged", bri_now), -1)
    bri_min = _safe_int(bp.get("bri_min_all_snapshots", min(bri_now, bri_plugged)), -1)
    bri_samples = bp.get("bri_samples")
    samples_ok = (
        (not isinstance(bri_samples, list))
        or (len(bri_samples) > 0 and all(_safe_int(x, -1) > 0 for x in bri_samples))
    )
    unplug_ms = _safe_int(bp.get("unplug_exit_ms", -1), -1)
    unplug_fail_reason = (
        f"unplug_exit_gt_3000ms:{bp.get('unplug_exit_ms')}"
        if unplug_ms > 3000
        else f"unplug_exit_invalid:{bp.get('unplug_exit_ms')}"
    )
    bp_checks = [
        ("bypass_plugged_dp", bp.get("smart_chg_while_plugged") == "dp", f"smart_chg_plugged_not_dp:{bp.get('smart_chg_while_plugged')}"),
        ("bypass_restored", bp.get("smart_chg_after_unplug") not in ("", None, "missing", "dp", "bypass80"), "smart_chg_not_restored"),
        ("unplug_exit_le_3s", 0 <= unplug_ms <= 3000, unplug_fail_reason),
        ("idle_resident_zero", _safe_int(bp.get("idle_resident_after_unplug", 1), 1) == 0, "idle_resident_nonzero"),
        ("no_bri_zero_hijack", bp.get("dp_ws_forced_bri_zero") is False, "dp_workstation_forced_bri_zero"),
        ("bri_now_nonzero", bri_now > 0, f"backlight_zero_or_unreadable:{bp.get('bri_now')}"),
        ("bri_min_all_snapshots_nonzero", bri_min > 0 and bri_plugged > 0 and samples_ok, f"backlight_min_zero_or_unreadable:min={bri_min},plugged={bri_plugged}"),
    ]
    rec("bypass_and_zero_resident", STATUS_PASS if all(c[1] for c in bp_checks) else STATUS_FAIL, bp_checks)

    if hard_fails:
        overall = STATUS_FAIL
    elif blockers:
        overall = STATUS_BLOCKED_HW
    else:
        overall = STATUS_PASS

    return {
        "schema_version": "dijun.p0_8.t53.wave_l1.v3",
        "item_id": "P0-8",
        "checklist_ref": "T53",
        "target_id": redact_serial(serial) if serial else "offline-dry-run",
        "wireless_hdc": wireless,
        "overall_verdict": overall,
        "hotplug_transitions": transitions,
        "stages": stages,
        "hard_fails": hard_fails,
        "blockers": blockers,
    }


def write_evidence_archive(result: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "t53_evidence_bundle.json"
    md_path = out_dir / "t53_summary.md"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# P0-8 (T53) Wireless hdc DP-1 Acceptance Summary",
        "",
        f"- **Target**: `{result['target_id']}` (`wireless_hdc={result['wireless_hdc']}`)",
        f"- **Overall Verdict**: `{result['overall_verdict']}`",
        f"- **Hotplug Transitions**: `{result['hotplug_transitions']}`",
        "",
        "| Stage | Verdict | Passed | Reason |",
        "| :--- | :---: | :---: | :--- |",
    ]
    for st in STAGE_ORDER:
        info = result["stages"][st]
        lines.append(f"| `{st}` | `{info['verdict']}` | `{info['passed']}/{info['total']}` | `{info['reason']}` |")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def _hdc_shell(hdc_bin: str, serial: str, cmd: str, timeout: float = 20.0) -> str:
    """Execute hdc shell with random echo sentinel (defends against constant rc=0)."""
    token = secrets.token_hex(8)
    sentinel_prefix = f"__T53_SENTINEL_{token}="
    wrapped = f"{{ {cmd}\n}}; _t53_rc=$?; printf '\\n{sentinel_prefix}%d\\n' \"$_t53_rc\""
    r = subprocess.run(
        [hdc_bin, "-t", serial, "shell", wrapped],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"hdc shell failed rc={r.returncode}: {r.stderr.strip()}")
    lines = r.stdout.splitlines()
    found_rc: int | None = None
    cleaned: list[str] = []
    for ln in lines:
        if ln.startswith(sentinel_prefix):
            val = ln[len(sentinel_prefix):].strip()
            if val.isdigit():
                found_rc = int(val)
        else:
            cleaned.append(ln)
    if found_rc is None:
        raise RuntimeError("hdc shell missing echo sentinel")
    if found_rc != 0:
        raise RuntimeError(f"hdc remote command failed rc={found_rc}")
    return "\n".join(cleaned)


def collect_live_bundle(
    hdc_bin: str,
    serial: str,
    poll_count: int,
    poll_interval_sec: float,
    *,
    monotonic_fn=time.monotonic,
    sleep_fn=time.sleep,
) -> dict[str, Any]:
    """Collect a real T53 snapshot bundle over wireless hdc with true unplug-exit timing."""
    snapshots: list[tuple[float, dict[str, str]]] = []
    polls = max(1, min(poll_count, 30))
    for i in range(polls):
        t = monotonic_fn()
        snap = _kv_to_dict(_hdc_shell(hdc_bin, serial, T53_PROBE_SCRIPT))
        snapshots.append((t, snap))
        if i + 1 < polls and poll_interval_sec > 0:
            sleep_fn(min(poll_interval_sec, 10.0))

    first = snapshots[0][1]
    conn_snap = next((s for _t, s in snapshots if s.get("DP_STATUS") == "connected"), snapshots[-1][1])

    # Track real DP_WS_ALIVE==1 while connected and real connected->disconnected->dead elapsed ms
    saw_ws_active = False
    unplug_edge_t: float | None = None
    ws_dead_t: float | None = None
    prev_status = ""
    for t, s in snapshots:
        st = s.get("DP_STATUS", "")
        alive = _safe_int(s.get("DP_WS_ALIVE", "-1"), -1)
        if st == "connected" and alive == 1:
            saw_ws_active = True
        if prev_status == "connected" and st == "disconnected" and unplug_edge_t is None:
            unplug_edge_t = t
        if unplug_edge_t is not None and alive == 0 and ws_dead_t is None:
            ws_dead_t = t
        prev_status = st

    # If we saw an unplug edge while daemon was still alive, run bounded follow-up polls up to 3.2s
    if unplug_edge_t is not None and ws_dead_t is None:
        while (monotonic_fn() - unplug_edge_t) <= 3.2:
            sleep_fn(0.2)
            t = monotonic_fn()
            snap = _kv_to_dict(_hdc_shell(hdc_bin, serial, T53_PROBE_SCRIPT))
            snapshots.append((t, snap))
            if _safe_int(snap.get("DP_WS_ALIVE", "-1"), -1) == 0:
                ws_dead_t = t
                break

    last = snapshots[-1][1]
    if saw_ws_active and unplug_edge_t is not None and ws_dead_t is not None:
        unplug_exit_ms = max(0, int((ws_dead_t - unplug_edge_t) * 1000.0))
    else:
        unplug_exit_ms = -1

    def _xml_val(tag_line: str) -> str:
        m = re.search(r">([^<]+)<", tag_line)
        return m.group(1).strip() if m else ""

    ws_status_raw = last.get("DP_WS_STATUS", "")
    ws_status: dict[str, Any] | None
    try:
        parsed = json.loads(ws_status_raw)
        ws_status = parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        ws_status = None

    # Fail-closed: require explicit bri_zero_write_disabled === True
    forced_bri_zero = not (ws_status is not None and ws_status.get("bri_zero_write_disabled") is True)
    ws_alive_last = _safe_int(last.get("DP_WS_ALIVE", "1"), 1)
    if ws_status is not None and isinstance(ws_status.get("idle_resident"), int):
        idle_res_after = ws_status["idle_resident"] if ws_alive_last == 0 else 1
    else:
        idle_res_after = 1

    da_kv: dict[str, str] = {}
    for seg in conn_snap.get("DP_AUDIO_STATE", "").split(","):
        if "=" in seg:
            k, v = seg.split("=", 1)
            da_kv[k.strip()] = v.strip()

    has_dev_name = _safe_int(conn_snap.get("DP_AUDIO_DEV_NAME", "0"), 0) >= 1
    has_dev_type = _safe_int(conn_snap.get("DP_AUDIO_DEV_TYPE", "0"), 0) >= 1
    has_dev_pin = _safe_int(conn_snap.get("DP_AUDIO_PIN", "0"), 0) >= 1
    bri_samples = [_safe_int(s.get("BRI_NOW", "-1"), -1) for _t, s in snapshots]
    bri_min = min(bri_samples) if bri_samples else -1
    bri_plugged = _safe_int(conn_snap.get("BRI_NOW", "-1"), -1)
    bri_after_unplug = _safe_int(last.get("BRI_NOW", "-1"), -1)

    return {
        "serial": serial,
        "escape_hatch": {
            "wlan0_operstate": first.get("WLAN_OPER", "down"),
            "tcp_dbg_listeners": _safe_int(first.get("TCP_LISTEN_DBG", "0"), 0),
        },
        "hotplug_drm": {
            "connector": conn_snap.get("DP_CONN", "missing"),
            "states": [s.get("DP_STATUS", "missing") for _t, s in snapshots],
            "connected_enabled": conn_snap.get("DP_ENABLED") == "enabled",
            "oops_count": max(_safe_int(s.get("OOPS_CNT", "-1"), -1) for _t, s in snapshots),
            "d_state_count": max(_safe_int(s.get("D_STATE_CNT", "-1"), -1) for _t, s in snapshots),
            "dpcd_err_count": max(_safe_int(s.get("DPCD_ERR_CNT", "-1"), -1) for _t, s in snapshots),
            "flip_timeout_count": max(_safe_int(s.get("FLIP_TIMEOUT_CNT", "-1"), -1) for _t, s in snapshots),
            "hotplug_cb_dev1_count": max(_safe_int(s.get("HOTPLUG_CB_DEV1", "0"), 0) for _t, s in snapshots),
        },
        "edid_and_hmos7_params": {
            "edid_bytes": _safe_int(conn_snap.get("DP_EDID_BYTES", "0"), 0),
            "edid_sha256": conn_snap.get("DP_EDID_SHA256", "none"),
            "modes": [m for m in conn_snap.get("DP_MODES", "").split(",") if m],
            "pkg_huaweicast": conn_snap.get("PKG_HUAWEICAST") == "1",
            "pkg_pcmode": conn_snap.get("PKG_PCMODE") == "1",
            "pkg_virtualtouchpad": conn_snap.get("PKG_VTP") == "1",
            "sys_cast_bundle": _xml_val(conn_snap.get("SYS_CAST_BUNDLE", "")),
            "sysprod_cast_bundle": _xml_val(conn_snap.get("SYSPROD_CAST_BUNDLE", "")),
            "sys_cast_ability": _xml_val(conn_snap.get("SYS_CAST_ABILITY", "")),
            "sysprod_cast_ability": _xml_val(conn_snap.get("SYSPROD_CAST_ABILITY", "")),
            "persist.display.expand.enabled": conn_snap.get("P_EXPAND", "unset"),
            "const.window.support_window_pcmode_switch": conn_snap.get("P_PCMODE_SW", "unset"),
            "const.settings.extend_display_function_list": conn_snap.get("P_EXT_LIST", "unset"),
            "const.settings.support_expand": conn_snap.get("P_SUPPORT_EXPAND", "unset"),
            "const.systemui.virtualtouchpad_enabled": conn_snap.get("P_VTP_ENABLED", "unset"),
            "persist.virtualtouchpad.isexpand": conn_snap.get("P_VTP_ISEXPAND", "unset"),
        },
        "dp_audio_mi2s0": {
            "policy_has_dp_speaker_out": has_dev_name,
            "policy_device_type": "DEVICE_TYPE_DP" if has_dev_type else "",
            "policy_pin": "PIN_OUT_DP" if has_dev_pin else "",
            "dp_audio_policy_conf_present": conn_snap.get("DP_AUDIO_POLICY_CONF") == "1",
            "state_connected": _safe_int(da_kv.get("connected", "0"), 0),
            "state_audio_sink": _safe_int(da_kv.get("audio_sink", "0"), 0),
            "mi2s0_rx_active": _safe_int(conn_snap.get("MI2S0_ACTIVE", "0"), 0) >= 1,
        },
        "bypass_and_zero_resident": {
            "smart_chg_while_plugged": conn_snap.get("SMART_CHG_MODE", "missing"),
            "smart_chg_after_unplug": last.get("SMART_CHG_MODE", "missing"),
            "unplug_exit_ms": unplug_exit_ms,
            "idle_resident_after_unplug": idle_res_after,
            "dp_ws_forced_bri_zero": forced_bri_zero,
            "bri_now": bri_after_unplug,
            "bri_plugged": bri_plugged,
            "bri_min_all_snapshots": bri_min,
            "bri_samples": bri_samples,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-s", "--serial", default="", help="Wireless hdc target <ip>:<port>")
    ap.add_argument("--hdc-bin", default="hdc")
    ap.add_argument("--dry-run", action="store_true", help="Offline self-check using built-in mock pass scenario")
    ap.add_argument("--mock-scenario", default="", help="Scenario key from --mock-file (offline)")
    ap.add_argument("--mock-file", type=Path, default=DEFAULT_MOCK_FILE)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--hotplug-polls", type=int, default=6)
    ap.add_argument("--poll-interval-sec", type=float, default=1.0)
    args = ap.parse_args(argv)

    if args.dry_run or args.mock_scenario:
        fixtures = json.loads(args.mock_file.read_text(encoding="utf-8"))
        key = args.mock_scenario or "pass_4k60_full"
        if key not in fixtures:
            print(f"ERROR: unknown mock scenario {key!r}", file=sys.stderr)
            return 2
        bundle = fixtures[key]
    else:
        if not args.serial:
            print("ERROR: --serial <ip>:<port> required unless --dry-run / --mock-scenario is set", file=sys.stderr)
            return 2
        if not is_wireless_hdc_serial(args.serial):
            print("T53_VERDICT=BLOCKED_HW reason=requires_wireless_hdc_for_typec_dp1", file=sys.stderr)
            return 2
        bundle = collect_live_bundle(args.hdc_bin, args.serial, args.hotplug_polls, args.poll_interval_sec)

    result = evaluate_t53_bundle(bundle)
    if args.out_dir is not None:
        write_evidence_archive(result, args.out_dir)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    verdict = result["overall_verdict"]
    return 0 if verdict == STATUS_PASS else (2 if verdict == STATUS_BLOCKED_HW else 1)


if __name__ == "__main__":
    raise SystemExit(main())
