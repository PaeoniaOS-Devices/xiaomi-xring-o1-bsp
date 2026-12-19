#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline Gate & Adversarial Test Suite for MOD06 WS-C.

Verifies:
  1. Wi-Fi config files (hostapd*.conf, ven_hostapd.conf, wpa_supplicant.conf,
     p2p_vendor_config.conf.default) against IEEE 802.11 2.4G/5G/6GHz constraints
     and WMS SyncP2pVendorConfig/LoadFromFile disassembly contract.
  2. init.dijun.connectivity.cfg & init.dijun.net.cfg JSON validity, OpenHarmony
     init verb/argc/arglen/metachar contracts, cam_mode=0, 3x CN, dijun_bt_bridge
     --open-retry-ms 2500 (< 4500) --vsc-timeout-ms 800, p2p_vendor_config.conf
     idempotent cp -n seed simulation, IPv6 default/wlan0 accept_ra=2 symmetry,
     zero 8.8.8.8 in 00c/, and wifi.para first_dns=223.5.5.5 cross-check.
  3. build_00c_configs_and_overlay.py sandbox R1 == R2 determinism and SHA-256
     immutability locks on security_fp, sidecar, power_perf, and init.O1_asic.
  4. Shell static portability & read-only hygiene (mksh R59 / Toybox).
  5. selinux_mod06_conn.cil static hygiene + optional --run-secilc35 dual-policy
     Normal/Dev + -D strip-dontaudit + ablation (baseline DENY -> patched ALLOW)
     + stacking with selinux_delta_mod05_camera.cil + R1==R2 determinism.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True


def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir() and (anc / "src").is_dir():
            return anc
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
PORT_ROOT = Path(__file__).resolve().parents[4]
WIFI_CFG_DIR = PORT_ROOT / "bsp/peripherals/wifi6g-mt6639/configs"
WIFI_TOOLS_DIR = PORT_ROOT / "bsp/peripherals/wifi6g-mt6639/tools"
CFG00C_DIR = PORT_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C_PY = PORT_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
MOD05_CIL = PORT_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_mod05_camera.cil"
MOD06_CIL = WIFI_CFG_DIR / "selinux_mod06_conn.cil"
W49F_T1_CIL = PORT_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_w49f_t1.cil"

DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
SYS_IMG = WS_ROOT / "local-build/mod02-1to5-build-20261202/out/system_b_mod02_fit.img"
VEN_IMG = WS_ROOT / "local-build/mod04-r4-build-20261204/pack/out/vendor_b_mod04_r4_fastdev.img"
SECILC = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
SEPOL_INC = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/include"
LIBSEPOL_A = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/src/libsepol.a"
VERIFY_SEPOL_C = WS_ROOT / "local-build/w46-outer-converge-prep-20261127/tests/verify_w46_policy_sepol.c"

LOCKED_00C_SHA256 = {
    "init.dijun.security_fp.cfg": "876e036859362365b40bedd63545e73b1bfdf781845f96d9a8fa2f27425d4bc3",
    "init.dijun.sidecar.cfg": "51baf5e68ac617ea59260bfd7a919c772c5b7046b0c389e1df0b8d253f372b79",
    "init.dijun.power_perf.cfg": "c174cdb1dc03a2376912d23a6a87be29599d385f11f5fa1eaa1733cbb56b3eb6",
    "init.O1_asic.cfg": "3b258e9dd16732c5a4a01c2ef033d81b439b98bcab571cd0b1a7a4ca3e61d751",
}

FORBIDDEN_DAEMONS = {
    "dijun_dp_workstation_daemon",
    "dijun_agentd",
    "dijun_sovereign_daemon",
    "dijun_ring0_audio_arbiter",
    "dijun_store_helper",
    "dijun_hap_installd",
    "isulad",
    "store_daemon",
}

VALID_INIT_VERBS = {
    "start", "stop", "reset", "termservice", "mkdir", "chmod", "chown",
    "mount", "umount", "write", "copy", "symlink", "trigger", "insmod",
    "setparam", "restorecon", "sync", "syncexec", "exec", "sleep", "wait",
    "ifup", "rm", "rmdir", "export",
}

# 6GHz Preferred Scanning Channels (IEEE 802.11ax/be): 5 + 16*k, k=0..14
PSC_6GHZ_CHANNELS = {5 + 16 * k for k in range(15)}
# 6GHz 160MHz blocks (op_class=134): (start, end, seg0)
BLOCKS_6GHZ_160 = [(1 + 32 * k, 29 + 32 * k, 15 + 32 * k) for k in range(7)]
# 5GHz non-DFS CN channels
NON_DFS_5G_CN = {36, 40, 44, 48, 149, 153, 157, 161, 165}

checks = 0


def ok(msg: str) -> None:
    global checks
    checks += 1
    print(f"PASS [{checks}]: {msg}", flush=True)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def read_clean_text(p: Path) -> str:
    raw = p.read_bytes()
    assert b"\r" not in raw, f"CRLF detected in {p}"
    assert b"\x00" not in raw, f"NUL byte detected in {p}"
    txt = raw.decode("utf-8")
    assert "\u00b7" not in txt, f"Forbidden U+00B7 in {p}"
    assert txt.endswith("\n"), f"Missing trailing LF in {p}"
    return txt


def parse_kv_conf(p: Path, allow_network_block: bool = False) -> dict[str, str]:
    txt = read_clean_text(p)
    kv: dict[str, str] = {}
    in_net = False
    for lineno, line in enumerate(txt.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if allow_network_block:
            if s == "network={":
                assert not in_net, f"{p}:{lineno}: nested network={{"
                in_net = True
                continue
            if in_net:
                if s == "}":
                    in_net = False
                continue
        assert "=" in s, f"{p}:{lineno}: malformed line without '=': {s!r}"
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip()
        assert k not in kv, f"{p}:{lineno}: duplicate key {k!r}"
        kv[k] = v
    assert not in_net, f"{p}: unclosed network={{"
    return kv


def parse_wms_p2p_vendor_config(text: str) -> list[dict[str, object]]:
    """Mirror OHOS::Wifi::WifiConfigFileImpl<P2pVendorConfig>::LoadFromFile (WMS 0x238550..0x238f90).

    Note: WMS only trims ASCII space 0x20 (cmp w12, #0x20), NOT tabs or CR.
    """
    entries: list[dict[str, object]] = []
    lines = [ln.strip(" ") for ln in text.splitlines()]
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        i += 1
        if not ln:
            continue
        # 0x23858c: cmp w10, #0x5b ('['); 0x23859c: cmp w8, #0x7b ('{')
        if not (ln.startswith("[") and ln.endswith("{")):
            continue
        # Defaults set at 0x2385a8..0x23860c before ReadNetworkSection
        item: dict[str, object] = {
            "randomMacSupport": False,
            "autoListen": True,
            "deviceName": "",
            "primaryDeviceType": "",
            "secondaryDeviceType": "",
        }
        closed_brace = False
        while i < n:
            sl = lines[i]
            i += 1
            if not sl:
                continue
            if sl == "}":
                closed_brace = True
                break
            # 0x238784/0x238794: inner tag '<...>'
            if not (sl.startswith("<") and sl.endswith(">")):
                raise ValueError(f"Expected <Tag> or '}}', got {sl!r}")
            closed_tag = False
            while i < n:
                kl = lines[i]
                i += 1
                if not kl:
                    continue
                if kl.startswith("<") and kl.endswith(">"):
                    closed_tag = True
                    break
                if "=" not in kl:
                    raise ValueError(f"Missing '=' in {kl!r}")
                k, v = kl.split("=", 1)
                if k == "randomMacSupport":
                    item[k] = int(v, 10) != 0
                elif k == "autoListen":
                    item[k] = int(v, 10) != 0
                elif k in ("deviceName", "primaryDeviceType", "secondaryDeviceType"):
                    item[k] = v
                else:
                    raise ValueError(f"Invalid config key: {k!r}")
            if not closed_tag:
                raise ValueError("Unclosed <P2pVendorConfig> tag")
        if not closed_brace:
            raise ValueError("Unclosed '{' block")
        entries.append(item)
    return entries


def test_wifi_configs() -> None:
    # hostapd.conf -> system_b:/system/etc/wifi/hostapd.conf
    h_sys = parse_kv_conf(WIFI_CFG_DIR / "hostapd.conf")
    assert h_sys["interface"] == "wlan1"
    assert h_sys["driver"] == "nl80211"
    assert h_sys["country_code"] == "CN"
    assert h_sys["hw_mode"] == "g"
    assert 1 <= int(h_sys["channel"]) <= 13
    assert h_sys["ieee80211n"] == "1" and h_sys["ieee80211ax"] == "1"
    assert h_sys["wmm_enabled"] == "1"
    assert h_sys["wpa"] == "2" and "SAE" in h_sys["wpa_key_mgmt"].split()
    assert h_sys["ieee80211w"] == "1" and h_sys["sae_pwe"] == "2"
    assert "vht_oper_centr_freq_seg0_idx" not in h_sys, "base hostapd.conf must omit fixed 5G seg0"
    ok("hostapd.conf (system_b) valid: wlan1, CN, 2.4G ch6, no fixed 5G seg0")

    # hostapd_coex.conf -> system_b:/system/etc/wifi/hostapd_coex.conf
    h_coex = parse_kv_conf(WIFI_CFG_DIR / "hostapd_coex.conf")
    assert h_coex["interface"] == "wlan1" and h_coex["country_code"] == "CN"
    ch = int(h_coex["channel"])
    assert ch == 6 and "[HT40+]" in h_coex["ht_capab"] and (ch + 4) <= 13
    assert h_coex["ieee80211ax"] == "1" and h_coex["wmm_enabled"] == "1"
    assert h_coex["sae_pwe"] == "2" and h_coex["ieee80211w"] == "1"
    ok("hostapd_coex.conf (system_b) valid: wlan1, CN, 2.4G ch6 HT40+ (sec ch10 <= 13)")

    # ven_hostapd.conf -> vendor_b:/etc/wifi/hostapd.conf
    h_ven = parse_kv_conf(WIFI_CFG_DIR / "ven_hostapd.conf")
    assert h_ven["interface"] == "wlan1" and h_ven["country_code"] == "CN"
    assert h_ven["hw_mode"] == "g" and int(h_ven["channel"]) == 6
    assert h_ven["ssid"] == "HotspotAP"
    ok("ven_hostapd.conf (vendor_b:/etc/wifi/hostapd.conf) valid: wlan1, CN")

    # hostapd_5g_default.conf -> vendor_b:/etc/wifi/hostapd_5g_default.conf
    h_5g = parse_kv_conf(WIFI_CFG_DIR / "hostapd_5g_default.conf")
    assert h_5g["interface"] == "wlan1" and h_5g["country_code"] == "CN"
    assert h_5g["hw_mode"] == "a"
    ch5 = int(h_5g["channel"])
    assert ch5 in NON_DFS_5G_CN and ch5 == 149
    assert h_5g["ieee80211n"] == "1" and "[HT40+]" in h_5g["ht_capab"]
    assert h_5g["ieee80211ac"] == "1" and h_5g["ieee80211ax"] == "1" and h_5g["wmm_enabled"] == "1"
    assert h_5g["vht_oper_chwidth"] == "1" and h_5g["vht_oper_centr_freq_seg0_idx"] == "155"
    assert h_5g["he_oper_chwidth"] == "1" and h_5g["he_oper_centr_freq_seg0_idx"] == "155"
    assert h_5g["wpa"] == "2" and h_5g["rsn_pairwise"] == "CCMP"
    assert h_5g["ieee80211w"] == "1" and h_5g["sae_pwe"] == "2"
    ok("hostapd_5g_default.conf (vendor_b) valid: wlan1, CN, ch149 non-DFS HT40+ 80MHz seg0=155")

    # hostapd_6g_eht.conf -> vendor_b:/etc/wifi/hostapd_6g_eht.conf (strict IEEE 802.11ax/be 6GHz rules)
    h_6g = parse_kv_conf(WIFI_CFG_DIR / "hostapd_6g_eht.conf")
    assert h_6g["interface"] == "wlan1" and h_6g["country_code"] == "CN"
    assert h_6g["ieee80211d"] == "1" and h_6g["hw_mode"] == "a"
    assert h_6g["op_class"] == "134"
    ch6 = int(h_6g["channel"])
    seg0 = int(h_6g["he_oper_centr_freq_seg0_idx"])
    assert ch6 in PSC_6GHZ_CHANNELS, f"6GHz ch {ch6} is not a PSC channel"
    assert any(lo <= ch6 <= hi and s0 == seg0 for lo, hi, s0 in BLOCKS_6GHZ_160), (
        f"6GHz ch={ch6} seg0={seg0} misaligned with 160MHz op_class 134 blocks"
    )
    assert h_6g["ieee80211ax"] == "1" and h_6g["ieee80211be"] == "1" and h_6g["wmm_enabled"] == "1"
    assert "ieee80211n" not in h_6g and "ieee80211ac" not in h_6g, "6GHz forbids HT/VHT flags"
    assert h_6g["he_6ghz_reg_pwr_type"] in ("0", "1", "2")
    assert h_6g["he_oper_chwidth"] == "2" and h_6g["eht_oper_chwidth"] == "2"
    assert h_6g["eht_oper_centr_freq_seg0_idx"] == str(seg0)
    # 6GHz security mandatory: SAE only (no WPA-PSK), PMF required (ieee80211w=2), H2E (sae_pwe=1 or 2)
    assert h_6g["wpa"] == "2"
    assert h_6g["wpa_key_mgmt"] == "SAE", "6GHz MUST use SAE only (WPA-PSK forbidden)"
    assert h_6g["rsn_pairwise"] == "CCMP"
    assert h_6g["ieee80211w"] == "2", "6GHz MUST require PMF (ieee80211w=2)"
    assert h_6g["sae_pwe"] in ("1", "2"), "6GHz MUST enable SAE H2E"
    ok(f"hostapd_6g_eht.conf (vendor_b) valid: wlan1, CN, op_class=134 ch={ch6} (PSC) seg0={seg0}, SAE+PMF=2+H2E")

    # wpa_supplicant.conf -> vendor_b:/etc/wifi/wpa_supplicant.conf
    w_kv = parse_kv_conf(WIFI_CFG_DIR / "wpa_supplicant.conf", allow_network_block=True)
    assert w_kv["country"] == "CN"
    assert w_kv["ctrl_interface"] == "udp"
    assert w_kv["update_config"] == "1"
    assert w_kv["pmf"] == "1"
    assert w_kv["sae_pwe"] == "2"
    assert w_kv["p2p_disabled"] == "0"
    assert w_kv["device_type"] == "10-0050F204-5"
    ok("wpa_supplicant.conf (vendor_b) valid: CN, udp, pmf=1, sae_pwe=2, p2p_disabled=0")

    # Cross-file zero ap0 / US leak check across all 6 conf files
    for fn in (
        "hostapd.conf", "hostapd_coex.conf", "ven_hostapd.conf",
        "hostapd_5g_default.conf", "hostapd_6g_eht.conf", "wpa_supplicant.conf",
    ):
        txt = read_clean_text(WIFI_CFG_DIR / fn)
        assert not re.search(r"\bap0\b", txt), f"Stale ap0 reference in {fn}"
        assert not re.search(r"country(?:_code)?=US\b", txt), f"Stale US country in {fn}"
        assert not re.search(r"\bUS regdom\b", txt), f"Stale US comment in {fn}"
    ok("All 6 hostapd/wpa conf files free of ap0 and US regressions")

    # p2p_vendor_config.conf.default -> WMS LoadFromFile + ReadNetworkSection parser verification
    p2p_txt = read_clean_text(WIFI_CFG_DIR / "p2p_vendor_config.conf.default")
    assert "<P2pVendorConfig>" in p2p_txt and "</P2pVendorConfig>" in p2p_txt
    assert "autoListen=0" in p2p_txt and "isAutoListen=" not in p2p_txt
    parsed = parse_wms_p2p_vendor_config(p2p_txt)
    assert parsed == [{
        "randomMacSupport": True,
        "autoListen": False,
        "deviceName": "",
        "primaryDeviceType": "10-0050F204-5",
        "secondaryDeviceType": "",
    }], f"Unexpected parsed P2pVendorConfig: {parsed}"
    # Negative proof: bare <P2pVendorConfig> without outer [P2pVendorConfig_1] { yields 0 entries
    bare = "\n".join(ln for ln in p2p_txt.splitlines() if not ln.startswith("[") and ln.strip(" ") != "}") + "\n"
    assert parse_wms_p2p_vendor_config(bare) == [], "Bare XML block must be skipped by WMS 0x23858c"
    # Negative proof: tab indentation fails because WMS trims only ASCII space 0x20
    tabbed = p2p_txt.replace("    <P2pVendorConfig>", "\t<P2pVendorConfig>")
    try:
        parse_wms_p2p_vendor_config(tabbed)
        raise AssertionError("Tab-indented <P2pVendorConfig> should be rejected by WMS 0x20-only trim")
    except ValueError:
        pass
    ok("p2p_vendor_config.conf.default matches WMS SaveConfig/LoadFromFile exact format (autoListen=0)")


def load_json_nodup(path: Path) -> dict:
    txt = read_clean_text(path)

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(txt, object_pairs_hook=hook)


def validate_init_cmds(path: Path, doc: dict) -> None:
    assert "import" not in doc or all(
        not imp.startswith("/vendor/etc/init/") for imp in doc["import"]
    ), f"Redundant /vendor/etc/init/ import in {path}"
    for job in doc.get("jobs", []):
        jname = job["name"]
        cmds = job["cmds"]
        assert len(cmds) <= 200, f"{path}:{jname}: too many cmds ({len(cmds)})"
        for c in cmds:
            s = c.strip()
            parts = s.split(" ")
            verb = parts[0]
            assert verb in VALID_INIT_VERBS, f"{path}:{jname}: invalid verb {verb!r}"
            arg_str = s[len(verb):].lstrip(" ")
            assert len(arg_str) < 256, f"{path}:{jname}: arg_str len {len(arg_str)} >= 256: {s}"
            toks = [t for t in arg_str.split(" ") if t]
            assert len(toks) <= 10, f"{path}:{jname}: argc {len(toks)} > 10: {s}"
            for bad in ("&&", "||", ";", ">", "<", "$(", "`", "*", "|"):
                assert bad not in s, f"{path}:{jname}: forbidden shell metachar {bad!r} in {s}"
            if verb == "chmod" and len(toks) == 2 and toks[1].startswith("/data"):
                assert toks[0] not in ("0666", "0777", "666", "777"), f"Forbidden world-writable chmod: {s}"
            if verb == "start" and toks:
                assert toks[0] not in FORBIDDEN_DAEMONS, f"Forbidden daemon start: {toks[0]}"


def test_init_cfgs_and_build_00c(scratch: Path) -> None:
    # 1. Verify all 00c cfgs are valid JSON & zero duplicate imports
    all_imports: list[str] = []
    for p in sorted(CFG00C_DIR.glob("*.cfg")):
        if p.name == "ueventd.O1_asic.cfg":
            continue
        doc = load_json_nodup(p)
        for imp in doc.get("import", []):
            all_imports.append(imp)
    assert len(all_imports) == len(set(all_imports)), f"Duplicate imports: {all_imports}"
    ok(f"All 00c JSON cfgs valid, 0 duplicate imports (total={len(all_imports)})")

    # 2. Validate init.dijun.connectivity.cfg
    conn_p = CFG00C_DIR / "init.dijun.connectivity.cfg"
    conn = load_json_nodup(conn_p)
    validate_init_cmds(conn_p, conn)
    jobs = {j["name"]: j["cmds"] for j in conn["jobs"]}
    svcs = {s["name"]: s for s in conn["services"]}

    kmod_cmds = jobs["param:vendor.dijun.kmod.ready=1"]
    assert "setparam persist.wifi.6ghz.cam_mode 1" not in kmod_cmds
    assert "setparam persist.wifi.6ghz.cam_mode 0" in kmod_cmds
    for k in (
        "persist.wifi.country_code.dynamic_update",
        "persist.global.wifi.country_code",
        "persist.sys.wifi.country_code",
    ):
        assert f"setparam {k} US" not in kmod_cmds, f"Stale US on {k}"
        assert f"setparam {k} CN" in kmod_cmds, f"Missing CN on {k}"
    assert "stop wifi_manager_service" not in kmod_cmds, (
        "Stage 1C: duplicate stop wifi_manager_service must not remain in kmod.ready=1"
    )
    wmt_cmds = jobs["param:startup.service.ctl.dijun_wmt_init=5"]
    assert "start wifi_host" in wmt_cmds and "start wpa_host" in wmt_cmds, (
        "Stage 1C: wifi_host/wpa_host must start in dijun_wmt_init=5"
    )
    idx_wlan_rdy = wmt_cmds.index("setparam bootevent.dijun.wlan.ready true")
    assert wmt_cmds.index("start wifi_host") < idx_wlan_rdy and wmt_cmds.index("start wpa_host") < idx_wlan_rdy, (
        "Stage 1C: wifi_host/wpa_host must start strictly before bootevent.dijun.wlan.ready=true"
    )
    handoff_cmds = jobs["param:bootevent.dijun.wlan.ready=true && param:bootevent.huksService.ready=true"]
    assert handoff_cmds == ["stop wifi_manager_service", "start dijun_wifi_post_start"], (
        f"Stage 1C: unexpected wlan&&huks handoff cmds: {handoff_cmds}"
    )
    all_conn_cmds = [c for j in conn["jobs"] for c in j["cmds"]]
    assert all_conn_cmds.count("stop wifi_manager_service") == 1, (
        "Stage 1C: expected exactly 1 stop wifi_manager_service across init.dijun.connectivity.cfg"
    )
    assert jobs["param:startup.service.ctl.dijun_wifi_post_start=5"] == ["start wifi_manager_service"], (
        "Stage 1C: dijun_wifi_post_start=5 must start wifi_manager_service"
    )
    assert "dijun_wifi_post_start" in svcs, "R18 dijun_wifi_post_start service lost!"
    assert {"DAC_OVERRIDE", "CHOWN", "DAC_READ_SEARCH", "NET_ADMIN"}.issubset(
        set(svcs["dijun_wmt_init"]["caps"])
    ), f"dijun_wmt_init required caps missing: {svcs['dijun_wmt_init']['caps']}"
    assert svcs["dijun_wmt_init"]["gid"][0] == "wifi", "dijun_wmt_init primary gid must be wifi"
    assert svcs["dijun_wifi_post_start"]["gid"][0] == "wifi", "dijun_wifi_post_start primary gid must be wifi"

    bt_path = svcs["dijun_bt_bridge"]["path"]
    assert "--open-retry-ms" in bt_path and "--vsc-timeout-ms" in bt_path
    or_val = int(bt_path[bt_path.index("--open-retry-ms") + 1])
    vt_val = int(bt_path[bt_path.index("--vsc-timeout-ms") + 1])
    assert or_val == 2500 and 100 <= or_val <= 4000 and or_val < 4500
    assert vt_val == 800 and 100 <= vt_val <= 4000

    pfsd = jobs["post-fs-data"]
    seed_cmd = (
        "syncexec /system/bin/cp -n "
        "/vendor/etc/wifi/p2p_vendor_config.conf.default "
        "/data/service/el1/public/wifi/p2p_vendor_config.conf"
    )
    assert seed_cmd in pfsd
    idx_mk = pfsd.index("mkdir /data/service/el1/public/wifi 0770 wifi wifi")
    idx_cp = pfsd.index(seed_cmd)
    idx_ch = pfsd.index("chown wifi wifi /data/service/el1/public/wifi/p2p_vendor_config.conf")
    idx_cm = pfsd.index("chmod 0640 /data/service/el1/public/wifi/p2p_vendor_config.conf")
    idx_rc = pfsd.index("restorecon /data/service/el1/public/wifi/p2p_vendor_config.conf")
    assert idx_mk < idx_cp < idx_ch < idx_cm < idx_rc, "p2p seed ordering invalid"
    ok("init.dijun.connectivity.cfg validated (cam_mode=0, 3x CN, bt_bridge 2500/800, p2p seed, R18 intact)")

    # 3. Functional simulation of p2p_vendor_config.conf idempotent cp -n seed
    sim_dir = scratch / "p2p_seed_sim"
    if sim_dir.exists():
        shutil.rmtree(sim_dir)
    sim_dir.mkdir(parents=True)
    src_tmpl = WIFI_CFG_DIR / "p2p_vendor_config.conf.default"
    dst_conf = sim_dir / "p2p_vendor_config.conf"
    # Cold boot (empty /data): target missing -> copied and chmod 0640
    subprocess.run(["cp", "-n", str(src_tmpl), str(dst_conf)], check=True)
    os.chmod(dst_conf, 0o640)
    assert dst_conf.read_bytes() == src_tmpl.read_bytes()
    assert stat.S_IMODE(dst_conf.stat().st_mode) == 0o640
    # User modifies deviceName & autoListen -> reboot cp -n MUST NOT overwrite
    user_data = src_tmpl.read_text(encoding="utf-8").replace("autoListen=0", "autoListen=1").replace("deviceName=", "deviceName=MyPhone")
    dst_conf.write_text(user_data, encoding="utf-8")
    subprocess.run(["cp", "-n", str(src_tmpl), str(dst_conf)], check=False)
    os.chmod(dst_conf, 0o640)
    assert dst_conf.read_text(encoding="utf-8") == user_data, "cp -n overwrote user config!"
    assert stat.S_IMODE(dst_conf.stat().st_mode) == 0o640
    ok("p2p_vendor_config.conf idempotent seed simulation PASS (fresh copy + user preserve + 0640)")

    # 4. Validate init.dijun.net.cfg + DNS check
    net_p = CFG00C_DIR / "init.dijun.net.cfg"
    net = load_json_nodup(net_p)
    validate_init_cmds(net_p, net)
    njobs = {j["name"]: j["cmds"] for j in net["jobs"]}
    boot_cmds = njobs["boot"]
    idx_fwd = boot_cmds.index("write /proc/sys/net/ipv6/conf/all/forwarding 1")
    idx_def_ra = boot_cmds.index("write /proc/sys/net/ipv6/conf/default/accept_ra 2")
    assert idx_fwd < idx_def_ra
    assert "write /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 0" in boot_cmds
    assert "write /proc/sys/net/ipv6/conf/wlan0/accept_ra 2" in boot_cmds
    assert "write /proc/sys/net/ipv6/conf/wwan0/accept_ra 2" in boot_cmds
    assert "write /proc/sys/net/ipv6/conf/wwan1/accept_ra 2" in boot_cmds
    wlan_rdy = njobs["param:bootevent.dijun.wlan.ready=true"]
    assert "write /proc/sys/net/ipv6/conf/default/accept_ra 2" in wlan_rdy
    assert "write /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 0" in wlan_rdy
    assert "write /proc/sys/net/ipv6/conf/wlan0/accept_ra 2" in wlan_rdy
    for p in sorted(CFG00C_DIR.iterdir()):
        if p.is_file():
            assert "8.8.8.8" not in p.read_text(encoding="utf-8"), f"Stale 8.8.8.8 in {p.name}"
    wifi_para = (WIFI_CFG_DIR / "wifi.para").read_text(encoding="utf-8")
    assert "const.wifi.wifi_first_dns=223.5.5.5" in wifi_para
    assert "const.wifi.wifi_second_dns=180.76.76.76" in wifi_para
    assert "8.8.8.8" not in wifi_para
    ok("init.dijun.net.cfg IPv6 accept_ra=2 symmetry & zero 8.8.8.8 (wifi.para=223.5.5.5) PASS")

    # 5. build_00c sandbox R1 == R2 + locked hashes
    read_clean_text(BUILD_00C_PY)
    sb1 = scratch / "b00c_r1"
    sb2 = scratch / "b00c_r2"
    for sb in (sb1, sb2):
        if sb.exists():
            shutil.rmtree(sb)
        sb.mkdir(parents=True)

    def gen_sb(sb: Path) -> dict[str, bytes]:
        spec = importlib.util.spec_from_file_location("b00c_test_mod", BUILD_00C_PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.CFG00C_DIR = str(sb)
        mod.build_init_configs()
        return {p.name: p.read_bytes() for p in sorted(sb.glob("*.cfg"))}

    r1 = gen_sb(sb1)
    r2 = gen_sb(sb2)
    assert r1 == r2 and len(r1) == 9
    assert r1["init.dijun.connectivity.cfg"] == conn_p.read_bytes()
    assert r1["init.dijun.net.cfg"] == net_p.read_bytes()
    assert r1["init.dijun.security_fp.cfg"] == (CFG00C_DIR / "init.dijun.security_fp.cfg").read_bytes()
    assert r1["init.O1_asic.cfg"] == (CFG00C_DIR / "init.O1_asic.cfg").read_bytes()
    for fn, exp_sha in LOCKED_00C_SHA256.items():
        got = sha256_file(CFG00C_DIR / fn)
        assert got == exp_sha, f"LOCK HASH MISMATCH on {fn}: got={got} want={exp_sha}"
    ok("build_00c sandbox R1==R2, conn/net/security_fp byte-exact, 4/4 locked SHA-256 unchanged")


def test_shell_static_hygiene() -> None:
    nat_p = WIFI_CFG_DIR / "dijun_hotspot_nat.sh"
    probe_p = WIFI_TOOLS_DIR / "dijun_sar_t2_probe.sh"
    for p in (nat_p, probe_p):
        txt = read_clean_text(p)
        assert os.access(p, os.X_OK), f"{p} is not executable (0755)"
        assert txt.startswith("#!/bin/sh\n"), f"{p} must use #!/bin/sh"
        code_lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith("#")]
        code = "\n".join(code_lines)
        for bad_pat, label in (
            (r"\brm\s+-rf\b", "recursive-remove"),
            (r"(?:^|[;&|]\s*)\[\[\s", "bash [["),
            (r"^\s*function\s+\w+", "bash function"),
            (r"^\s*local\s+", "non-POSIX local"),
            (r"set\s+-[^\n]*o\s+pipefail", "bash pipefail"),
            (r"grep\b[^\n]*\\\|", "grep \\| (toybox forbidden)"),
            (r"grep\s+-c[A-Za-z]*\b[^\n]*\|\|\s*(echo|printf)\s+['\"]?0", "grep -c || echo 0 double-zero bug"),
            (r"\[!\\ ", "backslash-space inside POSIX bracket expr (implementation-defined)"),
        ):
            assert not re.search(bad_pat, code, re.M), f"{p.name}: forbidden pattern ({label})"
        assert not re.search(r"\b(awk|sed|tr)\b", code), f"{p.name}: uses awk/sed/tr"
    # Probe MUST be 100% read-only: zero file write redirections, zero mutating commands
    ptxt = read_clean_text(probe_p)
    pcode = "\n".join(ln for ln in ptxt.splitlines() if not ln.lstrip().startswith("#"))
    # Strip benign fd redirects (>/dev/null, 2>/dev/null, >&2, 2>&1) and literal usage <dir>
    cleaned = re.sub(r"[0-9]*>(&[0-9]|/dev/null)", "", pcode)
    cleaned = cleaned.replace("[--sysroot <dir>]", "[--sysroot DIR]")
    bad_gt = [ln for ln in cleaned.splitlines() if ">" in ln]
    assert not bad_gt, f"dijun_sar_t2_probe.sh contains write redirection: {bad_gt}"
    for mut in (
        r"\bt2_flash\.sh\b", r"\biwpriv\b", r"\btee\b", r"\bdd\b",
        r"\bchmod\b", r"\bchown\b", r"\bmkdir\b", r"\btouch\b", r"\brm\b", r"\bmv\b", r"\bcp\b",
    ):
        for ln in pcode.splitlines():
            if "t2_flash.sh" in ln and (
                '[ -e "$(sjoin "/odm/bin/t2_flash.sh")" ]' in ln
                or "T2_FLASH_POLICY=" in ln
            ):
                continue
            assert not re.search(mut, ln), f"dijun_sar_t2_probe.sh mutating token {mut} in: {ln}"
    ok("Shell static hygiene PASS (POSIX/mksh R59, zero grep \\|, probe 100% read-only)")


def strip_cil_rules(text: str) -> list[str]:
    rules = []
    for ln in text.splitlines():
        no_cmt = ln.split(";", 1)[0].strip()
        if no_cmt:
            rules.append(re.sub(r"\s+", " ", no_cmt))
    return rules


def test_cil_static_and_compile(
    scratch: Path,
    run_secilc: bool,
    report_out: Path | None,
    secilc_phase: str = "all",
    reuse_cdir: Path | None = None,
) -> None:
    cil_txt = read_clean_text(MOD06_CIL)
    rules = strip_cil_rules(cil_txt)
    assert rules == [
        "(allow dijun_bt_bridge dijun_sidecar_data_file (file (rename)))"
    ], f"Unexpected rules in {MOD06_CIL}: {rules}"
    assert len(rules) == len(set(rules)), "Self-duplicate CIL rules"
    for r in rules:
        assert not r.startswith("(typepermissive "), "Forbidden typepermissive"
        assert not r.startswith("(dontaudit "), "Forbidden dontaudit"
        assert not r.startswith("(type "), "Forbidden new type"
        assert "netsysnative" not in r, "Forbidden duplicate netsysnative rule"

    w49f_rules = set(strip_cil_rules(W49F_T1_CIL.read_text(encoding="utf-8")))
    assert not (set(rules) & w49f_rules), "Overlap with selinux_delta_w49f_t1.cil"
    mod05_rules = set(strip_cil_rules(MOD05_CIL.read_text(encoding="utf-8")))
    assert not (set(rules) & mod05_rules), "Overlap with selinux_delta_mod05_camera.cil"
    ok(f"selinux_mod06_conn.cil static gate PASS (rules={len(rules)}, 0 dups, 0 netsysnative repeat)")

    if not run_secilc:
        return

    assert SECILC.is_file(), f"Missing secilc35: {SECILC}"
    assert DUMP_EROFS.exists() and SYS_IMG.is_file() and VEN_IMG.is_file()

    cdir = reuse_cdir if reuse_cdir is not None else (scratch / "secilc_work")
    cdir.mkdir(parents=True, exist_ok=True)

    cil_extracts = (
        (SYS_IMG, "/system/etc/selinux/system.cil", "system.cil"),
        (SYS_IMG, "/system/etc/selinux/system_common.cil", "system_common.cil"),
        (SYS_IMG, "/system/etc/selinux/system_developer.cil", "system_developer.cil"),
        (SYS_IMG, "/system/etc/selinux/compatible/40.cil", "compat_40.cil"),
        (SYS_IMG, "/system/etc/selinux/compatible_developer/40.cil", "compat_dev_40.cil"),
        (VEN_IMG, "/etc/selinux/public.cil", "public.cil"),
        (VEN_IMG, "/etc/selinux/public_common.cil", "public_common.cil"),
        (VEN_IMG, "/etc/selinux/public_developer.cil", "public_developer.cil"),
        (VEN_IMG, "/etc/selinux/vendor.cil", "vendor.cil"),
        (VEN_IMG, "/etc/selinux/vendor_common.cil", "vendor_common.cil"),
        (VEN_IMG, "/etc/selinux/vendor_developer.cil", "vendor_developer.cil"),
    )
    for img, src, dst in cil_extracts:
        dp = cdir / dst
        if not dp.is_file():
            dp.write_bytes(subprocess.check_output([str(DUMP_EROFS), "--cat", f"--path={src}", str(img)]))

    vc_base_txt = (cdir / "vendor_common.cil").read_text(encoding="utf-8")
    vc_base_sha = sha256_bytes(vc_base_txt.encode("utf-8"))
    vc_base_rules = set(strip_cil_rules(vc_base_txt))
    assert not (set(rules) & vc_base_rules), "Duplicate vs active vendor_common.cil!"
    for req_ns in (
        "(allow netsysnative_40 netmanager_40 (udp_socket (getattr read write getopt setopt)))",
        "(allow netsysnative_40 locationhub_40 (udp_socket (getattr read write getopt setopt)))",
        "(allow netsysnative_40 locationhub_40 (tcp_socket (getattr read write getopt setopt)))",
        "(allow netsysnative_40 time_service_40 (udp_socket (getattr read write getopt setopt)))",
    ):
        assert req_ns in vc_base_rules, f"Expected pre-existing netsysnative rule missing: {req_ns}"

    mod05_txt = MOD05_CIL.read_text(encoding="utf-8")
    (cdir / "vc_mod06.cil").write_text(vc_base_txt.rstrip() + "\n\n" + cil_txt.rstrip() + "\n", encoding="utf-8")
    (cdir / "vc_mod05_mod06.cil").write_text(
        vc_base_txt.rstrip() + "\n\n" + mod05_txt.rstrip() + "\n\n" + cil_txt.rstrip() + "\n",
        encoding="utf-8",
    )

    sepol_bin = cdir / "verify_sepol"
    if not sepol_bin.is_file():
        subprocess.run(
            ["cc", "-O2", f"-I{SEPOL_INC}", str(VERIFY_SEPOL_C), str(LIBSEPOL_A), "-o", str(sepol_bin)],
            check=True,
        )

    def norm_list(vc_name: str) -> list[str]:
        return [
            str(cdir / x) for x in (
                "system.cil", "system_common.cil", "compat_40.cil",
                "public.cil", "public_common.cil", "vendor.cil", vc_name,
            )
        ]

    def dev_list(vc_name: str) -> list[str]:
        return [
            str(cdir / x) for x in (
                "system_common.cil", "system_developer.cil", "compat_dev_40.cil",
                "public.cil", "public_common.cil", "public_developer.cil",
                "vendor.cil", vc_name, "vendor_developer.cil",
            )
        ]

    def run_na_group(jobs: list[tuple[str, list[str], list[str], int]]) -> tuple[list[str], dict[str, list[str]]]:
        procs: dict[str, tuple[float, Path, object, subprocess.Popen]] = {}
        try:
            for tag, cils, extra, _exp in jobs:
                log_p = cdir / f"{tag}.na.log"
                cmd = [str(SECILC), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny"] + extra + [
                    "-o", "/dev/null", "-f", "/dev/null"
                ] + cils
                fh = open(log_p, "wb")
                procs[tag] = (time.monotonic(), log_p, fh, subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT))
            lines = []
            na_sigs: dict[str, list[str]] = {}
            for tag, _cils, _extra, exp_na in jobs:
                ts, log_p, fh, p = procs[tag]
                p.wait()
                fh.close()
                out = log_p.read_text(encoding="utf-8", errors="replace")
                dt = time.monotonic() - ts
                viol = sorted(
                    re.sub(r" at [^\s)]+", "", ln.strip())
                    for ln in out.splitlines()
                    if "neverallow check failed" in ln
                )
                na_cnt = len(viol)
                assert na_cnt == exp_na, f"{tag}: NA={na_cnt} != expected {exp_na}\n{out[:800]}"
                na_sigs[tag] = viol
                line = f"  {tag:20s}: rc={p.returncode} NA={na_cnt} delta=+0 ({dt:.2f}s)"
                lines.append(line)
                print(line, flush=True)
            return lines, na_sigs
        finally:
            for _tag, (_ts, _lp, fh, p) in procs.items():
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                if not fh.closed:
                    fh.close()

    t0 = time.monotonic()
    na_norm_jobs = [
        ("BASE_NORM", norm_list("vendor_common.cil"), [], 379),
        ("MOD06_NORM", norm_list("vc_mod06.cil"), [], 379),
        ("MOD06_NORM_D", norm_list("vc_mod06.cil"), ["-D"], 379),
        ("STACK_05_06_NORM_D", norm_list("vc_mod05_mod06.cil"), ["-D"], 379),
    ]
    na_dev_jobs = [
        ("BASE_DEV", dev_list("vendor_common.cil"), [], 653),
        ("MOD06_DEV", dev_list("vc_mod06.cil"), [], 653),
        ("MOD06_DEV_D", dev_list("vc_mod06.cil"), ["-D"], 653),
        ("STACK_05_06_DEV_D", dev_list("vc_mod05_mod06.cil"), ["-D"], 653),
    ]

    na_lines: list[str] = []
    if secilc_phase == "all":
        nl, sigs = run_na_group(na_norm_jobs + na_dev_jobs)
        na_lines.extend(nl)
        for k in ("MOD06_NORM", "MOD06_NORM_D", "STACK_05_06_NORM_D"):
            assert sigs[k] == sigs["BASE_NORM"], f"{k} neverallow signature set shifted vs BASE_NORM!"
        for k in ("MOD06_DEV", "MOD06_DEV_D", "STACK_05_06_DEV_D"):
            assert sigs[k] == sigs["BASE_DEV"], f"{k} neverallow signature set shifted vs BASE_DEV!"
        ok("secilc35 strict neverallow Normal=379 (+0, exact set) & Dev=653 (+0, exact set), standalone & stacked w/ mod05, incl. -D")
    elif secilc_phase == "na-norm":
        nl, sigs = run_na_group(na_norm_jobs)
        na_lines.extend(nl)
        for k in ("MOD06_NORM", "MOD06_NORM_D", "STACK_05_06_NORM_D"):
            assert sigs[k] == sigs["BASE_NORM"], f"{k} neverallow signature set shifted vs BASE_NORM!"
        ok("secilc35 strict neverallow Normal exact: 379 (+0, exact set), standalone & stacked w/ mod05, incl. -D")
    elif secilc_phase == "na-dev":
        nl, sigs = run_na_group(na_dev_jobs)
        na_lines.extend(nl)
        for k in ("MOD06_DEV", "MOD06_DEV_D", "STACK_05_06_DEV_D"):
            assert sigs[k] == sigs["BASE_DEV"], f"{k} neverallow signature set shifted vs BASE_DEV!"
        ok("secilc35 strict neverallow Dev exact: 653 (+0, exact set), standalone & stacked w/ mod05, incl. -D")

    bin_info: dict[str, tuple[int, str, Path]] = {}
    av_lines: list[str] = []
    if secilc_phase in ("all", "bin"):
        bin_specs = [
            ("base_pol31_D", norm_list("vendor_common.cil"), ["-D"]),
            ("base_dev_D", dev_list("vendor_common.cil"), ["-D"]),
            ("mod06_pol31_r1", norm_list("vc_mod06.cil"), []),
            ("mod06_pol31_r2", norm_list("vc_mod06.cil"), []),
            ("mod06_pol31_D_r1", norm_list("vc_mod06.cil"), ["-D"]),
            ("mod06_pol31_D_r2", norm_list("vc_mod06.cil"), ["-D"]),
            ("mod06_dev_r1", dev_list("vc_mod06.cil"), []),
            ("mod06_dev_r2", dev_list("vc_mod06.cil"), []),
            ("mod06_dev_D_r1", dev_list("vc_mod06.cil"), ["-D"]),
            ("mod06_dev_D_r2", dev_list("vc_mod06.cil"), ["-D"]),
            ("stack_pol31_D_r1", norm_list("vc_mod05_mod06.cil"), ["-D"]),
            ("stack_pol31_D_r2", norm_list("vc_mod05_mod06.cil"), ["-D"]),
            ("stack_dev_D_r1", dev_list("vc_mod05_mod06.cil"), ["-D"]),
            ("stack_dev_D_r2", dev_list("vc_mod05_mod06.cil"), ["-D"]),
        ]
        # Run in batches of 7 to stay fast and L3-cache friendly
        for i in range(0, len(bin_specs), 7):
            batch = bin_specs[i:i + 7]
            bprocs: dict[str, tuple[Path, Path, object, subprocess.Popen]] = {}
            try:
                for tag, cils, extra in batch:
                    out_p = cdir / f"{tag}.bin"
                    log_p = cdir / f"{tag}.bin.log"
                    cmd = [str(SECILC), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny"] + extra + [
                        "-o", str(out_p), "-f", "/dev/null"
                    ] + cils
                    fh = open(log_p, "wb")
                    bprocs[tag] = (out_p, log_p, fh, subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT))
                for tag, _cils, _extra in batch:
                    out_p, log_p, fh, p = bprocs[tag]
                    p.wait()
                    fh.close()
                    out = log_p.read_text(encoding="utf-8", errors="replace")
                    assert p.returncode == 0, f"{tag} build failed rc={p.returncode}: {out}"
                    bin_info[tag] = (out_p.stat().st_size, sha256_file(out_p), out_p)
            finally:
                for _tag, (_op, _lp, fh, p) in bprocs.items():
                    if p.poll() is None:
                        p.terminate()
                        try:
                            p.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait()
                    if not fh.closed:
                        fh.close()

        for pair in ("mod06_pol31", "mod06_pol31_D", "mod06_dev", "mod06_dev_D", "stack_pol31_D", "stack_dev_D"):
            assert bin_info[f"{pair}_r1"][:2] == bin_info[f"{pair}_r2"][:2], f"{pair} R1 != R2"

        assert bin_info["base_pol31_D"][1] != bin_info["mod06_pol31_D_r1"][1], "NO-OP normal policy.31!"
        assert bin_info["base_dev_D"][1] != bin_info["mod06_dev_D_r1"][1], "NO-OP developer_policy!"
        assert bin_info["mod06_pol31_D_r1"][1] != bin_info["stack_pol31_D_r1"][1], "NO-OP stacked normal!"
        assert bin_info["mod06_dev_D_r1"][1] != bin_info["stack_dev_D_r1"][1], "NO-OP stacked dev!"
        ok("Deterministic binary policy R1==R2 & non-NO-OP hash ablation PASS")

        base_av = "\n".join([
            "AV dijun_bt_bridge dijun_sidecar_data_file file rename DENY",
            "AV dijun_bt_bridge dijun_sidecar_data_file file create ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file file write ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file file unlink ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file file open ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file file read ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file file getattr ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file dir remove_name ALLOW",
            "AV dijun_bt_bridge dijun_sidecar_data_file dir add_name ALLOW",
            "AV dijun_bt_bridge data_vendor file rename DENY",
            "AV dijun_bt_bridge data_vendor file unlink DENY",
            "AV dijun_bt_bridge dijun_sidecar_data_file file execute DENY",
            "AV dijun_bt_bridge system_file file write DENY",
            "AV netsysnative netmanager udp_socket read ALLOW",
            "AV netsysnative netmanager udp_socket write ALLOW",
            "AV netsysnative locationhub udp_socket read ALLOW",
            "AV netsysnative locationhub tcp_socket read ALLOW",
            "AV netsysnative time_service udp_socket read ALLOW",
            "AV init toybox_exec file execute_no_trans ALLOW",
            "AV init proc_file file write ALLOW",
            "AV init vendor_etc_file file read ALLOW",
            "AV init data_service_el1_file file create ALLOW",
            "AV init data_service_el1_file file write ALLOW",
            "AV init data_service_el1_file file setattr ALLOW",
            "AV init data_service_el1_file file relabelto ALLOW",
            "AV wifi_manager_service data_service_el1_file file read ALLOW",
            "AV wifi_manager_service data_service_el1_file file write ALLOW",
        ]) + "\n"

        mod06_av = base_av.replace(
            "AV dijun_bt_bridge dijun_sidecar_data_file file rename DENY",
            "AV dijun_bt_bridge dijun_sidecar_data_file file rename ALLOW",
        )
        stack_av = mod06_av + "\n".join([
            "AV dijun_sidecar_cam sysfs_attr dir search ALLOW",
            "AV cameradaemon sysfs_leds file write ALLOW",
            "AV cameradaemon dev_xring_dtof chr_file getattr ALLOW",
            "AV cameradaemon dev_xring_dtof chr_file open DENY",
            "AV cameradaemon sysfs_power file write DENY",
            "AV cameradaemon sysfs_rfkill file write DENY",
        ]) + "\n"

        for tag, spec_txt in (
            ("base_pol31_D", base_av),
            ("base_dev_D", base_av),
            ("mod06_pol31_r1", mod06_av),
            ("mod06_pol31_D_r1", mod06_av),
            ("mod06_dev_r1", mod06_av),
            ("mod06_dev_D_r1", mod06_av),
            ("stack_pol31_D_r1", stack_av),
            ("stack_dev_D_r1", stack_av),
        ):
            r = subprocess.run([str(sepol_bin), str(bin_info[tag][2])], input=spec_txt, text=True, capture_output=True)
            assert r.returncode == 0, f"libsepol FAIL on {tag}:\n{r.stdout}\n{r.stderr}"
            summary = r.stdout.strip().splitlines()[-1]
            av_lines.append(f"  [{tag:17s}] {summary}")
            print(f"  [{tag:17s}] {summary}", flush=True)
        for tag in ("base_pol31_D", "base_dev_D", "mod06_pol31_r1", "mod06_pol31_D_r1", "mod06_dev_r1", "mod06_dev_D_r1", "stack_pol31_D_r1", "stack_dev_D_r1"):
            sz, sh, _ = bin_info[tag]
            print(f"  BIN {tag:17s}: {sz} B sha256={sh}", flush=True)
        ok(f"libsepol AV ablation & stacked mod05+mod06 assertions ALL PASS ({time.monotonic() - t0:.2f}s)")

    wall = time.monotonic() - t0
    if report_out is not None and secilc_phase == "all":
        report_out.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            f"=== MOD06 WS-C secilc35 Dual-Policy & Ablation Verification (wall={wall:.2f}s) ===",
            f"baseline: mod04-r4 vendor_b:/etc/selinux/vendor_common.cil ({len(vc_base_txt.encode('utf-8'))} B, sha256={vc_base_sha[:16]})",
            "flags: -m -M true -G -O -c 31 -U deny (+ -N for binary build, + -D for Phase-1 strip-dontaudit)",
            f"delta_file: selinux_mod06_conn.cil (rules={len(rules)}, self_dups=0, base_dups=0, w49f_netsys_dups=0, mod05_dups=0, typepermissive=0, new_types=0, dontaudit=0, u00b7=0)",
            "stacked_with: bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_mod05_camera.cil (7 rules)",
            "--- Stripped MOD06 CIL Rules ---",
            *[f"  {i}. {r}" for i, r in enumerate(rules, 1)],
            "--- Strict Neverallow Counts ---",
            *na_lines,
            "--- Ablation & Deterministic Binary Builds (Clean R1 == R2) ---",
            f"  base_pol31_D  (-N -O -D) : {bin_info['base_pol31_D'][0]} B sha256={bin_info['base_pol31_D'][1]}",
            f"  base_dev_D    (-N -O -D) : {bin_info['base_dev_D'][0]} B sha256={bin_info['base_dev_D'][1]}",
            f"  mod06_pol31   (-N -O)    : {bin_info['mod06_pol31_r1'][0]} B sha256={bin_info['mod06_pol31_r1'][1]} R1==R2:True",
            f"  mod06_pol31_D (-N -O -D) : {bin_info['mod06_pol31_D_r1'][0]} B sha256={bin_info['mod06_pol31_D_r1'][1]} R1==R2:True non_noop_vs_base:True",
            f"  mod06_dev     (-N -O)    : {bin_info['mod06_dev_r1'][0]} B sha256={bin_info['mod06_dev_r1'][1]} R1==R2:True",
            f"  mod06_dev_D   (-N -O -D) : {bin_info['mod06_dev_D_r1'][0]} B sha256={bin_info['mod06_dev_D_r1'][1]} R1==R2:True non_noop_vs_base:True",
            f"  stack_pol31_D (-N -O -D) : {bin_info['stack_pol31_D_r1'][0]} B sha256={bin_info['stack_pol31_D_r1'][1]} R1==R2:True non_noop_vs_mod06:True",
            f"  stack_dev_D   (-N -O -D) : {bin_info['stack_dev_D_r1'][0]} B sha256={bin_info['stack_dev_D_r1'][1]} R1==R2:True non_noop_vs_mod06:True",
            "--- libsepol AV Ablation Assertions ---",
            *av_lines,
        ]
        report_out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-secilc35", action="store_true", help="Run secilc35 dual-policy & libsepol ablation")
    ap.add_argument("--secilc-phase", choices=("all", "bin", "na-norm", "na-dev"), default="all")
    ap.add_argument("--reuse-cdir", default=None, help="Reuse extracted CIL work directory across phases")
    ap.add_argument("--scratch", default=str(WS_ROOT / ".build_tmp/mod06_wsc/py_tests"))
    ap.add_argument("--secilc-report", default=None)
    args = ap.parse_args()

    scratch = Path(args.scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        test_wifi_configs()
        test_init_cfgs_and_build_00c(scratch)
        test_shell_static_hygiene()
        test_cil_static_and_compile(
            scratch,
            run_secilc=args.run_secilc35,
            report_out=Path(args.secilc_report) if args.secilc_report else None,
            secilc_phase=args.secilc_phase,
            reuse_cdir=Path(args.reuse_cdir) if args.reuse_cdir else None,
        )
        print(f"=== ALL PYTHON GATES PASSED ({checks} checks) ===", flush=True)
        return 0
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)


if __name__ == "__main__":
    raise SystemExit(main())
