#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Self-check gate for #08.4 true hardware fscrypt=1 cold-boot contract & #10S userspace fixes."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG00C = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
FILE_CONTEXTS = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"
GAMESCHED_XML = BSP_ROOT / "bsp/perf-standby/configs/gamesched_config.xml"
SIDECAR_WAIT_C = BSP_ROOT / "bsp/perf-standby/src/dijun_sidecar_wait.c"
DATA_SEED_C = BSP_ROOT / "bsp/perf-standby/src/dijun_data_seed.c"
PERF_DAEMON_C = BSP_ROOT / "bsp/perf-standby/src/perf/dijun_xring_perf_daemon.c"
SC_INIT_1 = BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c"
SC_INIT_2 = BSP_ROOT / "bsp/vpu-bridge/src/sidecar_init/dijun_sidecar_init.c"

checks = 0


def ok(msg: str) -> None:
    global checks
    checks += 1
    print(f"PASS [{checks}]: {msg}")


def load_json_nodup(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw, f"Forbidden U+00B7 in {path}"

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=hook)


def strip_c_comments(txt: str) -> str:
    txt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
    txt = re.sub(r"//[^\n]*", "", txt)
    return txt


def test_mod08p4_dual_fstab_and_init_timing() -> None:
    # 1. fstab.O1_asic -> ONLY /data f2fs with fscrypt=1 opt #1, <=14 opts, inlinecrypt, discard_unit=segment, wait
    f_data = [
        ln.strip()
        for ln in (CFG00C / "fstab.O1_asic").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(f_data) == 1, f"fstab.O1_asic must contain ONLY /data line, got {len(f_data)}"
    cols = f_data[0].split()
    assert cols[0] == "/dev/block/by-name/userdata"
    assert cols[1] == "/data"
    assert cols[2] == "f2fs"
    opts = cols[3].split(",")
    assert opts[0] == "fscrypt=1:aes-256-cts:aes-256-xts", f"opt #1 must be fscrypt=1, got {opts[0]}"
    assert "fscrypt=2" not in cols[3], "Forbidden fscrypt=2 in fstab.O1_asic"
    assert len(opts) <= 14, f"fstab.O1_asic option count {len(opts)} exceeds startup_init cap 14"
    assert "discard_unit=segment" in opts
    assert "inlinecrypt" in opts
    assert "noload" not in opts, "ext4-only noload must not appear on f2fs /data"
    assert cols[4] == "wait"

    # 2. fstab.O1_asic.cal -> 5 stock ext4 ro,noload partitions
    f_cal = [
        ln.strip()
        for ln in (CFG00C / "fstab.O1_asic.cal").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(f_cal) == 5, f"fstab.O1_asic.cal must contain 5 calibration lines, got {len(f_cal)}"
    cal_parts = set()
    for ln in f_cal:
        c = ln.split()
        assert c[2] == "ext4"
        assert "ro" in c[3].split(",") and "noload" in c[3].split(",")
        assert c[4] == "wait"
        cal_parts.add(c[0].split("/")[-1])
    assert cal_parts == {"persist", "nvdata", "nvcfg", "protect_f", "protect_s"}

    # 3. init.O1_asic.cfg -> fs uses fstab.O1_asic.cal (never fstab.O1_asic!)
    o1 = load_json_nodup(CFG00C / "init.O1_asic.cfg")
    o1_jobs = {j["name"]: j["cmds"] for j in o1["jobs"]}
    assert o1_jobs["fs"] == ["mount_fstab /vendor/etc/fstab.O1_asic.cal"]

    # 4. init.dijun.sidecar.cfg -> fs TEE barrier strictly before post-fs-data, ZERO ELx mkdirs in fs!
    sc = load_json_nodup(CFG00C / "init.dijun.sidecar.cfg")
    sc_jobs = {j["name"]: j["cmds"] for j in sc["jobs"]}
    sc_svcs = {s["name"]: s for s in sc["services"]}
    fs_cmds = sc_jobs["fs"]

    for c in fs_cmds:
        assert not re.search(r"/data/(app|service|chipset)/el\d", c), f"Forbidden ELx touch in fs: {c}"
        assert "bootevent.dijun.sidecar.ready" not in c, "sidecar.ready must never be set in fs"

    # Exact ordering in fs:
    #   chained 5s kmod.ready (defeats OHOS init WaitForFile 5s clamp) -> mkdirs ->
    #   explicit restorecon /data/vendor/dijun & /data/local/tmp (defeats DoMkDir stale EEXIST bug) ->
    #   rm stale pre_el1 -> pre_el1 -> wait pre_el1 -> sidecar_init -> tee_ready_wait ->
    #   chained 7x5s (=35s) tee.ready (defeats OHOS init WaitForFile 5s clamp)
    for c in fs_cmds:
        m_w = re.match(r"^wait\s+\S+\s+(\d+)$", c)
        if m_w:
            assert int(m_w.group(1)) <= 5, f"OHOS init WaitForFile clamps >5s to 5s; must chain <=5s waits: {c}"
    kmod_wait_idxs = [i for i, c in enumerate(fs_cmds) if c == "wait /dev/.dijun_kmod.ready 5"]
    tee_wait_idxs = [i for i, c in enumerate(fs_cmds) if c == "wait /dev/.dijun_tee.ready 5"]
    assert len(kmod_wait_idxs) >= 2, f"Expected >=2 chained 5s kmod waits, got {len(kmod_wait_idxs)}"
    assert len(tee_wait_idxs) >= 7, f"Expected >=7 chained 5s (35s) tee waits, got {len(tee_wait_idxs)}"
    idx_kmod = kmod_wait_idxs[-1]
    idx_rc_vd = fs_cmds.index("restorecon /data/vendor/dijun")
    idx_rc_lt = fs_cmds.index("restorecon /data/local/tmp")
    idx_rm = fs_cmds.index("rm /data/vendor/dijun/.seed_pre_el1_ready")
    idx_pre = fs_cmds.index("start dijun_data_seed_pre_el1")
    idx_wpre = fs_cmds.index("wait /data/vendor/dijun/.seed_pre_el1_ready 5")
    idx_sci = fs_cmds.index("start dijun_sidecar_init")
    idx_tee = fs_cmds.index("start dijun_tee_ready_wait")
    idx_wtee = tee_wait_idxs[0]
    assert idx_kmod < idx_rc_vd < idx_rm and idx_kmod < idx_rc_lt < idx_rm, "fs restorecon ordering violated"
    assert idx_kmod < idx_rm < idx_pre < idx_wpre < idx_sci < idx_tee < idx_wtee, "fs barrier ordering violated"

    # Zero duplicate start dijun_sidecar_init in param:startup.service.ctl.dijun_data_seed=5
    seed5 = sc_jobs["param:startup.service.ctl.dijun_data_seed=5"]
    assert "start dijun_sidecar_init" not in seed5, "Duplicate start dijun_sidecar_init in dijun_data_seed=5"
    assert "start dijun_sidecar_wait" in seed5
    # R8-r4 (0010): remove 0007's 3 chipset_init-failing restorecon /data/service/el1/public/huks_service*
    # lines (already labeled by system_b PID 1 in post-fs-data) while retaining early start huks_service.
    for c in seed5:
        assert not c.startswith("restorecon /data/service/el1/public/huks_service"), (
            f"Forbidden chipset_init huks_service restorecon in dijun_data_seed=5: {c}"
        )
    expected_huks_tail = [
        "start dijun_sidecar_wait",
        "start huks_service",
    ]
    assert seed5[-2:] == expected_huks_tail, f"dijun_data_seed=5 tail mismatch: {seed5}"

    # bootevent.dijun.sidecar.ready=true ONLY triggered by full dijun_sidecar_wait=5, NEVER tee_ready_wait
    assert "param:startup.service.ctl.dijun_tee_ready_wait=5" not in sc_jobs
    assert sc_jobs["param:startup.service.ctl.dijun_sidecar_wait=5"] == ["setparam bootevent.dijun.sidecar.ready true"]

    # Service definitions
    assert sc_svcs["dijun_data_seed_pre_el1"]["path"] == [
        "/vendor/bin/dijun_data_seed",
        "--pre-el1",
        "--ready-file",
        "/data/vendor/dijun/.seed_pre_el1_ready",
    ]
    assert sc_svcs["dijun_tee_ready_wait"]["path"] == [
        "/vendor/bin/dijun_sidecar_wait",
        "--tee-only",
        "--ready-file",
        "/dev/.dijun_tee.ready",
        "--timeout-ms",
        "30000",
    ]
    assert sc_svcs["dijun_ril_wait"]["path"] == ["/vendor/bin/dijun_sidecar_wait", "--wait-rild"]

    # 5. build_00c storage_daemon.cfg -> direct /system/bin/storage_daemon (zero storage-ram-launcher!)
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    assert 's["path"] = ["/system/bin/storage_daemon"]' in b00_txt
    assert 's["path"] = ["/system/bin/storage-ram-launcher"]' not in b00_txt
    assert "/vendor/etc/fstab\\.O1_asic\\.cal" in FILE_CONTEXTS.read_text(encoding="utf-8")

    # 6. dijun_sidecar_wait.c strictly zero fchmod/fchmodat
    sw_code = strip_c_comments(SIDECAR_WAIT_C.read_text(encoding="utf-8"))
    assert not re.search(r"\bfchmod(?:at2?)?\s*\(", sw_code), "Forbidden fchmod/fchmodat in dijun_sidecar_wait.c"
    assert "--tee-only" in sw_code and "O_EXCL" in sw_code and "O_NOFOLLOW" in sw_code
    assert "--pre-el1" in DATA_SEED_C.read_text(encoding="utf-8")
    ok("#08.4 dual fstab, fs TEE barrier ordering, zero-ELx pre-el1, direct storage_daemon, fchmod=0 PASS")


def test_mod10s_userspace_fixes() -> None:
    # 1. Zero simple_ondemand writes to l3_devfreq/ddr_devfreq across the entire BSP scripts & perf daemon
    target_scripts = [
        BSP_ROOT / "bsp/perf-standby/scripts/dijun_opt4_v331_tune_ae.sh",
        BSP_ROOT / "bsp/perf-standby/scripts/dijun_opt4_runtime_tune.sh",
        BSP_ROOT / "bsp/perf-standby/scripts/hotload_os4_15mods_4groups.sh",
    ]
    for sp in target_scripts:
        txt = sp.read_text(encoding="utf-8")
        assert "\u00b7" not in txt, f"U+00B7 in {sp}"
        code = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
        assert "simple_ondemand" not in code or "available_governors" in [
            ln for ln in code.splitlines() if "simple_ondemand" in ln
        ][0], f"Stale simple_ondemand in active code of {sp.name}"
        for ln in code.splitlines():
            if "simple_ondemand" in ln:
                assert "available_governors" in ln, f"Forbidden simple_ondemand usage in {sp.name}: {ln}"

    pd_code = strip_c_comments(PERF_DAEMON_C.read_text(encoding="utf-8"))
    assert "simple_ondemand" not in pd_code, "Forbidden simple_ondemand remains in dijun_xring_perf_daemon.c"
    assert 'const char *gov = "powersave";' in pd_code

    # 2. Zero bare ddrfreq path typos (gamesched_config.xml is BYOF; validate when present)
    if not GAMESCHED_XML.exists():
        print("[SKIP-BYOF] gamesched_config.xml absent; normalize locally via tools/byof/generate_byof_configs.py gamesched")
    ddrfreq_targets = (
        *((GAMESCHED_XML,) if GAMESCHED_XML.exists() else ()),
        FILE_CONTEXTS,
        CFG00C / "init.dijun.power_perf.cfg",
        BSP_ROOT / "bsp/perf-standby/configs/init.dijun.m4.cfg",
        BUILD_00C,
    )
    for p in ddrfreq_targets:
        txt = p.read_text(encoding="utf-8")
        assert "\u00b7" not in txt, f"U+00B7 in {p}"
        assert "/devfreq/ddrfreq/" not in txt, f"Stale /devfreq/ddrfreq/ typo in {p}"
        assert "/devfreq/ddr_devfreq/" in txt, f"Missing /devfreq/ddr_devfreq/ in {p}"

    # 3. 4 empty .cfg files covered in build_00c legacy_remove_manifest
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    for empty_cfg in (
        "system/etc/init/init.dijun.purity_deadsvc_stop.cfg",
        "etc/init/aptouch.cfg",
        "etc/init/init.thermal.cfg",
        "etc/init/init_off_find.cfg",
    ):
        assert empty_cfg in b00_txt, f"Missing empty cfg cleanup entry: {empty_cfg}"

    # 4. dijun_sidecar_init.c dual copies identical + restricted sec sockets preserved + mali_cl accessible
    b1 = SC_INIT_1.read_bytes()
    b2 = SC_INIT_2.read_bytes()
    assert b1 == b2, "dijun_sidecar_init.c dual copies diverged!"
    t1 = b1.decode("utf-8")
    assert "is_restricted_sec_socket_name" in t1
    assert '"keymint.v1"' in t1 and '"gatekeeper.v1"' in t1 and '"fp.v1"' in t1
    ok("#10S zero simple_ondemand, zero ddrfreq typos, 4/4 empty cfgs in remove manifest, sidecar_init parity PASS")


def main() -> int:
    test_mod08p4_dual_fstab_and_init_timing()
    test_mod10s_userspace_fixes()
    print(f"VERIFY_MOD08P4_FSCRYPT_AND_MOD10S_CONTRACT=PASS checks={checks}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
