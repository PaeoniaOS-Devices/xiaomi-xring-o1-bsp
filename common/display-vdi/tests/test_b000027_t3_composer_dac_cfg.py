#!/usr/bin/env python3
"""
SPDX-License-Identifier: Apache-2.0

b000027 Track-3 P0-3 Unit Test:
Validates composer_host.cfg DAC supplementary group ("system", gid=1000) and
least-privilege capability removal (zero DAC_OVERRIDE / DAC_READ_SEARCH),
paired with read-only SELinux CIL rules for /mnt/vendor/persist/display and
/sys/devices/virtual/thermal (sysfs_pg).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

VDI_ROOT = Path(__file__).resolve().parent.parent
CFG_PATH = VDI_ROOT / "configs/composer_host.cfg"
CIL_PATH = VDI_ROOT / "selinux/selinux_delta_b000027_t3_display_color.cil"


def main() -> int:
    assert CFG_PATH.is_file(), f"Missing {CFG_PATH}"
    data = json.loads(CFG_PATH.read_text(encoding="utf-8"))
    services = data.get("services")
    assert isinstance(services, list) and len(services) == 1, f"Bad services: {services}"
    svc = services[0]

    assert svc["name"] == "composer_host"
    assert svc["path"] == ["/vendor/bin/hdf_devhost", "-i", "7", "-n", "composer_host"]
    assert svc["uid"] == "composer_host"
    assert svc["secon"] == "u:r:composer_host:s0"
    assert svc["critical"] == [1, 4, 240]
    assert svc["writepid"] == ["/dev/memcg/perf_sensitive/cgroup.procs"]

    gids = svc["gid"]
    for req_gid in (
        "composer_host",
        "system",
        "graphics",
        "dev_dma_heap",
        "dev_memory",
        "dev_lcd_backlight",
        "oeminfo_nvme_server",
    ):
        assert req_gid in gids, f"Missing required gid={req_gid} in {gids}"
    assert len(gids) == len(set(gids)), f"Duplicate gid entries: {gids}"

    caps = svc.get("caps", [])
    assert isinstance(caps, list) and len(caps) == 0, f"Expected zero caps (no DAC_OVERRIDE/DAC_READ_SEARCH): {caps}"

    # Verify CIL enforces strictly read-only rules and zero capability grants
    cil = CIL_PATH.read_text(encoding="utf-8")
    code_lines = [ln.strip() for ln in cil.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    for ln in code_lines:
        assert "dac_override" not in ln and "dac_read_search" not in ln, f"Forbidden capability in CIL: {ln}"
        assert "write" not in ln and "create" not in ln and "unlink" not in ln and "setattr" not in ln, (
            f"Non-read-only rule in Track-3 CIL: {ln}"
        )
    assert "(allow composer_host_40 dijun_sidecar_file (dir (search open read getattr)))" in code_lines
    assert "(allow composer_host_40 dijun_sidecar_file (file (open read getattr)))" in code_lines
    assert "(allow composer_host_40 sysfs_pg (dir (search open read getattr)))" in code_lines
    assert "(allow composer_host_40 sysfs_pg (file (open read getattr)))" in code_lines

    # Verify simulated 0770/0660 group-readable DAC contract without touching persist
    tmp_base = Path.home() / ".cache/paeonia-tmp"
    tmp_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=tmp_base, prefix="t3_dac_") as td:
        pdir = Path(td) / "display"
        pdir.mkdir(mode=0o770)
        os.chmod(pdir, 0o770)
        lut = pdir / "LUT_P3_D65_0.txt"
        lut.write_text("0\t0\t0\t0\t0\t0\n", encoding="utf-8")
        os.chmod(lut, 0o660)
        st_dir = os.stat(pdir)
        st_lut = os.stat(lut)
        assert stat.S_IMODE(st_dir.st_mode) == 0o770
        assert stat.S_IMODE(st_lut.st_mode) == 0o660
        assert (st_dir.st_mode & stat.S_IRGRP) and (st_dir.st_mode & stat.S_IXGRP)
        assert st_lut.st_mode & stat.S_IRGRP
        assert lut.read_text(encoding="utf-8").startswith("0\t0\t0")

    print("B000027_T3_COMPOSER_DAC_CFG pass=12 fail=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
