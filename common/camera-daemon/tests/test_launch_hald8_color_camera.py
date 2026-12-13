#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""
End-to-End, Poisoned-PATH, and Adversarial Security Tests for:
  scripts/launch_hald8_color_camera.sh (#11.4 Zero-Daemon Hald8Color Camera Launcher)
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

DELIV_DIR = Path(__file__).resolve().parent.parent
LAUNCHER_SH = DELIV_DIR / "tools/launch_hald8_color_camera.sh"
ARBITER_C = DELIV_DIR / "src/cam/src/dijun_hald8_color_cam_arbiter.c"
ARBITER_INC = DELIV_DIR / "src/cam/include"


def _find_workspace() -> Path:
    for anc in DELIV_DIR.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
            return anc
    return DELIV_DIR.parent


WORKSPACE = _find_workspace()

SC_MAGIC = 0x444A5343
SC_VER = 1
SUBSYS_CAM = 6
FLAG_RESP = 1 << 1
OP_ACQ = 0x0100
OP_REL = 0x0101
OP_DIAG = 0x0404
ROUTE_HMOS_A = 1
ROUTE_ANCO_B = 2


class MockCamV1Server:
    """Pure Python AF_UNIX SOCK_SEQPACKET mock server speaking exact dijun_sc_hdr24."""

    def __init__(self, sock_path: Path, mode: int = 0o660, delay_s: float = 0.0, reclaim_diag_delay_s: float = 0.0) -> None:
        self.sock_path = sock_path
        self.mode = mode
        self.delay_s = delay_s
        self.reclaim_diag_delay_s = reclaim_diag_delay_s
        self.active_route = ROUTE_HMOS_A
        self.active_prio = 50
        self.active_sid = 0
        self.next_sid = 5001
        self.isp_yielded = 0
        self.isp_worker_pid = 31337
        self.handovers = 0
        self.reclaims = 0
        self._reclaim_delay_armed = False
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thr: threading.Thread | None = None

    def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists() or self.sock_path.is_symlink():
            self.sock_path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.bind(str(self.sock_path))
        os.chmod(self.sock_path, self.mode)
        s.listen(8)
        s.settimeout(0.05)
        self._sock = s
        self._thr = threading.Thread(target=self._loop, daemon=True)
        self._thr.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thr:
            self._thr.join(timeout=2.0)
        if self._sock:
            self._sock.close()
        if self.sock_path.exists():
            self.sock_path.unlink()

    def _serve_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.1)
        try:
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data or len(data) < 24:
                    break
                magic, ver, subsys, _fdc, op, _fl, seq, _st, plen = struct.unpack("<IHBBHHIiI", data[:24])
                if magic != SC_MAGIC or ver != SC_VER or subsys != SUBSYS_CAM:
                    break
                pay = data[24:24 + plen]
                if op == OP_ACQ and len(pay) >= 48:
                    if self.delay_s > 0:
                        time.sleep(self.delay_s)
                    route, prio, _pid, _sid_req = struct.unpack("<IIiI", pay[:16])
                    self.active_sid = self.next_sid
                    self.next_sid += 1
                    self.active_route = route
                    self.active_prio = prio
                    if route == ROUTE_ANCO_B:
                        self.handovers += 1
                        self.isp_yielded = 1
                        self.isp_worker_pid = 0
                    resp = struct.pack("<QIIII", self.active_sid, self.active_route, 0x1F, 0x00010100, 0)
                    hdr = struct.pack("<IHBBHHIiI", SC_MAGIC, SC_VER, SUBSYS_CAM, 0, op, FLAG_RESP, seq, 0, len(resp))
                    try:
                        conn.send(hdr + resp)
                    except OSError:
                        break
                elif op == OP_REL and len(pay) >= 16:
                    if self.active_route == ROUTE_ANCO_B:
                        self.reclaims += 1
                    self.active_route = ROUTE_HMOS_A
                    self.active_prio = 50
                    self.active_sid = 0
                    self.isp_yielded = 0
                    self.isp_worker_pid = 31337
                    if self.reclaim_diag_delay_s > 0:
                        self._reclaim_delay_armed = True
                    hdr = struct.pack("<IHBBHHIiI", SC_MAGIC, SC_VER, SUBSYS_CAM, 0, op, FLAG_RESP, seq, 0, 0)
                    try:
                        conn.send(hdr)
                    except OSError:
                        break
                elif op == OP_DIAG:
                    if self._reclaim_delay_armed and self.reclaim_diag_delay_s > 0:
                        self._reclaim_delay_armed = False
                        time.sleep(self.reclaim_diag_delay_s)
                    # 88-byte struct dijun_lca_arbiter_diag_resp (with 4B tail pad)
                    diag = struct.pack(
                        "<IIQIIIIQQIIIIIIIiI4x",
                        self.active_route,
                        self.active_prio,
                        self.active_sid,
                        self.isp_yielded,
                        self.handovers,
                        self.reclaims,
                        0,      # borrow_frame_count
                        800,    # last_handover_us
                        800,    # max_handover_us
                        2,      # closed_xrisp_fds_last
                        1,      # sat_node_present
                        0,      # isz_mode_active
                        1,      # npu_aiawb_gate
                        1,      # hald8_color_global_enabled
                        0,      # hald8_color_last_style
                        0,      # dps_completed_count
                        self.isp_worker_pid,
                        1,      # isp_worker_generation
                    )
                    assert len(diag) == 88
                    hdr = struct.pack("<IHBBHHIiI", SC_MAGIC, SC_VER, SUBSYS_CAM, 0, op, FLAG_RESP, seq, 0, len(diag))
                    try:
                        conn.send(hdr + diag)
                    except OSError:
                        break
        finally:
            conn.close()

    def _loop(self) -> None:
        assert self._sock is not None
        client_threads: list[threading.Thread] = []
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()
            client_threads.append(t)
        for t in client_threads:
            t.join(timeout=1.0)


def safe_rmtree(p: Path) -> None:
    if not p.exists() and not p.is_symlink():
        return
    if p.is_symlink() or p.is_file():
        p.unlink()
        return
    for r, ds, fs in os.walk(p, topdown=False, followlinks=False):
        rp = Path(r)
        for f in fs:
            (rp / f).unlink()
        for d in ds:
            dp = rp / d
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
    p.rmdir()


class TestLaunchHald8ColorCameraSh(unittest.TestCase):
    host_arbiter: Path
    class_tmp: Path

    @classmethod
    def setUpClass(cls) -> None:
        base = Path(os.environ.get("DIJUN_TEST_TMPDIR", str(WORKSPACE / ".build_tmp/test_launch_hald8_color")))
        base.mkdir(parents=True, exist_ok=True)
        cls.class_tmp = Path(tempfile.mkdtemp(prefix="sh_", dir=str(base)))
        cls.host_arbiter = cls.class_tmp / "dijun_hald8_color_cam_arbiter_host"
        clang = shutil.which("clang") or "/usr/bin/clang"
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-D_FORTIFY_SOURCE=3",
                "-Wall", "-Wextra", "-Werror", "-pthread",
                f"-I{ARBITER_INC}",
                str(ARBITER_C),
                "-o", str(cls.host_arbiter),
            ],
            check=True,
        )
        cls.host_arbiter.chmod(0o755)

    @classmethod
    def tearDownClass(cls) -> None:
        safe_rmtree(cls.class_tmp)

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m", dir=str(self.class_tmp)))
        self.mock_root = self.tmp / "r"
        for sub in (
            "vendor/bin",
            "dev/unix/socket/dijun",
            "data/vendor/dijun",
            "data/virt_service/anco_os4_ro",
            "data/dijun-ext",
            "data/dijun-shared/DCIM/Camera",
            "data/hmos_cam/hald8_color_dcim",
        ):
            (self.mock_root / sub).mkdir(parents=True, exist_ok=True)
        # Copy host arbiter binary into mock_root
        shutil.copy2(self.host_arbiter, self.mock_root / "vendor/bin/dijun_hald8_color_cam_arbiter")
        (self.mock_root / "vendor/bin/dijun_hald8_color_cam_arbiter").chmod(0o755)
        (self.mock_root / "data/dijun-ext/anco_os4_gms_rootfs.erofs").write_bytes(b"MOCK_EROFS")

        # Poisoned PATH containing ONLY minimal POSIX sh essentials (NO awk, tr, sed, perl, bash, grep!)
        self.poison_bin = self.tmp / "pbin"
        self.poison_bin.mkdir()
        for cmd in ("sh", "mkdir", "ln", "cp"):
            src = shutil.which(cmd)
            if src:
                os.symlink(src, self.poison_bin / cmd)

        self.sock_dir = Path(tempfile.mkdtemp(prefix="s_", dir=str(self.class_tmp.parent)))
        self.sock_path = self.sock_dir / "c.v1"

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)
        safe_rmtree(self.sock_dir)

    def _write_exec(self, rel: str, body: str) -> Path:
        p = self.mock_root / rel
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
        return p

    def _run_launcher(self, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = {"PATH": str(self.poison_bin), "LC_ALL": "C"}
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["/bin/sh", str(LAUNCHER_SH), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=15,
        )

    def test_static_toybox_hygiene_and_syntax(self) -> None:
        src = LAUNCHER_SH.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", src)
        self.assertNotIn("<<", src, "heredoc <<EOF forbidden")
        self.assertNotIn("\\|", src, "BRE alt-pipe forbidden")
        self.assertNotIn("recursive-remove", src, "recursive-remove forbidden")
        # Strip comments before checking forbidden tools
        code_lines = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith("#"))
        for bad in (r"\bawk\b", r"\btr\b", r"\bsed\b", r"\bperl\b", r"\beval\b", r"\bgrep\b"):
            self.assertIsNone(re.search(bad, code_lines), f"Forbidden token {bad} found in launcher")
        chk = subprocess.run(["/bin/sh", "-n", str(LAUNCHER_SH)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_dry_run_under_poisoned_path(self) -> None:
        p1 = self._run_launcher(["--dry-run"])
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertIn("MOD11P4_LAUNCH_HALD8_COLOR_DRY_RUN_PASS", p1.stdout)

        p2 = self._run_launcher(["--start", "--mock-root", str(self.mock_root)], {"FORCE_DRY_RUN": "1"})
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertIn("MOD11P4_LAUNCH_HALD8_COLOR_DRY_RUN_PASS", p2.stdout)

    def test_e2e_start_sync_status_stop_under_poisoned_path(self) -> None:
        vfs_log = self.tmp / "vfs.log"
        ctl_log = self.tmp / "ctl.log"
        dcim_dir = self.mock_root / "data/dijun-shared/DCIM/Camera"
        self._write_exec(
            "vendor/bin/dijun_vfs_share_mounter",
            f"#!/bin/sh\nprintf 'VFS %s\\n' \"$*\" >> '{vfs_log}'\nexit 0\n",
        )
        self._write_exec(
            "vendor/bin/dijun-anco-ctl",
            "#!/bin/sh\n"
            f"printf 'CTL %s\\n' \"$*\" >> '{ctl_log}'\n"
            "if [ \"$1\" != 'exec' ] || [ \"$2\" != '--' ]; then exit 2; fi\n"
            "if [ \"$3\" = 'am' ] && [ \"$4\" = 'start' ]; then\n"
            f"  printf 'FAKE_JPEG_DATA' > '{dcim_dir}/IMG_HALD8_COLOR_001.jpg'\n"
            f"  printf 'PENDING_DATA' > '{dcim_dir}/.pending-001.jpg'\n"
            "fi\n"
            "exit 0\n",
        )

        # Include realistic 380ms post-release WaitIspWorkerReadyBounded delay!
        srv = MockCamV1Server(self.sock_path, mode=0o660, reclaim_diag_delay_s=0.38)
        srv.start()
        try:
            r_start = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path),
                "--allow-self-cred", "--timeout-ms", "120",
            ])
            self.assertEqual(r_start.returncode, 0, r_start.stdout + r_start.stderr)
            self.assertIn("MOD11P4_LAUNCH_HALD8_COLOR_START_PASS", r_start.stdout)
            vfs_txt = vfs_log.read_text(encoding="utf-8")
            self.assertIn("--mount-erofs", vfs_txt)
            self.assertIn("--unmount --erofs-target", vfs_txt)
            ctl_txt = ctl_log.read_text(encoding="utf-8")
            self.assertIn("exec -- setprop ctl.start vendor.camera-provider-2-7", ctl_txt)
            self.assertIn("exec -- am start -W -n com.android.camera/com.android.camera.Camera", ctl_txt)
            self.assertIn("exec -- am force-stop com.android.camera", ctl_txt)
            self.assertIn("exec -- setprop ctl.stop vendor.camera-provider-2-7", ctl_txt)
            self.assertEqual(srv.handovers, 1)
            self.assertEqual(srv.reclaims, 1)
            self.assertEqual(srv.active_route, ROUTE_HMOS_A)

            # Verify zero-copy hardlink DCIM sync skipped .pending-*
            src_jpg = self.mock_root / "data/dijun-shared/DCIM/Camera/IMG_HALD8_COLOR_001.jpg"
            dst_jpg = self.mock_root / "data/hmos_cam/hald8_color_dcim/IMG_HALD8_COLOR_001.jpg"
            self.assertTrue(dst_jpg.is_file())
            self.assertEqual(src_jpg.stat().st_ino, dst_jpg.stat().st_ino, "must be zero-copy hardlink")
            self.assertFalse((self.mock_root / "data/hmos_cam/hald8_color_dcim/.pending-001.jpg").exists())

            # --status
            r_st = self._run_launcher([
                "--status", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            self.assertIn("MOD11P4_LAUNCH_HALD8_COLOR_STATUS_PASS", r_st.stdout)
            self.assertIn("HALD8_COLOR_LAUNCHER_FG_STATE=BG:com.android.camera", r_st.stdout)

            # --stop
            r_stop = self._run_launcher([
                "--stop", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertEqual(r_stop.returncode, 0, r_stop.stderr)
            self.assertIn("MOD11P4_LAUNCH_HALD8_COLOR_STOP_PASS", r_stop.stdout)
        finally:
            srv.stop()

    def test_child_sigkill_triggers_provider_stop_umount_and_resume(self) -> None:
        vfs_log = self.tmp / "vfs_kill.log"
        ctl_log = self.tmp / "ctl_kill.log"
        self._write_exec(
            "vendor/bin/dijun_vfs_share_mounter",
            f"#!/bin/sh\nprintf 'VFS %s\\n' \"$*\" >> '{vfs_log}'\nexit 0\n",
        )
        self._write_exec(
            "vendor/bin/dijun-anco-ctl",
            "#!/bin/sh\n"
            f"printf 'CTL %s\\n' \"$*\" >> '{ctl_log}'\n"
            "if [ \"$3\" = 'am' ] && [ \"$4\" = 'start' ]; then\n"
            "  kill -9 $$\n"
            "fi\n"
            "exit 0\n",
        )

        srv = MockCamV1Server(self.sock_path, mode=0o660)
        srv.start()
        try:
            r = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path),
                "--allow-self-cred", "--timeout-ms", "120",
            ])
            self.assertEqual(r.returncode, 137, r.stdout + r.stderr)
            self.assertIn("--unmount --erofs-target", vfs_log.read_text(encoding="utf-8"))
            self.assertIn("setprop ctl.stop vendor.camera-provider-2-7", ctl_log.read_text(encoding="utf-8"))
            self.assertEqual(srv.reclaims, 1, "RESUME_NATIVE MUST execute after child SIGKILL")
            self.assertEqual(srv.active_route, ROUTE_HMOS_A)
            fg_txt = (self.mock_root / "data/vendor/dijun/hald8_color_fg_pkg.state").read_text(encoding="utf-8")
            self.assertEqual(fg_txt.strip(), "BG:com.android.camera")
        finally:
            srv.stop()

    def test_emergency_stop_never_short_circuits_umount_or_resume(self) -> None:
        """Regression B4: even if dijun-anco-ctl crashes on --stop, umount and RESUME_NATIVE MUST still run."""
        vfs_log = self.tmp / "vfs_emg.log"
        self._write_exec(
            "vendor/bin/dijun_vfs_share_mounter",
            f"#!/bin/sh\nprintf 'VFS %s\\n' \"$*\" >> '{vfs_log}'\nexit 0\n",
        )
        self._write_exec("vendor/bin/dijun-anco-ctl", "#!/bin/sh\nexit 1\n")

        srv = MockCamV1Server(self.sock_path, mode=0o660)
        srv.start()
        try:
            # Put server into ANCO_B first
            p_acq = subprocess.run(
                [
                    str(self.host_arbiter), "--acquire",
                    "--socket", str(self.sock_path),
                    "--lock-file", str(self.mock_root / "data/vendor/dijun/hald8_color_cam_arbiter.lock"),
                    "--state-file", str(self.mock_root / "data/vendor/dijun/hald8_color_cam_arbiter.state"),
                    "--allow-self-cred",
                ],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("HALD8_COLOR_ARBITER_ACQUIRE_OK", p_acq.stdout)
            self.assertEqual(srv.active_route, ROUTE_ANCO_B)

            r_stop = self._run_launcher([
                "--stop", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertNotEqual(r_stop.returncode, 0, "degraded stop should report non-zero")
            self.assertTrue(vfs_log.is_file() and "--unmount" in vfs_log.read_text(encoding="utf-8"))
            self.assertEqual(srv.active_route, ROUTE_HMOS_A, "RESUME_NATIVE MUST still restore native camera")
            self.assertEqual(srv.reclaims, 1)
        finally:
            srv.stop()

    def test_adversarial_injection_symlink_0666_and_timeout_fail_closed(self) -> None:
        # 1. Command injection & path traversal arguments MUST be rejected rc=2
        for bad_path in ("/tmp/a;id", "/tmp/a$(id)", "/tmp/../etc", "relative/dir", "/tmp/a|cat"):
            r = self._run_launcher(["--dry-run", "--mock-root", bad_path])
            self.assertEqual(r.returncode, 2, f"Should reject unsafe path: {bad_path}")

        # 1b. Strict integer CLI parsing on dijun_hald8_color_cam_arbiter (Regression B6)
        for bad_args in (
            ["--status", "--timeout-ms", "120abc"],
            ["--status", "--max-runtime-ms", "-1"],
            ["--status", "--sensor-id", "9"],
            ["--release", "--session-id", "xyz"],
            ["--status", "--socket"],
        ):
            pa = subprocess.run([str(self.host_arbiter), *bad_args], capture_output=True, text=True)
            self.assertEqual(pa.returncode, 2, f"arbiter should reject {bad_args}, got rc={pa.returncode}")

        # 2. --allow-self-cred forbidden without --mock-root
        r_sc = self._run_launcher(["--status", "--allow-self-cred"])
        self.assertEqual(r_sc.returncode, 2)

        # 3. Missing arbiter binary -> Fail-Closed
        mnt_flag = self.tmp / "should_not_exist"
        self._write_exec("vendor/bin/dijun_vfs_share_mounter", f"#!/bin/sh\nprintf x > '{mnt_flag}'\n")
        self._write_exec("vendor/bin/dijun-anco-ctl", "#!/bin/sh\nexit 0\n")
        (self.mock_root / "vendor/bin/dijun_hald8_color_cam_arbiter").unlink()
        srv = MockCamV1Server(self.sock_path, mode=0o660)
        srv.start()
        try:
            r_miss = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertFalse(mnt_flag.exists())

            # Restore arbiter binary, test dangling symlink at vfs-mounter rejected Fail-Closed
            shutil.copy2(self.host_arbiter, self.mock_root / "vendor/bin/dijun_hald8_color_cam_arbiter")
            (self.mock_root / "vendor/bin/dijun_hald8_color_cam_arbiter").chmod(0o755)
            (self.mock_root / "vendor/bin/dijun_vfs_share_mounter").unlink()
            os.symlink("/nonexistent/dangling_mounter", self.mock_root / "vendor/bin/dijun_vfs_share_mounter")
            r_dang = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertNotEqual(r_dang.returncode, 0)
            (self.mock_root / "vendor/bin/dijun_vfs_share_mounter").unlink()
            self._write_exec("vendor/bin/dijun_vfs_share_mounter", f"#!/bin/sh\nprintf x > '{mnt_flag}'\n")

            # Test 0666 socket rejected Fail-Closed
            os.chmod(self.sock_path, 0o666)
            r_666 = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path), "--allow-self-cred",
            ])
            self.assertNotEqual(r_666.returncode, 0)
            self.assertFalse(mnt_flag.exists())

            # Symlink socket rejected Fail-Closed
            os.chmod(self.sock_path, 0o660)
            sym_sock = self.sock_dir / "y.v1"
            os.symlink(self.sock_path, sym_sock)
            r_sym = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(sym_sock), "--allow-self-cred",
            ])
            self.assertNotEqual(r_sym.returncode, 0)
            self.assertFalse(mnt_flag.exists())
        finally:
            srv.stop()

        # 4. Timeout (>120ms) Fail-Closed
        srv_slow = MockCamV1Server(self.sock_path, mode=0o660, delay_s=0.18)
        srv_slow.start()
        try:
            r_tmo = self._run_launcher([
                "--start", "--mock-root", str(self.mock_root),
                "--socket", str(self.sock_path),
                "--allow-self-cred", "--timeout-ms", "60",
            ])
            self.assertNotEqual(r_tmo.returncode, 0)
            self.assertFalse(mnt_flag.exists())
        finally:
            srv_slow.stop()

        # 5. Symlink destination in gallery during --sync-dcim rejected Fail-Closed
        (self.mock_root / "data/dijun-shared/DCIM/Camera/IMG_EVIL.jpg").write_bytes(b"JPG")
        os.symlink(self.tmp / "outside_target", self.mock_root / "data/hmos_cam/hald8_color_dcim/IMG_EVIL.jpg")
        r_sync = self._run_launcher(["--sync-dcim", "--mock-root", str(self.mock_root)])
        self.assertNotEqual(r_sync.returncode, 0)

    def test_launcher_sigterm_forwards_to_arbiter_and_reclaims(self) -> None:
        vfs_log = self.tmp / "vfs_term.log"
        ctl_log = self.tmp / "ctl_term.log"
        started_flag = self.tmp / "session_started.flag"
        self._write_exec(
            "vendor/bin/dijun_vfs_share_mounter",
            f"#!/bin/sh\nprintf 'VFS %s\\n' \"$*\" >> '{vfs_log}'\nexit 0\n",
        )
        self._write_exec(
            "vendor/bin/dijun-anco-ctl",
            "#!/bin/sh\n"
            f"printf 'CTL %s\\n' \"$*\" >> '{ctl_log}'\n"
            "if [ \"$3\" = 'am' ] && [ \"$4\" = 'start' ]; then\n"
            f"  printf '1\\n' > '{started_flag}'\n"
            "  /bin/sleep 8\n"
            "fi\n"
            "exit 0\n",
        )
        srv = MockCamV1Server(self.sock_path, mode=0o660)
        srv.start()
        try:
            env = {"PATH": str(self.poison_bin), "LC_ALL": "C"}
            proc = subprocess.Popen(
                [
                    "/bin/sh", str(LAUNCHER_SH),
                    "--start", "--mock-root", str(self.mock_root),
                    "--socket", str(self.sock_path),
                    "--allow-self-cred", "--timeout-ms", "120",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            deadline = time.monotonic() + 3.0
            while not started_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(started_flag.exists(), "Supervised session did not start")
            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=3.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.5, f"Launcher hung on SIGTERM ({elapsed:.2f}s)")
            self.assertNotEqual(proc.returncode, 0, f"Expected non-zero rc on SIGTERM: {out}{err}")
            self.assertIn("--unmount --erofs-target", vfs_log.read_text(encoding="utf-8"))
            self.assertIn("setprop ctl.stop vendor.camera-provider-2-7", ctl_log.read_text(encoding="utf-8"))
            self.assertEqual(srv.reclaims, 1, "RESUME_NATIVE MUST execute on launcher SIGTERM")
            self.assertEqual(srv.active_route, ROUTE_HMOS_A)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
