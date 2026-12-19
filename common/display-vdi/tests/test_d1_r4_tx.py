#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
R4P8-D1-R4 closed-PATH transaction and migration fault-injection test matrix.
Covers all 61 D1-R3 after/extra scenarios plus 16 R4 journal-write, fsync,
original-metadata, strict whole-file policy, and backup-identity blockers
across host /bin/sh, .130 mksh, and .130 toybox.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

LEGACY_CONF = "duration_ms=5000\nforce_aod_off=1\n"
HOME_DIR = Path.home()
HOST_USER = HOME_DIR.name


def scrub_text(s: str) -> str:
    out = s.replace(str(HOME_DIR), "<home>")
    if HOST_USER:
        out = re.sub(rf"\b{re.escape(HOST_USER)}\b", "<user>", out)
    return out


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


STUB_PY = r'''#!/usr/bin/python3
import os, sys
from pathlib import Path

R = Path.cwd()
assert (R / ".d1-fixture").is_file()
P = R / "proc"
mi = P / "self/mountinfo"
table = P / "mounts"
case = os.environ["FAULT"]
cmd = Path(sys.argv[0]).name
args = sys.argv[1:]
V = R / "vendor/lib64/libdisplay_composer_vdi_impl.z.so"
A = R / "vendor/bin/dijun_smart_aod_daemon"
C = R / "data/vendor/dijun/aod_gesture.conf"

def log(msg):
    with (R / "events").open("a") as f:
        print(msg, file=f)

if cmd in ["mount", "umount"]:
    p = Path(args[-1])
    assert p in [V, A]
    log(cmd + " " + p.name)
    bak = Path(str(p) + ".base")
    if cmd == "mount":
        if case in ["partial", "partial_busy"] and p == A:
            sys.exit(8)
        p.rename(bak)
        os.link(args[-2], p)
        with table.open("a") as f:
            print("fixture", p, "ext4 rw 0 0", file=f)
        with mi.open("a") as m:
            print(201 if p == A else 200, 1, "1:2", args[-2], p, "rw - ext4 fixture rw", file=m)
        if p == A and case == "write":
            (Path(args[-2]).parent / "original").touch()
        if case == "late" and p == A:
            sys.exit(8)
    else:
        if (p == V and case == "partial_busy") or (p == A and case in ["dual", "triple", "lost_busy", "recwrite", "restorewrite"]):
            sys.exit(9)
        bak.replace(p)
        mi.write_text("".join(x for x in mi.read_text().splitlines(True) if x.split()[4] != str(p)))
        table.write_text("".join(x for x in table.read_text().splitlines(True) if x.split()[1] != str(p)))
        if p == V and case == "triple":
            p.write_text("altered")
elif cmd == "pidof":
    name = args[0]
    path = R / name
    if not path.exists():
        sys.exit(1)
    print(path.read_text().strip())
elif cmd == "service_control":
    op, name = args
    assert name in ["composer_host", A.name]
    log(" ".join(args))
    f = R / name
    if op == "stop":
        if case == "stop_error":
            sys.exit(7)
        (P / f.read_text().strip() / "stat").unlink()
        f.unlink(missing_ok=True)
        sys.exit(0)
    assert op == "start"
    if case in ["lost", "lost_busy"] and name == "composer_host" and not (R / "lost").exists():
        (R / "lost").touch()
        sys.exit(5)
    if case in ["dual_restore", "lost"] and name == "composer_host":
        sys.exit(1)
    if case in ["dual_restore", "missing"] and name == A.name:
        sys.exit(0)
    k = R / "seq"
    pid = k.read_text().strip()
    k.write_text(str(int(pid) + 1))
    f.write_text(pid)
    pd = P / pid
    (pd / "map_files").mkdir(parents=True, exist_ok=True)
    (pd / "ns").mkdir(exist_ok=True)
    if not (pd / "ns/mnt").exists():
        os.link(P / "self/ns/mnt", pd / "ns/mnt")
    if case == "wrongns":
        (pd / "ns/mnt").unlink()
        (pd / "ns/mnt").touch()
    (pd / "status").write_text("State: S\n")
    if case == "zombie":
        (pd / "status").write_text("State: Z\n")
    if case != "nostat":
        (pd / "stat").write_text(pid + " (svc) S " + "0 " * 18 + ("1" if case == "timeback" else pid) + " 0\n")
    if name == "composer_host":
        (pd / "exe").unlink(missing_ok=True)
        (pd / "map_files/1-2").unlink(missing_ok=True)
        os.link(A.parent / "composer_host", pd / "exe")
        (pd / "maps").write_text("1-2 r-xp 0 00:01 99 " + str(V) + "\n")
        if case != "unreadable":
            os.link(Path(str(V) + ".base") if case == "wrongmap" else V, pd / "map_files/1-2")
    else:
        os.link(A, pd / "exe")
        if case == "wrongexe":
            (pd / "exe").unlink()
            (pd / "exe").write_text("wrong")
        if case == "final_attr":
            C.chmod(0o777)
        if case == "modeflip":
            (R / "mode").write_text("1\n")
        if case == "final_conf":
            C.write_text("duration_ms=7777\n")
        if case == "final_table":
            with table.open("a") as h:
                print("other", V, "ext4 rw 0 0", file=h)
else:
    raise AssertionError(cmd)
'''


def run_case(
    work_dir: Path,
    stage_dir: Path,
    engine: str,
    case: str,
    rt_dir: Path | None,
    toy_dir: Path | None,
) -> list[dict]:
    records: list[dict] = []
    r = Path(tempfile.mkdtemp(prefix=f"{engine}_{case}_", dir=str(work_dir)))
    v_name = "libdisplay_composer_vdi_impl.z.so"
    a_name = "dijun_smart_aod_daemon"
    b = r / "bin"
    data = r / "data/vendor/dijun"
    c = data / "aod_gesture.conf"
    tx = data / ".r4p8_d1_hotbind_bak"
    p = r / "proc"
    t = p / "mounts"
    V = r / "vendor/lib64" / v_name
    A = r / "vendor/bin" / a_name
    for x in (b, data, p, V.parent, A.parent):
        x.mkdir(parents=True)
    (r / ".d1-fixture").touch()
    (r / "events").touch()
    V.write_text("oldV")
    A.write_text("oldA")
    if case == "aattr":
        V.chmod(0o644)
        A.chmod(0o755)
    c.write_text(LEGACY_CONF)
    (r / "seq").write_text("301")
    t.write_text("root / rootfs rw 0 0\n")
    H = A.parent / "composer_host"
    H.write_text("composer")
    (r / "mode").write_text("1\n" if case == "mode1" else ("0\n1\n" if case == "mode_conflict" else "0\n"))
    (data / "unattended_mode").write_text("0\n1\n" if case == "unattended_conflict" else "0\n")
    (r / "capabilities").write_text(
        "denied\n" if case == "noauth" else (
            "control aod-disabled deps-ready private stable\n" if case == "disabled" else (
                "control both enabled deps-ready private stable\nextra\n" if case == "caps_conflict" else
                "control both enabled deps-ready private stable\n"
            )
        )
    )
    trusted_line = " ".join(sha256_bytes(x.read_bytes()) for x in (V, A, H))
    (r / "trusted").write_text(trusted_line + ("\nextra_line\n" if case == "trusted_conflict" else "\n"))
    (p / "self/ns").mkdir(parents=True)
    (p / "1/ns").mkdir(parents=True)
    ns = p / "self/ns/mnt"
    ns.touch()
    os.link(ns, p / "1/ns/mnt")
    mi = p / "self/mountinfo"
    mi.write_text("1 0 1:2 / / rw - ext4 root rw\n")
    if case == "shared":
        mi.write_text(mi.read_text().replace("rw -", "rw shared:1 -"))
    if case == "absent":
        c.unlink()
    if case == "clean":
        c.write_text("tap_duration_ms=5000\n")

    for name, num in (("composer_host", "101"), (a_name, "102")):
        if case == "offline" or (case == "composer_off" and name == "composer_host") or (case == "aod_off" and name == a_name):
            continue
        (r / name).write_text(num)
        pd = p / num
        pd.mkdir()
        (pd / "stat").write_text(f"{num} (svc) S " + "0 " * 18 + "100 0\n")
        (pd / "ns").mkdir()
        os.link(ns, pd / "ns/mnt")
        (pd / "status").write_text("State: S\n")
        os.link(H if num == "101" else A, pd / "exe")
        if num == "101":
            (pd / "map_files").mkdir()
            os.link(V, pd / "map_files/1-2")
            (pd / "maps").write_text(f"1-2 r-xp 0 00:01 99 {V}\n")
        if case == "prestat":
            (pd / "stat").unlink()

    if engine == "host":
        sh_cmd = ["/bin/sh"]
    else:
        assert rt_dir is not None
        sh_cmd = ["/usr/bin/qemu-aarch64", "-cpu", "max", str(rt_dir / "ld-musl-aarch64.so.1"), "--library-path", str(rt_dir), str(rt_dir / "sh")]

    host_cmds = "printf dirname stat chmod cmp sha256sum mkdir rmdir rm cat".split()
    for cmd in host_cmds:
        (b / cmd).symlink_to(f"/usr/bin/{cmd}")

    if engine == "toybox130":
        assert rt_dir is not None and toy_dir is not None
        for cmd in "stat printf dirname chmod cmp sha256sum mkdir rmdir rm cat".split():
            path = b / cmd
            path.unlink()
            toy = [
                "/usr/bin/qemu-aarch64", "-cpu", "max",
                str(rt_dir / "ld-musl-aarch64.so.1"), "--library-path", str(toy_dir),
                str(toy_dir / "toybox"), cmd,
            ]
            path.write_text("#!/bin/sh\nexec " + shlex.join(toy) + ' "$@"\n')
            path.chmod(0o700)

    (b / "chown").write_text("#!/bin/sh\nexit 0\n")
    (b / "chown").chmod(0o700)
    (b / "chcon").write_text("#!/bin/sh\nexit 0\n")
    (b / "chcon").chmod(0o700)
    (b / "ls").write_text("#!/bin/sh\necho u:object_r:fixture:s0\n")
    (b / "ls").chmod(0o700)
    for cmd in ("mount", "umount", "service_control"):
        (b / cmd).write_text(STUB_PY)
        (b / cmd).chmod(0o700)
    (b / "pidof").write_text('#!/bin/sh\n[ -f "$1" ] || exit 1\nread -r x < "$1" || :; echo "$x"\n')
    (b / "pidof").chmod(0o700)
    (b / "fsync").write_text("""#!/bin/sh
for dst in "$@"; do
    case "$FAULT:$dst" in
        fsync_fail_record:*/r.6) exit 1;;
        fsync_fail_migrate:*/.aod_gesture.conf.migrate.*) exit 1;;
    esac
done
exit 0
""")
    (b / "fsync").chmod(0o700)
    (b / "mv").write_text("""#!/bin/sh
for dst in "$@"; do :; done
case "$FAULT:$dst" in
    appwrite:*/r.6|recwrite:*/r.9) exit 1;;
    restorewrite:*/r.*) read -r row < "$1" || :; case "$row" in *" undo-a 53") exit 1;; esac;;
esac
case "$FAULT:$*" in
    badmv:*/swap.*|badmv_clean:*/swap.*) exit 1;;
    falsemv:*/swap.*) exit 0;;
    journal:*/head) exit 1;;
    migratebad:*/.aod_gesture.conf.migrate.*) exit 1;;
    migratefalse:*/.aod_gesture.conf.migrate.*) exit 0;;
esac
exec /usr/bin/mv "$@"
""")
    (b / "mv").chmod(0o700)
    (b / "sh").write_text('#!/bin/sh\ncase "$FAULT" in dual|triple|migration33|appwrite|recwrite|fsync_fail_record) exit 33;; esac\nexec ' + shlex.join(sh_cmd) + ' "$@"\n')
    (b / "sh").chmod(0o700)

    def run(label: str, op: str, expected_rc: int | None, args: list | None = None) -> dict:
        argv = list(args) if args else [stage_dir / "hotbind_r4p8_d1.sh", op, "--root-prefix", r]
        if label in ("cut_apply", "cut_restore", "cut_pending"):
            hook = {"cut_apply": "composer_host-stopped", "cut_restore": "am-cleared", "cut_pending": "vm-intent"}[label]
            script = r / "cut.sh"
            script.write_text(Path(argv[0]).read_text().replace("    seal=$sum", f'    seal=$sum\n    if [ "$1" = {hook} ]; then exit 99; fi'))
            argv[0] = script
            argv.extend(["--stage-dir", stage_dir])
        z = subprocess.run(
            sh_cmd + [str(x) for x in argv],
            env={"PATH": str(b), "HOME": str(r), "TMPDIR": str(r), "FAULT": label},
            cwd=r,
            capture_output=True,
            text=True,
        )
        assert "Traceback" not in z.stderr, z.stderr
        msg = {
            "engine": engine,
            "case": case,
            "op": op,
            "rc": z.returncode,
            "stdout": z.stdout.strip().splitlines()[-1:],
            "stderr": z.stderr.strip(),
            "tx": tx.exists(),
            "mounts": len(t.read_text().splitlines()) - 1,
            "conf": c.read_text().strip() if c.exists() else None,
            "events": (r / "events").read_text().splitlines(),
            "services": [(r / n).exists() for n in ("composer_host", a_name)],
            "holds": sorted(q.read_text().strip() for q in data.glob(".r4p8_d1_hold.*")),
        }
        records.append(msg)
        if expected_rc is not None:
            assert z.returncode == expected_rc, msg
        return msg

    # Backup-focused scenarios
    if case.startswith("backup_"):
        safe = r / "safe"
        safe.mkdir()
        (r / "alias").symlink_to(safe)
        (safe / "inner").mkdir()
        if case == "backup_hard":
            os.link(c, safe / "hard")
            dst = safe / "hard"
        elif case == "backup_direct":
            dst = r / "alias/bak"
        elif case == "backup_ancestor":
            dst = r / "alias/inner/bak"
        elif case == "backup_same":
            dst = c
        elif case == "backup_other":
            (r / "other").write_text(LEGACY_CONF)
            dst = r / "backup"
            os.link(r / "other", dst)
            dst.chmod(0o666)
        elif case == "backup_swap":
            dst = r / "backup"
            (b / "mv").write_text("""#!/bin/sh
case "$*" in
    */.aod_gesture.conf.migrate.*) /usr/bin/mv backup saved; printf 'bad' >backup ;;
esac
exec /usr/bin/mv "$@"
""")
            (b / "mv").chmod(0o700)
        else:
            raise AssertionError(case)

        exp_rc = 48 if case == "backup_swap" else 3
        m_res = run(case, "migrate", exp_rc, [stage_dir / "dijun_aod_conf_migrate.sh", "--vendor-dir", data, "--backup", dst])
        if case == "backup_ancestor":
            assert not (safe / "inner/bak").exists()
        if case in ("backup_same", "backup_other"):
            assert c.read_text() == LEGACY_CONF
        if case == "backup_swap":
            assert "DIJUN_AOD_CONF_MIGRATE_STATE=changed_unrecoverable" in m_res["stderr"], m_res
            cf_file = data / ".aod_gesture.conf.backup_conflict"
            assert cf_file.is_file() and "state=changed_unrecoverable" in cf_file.read_text(), m_res
        return records

    if case == "fsync_fail_migrate":
        run(case, "migrate", 44, [stage_dir / "dijun_aod_conf_migrate.sh", "--vendor-dir", data])
        assert c.read_text() == LEGACY_CONF
        return records

    if case == "hold_lock_blocks_mount":
        holdf = data / ".r4p8_d1_hold.999"
        holdf.write_text("33 0 44 44\n")
        run(case, "--mount", 34)
        u = run(case, "--unmount", 50)
        assert not u["events"]
        return records

    # Pre-mount injections
    if case == "link":
        tx.symlink_to(r / "bin")
    elif case == "foreign":
        t.write_text(t.read_text() + f"foreign {V} ext4 rw 0 0\n")
    elif case == "reused":
        (r / "seq").write_text("101")
    elif case == "missing_before":
        (r / "composer_host").write_text("101 102")
    elif case == "denied":
        (b / "stat").unlink()
        (b / "stat").write_text('#!/bin/sh\ncase "$*" in *map_files*) echo EACCES >&2; exit 1;; esac\nexec /usr/bin/stat "$@"\n')
        (b / "stat").chmod(0o700)
    elif case == "nocmd":
        (b / "service_control").unlink()
    elif case == "no_map":
        (p / "101/map_files/1-2").unlink()

    if case == "cut_before_id":
        hook = r / "stop.sh"
        hook.write_text((stage_dir / "hotbind_r4p8_d1.sh").read_text().replace('    observe "$1" "$3" || return 16', "    exit 99"))
        cut = run(case, "--mount", 99, [hook, "--mount", "--root-prefix", r, "--stage-dir", stage_dir])
        assert cut["tx"]
        retry = run("ok", "--unmount", 52)
        assert retry["tx"]
        return records

    if case.startswith("cut_"):
        if case == "cut_restore":
            run("ok", "--mount", 0)
        cut = run(case, "--unmount" if case == "cut_restore" else "--mount", 99)
        assert cut["tx"]
        retry = run("ok", "--unmount", 52 if case == "cut_pending" else 0)
        if case != "cut_pending":
            assert not retry["tx"] and retry["services"] == [True, True] and retry["mounts"] == 0 and retry["conf"] == LEGACY_CONF.strip()
        else:
            assert retry["tx"] and not retry["events"]
        return records

    faults = {
        "dual": 33, "triple": 33, "partial": 15, "partial_busy": 15, "late": 15, "link": 33,
        "foreign": 13, "nocmd": 2, "unreadable": 63, "lost": 62, "lost_busy": 62,
        "reused": 63, "denied": 63, "stop_error": 61, "badmv": 46, "badmv_clean": 46,
        "offline": 63, "composer_off": 63, "nostat": 63, "timeback": 63, "aod_off": 63,
        "missing_before": 63, "mode1": 60, "mode_conflict": 60, "unattended_conflict": 60,
        "caps_conflict": 60, "trusted_conflict": 60, "disabled": 60, "noauth": 60,
        "prestat": 63, "shared": 13, "zombie": 63, "missing": 63, "wrongexe": 63,
        "wrongns": 63, "migration33": 33, "falsemv": 47, "journal": 44, "migratebad": 46,
        "migratefalse": 47, "modeflip": 63, "write": 10, "wrongmap": 63, "no_map": 63,
        "appwrite": 44, "recwrite": 44, "fsync_fail_record": 44, "postcommit_orig_swap": 55,
    }
    undo = {
        "dual_restore": 62, "lost_change": 50, "lost_services": 50, "lost_head": 50,
        "rebind": 52, "idonly": 52, "late_ns": 60, "busy_conf": 45, "final_conf": 45,
        "final_table": 52, "final_attr": 45, "damaged": 50, "rollback_busy": 53,
        "restorewrite": 44, "vattr": 54, "aattr": 54, "same_bytes": 55,
        "journal_orphan_tmp": 50, "conflict": 45,
    }

    if case == "postcommit_orig_swap":
        (b / "mv").write_text("""#!/bin/sh
case "$*" in
    */swap.*)
        case "$*" in
            */aod_gesture.conf)
                /usr/bin/cp -p "$TX_DIR/original" "$TX_DIR/original.new"
                /usr/bin/mv -f "$TX_DIR/original.new" "$TX_DIR/original"
                ;;
        esac
        ;;
esac
exec /usr/bin/mv "$@"
""".replace("$TX_DIR", str(tx)))
        (b / "mv").chmod(0o700)

    m = run("ok" if case in undo else case, "--mount", faults.get(case, 0))
    if case == "normal":
        dup = run("ok", "--mount", 13)
        assert dup["events"] == m["events"] and dup["tx"] and dup["mounts"] == 2, dup
    if case in faults:
        if case in ("offline", "composer_off", "denied", "missing_before", "aod_off", "mode1",
                    "mode_conflict", "unattended_conflict", "caps_conflict", "trusted_conflict",
                    "disabled", "noauth", "prestat", "shared", "foreign", "no_map"):
            assert not m["events"], m
        if case in ("partial", "late", "migration33", "badmv", "badmv_clean", "falsemv", "migratebad", "migratefalse"):
            assert not m["tx"] and not m["mounts"], m
        if case == "badmv_clean":
            assert m["conf"] == LEGACY_CONF.strip(), m
        if case in ("appwrite", "recwrite", "fsync_fail_record"):
            assert m["tx"] and m["mounts"] == 2 and m["holds"], m
            retry = run("ok", "--unmount", 50)
            assert retry["tx"] and retry["mounts"] == 2 and retry["holds"] == m["holds"], retry
            assert "RECOVERY_FIRST=53" in retry["stderr"] if case == "recwrite" else "RECOVERY_FIRST=0" in retry["stderr"], retry
            if case == "recwrite":
                assert "umount libdisplay_composer_vdi_impl.z.so" not in retry["events"]
        if case == "postcommit_orig_swap":
            assert m["tx"] and m["mounts"] == 2, m
            retry = run("ok", "--unmount", 55)
            assert retry["tx"] and retry["mounts"] == 2, retry
        if case in ("dual", "triple", "lost_busy", "partial_busy"):
            assert "RECOVERY_RC=53" in m["stderr"] and m["tx"], m
            if case == "triple":
                assert "error=54" in m["stderr"], m
            if case == "lost_busy":
                assert m["services"] == [True, True], m
            if case != "triple":
                again = run("ok", "--unmount", 0)
                assert not again["tx"] and again["services"] == [True, True], again
            else:
                again = run("ok", "--unmount", 54)
                assert again["tx"], again
        return records

    # Post-mount faults before --unmount
    if case in ("lost_change", "lost_services", "lost_head"):
        (tx / case[5:]).unlink()
    elif case == "damaged":
        last = tx / ("r." + (tx / "head").read_text().split()[0])
        last.write_text(last.read_text().replace("active", "recovering"))
    elif case == "rebind":
        t.write_text(t.read_text().replace(f"fixture {V}", f"newowner {V}"))
        mi.write_text(mi.read_text().replace("200 1", "300 1"))
    elif case == "idonly":
        mi.write_text(mi.read_text().replace("200 1", "300 1"))
    elif case == "late_ns":
        ns.unlink()
        ns.touch()
    elif case in ("busy_conf", "conflict"):
        c.write_text("userchange\n")
    elif case == "vattr":
        Path(str(V) + ".base").chmod(0o777)
    elif case == "aattr":
        Path(str(A) + ".base").chmod(0o777)
    elif case == "same_bytes":
        (tx / "original").rename(r / "prior")
        shutil.copy2(r / "prior", tx / "original")
    elif case == "journal_orphan_tmp":
        (tx / "tmp.99999").write_text("stale\n")

    u_label = "dual" if case == "rollback_busy" else case
    u = run(u_label, "--unmount", undo.get(case, 0))
    if case in undo:
        assert u["tx"], u
        if case in ("rebind", "idonly", "late_ns"):
            assert f"umount {v_name}" not in u["events"], u
        if case.startswith("lost_") or case == "damaged":
            assert m["events"] == u["events"], u
        if case in ("busy_conf", "conflict"):
            assert u["conf"] == "userchange", u
        if case == "vattr":
            assert (V.stat().st_mode & 0o777) == 0o777, u
            u2 = run("ok", "--unmount", 54)
            assert u2["tx"] and (V.stat().st_mode & 0o777) == 0o777, u2
        if case == "aattr":
            assert (A.stat().st_mode & 0o777) == 0o777, u
            u2 = run("ok", "--unmount", 54)
            assert u2["tx"] and (A.stat().st_mode & 0o777) == 0o777, u2
        if case in ("same_bytes", "journal_orphan_tmp"):
            u2 = run("ok", "--unmount", undo[case])
            assert u2["tx"] and u2["mounts"] == 2, u2
        if case == "restorewrite":
            assert u["holds"] == ["0 53 44 44"], u
            assert f"umount {v_name}" not in u["events"], u
            u2 = run("ok", "--unmount", 50)
            assert u2["tx"] and "RECOVERY_FIRST=53" in u2["stderr"] and "JOURNAL_RC=44" in u2["stderr"], u2
        if case == "dual_restore":
            assert "RECOVERY_RC=62" in u["stderr"] and "error=64" in u["stderr"], u
            assert u["events"].count(f"start {a_name}") == 1, u
        if case in ("dual_restore", "rollback_busy"):
            again = run("ok", "--unmount", 0)
            assert not again["tx"] and again["services"] == [True, True], again
    else:
        assert not u["tx"] and u["mounts"] == 0 and u["services"] == [True, True], u
        if case == "normal":
            assert c.read_text() == LEGACY_CONF
            u2 = run("ok", "--unmount", 0)
            assert u2["events"] == u["events"] and not u2["tx"]
        if case == "absent":
            assert not c.exists()

    return records


R3_BASE_CASES = (
    "normal link backup_direct backup_ancestor backup_same foreign partial partial_busy late "
    "dual triple badmv nocmd unreadable offline nostat timeback stop_error lost lost_busy "
    "dual_restore lost_change lost_services rebind idonly late_ns busy_conf final_conf "
    "final_table final_attr aod_off composer_off denied reused missing_before mode1 disabled "
    "noauth prestat shared zombie missing wrongexe wrongns migration33 falsemv journal "
    "migratebad migratefalse modeflip backup_hard damaged lost_head rollback_busy absent clean "
    "write wrongmap cut_apply cut_restore cut_pending"
).split()

R4_EXTRA_CASES = (
    "appwrite recwrite restorewrite vattr aattr same_bytes mode_conflict "
    "unattended_conflict caps_conflict trusted_conflict backup_other backup_swap "
    "fsync_fail_record fsync_fail_migrate journal_orphan_tmp hold_lock_blocks_mount "
    "badmv_clean postcommit_orig_swap no_map cut_before_id"
).split()

TOY_CORE_CASES = (
    "normal dual triple migration33 appwrite recwrite restorewrite vattr aattr same_bytes "
    "mode_conflict unattended_conflict caps_conflict trusted_conflict backup_other backup_swap "
    "backup_hard backup_direct fsync_fail_record fsync_fail_migrate journal_orphan_tmp "
    "hold_lock_blocks_mount badmv_clean postcommit_orig_swap disabled idonly late_ns rebind "
    "cut_apply cut_restore cut_pending lost_head final_table final_attr"
).split()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--work-root", type=Path, required=True)
    ap.add_argument("--runtime130", type=Path, default=None)
    ap.add_argument("--toy130", type=Path, default=None)
    ap.add_argument("--log-jsonl", type=Path, default=None)
    ap.add_argument("--engines", nargs="+", default=["host", "mksh130", "toybox130"])
    args = ap.parse_args()

    repo = args.repo.resolve()
    work_root = args.work_root.resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    td_obj = tempfile.TemporaryDirectory(prefix="r4tx_", dir=str(work_root))
    try:
        td = Path(td_obj.name)
        stage = td / "stage"
        stage.mkdir()
        v_bytes = b"r4-dummy-vdi-payload\n"
        a_bytes = b"r4-dummy-aod-payload\n"
        (stage / "libdisplay_composer_vdi_impl.z.so").write_bytes(v_bytes)
        (stage / "dijun_smart_aod_daemon").write_bytes(a_bytes)

        m_orig = (repo / "bsp/hmos-init-cfg/tools/dijun_aod_conf_migrate.sh").read_text(encoding="utf-8")
        m_test = m_orig.replace('VDIR="/data/vendor/dijun"', 'VDIR="$PWD/data/vendor/dijun"')
        (stage / "dijun_aod_conf_migrate.sh").write_text(m_test, encoding="utf-8")
        (stage / "dijun_aod_conf_migrate.sh").chmod(0o755)

        h_orig = (repo / "bsp/display-vdi/tools/hotbind_r4p8_d1.sh").read_text(encoding="utf-8")
        h_test = h_orig.replace('vh=' + re.search(r'^vh=([0-9a-f]{64})$', h_orig, re.M).group(1), f"vh={sha256_bytes(v_bytes)}")
        h_test = h_test.replace('ah=' + re.search(r'^ah=([0-9a-f]{64})$', h_orig, re.M).group(1), f"ah={sha256_bytes(a_bytes)}")
        h_test = h_test.replace(sha256_bytes(m_orig.encode("utf-8")), sha256_bytes(m_test.encode("utf-8")))
        (stage / "hotbind_r4p8_d1.sh").write_text(h_test, encoding="utf-8")
        (stage / "hotbind_r4p8_d1.sh").chmod(0o755)

        rt_local: Path | None = None
        if args.runtime130:
            rt_local = td / "rt130"
            rt_local.mkdir()
            for fname in ("ld-musl-aarch64.so.1", "sh"):
                shutil.copy2(args.runtime130 / fname, rt_local / fname)
                (rt_local / fname).chmod(0o755)
            (rt_local / "libc.so").symlink_to("ld-musl-aarch64.so.1")

        toy_local: Path | None = None
        if args.toy130 and args.runtime130:
            toy_local = td / "toy130"
            toy_local.mkdir()
            for p in args.toy130.iterdir():
                if p.name == "libc.so":
                    continue
                shutil.copy2(p, toy_local / p.name)
            shutil.copy2(rt_local / "ld-musl-aarch64.so.1", toy_local / "ld-musl-aarch64.so.1")
            (toy_local / "libc.so").symlink_to("ld-musl-aarch64.so.1")

        full_cases = [*R3_BASE_CASES, *R4_EXTRA_CASES]
        assert len(full_cases) == len(set(full_cases)), "duplicate case name"

        all_records: list[dict] = []
        eng_counts: dict[str, int] = {}
        tasks: list[tuple[str, str]] = []
        for eng in args.engines:
            if eng in ("mksh130", "toybox130") and rt_local is None:
                raise RuntimeError(f"Engine {eng} requested without --runtime130")
            if eng == "toybox130" and toy_local is None:
                raise RuntimeError("toybox130 requested without --toy130")
            c_list = TOY_CORE_CASES if eng == "toybox130" else full_cases
            for cname in c_list:
                tasks.append((eng, cname))
            eng_counts[eng] = len(c_list)

        workers = min(os.cpu_count() or 16, 16)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for recs in ex.map(lambda it: run_case(td, stage, it[0], it[1], rt_local, toy_local), tasks):
                all_records.extend(recs)

        if args.log_jsonl:
            args.log_jsonl.parent.mkdir(parents=True, exist_ok=True)
            args.log_jsonl.write_text(
                "\n".join(json.dumps(json.loads(scrub_text(json.dumps(r, ensure_ascii=False))), ensure_ascii=False) for r in all_records) + "\n",
                encoding="utf-8",
            )

        summary = ", ".join(f"{k}={v}" for k, v in eng_counts.items())
        print(f"R4_TX_MATRIX_PASS {summary} total_runs={len(all_records)}")
        return 0
    finally:
        td_obj.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
