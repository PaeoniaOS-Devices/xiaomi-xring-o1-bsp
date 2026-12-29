#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline integration tests for b000033 U-1 direct vendor key read policy:
  1. init.dijun.open_batterysecret.cfg strict JSON, OHOS limits, caps/uid/gid/secon invariants,
     auth_mode=native|strict, zero stock/use_oss/stock_skipped leftovers, zero chipset_init
     copy/chown/chmod of local.keys or batterysecret.keys, peer-stop anti-dual-daemon,
     boot && param: native direct boot.
  2. dijun_core.para / dijun_core.para.dac / parameter_contexts / file_contexts (dual-end
     dijun_sec_state_file precedence over wildcard) / DELTA_CILS.json (29-CIL exact hash parity).
  3. Real execution of build_00c_configs_and_overlay.py configure_u1_open_batterysecret_overlay()
     across CLEAN (removes stale vendor key), --u1-seeded-keys, --u1-key-file (0600 staging,
     rejects symlink/0B/>32KiB), and idempotent stripping of legacy copy/chown/chmod/restorecon
     lines in BOTH CLEAN and SEEDED modes.
  4. u1_open_batterysecret_enforcing.cil static safety invariants (19 pure allow, 0 new domains,
     0 proc_boot_id_40, 0 dontaudit, 0 dac_override/dac_read_search/net_admin, 0 sh_40/omnisu_root,
     and dev_random_file_40 strictly getattr/open/read with zero write/ioctl).
  5. Host compilation & E2E verification of open_batterysecret_launcher.c (isolated via
     --vendor-key-file, never touching ~/.codex/secrets/):
     - production build (no test hook) rejects real uid!=0 local/vendor keys cleanly
     - both ENOENT (CLEAN) -> key_file=0 key_src=none auth=probe-zero-key (strict exits 1)
     - local ENOENT + valid vendor key (incl. exact 32768 B) -> key_file=1 key_src=vendor_etc
     - valid local.keys takes precedence over valid vendor key -> key_file=1 key_src=local
     - unsafe local.keys (0666/0B/32769B/FIFO/symlink/non-root) WITH valid vendor key ->
       Fail-Safe reject (never silently skips local.keys to load vendor key), warns & logs
       skipped_vendor_fallback=1 (native -> probe-zero-key, strict -> exit 1)
     - local ENOENT + unsafe vendor key (0666/0B/32769B/FIFO/symlink/non-root/parent symlink) ->
       warns and rejects (native -> probe-zero-key, strict -> exit 1)
     - invalid --vendor-key-file paths (relative, .., ., //, trailing /) -> rc=2
     - real execve in both local and vendor_etc modes + fd_delta=0 + 0644 log rotation.
  6. Real flock handoff wait, timeout abort, symlink lock reject, and persisted non-dry-run logs.
"""
from __future__ import annotations

import fcntl
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG_PATH = BSP_ROOT / "bsp/npu-oss-adapter/configs/init.dijun.open_batterysecret.cfg"
LAUNCHER_C = BSP_ROOT / "bsp/npu-oss-adapter/src/open_batterysecret_launcher.c"
CIL_PATH = BSP_ROOT / "bsp/npu-oss-adapter/selinux/u1_open_batterysecret_enforcing.cil"
FC_DELTA = BSP_ROOT / "bsp/npu-oss-adapter/selinux/file_contexts.u1_open_batterysecret.delta"
CORE_PARA = BSP_ROOT / "bsp/perf-standby/configs/00c/dijun_core.para"
CORE_DAC = BSP_ROOT / "bsp/perf-standby/configs/00c/dijun_core.para.dac"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
PARAM_CTX = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/parameter_contexts"
FILE_CTX = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"
DELTA_CILS_JSON = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/DELTA_CILS.json"
LEGACY_KEY_CMDS = [
    "copy /vendor/etc/dijun/batterysecret.keys /data/vendor/dijun/uf_gray/open_batterysecret/local.keys",
    "chown root root /data/vendor/dijun/uf_gray/open_batterysecret/local.keys",
    "chmod 0600 /data/vendor/dijun/uf_gray/open_batterysecret/local.keys",
    "restorecon /data/vendor/dijun/uf_gray/open_batterysecret/local.keys",
]


def load_json_strict(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw and "\u30fb" not in raw, f"Middle dot in {path}"

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=hook)


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class TestU1FastchargeGrayIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="u1_obs_int_")
        cls.tmp = Path(cls._td.name)
        cc = os.environ.get("OBS_TEST_CC") or shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
        assert cc, "No host C compiler available"
        cls.cc = cc
        extra_flags = shlex.split(os.environ.get("OBS_TEST_CFLAGS", ""))
        cls.launcher_bin = cls.tmp / "open_batterysecret_launcher_prod"
        r = subprocess.run(
            [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", *extra_flags,
             str(LAUNCHER_C), "-o", str(cls.launcher_bin)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, f"Compile prod launcher failed:\n{r.stderr}"
        cls.launcher_ht_bin = cls.tmp / "open_batterysecret_launcher_ht"
        r2 = subprocess.run(
            [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", *extra_flags,
             "-DOBS_LAUNCHER_HOST_TEST=1", str(LAUNCHER_C), "-o", str(cls.launcher_ht_bin)],
            capture_output=True, text=True,
        )
        assert r2.returncode == 0, f"Compile host-test launcher failed:\n{r2.stderr}"

        # Tiny C mock exec target to capture argv and exact inherited fd set (fd_delta == 0)
        mock_c = cls.tmp / "mock_obs.c"
        mock_c.write_text(
            "#define _POSIX_C_SOURCE 200809L\n"
            "#include <dirent.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "int main(int argc, char **argv) {\n"
            "    fprintf(stderr, \"MOCK_OBS_ARGV=\");\n"
            "    for (int i = 1; i < argc; ++i) fprintf(stderr, \"%s%s\", i == 1 ? \"\" : \" \", argv[i]);\n"
            "    fprintf(stderr, \"\\n\");\n"
            "    DIR *d = opendir(\"/proc/self/fd\");\n"
            "    int extra = 0;\n"
            "    int dfd = d ? dirfd(d) : -1;\n"
            "    if (d) {\n"
            "        struct dirent *de;\n"
            "        while ((de = readdir(d)) != NULL) {\n"
            "            if (de->d_name[0] == '.') continue;\n"
            "            int fd = atoi(de->d_name);\n"
            "            if (fd == dfd) continue;\n"
            "            if (fd > 2) { fprintf(stderr, \"LEAKED_FD=%d\\n\", fd); extra++; }\n"
            "        }\n"
            "        closedir(d);\n"
            "    }\n"
            "    fprintf(stderr, \"MOCK_OBS_EXTRA_FDS=%d\\n\", extra);\n"
            "    for (int i = 1; i + 1 < argc; ++i) {\n"
            "        if (strcmp(argv[i], \"--stats-file\") == 0) {\n"
            "            FILE *f = fopen(argv[i + 1], \"w\");\n"
            "            if (f) { fprintf(f, \"MI_VDM_MOCK_OK=1\\n\"); fclose(f); }\n"
            "        }\n"
            "    }\n"
            "    return extra == 0 ? 0 : 9;\n"
            "}\n",
            encoding="utf-8",
        )
        cls.mock_bin = cls.tmp / "mock_obs"
        r3 = subprocess.run(
            [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(mock_c), "-o", str(cls.mock_bin)],
            capture_output=True, text=True,
        )
        assert r3.returncode == 0, f"Compile mock_obs failed:\n{r3.stderr}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_01_init_cfg_schema_and_native_direct_boot(self) -> None:
        raw_cfg = CFG_PATH.read_text(encoding="utf-8")
        for banned in (
            "fastcharge.backend", "=stock", "use_oss", "stock_skipped.boot", "oss-strict",
            "local.keys", "batterysecret.keys", "copy ", "chown ", "chmod ",
        ):
            self.assertNotIn(banned, raw_cfg, f"Forbidden token {banned!r} must be removed from cfg")

        doc = load_json_strict(CFG_PATH)
        self.assertEqual(set(doc.keys()), {"jobs", "services"})
        jobs = {j["name"]: j for j in doc["jobs"]}
        svcs = {s["name"]: s for s in doc["services"]}

        for j in doc["jobs"]:
            self.assertLessEqual(len(j["cmds"]), 200)
            for cmd in j["cmds"]:
                self.assertLess(len(cmd), 256, cmd)
                self.assertLessEqual(len(cmd.split()), 10, cmd)

        pfd_cmds = jobs["post-fs-data"]["cmds"]
        self.assertEqual(
            pfd_cmds,
            [
                "mkdir /data/vendor/dijun/uf_gray 0750 root system",
                "mkdir /data/vendor/dijun/uf_gray/open_batterysecret 0750 root system",
                "restorecon /data/vendor/dijun/uf_gray",
                "restorecon /data/vendor/dijun/uf_gray/open_batterysecret",
                "restorecon /data/vendor/dijun/uf_gray/open_batterysecret/open_batterysecret.stats",
                "restorecon /data/vendor/dijun/uf_gray/open_batterysecret/open_batterysecret.lock",
                "restorecon /data/vendor/dijun/uf_gray/open_batterysecret/open_batterysecret.log",
            ],
        )

        self.assertEqual(
            jobs["boot && param:persist.dijun.fastcharge.auth_mode=native"]["cmds"],
            ["stop open_batterysecret_strict", "start open_batterysecret"],
        )
        self.assertEqual(
            jobs["boot && param:persist.dijun.fastcharge.auth_mode=strict"]["cmds"],
            ["stop open_batterysecret", "start open_batterysecret_strict"],
        )
        self.assertEqual(
            jobs["param:persist.dijun.fastcharge.auth_mode=native"]["cmds"],
            ["stop open_batterysecret_strict", "start open_batterysecret"],
        )
        self.assertEqual(
            jobs["param:persist.dijun.fastcharge.auth_mode=strict"]["cmds"],
            ["stop open_batterysecret", "start open_batterysecret_strict"],
        )

        self.assertEqual(set(svcs.keys()), {"open_batterysecret", "open_batterysecret_strict"})
        for sname, exp_mode in (("open_batterysecret", "native"), ("open_batterysecret_strict", "strict")):
            s = svcs[sname]
            self.assertEqual(s["uid"], "root")
            self.assertEqual(s["gid"], ["root", "system"])
            self.assertEqual(s["caps"], [])
            self.assertEqual(s["disabled"], 1)
            self.assertEqual(s["once"], 1)
            self.assertEqual(s["sandbox"], 0)
            self.assertEqual(s["start-mode"], "condition")
            self.assertEqual(s["secon"], "u:r:dijun_pd_jeita_guard:s0")
            self.assertEqual(s["path"], ["/vendor/bin/open_batterysecret_launcher", "--mode", exp_mode])

    def test_02_params_contexts_overlay_and_delta_cils_registry(self) -> None:
        para_lines = [l.strip() for l in CORE_PARA.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual([l for l in para_lines if "fastcharge" in l],
                         ["persist.dijun.fastcharge.auth_mode=native"])
        dac_lines = [l.strip() for l in CORE_DAC.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual([l for l in dac_lines if "fastcharge" in l],
                         ['persist.dijun.fastcharge.auth_mode="root:shell:0664"'])

        pc_lines = [l.strip() for l in PARAM_CTX.read_text(encoding="utf-8").splitlines() if l.strip()]
        pc_hits = [l for l in pc_lines if "fastcharge" in l]
        self.assertEqual(len(pc_hits), 1)
        self.assertTrue(pc_hits[0].startswith("persist.dijun.fastcharge.auth_mode "))
        self.assertTrue(pc_hits[0].endswith("u:object_r:dijun_m4_param:s0"))

        fc_delta_lines = [
            l.strip() for l in FC_DELTA.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        fc_txt = FILE_CTX.read_text(encoding="utf-8")
        fc_active = [l.strip() for l in fc_txt.splitlines() if l.strip() and not l.strip().startswith("#")]
        self.assertEqual(len(fc_delta_lines), 6)
        for line in fc_delta_lines:
            self.assertIn(line.split()[0], fc_txt)
        key_fc_hits = [l for l in fc_active if l.startswith(r"/vendor/etc/dijun/batterysecret\.keys ")]
        self.assertEqual(len(key_fc_hits), 1)
        self.assertTrue(key_fc_hits[0].endswith("u:object_r:dijun_sec_state_file:s0"))
        local_fc_idx = [i for i, l in enumerate(fc_active) if l.startswith(r"/data/vendor/dijun/uf_gray/open_batterysecret/local\.keys ")]
        wild_fc_idx = [i for i, l in enumerate(fc_active) if l.startswith(r"/data/vendor/dijun/uf_gray/open_batterysecret(/.*)? ")]
        self.assertEqual(len(local_fc_idx), 1)
        self.assertEqual(len(wild_fc_idx), 1)
        self.assertTrue(fc_active[local_fc_idx[0]].endswith("u:object_r:dijun_sec_state_file:s0"))
        self.assertTrue(fc_active[wild_fc_idx[0]].endswith("u:object_r:dijun_sidecar_data_file:s0"))
        self.assertGreater(local_fc_idx[0], wild_fc_idx[0], "local.keys exact rule must follow wildcard rule")

        b00c_src = BUILD_00C.read_text(encoding="utf-8")
        self.assertNotIn("fastcharge.backend", b00c_src)
        self.assertIn("persist.dijun.fastcharge.auth_mode=native", b00c_src)

        spec = importlib.util.spec_from_file_location("b00c_mod", str(BUILD_00C))
        assert spec and spec.loader
        b00c_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(b00c_mod)

        # CLEAN mode removes stale vendor key and has 0 copy cmds
        ovl_clean = self.tmp / "ovl_clean"
        stale_key = ovl_clean / "vendor_b/etc/dijun/batterysecret.keys"
        stale_key.parent.mkdir(parents=True, exist_ok=True)
        stale_key.write_bytes(b"STALE_DUMMY")
        res_clean = b00c_mod.configure_u1_open_batterysecret_overlay(str(ovl_clean), str(CFG_PATH))
        self.assertFalse(res_clean["seeded"])
        self.assertFalse(res_clean["key_cmds_kept"])
        self.assertEqual(res_clean["legacy_cmds_stripped"], 0)
        self.assertFalse(res_clean["key_staged"])
        self.assertFalse(stale_key.exists(), "CLEAN mode must remove stale keyfile")
        clean_cfg = load_json_strict(ovl_clean / "vendor_b/etc/init/init.dijun.open_batterysecret.cfg")
        clean_pfd = next(j["cmds"] for j in clean_cfg["jobs"] if j["name"] == "post-fs-data")
        for c in LEGACY_KEY_CMDS:
            self.assertNotIn(c, clean_pfd)

        # --u1-seeded-keys keeps 0 copy cmds (direct read from vendor_b)
        ovl_seeded_flag = self.tmp / "ovl_seeded_flag"
        res_flag = b00c_mod.configure_u1_open_batterysecret_overlay(
            str(ovl_seeded_flag), str(CFG_PATH), u1_seeded_keys=True,
        )
        self.assertTrue(res_flag["seeded"])
        self.assertFalse(res_flag["key_cmds_kept"])
        self.assertFalse(res_flag["key_staged"])
        flag_cfg = load_json_strict(ovl_seeded_flag / "vendor_b/etc/init/init.dijun.open_batterysecret.cfg")
        flag_pfd = next(j["cmds"] for j in flag_cfg["jobs"] if j["name"] == "post-fs-data")
        for c in LEGACY_KEY_CMDS:
            self.assertNotIn(c, flag_pfd)

        # --u1-key-file stages 0600 vendor_b keyfile and keeps 0 copy cmds
        ovl_seeded_file = self.tmp / "ovl_seeded_file"
        pre_loose = ovl_seeded_file / "vendor_b/etc/dijun/batterysecret.keys"
        pre_loose.parent.mkdir(parents=True, exist_ok=True)
        pre_loose.write_bytes(b"OLD_LOOSE_STALE")
        pre_loose.chmod(0o666)
        fake_key = self.tmp / "fake_seed.keys"
        fake_bytes = b"MOCK_SEEDED_KEY_PAYLOAD_01234567"
        fake_key.write_bytes(fake_bytes)
        fake_key.chmod(0o600)
        res_file = b00c_mod.configure_u1_open_batterysecret_overlay(
            str(ovl_seeded_file), str(CFG_PATH), u1_key_file=str(fake_key),
        )
        self.assertTrue(res_file["seeded"])
        self.assertFalse(res_file["key_cmds_kept"])
        self.assertTrue(res_file["key_staged"])
        self.assertEqual(res_file["key_bytes"], len(fake_bytes))
        self.assertEqual(res_file["key_sha256"], hashlib.sha256(fake_bytes).hexdigest())
        staged_key = ovl_seeded_file / "vendor_b/etc/dijun/batterysecret.keys"
        self.assertEqual(staged_key.read_bytes(), fake_bytes)
        self.assertEqual(stat.S_IMODE(staged_key.stat().st_mode), 0o600)
        file_cfg = load_json_strict(ovl_seeded_file / "vendor_b/etc/init/init.dijun.open_batterysecret.cfg")
        file_pfd = next(j["cmds"] for j in file_cfg["jobs"] if j["name"] == "post-fs-data")
        for c in LEGACY_KEY_CMDS:
            self.assertNotIn(c, file_pfd)

        # Idempotent strip compatibility when fed a legacy cfg template containing 4 copy cmds
        legacy_cfg_doc = load_json_strict(CFG_PATH)
        for j in legacy_cfg_doc["jobs"]:
            if j["name"] == "post-fs-data":
                j["cmds"] = j["cmds"][:4] + LEGACY_KEY_CMDS + j["cmds"][4:]
        legacy_cfg_p = self.tmp / "legacy_u1.cfg"
        legacy_cfg_p.write_text(json.dumps(legacy_cfg_doc, indent=4) + "\n", encoding="utf-8")
        for tag, kw in (("clean", {}), ("seeded", {"u1_key_file": str(fake_key)})):
            ovl_leg = self.tmp / f"ovl_leg_{tag}"
            r_leg = b00c_mod.configure_u1_open_batterysecret_overlay(str(ovl_leg), str(legacy_cfg_p), **kw)
            self.assertFalse(r_leg["key_cmds_kept"])
            self.assertEqual(r_leg["legacy_cmds_stripped"], 4)
            out_leg = load_json_strict(ovl_leg / "vendor_b/etc/init/init.dijun.open_batterysecret.cfg")
            out_pfd = next(j["cmds"] for j in out_leg["jobs"] if j["name"] == "post-fs-data")
            for c in LEGACY_KEY_CMDS:
                self.assertNotIn(c, out_pfd)

        sym_key = self.tmp / "sym_seed.keys"
        os.symlink(fake_key, sym_key)
        with self.assertRaises(OSError):
            b00c_mod.configure_u1_open_batterysecret_overlay(str(self.tmp / "ovl_bad1"), str(CFG_PATH), u1_key_file=str(sym_key))
        empty_key = self.tmp / "empty_seed.keys"
        empty_key.write_bytes(b"")
        with self.assertRaises(ValueError):
            b00c_mod.configure_u1_open_batterysecret_overlay(str(self.tmp / "ovl_bad2"), str(CFG_PATH), u1_key_file=str(empty_key))
        big_key = self.tmp / "big_seed.keys"
        big_key.write_bytes(b"A" * 32769)
        with self.assertRaises(ValueError):
            b00c_mod.configure_u1_open_batterysecret_overlay(str(self.tmp / "ovl_bad3"), str(CFG_PATH), u1_key_file=str(big_key))

        # b000033 retired the external chipset_init copy-patching flow; ensure repo tracks no keyfiles.
        self.assertFalse((BSP_ROOT / "vendor_b/etc/dijun/batterysecret.keys").exists())
        ls_keys = subprocess.run(
            ["git", "-C", str(BSP_ROOT), "ls-files", "*batterysecret.keys", "*local.keys"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(ls_keys, "", f"Keyfile must never be committed to git: {ls_keys}")

        reg = load_json_strict(DELTA_CILS_JSON)
        self.assertGreaterEqual(reg["delta_cils_total"], 29)
        self.assertEqual(reg["repo_deltas_count"], len(reg["repo_deltas"]))
        self.assertEqual(
            reg["delta_cils_total"],
            len(reg["repo_deltas"]) + len(reg.get("inline_deltas", [])),
        )
        u1_hits = [d for d in reg["repo_deltas"] if d.get("label") == "u1_open_batterysecret_enforcing"]
        self.assertEqual(len(u1_hits), 1, f"Expected exact 1 u1_open_batterysecret_enforcing entry, got {len(u1_hits)}")
        u1 = u1_hits[0]
        self.assertEqual(u1["bytes"], CIL_PATH.stat().st_size)
        self.assertEqual(u1["sha256"], sha256_file(CIL_PATH))

    def test_03_cil_static_safety_hygiene(self) -> None:
        raw = CIL_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", raw)
        self.assertNotIn("\u30fb", raw)
        active = [l.strip() for l in raw.splitlines() if l.strip() and not l.strip().startswith(";")]
        self.assertEqual(len(active), 19, f"Expected exactly 19 pure allow lines, got {len(active)}")
        for l in active:
            self.assertTrue(l.startswith("(allow dijun_pd_jeita_guard "), l)
            for banned in ("(type ", "(typeattribute", "dontaudit", "dac_override", "dac_read_search",
                           "net_admin", "sh_40", "omnisu_root", "chipset_init", "typepermissive",
                           "typealias", "proc_boot_id_40"):
                self.assertNotIn(banned, l)
        self.assertIn("(allow dijun_pd_jeita_guard dijun_sec_state_file (file (getattr open read)))", active)
        self.assertIn("(allow dijun_pd_jeita_guard dev_random_file_40 (chr_file (getattr open read)))", active)
        rand_rules = [l for l in active if "dev_random_file" in l]
        self.assertEqual(
            rand_rules,
            ["(allow dijun_pd_jeita_guard dev_random_file_40 (chr_file (getattr open read)))"],
        )
        for bad_perm in ("write", "ioctl", "append", "execute", "setattr", "unlink"):
            self.assertNotIn(bad_perm, rand_rules[0])

        src = LAUNCHER_C.read_text(encoding="utf-8")
        for banned_call in ("chmod(", "fchmod(", "fchmodat(", "abort(", "system(", "popen(",
                            "stock_skipped", "use_oss", "boot_id"):
            self.assertNotIn(banned_call, src)
        self.assertIn('#define OBS_DEFAULT_VENDOR_KEY  "/vendor/etc/dijun/batterysecret.keys"', src)
        self.assertIn("#define OBS_KEYFILE_MAX_BYTES   (32u * 1024u)", src)
        self.assertIn("st.st_uid != expected_key_uid()", src)
        self.assertIn("O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC", src)
        self.assertIn("O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC", src)
        self.assertIn("skipped_vendor_fallback=1", src)

    def test_04_launcher_native_strict_and_fail_closed_matrix(self) -> None:
        sd = self.tmp / "state"
        sd.mkdir(exist_ok=True)
        keys_p = sd / "local.keys"
        vdir = self.tmp / "vendor_etc_dijun"
        vdir.mkdir(exist_ok=True)
        vkey_p = vdir / "batterysecret.keys"
        absent_vkey = self.tmp / "vendor_absent/etc/dijun/batterysecret.keys"

        ht_env = dict(os.environ, OBS_TEST_EXPECT_KEY_UID=str(os.getuid()))

        def run_prod(*args: str) -> subprocess.CompletedProcess:
            env = {k: v for k, v in os.environ.items() if k != "OBS_TEST_EXPECT_KEY_UID"}
            return subprocess.run([str(self.launcher_bin), *args], capture_output=True, text=True, env=env)

        def run_ht(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(self.launcher_ht_bin), *args], capture_output=True, text=True, env=ht_env)

        def reset_keys() -> None:
            for p in (keys_p, vkey_p):
                if p.exists() or p.is_symlink():
                    p.unlink()

        # Invalid legacy modes rejected
        for old_mode in ("stock", "oss", "oss-strict"):
            r = run_prod("--mode", old_mode, "--state-dir", str(sd),
                         "--vendor-key-file", str(absent_vkey), "--dry-run")
            self.assertEqual(r.returncode, 2)
            self.assertIn("abort_invalid_mode", r.stderr)

        # Invalid --vendor-key-file rejected
        for bad_vk in ("relative/keys", "/a/../b.keys", "/a/./b.keys", "/a//b.keys", "/a/b/"):
            r = run_prod("--mode", "native", "--state-dir", str(sd),
                         "--vendor-key-file", bad_vk, "--dry-run")
            self.assertEqual(r.returncode, 2, bad_vk)
            self.assertIn("abort_unsafe_path", r.stderr)

        # (1) Both ENOENT (CLEAN) -> native: probe-zero-key (key_src=none), strict: exit 1
        reset_keys()
        r = run_ht("--bin", str(self.mock_bin), "--state-dir", str(sd),
                   "--vendor-key-file", str(absent_vkey), "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OPEN_BATTERYSECRET_DRY_RUN=OK mode=native key_file=0 key_src=none auth=probe-zero-key", r.stdout)
        self.assertIn("--probe-zero-key", r.stdout)
        self.assertNotIn("--strict-mi-key", r.stdout)
        self.assertNotIn("--key-file", r.stdout)

        r = run_ht("--mode", "strict", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                   "--vendor-key-file", str(absent_vkey), "--dry-run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("abort_missing_or_unsafe_keys key_src=none", r.stderr)

        # (2) local.keys ENOENT + valid vendor key (exact 1..32768 B) -> key_src=vendor_etc
        vkey_p.write_bytes(b"MOCK_VENDOR_KEY_PAYLOAD_01234567")
        vkey_p.chmod(0o600)
        if os.getuid() != 0:
            # Real production binary rejects non-root vendor key
            r_pv = run_prod("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                            "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(r_pv.returncode, 0, r_pv.stderr)
            self.assertIn("key_file=0 key_src=none auth=probe-zero-key", r_pv.stdout)
            self.assertIn("warn_rejected_unsafe_vendor_keys", r_pv.stderr)
            self.assertNotIn("--key-file", r_pv.stdout)
            r_pvs = run_prod("--mode", "strict", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                             "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(r_pvs.returncode, 1)
            self.assertIn("abort_missing_or_unsafe_keys key_src=vendor_etc", r_pvs.stderr)

        for m in ("native", "strict"):
            r = run_ht("--mode", m, "--bin", str(self.mock_bin), "--state-dir", str(sd),
                       "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"OPEN_BATTERYSECRET_DRY_RUN=OK mode={m} key_file=1 key_src=vendor_etc auth=strict-mi-key", r.stdout)
            self.assertIn("--strict-mi-key", r.stdout)
            self.assertIn(str(vkey_p), r.stdout)
            self.assertNotIn("--probe-zero-key", r.stdout)

        # Boundary on vendor key: 32768 B accepted, 32769 B rejected
        vkey_p.write_bytes(b"V" * 32768)
        vkey_p.chmod(0o600)
        r = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                   "--vendor-key-file", str(vkey_p), "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("key_file=1 key_src=vendor_etc auth=strict-mi-key", r.stdout)

        # (3) Valid local.keys overrides valid vendor key -> key_src=local
        keys_p.write_bytes(b"MOCK_LOCAL_KEY_OVERRIDE_01234567")
        keys_p.chmod(0o600)
        for m in ("native", "strict"):
            r = run_ht("--mode", m, "--bin", str(self.mock_bin), "--state-dir", str(sd),
                       "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"OPEN_BATTERYSECRET_DRY_RUN=OK mode={m} key_file=1 key_src=local auth=strict-mi-key", r.stdout)
            self.assertIn(str(keys_p), r.stdout)
            self.assertNotIn(str(vkey_p), r.stdout)

        # (4) Fail-Safe: unsafe local.keys WITH valid vendor key -> MUST reject & NEVER fallback to vendor
        vkey_p.write_bytes(b"MOCK_VENDOR_KEY_PAYLOAD_01234567")
        vkey_p.chmod(0o600)
        bad_cases = [
            ("size_32769", lambda p: (p.write_bytes(b"K" * 32769), p.chmod(0o600))),
            ("size_0", lambda p: (p.write_bytes(b""), p.chmod(0o600))),
            ("mode_0666", lambda p: (p.write_bytes(b"MOCK_BAD_MODE_0123"), p.chmod(0o666))),
            ("mode_0620", lambda p: (p.write_bytes(b"MOCK_BAD_GRP_01234"), p.chmod(0o620))),
            ("fifo", lambda p: os.mkfifo(p, 0o600)),
            ("symlink", lambda p: os.symlink(vkey_p, p)),
        ]
        for cname, make_bad in bad_cases:
            if keys_p.exists() or keys_p.is_symlink():
                keys_p.unlink()
            make_bad(keys_p)
            rn = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                        "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(rn.returncode, 0, f"{cname}: {rn.stderr}")
            self.assertIn("key_file=0 key_src=none auth=probe-zero-key", rn.stdout, cname)
            self.assertIn("warn_rejected_unsafe_local_keys", rn.stderr, cname)
            self.assertIn("skipped_vendor_fallback=1", rn.stderr, cname)
            self.assertNotIn("--key-file", rn.stdout, cname)
            self.assertNotIn(str(vkey_p), rn.stdout, cname)

            rs = run_ht("--mode", "strict", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                        "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(rs.returncode, 1, cname)
            self.assertIn("warn_rejected_unsafe_local_keys", rs.stderr, cname)
            self.assertIn("abort_missing_or_unsafe_keys key_src=local", rs.stderr, cname)

        if os.getuid() != 0:
            keys_p.unlink()
            keys_p.write_bytes(b"MOCK_NONROOT_LOCAL_0123")
            keys_p.chmod(0o600)
            r_nr = run_prod("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                            "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(r_nr.returncode, 0, r_nr.stderr)
            self.assertIn("key_file=0 key_src=none auth=probe-zero-key", r_nr.stdout)
            self.assertIn("warn_rejected_unsafe_local_keys", r_nr.stderr)
            self.assertIn("skipped_vendor_fallback=1", r_nr.stderr)
            self.assertNotIn("--key-file", r_nr.stdout)

        # (5) local.keys ENOENT + unsafe vendor key (incl. parent dir symlink) -> warns & rejects
        if keys_p.exists() or keys_p.is_symlink():
            keys_p.unlink()
        real_dummy = self.tmp / "real_dummy.keys"
        real_dummy.write_bytes(b"MOCK_REAL_DUMMY_0123")
        real_dummy.chmod(0o600)
        for cname, make_bad in [
            ("vendor_32769", lambda p: (p.write_bytes(b"V" * 32769), p.chmod(0o600))),
            ("vendor_0", lambda p: (p.write_bytes(b""), p.chmod(0o600))),
            ("vendor_0666", lambda p: (p.write_bytes(b"MOCK_BAD_VENDOR_01"), p.chmod(0o666))),
            ("vendor_fifo", lambda p: os.mkfifo(p, 0o600)),
            ("vendor_symlink", lambda p: os.symlink(real_dummy, p)),
        ]:
            if vkey_p.exists() or vkey_p.is_symlink():
                vkey_p.unlink()
            make_bad(vkey_p)
            rn = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                        "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(rn.returncode, 0, f"{cname}: {rn.stderr}")
            self.assertIn("key_file=0 key_src=none auth=probe-zero-key", rn.stdout, cname)
            self.assertIn("warn_rejected_unsafe_vendor_keys", rn.stderr, cname)
            self.assertNotIn("--key-file", rn.stdout, cname)
            rs = run_ht("--mode", "strict", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                        "--vendor-key-file", str(vkey_p), "--dry-run")
            self.assertEqual(rs.returncode, 1, cname)
            self.assertIn("abort_missing_or_unsafe_keys key_src=vendor_etc", rs.stderr, cname)

        # Parent directory symlink traversal blocked
        vdir_link = self.tmp / "vendor_parent_symlink"
        if vdir_link.exists() or vdir_link.is_symlink():
            vdir_link.unlink()
        vkey_p.unlink()
        vkey_p.write_bytes(b"MOCK_VENDOR_KEY_PAYLOAD_01234567")
        vkey_p.chmod(0o600)
        os.symlink(vdir, vdir_link)
        vk_via_link = vdir_link / "batterysecret.keys"
        rn = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                    "--vendor-key-file", str(vk_via_link), "--dry-run")
        self.assertEqual(rn.returncode, 0, rn.stderr)
        self.assertIn("warn_rejected_unsafe_vendor_keys", rn.stderr)
        self.assertIn("key_file=0 key_src=none auth=probe-zero-key", rn.stdout)
        self.assertNotIn("--key-file", rn.stdout)
        rs = run_ht("--mode", "strict", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                    "--vendor-key-file", str(vk_via_link), "--dry-run")
        self.assertEqual(rs.returncode, 1)
        self.assertIn("abort_missing_or_unsafe_keys key_src=vendor_etc", rs.stderr)
        vdir_link.unlink()

        # (6) Real execve in vendor_etc mode (log rotation >256 KiB + 0644 + fd_delta=0)
        log_p = sd / "open_batterysecret.log"
        log_p.write_bytes(b"X" * (262144 + 64))
        r = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                   "--vendor-key-file", str(vkey_p))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(log_p.stat().st_mode), 0o644)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertLess(len(log_txt), 4096)
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=1 key_src=vendor_etc auth=strict-mi-key", log_txt)
        self.assertIn(f"--key-file {vkey_p}", log_txt)
        self.assertIn("MOCK_OBS_EXTRA_FDS=0", log_txt)
        self.assertIn("MI_VDM_MOCK_OK=1", (sd / "open_batterysecret.stats").read_text(encoding="utf-8"))

        # (7) Real execve in local override mode + fd_delta=0
        keys_p.write_bytes(b"MOCK_LOCAL_KEY_OVERRIDE_01234567")
        keys_p.chmod(0o600)
        log_p.unlink()
        r = run_ht("--mode", "native", "--bin", str(self.mock_bin), "--state-dir", str(sd),
                   "--vendor-key-file", str(vkey_p))
        self.assertEqual(r.returncode, 0, r.stderr)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=1 key_src=local auth=strict-mi-key", log_txt)
        self.assertIn(f"--key-file {keys_p}", log_txt)
        self.assertIn("MOCK_OBS_EXTRA_FDS=0", log_txt)

        r = run_prod("--mode", "native", "--state-dir", "/a/../b", "--dry-run")
        self.assertEqual(r.returncode, 2)

        for bad_wait in ("-1", "10001", "abc"):
            r = run_prod("--mode", "native", "--state-dir", str(sd),
                         "--vendor-key-file", str(absent_vkey),
                         "--lock-wait-ms", bad_wait, "--dry-run")
            self.assertEqual(r.returncode, 2)
            self.assertIn("abort_invalid_lock_wait_ms", r.stderr)

    def test_05_launcher_flock_wait_timeout_and_unsafe_key_log(self) -> None:
        sd = self.tmp / "state_r3"
        sd.mkdir(exist_ok=True)
        lock_p = sd / "open_batterysecret.lock"
        log_p = sd / "open_batterysecret.log"
        keys_p = sd / "local.keys"
        vdir = self.tmp / "vendor_r3"
        vdir.mkdir(exist_ok=True)
        vkey_p = vdir / "batterysecret.keys"
        vkey_p.write_bytes(b"MOCK_VENDOR_R3_KEY_0123456789ABC")
        vkey_p.chmod(0o600)
        ht_env = dict(os.environ, OBS_TEST_EXPECT_KEY_UID=str(os.getuid()))

        # (a) External holder releases flock after ~200ms -> launcher waits and execs cleanly (vendor_etc)
        if keys_p.exists() or keys_p.is_symlink():
            keys_p.unlink()
        if log_p.exists():
            log_p.unlink()
        holder_fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(holder_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        t_start = time.monotonic()

        def release_later() -> None:
            time.sleep(0.20)
            fcntl.flock(holder_fd, fcntl.LOCK_UN)
            os.close(holder_fd)

        th = threading.Thread(target=release_later)
        th.start()
        r = subprocess.run(
            [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
             "--state-dir", str(sd), "--vendor-key-file", str(vkey_p), "--lock-wait-ms", "2000"],
            capture_output=True, text=True, env=ht_env,
        )
        elapsed_ms = (time.monotonic() - t_start) * 1000.0
        th.join(timeout=3.0)
        self.assertEqual(r.returncode, 0, f"stderr={r.stderr} log={log_p.read_text() if log_p.exists() else ''}")
        self.assertGreaterEqual(elapsed_ms, 150.0)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=1 key_src=vendor_etc auth=strict-mi-key", log_txt)
        self.assertIn("MOCK_OBS_EXTRA_FDS=0", log_txt)

        # (b) External holder exceeds --lock-wait-ms -> Fail-Closed exit 1 & timeout logged
        log_p.unlink()
        holder_fd2 = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(holder_fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            r = subprocess.run(
                [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
                 "--state-dir", str(sd), "--vendor-key-file", str(vkey_p), "--lock-wait-ms", "150"],
                capture_output=True, text=True, env=ht_env,
            )
        finally:
            fcntl.flock(holder_fd2, fcntl.LOCK_UN)
            os.close(holder_fd2)
        self.assertEqual(r.returncode, 1)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("OPEN_BATTERYSECRET_GUARD=abort_lock_wait_timeout wait_ms=150", log_txt)
        self.assertNotIn("MOCK_OBS_ARGV=", log_txt)

        # (c) Non-dry-run native with unsafe 0666 local.keys & valid vendor key -> warning persisted, NO vendor fallback
        log_p.unlink()
        keys_p.write_bytes(b"MOCK_UNSAFE_LOCAL_012345")
        keys_p.chmod(0o666)
        r = subprocess.run(
            [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
             "--state-dir", str(sd), "--vendor-key-file", str(vkey_p), "--lock-wait-ms", "500"],
            capture_output=True, text=True, env=ht_env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertEqual(stat.S_IMODE(log_p.stat().st_mode), 0o644)
        self.assertIn("OPEN_BATTERYSECRET_GUARD=warn_rejected_unsafe_local_keys", log_txt)
        self.assertIn("skipped_vendor_fallback=1", log_txt)
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=0 key_src=none auth=probe-zero-key", log_txt)
        self.assertIn("MOCK_OBS_EXTRA_FDS=0", log_txt)
        self.assertNotIn("--key-file", log_txt)

        # (d) Non-dry-run native with local ENOENT & unsafe 0666 vendor key -> warning persisted & rejected
        log_p.unlink()
        keys_p.unlink()
        vkey_p.chmod(0o666)
        r = subprocess.run(
            [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
             "--state-dir", str(sd), "--vendor-key-file", str(vkey_p), "--lock-wait-ms", "500"],
            capture_output=True, text=True, env=ht_env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("OPEN_BATTERYSECRET_GUARD=warn_rejected_unsafe_vendor_keys", log_txt)
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=0 key_src=none auth=probe-zero-key", log_txt)
        self.assertIn("MOCK_OBS_EXTRA_FDS=0", log_txt)
        self.assertNotIn("--key-file", log_txt)

        # (e) Non-dry-run native with vendor parent dir symlink -> warning persisted & rejected
        vkey_p.chmod(0o600)
        vdir_sym = self.tmp / "vendor_r3_sym"
        os.symlink(vdir, vdir_sym)
        log_p.unlink()
        r = subprocess.run(
            [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
             "--state-dir", str(sd), "--vendor-key-file", str(vdir_sym / "batterysecret.keys"),
             "--lock-wait-ms", "500"],
            capture_output=True, text=True, env=ht_env,
        )
        vdir_sym.unlink()
        self.assertEqual(r.returncode, 0, r.stderr)
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("OPEN_BATTERYSECRET_GUARD=warn_rejected_unsafe_vendor_keys", log_txt)
        self.assertIn("OPEN_BATTERYSECRET_LAUNCH=exec mode=native key_file=0 key_src=none auth=probe-zero-key", log_txt)
        self.assertNotIn("--key-file", log_txt)

        # (f) Symlink lock file rejected Fail-Closed
        log_p.unlink()
        real_lk = self.tmp / "real_lk"
        real_lk.write_bytes(b"")
        lock_p.unlink()
        os.symlink(real_lk, lock_p)
        r = subprocess.run(
            [str(self.launcher_ht_bin), "--mode", "native", "--bin", str(self.mock_bin),
             "--state-dir", str(sd), "--vendor-key-file", str(vkey_p), "--lock-wait-ms", "200"],
            capture_output=True, text=True, env=ht_env,
        )
        self.assertEqual(r.returncode, 1)
        self.assertIn("abort_open_lock", log_p.read_text(encoding="utf-8"))
        lock_p.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
