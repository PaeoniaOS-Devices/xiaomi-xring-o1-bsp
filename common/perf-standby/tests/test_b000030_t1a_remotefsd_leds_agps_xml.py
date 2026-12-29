#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression tests for b000030 GNSS Track 1A:
  1. dijun_sidecar_init.c: agps_supl/gnss 02770 DAC + setgid order, mtk_remotefsd
     gid 1021(gps), screen_brightness + 64 KiB tmpfs lcd-backlight/brightness hook,
     zero fchmod/abort.
  2. init.O1_asic.cfg, init.dijun.sidecar.cfg & build_00c_configs_and_overlay.py:
     02770 location_host gps consistency and R1==R2 determinism.
  3. agps_profiles_conf2.xml: CN default overlay (caict + up_ssr_server +
     aosp_profile_enable=true + up_ssr_enable=true) and exact preservation of all
     other profiles and 16 carrier mappings.
  4. 3-mode (Normal / ASan+UBSan+LSan / TSan) host C harness verifying
     ensure_gnss_screen_brightness_file() and setup_sidecar_gnss_backlight_node_ops().
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
SC_DIR = BSP_ROOT / "bsp/sidecar-init"
SC_INIT_C = SC_DIR / "dijun_sidecar_init.c"
CFG00C_DIR = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C_PY = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
AGPS_XML = BSP_ROOT / "bsp/peripherals/gnss-sensors/configs/agps_profiles_conf2.xml"
STOCK_AGPS_XML = Path(
    "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/outputs/"
    "closed-source-inventory-20261208/firmware-closed-source/"
    "05-tier1-plaintext-stock-base/gnss-config/agps_profiles_conf2.xml"
)

C_HARNESS = r"""
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern int dijun_test_ensure_gnss_screen_brightness_file(const char *sb_path, uid_t uid, gid_t gid);
extern int dijun_test_setup_sidecar_gnss_backlight_node(
    const char *root,
    const char *host_sb_path,
    uid_t uid, gid_t gid,
    int (*mount_fn)(const char *, const char *, const char *, unsigned long, const void *, void *),
    int (*umount2_fn)(const char *, int, void *),
    void *ctx);

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[T1A_FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

struct mock_mnt {
    int mount_calls;
    int umount_calls;
    int fail_bind;
    char src[2][512];
    char tgt[2][512];
    char fstype[2][64];
    unsigned long flags[2];
    char data[2][128];
    char umount_tgt[512];
    int umount_flags;
};

static int mock_mount_cb(const char *src, const char *tgt, const char *fstype,
                         unsigned long flags, const void *data, void *ctx) {
    struct mock_mnt *m = (struct mock_mnt *)ctx;
    int idx = m->mount_calls++;
    if (idx < 2) {
        snprintf(m->src[idx], sizeof(m->src[idx]), "%s", src ? src : "");
        snprintf(m->tgt[idx], sizeof(m->tgt[idx]), "%s", tgt ? tgt : "");
        snprintf(m->fstype[idx], sizeof(m->fstype[idx]), "%s", fstype ? fstype : "");
        m->flags[idx] = flags;
        snprintf(m->data[idx], sizeof(m->data[idx]), "%s", data ? (const char *)data : "");
    }
    if (idx == 1 && m->fail_bind) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int mock_umount_cb(const char *tgt, int flags, void *ctx) {
    struct mock_mnt *m = (struct mock_mnt *)ctx;
    m->umount_calls++;
    snprintf(m->umount_tgt, sizeof(m->umount_tgt), "%s", tgt ? tgt : "");
    m->umount_flags = flags;
    return 0;
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int sfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.' && atoi(de->d_name) != sfd) n++;
    }
    closedir(d);
    return n;
}

static ssize_t read_small(const char *p, char *buf, size_t sz) {
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, sz - 1);
    close(fd);
    if (r >= 0) buf[r] = '\0';
    return r;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *base = argv[1];
    uid_t uid = geteuid();
    gid_t gid = getegid();
    int fd0 = count_open_fds();

    /* 1. Create missing screen_brightness -> "255\n", mode 0664 */
    char sb1[512], buf[64];
    snprintf(sb1, sizeof(sb1), "%s/sb_new", base);
    TCHECK(dijun_test_ensure_gnss_screen_brightness_file(sb1, uid, gid) == 0, "create new sb");
    struct stat st1;
    TCHECK(lstat(sb1, &st1) == 0 && S_ISREG(st1.st_mode), "sb_new is regular");
    TCHECK((st1.st_mode & 07777) == 0664, "sb_new mode 0664");
    TCHECK(read_small(sb1, buf, sizeof(buf)) == 4 && strcmp(buf, "255\n") == 0, "sb_new content 255\\n");

    /* 2. Existing valid "0\n" -> keep inode and exact content */
    char sb2[512];
    snprintf(sb2, sizeof(sb2), "%s/sb_zero", base);
    int zfd = open(sb2, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
    TCHECK(zfd >= 0 && write(zfd, "0\n", 2) == 2 && close(zfd) == 0, "prep sb_zero");
    TCHECK(chmod(sb2, 0664) == 0, "chmod sb_zero 0664");
    struct stat st2a, st2b;
    TCHECK(lstat(sb2, &st2a) == 0, "stat sb_zero before");
    TCHECK(dijun_test_ensure_gnss_screen_brightness_file(sb2, uid, gid) == 0, "keep sb_zero");
    TCHECK(lstat(sb2, &st2b) == 0 && st2a.st_ino == st2b.st_ino, "sb_zero inode preserved");
    TCHECK(read_small(sb2, buf, sizeof(buf)) == 2 && strcmp(buf, "0\n") == 0, "sb_zero content preserved");

    /* 3. Existing valid "128\n" with mode 0600 -> fix mode to 0664, preserve inode & content */
    char sb3[512];
    snprintf(sb3, sizeof(sb3), "%s/sb_mode", base);
    int mfd = open(sb3, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    TCHECK(mfd >= 0 && write(mfd, "128\n", 4) == 4 && close(mfd) == 0, "prep sb_mode");
    struct stat st3a, st3b;
    TCHECK(lstat(sb3, &st3a) == 0, "stat sb_mode before");
    TCHECK(dijun_test_ensure_gnss_screen_brightness_file(sb3, uid, gid) == 0, "repair sb_mode");
    TCHECK(lstat(sb3, &st3b) == 0 && st3a.st_ino == st3b.st_ino, "sb_mode inode preserved");
    TCHECK((st3b.st_mode & 07777) == 0664, "sb_mode repaired to 0664");
    TCHECK(read_small(sb3, buf, sizeof(buf)) == 4 && strcmp(buf, "128\n") == 0, "sb_mode content preserved");

    /* 4. Existing empty regular file -> seed "255\n" in-place keeping inode */
    char sb4[512];
    snprintf(sb4, sizeof(sb4), "%s/sb_empty", base);
    int efd = open(sb4, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    TCHECK(efd >= 0 && close(efd) == 0, "prep sb_empty");
    struct stat st4a, st4b;
    TCHECK(lstat(sb4, &st4a) == 0, "stat sb_empty before");
    TCHECK(dijun_test_ensure_gnss_screen_brightness_file(sb4, uid, gid) == 0, "seed sb_empty");
    TCHECK(lstat(sb4, &st4b) == 0 && st4a.st_ino == st4b.st_ino, "sb_empty inode preserved");
    TCHECK((st4b.st_mode & 07777) == 0664, "sb_empty mode 0664");
    TCHECK(read_small(sb4, buf, sizeof(buf)) == 4 && strcmp(buf, "255\n") == 0, "sb_empty seeded 255\\n");

    /* 5. Symlink refused fail-closed with -EPERM and target untouched */
    char sb_sym[512], sb_tgt[512];
    snprintf(sb_tgt, sizeof(sb_tgt), "%s/sb_sym_tgt", base);
    snprintf(sb_sym, sizeof(sb_sym), "%s/sb_sym", base);
    int sfd = open(sb_tgt, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    TCHECK(sfd >= 0 && write(sfd, "X", 1) == 1 && close(sfd) == 0, "prep symlink target");
    TCHECK(symlink(sb_tgt, sb_sym) == 0, "create symlink");
    TCHECK(dijun_test_ensure_gnss_screen_brightness_file(sb_sym, uid, gid) == -EPERM, "reject symlink");
    TCHECK(read_small(sb_tgt, buf, sizeof(buf)) == 1 && strcmp(buf, "X") == 0, "symlink target untouched");

    /* 6. Absent <root>/sys/class/leds -> -ENOENT, zero mount calls */
    char r_absent[512], sb_ok[512];
    snprintf(r_absent, sizeof(r_absent), "%s/root_absent", base);
    snprintf(sb_ok, sizeof(sb_ok), "%s/sb_mount_ok", base);
    TCHECK(mkdir(r_absent, 0755) == 0, "mkdir root_absent");
    struct mock_mnt mm0;
    memset(&mm0, 0, sizeof(mm0));
    TCHECK(dijun_test_setup_sidecar_gnss_backlight_node(
               r_absent, sb_ok, uid, gid, mock_mount_cb, mock_umount_cb, &mm0) == -ENOENT,
           "missing sys/class/leds returns -ENOENT");
    TCHECK(mm0.mount_calls == 0 && mm0.umount_calls == 0, "zero mounts when leds dir absent");

    /* 7. Present <root>/sys/class/leds -> 64k tmpfs + lcd-backlight/brightness + MS_BIND */
    char r_ok[512], d1[512], d2[512], d3[512], bl_file[512];
    snprintf(r_ok, sizeof(r_ok), "%s/root_ok", base);
    snprintf(d1, sizeof(d1), "%s/sys", r_ok);
    snprintf(d2, sizeof(d2), "%s/sys/class", r_ok);
    snprintf(d3, sizeof(d3), "%s/sys/class/leds", r_ok);
    snprintf(bl_file, sizeof(bl_file), "%s/sys/class/leds/lcd-backlight/brightness", r_ok);
    TCHECK(mkdir(r_ok, 0755) == 0 && mkdir(d1, 0755) == 0 &&
           mkdir(d2, 0755) == 0 && mkdir(d3, 0755) == 0, "mkdir root_ok sys/class/leds");
    struct mock_mnt mm1;
    memset(&mm1, 0, sizeof(mm1));
    TCHECK(dijun_test_setup_sidecar_gnss_backlight_node(
               r_ok, sb_ok, uid, gid, mock_mount_cb, mock_umount_cb, &mm1) == 0,
           "backlight tmpfs setup succeeds");
    TCHECK(mm1.mount_calls == 2 && mm1.umount_calls == 0, "exact 2 mount calls, 0 umount");
    TCHECK(strcmp(mm1.fstype[0], "tmpfs") == 0 && strcmp(mm1.tgt[0], d3) == 0 &&
           mm1.flags[0] == (MS_NOSUID | MS_NODEV | MS_NOEXEC) &&
           strcmp(mm1.data[0], "size=64k,mode=0755") == 0,
           "tmpfs mount args exact");
    TCHECK(strcmp(mm1.src[1], sb_ok) == 0 && strcmp(mm1.tgt[1], bl_file) == 0 &&
           mm1.flags[1] == MS_BIND,
           "MS_BIND mount args exact");
    struct stat blst;
    TCHECK(lstat(bl_file, &blst) == 0 && S_ISREG(blst.st_mode), "lcd-backlight/brightness regular");

    /* 8. MS_BIND failure -> umount2(MNT_DETACH) cleanup and negative errno */
    char r_fail[512], fd1[512], fd2[512], fd3[512];
    snprintf(r_fail, sizeof(r_fail), "%s/root_fail", base);
    snprintf(fd1, sizeof(fd1), "%s/sys", r_fail);
    snprintf(fd2, sizeof(fd2), "%s/sys/class", r_fail);
    snprintf(fd3, sizeof(fd3), "%s/sys/class/leds", r_fail);
    TCHECK(mkdir(r_fail, 0755) == 0 && mkdir(fd1, 0755) == 0 &&
           mkdir(fd2, 0755) == 0 && mkdir(fd3, 0755) == 0, "mkdir root_fail sys/class/leds");
    struct mock_mnt mm2;
    memset(&mm2, 0, sizeof(mm2));
    mm2.fail_bind = 1;
    TCHECK(dijun_test_setup_sidecar_gnss_backlight_node(
               r_fail, sb_ok, uid, gid, mock_mount_cb, mock_umount_cb, &mm2) == -EPERM,
           "MS_BIND failure propagates -EPERM");
    TCHECK(mm2.umount_calls == 1 && strcmp(mm2.umount_tgt, fd3) == 0 &&
           mm2.umount_flags == MNT_DETACH,
           "MS_BIND failure detaches tmpfs");

    int fd1c = count_open_fds();
    TCHECK(fd0 >= 0 && fd1c == fd0, "fd_delta == 0");
    printf("[T1A_BL_HARNESS] pass=%d fail=%d fd_before=%d fd_after=%d\n", g_pass, g_fail, fd0, fd1c);
    return (g_fail == 0) ? 0 : 1;
}
"""


def _load_json_nodup(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw and "\u30fb" not in raw

    def _hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=_hook)


def _import_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _nvme_scratch() -> Path:
    base = BSP_ROOT.parent.parent / ".build_tmp"
    if not base.is_dir():
        base = Path.home() / ".cache/paeonia-tmp"
        base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="b000030_t1a_", dir=str(base)))


def _canonical_xml_elems(root: ET.Element) -> list[tuple[str, tuple[tuple[str, str], ...], str]]:
    out = []
    for elem in root.iter():
        out.append((elem.tag, tuple(sorted(elem.attrib.items())), (elem.text or "").strip()))
    return out


class TestB000030Track1A(unittest.TestCase):
    def test_01_sidecar_init_c_source_contracts(self) -> None:
        src = SC_INIT_C.read_text(encoding="utf-8")
        # 1. agps_supl & gnss in dv_specs[] with setgid 02770 and chown-before-chmod loop
        self.assertRegex(
            src,
            r'\{\s*"agps_supl"\s*,\s*1000\s*,\s*1021\s*,\s*02770\s*\}',
        )
        self.assertRegex(
            src,
            r'\{\s*"gnss"\s*,\s*1022\s*,\s*1021\s*,\s*02770\s*\}',
        )
        chown_pos = src.index("(void)chown(sub, dv_specs[i].uid, dv_specs[i].gid);")
        chmod_pos = src.index("(void)chmod(sub, dv_specs[i].mode);")
        self.assertLess(chown_pos, chmod_pos)

        # 2. mtk_remotefsd extra_gids includes 1021 (gps)
        rem_idx = src.index('"/vendor/bin/mtk_remotefsd"')
        rem_slice = src[rem_idx : rem_idx + 400]
        self.assertIn("static const gid_t rem_gids[] = { 1000, 1021, 2000, 1007 };", rem_slice)

        # 3. Backlight tmpfs hook runs after /sys mount and after dv_specs[] chmod
        sys_mnt_pos = src.index('mount("/sys", pbuf, NULL, MS_BIND | MS_REC, NULL);')
        bl_call = 'setup_sidecar_gnss_backlight_node_ops(\n        R, "/data/dijun-sidecar/data_vendor/gnss/screen_brightness", 1022, 1021, NULL);'
        self.assertIn(bl_call, src)
        bl_call_pos = src.index(bl_call)
        self.assertLess(sys_mnt_pos, bl_call_pos)
        self.assertLess(chmod_pos, bl_call_pos)
        self.assertIn('"size=64k,mode=0755"', src)
        self.assertIn('"%s/sys/class/leds/lcd-backlight/brightness"', src)

        # 4. Zero fchmod / abort in dijun_sidecar_init.c
        self.assertIsNone(re.search(r"\bfchmod\s*\(", src))
        self.assertIsNone(re.search(r"\babort\s*\(", src))

        # 5. Camera provider block anchors preserved
        self.assertIn("DIJUN_CAM_PROV_HOOK_TEST", src)
        self.assertIn("cam_provider_sidecar_ctrl.h", src)

    def test_02_init_cfgs_and_build_00c_determinism(self) -> None:
        o1 = _load_json_nodup(CFG00C_DIR / "init.O1_asic.cfg")
        pfd = next(j for j in o1["jobs"] if j["name"] == "post-fs-data")["cmds"]
        self.assertIn("mkdir /data/dijun-sidecar/data_vendor/gnss 02770 location_host gps", pfd)
        self.assertIn("chown location_host gps /data/dijun-sidecar/data_vendor/gnss", pfd)
        self.assertIn("chmod 02770 /data/dijun-sidecar/data_vendor/gnss", pfd)
        self.assertNotIn("mkdir /data/dijun-sidecar/data_vendor/gnss 0770 location_host gps", pfd)
        self.assertNotIn("chmod 0770 /data/dijun-sidecar/data_vendor/gnss", pfd)

        sc = _load_json_nodup(CFG00C_DIR / "init.dijun.sidecar.cfg")
        for jname in ("fs", "post-fs-data"):
            cmds = next(j for j in sc["jobs"] if j["name"] == jname)["cmds"]
            self.assertIn("mkdir /data/dijun-sidecar/data_vendor/gnss 02770 location_host gps", cmds)
            self.assertNotIn("mkdir /data/dijun-sidecar/data_vendor/gnss 0770 location_host gps", cmds)

        mod = _import_module("_build_00c_t1a_test", BUILD_00C_PY)
        orig = (mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR)
        sb = _nvme_scratch()
        try:
            r1 = sb / "r1"
            r2 = sb / "r2_longer_path"
            for d in (r1, r2):
                d.mkdir()
                mod.CFG00C_DIR = str(d)
                mod.PROD_ROOT = str(sb / "unused_prod")
                mod.OUT_DIR = str(sb / "unused_out")
                mod.OVL_DIR = str(sb / "unused_ovl")
                mod.build_init_configs()
            for fn in ("init.O1_asic.cfg", "init.dijun.sidecar.cfg"):
                b1 = (r1 / fn).read_bytes()
                b2 = (r2 / fn).read_bytes()
                br = (CFG00C_DIR / fn).read_bytes()
                self.assertEqual(hashlib.sha256(b1).hexdigest(), hashlib.sha256(b2).hexdigest(), fn)
                self.assertEqual(hashlib.sha256(b1).hexdigest(), hashlib.sha256(br).hexdigest(), fn)
        finally:
            mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR = orig
            shutil.rmtree(sb, ignore_errors=True)

    def test_03_agps_profiles_conf2_xml_cn_overlay(self) -> None:
        raw = AGPS_XML.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", raw)
        self.assertNotIn("\u30fb", raw)
        root = ET.fromstring(raw)
        self.assertEqual(root.tag, "mtk_agps_profiles")
        self.assertEqual(root.attrib.get("maj_ver"), "1")
        self.assertEqual(root.attrib.get("min_ver"), "2")
        self.assertEqual(root.attrib.get("carrier_xml_enable"), "true")

        cur_supl = root.findall("cur_supl_profile")
        self.assertEqual(len(cur_supl), 1)
        self.assertEqual(
            cur_supl[0].attrib,
            {"name": "caict", "addr": "supl.bd-caict.com", "port": "7275", "tls": "true"},
        )

        cur_ssr = root.findall("cur_up_ssr_profile")
        self.assertEqual(len(cur_ssr), 1)
        self.assertEqual(
            cur_ssr[0].attrib,
            {
                "name": "up_ssr_server",
                "addr": "ppp.bd-caict.com",
                "port": "7275",
                "tls": "true",
                "supl_version": "2",
                "supl_version_minor": "0",
                "supl_version_ser_ind": "4",
                "tls_version": "1",
                "sha_version": "0",
            },
        )

        up = root.findall("up_setting")
        self.assertEqual(len(up), 1)
        self.assertEqual(up[0].attrib.get("aosp_profile_enable"), "true")
        self.assertEqual(up[0].attrib.get("up_ssr_enable"), "true")
        self.assertEqual(up[0].attrib.get("ca_enable"), "true")
        self.assertEqual(up[0].attrib.get("customer_ca_path"), "/mnt/remotefs/lbs/cacerts_supl")
        self.assertEqual(
            up[0].attrib.get("eap_carrier_cfg_template"),
            "/mnt/remotefs/lbs/carrier/agps_profiles_conf2_carrier_%s.xml",
        )

        mappings = {m.attrib["name"]: m.find("mcc_mnc").attrib for m in root.findall("carrier_mapping")}
        self.assertEqual(len(mappings), 16)
        self.assertEqual(mappings["CMCC"], {"v1": "46000", "v2": "46002", "v3": "46007"})
        self.assertEqual(mappings["CT"], {"v1": "46011", "v2": "46003", "v3": "46005"})
        self.assertEqual(mappings["CU"], {"v1": "46001", "v2": "46006", "v3": "46009"})
        self.assertEqual(mappings["CBN"], {"v1": "46015"})

        if STOCK_AGPS_XML.is_file():
            stock_root = ET.fromstring(STOCK_AGPS_XML.read_text(encoding="utf-8"))
            ovl_elems = _canonical_xml_elems(root)
            stk_elems = _canonical_xml_elems(stock_root)
            self.assertEqual(len(ovl_elems), len(stk_elems))
            diffs = [
                (s[0], dict(s[1]), dict(o[1]))
                for s, o in zip(stk_elems, ovl_elems)
                if s != o
            ]
            self.assertEqual([d[0] for d in diffs], ["cur_supl_profile", "cur_up_ssr_profile", "up_setting"])
            for tag, s_attr, o_attr in diffs:
                changed_keys = {k for k in set(s_attr) | set(o_attr) if s_attr.get(k) != o_attr.get(k)}
                if tag == "cur_supl_profile":
                    self.assertEqual(changed_keys, {"name", "addr"})
                elif tag == "cur_up_ssr_profile":
                    self.assertEqual(changed_keys, {"name", "addr"})
                elif tag == "up_setting":
                    self.assertEqual(changed_keys, {"aosp_profile_enable"})

    def test_04_backlight_and_seed_3mode_c_harness(self) -> None:
        sb = _nvme_scratch()
        try:
            harness_c = sb / "harness.c"
            harness_c.write_text(C_HARNESS, encoding="utf-8")
            modes = [
                ("normal", ["-O2", "-g"], [], {}),
                (
                    "asan_ubsan_lsan",
                    ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
                    ["-fsanitize=address,undefined"],
                    {
                        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                        "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
                    },
                ),
                (
                    "tsan",
                    ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"],
                    ["-fsanitize=thread"],
                    {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"},
                ),
            ]
            for mname, cflags, ldflags, menv in modes:
                with self.subTest(mode=mname):
                    tbin = sb / f"t1a_bl_{mname}"
                    rdir = sb / f"rt_{mname}"
                    rdir.mkdir()
                    cc_cmd = [
                        "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-Wno-unused-function", "-pthread", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1",
                        *cflags,
                        f"-I{SC_DIR / 'include'}", f"-I{SC_DIR}",
                        str(SC_INIT_C),
                        str(SC_DIR / "dijun_prop_area.c"),
                        str(SC_DIR / "dijun_sidecar_mounts.c"),
                        str(harness_c),
                        *ldflags, "-lpthread", "-o", str(tbin),
                    ]
                    cr = subprocess.run(cc_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
                    self.assertEqual(cr.returncode, 0, f"compile failed ({mname}):\n{cr.stdout}")
                    env = dict(os.environ, TMPDIR=str(rdir), **menv)
                    rr = subprocess.run([str(tbin), str(rdir)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
                    self.assertEqual(rr.returncode, 0, f"run failed ({mname}):\n{rr.stdout}")
                    self.assertIn("[T1A_BL_HARNESS]", rr.stdout)
                    self.assertIn("fail=0", rr.stdout)
                    self.assertIn("fd_before=", rr.stdout)
        finally:
            shutil.rmtree(sb, ignore_errors=True)

    def test_05_hygiene_no_middle_dot(self) -> None:
        files = [
            SC_INIT_C,
            BUILD_00C_PY,
            CFG00C_DIR / "init.O1_asic.cfg",
            CFG00C_DIR / "init.dijun.sidecar.cfg",
            BSP_ROOT / "bsp/perf-standby/tests/test_r8r7_sys_cfg_selinux.py",
            AGPS_XML,
            Path(__file__).resolve(),
        ]
        for p in files:
            b = p.read_bytes()
            self.assertNotIn(b"\xc2\xb7", b, f"U+00B7 in {p}")
            self.assertNotIn(b"\xe3\x83\xbb", b, f"U+30FB in {p}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
