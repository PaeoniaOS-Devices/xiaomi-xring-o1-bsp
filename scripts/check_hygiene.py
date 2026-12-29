#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""PaeoniaOS public repository hygiene, zero-blob, secret, and DCO 1.1 gate."""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk",
    ".ta", ".bin", ".fw", ".dtb", ".dtbo", ".aml",
    ".o", ".a", ".pyc", ".key", ".pem", ".der", ".p12",
    ".ttf", ".otf", ".sdf",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar",
)

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico")
ALLOWED_IMAGE_PREFIXES = ("docs/", "brand/", "assets/")

FORBIDDEN_PATTERNS = [
    (
        "host_user_home",
        re.compile(
            r"(?<![A-Za-z0-9_./-])/" + "home" + r"/(?!runner\b|ubuntu\b|user\b|debian\b|paeonia\b|paeoniaos\b|uniohos\b|builder\b|dev\b|yourname\b)[a-zA-Z0-9._-]+/"
        ),
    ),
    (
        "macos_user_home",
        re.compile(r"(?<![A-Za-z0-9_./-])/Users/(?!runner\b|user\b|yourname\b|currentUser\b)[a-zA-Z0-9._-]+/"),
    ),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
]


def _is_allowed_image(rel: str) -> bool:
    norm = rel.replace("\\", "/").lstrip("./")
    low = norm.lower()
    if not low.endswith(IMAGE_EXTS):
        return False
    return norm.startswith(ALLOWED_IMAGE_PREFIXES)


def _select_dco_revs(root: str, all_commits: bool) -> list[str]:
    if all_commits:
        return subprocess.check_output(
            ["git", "-C", root, "rev-list", "--no-merges", "--all"], text=True
        ).splitlines()
    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    if base_ref:
        cand = f"origin/{base_ref}"
        rc = subprocess.call(
            ["git", "-C", root, "rev-parse", "--verify", "-q", cand],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if rc == 0:
            return subprocess.check_output(
                ["git", "-C", root, "rev-list", "--no-merges", f"{cand}..HEAD"], text=True
            ).splitlines()
    return subprocess.check_output(
        ["git", "-C", root, "rev-list", "--no-merges", "-n", "1", "HEAD"], text=True
    ).splitlines()


def scan_repo(root: str, check_dco: bool = True, all_commits: bool = False) -> int:
    failures: list[str] = []
    checked_files = 0
    real_root = os.path.realpath(root)
    smap: dict[str, str] = {}

    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "dist", "build", "__pycache__")]
        for dname in list(dn):
            dfull = os.path.join(dp, dname)
            if os.path.islink(dfull):
                drel = os.path.relpath(dfull, root).replace("\\", "/")
                dtgt = os.readlink(dfull)
                smap[drel] = dtgt
                if dtgt.startswith(("/", "~")):
                    failures.append(f"symlink_escape:{drel}->{dtgt}")
                else:
                    dnorm = os.path.normpath(os.path.join(os.path.dirname(drel), dtgt)).replace("\\", "/")
                    if dnorm == ".." or dnorm.startswith("../") or dnorm == "." or drel.startswith(dnorm + "/"):
                        failures.append(f"symlink_escape:{drel}->{dtgt}")
                    elif not os.path.exists(os.path.normpath(os.path.join(dp, dtgt))):
                        failures.append(f"broken_symlink:{drel}->{dtgt}")
                dn.remove(dname)
        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if os.path.islink(full):
                target = os.readlink(full)
                smap[rel] = target
                if target.startswith(("/", "~")):
                    failures.append(f"symlink_escape:{rel}->{target}")
                    continue
                norm_rel = os.path.normpath(os.path.join(os.path.dirname(rel), target)).replace("\\", "/")
                if norm_rel == ".." or norm_rel.startswith("../") or norm_rel == "." or rel.startswith(norm_rel + "/"):
                    failures.append(f"symlink_escape:{rel}->{target}")
                    continue
                resolved = os.path.normpath(os.path.join(os.path.dirname(full), target))
                if not os.path.exists(resolved):
                    failures.append(f"broken_symlink:{rel}->{target}")
                elif not (os.path.realpath(resolved) == real_root or os.path.realpath(resolved).startswith(real_root + os.sep)):
                    failures.append(f"symlink_escape:{rel}->{target}")
                continue
            low = name.lower()
            if low.endswith(FORBIDDEN_EXTS):
                failures.append(f"forbidden_binary_ext:{rel}")
                continue
            if _is_allowed_image(rel):
                checked_files += 1
                continue
            if low.endswith(IMAGE_EXTS):
                failures.append(f"disallowed_image_location:{rel}")
                continue
            raw = open(full, "rb").read()
            if b"\x00" in raw:
                failures.append(f"binary_nul_blob:{rel}")
                continue
            if low.endswith((".bat", ".cmd")):
                if raw.startswith(b"\xef\xbb\xbf"):
                    failures.append(f"bat_utf8_bom:{rel}")
                if any(b > 0x7F for b in raw):
                    failures.append(f"bat_non_ascii:{rel}")
                i_b, n_b, bad_eol = 0, len(raw), False
                while i_b < n_b:
                    if raw[i_b] == 0x0D:
                        if i_b + 1 < n_b and raw[i_b + 1] == 0x0A:
                            i_b += 2
                            continue
                        bad_eol = True
                        break
                    if raw[i_b] == 0x0A:
                        bad_eol = True
                        break
                    i_b += 1
                if bad_eol:
                    failures.append(f"bat_non_crlf:{rel}")
                b_txt = raw.decode("ascii", errors="ignore")
                if re.search(r'(?:^|[\s&|(@\\])"?chcp(?:\.com)?"?\s+65001\b', b_txt, re.I | re.M):
                    failures.append(f"bat_chcp_65001:{rel}")
                for b_ln in b_txt.splitlines():
                    if re.search(r"(?:^|[\s&|(@])set\s*/p\b", b_ln, re.I):
                        if any(re.search(r"\^[()&|<>%]", q) for q in re.findall(r'"([^"]*)"', b_ln)):
                            failures.append(f"bat_set_p_caret:{rel}")
                            break
            try:
                txt = raw.decode("utf-8")
            except UnicodeDecodeError:
                failures.append(f"non_utf8_file:{rel}")
                continue
            checked_files += 1
            if rel not in ("scripts/check_hygiene.py", "scripts/check_repo_hygiene.py") and re.search(r"paeoniaos\.github" + r"\.io/docs(?![A-Za-z0-9_-])", txt, re.I):
                failures.append(f"legacy_github_io_docs_url:{rel}")
            if rel not in ("scripts/check_hygiene.py", "scripts/check_repo_hygiene.py") and re.search(r"dl\.ever" + r"beam\.cn|8620" + r"21495|" + "付费" + "买包|" + "付费" + "下载|" + "付费" + "获取|" + r"\b(?:paid\s+rom|paid\s+download|paid\s+firmware)\b", txt, re.I):
                failures.append(f"private_domain_or_paid_rom_leak:{rel}")
            if rel not in ("scripts/check_hygiene.py", "scripts/check_repo_hygiene.py", ".github/workflows/reusable-hygiene-gate.yml"):
                _unisu_slug = "Hi-Jiajun/" + "uni" + "su"
                if re.search(r"(?:https?://(?:www\.)?|//)?(?:github\.com|raw\.githubusercontent\.com|api\.github\.com/repos|img\.shields\.io/[^\s\"'<>)]*)/" + re.escape(_unisu_slug) + r"(?![A-Za-z0-9_-])|git@github\.com:" + re.escape(_unisu_slug) + r"(?![A-Za-z0-9_-])|remains\s+`?" + re.escape(_unisu_slug) + r"`?|保持\s+`?" + re.escape(_unisu_slug) + r"`?", txt, re.I):
                    failures.append(f"archived_unisu_url_regression:{rel}")
                elif rel not in ("docs/community/changelog.md", "docs/zh/community/changelog.md", "CHANGELOG.md", "CHANGELOG.zh-CN.md", "NOTICE") and re.search(r"(?<![A-Za-z0-9_-])" + re.escape(_unisu_slug) + r"(?![A-Za-z0-9_-])", txt, re.I):
                    failures.append(f"archived_unisu_slug_regression:{rel}")
            if rel not in ("scripts/check_hygiene.py", "scripts/check_repo_hygiene.py", ".github/workflows/reusable-hygiene-gate.yml") and re.search(r"Hi-Jiajun/Hi-Jiajun/(?:(?:blob|raw|tree|blame)/)?[^\s\"'<>)]*" + r"SPONSOR(?:\.zh-CN)?\.md(?![A-Za-z0-9_-])", txt, re.I):
                failures.append(f"dead_sponsor_md_link:{rel}")
            for label, rx in FORBIDDEN_PATTERNS:
                if rx.search(txt):
                    failures.append(f"{label}:{rel}")

    if smap:
        adj: dict[str, set[str]] = {}
        def _add_anc(nd: str) -> None:
            cur = nd
            while cur and cur != ".":
                par = os.path.dirname(cur) or "."
                adj.setdefault(par, set()).add(cur)
                if par == ".":
                    break
                cur = par
        for srel, stgt in smap.items():
            ct = stgt.strip("\r\n")
            if not ct or ct.startswith(("/", "~")):
                continue
            snorm = os.path.normpath(os.path.join(os.path.dirname(srel), ct)).replace("\\", "/")
            if snorm == ".." or snorm.startswith("../"):
                continue
            _add_anc(srel)
            adj.setdefault(srel, set()).add(snorm)
            if snorm != ".":
                _add_anc(snorm)
        col: dict[str, int] = {}
        def _dfs(u: str) -> None:
            col[u] = 1
            for v in sorted(adj.get(u, ())):
                st = col.get(v, 0)
                if st == 1:
                    failures.append(f"symlink_dir_cycle:{u}->{v}")
                elif st == 0:
                    _dfs(v)
            col[u] = 2
        for nd in sorted(adj):
            if col.get(nd, 0) == 0:
                _dfs(nd)

    if check_dco and os.path.isdir(os.path.join(root, ".git")):
        revs = [r for r in _select_dco_revs(root, all_commits) if r.strip()]
        for rev in revs:
            body = subprocess.check_output(
                ["git", "-C", root, "show", "-s", "--format=%B", rev], text=True
            )
            if not re.search(r"^Signed-off-by:[ \t]+.+[ \t]+<[^<>\s@]+@[^<>\s@.]+(?:\.[^<>\s@.]+)+>[ \t\r]*$", body, re.M):
                failures.append(f"missing_dco_signoff:{rev[:12]}")

    print(f"checked_files={checked_files} failures={len(failures)}")
    if failures:
        for item in failures[:30]:
            print(f"  FAIL: {item}", file=sys.stderr)
        return 1
    print("PAEONIA_HYGIENE_GATE=PASS")
    return 0


def main() -> int:
    default_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="PaeoniaOS public repository hygiene gate")
    ap.add_argument("--root", default=default_root, help="Repository root directory")
    ap.add_argument("--no-dco", action="store_true", help="Skip Git DCO commit check")
    ap.add_argument("--all-commits", action="store_true", help="Check DCO across full Git history")
    args = ap.parse_args()
    return scan_repo(os.path.abspath(args.root), check_dco=not args.no_dco, all_commits=args.all_commits)


if __name__ == "__main__":
    raise SystemExit(main())
