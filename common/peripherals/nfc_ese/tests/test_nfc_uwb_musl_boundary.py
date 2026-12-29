#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boundary guardrail test for Layer-1 musl NFC/UWB migration vs Layer-3 Sidecar isolation."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

PERIPH_ROOT = Path(__file__).resolve().parents[2]
NFC_DIR = PERIPH_ROOT / "nfc_ese"
UWB_DIR = PERIPH_ROOT / "uwb"


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


class NfcUwbMuslBoundaryTest(unittest.TestCase):
    def test_nfc_bridge_is_zero_dlopen_zero_binder(self) -> None:
        code = strip_c_comments((NFC_DIR / "dijun_nfc_bridge.c").read_text(encoding="utf-8"))
        for tok in ("dlopen(", "dlsym(", "libbinder_ndk", "AIBinder_", "__android_log", "property_get"):
            self.assertNotIn(tok, code, f"unexpected Sidecar/Android dependency {tok} in dijun_nfc_bridge.c")

    def test_ese_bridge_remains_sidecar_isolated(self) -> None:
        code = strip_c_comments((NFC_DIR / "dijun_ese_bridge.c").read_text(encoding="utf-8"))
        self.assertIn("libbinder_ndk.so", code)
        self.assertIn("dlopen(", code)

    def test_uwb_server_zero_dlopen_and_fw_loader_fallback_present(self) -> None:
        srv_code = strip_c_comments((UWB_DIR / "sidecar/dijun_uwb_bridge.c").read_text(encoding="utf-8"))
        main_code = strip_c_comments((UWB_DIR / "sidecar/dijun_uwb_bridge_main.c").read_text(encoding="utf-8"))
        uci_code = strip_c_comments((UWB_DIR / "sidecar/dijun_uwb_uci.c").read_text(encoding="utf-8"))

        for name, code in (("dijun_uwb_bridge.c", srv_code), ("dijun_uwb_bridge_main.c", main_code)):
            for tok in ("dlopen(", "dlsym(", "libbinder_ndk", "AIBinder_"):
                self.assertNotIn(tok, code, f"unexpected {tok} in {name}")

        # Documented blockers keeping dijun_uwb_uci.c in Sidecar until minimal refactor:
        # 1) dlopen for encrypted SR200 firmware .so (with pure ELF64 fallback already implemented)
        self.assertIn("dlopen(", uci_code)
        self.assertIn("uwb_extract_elf64_fw_blob(", uci_code)
        # 2) SIGEV_THREAD_ID / _sigev_un._tid Bionic/glibc extension absent in OHOS musl <signal.h>
        self.assertIn("SIGEV_THREAD_ID", uci_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
