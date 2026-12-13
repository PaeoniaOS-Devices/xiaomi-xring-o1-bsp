#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
patch_wms_6ghz_coex.py - Deterministic, instruction-verified AArch64 binary patcher
for OHOS libwifi_manager_service.z.so on Xiaomi 15S Pro (dijun / MT6639 Wi-Fi 7).

Covers all 28 verified WMS frequency hard-limit anchors (PLAN-CARD-MOD06.md §2.2)
plus 2 baseline-T4 coex/timeout anchors and 1 DFS guard anchor:
  - W1..W2 + A1..A6 (8 sites): baseline-T4 baseline (idempotent if already applied).
  - A7..A12 (7 sites): 4901..5899 MHz -> 4901..7125 MHz (5GHz + 6GHz full high-band).
  - B1..B3  (4 sites): 5001..5899 MHz -> 5001..7125 MHz (StaAutoConnect / P2P filter).
  - C1..C4  (4 sites): 5170..5825 MHz -> 5170..5885 MHz (5GHz UNII-4 Ch 169/173/177).
  - D1      (1 site) : WifiSecurityDetect JSON frequencyBand 5160..7125 (pure telemetry).
  - D2..D3  (2 sites): 5gBonusScore predicates; KEPT untouched by default to respect
                       native scoring/roaming policy, enabled only via --with-score-parity.
  - A13, A14a, A14b, A15 (4 sites) + DFS (1 site @ 0x129758): strictly verified unchanged.
  - G1a..G1d + G2 (5 sites in .text) + G2_CAVE_0..8 (9 words @ VMA 0x0a4858..0x0a4878):
                       reverts legacy w38r2 hardcoded "US" (0x5355) country-code hooks back
                       to stock .115 instructions and zeroes the unreferenced cave stub
                       after verifying no other branch targets [0x0a4858, 0x0a487c).
                       Strictly idempotent on stock .115 or already-reverted inputs and
                       fail-closed on unknown bytes or unexpected cave references.

Optional companion mode (--patch-hal-stock-mlo):
  - Restores vendor_b:/lib64/libwifi_hal_hw_stock.z.so @ 0x12664 from the reference baseline code-cave
    branch `b 0x653c` (0x17ffcfb6, hardcoded 0x0220003B) back to original `mov x19, x0`
    (0xaa0003f3) so WifiGetSupportedFeatureSet executes ioctl(0x89f1,
    "GET_WIFI_PRIV_FEATURE_CAPABILITY") through LD_PRELOAD libsheng_wifi_category_v134.so
    (enabling 0x022000BB MLO bit 7 and DIJUN_WIFI_MLO_CAP A/B toggle).
  - Strictly preserves 0x11724 (GetValidChannelsCommand) untouched per PLAN-CARD §2.3.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
import tempfile
from typing import NamedTuple

sys.dont_write_bytecode = True

TEXT_VMA_DELTA = 0x1000  # .text VMA 0xa5000 - file_offset 0xa4000
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_AARCH64 = 183


class PatchSite(NamedTuple):
    tag: str
    vma: int
    orig_u32: int
    new_u32: int
    desc: str


class GuardSite(NamedTuple):
    tag: str
    vma: int
    expect_u32: int
    desc: str


# baseline-T4 baseline sites (already applied in system_b_mod02_fit.img, kept idempotent)
BASELINE_W49G_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        "W1",
        0x1607EC,
        0x9109CC42,  # add x2, x2, #0x273 (.../hostapd_coex.conf)
        0x910CCC42,  # add x2, x2, #0x333 (.../hostapd.conf)
        "HotspotHalInterface wlan1 destination config path -> hostapd.conf",
    ),
    PatchSite(
        "W2",
        0x1AF584,
        0x52827102,  # mov w2, #0x1388 (5000 ms)
        0x5283E802,  # mov w2, #0x1f40 (8000 ms)
        "ScanStateMachine tri-band (2.4G+5G+6G) scan timeout 5000ms -> 8000ms",
    ),
    PatchSite(
        "A1",
        0x17C46C,
        0x710F993F,  # cmp w9, #0x3e6 (4901..5899 MHz)
        0x7122C13F,  # cmp w9, #0x8b0 (4901..7125 MHz)
        "Perf5gHandoverService check #1 (w49g-t4)",
    ),
    PatchSite(
        "A2",
        0x17C488,
        0x710F991F,  # cmp w8, #0x3e6
        0x7122C11F,  # cmp w8, #0x8b0
        "Perf5gHandoverService check #2 (w49g-t4)",
    ),
    PatchSite(
        "A3",
        0x17C954,
        0x710F9D1F,  # cmp w8, #0x3e7 (< 5900 MHz)
        0x7122C51F,  # cmp w8, #0x8b1 (< 7126 MHz)
        "Perf5gHandoverService check #3 (w49g-t4)",
    ),
    PatchSite(
        "A4",
        0x17E790,
        0x710F991F,  # cmp w8, #0x3e6
        0x7122C11F,  # cmp w8, #0x8b0
        "Ap5gScoreSelectionStrategy check #1 (w49g-t4)",
    ),
    PatchSite(
        "A5",
        0x1809B4,
        0x710F9D1F,  # cmp w8, #0x3e7
        0x7122C51F,  # cmp w8, #0x8b1
        "Ap5gScoreSelectionStrategy check #2 (w49g-t4)",
    ),
    PatchSite(
        "A6",
        0x18C1CC,
        0x710F9D1F,  # cmp w8, #0x3e7
        0x7122C51F,  # cmp w8, #0x8b1
        "WifiProStateMachine high-band connected check (w49g-t4)",
    ),
)

# Mod06 core patch sites: A7..A12 (7) + B1..B3 (4) + C1..C4 (4) + D1 (1) = 16 instructions
MOD06_CORE_SITES: tuple[PatchSite, ...] = (
    # Group A: 4901..5899 -> 4901..7125 MHz (7 instructions)
    PatchSite(
        "A7",
        0x0FB6CC,
        0x710F993F,  # cmp w9, #0x3e6
        0x7122C13F,  # cmp w9, #0x8b0
        "NetworkSelection::IsOutdoorFilter strong-signal high-band [4901..7125]",
    ),
    PatchSite(
        "A8",
        0x17C874,
        0x710F991F,  # cmp w8, #0x3e6
        0x7122C11F,  # cmp w8, #0x8b0
        "Perf5gHandoverService::ScanResultUpdated max-RSSI high-band [4901..7125]",
    ),
    PatchSite(
        "A9a",
        0x18B544,
        0x1282E16A,  # mov w10, #-0x170c (-5900)
        0x12837AAA,  # mov w10, #-0x1bd6 (-7126)
        "WifiProStateMachine::HandleSignalInfoChange upper bound -5900 -> -7126",
    ),
    PatchSite(
        "A9b",
        0x18B55C,
        0x310F9D3F,  # cmn w9, #0x3e7 (999)
        0x3122C53F,  # cmn w9, #0x8b1 (2225)
        "WifiProStateMachine::HandleSignalInfoChange span cmn #0x3e7 -> #0x8b1 [4901..7125]",
    ),
    PatchSite(
        "A10",
        0x1A5148,
        0x710F991F,  # cmp w8, #0x3e6
        0x7122C11F,  # cmp w8, #0x8b0
        "ScanService::SelectTheFreqToSingleScan lastStaFreq [4901..7125]",
    ),
    PatchSite(
        "A11",
        0x1A5170,
        0x52807CE9,  # mov w9, #0x3e7 (999)
        0x52811629,  # mov w9, #0x8b1 (2225)
        "ScanService::SelectTheFreqToSingleScan p2pFreq [4901..7125]",
    ),
    PatchSite(
        "A12",
        0x1A51AC,
        0x710F991F,  # cmp w8, #0x3e6
        0x7122C11F,  # cmp w8, #0x8b0
        "ScanService::SelectTheFreqToSingleScan p2pEnhanceFreq [4901..7125]",
    ),
    # Group B: 5001..5899 -> 5001..7125 MHz (4 instructions)
    PatchSite(
        "B1",
        0x1CF410,
        0x710E0D1F,  # cmp w8, #0x383 (b.hs)
        0x7121351F,  # cmp w8, #0x84d (< 2125)
        "StaAutoConnectService P2P_ENHANCE_FILTER [5001..7125]",
    ),
    PatchSite(
        "B2a",
        0x1D0F20,
        0x710E0F9F,  # cmp w28, #0x383 (b.lo)
        0x7121379F,  # cmp w28, #0x84d (< 2125)
        "StaAutoConnectService::WhetherDevice5GAvailable loop [5001..7125]",
    ),
    PatchSite(
        "B2b",
        0x1D0F38,
        0x710E0B9F,  # cmp w28, #0x382 (b.hi)
        0x7121339F,  # cmp w28, #0x84c (<= 2124)
        "StaAutoConnectService::WhetherDevice5GAvailable exit [5001..7125]",
    ),
    PatchSite(
        "B3",
        0x1DA7A0,
        0x710E091F,  # cmp w8, #0x382 (b.ls)
        0x7121311F,  # cmp w8, #0x84c (<= 2124)
        "StaAutoConnectService::AppraiseDeviceQuality [5001..7125]",
    ),
    # Group C: 5170..5825 -> 5170..5885 MHz 5GHz UNII-4 Ch 169/173/177 (4 instructions)
    PatchSite(
        "C1",
        0x1283E4,
        0x710A3D3F,  # cmp w9, #0x28f (655 -> 5825 MHz)
        0x710B2D3F,  # cmp w9, #0x2cb (715 -> 5885 MHz)
        "WifiChannelHelper::UpdateValidFreqs #1 UNII-4 [5170..5885]",
    ),
    PatchSite(
        "C2",
        0x128514,
        0x710A3D1F,  # cmp w8, #0x28f
        0x710B2D1F,  # cmp w8, #0x2cb
        "WifiChannelHelper::UpdateValidFreqs #2 UNII-4 [5170..5885]",
    ),
    PatchSite(
        "C3",
        0x14ACB8,
        0x710A3D1F,  # cmp w8, #0x28f
        0x710B2D1F,  # cmp w8, #0x2cb
        "ApConfigUse::UpdateApChannelConfig UNII-4 [5170..5885]",
    ),
    PatchSite(
        "C4",
        0x25F19C,
        0x710A3D1F,  # cmp w8, #0x28f
        0x710B2D1F,  # cmp w8, #0x2cb
        "Inline FreqToChan 5G UNII-4 [5170..5885]",
    ),
    # Group D1: pure telemetry label (1 instruction)
    PatchSite(
        "D1",
        0x0F3984,
        0x710B091F,  # cmp w8, #0x2c2 (706 -> 5865 MHz)
        0x711EB91F,  # cmp w8, #0x7ae (1966 -> 7125 MHz)
        "WifiSecurityDetect JSON frequencyBand telemetry [5160..7125]",
    ),
)

# Optional scoring parity sites (OFF by default; toggle with --with-score-parity)
SCORE_PARITY_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        "D2",
        0x111210,
        0x710B091F,  # cmp w8, #0x2c2
        0x711EB91F,  # cmp w8, #0x7ae
        "5gBonusScore #1 optional A/B predicate [5160..7125]",
    ),
    PatchSite(
        "D3",
        0x111340,
        0x710B091F,  # cmp w8, #0x2c2
        0x711EB91F,  # cmp w8, #0x7ae
        "5gBonusScore #2 optional A/B predicate [5160..7125]",
    ),
)

# Legacy w38r2 hardcoded "US" (0x5355) country-code hooks -> revert to exact stock .115 words
# Verified against stock .115 libwifi_manager_service.z.so (sha256 42f88f7b...).
COUNTRY_CODE_REVERT_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        "G1a",
        0x12E1A8,
        0x528A6AA8,  # w38r2: mov w8, #0x5355 ("US")
        0xD0FFF980,  # stock .115: adrp x0, 0x60000
        "Revert w38r2 Hook G1 word 0 (WifiCountryCodePolicy::$_0 factory US -> stock .115)",
    ),
    PatchSite(
        "G1b",
        0x12E1AC,
        0x790043E8,  # w38r2: strh w8, [sp, #0x20]
        0x910A9400,  # stock .115: add x0, x0, #0x2a5
        "Revert w38r2 Hook G1 word 1 (WifiCountryCodePolicy::$_0 factory US -> stock .115)",
    ),
    PatchSite(
        "G1c",
        0x12E1B0,
        0x39008BFF,  # w38r2: strb wzr, [sp, #0x22]
        0x90FFF981,  # stock .115: adrp x1, 0x5e000
        "Revert w38r2 Hook G1 word 2 (WifiCountryCodePolicy::$_0 factory US -> stock .115)",
    ),
    PatchSite(
        "G1d",
        0x12E1B4,
        0x14000040,  # w38r2: b 0x12e2b4
        0x911DD021,  # stock .115: add x1, x1, #0x774
        "Revert w38r2 Hook G1 word 3 (WifiCountryCodePolicy::$_0 factory US -> stock .115)",
    ),
    PatchSite(
        "G2",
        0x12DE14,
        0x17FDDA91,  # w38r2: b 0x0a4858 (stub_country_sim_us)
        0x90FFF9A0,  # stock .115: adrp x0, 0x61000
        "Revert w38r2 Hook G2 (WifiCountryCodePolicy::$_1 SIM MCC US -> stock .115)",
    ),
)

# Orphaned w38r2 stub_country_sim_us cave in AX padding (VMA 0x0a4858..0x0a4878, foff 0x0a3858..0x0a3878)
# Cleared back to stock 0x00000000 only when all 9 words match exactly and 0 other branches reference it.
COUNTRY_CODE_G2_CAVE_START_VMA = 0x0A4858
COUNTRY_CODE_G2_CAVE_END_VMA = 0x0A487C
COUNTRY_CODE_G2_CAVE_SITES: tuple[PatchSite, ...] = (
    PatchSite("G2_CAVE_0", 0x0A4858, 0xD503245F, 0x00000000, "Zero w38r2 stub_country_sim_us[0] (bti c)"),
    PatchSite("G2_CAVE_1", 0x0A485C, 0x528A6AA8, 0x00000000, "Zero w38r2 stub_country_sim_us[1] (mov w8, #0x5355)"),
    PatchSite("G2_CAVE_2", 0x0A4860, 0x790023E8, 0x00000000, "Zero w38r2 stub_country_sim_us[2] (strh w8, [sp, #0x10])"),
    PatchSite("G2_CAVE_3", 0x0A4864, 0x39004BFF, 0x00000000, "Zero w38r2 stub_country_sim_us[3] (strb wzr, [sp, #0x12])"),
    PatchSite("G2_CAVE_4", 0x0A4868, 0x910043E1, 0x00000000, "Zero w38r2 stub_country_sim_us[4] (add x1, sp, #0x10)"),
    PatchSite("G2_CAVE_5", 0x0A486C, 0xAA1303E0, 0x00000000, "Zero w38r2 stub_country_sim_us[5] (mov x0, x19)"),
    PatchSite("G2_CAVE_6", 0x0A4870, 0x94072008, 0x00000000, "Zero w38r2 stub_country_sim_us[6] (bl assign@plt)"),
    PatchSite("G2_CAVE_7", 0x0A4874, 0x2A1F03F3, 0x00000000, "Zero w38r2 stub_country_sim_us[7] (mov w19, wzr)"),
    PatchSite("G2_CAVE_8", 0x0A4878, 0x140225CD, 0x00000000, "Zero w38r2 stub_country_sim_us[8] (b 0x12dfac)"),
)

# Anchors verified to remain strictly untouched (4 kept frequency anchors + 1 DFS guard)
RESERVED_GUARD_SITES: tuple[GuardSite, ...] = (
    GuardSite("A13", 0x18C0FC, 0x710F9D1F, "WifiProStateMachine b5G_ field (kept unchanged)"),
    GuardSite("A14a", 0x18EBF8, 0x710F9D1F, "WifiProStateMachine LP scan #1 (kept unchanged)"),
    GuardSite("A14b", 0x18EC08, 0x710F9D1F, "WifiProStateMachine LP scan #2 (kept unchanged)"),
    GuardSite("A15", 0x25F934, 0x710F9D1F, "Unused standalone Is5GFreq(int) (kept unchanged)"),
    GuardSite("DFS", 0x129758, 0x7107A53F, "WifiChannelHelper::FilterDfsFreq [5241..5730] (MUST NOT modify)"),
)

# Legacy alias exposing default active sites as 4-tuples for compatibility
PATCH_SITES = [
    (s.vma, s.orig_u32, s.new_u32, s.desc)
    for s in (BASELINE_W49G_SITES + MOD06_CORE_SITES)
]

# Companion optional patch for vendor_b:/lib64/libwifi_hal_hw_stock.z.so (text VMA delta = 0x1000)
HAL_STOCK_MLO_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        "HAL_FEAT",
        0x12664,
        0x17FFCFB6,  # b 0x653c (hardcoded 0x0220003B cave)
        0xAA0003F3,  # mov x19, x0 (original instruction -> ioctl 0x89f1 GET_WIFI_PRIV_FEATURE_CAPABILITY)
        "WifiGetSupportedFeatureSet restore ioctl(0x89f1) path to libsheng_wifi_category_v134.so",
    ),
)
HAL_STOCK_GUARD_SITES: tuple[GuardSite, ...] = (
    GuardSite("HAL_CH", 0x11724, 0x710C791F, "GetValidChannelsCommand cmp #0x31e (kept unchanged per §2.3)"),
    GuardSite("HAL_BAND", 0x116E4, 0x7100151F, "GetValidChannelsCommand band switch cmp #0x5 (kept unchanged)"),
    GuardSite("HAL_BASE", 0x115D8, 0x12827D9C, "GetValidChannelsCommand mov w28, #-5101 (kept unchanged)"),
)


def _validate_aarch64_elf_text_delta(buf: bytes, expected_delta: int = TEXT_VMA_DELTA) -> tuple[int, int]:
    if len(buf) < 64:
        raise RuntimeError(f"Input file too small for ELF64 header: {len(buf)} B")
    if buf[:4] != ELF_MAGIC or buf[4] != ELFCLASS64 or buf[5] != ELFDATA2LSB:
        raise RuntimeError("Input file is not a valid 64-bit little-endian ELF")
    e_machine = struct.unpack_from("<H", buf, 18)[0]
    if e_machine != EM_AARCH64:
        raise RuntimeError(f"Unsupported ELF e_machine={e_machine}, expected EM_AARCH64 ({EM_AARCH64})")

    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64 or e_shstrndx >= e_shnum:
        raise RuntimeError("ELF lacks valid section headers required to verify .text VMA mapping")
    sh_end = e_shoff + e_shnum * e_shentsize
    if sh_end > len(buf):
        raise RuntimeError(f"Truncated ELF section header table (need {sh_end}, have {len(buf)})")

    str_sh_off = e_shoff + e_shstrndx * e_shentsize
    str_off, str_size = struct.unpack_from("<QQ", buf, str_sh_off + 24)
    if str_off + str_size > len(buf):
        raise RuntimeError("Truncated ELF .shstrtab section")
    shstrtab = buf[str_off:str_off + str_size]

    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", buf, off)[0]
        if sh_name >= len(shstrtab):
            continue
        nul = shstrtab.find(b"\x00", sh_name)
        name = shstrtab[sh_name:nul if nul >= 0 else len(shstrtab)]
        if name == b".text":
            sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", buf, off + 16)
            delta = sh_addr - sh_offset
            if delta != expected_delta:
                raise RuntimeError(
                    f".text VMA delta mismatch: sh_addr={hex(sh_addr)} sh_offset={hex(sh_offset)} "
                    f"delta={hex(delta)} != expected {hex(expected_delta)}"
                )
            if sh_offset + sh_size > len(buf):
                raise RuntimeError("Truncated .text section")
            return (sh_offset, sh_offset + sh_size)
    raise RuntimeError("ELF missing .text section")


def _check_bounds(
    buf: bytes,
    vma: int,
    tag: str,
    text_range: tuple[int, int],
    delta: int = TEXT_VMA_DELTA,
) -> int:
    if vma < delta or (vma & 3) != 0:
        raise RuntimeError(f"[{tag}] Invalid unaligned or low VMA {hex(vma)}")
    foff = vma - delta
    if foff + 4 > len(buf):
        raise RuntimeError(
            f"[{tag}] Offset {hex(foff)} (VMA {hex(vma)}) exceeds file size {len(buf)}"
        )
    t_start, t_end = text_range
    if foff < t_start or foff + 4 > t_end:
        raise RuntimeError(
            f"[{tag}] Offset {hex(foff)} (VMA {hex(vma)}) falls outside .text "
            f"[{hex(t_start)}, {hex(t_end)})"
        )
    return foff


def _check_cave_bounds(
    buf: bytes,
    vma: int,
    tag: str,
    text_range: tuple[int, int],
    delta: int = TEXT_VMA_DELTA,
) -> int:
    """Validate cave VMA inside executable PT_LOAD (for real ELFs) or valid code/padding region."""
    if vma < delta or (vma & 3) != 0:
        raise RuntimeError(f"[{tag}] Invalid unaligned or low cave VMA {hex(vma)}")
    foff = vma - delta
    if foff + 4 > len(buf):
        raise RuntimeError(
            f"[{tag}] Cave offset {hex(foff)} (VMA {hex(vma)}) exceeds file size {len(buf)}"
        )
    e_phoff = struct.unpack_from("<Q", buf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 54)
    if e_phoff != 0 and e_phnum > 0 and e_phentsize >= 56:
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end > len(buf):
            raise RuntimeError("Truncated ELF program header table")
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from("<II", buf, off)
            p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<QQQQ", buf, off + 8)
            if p_type == 1 and (p_flags & 1) != 0:  # PT_LOAD | PF_X
                if p_offset <= foff and foff + 4 <= p_offset + p_filesz:
                    if p_vaddr - p_offset != delta:
                        raise RuntimeError(
                            f"[{tag}] Executable PT_LOAD delta mismatch: {hex(p_vaddr - p_offset)} != {hex(delta)}"
                        )
                    return foff
        raise RuntimeError(
            f"[{tag}] Cave offset {hex(foff)} (VMA {hex(vma)}) falls outside executable PT_LOAD"
        )
    t_start, t_end = text_range
    if foff < 0x1000 or foff + 4 > max(t_end, t_start):
        raise RuntimeError(
            f"[{tag}] Cave offset {hex(foff)} (VMA {hex(vma)}) out of synthetic ELF range"
        )
    return foff


def _collect_exec_scan_ranges(
    buf: bytes,
    text_range: tuple[int, int],
    default_delta: int = TEXT_VMA_DELTA,
) -> list[tuple[int, int, int]]:
    """Return (foff_start, foff_end, vma_delta) for all executable PT_LOAD segments (or synthetic .text)."""
    e_phoff = struct.unpack_from("<Q", buf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 54)
    ranges: list[tuple[int, int, int]] = []
    if e_phoff != 0 and e_phnum > 0 and e_phentsize >= 56:
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end > len(buf):
            raise RuntimeError("Truncated ELF program header table")
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from("<II", buf, off)
            p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<QQQQ", buf, off + 8)
            if p_type == 1 and (p_flags & 1) != 0 and p_filesz >= 4:  # PT_LOAD | PF_X
                seg_end = min(len(buf), p_offset + p_filesz)
                if p_offset < seg_end:
                    ranges.append((p_offset, seg_end, p_vaddr - p_offset))
    if ranges:
        return ranges
    t_start, t_end = text_range
    out = [(t_start, t_end, default_delta)]
    cave_pad_start = COUNTRY_CODE_G2_CAVE_START_VMA - default_delta - 0x358
    if cave_pad_start < t_start:
        out.append((max(0, cave_pad_start), t_start, default_delta))
    return out


def _find_branch_refs_to_range(
    buf: bytes,
    scan_ranges: list[tuple[int, int]] | list[tuple[int, int, int]],
    target_start_vma: int,
    target_end_vma: int,
    *,
    ignore_vmas: set[int] | None = None,
    delta: int = TEXT_VMA_DELTA,
) -> list[tuple[int, int, str]]:
    """Scan aligned AArch64 instructions for PC-relative branches/adr targeting [target_start_vma, target_end_vma)."""
    ignore_vmas = ignore_vmas or set()
    hits: list[tuple[int, int, str]] = []
    for entry in scan_ranges:
        if len(entry) == 3:
            r_start, r_end, seg_delta = entry
        else:
            r_start, r_end = entry
            seg_delta = delta
        s = max(0, (r_start + 3) & ~3)
        e = min(len(buf), r_end) & ~3
        for off in range(s, e, 4):
            vma = off + seg_delta
            if vma in ignore_vmas or (target_start_vma <= vma < target_end_vma):
                continue
            w = struct.unpack_from("<I", buf, off)[0]
            tgt = None
            kind = ""
            if (w & 0x7C000000) == 0x14000000:
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                tgt = vma + imm * 4
                kind = "bl" if (w & 0x80000000) else "b"
            elif (w & 0xFF000000) == 0x54000000:
                imm = (w >> 5) & 0x7FFFF
                if imm & 0x40000:
                    imm -= 0x80000
                tgt = vma + imm * 4
                kind = "bc.cond" if (w & 0x10) else "b.cond"
            elif (w & 0x7E000000) == 0x34000000:
                imm = (w >> 5) & 0x7FFFF
                if imm & 0x40000:
                    imm -= 0x80000
                tgt = vma + imm * 4
                kind = "cbnz" if (w & 0x01000000) else "cbz"
            elif (w & 0x7E000000) == 0x36000000:
                imm = (w >> 5) & 0x3FFF
                if imm & 0x2000:
                    imm -= 0x4000
                tgt = vma + imm * 4
                kind = "tbnz" if (w & 0x01000000) else "tbz"
            elif (w & 0x9F000000) == 0x10000000:
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                if imm & 0x100000:
                    imm -= 0x200000
                tgt = vma + imm
                kind = "adr"
            if tgt is not None and target_start_vma <= tgt < target_end_vma:
                hits.append((vma, tgt, kind))
    return hits


def _validate_g1_all_or_nothing(
    buf: bytes,
    text_range: tuple[int, int],
) -> None:
    """Enforce all-or-nothing validation across the 4-word inline w38r2 Hook G1 sequence."""
    g1_sites = tuple(s for s in COUNTRY_CODE_REVERT_SITES if s.tag.startswith("G1"))
    states: list[str] = []
    for s in g1_sites:
        foff = _check_bounds(buf, s.vma, s.tag, text_range)
        cur = struct.unpack_from("<I", buf, foff)[0]
        if cur == s.orig_u32:
            states.append("w38r2")
        elif cur == s.new_u32:
            states.append("stock")
        else:
            raise RuntimeError(
                f"Instruction mismatch [{s.tag}] at VMA {hex(s.vma)} (off {hex(foff)}): "
                f"expected orig {s.orig_u32:#010x} or patched {s.new_u32:#010x}, got {cur:#010x}"
            )
    if len(set(states)) != 1:
        detail = ", ".join(f"{s.tag}={st}" for s, st in zip(g1_sites, states))
        raise RuntimeError(
            f"Partial/mixed G1 hook state ({detail}): refusing partial revert (fail-closed)"
        )


def _validate_g2_cave_plan(
    buf: bytes,
    text_range: tuple[int, int],
    *,
    verify_only: bool = False,
) -> tuple[str, list[tuple[PatchSite, int]]]:
    """Validate all-or-nothing w38r2 stub_country_sim_us cave (0x0a4858..0x0a4878) before zeroing."""
    items: list[tuple[PatchSite, int, int]] = []
    for s in COUNTRY_CODE_G2_CAVE_SITES:
        foff = _check_cave_bounds(buf, s.vma, s.tag, text_range)
        cur = struct.unpack_from("<I", buf, foff)[0]
        items.append((s, foff, cur))

    if all(cur == s.new_u32 for s, _, cur in items):
        return ("IDEMPOTENT", [(s, foff) for s, foff, _ in items])

    if all(cur == s.orig_u32 for s, _, cur in items):
        if verify_only:
            raise RuntimeError(
                f"Unpatched site [G2_CAVE] at VMA {hex(COUNTRY_CODE_G2_CAVE_START_VMA)}.."
                f"{hex(COUNTRY_CODE_G2_CAVE_END_VMA - 4)}: legacy w38r2 stub_country_sim_us still present"
            )
        scan_ranges = _collect_exec_scan_ranges(buf, text_range, TEXT_VMA_DELTA)
        extra_refs = _find_branch_refs_to_range(
            buf,
            scan_ranges,
            COUNTRY_CODE_G2_CAVE_START_VMA,
            COUNTRY_CODE_G2_CAVE_END_VMA,
            ignore_vmas={0x12DE14},
        )
        if extra_refs:
            desc = ", ".join(f"{hex(src)}({kind}->{hex(tgt)})" for src, tgt, kind in extra_refs[:4])
            raise RuntimeError(
                f"Refusing to clear G2 cave {hex(COUNTRY_CODE_G2_CAVE_START_VMA)}: "
                f"unexpected branch reference(s): {desc}"
            )
        return ("PATCHED", [(s, foff) for s, foff, _ in items])

    for s, foff, cur in items:
        if cur != s.orig_u32 and cur != s.new_u32:
            raise RuntimeError(
                f"Cave instruction mismatch [{s.tag}] at VMA {hex(s.vma)} (off {hex(foff)}): "
                f"expected w38r2 {s.orig_u32:#010x} or cleared {s.new_u32:#010x}, got {cur:#010x}"
            )
    raise RuntimeError(
        f"Partial/mixed G2 cave state at VMA {hex(COUNTRY_CODE_G2_CAVE_START_VMA)}.."
        f"{hex(COUNTRY_CODE_G2_CAVE_END_VMA - 4)}: refusing partial clear (fail-closed)"
    )


def _atomic_write(out_path: str, data: bytes) -> None:
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=parent or ".",
        prefix=f".{os.path.basename(abs_out)}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
            os.fchmod(f.fileno(), 0o644)
        os.replace(tmp_path, abs_out)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


# Preceding branch slots where historical code caves bypass D2/D3 in system_b_mod02_fit.img
_SCORE_PARITY_BYPASS_PROBES: tuple[tuple[str, int], ...] = (
    ("D2", 0x11120C),
    ("D3", 0x111338),
)


def _detect_bypassed_score_sites(
    buf: bytes,
    text_range: tuple[int, int],
) -> list[tuple[str, int, int]]:
    """Detect unconditional AArch64 `b <cave>` branches directly preceding D2/D3."""
    hits: list[tuple[str, int, int]] = []
    t_start, t_end = text_range
    for tag, br_vma in _SCORE_PARITY_BYPASS_PROBES:
        foff = br_vma - TEXT_VMA_DELTA
        if foff < t_start or foff + 4 > t_end:
            continue
        w = struct.unpack_from("<I", buf, foff)[0]
        if (w & 0xFC000000) == 0x14000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            hits.append((tag, br_vma, br_vma + imm26 * 4))
    return hits


def _apply_plan(
    buf: bytearray,
    sites: tuple[PatchSite, ...],
    guards: tuple[GuardSite, ...],
    text_range: tuple[int, int],
    verify_only: bool = False,
    quiet: bool = False,
) -> dict[str, int]:
    """Fail-closed two-phase check-then-patch (modifies buf only after all sites validate)."""
    actions: list[tuple[PatchSite, int, str]] = []

    for g in guards:
        foff = _check_bounds(buf, g.vma, g.tag, text_range)
        cur = struct.unpack_from("<I", buf, foff)[0]
        if cur != g.expect_u32:
            raise RuntimeError(
                f"Guard mismatch [{g.tag}] at VMA {hex(g.vma)} (off {hex(foff)}): "
                f"expected {g.expect_u32:#010x}, got {cur:#010x} ({g.desc})"
            )

    for s in sites:
        foff = _check_bounds(buf, s.vma, s.tag, text_range)
        cur = struct.unpack_from("<I", buf, foff)[0]
        if cur == s.new_u32:
            actions.append((s, foff, "IDEMPOTENT"))
        elif cur == s.orig_u32:
            if verify_only:
                raise RuntimeError(
                    f"Unpatched site [{s.tag}] at VMA {hex(s.vma)} (off {hex(foff)}): "
                    f"got original {cur:#010x}, expected patched {s.new_u32:#010x}"
                )
            actions.append((s, foff, "PATCHED"))
        else:
            raise RuntimeError(
                f"Instruction mismatch [{s.tag}] at VMA {hex(s.vma)} (off {hex(foff)}): "
                f"expected orig {s.orig_u32:#010x} or patched {s.new_u32:#010x}, got {cur:#010x}"
            )

    patched_cnt = 0
    idempotent_cnt = 0
    for s, foff, kind in actions:
        if kind == "PATCHED":
            struct.pack_into("<I", buf, foff, s.new_u32)
            patched_cnt += 1
            if not quiet:
                print(
                    f"[PATCHED] [{s.tag}] VMA {hex(s.vma)} (off {hex(foff)}): "
                    f"{s.orig_u32:#010x} -> {s.new_u32:#010x} | {s.desc}"
                )
        else:
            idempotent_cnt += 1
            if not quiet:
                print(
                    f"[IDEMPOTENT] [{s.tag}] VMA {hex(s.vma)} (off {hex(foff)}) "
                    f"already {s.new_u32:#010x} | {s.desc}"
                )

    for g in guards:
        if not quiet:
            foff = g.vma - TEXT_VMA_DELTA
            print(
                f"[GUARD_OK] [{g.tag}] VMA {hex(g.vma)} (off {hex(foff)}) "
                f"kept {g.expect_u32:#010x} | {g.desc}"
            )

    return {
        "patched": patched_cnt,
        "idempotent": idempotent_cnt,
        "guards": len(guards),
    }


def patch_wms(
    in_path: str,
    out_path: str | None,
    *,
    with_score_parity: bool = False,
    verify_only: bool = False,
    quiet: bool = False,
) -> dict[str, object]:
    with open(in_path, "rb") as f:
        buf = bytearray(f.read())

    text_range = _validate_aarch64_elf_text_delta(buf, TEXT_VMA_DELTA)
    orig_sha = hashlib.sha256(buf).hexdigest()

    freq_sites = BASELINE_W49G_SITES + MOD06_CORE_SITES
    active_guards = list(RESERVED_GUARD_SITES)
    bypassed: list[tuple[str, int, int]] = []
    if with_score_parity:
        freq_sites = freq_sites + SCORE_PARITY_SITES
        bypassed = _detect_bypassed_score_sites(buf, text_range)
    else:
        for s in SCORE_PARITY_SITES:
            active_guards.append(
                GuardSite(s.tag, s.vma, s.orig_u32, f"{s.desc} (OFF by default)")
            )

    # Validate G1 all-or-nothing & G2 cave BEFORE mutating any bytes in buf (strict fail-closed two-phase).
    _validate_g1_all_or_nothing(buf, text_range)
    cave_action, cave_items = _validate_g2_cave_plan(buf, text_range, verify_only=verify_only)

    # Validate & plan all .text sites (frequency anchors + w38r2 G1/G2 country-code reverts) together.
    all_text_sites = freq_sites + COUNTRY_CODE_REVERT_SITES
    cc_tags = {s.tag for s in COUNTRY_CODE_REVERT_SITES}
    pre_cc_orig = sum(
        1 for s in COUNTRY_CODE_REVERT_SITES
        if (s.vma - TEXT_VMA_DELTA + 4 <= len(buf)
            and struct.unpack_from("<I", buf, s.vma - TEXT_VMA_DELTA)[0] == s.orig_u32)
    )
    counts = _apply_plan(
        buf,
        all_text_sites,
        tuple(active_guards),
        text_range,
        verify_only=verify_only,
        quiet=quiet,
    )

    country_cave_cleared = 0
    country_cave_idempotent = 0
    if cave_action == "PATCHED":
        for s, foff in cave_items:
            struct.pack_into("<I", buf, foff, s.new_u32)
            country_cave_cleared += 1
            if not quiet:
                print(
                    f"[PATCHED] [{s.tag}] VMA {hex(s.vma)} (off {hex(foff)}): "
                    f"{s.orig_u32:#010x} -> {s.new_u32:#010x} | {s.desc}"
                )
    else:
        country_cave_idempotent = len(cave_items)
        if not quiet:
            print(
                f"[IDEMPOTENT] [G2_CAVE] VMA {hex(COUNTRY_CODE_G2_CAVE_START_VMA)}.."
                f"{hex(COUNTRY_CODE_G2_CAVE_END_VMA - 4)} already 0x00000000 "
                f"({country_cave_idempotent} words)"
            )

    country_reverted = pre_cc_orig if not verify_only else 0
    country_idempotent = len(cc_tags) - country_reverted
    freq_patched = counts["patched"] - country_reverted
    freq_idempotent = counts["idempotent"] - country_idempotent
    total_patched = counts["patched"] + country_cave_cleared
    total_idempotent = counts["idempotent"] + country_cave_idempotent
    new_sha = hashlib.sha256(buf).hexdigest()

    if not verify_only:
        if not out_path:
            raise ValueError("out_path is required unless verify_only=True")
        _atomic_write(out_path, bytes(buf))

    if not quiet:
        for tag, br_vma, tgt_vma in bypassed:
            print(
                f"[WARN] [{tag}] Unreachable dead shadow slot: preceding {hex(br_vma)} "
                f"unconditionally branches `b {hex(tgt_vma)}` (pre-existing code cave); "
                f"--with-score-parity has no runtime effect on this caved image."
            )
        mode = "VERIFY_OK" if verify_only else "WMS_PATCH_OK"
        print(
            f"{mode} score_parity={int(with_score_parity)} "
            f"patched={total_patched} idempotent={total_idempotent} "
            f"freq_patched={freq_patched} country_reverted={country_reverted} "
            f"country_cave_cleared={country_cave_cleared} "
            f"guards={counts['guards']} bypassed_score={len(bypassed)} "
            f"in_sha256={orig_sha} out_sha256={new_sha}"
        )

    return {
        "in_sha256": orig_sha,
        "out_sha256": new_sha,
        "score_parity": with_score_parity,
        "bypassed_score_sites": [tag for tag, _, _ in bypassed],
        "patched": total_patched,
        "idempotent": total_idempotent,
        "freq_patched": freq_patched,
        "freq_idempotent": freq_idempotent,
        "country_reverted": country_reverted,
        "country_idempotent": country_idempotent,
        "country_cave_cleared": country_cave_cleared,
        "country_cave_idempotent": country_cave_idempotent,
        "guards": counts["guards"],
    }


def patch_hal_stock_mlo(
    in_path: str,
    out_path: str | None,
    *,
    verify_only: bool = False,
    quiet: bool = False,
) -> dict[str, object]:
    with open(in_path, "rb") as f:
        buf = bytearray(f.read())

    text_range = _validate_aarch64_elf_text_delta(buf, TEXT_VMA_DELTA)
    orig_sha = hashlib.sha256(buf).hexdigest()
    counts = _apply_plan(
        buf,
        HAL_STOCK_MLO_SITES,
        HAL_STOCK_GUARD_SITES,
        text_range,
        verify_only=verify_only,
        quiet=quiet,
    )
    new_sha = hashlib.sha256(buf).hexdigest()

    if not verify_only:
        if not out_path:
            raise ValueError("out_path is required unless verify_only=True")
        _atomic_write(out_path, bytes(buf))

    if not quiet:
        mode = "HAL_VERIFY_OK" if verify_only else "HAL_PATCH_OK"
        print(
            f"{mode} patched={counts['patched']} idempotent={counts['idempotent']} "
            f"guards={counts['guards']} in_sha256={orig_sha} out_sha256={new_sha}"
        )

    return {
        "in_sha256": orig_sha,
        "out_sha256": new_sha,
        **counts,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic instruction-verified patcher for OHOS libwifi_manager_service.z.so (Mod06)."
    )
    ap.add_argument("in_so", help="Input libwifi_manager_service.z.so (or libwifi_hal_hw_stock.z.so)")
    ap.add_argument("out_so", nargs="?", default=None, help="Output patched .so path")
    ap.add_argument(
        "--with-score-parity",
        action="store_true",
        help="Also patch optional D2/D3 5gBonusScore predicates (0x111210, 0x111340) for A/B testing",
    )
    ap.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify all target sites are already patched and all guard sites match without writing",
    )
    ap.add_argument(
        "--patch-hal-stock-mlo",
        action="store_true",
        help="Restore libwifi_hal_hw_stock.z.so @ 0x12664 to ioctl(0x89f1) passthrough (keeps 0x11724 untouched)",
    )
    ap.add_argument("--quiet", action="store_true", help="Suppress per-site logs")
    args = ap.parse_args(argv)

    if not args.verify_only and not args.out_so:
        ap.error("out_so is required unless --verify-only is specified")
    if args.patch_hal_stock_mlo and args.with_score_parity:
        ap.error("--with-score-parity applies only to libwifi_manager_service.z.so")

    try:
        if args.patch_hal_stock_mlo:
            patch_hal_stock_mlo(args.in_so, args.out_so, verify_only=args.verify_only, quiet=args.quiet)
        else:
            patch_wms(
                args.in_so,
                args.out_so,
                with_score_parity=args.with_score_parity,
                verify_only=args.verify_only,
                quiet=args.quiet,
            )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
