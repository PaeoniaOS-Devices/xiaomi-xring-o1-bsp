#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic offline patcher for P2-2 (Developer Options USB Debugging):
  1. vendor_b:/etc/hdfconfig/hdf_default.hcb
       - usb_pnp_manager_config.gadget_state_path = "/sys/class/udc/e1ac0000.dwc3/state"
       - usb_pnp_manager_config.gadget_uevent_path = "/devices/virtual/android_usb/android"
       - usb_pnp_manager_config.usb_accessory_uevent_path = "/devices/virtual/misc/usb_accessory"
       - usbfn_config.udc_name = "e1ac0000.dwc3"
       (Preserves 100% of all non-USB nodes including audio/consumerir/media_codec.)
  2. vendor_b:/lib64/libusb_pnp_manager.z.so
       - UsbFnHandleUevent (0x125f0) + trampoline (0x13108..0x13110): replace exact
         strcmp(devpath, g_gadgetEventPath) with strncmp(devpath, g_gadgetEventPath, 36)
         so BOTH android0 (Stage-1 /config/usb_gadget/dijun) AND android1 (Stage-2
         /config/usb_gadget/g1 allocated via ida_alloc in android_configfs_uevent.c)
         match "/devices/virtual/android_usb/android" cleanly.
       - DdkDevMgrGetGadgetLinkStatusSafe (0x130d4..0x13120): relax hardcoded
         "/sys/devices/virtual/" (21B) prefix check to strict "/sys/devices/" (13B) so
         real DWC3 UDC realpath ("/sys/devices/platform/soc/e1ac0000.xr_usb/.../udc/e1ac0000.dwc3/state")
         AND virtual gadget paths both pass while non-"/sys/devices/" paths stay rejected.
       - DdkDevMgrGetGadgetLinkStatusSafe (0x13114..0x1311c + 0x13278..0x13298, v2):
         in Host/xHCI mode when xr_usb_depopulate_dwc3() removes e1ac0000.dwc3 and
         realpath(g_gadgetStatePath, buf) returns NULL with errno == ENOENT (2),
         return 0 (HDF_SUCCESS) via 0x133f4 without invoking the gadget-online
         callback (matching the existing "not attached" behavior) so DdkListenerMgrAdd
         does not fail and stall usb_service OnStart for 60s. Any non-ENOENT errno
         (e.g. EACCES/EINVAL/ELOOP) stays strictly fail-closed via the 3-word stub at
         0x13114..0x1311c -> shared 0x13294 (logs "path conversion failed", returns -1).
       - DdkDevMgrGetGadgetLinkStatusSafe (0x133c8..0x133e0): update 10-byte gadget
         state literal from Kirin uppercase "CONFIGURED" to standard Linux UDC
         lowercase "configured".
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

UDC_NAME_DIJUN = "e1ac0000.dwc3"
GADGET_STATE_PATH_DIJUN = f"/sys/class/udc/{UDC_NAME_DIJUN}/state"
GADGET_UEVENT_PATH_DIJUN = "/devices/virtual/android_usb/android"
GADGET_UEVENT_PREFIX_LEN = len(GADGET_UEVENT_PATH_DIJUN)  # 36 (0x24): matches android0, android1, ...
USB_ACCESSORY_UEVENT_PATH_DIJUN = "/devices/virtual/misc/usb_accessory"

VA_UEVENT_CMP = 0x125E0
VA_REALPATH_CALL = 0x130CC
VA_PREFIX_CHECK = 0x130D4
VA_PREFIX_CBNZ = 0x13120
VA_REALPATH_ERR = 0x13278
VA_REALPATH_ERR_JOIN = 0x1329C
VA_STATE_CONFIGURED = 0x133C8
VA_RETURN_ZERO = 0x133F4
VA_STRNCMP_PLT = 0x28C80
VA_ERRNO_PLT = 0x28D60

ORIG_UEVENT_CMP_WORDS: tuple[int, ...] = (
    0xB00000C8,  # 125e0: adrp x8, 0x2b000
    0xAA1803E0,  # 125e4: mov  x0, x24 (DEVPATH)
    0xF9418508,  # 125e8: ldr  x8, [x8, #0x308]
    0xF9400101,  # 125ec: ldr  x1, [x8] (g_gadgetEventPath)
    0x940058DC,  # 125f0: bl   0x28960 <strcmp@plt>
    0x340001C0,  # 125f4: cbz  w0, 0x1262c
)

PATCHED_UEVENT_CMP_WORDS: tuple[int, ...] = (
    0xB00000C8,  # 125e0: adrp x8, 0x2b000
    0xAA1803E0,  # 125e4: mov  x0, x24 (DEVPATH)
    0xF9418508,  # 125e8: ldr  x8, [x8, #0x308]
    0xF9400101,  # 125ec: ldr  x1, [x8] (g_gadgetEventPath)
    0x140002C6,  # 125f0: b    0x13108 (strncmp trampoline for android%d)
    0x340001C0,  # 125f4: cbz  w0, 0x1262c
)

ANCHOR_STRNCMP_PLT_WORDS: tuple[int, ...] = (
    0xF0000010,  # 28c80: adrp x16, ...
    0xF942E211,  # 28c84: ldr  x17, [x16, #0x5c0]
    0x91170210,  # 28c88: add  x16, x16, #0x5c0
    0xD61F0220,  # 28c8c: br   x17
)

ANCHOR_ERRNO_PLT_WORDS: tuple[int, ...] = (
    0xF0000010,  # 28d60: adrp x16, 0x2b000
    0xF9431A11,  # 28d64: ldr  x17, [x16, #0x630]
    0x9118C210,  # 28d68: add  x16, x16, #0x630
    0xD61F0220,  # 28d6c: br   x17
)

ANCHOR_REALPATH_CALL_WORDS: tuple[int, ...] = (
    0x9400571D,  # 130cc: bl   0x28d40 <realpath@plt>
    0xB4000D40,  # 130d0: cbz  x0, 0x13278
)

ANCHOR_REALPATH_ERR_JOIN_WORDS: tuple[int, ...] = (
    0xF9417508,  # 1329c: ldr  x8, [x8, #0x2e8]
    0xF9417929,  # 132a0: ldr  x9, [x9, #0x2f0]
)

ANCHOR_RETURN_ZERO_WORDS: tuple[int, ...] = (
    0x2A1F03E0,  # 133f4: mov  w0, wzr
    0x17FFFFB7,  # 133f8: b    0x132d4 (single function epilogue)
)

ORIG_PREFIX_WORDS: tuple[int, ...] = (
    0xA94327E8,  # 130d4: ldp  x8, x9, [sp, #0x30]
    0xD28E65EA,  # 130d8: mov  x10, #0x732f           ("/s")
    0xD28C6D2C,  # 130dc: mov  x12, #0x6369           ("ic")
    0xF2AE6F2A,  # 130e0: movk x10, #0x7379, lsl #16  ("ys")
    0xF2AE6CAC,  # 130e4: movk x12, #0x7365, lsl #16  ("es")
    0xF2CC85EA,  # 130e8: movk x10, #0x642f, lsl #32  ("/d")
    0xF843D3EB,  # 130ec: ldur x11, [sp, #0x3d]
    0xF2EECCAA,  # 130f0: movk x10, #0x7665, lsl #48  ("ev") -> x10 = "/sys/dev"
    0xF2CEC5EC,  # 130f4: movk x12, #0x762f, lsl #32  ("/v")
    0xCA0A0108,  # 130f8: eor  x8, x8, x10
    0xD28D2ECA,  # 130fc: mov  x10, #0x6976
    0xF2AE8E4A,  # 13100: movk x10, #0x7472, lsl #16
    0xF2EE4D2C,  # 13104: movk x12, #0x7269, lsl #48
    0xF2CC2EAA,  # 13108: movk x10, #0x6175, lsl #32
    0xCA0C0129,  # 1310c: eor  x9, x9, x12
    0xF2E5ED8A,  # 13110: movk x10, #0x2f6c, lsl #48
    0xAA090108,  # 13114: orr  x8, x8, x9
    0xCA0A016A,  # 13118: eor  x10, x11, x10
    0xAA0A0108,  # 1311c: orr  x8, x8, x10
    0xB5000B68,  # 13120: cbnz x8, 0x1328c
)

PATCHED_PREFIX_WORDS_V1: tuple[int, ...] = (
    0xA94327E8,  # 130d4: ldp  x8, x9, [sp, #0x30]
    0xD28E65EA,  # 130d8: mov  x10, #0x732f           ("/s")
    0xD28C6D2C,  # 130dc: mov  x12, #0x6369           ("ic")
    0xF2AE6F2A,  # 130e0: movk x10, #0x7379, lsl #16  ("ys")
    0xF2AE6CAC,  # 130e4: movk x12, #0x7365, lsl #16  ("es")
    0xF2CC85EA,  # 130e8: movk x10, #0x642f, lsl #32  ("/d")
    0xF2C005EC,  # 130ec: movk x12, #0x002f, lsl #32  ("/\0") -> x12 = "ices/\0\0\0"
    0xF2EECCAA,  # 130f0: movk x10, #0x7665, lsl #48  ("ev")  -> x10 = "/sys/dev"
    0xD3409D29,  # 130f4: ubfx x9, x9, #0, #40        (mask bytes [8..12])
    0xCA0A0108,  # 130f8: eor  x8, x8, x10            (bytes[0..7] ^ "/sys/dev")
    0xCA0C0129,  # 130fc: eor  x9, x9, x12            (bytes[8..12] ^ "ices/")
    0xAA090108,  # 13100: orr  x8, x8, x9             (0 iff exact 13B "/sys/devices/" prefix)
    0x14000007,  # 13104: b    0x13120                (skip UsbFnHandleUevent strncmp stub)
    0x52800482,  # 13108: mov  w2, #0x24              (36 == len("/devices/virtual/android_usb/android"))
    0x940056DD,  # 1310c: bl   0x28c80 <strncmp@plt>  (prefix-match android0, android1, ...)
    0x17FFFD39,  # 13110: b    0x125f4                (return to cbz w0, 0x1262c in UsbFnHandleUevent)
    0xD503201F,  # 13114: nop
    0xD503201F,  # 13118: nop
    0xD503201F,  # 1311c: nop
    0xB5000B68,  # 13120: cbnz x8, 0x1328c
)

PATCHED_PREFIX_WORDS: tuple[int, ...] = (
    0xA94327E8,  # 130d4: ldp  x8, x9, [sp, #0x30]
    0xD28E65EA,  # 130d8: mov  x10, #0x732f           ("/s")
    0xD28C6D2C,  # 130dc: mov  x12, #0x6369           ("ic")
    0xF2AE6F2A,  # 130e0: movk x10, #0x7379, lsl #16  ("ys")
    0xF2AE6CAC,  # 130e4: movk x12, #0x7365, lsl #16  ("es")
    0xF2CC85EA,  # 130e8: movk x10, #0x642f, lsl #32  ("/d")
    0xF2C005EC,  # 130ec: movk x12, #0x002f, lsl #32  ("/\0") -> x12 = "ices/\0\0\0"
    0xF2EECCAA,  # 130f0: movk x10, #0x7665, lsl #48  ("ev")  -> x10 = "/sys/dev"
    0xD3409D29,  # 130f4: ubfx x9, x9, #0, #40        (mask bytes [8..12])
    0xCA0A0108,  # 130f8: eor  x8, x8, x10            (bytes[0..7] ^ "/sys/dev")
    0xCA0C0129,  # 130fc: eor  x9, x9, x12            (bytes[8..12] ^ "ices/")
    0xAA090108,  # 13100: orr  x8, x8, x9             (0 iff exact 13B "/sys/devices/" prefix)
    0x14000007,  # 13104: b    0x13120                (skip UsbFnHandleUevent & realpath-err stubs)
    0x52800482,  # 13108: mov  w2, #0x24              (36 == len("/devices/virtual/android_usb/android"))
    0x940056DD,  # 1310c: bl   0x28c80 <strncmp@plt>  (prefix-match android0, android1, ...)
    0x17FFFD39,  # 13110: b    0x125f4                (return to cbz w0, 0x1262c in UsbFnHandleUevent)
    0xD0FFFF66,  # 13114: adrp x6, 0x1000             (v2 non-ENOENT stub: "%{public}s: path conversion failed")
    0x9114E8C6,  # 13118: add  x6, x6, #0x53a
    0x1400005E,  # 1311c: b    0x13294                (join shared adrp x8/x9, 0x2b000 -> HiLog -> return -1)
    0xB5000B68,  # 13120: cbnz x8, 0x1328c
)

ORIG_REALPATH_ERR_WORDS: tuple[int, ...] = (
    0x900000C8,  # 13278: adrp x8, 0x2b000
    0x900000C9,  # 1327c: adrp x9, 0x2b000
    0xD0FFFF66,  # 13280: adrp x6, 0x1000
    0x9114E8C6,  # 13284: add  x6, x6, #0x53a         ("%{public}s: path conversion failed")
    0x14000005,  # 13288: b    0x1329c
    0x900000C8,  # 1328c: adrp x8, 0x2b000
    0x900000C9,  # 13290: adrp x9, 0x2b000
    0xB0FFFF66,  # 13294: adrp x6, 0x0
    0x911030C6,  # 13298: add  x6, x6, #0x40c         ("%{public}s: The file path is incorrect")
)

PATCHED_REALPATH_ERR_WORDS: tuple[int, ...] = (
    0x940056BA,  # 13278: bl   0x28d60 <__errno_location@plt>
    0xB9400008,  # 1327c: ldr  w8, [x0]
    0x7100091F,  # 13280: cmp  w8, #0x2               (ENOENT == 2 on Linux/OHOS AArch64)
    0x54000B80,  # 13284: b.eq 0x133f4                (absent UDC in Host/xHCI mode -> return 0)
    0x17FFFFA3,  # 13288: b    0x13114                (non-ENOENT -> log "path conversion failed", return -1)
    0xB0FFFF66,  # 1328c: adrp x6, 0x0                (0x13120 cbnz target, unchanged VA)
    0x911030C6,  # 13290: add  x6, x6, #0x40c         ("%{public}s: The file path is incorrect")
    0x900000C8,  # 13294: adrp x8, 0x2b000            (shared page base for HiLog dict)
    0x900000C9,  # 13298: adrp x9, 0x2b000
)

ORIG_CONFIGURED_WORDS: tuple[int, ...] = (
    0xD289E86A,  # 133c8: mov  x10, #0x4f43           ("CO")
    0xF9400FE8,  # 133cc: ldr  x8, [sp, #0x18]
    0x794043E9,  # 133d0: ldrh w9, [sp, #0x20]
    0xF2A8C9CA,  # 133d4: movk x10, #0x464e, lsl #16  ("NF")
    0xF2C8E92A,  # 133d8: movk x10, #0x4749, lsl #32  ("IG")
    0x528888AB,  # 133dc: mov  w11, #0x4445           ("ED")
    0xF2EA4AAA,  # 133e0: movk x10, #0x5255, lsl #48  ("UR")
    0xCA0A0108,  # 133e4: eor  x8, x8, x10
    0xCA0B0129,  # 133e8: eor  x9, x9, x11
    0xAA090108,  # 133ec: orr  x8, x8, x9
    0xB4FFEEC8,  # 133f0: cbz  x8, 0x131c8
)

PATCHED_CONFIGURED_WORDS: tuple[int, ...] = (
    0xD28DEC6A,  # 133c8: mov  x10, #0x6f63           ("co")
    0xF9400FE8,  # 133cc: ldr  x8, [sp, #0x18]
    0x794043E9,  # 133d0: ldrh w9, [sp, #0x20]
    0xF2ACCDCA,  # 133d4: movk x10, #0x666e, lsl #16  ("nf")
    0xF2CCED2A,  # 133d8: movk x10, #0x6769, lsl #32  ("ig")
    0x528C8CAB,  # 133dc: mov  w11, #0x6465           ("ed")
    0xF2EE4EAA,  # 133e0: movk x10, #0x7275, lsl #48  ("ur")
    0xCA0A0108,  # 133e4: eor  x8, x8, x10
    0xCA0B0129,  # 133e8: eor  x9, x9, x11
    0xAA090108,  # 133ec: orr  x8, x8, x9
    0xB4FFEEC8,  # 133f0: cbz  x8, 0x131c8
)

# NEW-K 2C-2: vendor_b:/lib64/passthrough/indirect/libusb_ddk_device.z.so
# UsbFnAdapterOpenFn (0x9d64..0x9e28) opens Huawei's out-of-tree "/dev/usbfn" 30x with
# 100ms usleep (3,004ms block per USB toggle on Linux 6.18.67 where /dev/usbfn returns ENOENT).
# Patch 0x9d94..0x9dd4 in-place (zero trampolines, zero size change):
#   - open() >= 0 -> fdsan tag + return fd (unchanged)
#   - open() < 0 && errno == ENOENT (2) -> immediate jump to HiLog + return -1 (<0.1ms)
#   - open() < 0 && errno != ENOENT -> preserve bounded 30x retry with 50ms usleep
DDK_VA_OPENFN_HEAD = 0x9D78
DDK_VA_OPENFN_BODY = 0x9D94
DDK_VA_OPENFN_TAIL = 0x9DD8
DDK_VA_OPEN_PLT = 0x14DD0
DDK_VA_USLEEP_PLT = 0x14E00
DDK_VA_ERRNO_PLT = 0x14E50
DDK_VA_HILOG_PLT = 0x14D20

DDK_ANCHOR_OPEN_PLT_WORDS: tuple[int, ...] = (
    0xD0000010,  # 14dd0: adrp x16, 0x16000
    0xF9425211,  # 14dd4: ldr  x17, [x16, #0x4a0]
    0x91128210,  # 14dd8: add  x16, x16, #0x4a0
    0xD61F0220,  # 14ddc: br   x17
)

DDK_ANCHOR_USLEEP_PLT_WORDS: tuple[int, ...] = (
    0xD0000010,  # 14e00: adrp x16, 0x16000
    0xF9425E11,  # 14e04: ldr  x17, [x16, #0x4b8]
    0x9112E210,  # 14e08: add  x16, x16, #0x4b8
    0xD61F0220,  # 14e0c: br   x17
)

DDK_ANCHOR_ERRNO_PLT_WORDS: tuple[int, ...] = (
    0xD0000010,  # 14e50: adrp x16, 0x16000
    0xF9427211,  # 14e54: ldr  x17, [x16, #0x4e0]
    0x91138210,  # 14e58: add  x16, x16, #0x4e0
    0xD61F0220,  # 14e5c: br   x17
)

DDK_ANCHOR_HILOG_PLT_WORDS: tuple[int, ...] = (
    0xD0000010,  # 14d20: adrp x16, 0x16000
    0xF9422611,  # 14d24: ldr  x17, [x16, #0x448]
    0x91112210,  # 14d28: add  x16, x16, #0x448
    0xD61F0220,  # 14d2c: br   x17
)

DDK_ANCHOR_OPENFN_HEAD_WORDS: tuple[int, ...] = (
    0x528003D5,  # 9d78: mov  w21, #0x1e (30)
    0xD0FFFFD4,  # 9d7c: adrp x20, 0x3000
    0x91372E94,  # 9d80: add  x20, x20, #0xdcb ("/dev/usbfn")
    0xAA1403E0,  # 9d84: mov  x0, x20
    0x52800041,  # 9d88: mov  w1, #0x2 (O_RDWR)
    0x94002C11,  # 9d8c: bl   0x14dd0 <open@plt>
    0x2A0003F3,  # 9d90: mov  w19, w0
)

DDK_ANCHOR_OPENFN_TAIL_WORDS: tuple[int, ...] = (
    0x52800060,  # 9dd8: mov  w0, #0x3
    0x528000C1,  # 9ddc: mov  w1, #0x6
    0x72A1A002,  # 9de0: movk w2, #0xd00, lsl #16
    0xB9401104,  # 9de4: ldr  w4, [x8, #0x10]
    0x4B0900C5,  # 9de8: sub  w5, w6, w9
    0x94002BCD,  # 9dec: bl   0x14d20 <HiLogPrintDictNew@plt>
    0x14000009,  # 9df0: b    0x9e14
)

DDK_ORIG_OPENFN_BODY_WORDS: tuple[int, ...] = (
    0x7100041F,  # 9d94: cmp  w0, #0x1
    0x540002EA,  # 9d98: b.ge 0x9df4
    0x5290D400,  # 9d9c: mov  w0, #0x86a0
    0x72A00020,  # 9da0: movk w0, #0x1, lsl #16 (100000 us)
    0x94002C17,  # 9da4: bl   0x14e00 <usleep@plt>
    0x710006B5,  # 9da8: subs w21, w21, #0x1
    0x54FFFEC1,  # 9dac: b.ne 0x9d84
    0x36F80333,  # 9db0: tbz  w19, #0x1f, 0x9e14
    0xB0000068,  # 9db4: adrp x8, 0x16000
    0xB0000069,  # 9db8: adrp x9, 0x16000
    0x90FFFFC6,  # 9dbc: adrp x6, 0x1000
    0x911954C6,  # 9dc0: add  x6, x6, #0x655 ("func not alloc")
    0x5284A302,  # 9dc4: mov  w2, #0x2518
    0xD503201F,  # 9dc8: nop
    0x70FD0A23,  # 9dcc: adr  x3, 0x3f13 ("adapter_if")
    0xF941FD08,  # 9dd0: ldr  x8, [x8, #0x3f8]
    0xF9420129,  # 9dd4: ldr  x9, [x9, #0x400]
)

DDK_PATCHED_OPENFN_BODY_WORDS: tuple[int, ...] = (
    0x7100001F,  # 9d94: cmp  w0, #0x0  (fd >= 0 success -> 0x9df4)
    0x540002EA,  # 9d98: b.ge 0x9df4
    0x94002C2D,  # 9d9c: bl   0x14e50 <__errno_location@plt>
    0xB9400008,  # 9da0: ldr  w8, [x0]
    0x7100091F,  # 9da4: cmp  w8, #0x2  (ENOENT == 2 on Linux/OHOS AArch64)
    0x540000A0,  # 9da8: b.eq 0x9dbc    (fast-fail on absent /dev/usbfn in <0.1ms)
    0x52986A00,  # 9dac: mov  w0, #0xc350 (50000 us for non-ENOENT transient retry)
    0x94002C14,  # 9db0: bl   0x14e00 <usleep@plt>
    0x710006B5,  # 9db4: subs w21, w21, #0x1
    0x54FFFE61,  # 9db8: b.ne 0x9d84
    0xB0000068,  # 9dbc: adrp x8, 0x16000
    0x90FFFFC6,  # 9dc0: adrp x6, 0x1000
    0x911954C6,  # 9dc4: add  x6, x6, #0x655 ("func not alloc")
    0x5284A302,  # 9dc8: mov  w2, #0x2518
    0x70FD0A23,  # 9dcc: adr  x3, 0x3f13 ("adapter_if", unchanged PC)
    0xF9420109,  # 9dd0: ldr  x9, [x8, #0x400]
    0xF941FD08,  # 9dd4: ldr  x8, [x8, #0x3f8]
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_hcb_codec():
    hcb_py = Path(__file__).resolve().parents[2] / "vpu-bridge/tools/patch_hdf_default_hcb.py"
    spec = importlib.util.spec_from_file_location("dijun_hcb_codec", hcb_py)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load HCB codec from {hcb_py}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _elf64_text_va_to_off_delta(data: bytes) -> int:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Expected ELF64 little-endian binary")
    if struct.unpack_from("<H", data, 18)[0] != 183:
        raise ValueError("Expected AArch64 ELF binary")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ValueError("Invalid ELF64 section header table")
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise ValueError("Truncated ELF64 section header table")
    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_sz = struct.unpack_from("<QQ", data, shstr_hdr + 24)
    if shstr_off + shstr_sz > len(data):
        raise ValueError("Truncated ELF64 .shstrtab section")
    shstr = data[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        hdr = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", data, hdr)[0]
        if sh_name >= len(shstr) or 0 not in shstr[sh_name:]:
            raise ValueError("Unterminated ELF64 section name")
        name = shstr[sh_name : shstr.index(0, sh_name)].decode("utf-8", errors="replace")
        if name == ".text":
            sh_addr, sh_offset = struct.unpack_from("<QQ", data, hdr + 16)
            return sh_addr - sh_offset
    raise ValueError("Missing .text section")


def _read_words_checked(data: bytes, va: int, delta: int, count: int, label: str) -> tuple[int, ...]:
    off = va - delta
    end = off + count * 4
    if off < 0 or end > len(data):
        raise ValueError(f"libusb_pnp_manager.z.so truncated before {label} at VA 0x{va:x} (off 0x{off:x})")
    return struct.unpack_from(f"<{count}I", data, off)


def patch_libusb_pnp_manager_bytes(data: bytes) -> tuple[bytes, dict[str, Any]]:
    delta = _elf64_text_va_to_off_delta(data)
    off_uev = VA_UEVENT_CMP - delta
    off_pref = VA_PREFIX_CHECK - delta
    off_rperr = VA_REALPATH_ERR - delta
    off_cfg = VA_STATE_CONFIGURED - delta

    for va, expected, label in (
        (VA_STRNCMP_PLT, ANCHOR_STRNCMP_PLT_WORDS, "strncmp@plt"),
        (VA_ERRNO_PLT, ANCHOR_ERRNO_PLT_WORDS, "__errno_location@plt"),
        (VA_REALPATH_CALL, ANCHOR_REALPATH_CALL_WORDS, "realpath@plt call"),
        (VA_REALPATH_ERR_JOIN, ANCHOR_REALPATH_ERR_JOIN_WORDS, "realpath error join"),
        (VA_RETURN_ZERO, ANCHOR_RETURN_ZERO_WORDS, "return-zero epilogue jump"),
    ):
        got = _read_words_checked(data, va, delta, len(expected), label)
        if got != expected:
            raise ValueError(f"libusb_pnp_manager.z.so {label} anchor mismatch at 0x{va:x}")

    got_uev = _read_words_checked(data, VA_UEVENT_CMP, delta, len(ORIG_UEVENT_CMP_WORDS), "uevent cmp")
    got_pref = _read_words_checked(data, VA_PREFIX_CHECK, delta, len(ORIG_PREFIX_WORDS), "prefix check")
    got_rperr = _read_words_checked(data, VA_REALPATH_ERR, delta, len(ORIG_REALPATH_ERR_WORDS), "realpath err")
    got_cfg = _read_words_checked(data, VA_STATE_CONFIGURED, delta, len(ORIG_CONFIGURED_WORDS), "configured literal")

    if (
        got_uev == PATCHED_UEVENT_CMP_WORDS
        and got_pref == PATCHED_PREFIX_WORDS
        and got_rperr == PATCHED_REALPATH_ERR_WORDS
        and got_cfg == PATCHED_CONFIGURED_WORDS
    ):
        status = "already_patched"
        prev_rev = "v2"
        out = bytes(data)
    elif (
        got_uev == PATCHED_UEVENT_CMP_WORDS
        and got_pref == PATCHED_PREFIX_WORDS_V1
        and got_rperr == ORIG_REALPATH_ERR_WORDS
        and got_cfg == PATCHED_CONFIGURED_WORDS
    ):
        buf = bytearray(data)
        struct.pack_into(f"<{len(PATCHED_PREFIX_WORDS)}I", buf, off_pref, *PATCHED_PREFIX_WORDS)
        struct.pack_into(f"<{len(PATCHED_REALPATH_ERR_WORDS)}I", buf, off_rperr, *PATCHED_REALPATH_ERR_WORDS)
        out = bytes(buf)
        status = "patched"
        prev_rev = "v1"
    elif (
        got_uev == ORIG_UEVENT_CMP_WORDS
        and got_pref == ORIG_PREFIX_WORDS
        and got_rperr == ORIG_REALPATH_ERR_WORDS
        and got_cfg == ORIG_CONFIGURED_WORDS
    ):
        buf = bytearray(data)
        struct.pack_into(f"<{len(PATCHED_UEVENT_CMP_WORDS)}I", buf, off_uev, *PATCHED_UEVENT_CMP_WORDS)
        struct.pack_into(f"<{len(PATCHED_PREFIX_WORDS)}I", buf, off_pref, *PATCHED_PREFIX_WORDS)
        struct.pack_into(f"<{len(PATCHED_REALPATH_ERR_WORDS)}I", buf, off_rperr, *PATCHED_REALPATH_ERR_WORDS)
        struct.pack_into(f"<{len(PATCHED_CONFIGURED_WORDS)}I", buf, off_cfg, *PATCHED_CONFIGURED_WORDS)
        out = bytes(buf)
        status = "patched"
        prev_rev = "v0"
    else:
        raise ValueError(
            f"libusb_pnp_manager.z.so instruction anchor mismatch: "
            f"uev[4]={hex(got_uev[4])} pref[0..3]={[hex(w) for w in got_pref[:4]]} "
            f"pref[16..18]={[hex(w) for w in got_pref[16:19]]} "
            f"rperr[0..4]={[hex(w) for w in got_rperr[:5]]} "
            f"cfg[0..3]={[hex(w) for w in got_cfg[:4]]}"
        )

    assert struct.unpack_from(f"<{len(PATCHED_UEVENT_CMP_WORDS)}I", out, off_uev) == PATCHED_UEVENT_CMP_WORDS
    assert struct.unpack_from(f"<{len(PATCHED_PREFIX_WORDS)}I", out, off_pref) == PATCHED_PREFIX_WORDS
    assert struct.unpack_from(f"<{len(PATCHED_REALPATH_ERR_WORDS)}I", out, off_rperr) == PATCHED_REALPATH_ERR_WORDS
    assert struct.unpack_from(f"<{len(PATCHED_CONFIGURED_WORDS)}I", out, off_cfg) == PATCHED_CONFIGURED_WORDS
    return out, {
        "status": status,
        "patch_revision": "v2",
        "previous_revision": prev_rev,
        "text_va_minus_off": delta,
        "input_sha256": sha256_bytes(data),
        "output_sha256": sha256_bytes(out),
        "bytes": len(out),
        "va_uevent_cmp": hex(VA_UEVENT_CMP),
        "va_prefix_check": hex(VA_PREFIX_CHECK),
        "va_realpath_err": hex(VA_REALPATH_ERR),
        "va_state_configured": hex(VA_STATE_CONFIGURED),
        "uevent_prefix_contract": GADGET_UEVENT_PATH_DIJUN,
        "uevent_prefix_len": GADGET_UEVENT_PREFIX_LEN,
        "prefix_contract": "/sys/devices/",
        "realpath_enoent_contract": "errno == ENOENT (2) -> return 0; other errno -> log + return -1",
        "state_literal": "configured",
    }


def patch_libusb_ddk_device_bytes(data: bytes) -> tuple[bytes, dict[str, Any]]:
    delta = _elf64_text_va_to_off_delta(data)
    off_body = DDK_VA_OPENFN_BODY - delta

    for va, expected, label in (
        (DDK_VA_OPEN_PLT, DDK_ANCHOR_OPEN_PLT_WORDS, "open@plt"),
        (DDK_VA_USLEEP_PLT, DDK_ANCHOR_USLEEP_PLT_WORDS, "usleep@plt"),
        (DDK_VA_ERRNO_PLT, DDK_ANCHOR_ERRNO_PLT_WORDS, "__errno_location@plt"),
        (DDK_VA_HILOG_PLT, DDK_ANCHOR_HILOG_PLT_WORDS, "HiLogPrintDictNew@plt"),
        (DDK_VA_OPENFN_HEAD, DDK_ANCHOR_OPENFN_HEAD_WORDS, "UsbFnAdapterOpenFn head"),
        (DDK_VA_OPENFN_TAIL, DDK_ANCHOR_OPENFN_TAIL_WORDS, "UsbFnAdapterOpenFn tail"),
    ):
        got = _read_words_checked(data, va, delta, len(expected), f"libusb_ddk_device {label}")
        if got != expected:
            raise ValueError(f"libusb_ddk_device.z.so {label} anchor mismatch at 0x{va:x}")

    got_body = _read_words_checked(
        data, DDK_VA_OPENFN_BODY, delta, len(DDK_ORIG_OPENFN_BODY_WORDS), "UsbFnAdapterOpenFn body"
    )
    if got_body == DDK_PATCHED_OPENFN_BODY_WORDS:
        status = "already_patched"
        out = bytes(data)
    elif got_body == DDK_ORIG_OPENFN_BODY_WORDS:
        buf = bytearray(data)
        struct.pack_into(
            f"<{len(DDK_PATCHED_OPENFN_BODY_WORDS)}I",
            buf,
            off_body,
            *DDK_PATCHED_OPENFN_BODY_WORDS,
        )
        out = bytes(buf)
        status = "patched"
    else:
        raise ValueError(
            f"libusb_ddk_device.z.so UsbFnAdapterOpenFn body mismatch at 0x{DDK_VA_OPENFN_BODY:x}: "
            f"{[hex(w) for w in got_body[:6]]}"
        )

    assert struct.unpack_from(f"<{len(DDK_PATCHED_OPENFN_BODY_WORDS)}I", out, off_body) == DDK_PATCHED_OPENFN_BODY_WORDS
    return out, {
        "status": status,
        "patch_revision": "v1",
        "text_va_minus_off": delta,
        "input_sha256": sha256_bytes(data),
        "output_sha256": sha256_bytes(out),
        "bytes": len(out),
        "va_openfn_body": hex(DDK_VA_OPENFN_BODY),
        "contract": "open('/dev/usbfn') ENOENT -> fast-fail <0.1ms; non-ENOENT -> bounded 30x50ms retry",
    }


def _find_child_node_opt(parent: dict[str, Any], name: str) -> dict[str, Any] | None:
    for it in parent["items"]:
        if it[0] == "node" and it[1]["name"] == name:
            return it[1]
    return None


def _patch_usbfn_ssp_desc_list(usbfn: dict[str, Any]) -> dict[str, list[str]]:
    changes: dict[str, list[str]] = {}
    usb_cfgs = _find_child_node_opt(usbfn, "UsbConfigs")
    if usb_cfgs is None:
        return changes
    cfg_list = _get_attr(usb_cfgs, "configList")
    if cfg_list is not None and cfg_list[0] == "arr":
        cfg_names = [e[1] for e in cfg_list[1] if e[0] == "str"]
    else:
        cfg_names = [it[1]["name"] for it in usb_cfgs["items"] if it[0] == "node"]
    for cfg_name in cfg_names:
        cfg_node = _find_child_node_opt(usb_cfgs, cfg_name)
        if cfg_node is None:
            continue
        fn_list = _get_attr(cfg_node, "functionList")
        if fn_list is not None and fn_list[0] == "arr":
            fn_names = [e[1] for e in fn_list[1] if e[0] == "str"]
        else:
            fn_names = [it[1]["name"] for it in cfg_node["items"] if it[0] == "node"]
        for fn_name in fn_names:
            fn_node = _find_child_node_opt(cfg_node, fn_name)
            if fn_node is None or _get_attr(fn_node, "sspDescList") is not None:
                continue
            ss_attr = _get_attr(fn_node, "ssDescList")
            if ss_attr is None or ss_attr[0] != "arr" or not ss_attr[1]:
                continue
            elems = list(ss_attr[1])
            for e in elems:
                if e[0] != "str" or _find_child_node_opt(fn_node, e[1]) is None:
                    raise ValueError(f"Invalid ssDescList ref {e!r} under {cfg_name}/{fn_name}")
            fn_node["items"].append(("attr", "sspDescList", ("arr", elems)))
            changes[f"{cfg_name}/{fn_name}"] = [e[1] for e in elems]
    return changes


def _find_child_node(parent: dict[str, Any], name: str) -> dict[str, Any]:
    for it in parent["items"]:
        if it[0] == "node" and it[1]["name"] == name:
            return it[1]
    raise KeyError(f"HCB node '{name}' not found under '{parent['name']}'")


def _set_or_append_str_attr(node: dict[str, Any], attr_name: str, value: str) -> str | None:
    items = node["items"]
    for idx, it in enumerate(items):
        if it[0] == "attr" and it[1] == attr_name:
            old_val = it[2][1] if isinstance(it[2], tuple) else None
            items[idx] = ("attr", attr_name, ("str", value))
            return old_val
    items.append(("attr", attr_name, ("str", value)))
    return None


def _get_attr(node: dict[str, Any], attr_name: str) -> Any:
    for it in node["items"]:
        if it[0] == "attr" and it[1] == attr_name:
            return it[2]
    return None


def patch_hdf_default_hcb_usb_bytes(data: bytes, *, fix_ssp_desc: bool = True) -> tuple[bytes, dict[str, Any]]:
    codec = _load_hcb_codec()
    header, root = codec.parse_hcb(data)
    if codec._has_refs(root):
        raise ValueError("HCB contains OP_REF offsets which cannot be shifted safely")

    # Guard against stock donor HCB regression (R3.1-F1 invariant)
    if sha256_bytes(data) == codec.FORBIDDEN_STOCK_DONOR_HCB_SHA256:
        raise ValueError("Refusing to patch forbidden stock donor HCB (missing dijun audio/IR preloads)")

    pnp = _find_child_node(root, "usb_pnp_manager_config")
    usbfn = _find_child_node(root, "usbfn_config")

    prev = {
        "gadget_state_path": _set_or_append_str_attr(pnp, "gadget_state_path", GADGET_STATE_PATH_DIJUN),
        "gadget_uevent_path": _set_or_append_str_attr(pnp, "gadget_uevent_path", GADGET_UEVENT_PATH_DIJUN),
        "usb_accessory_uevent_path": _set_or_append_str_attr(
            pnp, "usb_accessory_uevent_path", USB_ACCESSORY_UEVENT_PATH_DIJUN
        ),
        "udc_name": _set_or_append_str_attr(usbfn, "udc_name", UDC_NAME_DIJUN),
    }
    ssp_desc_changes = _patch_usbfn_ssp_desc_list(usbfn) if fix_ssp_desc else {}

    out = codec.encode_hcb(header, root)

    # Round-trip decode verification + non-USB node preservation check
    _, root2 = codec.parse_hcb(out)
    pnp2 = _find_child_node(root2, "usb_pnp_manager_config")
    usbfn2 = _find_child_node(root2, "usbfn_config")
    assert _get_attr(pnp2, "gadget_state_path") == ("str", GADGET_STATE_PATH_DIJUN)
    assert _get_attr(pnp2, "gadget_uevent_path") == ("str", GADGET_UEVENT_PATH_DIJUN)
    assert _get_attr(pnp2, "usb_accessory_uevent_path") == ("str", USB_ACCESSORY_UEVENT_PATH_DIJUN)
    assert _get_attr(usbfn2, "udc_name") == ("str", UDC_NAME_DIJUN)
    if ssp_desc_changes:
        cfgs2 = _find_child_node(usbfn2, "UsbConfigs")
        for key, expected_list in ssp_desc_changes.items():
            cfg_name, fn_name = key.split("/", 1)
            fn2 = _find_child_node(_find_child_node(cfgs2, cfg_name), fn_name)
            assert _get_attr(fn2, "sspDescList") == ("arr", [("str", x) for x in expected_list])

    # Verify required dijun preloads (audio_device=2, audio_pnp_device=2, consumerir=0) stayed intact
    for path_tuple, expect_preload in codec.REQUIRED_DIJUN_DEVICE_PRELOADS:
        cur = root2
        for seg in path_tuple:
            cur = _find_child_node(cur, seg)
        got = _get_attr(cur, "preload")
        if got is None or got[1] != expect_preload:
            raise AssertionError(f"Preload regression at {'.'.join(path_tuple)}: got {got}, expected {expect_preload}")

    # Verify all non-USB top-level nodes stayed byte-for-byte identical
    orig_top = {it[1]["name"]: it[1]["raw_slice"] for it in root["items"] if it[0] == "node"}
    new_top = {it[1]["name"]: it[1]["raw_slice"] for it in root2["items"] if it[0] == "node"}
    assert set(orig_top.keys()) == set(new_top.keys())
    for k in orig_top:
        if k not in ("usb_pnp_manager_config", "usbfn_config"):
            assert orig_top[k] == new_top[k], f"Unexpected mutation in unrelated HCB node '{k}'"

    return out, {
        "input_sha256": sha256_bytes(data),
        "output_sha256": sha256_bytes(out),
        "input_bytes": len(data),
        "output_bytes": len(out),
        "previous": prev,
        "patched": {
            "gadget_state_path": GADGET_STATE_PATH_DIJUN,
            "gadget_uevent_path": GADGET_UEVENT_PATH_DIJUN,
            "usb_accessory_uevent_path": USB_ACCESSORY_UEVENT_PATH_DIJUN,
            "udc_name": UDC_NAME_DIJUN,
        },
        "ssp_desc_changes": ssp_desc_changes,
        "unrelated_nodes_preserved": len(orig_top) - 2,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch hdf_default.hcb and libusb_pnp_manager.z.so for dijun USB host.")
    ap.add_argument("--hcb-in", required=True, type=Path)
    ap.add_argument("--hcb-out", required=True, type=Path)
    ap.add_argument("--pnp-in", required=True, type=Path)
    ap.add_argument("--pnp-out", required=True, type=Path)
    ap.add_argument("--ddk-in", type=Path, default=None)
    ap.add_argument("--ddk-out", type=Path, default=None)
    ap.add_argument("--no-fix-ssp-desc", action="store_true")
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    if (args.ddk_in is None) != (args.ddk_out is None):
        ap.error("--ddk-in and --ddk-out must be provided together")

    hcb_out, hcb_meta = patch_hdf_default_hcb_usb_bytes(
        args.hcb_in.read_bytes(), fix_ssp_desc=not args.no_fix_ssp_desc
    )
    args.hcb_out.parent.mkdir(parents=True, exist_ok=True)
    args.hcb_out.write_bytes(hcb_out)
    args.hcb_out.chmod(0o644)

    pnp_out, pnp_meta = patch_libusb_pnp_manager_bytes(args.pnp_in.read_bytes())
    args.pnp_out.parent.mkdir(parents=True, exist_ok=True)
    args.pnp_out.write_bytes(pnp_out)
    args.pnp_out.chmod(0o644)

    rep: dict[str, Any] = {"hdf_default_hcb": hcb_meta, "libusb_pnp_manager": pnp_meta}
    if args.ddk_in is not None and args.ddk_out is not None:
        ddk_out, ddk_meta = patch_libusb_ddk_device_bytes(args.ddk_in.read_bytes())
        args.ddk_out.parent.mkdir(parents=True, exist_ok=True)
        args.ddk_out.write_bytes(ddk_out)
        args.ddk_out.chmod(0o644)
        rep["libusb_ddk_device"] = ddk_meta

    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
