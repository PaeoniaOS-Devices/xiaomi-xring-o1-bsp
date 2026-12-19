**English** | [简体中文](FLASH-GUIDE.zh-CN.md)

# Xiaomi 15S Pro (`dijun` / XRING O1) HarmonyOS NEXT 7.0 R3.5.1 Dual-Slot Bootloader Flashing & Rollback Guide

- **Build Identifier**: `MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-ANDROID-CONTAINER-OPT1-S1S4B-FASTDEV-20261208`
- **Target Device**: Xiaomi 15S Pro (`dijun`, `25042PN24C`, officially unlocked Bootloader)
- **Required Stock Base**: Xiaomi HyperOS `OS4.0.5.0.XODCNXM`
- **Key Kit Capabilities**:
  - Full support for `_a` / `_b` dual-slot selection, `--skip-recovery`, `--super-only` incremental `super` upgrade, double-confirmed `--wipe-data`, and offline zero-write `--dry-run`.
  - Feature parity between Linux / macOS (`flash_mainline_final_r3p5p1.sh`) and Windows (`flash_mainline_final_r3p5p1.bat`, 100% pure 7-bit ASCII with strict `CRLF`, supporting both interactive menu and CLI modes).
  - Enforces the 2026-12-07 silicon physical flashing guardrail: double-sentinel pre-check -> small physical partitions first -> `super` last -> forced `fastboot reboot-bootloader` sync flush -> double-sentinel re-verification -> optional `userdata` wipe -> `set_active` -> `reboot`.

---

## 1. Active 5-Image Manifest & Exact SHA-256 Anchors

This kit uses zero-copy manifest referencing (see `RELEASE-MANIFEST.json` in the same directory). Every image is checked for exact byte length and 64-char SHA-256 before `fastboot` is touched; any 1-byte mismatch aborts immediately (Fail-Closed):

| Order | Logical Role | Target Partition | Exact Size (Bytes) | Full 64-Char SHA-256 | Origin Notes |
| :---: | :--- | :--- | ---: | :--- | :--- |
| 1 | `boot` | `boot_<slot>` | `100,663,296` | `2f1bb44a370d4e740b925f3e064d583b1f0062dc73925668c7b555ea53f26c8a` | Linux `6.18.32-4k opt4-v3.3.7` (`hdr_sz=1584`) |
| 2 | `vendor_boot` | `vendor_boot_<slot>` | `100,663,296` | `e0bbd12eb42c0c87eae5b687c7b025bae51d175c6473863c9f6393bedbcd7caa` | Kernel modules & DTB (`hdr_sz=2128`) |
| 3 | `init_boot` | `init_boot_<slot>` | `16,777,216` | `1cb6077c530149c37095506350576dee2ec282b9d75f5fd7d9be69d51c70ff81` | Stage-1 boot & isolated rescue serial |
| 4 | `recovery` | `recovery_<slot>` (optional) | `104,857,600` | `9c140e29c5f89446aee53fb156ee80fa8b4316a714113faefb70b920936e800e` | PaeoniaOS Recovery (static `f2fs-tools 1.17.0`) |
| 5 | `super` | `super` | `8,152,374,708` | `abf89a4f020a2f8d65f84ef6c17354494434fa91fbfceb5440a5ba1fb11eb2c8` | `MAINLINE-FINAL-R3.5.1` dual-slot sparse image (`2,956.20 MiB` free headroom) |

> Tip: When copying this kit to another computer or USB drive, place all 5 images in a single folder (for example `./images/`) using standard names (`boot_b.img`, `vendor_boot_b.img`, `init_boot_b.img`, `recovery_b.img`, `super.img`; slot variants such as `boot.img` / `boot_a.img` are also recognized) and run directly or pass `--images-dir <dir>`.

---

## 2. Why Small Partitions First, `super` Last, Then `reboot-bootloader` & Double-Sentinel?

1. **Preventing XRING O1 Bootloader Firmware from Dropping Small Partitions**:
   - Block-device readback on real silicon confirmed that streaming the ~7.59 GiB sparse `super` image before `vendor_boot`, `init_boot`, or `recovery` within the same Fastboot session causes the closed-source bootloader asynchronous UFS write queue to return a false `OKAY` while silently dropping the subsequent small partition writes.
   - This kit enforces flashing all small physical partitions before `super`, streaming `super` last, and then **immediately executing `fastboot reboot-bootloader`** to flush the UFS write cache to persistent storage and re-enter Fastboot.
2. **What Does Double-Sentinel Alignment Check?**:
   - Both before flashing and after `reboot-bootloader` reconnects, the script queries `fastboot getvar product` twice consecutively (both must return exactly `dijun`), and checks `unlocked == yes` plus `is-userspace == no` (confirming native Bootloader Fastboot rather than userspace fastbootd). Any mismatch aborts immediately.
   - After `super` completes, the phone briefly goes dark and re-enters Fastboot automatically; this is the flush/sync barrier. **Do not unplug USB during this step.**
3. **Dual-Slot Selection (`_a` / `_b`) & Shared Physical Sectors Warning**:
   - This `super.img` carries `Metadata slot count: 2` (`dual-ab` metadata), so you may choose `--slot b` (recommended) or `--slot a`.
   - **Warning**: `Slot 0` and `Slot 1` inside `super.img` share physical sectors by default. Until independent tail sectors are explicitly repartitioned via `lpmake`, **do not treat the inactive slot as an isolated zero-impact sandbox for arbitrary writes**.

---

## 3. Prerequisites & Offline Dry-Run Verification

1. **Hardware & Host Tools**:
   - Device Bootloader must be officially unlocked (`unlocked: yes`) on stock Xiaomi HyperOS `OS4.0.5.0.XODCNXM`.
   - Back up OEM calibration partitions and personal data before your first cross-OS flash.
   - Install Google Android `platform-tools` (`fastboot`) on `PATH`, or extract it to `./platform-tools/` beside the scripts.
   - Power off completely, hold **Volume Down + Power** to enter Bootloader Fastboot, and connect a reliable USB cable.
2. **Run a 100% Offline Read-Only `--dry-run` First (Zero Device Touch)**:
   - **Linux / macOS**:
     ```bash
     bash flash_mainline_final_r3p5p1.sh --slot b --dry-run
     ```
   - **Windows (CMD or PowerShell; add `.\` prefix in PowerShell)**:
     ```bat
     REM CMD:
     flash_mainline_final_r3p5p1.bat --slot b --dry-run

     REM PowerShell:
     .\flash_mainline_final_r3p5p1.bat --slot b --dry-run
     ```
   - Confirm `[VERIFY OK]` for all images and `[DRY-RUN PASS]`, with planned order: pre-flash double-sentinel -> small physical partitions -> `super` -> `reboot-bootloader` + second double-sentinel -> `set_active` -> `reboot`.

---

## 4. Common Flashing Scenarios & CLI Reference

### Scenario 1: Full Dual-Slot Flash (Preserves `/data`, Recommended for Initial Upgrade or Slot Switch)

- **Linux / macOS**:
  ```bash
  # Flash slot B (recommended)
  bash flash_mainline_final_r3p5p1.sh --slot b

  # Flash slot A
  bash flash_mainline_final_r3p5p1.sh --slot a
  ```
- **Windows**:
  - **Interactive**: Double-click `flash_mainline_final_r3p5p1.bat` and enter `1` (Slot B) or `2` (Slot A) in the pure 7-bit ASCII menu (English-only prompts avoid Windows `cmd.exe` `CP65001` corruption).
  - **CLI**: `flash_mainline_final_r3p5p1.bat --slot b`

### Scenario 2: Skip Flashing Recovery (`--skip-recovery`)

Keep an already installed PaeoniaOS Recovery while updating kernel, boot, and system images:
- **Linux / macOS**: `bash flash_mainline_final_r3p5p1.sh --slot b --skip-recovery`
- **Windows**: `flash_mainline_final_r3p5p1.bat --slot b --skip-recovery`

### Scenario 3: Incremental `super`-Only Upgrade (`--super-only`)

If your device already runs the R3 series with matching `boot`/`vendor_boot`/`init_boot`/`recovery` anchors and you only want to update to `R3.5.1` (preserving small physical partitions and `/data`):
- **Linux / macOS**:
  ```bash
  bash flash_mainline_final_r3p5p1.sh --super-only
  ```
- **Windows**: Pick menu option `3`, or run:
  ```bat
  flash_mainline_final_r3p5p1.bat --super-only
  ```
- Append `--slot b` (or `--slot a`) to explicitly set the active slot during an incremental update.

### Scenario 4: Explicit Data Wipe for Clean Re-Install (`--wipe-data`)

The scripts **always preserve `/data` by default**. Pass `--wipe-data` only when performing a clean reinstall (for example to initialize hardware file encryption and a fresh first-boot wizard):
- **Linux / macOS**: `bash flash_mainline_final_r3p5p1.sh --slot b --wipe-data`
- **Windows**: `flash_mainline_final_r3p5p1.bat --slot b --wipe-data`
- Interactive confirmation requires typing **`WIPE_DATA`** and then **`YES`** (non-interactive `-y`/`--yes` mode requires `--confirm-wipe-data`).
- **Post-wipe step**: The script never modifies `/metadata` or calibration partitions. Before first boot, enter **PaeoniaOS Recovery** (power off, hold Volume Up + Power), choose **Wipe Data -> Format `/data` (type `yes`)** to create a UFS-geometry-aligned uncompressed F2FS filesystem, and reboot.

### Complete CLI Option Reference (13 Options)

| Option | Linux/macOS (`.sh`) | Windows (`.bat`) | Description |
| :--- | :---: | :---: | :--- |
| `--slot a\|b` | Supported | Supported | Target slot (exact lowercase `a` or `b` only). |
| `--skip-recovery` | Supported | Supported | Skip flashing `recovery_<slot>`. |
| `--super-only` | Supported | Supported | Incremental mode: verify and flash `super` only (still runs `reboot-bootloader` + second double-sentinel). |
| `--wipe-data` | Supported | Supported | Explicitly request erasing `userdata` (double confirmation required; never touches `metadata`). |
| `--confirm-wipe-data` | Supported | Supported | Non-interactive confirmation companion for `--wipe-data --yes`. |
| `--images-dir <DIR>` | Supported | Supported | Override flat image directory (defaults to relative paths in `RELEASE-MANIFEST.json`). |
| `--manifest <FILE>` | Supported | Supported | Specify a custom `RELEASE-MANIFEST.json` path. |
| `--dry-run` | Supported | Supported | Offline SHA-256 verification and execution plan preview with zero `fastboot` writes. |
| `-y` / `--yes` | Supported | Supported | Skip standard prompts (full verification and double-sentinel remain mandatory; full mode requires explicit `--slot`). |
| `--no-reboot` | Supported | Supported | Stop in Bootloader after sync and `set_active` instead of rebooting. |
| `-s` / `--serial <ID>` | Supported | Supported | Target a specific device serial when multiple devices are connected. |
| `--no-pause` | N/A | Supported | Exit immediately on Windows without waiting for a keypress. |
| `-h` / `--help` | Supported | Supported | Show CLI usage help. |

---

## 5. Safety Prohibitions & Rollback Paths

1. **Permanent Guardrails (Hard-Coded Allowlist in Both Scripts)**:
   - Never re-lock the Bootloader;
   - Never write or erase low-level bootchain partitions, physical GPT tables, `metadata`, or OEM calibration partitions;
   - Only standard `reboot-bootloader` and `reboot` commands are used for mode transitions.
2. **Rollback Paths if Flashing Fails or the System Cannot Boot**:
   - **Path A (Image Hash Mismatch or Double-Sentinel Error)**: The script aborted before writing to the device; nothing was modified. Re-verify image integrity, USB cable, and Fastboot mode.
   - **Path B (Device Fails to Boot After Flashing)**:
     1. Hold **Volume Down + Power** for ~10 seconds to force return to Bootloader Fastboot;
     2. If you only ran `--super-only`, re-flash the last known-good `super.img` followed by `fastboot reboot-bootloader` and double-sentinel verification;
     3. If switching back to another intact slot with matching `super` metadata, run `fastboot set_active <old_slot>` and reboot;
     4. To return completely to stock Xiaomi HyperOS `OS4.0.5.0.XODCNXM`, flash stock partition images in Bootloader without any lock option (never select any `flash_all_lock` script).
   - **Path C (Diagnostics or Re-Formatting `/data` in Recovery)**: Power off and hold **Volume Up + Power** to enter PaeoniaOS Recovery, format `/data` from the touch menu, or export diagnostic logs over the `0x12d1:0x5000` rescue channel.
