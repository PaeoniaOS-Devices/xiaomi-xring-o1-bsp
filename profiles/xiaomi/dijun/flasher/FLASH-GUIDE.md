**English** | [简体中文](FLASH-GUIDE.zh-CN.md)

# Dual-Slot Bootloader Flashing Guide (`dijun` / Xiaomi 15S Pro)

Cross-platform Bootloader flashing kit (`flash_mainline_final_r3p5p1.sh` for Linux/macOS and strict pure 7-bit ASCII CRLF `flash_mainline_final_r3p5p1.bat` for Windows) supporting `--slot a|b`, `--skip-recovery`, `--super-only`, `--wipe-data`, `--images-dir`, and `--dry-run`.

## Critical Flashing Order (`XRING O1` Bootloader Rule)

1. Always flash small physical partitions (`boot`, `init_boot`, `vendor_boot`, optional `recovery`) **before** `super`.
2. Always run `fastboot reboot-bootloader` plus double-sentinel `getvar product == dijun` synchronization after flashing `super`.
3. Full Chinese step-by-step instructions and rollback steps are provided in [`FLASH-GUIDE.zh-CN.md`](FLASH-GUIDE.zh-CN.md).
