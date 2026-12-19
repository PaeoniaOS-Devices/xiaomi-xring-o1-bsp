**English** | [简体中文](README.zh-CN.md)

# Dual-Slot Bootloader Flasher (`profiles/xiaomi/dijun/flasher/`)

- `flash_mainline_final_r3p5p1.sh`: Linux/macOS Bash dual-slot (`--slot a|b`, `--skip-recovery`) flasher.
- `flash_mainline_final_r3p5p1.bat`: Windows strict pure 7-bit ASCII + CRLF batch flasher (zero UTF-8 BOM, zero `chcp 65001`).
- `RELEASE-MANIFEST.json`: Partition flash order and SHA-256 verification manifest template.
- `FLASH-GUIDE.md` / `FLASH-GUIDE.zh-CN.md`: Bilingual flashing & rollback guide.
- `tests/test_flasher_dualslot.py`: Offline mock-fastboot unit test suite.
