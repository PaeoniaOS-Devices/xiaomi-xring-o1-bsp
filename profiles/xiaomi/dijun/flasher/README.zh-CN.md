[English](README.md) | **简体中文**

# 双槽 Bootloader 线刷脚本套件（`profiles/xiaomi/dijun/flasher/`）

- `flash_mainline_final_r3p5p1.sh`：Linux / macOS 双槽（`--slot a|b`、`--skip-recovery`）线刷脚本；
- `flash_mainline_final_r3p5p1.bat`：Windows 100% 纯 7-bit ASCII 严格 CRLF 批处理脚本（无 BOM、无 `chcp 65001`）；
- `RELEASE-MANIFEST.json`：分区刷写顺序与校验清单；
- `FLASH-GUIDE.md` / `FLASH-GUIDE.zh-CN.md`：中英双语刷机与回退手册；
- `tests/test_flasher_dualslot.py`：离线 Mock Fastboot 回归测试套件。
