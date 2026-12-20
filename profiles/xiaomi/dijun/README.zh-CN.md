[English](README.md) | **简体中文**

# 板级配置：Xiaomi 15S Pro（`dijun`）

本目录仅保存 Xiaomi 15S Pro（`dijun`）的板级差异配置与硬件驱动状态总表，复用 [`../../../common/`](../../../common/) 下的全部玄戒 `XRING O1` 共享适配代码：

- **按设备树归类的硬件与驱动状态表**：[`HARDWARE.zh-CN.md`](HARDWARE.zh-CN.md)
- **官方机型档案与能力表**：[`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)
- **板级参数表**：[`board.conf`](board.conf)
- **板级存储与挂载脚本**：[`fs/`](fs/)（外置 EROFS / F2FS / ZRAM 挂载脚本）
- **板级安卓方案（安卓容器方案）属性配置**：[`android-container/`](android-container/)（`build.prop`、`default.prop`、`prop.default`）
- **双槽 Bootloader 线刷脚本套件**：[`flasher/`](flasher/)（`_a`/`_b`、`--skip-recovery`、`.sh` 与纯 ASCII CRLF `.bat`）

未来接入同为玄戒 `XRING O1` 的兄弟机型时，只需在 `profiles/<厂商>/<代号>/` 新增同级目录，无需为机型切分 Git 分支。
