[English](README.md) | **简体中文**

# 玄戒 `XRING O1` 恢复模式硬件适配层（`common/recovery-platform/`）

本目录承载小米玄戒 `XRING O1` 平台专属的恢复模式硬件适配层与 Stage-1 动态 A/B 启动路由，配合主组织芯片无关核心仓 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) 联合编译与验证。

## 目录内容

- `include/` -- 平台硬件抽象头文件（DRM 显示、线性马达、触控输入、USB 救援、Stage-1 路由与平台常量）。
- `recovery/` -- `1440x3200@120Hz` 原子 KMS 显示驱动（`xring_drm_display.c`）、`CS40L26A` 线性马达（`xring_haptics.c`）、触控与双击唤醒（`xring_input_haptics.c`）、非阻塞 FunctionFS USB 救援与 `Fastbootd`（`xring_usb_rescue.c`）、拓扑驱动加载器（`xring_kmod_loader.c`）、块设备管理（`xring_block_devfs.c`）、无线下电与 `DJBC` 电源切槽控制（`xring_power_slot.c`）、脱敏日志导出胶水（`xring_log_export_glue.{h,c}`）、OLED 安全关机充电适配层（`xring_charger_adapter.c`）、独立 `hdcd` 的 `LD_PRELOAD` 参数提供垫片（`rec_hdcd_param_shim.c`）以及主入口（`dijun_recovery_main.c`）。
- `stage1-init/` -- Stage-1 动态 `_a`/`_b` 智能启动路由（`xring_stage1_router.{h,c}` 与 `dijun_stage1_main.c`）。
- `tests/` -- 联合 `PaeoniaOS/recovery` 核心层的全量集成测试套件（`test_recovery_suite.c`，独立跨仓模式 680+ 项断言），覆盖 Normal、ASan+UBSan+LSan 与 TSan 三模校验。

## 联合编译与三模验证

```bash
# 将 PAEONIA_RECOVERY_DIR（兼容旧变量 UNIOHOS_RECOVERY_DIR）指向本地检出的 PaeoniaOS/recovery 目录
make PAEONIA_RECOVERY_DIR=/path/to/PaeoniaOS/recovery verify
```
