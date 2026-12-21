[English](README.md) | **简体中文**

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

[![CI 状态](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)

**面向 OpenHarmony / HarmonyOS 移植的小米玄戒 `XRING O1` 芯片平台硬件适配层（BSP）仓库**

> **官方文档专题**：[Xiaomi 15S Pro（`dijun` / 玄戒 O1）移植指南：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 目录架构

### `common/`：玄戒 `XRING O1` 跨机型共享硬件适配模块（12 大子系统）

| 模块目录 | 核心职责 |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55 符号自研 DPU 送显与图形缓冲 VDI（`RCH_V_0..3`、AFBC `0x31`、`3200 nits` HDR、LTPO `1-120Hz`、Smart AOD `1Hz`、`DP-1 4K60` [`6.18.67-4k` 暂列部分正常，补丁已合入待复测] 与可选息屏 `BRI=0` 护屏）。 |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` 纯 `Apache-2.0` OpenCL 3.0 探测与运行态桥接（`opencl-runtime/`；通用 `TPIDR_EL0` `Hybris` 跳板位于 [`PaeoniaOS/core/hybris-bridge`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge)；可选 `GPL-2.0-or-later` 动态 HDR 插件位于 [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)）。 |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC9000D/E` 零拷贝 `DMA-BUF` 8K 硬解 / 4K60 硬编桥接、Media DRM HDI v1.1 与小米 MITEE DRM 后端（通用 Sidecar 运行态位于 [`PaeoniaOS/core/sidecar-runtime`](https://github.com/PaeoniaOS/core/tree/main/sidecar-runtime)）。 |
| [`common/npu-bridge/`](common/npu-bridge/) | 玄戒 6 核 NPU 跨命名空间推理桥接、客户端库与空闲唤醒锁自动释放守卫（跨 OS 中立开源 NPU 后端位于 [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers) 的 `npu-nnrt/` 与 `npu-timvx-aot/`）。 |
| [`common/ril-bridge/`](common/ril-bridge/) | 开源鸿蒙 `HRil` 适配层、MTK T800 基带 5G NR / VoLTE / 短信 / 双卡快速回网桥接与 `euicc-lpa/` `SGP.22` 双槽 eUICC 桥接。 |
| [`common/camera-daemon/`](common/camera-daemon/) | 多摄 ISP 守护进程（`SAT/ISZ/DPS`）、中性的 **`hald8_color` 经典胶片 3D LUT** 色彩管线与 `<60 ms` 相机流切换仲裁。 |
| [`common/power-typec/`](common/power-typec/) | 玄戒 O1 专属 `pd_jeita_guard`、90W `PD_PPS` / 50W 无线 / 80% 旁路直供停充（`usb-udc-guard` 位于 [`PaeoniaOS/core/early-bringup`](https://github.com/PaeoniaOS/core/tree/main/early-bringup)）。 |
| [`common/peripherals/`](common/peripherals/) | 双光感、原生 `QEPO`/HTTPS 定位、MT6639 Wi-Fi 6GHz `320MHz`（含 `wifi-hal-mt6639/`）、CS40L26A 触觉、双红外、SN110U NFC/eSE、SR200 UWB（协议探测超时 `<=50 ms`）。 |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | 双 CS35L43 扬声器 DSP、LHDC V5/LDAC/LC3 蓝牙卸载、USB DAC 以及玄戒 Sidecar 音频服务端（`sidecar-audio-bridge/`）。 |
| [`common/security-fingerprint/`](common/security-fingerprint/) | 超声波指纹硬件 `Fail-Closed` VDI 与 `SELinux` `enforcing-boot-guard`（`neverallow == 0`、`el1/bundle` 扩展属性自愈；通用 `hap-signer` 位于 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)）。 |
| [`common/perf-standby/`](common/perf-standby/) | 事件驱动 `perf_daemon`（低功耗深睡与 `l3_devfreq` 探测）与硅片测试套件（`fs-tools` 位于 [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)；GPL 自定义 `.ko` 与内核模块调优脚本位于 [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)）。 |
| [`common/recovery-platform/`](common/recovery-platform/) | 玄戒 O1 恢复模式硬件适配层（`1440x3200@120Hz` DRM、`CS40L26A` 触觉、USB 救援与 `Fastbootd`、Stage-1 路由），对接 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)。 |

### `profiles/`：同芯片多机型板级差异配置（无需切分 Git 分支）

搭载小米玄戒 `XRING O1` 芯片的设备在 `main` 分支共享 `common/`，板级参数差异与硬件状态总表存放在 `profiles/<厂商>/<代号>/`：

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/)：**Xiaomi 15S Pro（`dijun`）**，[设备树硬件与驱动状态表](profiles/xiaomi/dijun/HARDWARE.zh-CN.md) | 机型档案见 [`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)。

---

## 2. 构建脚本环境变量

当前构建脚本读取以下环境变量：
- `UNIOHOS_LLVM_ROOT` / `UNIOHOS_LLVM_BIN`（Clang/LLVM 工具链根目录与编译器路径）
- `UNIOHOS_MUSL_INC` / `OHOS_SYSROOT`（OpenHarmony/Musl 头文件与 sysroot）
- `PAEONIA_WORKSPACE`（位于 Git 仓库外的本地工作区根目录；兼容回退变量 `UNIOHOS_WORKSPACE`）
- `PAEONIA_CORE_DIR`（`PaeoniaOS/core` 仓路径；兼容回退变量 `UNIOHOS_CORE_DIR`）

---

## 3. 快速上手（宿主机静态与单测校验）

```bash
make host-tests
```

（`make host-tests` 编译并运行宿主机 C 单测。）

---

## 4. 相关仓库

- **官方文档站点**：[Xiaomi 15S Pro（`dijun`）移植指南](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)
- **配套 `GPL-2.0-only` 内核仓**：[`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- **核心适配工具链与机型档案**：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **可选 `GPL-2.0-or-later` 动态 HDR 插件**：[`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)（`plugins/cb1-hdr`，目标设备部署为 `/vendor/lib64/libuniohos_cb1_hdr.so`）
- **玄戒 O1 开源配套独立轨**：[`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)、[`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware)、[`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

---

## 5. 开源许可证与合规

- 采用 [Apache License, Version 2.0](LICENSE) 开源发布（部分外设驱动与脚本采用兼容的 `MIT` 协议，详见 [`NOTICE`](NOTICE)、[`LICENSE-MIT`](LICENSE-MIT) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)）。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），提交 PR 前可运行 `make check`（含合规自检、脚本语法检查与宿主机 C 单测）自检，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
