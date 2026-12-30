[English](README.md) | **简体中文**

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

面向小米玄戒 XRING O1 芯片平台（SoC）的 HarmonyOS 与 OpenHarmony 用户态硬件适配层（BSP）。

[![CI 状态](https://img.shields.io/github/actions/workflow/status/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&style=flat-square&label=%E7%89%88%E6%9C%AC&color=23644C)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C?style=flat-square)](LICENSE) [![官网文档](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/zh/devices/xiaomi-dijun)

[总仓入口](https://github.com/PaeoniaOS/PaeoniaOS) | [官网文档](https://paeoniaos.com/zh/devices/xiaomi-dijun) | [机型矩阵](https://github.com/PaeoniaOS/devices) | [参与贡献](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)

</div>

> [!NOTE]
> PaeoniaOS 并非独立操作系统，仅为 HarmonyOS 与 OpenHarmony 非原生硬件移植提供开源适配代码，不托管固件（[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)）。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-zh-light.svg" width="860" alt="PaeoniaOS 2+2 双组织移植仓库架构" />
  </picture>
</p>

## 模块目录

| 模块目录 | 职责 |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 实现显示合成与缓冲 VDI，支持 HDR、LTPO `1-120Hz`、`1Hz` AOD、DP 外接显示与可选息屏保护。 |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | 提供 Immortalis-G925 OpenCL 3.0 探测与桥接，通用 `TPIDR_EL0` 桥接层位于 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge)。 |
| [`common/vpu-bridge/`](common/vpu-bridge/) | 承载 `DMA-BUF` 零拷贝 8K 硬解、4K60 硬编前端以及 Media DRM 与 MITEE 后端。 |
| [`common/npu-bridge/`](common/npu-bridge/) | 实现 6 核 NPU 跨命名空间 RPC 桥接、客户端库与空闲唤醒锁释放。 |
| [`common/ril-bridge/`](common/ril-bridge/) | 对接 OpenHarmony `HRil`，支持 5G NR、VoLTE、短信、双卡与 `SGP.22` eUICC 管理。 |
| [`common/camera-daemon/`](common/camera-daemon/) | 提供多摄 ISP 守护进程、中性 `hald8_color` 3D LUT 管线与低延迟流切换。 |
| [`common/power-typec/`](common/power-typec/) | 管理 90W `PD_PPS`、无线充电、JEITA 温控保护与 80% 旁路供电控制。 |
| [`common/peripherals/`](common/peripherals/) | 覆盖双光感、GNSS/NLP 定位、MT6639 Wi-Fi 6GHz、触觉马达、双红外、NFC/eSE 与 UWB 适配。 |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | 负责双扬 DSP 调音、高码率蓝牙音频卸载、USB DAC 路由与芯片音频后端。 |
| [`common/security-fingerprint/`](common/security-fingerprint/) | 提供超声波指纹 `Fail-Closed` VDI 与 SELinux `enforcing-boot-guard` 启动策略校验。 |
| [`common/perf-standby/`](common/perf-standby/) | 包含事件驱动性能守护进程、`l3_devfreq` 探测与子系统基准测试套件。 |
| [`common/recovery-platform/`](common/recovery-platform/) | 为 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) 提供显示、触觉、USB FunctionFS 与 Stage-1 平台绑定。 |

板级差异统一放在 `main` 分支的 `profiles/<厂商>/<代号>/` 下，目前包含 Xiaomi 15S Pro 的 [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/)（[硬件状态表](profiles/xiaomi/dijun/HARDWARE.zh-CN.md) 与 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)）。

<details>
<summary>构建环境变量与可选插件说明</summary>

构建脚本读取 `PAEONIA_LLVM_ROOT`、`PAEONIA_LLVM_BIN`、`PAEONIA_MUSL_INC`、`OHOS_SYSROOT`、`PAEONIA_WORKSPACE` 与 `PAEONIA_CORE_DIR`。

可选的动态 HDR 处理插件（`libpaeonia_cb1_hdr.so`，`GPL-2.0-or-later`）按插件目录独立隔离在 [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)，确保本 BSP 仓维持 `Apache-2.0`。通用 Sidecar 启动与 USB 复合通道监控位于 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)，`fs-tools` 位于 [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)，GPL 内核模块位于 [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)。

外接 DP Alt-Mode 输出状态：当前为**部分正常**（具体进展见[硬件状态表](profiles/xiaomi/dijun/HARDWARE.zh-CN.md)）。

</details>

## 快速验证

CI 范围：自动校验仓库卫生、脚本语法与 `bench-suite` 宿主机 C11 单元测试；依赖外部 OHOS/NDK 工具链的子系统 ARM64 交叉编译、刷写与真机硬件验收在 CI 外执行。

```bash
python3 scripts/check_hygiene.py
make check
```

## 参考资料与致谢

- [OpenHarmony](https://www.openharmony.cn/)（`Apache-2.0`）与 [官方代码仓](https://gitcode.com/openharmony)：HDI/VDI 与系统服务接口规范。
- [Linux Kernel](https://www.kernel.org/)（`GPL-2.0-only`）、[DRM/KMS](https://docs.kernel.org/gpu/index.html) 与 [DMA-BUF](https://docs.kernel.org/driver-api/dma-buf.html)。
- [AOSP](https://source.android.com/)（`Apache-2.0`）、[libhybris](https://github.com/libhybris/libhybris)（`Apache-2.0`）与 [Mesa 3D](https://www.mesa3d.org/)（`MIT`，[PanVK/Panfrost](https://docs.mesa3d.org/drivers/panfrost.html)）。
- [Khronos Vulkan](https://www.vulkan.org/) 与 [SPDX License List](https://spdx.org/licenses/)。

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与 [`dijun` 文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)
- 内核仓（`GPL-2.0-only`）：[`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- 平台仓：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- 配套开源仓：[`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)、[`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware)、[`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

## 许可

- [Apache-2.0](LICENSE)（部分辅助文件带 `MIT` 头，详见 [`NOTICE`](NOTICE)、[`LICENSE-MIT`](LICENSE-MIT) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)）。
合规与 DCO 1.1：[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) | [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
