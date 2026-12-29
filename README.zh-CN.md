[English](README.md) | **简体中文**

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

[![CI 状态](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/devices/xiaomi-dijun)

小米玄戒 `XRING O1` 在 HarmonyOS 与 OpenHarmony 移植中的用户态硬件适配层（BSP）。所属总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS)（[设备文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)）。

> HarmonyOS 与 OpenHarmony 移植项目（并非独立操作系统）。不托管固件或预编译镜像，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

## 模块目录（`common/`）

| 目录 | 内容 |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55 符号 `composer_vdi` + `buffer_vdi`（`RCH_V_0..3`、AFBC `0x31`、`3200 nits` HDR、LTPO `1-120Hz`、Smart AOD `1Hz`、`DP-1 4K60` [`6.18.67-4k` 暂列部分正常，补丁已合入待复测] 与可选息屏 `BRI=0`）。 |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` OpenCL 3.0 探测与桥接（`opencl-runtime/`，`Apache-2.0`；通用 `TPIDR_EL0` 跳板在 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge)，可选 CB1 插件在 [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)）。 |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC9000D/E` `DMA-BUF` 8K 硬解 / 4K60 硬编桥接、Media DRM HDI v1.1 与小米 MITEE DRM 后端（通用 Sidecar 运行态在 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/sidecar-runtime)）。 |
| [`common/npu-bridge/`](common/npu-bridge/) | 玄戒 6 核 NPU 跨命名空间 RPC 桥接、客户端库与空闲唤醒锁释放（中立开源后端在 [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)）。 |
| [`common/ril-bridge/`](common/ril-bridge/) | OpenHarmony `HRil` 适配、MTK T800 5G NR / VoLTE / 短信 / 双卡桥接与 `euicc-lpa/` `SGP.22` eUICC 桥接。 |
| [`common/camera-daemon/`](common/camera-daemon/) | 多摄 ISP 守护进程（`SAT/ISZ/DPS`）、中性 `hald8_color` 3D LUT 管线与 `<60 ms` 流切换。 |
| [`common/power-typec/`](common/power-typec/) | `pd_jeita_guard`、90W `PD_PPS`、50W 无线与 80% 旁路停充（`usb-udc-guard` 在 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/early-bringup)）。 |
| [`common/peripherals/`](common/peripherals/) | 双光感、`QEPO`/HTTPS 定位、MT6639 Wi-Fi 6GHz `320MHz`（`wifi-hal-mt6639/`）、CS40L26A 触觉、双红外、SN110U NFC/eSE、SR200 UWB（探测超时 `<=50 ms`）。 |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | 双 CS35L43 DSP、LHDC V5/LDAC/LC3 蓝牙卸载、USB DAC 与 `sidecar-audio-bridge/`（`xr_audio_backend.c`）。 |
| [`common/security-fingerprint/`](common/security-fingerprint/) | Goodix 超声波指纹 `Fail-Closed` VDI 与 `SELinux` `enforcing-boot-guard`（`neverallow == 0`、`el1/bundle` 扩展属性修复；`hap-signer` 在 [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)）。 |
| [`common/perf-standby/`](common/perf-standby/) | 事件驱动 `perf_daemon`（`l3_devfreq` 探测）与 `bench-suite`（`fs-tools` 在 [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)；GPL `kmod/` 在 [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)）。 |
| [`common/recovery-platform/`](common/recovery-platform/) | 面向 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) 的 `1440x3200@120Hz` DRM、`CS40L26A` 触觉、USB FunctionFS 救援/`Fastbootd` 与 Stage-1 路由。 |

板级差异放在 `main` 分支的 `profiles/<厂商>/<代号>/`：

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/)：Xiaomi 15S Pro（`dijun`），[硬件状态表](profiles/xiaomi/dijun/HARDWARE.zh-CN.md)，机型档案见 [`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)。

## 构建环境变量与自检

构建脚本读取 `UNIOHOS_LLVM_ROOT`、`UNIOHOS_LLVM_BIN`、`UNIOHOS_MUSL_INC`、`OHOS_SYSROOT`、`PAEONIA_WORKSPACE`（回退 `UNIOHOS_WORKSPACE`）与 `PAEONIA_CORE_DIR`（回退 `UNIOHOS_CORE_DIR`）。

```bash
python3 scripts/check_hygiene.py
make check
```

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与 [`dijun` 文档](https://paeoniaos.com/zh/devices/xiaomi-dijun)
- 内核仓（`GPL-2.0-only`）：[`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- 平台仓：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- 可选 CB1 HDR 插件（`GPL-2.0-or-later`，部署路径 `/vendor/lib64/libuniohos_cb1_hdr.so`）：[`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)
- 配套开源仓：[`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)、[`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware)、[`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

## 许可

- [Apache-2.0](LICENSE)（部分辅助文件带 `MIT` 头，详见 [`NOTICE`](NOTICE)、[`LICENSE-MIT`](LICENSE-MIT) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)）。
- 仅收源码与配置，不含闭源二进制；提交附 `git commit -s`（DCO 1.1）。非官方项目，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
