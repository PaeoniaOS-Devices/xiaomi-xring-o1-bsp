**English** | [简体中文](README.zh-CN.md)

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

Userspace hardware adaptation layer (BSP) for Xiaomi XRING O1 devices running HarmonyOS or OpenHarmony.

[![CI](https://img.shields.io/github/actions/workflow/status/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&style=flat-square&label=Release&color=23644C)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C?style=flat-square)](LICENSE) [![Docs](https://img.shields.io/badge/Docs-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/devices/xiaomi-dijun)

[Flagship Hub](https://github.com/PaeoniaOS/PaeoniaOS) | [Docs](https://paeoniaos.com/devices/xiaomi-dijun) | [Device Matrix](https://github.com/PaeoniaOS/devices) | [Contributing](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md)

</div>

> [!NOTE]
> PaeoniaOS is not a standalone operating system; it provides open-source porting code for HarmonyOS and OpenHarmony with zero hosted firmware ([`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md)).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/porting-2plus2-light.svg" width="860" alt="PaeoniaOS 2+2 multi-repository porting layout" />
  </picture>
</p>

## Modules

| Directory | Role |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | Display composer and buffer VDI supporting HDR, LTPO `1-120Hz`, `1Hz` AOD, external DP output, and optional screen-off guards. |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | Immortalis-G925 OpenCL 3.0 probe and bridge; generic `TPIDR_EL0` bridge stays in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge). |
| [`common/vpu-bridge/`](common/vpu-bridge/) | Hardware video codec frontend for `DMA-BUF` 8K decode and 4K60 encode alongside Media DRM and MITEE backends. |
| [`common/npu-bridge/`](common/npu-bridge/) | 6-core NPU cross-namespace RPC bridge, client library, and idle wake-lock release logic. |
| [`common/ril-bridge/`](common/ril-bridge/) | OpenHarmony `HRil` adapter for 5G NR, VoLTE, SMS, dual-SIM telephony, and `SGP.22` eUICC management. |
| [`common/camera-daemon/`](common/camera-daemon/) | Multi-camera ISP daemon, neutral `hald8_color` 3D LUT pipeline, and low-latency stream handoff. |
| [`common/power-typec/`](common/power-typec/) | Wired `PD_PPS`, wireless charging, thermal JEITA guards, and 80% bypass power control. |
| [`common/peripherals/`](common/peripherals/) | Ambient light, GNSS/NLP, MT6639 Wi-Fi 6GHz, haptics, dual IR, NFC/eSE, and UWB adapters. |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | Dual-speaker DSP tuning, high-bitrate Bluetooth offload, USB DAC routing, and the SoC audio sidecar backend. |
| [`common/security-fingerprint/`](common/security-fingerprint/) | Ultrasonic fingerprint `Fail-Closed` VDI and SELinux `enforcing-boot-guard` policy checks. |
| [`common/perf-standby/`](common/perf-standby/) | Event-driven performance daemon with `l3_devfreq` probing and the subsystem benchmark suite. |
| [`common/recovery-platform/`](common/recovery-platform/) | Display, haptics, USB FunctionFS, and Stage-1 platform bindings consumed by [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery). |

Device-specific overlays live under `profiles/<vendor>/<codename>/` on `main`, starting with Xiaomi 15S Pro in [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/) (see [hardware status](profiles/xiaomi/dijun/HARDWARE.md) and [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)).

<details>
<summary>Build environment variables and optional plugins</summary>

Build scripts read `PAEONIA_LLVM_ROOT`, `PAEONIA_LLVM_BIN`, `PAEONIA_MUSL_INC`, `OHOS_SYSROOT`, `PAEONIA_WORKSPACE`, and `PAEONIA_CORE_DIR`.

Optional dynamic HDR processing (`libpaeonia_cb1_hdr.so`, `GPL-2.0-or-later`) is isolated under [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr) so this BSP repository stays `Apache-2.0`. Generic sidecar launch and USB composite monitoring live in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), `fs-tools` lives in [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), and GPL kernel modules live in [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel).

External DP Alt-Mode output status: **Partial** (see [hardware status](profiles/xiaomi/dijun/HARDWARE.md) for details).

</details>

## Quick Start

CI scope: runs hygiene, shell/Python syntax checks, and `bench-suite` host C11 unit tests; subsystem ARM64 cross-builds requiring external OHOS/NDK toolchains, flashing, and on-device hardware validation run outside CI.

```bash
python3 scripts/check_hygiene.py
make check
```

## References & Credits

- [OpenHarmony](https://www.openharmony.cn/) (`Apache-2.0`) and [GitCode Mirror](https://gitcode.com/openharmony) — HDI/VDI contracts and system service interfaces.
- [Linux Kernel](https://www.kernel.org/) (`GPL-2.0-only`), [DRM/KMS](https://docs.kernel.org/gpu/index.html), and [DMA-BUF](https://docs.kernel.org/driver-api/dma-buf.html).
- [AOSP](https://source.android.com/) (`Apache-2.0`), [libhybris](https://github.com/libhybris/libhybris) (`Apache-2.0`), and [Mesa 3D](https://www.mesa3d.org/) (`MIT`, [PanVK/Panfrost](https://docs.mesa3d.org/drivers/panfrost.html)).
- [Khronos Vulkan](https://www.vulkan.org/) and [SPDX License List](https://spdx.org/licenses/).

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) and [`dijun` docs](https://paeoniaos.com/devices/xiaomi-dijun)
- Kernel (`GPL-2.0-only`): [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- Platform repos: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- Companion repos: [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers), [`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware), [`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

## License

- [Apache-2.0](LICENSE) (selected auxiliary files carry `MIT` headers; see [`NOTICE`](NOTICE), [`LICENSE-MIT`](LICENSE-MIT), and [`CREDITS.md`](CREDITS.md)).
Legal & DCO 1.1: [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) | [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
