**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

[![CI](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&label=Release)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)

**OpenHarmony / HarmonyOS Hardware Adaptation Layer (BSP) for Xiaomi `XRING O1` Silicon**

> **Official Documentation**: [Xiaomi 15S Pro (`dijun` / `XRING O1`) Porting Guide — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Repository Layout

### `common/` — Shared `XRING O1` Hardware Adaptation Modules (12 Subsystems)

| Directory | Function |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55-symbol `composer_vdi` + `buffer_vdi` (`RCH_V_0..3`, AFBC `0x31`, `3200 nits` HDR, LTPO `1-120Hz`, Smart AOD `1Hz`, `DP-1 4K60` [`Partial` on `6.18.67-4k`, fix merged pending retest], optional `BRI=0` burn-in guard). |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` OpenCL 3.0 probe & runtime bridge (`opencl-runtime/`, `Apache-2.0`; generic `TPIDR_EL0` `Hybris` bridge lives in [`PaeoniaOS/core/hybris-bridge`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge); optional `GPL-2.0-or-later` CB1 dynamic HDR plugin lives in [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)). |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC9000D/E` hardware video codec OMX/HDI frontend (`AVC`/`HEVC`/`VP9`/`AV1` 8K decode & 4K60 encode via zero-copy `DMA-BUF`), Media DRM HDI v1.1, and Xiaomi MITEE DRM backend (generic Sidecar runtime lives in [`PaeoniaOS/core/sidecar-runtime`](https://github.com/PaeoniaOS/core/tree/main/sidecar-runtime)). |
| [`common/npu-bridge/`](common/npu-bridge/) | 6-core XRING NPU host-to-Sidecar RPC bridge, client library, and idle wake-lock release guard (OS-neutral open-source NPU backends live in [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers) under `npu-nnrt/` and `npu-timvx-aot/`). |
| [`common/ril-bridge/`](common/ril-bridge/) | OpenHarmony `HRil` adapter + MTK T800 5G NR, VoLTE, SMS/MMS, CBS, Dual-SIM fast-recovery bridge, and `euicc-lpa/` SGP.22 eUICC bridge. |
| [`common/camera-daemon/`](common/camera-daemon/) | Multi-camera ISP daemon (`SAT/ISZ/DPS`), neutral **`hald8_color` Classic Film 3D LUT** pipeline, and `<60 ms` camera stream handoff. |
| [`common/power-typec/`](common/power-typec/) | XRING O1 `pd_jeita_guard`, 90W `PD_PPS` / 50W wireless / 80% thermal bypass (`smart_chg`) (`usb-udc-guard` lives in [`PaeoniaOS/core/early-bringup`](https://github.com/PaeoniaOS/core/tree/main/early-bringup)). |
| [`common/peripherals/`](common/peripherals/) | Dual ALS, native `QEPO`/HTTPS NLP, Wi-Fi 6GHz `320MHz` MT6639 (`wifi-hal-mt6639/`), CS40L26A haptics, dual IR, SN110U NFC/eSE, SR200 UWB (probe timeout `<=50 ms`). |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | Dual-CS35L43 speaker DSP, LHDC V5/LDAC/LC3 BT offload, USB DAC, and XRING O1 `sidecar-audio-bridge/` (`xr_audio_backend.c` & helpers). |
| [`common/security-fingerprint/`](common/security-fingerprint/) | Goodix ultrasonic fingerprint `Fail-Closed` VDI and `SELinux` `enforcing-boot-guard` (`neverallow == 0`, `el1/bundle` xattr repair; generic `hap-signer` lives in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)). |
| [`common/perf-standby/`](common/perf-standby/) | Event-driven `perf_daemon` (`l3_devfreq` hot-probe, low-overhead standby control) and silicon `bench-suite` (`fs-tools` lives in [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder); GPL `kmod/` lives in [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)). |
| [`common/recovery-platform/`](common/recovery-platform/) | XRING O1 hardware adaptation (`1440x3200@120Hz` DRM, `CS40L26A` haptics, USB FunctionFS rescue/Fastbootd, Stage-1 router) for [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery). |

### `profiles/` — Multi-Device Board Overlays on Shared `XRING O1`

Devices powered by `XRING O1` share `common/` on `main` without Git branching. Board-specific differences and per-device hardware matrices live under `profiles/<vendor>/<codename>/`:

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/): **Xiaomi 15S Pro (`dijun`)** — [Hardware & Driver Matrix](profiles/xiaomi/dijun/HARDWARE.md) | Device manifest: [`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun).

---

## 2. Toolchain Environment Variables

Build scripts read the following portable environment variables:
- `UNIOHOS_LLVM_ROOT` / `UNIOHOS_LLVM_BIN` (Clang/LLVM toolchain root & compiler binary)
- `UNIOHOS_MUSL_INC` / `OHOS_SYSROOT` (OpenHarmony/Musl headers & sysroot)
- `PAEONIA_WORKSPACE` (local workspace root outside Git; fallback: `UNIOHOS_WORKSPACE`)
- `PAEONIA_CORE_DIR` (path to `PaeoniaOS/core`; fallback: `UNIOHOS_CORE_DIR`)

---

## 3. Quick Start (Host Verification)

```bash
make host-tests
```

(`make host-tests` compiles and runs the host C unit tests.)

---

## 4. Upstream & Downstream Ecosystem

- **Official Documentation Portal**: [Xiaomi 15S Pro (`dijun`) Porting Guide](https://paeoniaos.github.io/docs/devices/xiaomi-dijun)
- **Kernel & DeviceTree (`GPL-2.0-only`)**: [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- **Porting Core, Tooling & Device Manifest**: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- **Optional Dynamic HDR Plugin (`GPL-2.0-or-later`)**: [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr) (`plugins/cb1-hdr`, deployed as `/vendor/lib64/libuniohos_cb1_hdr.so`)
- **Open-Source XRING O1 Companion Track**: [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers), [`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware), [`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE) (selected auxiliary modules/scripts carry `MIT` headers; see [`NOTICE`](NOTICE), [`LICENSE-MIT`](LICENSE-MIT), and [`CREDITS.md`](CREDITS.md)).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`); run `make check` (hygiene gate, script syntax checks, and host C unit tests) before opening a PR. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.
