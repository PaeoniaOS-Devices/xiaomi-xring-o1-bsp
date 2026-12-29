**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS-Devices/xiaomi-xring-o1-bsp

[![CI](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS-Devices/xiaomi-xring-o1-bsp?include_prereleases&label=Release)](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/devices/xiaomi-dijun)

Userspace hardware adaptation (BSP) for Xiaomi `XRING O1` devices running HarmonyOS or OpenHarmony. Part of [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) ([device docs](https://paeoniaos.com/devices/xiaomi-dijun)).

> HarmonyOS & OpenHarmony porting project (not a standalone operating system). No firmware or prebuilt images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Modules (`common/`)

| Directory | Contents |
| :--- | :--- |
| [`common/display-vdi/`](common/display-vdi/) | 55-symbol `composer_vdi` + `buffer_vdi` (`RCH_V_0..3`, AFBC `0x31`, `3200 nits` HDR, LTPO `1-120Hz`, Smart AOD `1Hz`, `DP-1 4K60` [`Partial` on `6.18.67-4k`, fix merged pending retest], optional `BRI=0` guard). |
| [`common/gpu-hdr-opencl/`](common/gpu-hdr-opencl/) | `Arm Immortalis-G925` OpenCL 3.0 probe and bridge (`opencl-runtime/`, `Apache-2.0`; generic `TPIDR_EL0` `Hybris` bridge is in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/hybris-bridge), optional CB1 plugin in [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)). |
| [`common/vpu-bridge/`](common/vpu-bridge/) | `VC9000D/E` OMX/HDI frontend (`AVC`/`HEVC`/`VP9`/`AV1` 8K decode, 4K60 encode via `DMA-BUF`), Media DRM HDI v1.1, and Xiaomi MITEE DRM backend (generic launcher is in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/sidecar-runtime)). |
| [`common/npu-bridge/`](common/npu-bridge/) | 6-core XRING NPU host-to-Sidecar RPC bridge, client library, and idle wake-lock release (OS-neutral backends live in [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)). |
| [`common/ril-bridge/`](common/ril-bridge/) | OpenHarmony `HRil` adapter, MTK T800 5G NR / VoLTE / SMS / CBS / Dual-SIM bridge, and `euicc-lpa/` SGP.22 eUICC bridge. |
| [`common/camera-daemon/`](common/camera-daemon/) | Multi-camera ISP daemon (`SAT/ISZ/DPS`), neutral `hald8_color` 3D LUT pipeline, and `<60 ms` stream handoff. |
| [`common/power-typec/`](common/power-typec/) | `pd_jeita_guard`, 90W `PD_PPS`, 50W wireless, 80% thermal bypass (`smart_chg`) (`usb-udc-guard` is in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core/tree/main/early-bringup)). |
| [`common/peripherals/`](common/peripherals/) | Dual ALS, `QEPO`/HTTPS NLP, MT6639 Wi-Fi 6GHz `320MHz` (`wifi-hal-mt6639/`), CS40L26A haptics, dual IR, SN110U NFC/eSE, SR200 UWB (`<=50 ms` probe timeout). |
| [`common/audio-bt-dac/`](common/audio-bt-dac/) | Dual-CS35L43 DSP, LHDC V5/LDAC/LC3 BT offload, USB DAC, and `sidecar-audio-bridge/` (`xr_audio_backend.c`). |
| [`common/security-fingerprint/`](common/security-fingerprint/) | Goodix ultrasonic fingerprint `Fail-Closed` VDI and `SELinux` `enforcing-boot-guard` (`neverallow == 0`, `el1/bundle` xattr repair; `hap-signer` is in [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)). |
| [`common/perf-standby/`](common/perf-standby/) | Event-driven `perf_daemon` (`l3_devfreq` probe) and `bench-suite` (`fs-tools` is in [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder); GPL `kmod/` in [`xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)). |
| [`common/recovery-platform/`](common/recovery-platform/) | `1440x3200@120Hz` DRM, `CS40L26A` haptics, USB FunctionFS rescue/Fastbootd, and Stage-1 router for [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery). |

Device overlays stay on `main` under `profiles/<vendor>/<codename>/`:

- [`profiles/xiaomi/dijun/`](profiles/xiaomi/dijun/): Xiaomi 15S Pro (`dijun`), [hardware matrix](profiles/xiaomi/dijun/HARDWARE.md), manifest at [`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun).

## Build Environment & Check

Build scripts read `UNIOHOS_LLVM_ROOT`, `UNIOHOS_LLVM_BIN`, `UNIOHOS_MUSL_INC`, `OHOS_SYSROOT`, `PAEONIA_WORKSPACE` (fallback `UNIOHOS_WORKSPACE`), and `PAEONIA_CORE_DIR` (fallback `UNIOHOS_CORE_DIR`).

```bash
python3 scripts/check_hygiene.py
make check
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) umbrella repo and [`dijun` docs](https://paeoniaos.com/devices/xiaomi-dijun)
- Kernel (`GPL-2.0-only`): [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- Platform repos: [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core), [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- Optional CB1 HDR plugin (`GPL-2.0-or-later`, installed as `/vendor/lib64/libuniohos_cb1_hdr.so`): [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)
- Companion repos: [`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers), [`Hi-Jiajun/xiaomi-xring-o1-firmware`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware), [`Hi-Jiajun/mt6639-wifi7-dijun`](https://github.com/Hi-Jiajun/mt6639-wifi7-dijun)

## License

- [Apache-2.0](LICENSE) (selected auxiliary files carry `MIT` headers; see [`NOTICE`](NOTICE), [`LICENSE-MIT`](LICENSE-MIT), and [`CREDITS.md`](CREDITS.md)).
- Source and config only (no proprietary binaries). Commits require `git commit -s` (DCO 1.1). Unofficial project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
