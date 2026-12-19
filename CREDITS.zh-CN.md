[English](CREDITS.md) | **简体中文**

# 上游开源项目致谢（`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`）

本仓库为面向小米玄戒 `XRING O1` 芯片平台的独立开源硬件适配层实现，主体采用 `Apache-2.0` 协议（部分外设模块与板级脚本采用 `MIT` 协议，详见 [`NOTICE`](NOTICE) 与 [`LICENSE-MIT`](LICENSE-MIT)）：

- **OpenHarmony 开源项目**（`Apache-2.0`）：提供显示、图形缓冲、编解码、音频、蜂窝通信、传感器、电池、生物识别与 DRM 等 HDI/VDI 接口规范。
- **Linux Kernel 与 AOSP UAPI**（`GPL-2.0-only WITH Linux-syscall-note` / `Apache-2.0`）：提供 DRM/KMS Atomic、`DMA-BUF`、ALSA、ConfigFS、`nl80211` 与系统调用标准用户态接口定义。
- **Khronos Group**（`Apache-2.0` / `MIT`）：提供 `common/gpu-hdr-opencl/opencl-runtime/` 使用的标准 OpenCL 3.0 / EGL / Vulkan 接口常量定义。
- **独立可选插件（`PaeoniaOS/plugin`）**：动态 HDR 处理插件（`libuniohos_cb1_hdr.so`）按 `GPL-2.0-or-later` 物理隔离在 [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr)，确保本 BSP 仓库保持纯净 `Apache-2.0` 授权。
