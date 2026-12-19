**English** | [简体中文](CREDITS.zh-CN.md)

# Upstream Attributions (`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`)

This repository contains independent open-source hardware adaptation modules for Xiaomi `XRING O1` silicon, licensed primarily under `Apache-2.0` (with selected auxiliary drivers and board scripts under `MIT`; see [`NOTICE`](NOTICE) and [`LICENSE-MIT`](LICENSE-MIT)):

- **OpenHarmony Project** (`Apache-2.0`): HDI / VDI interface contracts (`display_composer`, `display_buffer`, `codec`, `audio`, `ril`, `sensor`, `battery`, `user_auth`, `fingerprint_auth`, `drm`).
- **Linux Kernel & AOSP UAPI** (`GPL-2.0-only WITH Linux-syscall-note` / `Apache-2.0`): standard DRM/KMS Atomic, `DMA-BUF` heaps, V4L2, ALSA/TinyALSA, ConfigFS, `nl80211`, and Binder/netlink user-space UAPI definitions.
- **Khronos Group** (`Apache-2.0` / `MIT`): OpenCL 3.0, EGL, OpenGL ES, and Vulkan standard headers/constants used by `common/gpu-hdr-opencl/opencl-runtime/`.
- **Optional External Plugin (`PaeoniaOS/plugin`)**: Dynamic HDR processing (`libuniohos_cb1_hdr.so`) is maintained separately under `GPL-2.0-or-later` in [`PaeoniaOS/plugin`](https://github.com/PaeoniaOS/plugin/tree/main/plugins/cb1-hdr) to preserve clean `Apache-2.0` licensing in this BSP repository.
