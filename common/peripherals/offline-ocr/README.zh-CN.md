[English](README.md) | **简体中文**

# dijun 按需零常驻端侧离线 OCR 桥接与 CLI（B-13 方案 1）

## 1. 方案 1（零 JNI `libocr_api.so` + `3.69 MiB` 明文 `ocr_aio`）架构契约

经 `Wave B13-DIG`、按地址字节级反汇编及 `qemu-aarch64` 真库实跑验证，现役 `camera_os4050_assets.erofs` 已内置零 JNI 纯 C++ 引擎 `odm/lib64/libocr_api.so` 及全部 `libxnn.so` / `libNPURuntime.so` / `libmnne_crypto.so` / `libGLESv2.so` / `libc++_shared.so` 依赖；`SEEDED` 仅需补充单份未加密明文模型容器 `ocr_aio`（`3,872,141 B` = `3.69 MiB`，含 2 份 `VPMN` NPU 模型 + 1 份 MNN FlatBuffer + 7,830 字 UTF-8 词表，零 TEE 加密密钥依赖）。

- **OHOS musl 侧**：`dijun_offline_ocr` + `libdijun_offline_ocr.so` + C-ABI 插件 `libdijun_miocr_capi_bridge.so`（导出 `dijun_ocr_plugin_get_api_v1`、`dijun_ocr_plugin_get_caps_v1` 声明 `DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL`、`dijun_ocr_plugin_configure_v1` 透传 `timeout_ms` 与进程组隔离标志）。
- **Bionic Sidecar 侧与 Layer-4 零常驻激活**：纯 C++ 按需 Worker 固定部署于 Sidecar `/vendor/bin/dijun_ocr_bionic_worker`（满足 `ld.config.txt` `dir.vendor = /vendor/bin/` 命名空间策略）：
  1. **唯一生产通道（`__OHOS__`）**：`dijun_sidecar_init` 严格沿用 `face_misa.v1` Layer-4 零常驻 Socket 激活范式——仅当 `/vendor/bin/dijun_ocr_bionic_worker`、`/odm/lib64/libocr_api.so` 与 `ocr_aio`（依次探测 `/odm/etc/camera/ocr_aio`、`/vendor/etc/dijun_ocr/models/ocr_aio`、`/data/vendor/dijun/ocr_models/ocr_aio`）同时存在时预绑定 `/dev/unix/socket/dijun/ocr.v1`（`SOCK_SEQPACKET` + `SCM_RIGHTS` `memfd`），收到客户端 `connect()` 时按需通过 `DIJUN_OCR_LISTEN_FD` 拉起 `--serve --adopt-fd --idle-exit --idle-ms 15000`，空闲自退 `0` 时绝不 `unlink` 套接字并由 `dijun_sidecar_init` 自动重挂 `epoll` 承接后续重连；无 `ocr.v1` 时 OHOS 桥接严格 Fail-Closed 返回 `-1004`（无 `CLEAN` 机副作用）；
  2. **真实 `.130` 业务 UID `SO_PEERCRED` 门禁**：允许 `{0 (root), 1000 (system), 1013 (media), 1047 (cameraserver), 2000 (shell), 3028 (camera_host)}`，拒绝未授权普通应用 UID（如 `20020054`）；
  3. **宿主机 3 模自测（`!__OHOS__`）**：覆盖 `--adopt-fd` 双周期重连、默认 `model_dir` 解耦双态、授权/未授权 UID `SO_PEERCRED` 双态与 `DIJUN_OCR_WORKER_MODE=direct` 进程组强杀回归。
- **双路径与默认 `model_dir` 解耦**：桥接插件通过 `DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL` 宣告由 Sidecar 侧权威校验模型；当调用方不传或使用默认 `model_dir` 时，OHOS 宿主机不因缺少 `/vendor/etc/dijun_ocr/models` 误报 `-1005`，转由 Sidecar Worker 校验（缺 `ocr_aio` 时仍严格 Fail-Closed 返回 `-1005`）；若调用方显式指定不存在的本地 `model_dir` 或使用非 Sidecar 本地插件，仍严格返回 `-1005`。
- **字节级已核 + `qemu-aarch64` 实跑 ABI**（来源：`OS4.0.5.0 odm.img:/lib64/libocr_api.so`，`6,149,864 B`，SHA-256 `541cc986...`，Build ID `084f309b...`，NDK r25b `V0.1.40-240607`）：
  - `MiOCRRecognize` 第 8 参 `bool`（`w7`）实证为 `do_orientation`（传入 `ocr_orientation::do_orientation @ 0x2553e8`）；
  - `fmt` 顶层接受 `1` / `3`（其余返 `-12`），实跑证明 `fmt=1` 会在 `ocr_recognizer` 触发 `cv::Exception`（`SIGABRT`），故 Worker 将 `GRAY8`/`PGM_P5` 统一升维 3 通道 `RGB888`（`fmt=3`）零崩溃调用；
  - `std::__ndk1::string` / `vector` 均为 24B（LSB SSO）；`OCRLocation` = 48B（`+0x00 poly`, `+0x18 box`）；`ResultStruct` = 72B（`+0x00 boxes`, `+0x18 scores`, `+0x30 texts`）；实跑识别短 SSO `"HELL02026"` 与长堆串 `"20261225012345678901234567"`（score `0.9959`）。
- **三路线解耦边界**：方案 1（零 JNI `libocr_api.so` + `ocr_aio` `3.69 MiB`）、路线 2（太一 `V0.1.69` 纯 CPU `15.11 MiB`）与路线 3（纯开源 `PP-OCRv4` + MNN/NCNN OHOS musl）共用同一套 `dijun_ocr_plugin_get_api_v1` C-ABI 与 `offline_ocr.v1` JSON 契约，互不侵入。

## 2. 按需零常驻、安全边界与 SELinux

- **零常驻 / 零开机内存**：`configs/init.dijun.offline_ocr.cfg` 维持 `"services": []`，仅预置 `0700` 缓存目录 `/data/vendor/dijun/ocr_cache`。
- **零云端与路径红线**：源码零 `AF_INET` / `AF_INET6` / `getaddrinfo` / HTTP 调用；路径白名单严格封禁 `/data/local/tmp/`、软链与目录穿越（返 `-1009`）。
- **Fail-Closed 与超时进程组回收**：缺失库/Worker/Socket 返 `-1004`，缺失 `ocr_aio` 返 `-1005`，原始 JNI `libmiocr.so` 返 `-1006`，缺符号返 `-1007`，SHA-256 失配返 `-1008`；`--isolate` 与宿主机子进程均实行父子双端 `setpgid` + `kill(-pgid, SIGKILL)` + `waitpid` 回收，`EBADF=0`、`fd_delta=0`、零孤儿孙进程。
- **最小 SELinux 增量**：经现役 `.130` `b000045` (`post_b45`) 4 变体（Retail / Dev / Retail `-D` / Dev `-D`）严格 `secilc35 -v -O`（无 `-N`）与 `avtab_query` 实证，`configs/offline_ocr_selinux_delta.cil` 仅需 5 条最小纯 `allow`（`vendor_etc_file_40` 只读、`image_process_host_40 -> dijun_sidecar_init` `connectto`、`dijun_sidecar_bridge <-> camera_host_40` `fd:use`；零新域、零 `sh_40` 放权、零 `base_typeattr_`、`neverallow` 增量 `+0/+0`，并核验 `tmpfs:map` 与全部客户端 `fd:use` 放行）。

## 3. 免刷机可逆真机热挂验收

`scripts/hotbind_b13_ocr_live.sh` 严格纯 POSIX `sh`（零 `tr`、零 `awk`、零 `_40` 后缀、严禁宿主 `/vendor/bin` 叠加 `overlayfs`），通过 `nsenter -t <dijun_sidecar_init_pid> -m --` 进入 Sidecar 挂载命名空间完成受控单文件 bind mount，带幂等防重入 `EXIT/INT/TERM` 回滚陷阱、零目录残留 `revert` 与洁净 PATH `--self-test`。

## 4. 2A 显式裁剪与交付状态

- 永久裁剪并静态拦截 `MIUIVirtualSim`、`VsimCore`、`vsimd_mitee`、`com.xiaomi.macro`；零闭源二进制或权重进入 Git 仓。
- 当前交付状态：**`PATCHED_OFFLINE`**（非 `LIVE_ACCEPTED`，待主线合流或真机热挂窗口实硅验真）。
