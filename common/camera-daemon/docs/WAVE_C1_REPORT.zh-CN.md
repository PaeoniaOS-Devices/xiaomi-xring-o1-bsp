[English](WAVE_C1_REPORT.md) | **简体中文**

# dijun 相机终局 Wave C1（CAM-S2 深度补齐与引擎满血化）交付报告

- **日期**：2026-12-25 CST
- **隔离分支**：`kettu/wave-c1-neon-xhigh`（仓库 `src/xiaomi-dijun-bsp`，独占写域严格限定于 `bsp/camera-daemon/`）
- **修订轮次**：R1 独立红队盲审 4 P0 + 2 P1 全量闭环返修（保留 `642df4c05921` 历史，新增独立提交）
- **基线与定级**：`dijun`（Xiaomi 15S Pro / XRING O1 / `25042PN24C` / HarmonyOS 7.0 `.130 SP10` / Linux `6.18.67-4k` / `Enforcing=1` / `Alpha 1`）
- **原始实跑证据**：[wave_c1_evidence.txt](wave_c1_evidence.txt)

---

## 一、核心结论与门禁总览

Wave C1 四大施工支柱及 R1 盲审全部 6 项缺陷（4 P0 + 2 P1）已 100% 在真实主链闭环落地，零空壳、零妥协、零回退 `os4_hal_bridge.cpp`、零禁用 `0x9002` SAT、零硬编码整数 VendorTag ID、零宿主机绝对路径泄漏、零触碰并发在途的 `b000044 R6 轨 1` 代码区（`os4_aidl_hal_backend.cpp` 1080p60 `ResolveVideoStabilizationSessionMode` 与 50MP 64MiB BLOB，`jpeg_encoder.cpp` 0 行修改）。

| 验收维度 | 状态 |
| :--- | :---: |
| **VendorTag 字节级实证与字典扩充** | PASS |
| **控制面双通道与 SELinux 门禁** | PASS |
| **决策 2B：真 HFR + AI 4x SLMT** | PASS |
| **14-bit UltraRAW + DPS + `<120ms... | PASS |
| **Host 三模防回归测试（5 套件 x 3... | PASS |
| **OHOS/Bionic ARM64 双遍 `R1==R2`** | PASS |
| **仓库防漂移统一门禁** | PASS |

**Table Notes**

- **VendorTag 字节级实证与字典扩充** (实测结果: `librcam_metadata.so` `1319` 项全量实证（333 标准 + 986 VendorTag）；`camera_vendor_tags_truth.conf` 从 `32` 扩至 **`126` 条（+94）**，零硬编码整数 ID，支持强类型动态对齐、硬编码数字拒载与 `vendor_tag_type_mismatches` 实时计数)
- **控制面双通道与 SELinux 门禁** (实测结果: OHOS Metadata 主通道 `0x80C10001..0x80C10012` + 最小权限 UDS `cam_ext_ctrl.v1`（已接线 `DijunCameraHostImpl` / `DijunCameraDeviceImpl` / `UpdateSettings`，含 UID/GID `1013`、无 `umask()` 竞态、8 槽空闲超时驱逐防 DoS）；`secilc35` 18-CIL 4 变体严格 NO-N **`neverallow +0/+0`**（Retail `371/27`、Dev `645/37`，`headers_sha256` 一致），AVTAB 4 变体 `POS=107/107`（含 `camera_service -> cameradaemon unix_stream_socket connectto`）、`NEG=32/32`、`MUST_DENY=87/87`)
- **决策 2B：真 HFR + AI 4x SLMT** (实测结果: `RunSingleProducerLoop()` 升级为 8 槽引用计数 DMA-BUF 环形池，同时启用零拷贝高速录像线程 + ~30fps 异步降频预览线程（有效 `dmabuf_fd >= 0` + `release_fence_fd`、零黑屏、异常回退同步交付）；`ResolveSessionFpsRange` 解封真 `240fps`，`RearMaxAllowedFps` 按物理能力放行主摄+5x `4K@120` 并锁定 UW `4K@60`；`DijunSlmt4xInterpolator` 接入原厂 `libxnn.so` 二进制实证纯 C ABI（`XNNPredictor_create/getInput/getOutput/run/free` + `XNNTensor_mutableDataWithSize/getAddr`）与真实 `xmi_slmt_4x_{1080p,720p}.dlc` `NNiM` v1.1 头校验，强制标注 `ai_interpolated=true` 与「AI 插帧」)
- **14-bit UltraRAW + DPS + `<120ms` 仲裁** (实测结果: `ResolveHalOpMode` 与 `CamBackendRouter::OpsConfigureStream` 路由 `0x900B`（12MP UltraRAW）与 `0x900C`（50MP HD UltraRAW）；`cam_server_core.cpp` RAW16 DNG 主链接入 `dijun_ultraraw_encode_and_verify_dng()` 与 `DIJUN_STILL_FLAG_DEFERRED_STAGE1` 透传；`Os4AidlHalBackend` 内置 `owned_dps_mgr_` 并在 `InitCoreIo()` 自动探活 `IPostProcService`、`CaptureStill()` 串联 Stage-1 + `NotifyBgServiceRequestCompleted`、`ReapExpiredDpsJobs()` 递增 `dps_timeouts_reaped`；对齐 `<120ms` 仲裁让渡)
- **Host 三模防回归测试（5 套件 x 3 模）** (实测结果: `cam_wave_c1_full_engine`（**`285/285`**，含 T11..T13 主链端到端单测）、`cam_s1_s2_aidl_backend`（`631/631`）、`b000028_t2_camera_torch_deadlock`（`252/252`）、`b000043_4fixes`（`169/169`）、`b000044_3fixes`（`116/116`）在 **Normal / ASan+UBSan+LSan / TSan** 全部全绿，`fail=0`、`fd_delta=0`)
- **OHOS/Bionic ARM64 双遍 `R1==R2`** (实测结果: `dijun_camera_daemon`、`xring_cam_arbiter_stub`、`xring_cam_host` 全部 `R1 == R2`、`BTI=1`、`PAC=1`、`RWX=0`、`HOME_LEAK=0`、`TEST_EXPORTS=0`、`DT_NEEDED` 闭合)
- **仓库防漂移统一门禁** (实测结果: `PYTHONDONTWRITEBYTECODE=1 python3 -B research/ledger/run_anti_drift_gate.py` 实跑 **`RC=0`**（`drift_check` violations=0，`render_and_validate` CHECK_OK / CHECK_RENDERED_OK）)

---

## 二、R1 独立红队盲审 4 P0 + 2 P1 逐项闭环表

| 缺陷编号 | R1 盲审原始缺陷摘要 |
| :--- | :--- |
| **P0-1** | RunSingleProducerLoop` 传... |
| **P0-2** | cam_ext_ctrl.v1` 在 daemo... |
| **P0-3** | HFR 4-req 批处理、UltraRA... |
| **P0-4** | test_cam_wave_c1_full_eng... |
| **P1-1** | cam_ext_ctrl_uds.cpp:486... |
| **P1-2** | RearMaxAllowedFps` 锁死 4... |

**Table Notes**

- **P0-1** (R1 盲审原始缺陷摘要: `RunSingleProducerLoop` 传 `fd=-1` 致 `-EINVAL` 丢帧、`L7043` 跳过预览致黑屏、高速录像线程未启动接线; 闭环修复实现（文件与关键机制）: `dijun_camera_daemon.cpp` 升级为 8 槽引用计数零拷贝 DMA-BUF/memfd 环，同时启用 `enable_video_thread=true` 与 `enable_preview_thread=true`，传入有效 `cur_stage_mfd >= 0` + `out_fence`，录像线程直通 `SubmitNv12Frame`/`SubmitP010Frame` 并可选执行 `DijunSlmt4xInterpolator`，预览线程异步 ~30fps 分发，异常自动回退同步分发，停止时先 `Stop()` join 再释放缓冲; 自动化实证用例与验收结果: `test_cam_wave_c1_full_engine.cpp` **T13** 端到端实跑 `RunSingleProducerLoop()`（三模 `fail=0, fd_delta=0`）：`preview_delivered >= 2` 零黑屏、`video_delivered >= 4` 零丢帧、`slmt_ai_frames >= 3`、`fds_duped == fds_closed`)
- **P0-2** (R1 盲审原始缺陷摘要: `cam_ext_ctrl.v1` 在 daemon 空转未驱动 settings/HAL；`SO_PEERCRED` 白名单缺 UID `1013`；CIL 缺 `camera_service_40 connectto`; 闭环修复实现（文件与关键机制）: `cam_ext_ctrl_uds.cpp` 默认白名单加入 UID/GID `1013`（`camera_service`）；`dijun_camera_daemon.cpp` 新增 `DijunCameraDeviceImpl::ApplyExtCtrlState()` 与 `DijunCameraHostImpl::ApplyExtCtrlState()` / `OnExtCtrlStateChanged()`，缓存预配置供后续 `OpenCamera` 继承并无锁外推活跃设备与 `cam_client_->UpdateSettings()`；`main()` 先建 `cam_host` 后挂回调启动 `ext_ctrl_srv`；`selinux_delta_wave_c1_cam_ext_ctrl.cil` 与 `verify_cam_s1_selinux_gate.py` 补齐 `camera_service_40 <-> cameradaemon_40 unix_stream_socket connectto/read/write`; 自动化实证用例与验收结果: **T3** 校验默认白名单含 `1013`；**T12** 端到端实跑 `ext_ctrl_srv -> DijunCameraHostImpl -> Device -> ServerCore`（预开继承 + 运行态热生效全绿）；SELinux 18-CIL 4 变体 `POS=107/107 ALLOW`（含 `camera_service -> cameradaemon connectto`）、`neverallow +0/+0`)
- **P0-3** (R1 盲审原始缺陷摘要: HFR 4-req 批处理、UltraRAW、DPS、SLMT 与 `ExtStatus` 未接主链；`ResolveSessionFpsRange` 锁死 120fps；未路由 `0x900B`/`0x900C`；SLMT 未接入真实 `libxnn.so` C API; 闭环修复实现（文件与关键机制）: `os4_aidl_hal_backend.{h,cpp}`：`ResolveSessionFpsRange` 解封真 `240fps`；`ResolveHalOpMode` 与 `ConfigureStreams` 路由 `0x900B`/`0x900C`；`InitCoreIo` 自动探活 `IPostProcService`；内置 `owned_dps_mgr_` 并在 `CaptureStill` 接线 Stage-1 + `NotifyBgServiceRequestCompleted` 与 RAW16 14-bit UltraRAW 校验；`SubmitConstrainedHighSpeedBatch` 增同步等待并接入 `CamBackendRouter::{OpsConfigureStream,OpsSubmitFrame,SubmitHfrFrameBatch}`；`cam_server_core.cpp` 接入 `dijun_ultraraw_encode_and_verify_dng()` 与 `DIJUN_STILL_FLAG_DEFERRED_STAGE1` 透传；`cam_hfr_slmt_pipeline.{h,cpp}` 基于 `libxnn.so` 反汇编实证完整 7 符号纯 C ABI（`XNNPredictor_create/getInput/getOutput/run/free` + `XNNTensor_mutableDataWithSize/getAddr` 与 `dijun_xnn_c_config` 精确偏移）实现真实调用链及可注入后端；`EmitResultBlobSerialized()` 实发 `BuildWaveC1ExtStatus`; 自动化实证用例与验收结果: **T6 Path C** 端到端验证 `XNNPredictor_*` 7 符号 C API + 异常 CPU 降级；**T11** 端到端验证 `240fps`、`0x900B`/`0x900C`、`CamBackendRouter` 4-req HFR 批提交、RAW16 UltraRAW 与 `DEFERRED_STAGE1` DPS；**T13** 验证 `WaveC1ExtStatus` 输出 `ai_interpolated=1, 240->960fps`)
- **P0-4** (R1 盲审原始缺陷摘要: `test_cam_wave_c1_full_engine.cpp:1182` 与 `wave_c1_evidence.txt:75` 残留宿主机用户目录绝对路径；缺少 `run_anti_drift_gate.py RC=0` 证据; 闭环修复实现（文件与关键机制）: `test_cam_wave_c1_full_engine.cpp` 改用 `DIJUN_SLMT_DLC_DIR` 环境变量 + `bsp_root` 相对路径经 `realpath()` 规范化；`build_and_gate_cam_s2_arm64.py` / `verify_cam_s1_selinux_gate.py` 改用 `Path.home()` + `DIJUN_MAIN_WS`；全量刷新 `wave_c1_evidence.txt` 并实跑 `run_anti_drift_gate.py`; 自动化实证用例与验收结果: 全量 Wave C1 触碰文件扫描宿主机用户绝对路径 **0 命中**；`run_anti_drift_gate.py` **`RC=0`** 原始输出已落盘 `wave_c1_evidence.txt`)
- **P1-1** (R1 盲审原始缺陷摘要: `cam_ext_ctrl_uds.cpp:486` 使用进程全局不安全 `umask()`；8 槽连接池无超时驱逐防慢客户端 DoS；`T3:938` 硬依赖宿主机 `uid=1000`; 闭环修复实现（文件与关键机制）: `cam_ext_ctrl_uds.cpp` 彻底移除 `umask()`，改为 `bind` 后基于 `parent_fd` `AT_SYMLINK_NOFOLLOW` 验明 `S_ISSOCK` -> `fchmodat(parent_fd, leaf, 0660, 0)` -> 二次 `fstatat` 复核 `0660` 再 `listen()`；为 8 槽连接池增加 `last_active_us` 与 `client_idle_timeout_ms`（默认 30s）自动在 `poll` tick 与 `AcceptPendingClients` 驱逐慢/空闲客户端并计入 `idle_clients_evicted`；`T3` 全部客户端改用显式注入 `cred_cfg`（`allow_self_cred=true`）; 自动化实证用例与验收结果: **T3** 零 `uid=1000` 依赖并通过 **T3-DoS** 8 槽满载 80ms 超时自动驱逐验证（`idle_clients_evicted >= 1`，新授权客户端成功连入并 `PING` 返回 0，三模含 TSan 零竞态）)
- **P1-2** (R1 盲审原始缺陷摘要: `RearMaxAllowedFps` 锁死 4K 60fps 未按物理能力放行主摄+5x 4K120；`diag_.vendor_tag_type_mismatches` 与 `diag_.dps_timeouts_reaped` 未递增; 闭环修复实现（文件与关键机制）: `dijun_camera_daemon.cpp` `RearMaxAllowedFps(sensor_id, ...)` 按物理传感器能力放行 Rear Wide（`0/4`）与 5x Tele（`3`）的 `4K@120fps`，同时严格锁定超广角 S5KJN1（`2`）为 `4K@60` / `1080p@120` / `720p@240`；`os4_aidl_hal_backend.cpp` 在 `LookupVerifiedVendorTagTyped` / `ResolveVendorTagTyped` 类型冲突时递增 `diag_.vendor_tag_type_mismatches`，在 `ReapExpiredDpsJobs()` 递增 `diag_.dps_timeouts_reaped`; 自动化实证用例与验收结果: **T11** 断言 Wide(0/4)/Tele(3) 4K120 与 UW(2) 4K60/1080p120/720p240；**T8** 断言 `d8.dps_timeouts_reaped == 2`；**T10** 断言 `d10.vendor_tag_type_mismatches >= 1`)

---

## 三、系统架构与主链数据流

```mermaid
flowchart LR
    OHOS["OHOS Metadata 主通道\n(0x80C10001..0x80C10012)"] --> D["dijun_camera_daemon\n(OHOS musl PIE)"]
    UDS["cam_ext_ctrl.v1 兜底 UDS\n(SO_PEERCRED 含1013 + fchmodat 0660)"] -->|"OnExtCtrlStateChanged"| D
    D -->|"8槽零拷贝 DMA-BUF + Fence"| PREV["异步预览线程 (~30fps 零黑屏)"]
    D -->|"8槽零拷贝 DMA-BUF + Fence"| VID["高速录像直通 + SLMT 4x\n(libxnn.so C ABI / AI 插帧)"]
    D -->|"cam.v1 IPC"| ROUTER["xring_cam_host\n(CamBackendRouter + Os4AidlHalBackend)"]
    ROUTER -->|"动态 getVendorTags() 126项\n240fps + 4-req HFR Batch"| PROV["OS4.0.5.0 Camera Provider"]
    ROUTER -->|"InitCoreIo 自动探活\nIPostProcService + IBGService"| DPS["owned_dps_mgr_\n(Stage-1/2 + 超时回收)"]
    ROUTER -->|"0x900B/0x900C + DNG 1.4 自验"| URAW["14-bit UltraRAW 引擎"]
    ARB["<120ms 仲裁协调器\n(HMOS <-> Android Container MiuiCamera)"] --> ROUTER
    ARB --> DPS
```

---

## 四、二进制静态实证摘要（OS4.0.5.0 原厂资产）

1. **`librcam_metadata.so`（`430,488 B`）**：标准表 `VA 0x58078..0x5b47f`（333 项）+ VendorTag 表 `VA 0x5b480..0x66d5f`（986 项），合计 `1319` 项；`camera_vendor_tags_truth.conf` 扩至 `126` 条（+94），零硬编码整数 ID。
2. **`libxnn.so` 纯 C API 反汇编实证（`vendor/xring/ai/mnne/xnn/c_api/XnnPredictor.cc`）**：
   - 导出符号：`XNNPredictor_create` (`0x13c228`)、`XNNPredictor_getInput` (`0x13d434`)、`XNNPredictor_getOutput` (`0x13d4cc`)、`XNNPredictor_run` (`0x13d564`)、`XNNPredictor_free` (`0x13e3ac`)、`XNNTensor_mutableDataWithSize` (`0x13f900`)、`XNNTensor_getAddr` (`0x13f998`)；
   - `XnnCConfig` 精确二进制偏移（`0x13c260..0x13c974`）：`+0x00 power_mode`、`+0x04 target_type (5=NPU)`、`+0x08 threads (1..3)`、`+0x0c precision (1)`、`+0x10 model_file[256]`、`+0x110 model_buffer`、`+0x118 model_buffer_size`、`+0x130 dmabuf_name`（已用 `static_assert` 静态锁定）。
3. **`xmi_slmt_4x_{1080p,720p}.dlc`**：`5,616,060 B` / `5,077,772 B`，`NNiM` v1.1 头，`input_y`/`input_uv` -> `out_y_relu`/`out_uv_relu`。
4. **`IPostProcService` / `IBGService` 与 `RCamControlSettings.txt`**：`0x0001` ConstrainedHighSpeed、`0x9002` AlgoDualSAT、`0x900B` AlgoUltraRaw、`0x900C` AlgoManualHdUltraRaw、`SupportedBPP=0x0E`、`UltraRawFeatureMask=0x1367`。

---

## 五、R2 实跑确定性构建与门禁汇总

- **ARM64 双遍确定性构建（`R1 == R2`，跨不同路径长度与 `TZ=UTC` vs `TZ=Etc/GMT-8`）**：
  - `dijun_camera_daemon`（`342,968 B`）：`7a9abfd53257c02936315163be13e35cf601fed03ccd415b19eaf1b5f76e4702`
  - `xring_cam_arbiter_stub`（`366,000 B`）：`d44cc40ff58c17824abae0575ddfe3e21f4284a71471b434f1b81978dd3a307a`
  - `xring_cam_host`（`607,264 B`）：`552bf18209f65c6a90f481f67409038947280ce12fb58c7b22cbf1a166adce3f`
- **SELinux 18-CIL 4 变体门禁（`selinux_delta_wave_c1_cam_ext_ctrl.cil` SHA-256 `052d54233a308c8029a97e72010e61c7ab1535f168a98a9a0014bb316b855b4c`）**：
  - Retail NO-N：`371/27 (+0/+0)`；Dev NO-N：`645/37 (+0/+0)`；4 变体 `R1 == R2` 且 `split == merged`；
  - 4 变体 AVTAB 全部 `POS=107/107 ALLOW`（含 `camera_service -> cameradaemon unix_stream_socket connectto/read/write`）、`NEG=32/32 DENY`、`MUST_DENY=87/87 DENY`。
- **仓库防漂移门禁**：`PYTHONDONTWRITEBYTECODE=1 python3 -B research/ledger/run_anti_drift_gate.py` -> `[ANTI_DRIFT_GATE_PASS] rc=0`。
