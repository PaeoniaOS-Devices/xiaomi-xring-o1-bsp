[English](WAVE_C4_REPORT.md) | **简体中文**

# dijun 相机终局 Wave C4（决策 3B 物理清退旧桥与 CPU 假算法 + xr_tuning 归位 + 0 进程回收压实）终局交付报告

- **日期**：2026-12-25 CST
- **隔离分支**：`kettu/wave-c4-neon-xhigh-os4-hal-bridge-cpu-xr`（仓库 `src/xiaomi-dijun-bsp`，基于 Wave C1 `78f6409c` + Wave C2 `d6db03d9` + Wave C3 `5f3b0e28`；含 R1 初始提交 `4293e50ba60b` 与本轮 R1 红队盲审根治提交）
- **独占写域**：严格限定于 `bsp/camera-daemon/`（零触碰 `bsp/paeonia-fusion/`、`bsp/peripherals/`、`bsp/sidecar-face-misa/`、`bsp/r4p8-m1-gallery-media/`、`bsp/Android Container-s2-donor130/`、`bsp/vpu-bridge/` 解码核、`WORKFLOW-STATE.md`、`LEASES.md` 或任何其他仓库）
- **基线与定级**：`dijun`（Xiaomi 15S Pro / XRING O1 / `25042PN24C` / HarmonyOS 7.0 `.130 SP10` / Linux `6.18.67-4k` / `Enforcing=1` / 仅限机主私有 `SEEDED` / 严格维持 **`Alpha 1`**）
- **状态声明**：**纯离线 `offline` 验收（`PATCHED_OFFLINE / PACKED != LIVE_ACCEPTED`）**，未执行任何 ADB/HDC 真机读写命令；上机验真与 `pre-C4` 回滚统一交由持锁主对话按 [CAMERA_FINAL_LIVE_AB_CHECKLIST.md](CAMERA_FINAL_LIVE_AB_CHECKLIST.md) 排窗执行
- **原始实跑证据**：[wave_c4_evidence.txt](wave_c4_evidence.txt)

---

## 一、核心结论与四波联合离线门禁总表

Wave C4 严格按 `PLAN-ANCHORS.md`（私有工作区锚点清单） 域 1 与蓝图决策 3B 完成四大收官任务，并在 R1 独立红队盲审（针对 `4293e50ba60b`）后原地根治全部 **1 项 P0 + 4 项 P1** 缺陷，实现生产代码 **100% 收敛至单一真引擎 `Os4AidlHalBackend`**（零旧桥代码、零旧桥二进制符号、零手写 CPU 假后处理算法、零宿主机路径与间隔号残留），全栈四波（C1 + C2 + C3 + C4）联合离线回归门禁全绿通过：

| 验收维度 | 状态 |
| :--- | :---: |
| **1. 物理清退旧单流 RCI 桥与 CPU 软... | PASS |
| **2. 精准切除 `cam_server_core.cpp... | PASS |
| **3. `xr_tuning/*.bin` 资产归位与... | PASS |
| **4. 静止待机 0 进程 + 在途 DPS 延... | PASS |
| **5. `bsp/camera-daemon` 全量 25/25... | PASS |
| **6. OHOS/Bionic ARM64 双遍 `R1==R2... | PASS |
| **7. SELinux 严苛 NO-N 与 `neverall... | PASS |
| **8. Wave C3 + Wave C2 四波联合零回... | PASS |
| **9. 仓库防漂移与卫生门禁** | PASS |

**Table Notes**

- **1. 物理清退旧单流 RCI 桥与 CPU 软 LUT 文件** (实测结果: 物理删除 `os4_hal_bridge.{cpp,h}`（`10,703 + 811 = 11,514` 行）与 `hald8_color_lut_pipeline.{cpp,h}`（`2,927 + 264 = 3,191` 行），纯公共结构体与轻量辅助抽离至 `cam_hal_types.h`（`245` 行）+ `cam_hal_utils.cpp`（`991` 行）；`CamBackendRouter` / `cam_provider_sidecar_ctrl` / `camera_provider.conf` 对 `legacy_rci` / `legacy_os4_bridge_keep` / `enable=0` 全链路 Fail-Closed 拒绝；全部 5 枚 ARM64 产物 `llvm-nm` + `strings` 扫描 **`nm_legacy=0, str_legacy=0`**)
- **2. 精准切除 `cam_server_core.cpp` 四类 CPU 假算法** (实测结果: 物理切除椭圆 CPU 假虚化、4 帧加权 CPU 假夜景、CPU 软套 LUT/滤镜/20x 锐化、原生 `0x21` BLOB JPEG 解码后重编旁路（`cam_server_core.{h,cpp}` 净删 **`-6,796` 行**）；100% 无损保留 `jpeg_encoder.cpp` 真抓拍主链、`b000044 R6` 50MP UV 尾段与 1080p60 修复、Wave C1 126 VendorTag/HFR240+SLMT/UltraRAW+DPS/UDS/仲裁与 Wave C3 `CameraProfiles.json`)
- **3. `xr_tuning/*.bin` 资产归位与 `ft == 1` 机械门禁** (实测结果: `extract_and_pack_camera_mivi_erofs.py` 实现 `extract_and_verify_xr_tuning_from_odm_img()` 与 `--verify-xr-tuning-only` 且强制校验每项普通文件 **`ft == 1`**（拒绝软链/非普通文件）；`verify_camera_mivi_closure_gate.py` 实现 `verify_xr_tuning_consolidation_closure()`；真实 OS4 `odm.img` vs `camera_os4050_assets.erofs` vs `sidecar_m4_unified.erofs` 字节级核验 **`6/6` `odm_ft=1, cam_ft=1` SHA-256 逐字节一致（`16,175,160 B / 15.43 MiB`）**、`sidecar_residuals=0`、Sidecar 音频/VPU 资产零触碰)
- **4. 静止待机 0 进程 + 在途 DPS 延后回收 + 惰性 UDS 并发安全** (实测结果: `Os4AidlHalBackend` / `CamBackendRouter` / `DijunCamServerCore` / `DijunCamClientSession` / `DijunCamSessionCtrl` 全链路接入活跃 DPS 门控（`Close()` 不杀在途二段式 DPS，完成/失败/超时自动释租断连归 0，延后期间重开相机安全复用）；移除 `main()` 启动抢连，只读查询与 `EntireCloseDevice` 无活跃会话与 DPS 时立即 `DisconnectIfIdle()` 归 0，`inflight_rpcs_` 护栏保证 8 线程并发零 EBADF/断连竞态；新编 `test_cam_wave_c4_legacy_purge_and_reap.cpp`（**`174/174`**）三模全绿（`fd_delta=0`）)
- **5. `bsp/camera-daemon` 全量 25/25 份现役测试全绿** (实测结果: S1（3 套件 x 3 模 + 4 Sidecar ASan 回归）+ S2（**6 套件 x 3 模 = 18/18**，含 `cam_s1_s2` `631/0`、`torch_deadlock` `252/0`、`wave_c1` `286/0`、`wave_c4` `174/0`、迁回 `b000026_t5` 与 `fix_r8_r7`）+ 其余 14 份 C/C++ 单测 x 3 模（42/42，含 `b000044 R6` `74/0`、`b000044_2` `116/0`、`b000043` `169/0`、`b000037` `2473/0`、`b000036` `558/0`、`b000035` `210/0`、`b000034` `344/0`、`p1_11_cam_reap` `40/0` 等）+ 3 份 Python 门禁（`20/20`, `8/8`, `7/7`）**全量 25/25 零遗漏、零失败、全部 `fd_delta=0`**)
- **6. OHOS/Bionic ARM64 双遍 `R1==R2` 与体积瘦身** (实测结果: 5 枚 ARM64 二进制全通过 `R1==R2`、`BTI=1`、`PAC=1`、`RWX=0`、`HOME_LEAK=0`、`TEST_EXPORTS=0`、`LEGACY_BRIDGE_REFS=0`；`xring_cam_arbiter_stub` `366,000 B -> 110,064 B`（**-69.9%**），`xring_cam_host` `607,264 B -> 361,824 B`（**-40.4%**）)
- **7. SELinux 严苛 NO-N 与 `neverallow +0`** (实测结果: `verify_cam_s1_selinux_gate.py` 18-CIL（含 `selinux_delta_wave_c1_cam_ext_ctrl.cil`：`POS=107/107, NEG=32/32, MUST_DENY=87/87`）4 变体 `R1==R2 & split==merged`，Retail `371/27 (+0/+0)`、Dev `645/37 (+0/+0)`)
- **8. Wave C3 + Wave C2 四波联合零回归** (实测结果: Wave C3：`test_cam_hap_mod_e2e_gates.py` **`6/6 OK`** + `build_and_gate_cam_hap_native.py` 5 模 **`163/163 fd_delta=0`** + `libdijun_cam_ext_napi.so` ARM64 `R1==R2`；Wave C2（真实 `libxring_vpu_vcmd`）：`test_cam_wave_c2_vpu_enc_spatial_dap` **`243/243`** + `test_cam_wave_c2_omx_ipc_e2e` **`42/42`** + `test_r4p10_s2_codec_caps_honesty` **`26/26`** 三模全绿)
- **9. 仓库防漂移与卫生门禁** (实测结果: `PYTHONDONTWRITEBYTECODE=1 python3 -B research/ledger/run_anti_drift_gate.py` **`RC=0`**（`violations=0, errors=0`）；全变更扫描零宿主绝对路径、零间隔号、零二进制资产入 Git)

---

## 二、R1 独立红队盲审（1 P0 + 4 P1）逐项根治闭环表

| 编号 | 盲审发现缺陷 |
| :---: | :--- |
| **P0-1** | Close()` 未检查在途 DPS... |
| **P1-1** | main()` 启动无条件抢连 +... |
| **P1-2** | 负测口径虚报 + `extract_a... |
| **P1-3** | CAMERA_FINAL_LIVE_AB_CHEC... |
| **P1-4** | 清理旧桥单测时误删 2 份非... |

**Table Notes**

- **P0-1** (盲审发现缺陷: `Close()` 未检查在途 DPS 即释租断连，直接杀死二段式后台 DPS; 根治方案与精确修改落点: `Os4AidlHalBackend` 新增 `ActiveDpsJobCount()` 与 `deferred_idle_reclaim_pending_`，`ReleaseIdleLease()` 在活跃 DPS 时仅清理前台预览流并返回 `-EBUSY` 延后释租；`CamBackendRouter` 透传 `OpsActiveDpsJobs`；`DijunCamServerCore` 为 `DpsJob` 增加 `deadline_ms`、`ReapAndCountActiveDpsJobsLocked()`、`HandleDpsProcess()` 终结即自动释租、`OnClientClosed()` 仅解绑 `owner_fd` 不杀活跃 DPS 且由 `TickWatchdog` 周期超时兜底；`DijunCamClientSession::ProcessImageStage2()` 改为 `require_session=false, auto_connect=true` 并追踪客户端待处理 DPS；`DijunCamSessionCtrl` 接入 `DijunImageProcessServiceImpl/SessionImpl` 生命周期及惰性单次 `CLOCK_MONOTONIC` 超时回收线程（`OpenCamera` 延后期间安全取消复连，析构 `DetachClient()` 严格 `pthread_join` 防 UAF）; 三模 / 门禁实证结果: `test_cam_wave_c4_legacy_purge_and_reap` T5a/T5b/T5c/T5d/T5e（正常完成自动归 0、延后期间重开复用、失败自动归 0、超时自动归 0、`Os4AidlHalBackend` `dps_mgr_` 门控）Normal + ASan/UBSan/LSan + TSan 全绿（`174/174 fd_delta=0`）)
- **P1-1** (盲审发现缺陷: `main()` 启动无条件抢连 + 只读查询/`EntireCloseDevice` 未释 UDS（违 A10）+ 8 线程并发断连竞态伤及在途 RPC; 根治方案与精确修改落点: 移除 `dijun_camera_daemon.cpp:main()` 中的 `(void)cam_client.Connect();`；`DijunCamClientSession` 新增 `inflight_rpcs_` 计数、`SendAndWaitRpc(..., auto_connect=true)` 原子建连、新会话 `session_id_` 在释放 `inflight_rpcs_` 前持锁落盘以及 O(1) 非阻塞 `DisconnectIfIdle()`；`GetCameraIds` / `GetCameraAbility` 尾端调用 `MaybeDisconnectIdleAfterQuery()`，`EntireCloseDevice` / `Close` / `~DijunCameraDeviceImpl` / `OpenCameraInternal` 失败路径统一走 `FinishCameraCloseAndUnlock()`; 三模 / 门禁实证结果: `test_cam_wave_c4_legacy_purge_and_reap` T6（静态断言 `main()` 零抢连、冷启 0 连接、查询与 `EntireCloseDevice` 归 0、**8 线程 x 40 轮高频并发 Query/Open/Close/EntireCloseDevice + DisconnectIfIdle 压测**零失败、零数据竞争、`fd_delta=0`）三模全绿)
- **P1-2** (盲审发现缺陷: 负测口径虚报 + `extract_and_pack_camera_mivi_erofs.py` 未强校验 `ft == 1`; 根治方案与精确修改落点: `audit_xr_tuning_consolidation_erofs()` 强制校验 `odm.img` 与 `camera_os4050_assets.erofs` 内每项 `xr_tuning` 均为普通文件 `ft == 1` 并拒绝任何非普通文件/软链及多余项；`test_17_wave_c4_xr_tuning_consolidation_guard` 实跑补齐全部 **6 项可执行负测**：① 缺 1 文件、② Sidecar 残留、③ SHA-256 篡改、④ 非 `0644` 权限（`0o666`）、⑤ staging 目录软链、⑥ 真实 `mkfs.erofs` 含软链 `ft=7` 镜像被 `audit_xr_tuning_consolidation_erofs()` 拒绝; 三模 / 门禁实证结果: `test_r8_r10_cam_s1_mivi_closure_gate.py` `20/20 OK`；真实 EROFS 审计输出 `odm_ft=1, cam_ft=1` `6/6` 逐字节一致)
- **P1-3** (盲审发现缺陷: `CAMERA_FINAL_LIVE_AB_CHECKLIST.md` 缺可执行 `pre-C4` 回滚入口; 根治方案与精确修改落点: 补齐第四节《可执行 `pre-C4` 回滚入口与回滚后双哨兵验真》：入口 A（Bootloader 双哨兵对齐 `getvar product == dijun` x2 + 备用槽切换 / 小分区置前 `super` 置末同步回刷）、入口 B（开发期 `MS_BIND` 热绑无损卸载）与回滚后强制双哨兵验真命令; 三模 / 门禁实证结果: 全文零宿主机路径、零间隔号、严守 `PACKED != LIVE_ACCEPTED` 与单锁纪律)
- **P1-4** (盲审发现缺陷: 清理旧桥单测时误删 2 份非旧桥现役核心单测; 根治方案与精确修改落点: 从 `5f3b0e28` 完整迁回 `test_b000026_t5_camera_fps_torch_ipc_exif.cpp`（Torch gamma=2.2/热限/12ms 防抖/TSan 串行、FPS `[24,30]`/HFR240/60fps/Pro 250ms、EXIF 2.32、BufferProducer 持久化 mmap/SWAR NV21+P010/DMTA/TSan、全量变焦路由与首启未挂载泊车）与 `test_fix_r8_r7_cam_color_video_thumb_20261217.cpp`（ColorStyle 编解码与切模式重置、8 场景视频色度零反转、QuickThumb `0x30000003==0` 与 7 角度 `dataRotation`、YUV 抓拍及 TSan 压测），彻底剥离 `os4_hal_bridge`/`hald8_color_lut_pipeline` 并接入 `build_and_gate_cam_s2_arm64.py` 官方三模门禁; 三模 / 门禁实证结果: 两份迁回单测全部在 S2 三模（Normal + ASan/UBSan/LSan + TSan）全绿通过，strict `fd_delta=0`)

---

## 三、终局单引擎架构与 0 进程 / 延后 DPS 回收状态流

```mermaid
flowchart LR
    HAP["改造 Camera.hap (Wave C3)\n44特权 + 经典胶片色彩 (Classic Film LUT)相框水印"] -->|"OHOS Metadata + @dijun_cam_ext_ctrl_v1"| D["dijun_camera_daemon\n(启动0连接 / 惰性建连 / DisconnectIfIdle)"]
    D -->|"8槽零拷贝 DMA-BUF\n预览异步 + 录像直通/SLMT AI插帧"| VPU["Wave C2 高规格编码链\n4K120/240fps/8K30/空间音效P8.4"]
    D -->|"cam.v1 (无活跃会话且无DPS即断)"| HOST["xring_cam_host\n(单引擎 CamBackendRouter -> Os4AidlHalBackend)"]
    ARB["dijun_hald8_color_cam_arbiter\n(<120ms 仲裁, 让渡即断UDS)"] -->|"Route B 互斥"| HOST
    HOST -->|"Layer-4 按需租约\n(活跃DPS延后释租, 终结/超时归0)"| L4["cam_provider_sidecar_ctrl\n(空闲超时回收 -> 0进程/0僵尸/卸载binderfs)"]
    L4 -->|"隔离 /dev/cam_binderfs"| PROV["OS4.0.5.0 Camera Provider\n79 MIVI + 15 suite + 6 xr_tuning(ft=1)"]
```

---

## 四、四大任务手术实证与字节级对账

### 4.1 物理删除旧单流 RCI 桥与 CPU 软 LUT 管线（决策 3B）

- **抽离纯净公共契约**：从原 `os4_hal_bridge.h` 仅抽离公共 ABI 结构体、XRING `private_handle` 校验、异步信号安全诊断工具、NV12/P010 亮度统计与空闲 dToF 断电保护至 `cam_hal_types.h`（`245` 行）与 `cam_hal_utils.cpp`（`991` 行）。
- **物理删除生产旧桥与 CPU 假 LUT 文件（4 份，合计 `14,705` 行）**：`os4_hal_bridge.cpp`（`-10,703`）、`os4_hal_bridge.h`（`-811`）、`hald8_color_lut_pipeline.cpp`（`-2,927`）、`hald8_color_lut_pipeline.h`（`-264`）。
- **配置与路由器单一真引擎收口**：`camera_provider.conf`、`cam_backend_router.{h,cpp}`、`cam_provider_sidecar_ctrl.{h,c}`、`xring_cam_host.cpp`、`xring_cam_arbiter_stub.cpp` 与 `build_and_gate_cam_s{1,2}_arm64.py` 全部锁定纯 `Os4AidlHalBackend` 单引擎并做 ELF 符号/原始字符串零残留强拦截。

### 4.2 精准切除 `cam_server_core.cpp` 四类 CPU 假后处理算法

- `cam_server_core.{h,cpp}` 净减 **`-6,796` 行**，彻底物理切除：① 手写 CPU 径向椭圆假虚化；② 手写 CPU 4 帧加权假夜景；③ 手写 CPU 软套 LUT/滤镜/20x 锐化；④ 原生 `0x21` BLOB JPEG 解码后软编重压缩旁路。
- 100% 完整保留 `jpeg_encoder.cpp` 真 50MP/抓拍编码与无损 EXIF 注入、`b000044 R6` 50MP UV 尾段检测与 1080p60 修复、Wave C1 126 VendorTag/HFR240+SLMT（明标「AI 插帧」）/UltraRAW+DPS/UDS/仲裁主链与 Wave C3 `CameraProfiles.json`。

### 4.3 `xr_tuning/*.bin` 资产归位与真实字节口径对账

- **口径说明**：历史蓝图约 `18.16 MiB` 对应 R8-r9 时期 Sidecar 内散落的 25 个相机目录文件总占用；经字节级实证 OS4.0.5.0 原厂 `odm.img:/etc/camera/xr_tuning/`，全量规范 `xr_tuning/*.bin` 共 **6 枚**，原始总计 **`16,175,160 B`（`15.43 MiB`）**，现已 6/6 普通文件（`odm_ft=1, cam_ft=1`）逐字节归位 `camera_os4050_assets.erofs`，`sidecar_m4_unified.erofs` 残留 **`0`**，非相机 Sidecar 目录（`/vendor/lib64:237_entries`、`/vendor/etc:40_entries`）完好无损：

| 文件名（`odm/etc/camera/xr_tuning/`） | 字节数 (B) | `odm_ft / cam_ft` | OS4 `odm.img` == `camera_os4050_assets.erofs` SHA-256 |
| :--- | ---: | :---: | :--- |
| `xr_default.bin` | `203,416` | `1 / 1` | `98eb0ec16bb0e0f2be7b21711e14d65cb2db3f1e378b0ad8c0b0e292ec63f798` |
| `xr_dijun_ofilm_imx858_tele.bin` | `233,371` | `1 / 1` | `8d38b7759a37bf3457ebb91cb760f92104e81fa893ffa3e21d0b1b0a87edd72b` |
| `xr_dijun_ofilm_ovx9100_wide.bin` | `6,985,044` | `1 / 1` | `71bfcb4c10c96b6b6e6f52ed56fd6c11756d7d0a8d35aaffe665c958e6fde033` |
| `xr_dijun_ofilm_s5kjn1_ultra_wide.bin` | `3,901,020` | `1 / 1` | `8ca06d54550d37a86b8f65e2c753f85ec2bf94aac400a8aafd6571defa154d6a` |
| `xr_dijun_semco_imx858_tele.bin` | `3,483,695` | `1 / 1` | `04519ddd41386485628247573f3a1792c8bb50b40e3635ac3e94a04e653fcf3c` |
| `xr_dijun_sunny_ov32b_front.bin` | `1,368,614` | `1 / 1` | `c8faaa1918915cf04c5e40095a630709f91cc7214d2716940738fcf46ad98f1d` |
| **合计（6/6 逐字节一致，Sidecar 残留 0）** | **`16,175,160`** | **`6/6 ft=1`** | **`15.43 MiB` raw** |

- `tests/test_r8_r10_cam_s1_mivi_closure_gate.py`（`test_17_wave_c4_xr_tuning_consolidation_guard`）实跑覆盖正测 1 项 + 负测 **6 项**（与代码 100% 逐项一致）：① 缺失规范 bin（`run_missing_xr_tuning_bin_negative_test`）；② Sidecar 残留 `xr_default.bin`；③ SHA-256 内容篡改；④ 非 `0644` 权限（`0o666`）；⑤ staging 目录软链替换；⑥ 真实 `mkfs.erofs` 构建含软链（`ft=7`）EROFS 镜像并被 `audit_xr_tuning_consolidation_erofs()` 显式拒绝。

---

## 五、单测全量清单与 ARM64 确定性产物对照

### 5.1 现役单测（25/25 全绿）与废弃旧桥测试清退登记

- **新增 Wave C4 专属单测（1 份）**：`tests/test_cam_wave_c4_legacy_purge_and_reap.cpp`（T1 旧桥清退与配置门禁 + T2 零 CPU 假算法 + T3 Layer-4 0 进程/0 僵尸/0 UDS 压测 + T4 `xr_tuning` 契约与卫生 + T5 在途 DPS 延后回收 5 子场景 + T6 惰性启动/查询与 `EntireCloseDevice` 归 0 及 8 线程高频并发压测，三模 **`174/174 fd_delta=0`**）。
- **迁回脱离旧桥的核心现役单测（2 份，已接入 S2 官方三模门禁）**：`test_b000026_t5_camera_fps_torch_ipc_exif.cpp`、`test_fix_r8_r7_cam_color_video_thumb_20261217.cpp`。
- **其余现役单测（22 份）**：S1（2 份 C）+ S2（3 份 C++：`b000027_t2`、`b000028_t2`、`wave_c1`）+ Extra 14（14 份 C/C++）+ Python（3 份），合计 **`bsp/camera-daemon/tests/` 25/25 份全量覆盖且全部三模/门禁全绿**。
- **物理删除的纯旧桥/旧 CPU LUT 历史废弃测试与工具（23 份，合计 `30,318` 行，零残留断编译目标）**：
  - `tests/mock_rcam_live_provider.cpp` (`2,666`), `test_cam_500x_stress.cpp` (`663`), `test_fix_camera_video_cam_20261206.cpp` (`593`), `test_fix_r3_camera_slowmo_profile_20261207.cpp` (`1,730`), `test_fix_r3p1_f1_camera_slowmo_watchdog_tof.cpp` (`1,297`), `test_fix_r3p2_d_camera_slowmo_and_watchdog.cpp` (`1,063`), `test_fix_r3p3_c_camera_slowmo_240_meta.cpp` (`509`), `test_fix_r3p5p5_f3_camera_zoom_and_sensor.cpp` (`713`), `test_fix_r4_a4_camera_slowmo_xmage_night_zoom.cpp` (`1,291`), `test_fix_r4p8_c1_camera_smooth_zoom_relay.cpp` (`2,314`), `test_hald8_color_lut_8x8_and_sat120.cpp` (`3,617`), `test_mod05_cam_watchdog_selfheal.cpp` (`1,224`), `test_mod05_closure_spec_slowmo_doc.cpp` (`1,481`), `test_p0_d_camera_sat0x9002_and_unattached.cpp` (`632`), `test_postw48_cam_hald8_color.cpp` (`1,721`), `test_r2_t4_camera_night_video.cpp` (`1,044`), `test_w42_camera_hw_stream.cpp` (`1,410`), `test_w43_p0_camera_fix.cpp` (`1,554`), `test_w46_cam_pro_aiawb.cpp` (`1,301`), `test_w49b_t2_cam_hdr_modes.cpp` (`847`), `test_w49f_t3_camera_full.cpp` (`1,010`), `test_w49g_t3_camera_live.cpp` (`954`), `tools/build_and_verify_w46_cam.py` (`684`)。
- **相对基线 `5f3b0e28` 总净缩减**：毛删 `55,438+` 行、含迁回 2 份单测与 R1 并发/DPS 门控后净减 **`~47,000+` 行**。

### 5.2 OHOS/Bionic ARM64 双遍确定性产物（`R1 == R2`）

| ARM64 产物 | 体积 (B) | 对比 Wave C1 瘦身 |
| :--- | ---: | :---: |
| `dijun_cam_provider_ctl` | `65,528` | 基线持平 |
| `dijun_sidecar_init` | `456,560` | 基线持平 |
| `dijun_camera_daemon` | `352,720` | 含 DPS+惰性并发 |
| `xring_cam_arbiter_stub` | `110,064` | **`-69.9%`** (`-256 KB`) |
| `xring_cam_host` | `361,824` | **`-40.4%`** (`-245 KB`) |

**Table Notes**

- `dijun_cam_provider_ctl` (`R1 == R2` SHA-256: `a2b07f5c30e865f32eec50d37303d83b4ce0faea8b1385ad0d27a1a5eda624ab`; 安全与零旧桥门禁: `BTI=1 PAC=1 musl_miss=0 nm_legacy=0 str_legacy=0 home=0`)
- `dijun_sidecar_init` (`R1 == R2` SHA-256: `212b690b2da641e24a3ffc4c8ef470cb615a22841b93c4953551a0a182e0b0dd`; 安全与零旧桥门禁: `BTI=1 PAC=1 nm_legacy=0 str_legacy=0 home=0`)
- `dijun_camera_daemon` (`R1 == R2` SHA-256: `7c79a7f09c656bb141314075c24873653113b0dfe971b241c243322527b2f96a`; 安全与零旧桥门禁: `BTI=1 PAC=1 RWX=0 test_exp=0 nm_legacy=0 str_legacy=0 home=0`)
- `xring_cam_arbiter_stub` (`R1 == R2` SHA-256: `786847cfdd42ef58e4f049f828e475ac6c74b19af694c498f88ac8e0974b86d4`; 安全与零旧桥门禁: `BTI=1 PAC=1 RWX=0 test_exp=0 nm_legacy=0 str_legacy=0 home=0`)
- `xring_cam_host` (`R1 == R2` SHA-256: `bd27e1436352c602a509cb4280cd776285161bc770e54f8009ca56aba2e71100`; 安全与零旧桥门禁: `BTI=1 PAC=1 RWX=0 test_exp=0 nm_legacy=0 str_legacy=0 home=0`)

---

## 六、诚实边界与外域只读发现

1. **离线边界**：本工位严格纯离线 `offline`，`PATCHED_OFFLINE / PACKED != LIVE_ACCEPTED`；全部实硅画质、4K120/240fps/8K30 真实帧率、AI 4x SLMT 插帧效果、动态 HDR封装、`<120ms` 仲裁体感、退场 0 进程回收与 `Enforcing=1` 零 AVC 均待真机按 [CAMERA_FINAL_LIVE_AB_CHECKLIST.md](CAMERA_FINAL_LIVE_AB_CHECKLIST.md) 逐项实测签收。
2. **外域只读发现（严格未触碰，仅登记供后续跟进）**：`bsp/Android Container-s2-donor130/cam-bridge/scripts/build_and_verify_s2_w2.py:187` 仍存在对 `os4_hal_bridge.cpp` 的旧编译引用，`bsp/MODULE-PROVENANCE.json` 含历史溯源条目；因均位于本工位独占写域 `bsp/camera-daemon/` 之外，按硬红线严格零修改。
3. **验证期真实缺陷自愈记录**：
   - R1 初始验收中根治了 `test_cam_wave_c4_legacy_purge_and_reap.cpp` T3a 的 Linux 每线程 `PR_SET_PDEATHSIG(SIGTERM)` 竞态；
   - R1 整改验收中自检捕获并根治了两处真实边界缺陷：① `DijunCamSessionCtrl::CompletePendingDps()` 在闲置状态下直接收到未知 `ProcessImage()` 后须无条件调用 `DisconnectIfIdle()` 归 0；② `Os4AidlHalBackend::Shutdown()` 调用 `dps_mgr->CancelAllPending(-ECANCELED, 0ULL)` 避免析构期回调已出作用域的外部 `transport_ops_.now_us`（ASan `stack-use-after-scope` 实证拦截并根治）。
