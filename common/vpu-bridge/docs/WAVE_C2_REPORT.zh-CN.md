[English](WAVE_C2_REPORT.md) | **简体中文**

# Wave C2 报告（CAM-S4 高规格编码链与动态 HDR封装解封，含 R1 返修闭环）

- 分支：`kettu/wave-c2-helium-xhigh`
- 历史基线：`816b47a50416f409e2a10c2fb1648464fee532d5` -> R1 初版提交：`a7407026459e12eed556acc2402e16a65a79ad4` -> R1 返修提交：`a0f60485d9d066b8dabbd9f96884f5294cf9e328`（保留全部历史供 R3 复审，不 amend）
- 作用域：独占 `bsp/vpu-bridge/`（零触碰 `dijun_vpu_hw_dec.c`、`bsp/camera-daemon/`、`bsp/paeonia-fusion/`、`WORKFLOW-STATE.md`、`LEASES.md` 或其他仓库）
- 验证模式：纯离线 `offline`（未执行任何 ADB/HDC 真机操作）
- 原始证据：[wave_c2_evidence.txt](wave_c2_evidence.txt)

## 1. R1 独立红队盲审返修逐项闭环表（4 P0 + 3 P1）

| 编号 | 级别 |
| :--- | :--- |
| P0-1 | P0 |
| P0-2 | P0 |
| P0-3 | P0 |
| P0-4 | P0 |
| P1-1 | P1 |
| P1-2 | P1 |
| P1-3 | P1 |

**Table Notes**

- P0-1 (原缺陷摘要: 新增扩展索引与 `set_dyn_hdr_rpu` 在 OMX/IPC 均零调用，缺 `c2.xring.spatial_dap.encoder` 路由/桥接; 闭环修复（文件与关键逻辑）: `dijun_vpu_proto_v2.h` 新增 `OP_SET_DYN_HDR_RPU(12)`、`OP_QUERY_THERMAL(13)` 及对应 16B/16B/40B 线协议结构体；`dijun_vpu_ipc_server.c` 接通 `VPU_JOB_SET_DYN_HDR_RPU`/`VPU_JOB_QUERY_THERMAL` 及 `handle_*`（并修复 E2E 实测捕获的 `submit_job_timed` 漏拷回 `job->thermal_resp` 缺陷）；`dijun_vpu_codec_vdi.{h,c}` 与 `vpu_codec_vdi.map` 新增并导出 `dijun_vpu_client_set_dyn_hdr_rpu`/`dijun_vpu_client_query_thermal` 及 `OMX_EXT_DIJUN_{SPATIAL_DAP_ENC_CONFIG,THERMAL_STATE}`；`libomx_core_vpu.c` 注册 `c2.xring.spatial_dap.encoder`（默认 P010/Main10/BT.2020/HLG/P8.4），接通 `GetParameter`/`SetParameter`/`GetConfig`/`SetConfig`/`GetExtensionIndex`、`ensure_vpu_session_locked` 与帧前 `OP_SET_DYN_HDR_RPU` 下发；`Flush` 清理暂存 RPU；严守零改动 `dijun_vpu_hw_dec.c`; 实测验证: `test_cam_wave_c2_omx_ipc_e2e` 三模 `39/39` 全绿（含 `FBD #0` 32B CSD + `FBD #1` `SYNCFRAME` + CRC32 合规 P8.4 `NAL_UNSPEC62`）；`llvm-nm` 确认 `libdijun_vpu_codec_vdi.z.so` 导出两新符号)
- P0-2 (原缺陷摘要: `7680x4320` 硬限拒绝 `8192x4320` 及竖屏 8K（`4320x7680`/`4320x8192`）; 闭环修复（文件与关键逻辑）: `dijun_vpu_hw_probe.c` 保留 `cached_caps.enc_max_width==7680`（保 `MOD03` 契约），在 `session_create` 针对 8K 融合编码器按长短边解锁 `(8192,4320)`；`dijun_vpu_hw_rpu.c` `dijun_vpu_dyn_hdr_validate_enc_cfg` 同步改为长短边 `max_dim<=8192 && min_dim<=4320`; 实测验证: `test_cam_wave_c2_vpu_enc_spatial_dap` 验证 `8192x4320`、`4320x7680`、`4320x8192` 全通过，`8194x4320`/`4322x8192` 拒绝 `-EINVAL`)
- P0-3 (原缺陷摘要: (a) L4 `-ESHUTDOWN` 丢失 `THERMAL_STOP`；(b) `h>2304` 误判竖屏 4K 与 `1440x3200` 为 8K；(c) 配置可绕过 `thermd`；(d) 缺 `O_NONBLOCK` 与节流缓存; 闭环修复（文件与关键逻辑）: (a) `dijun_vpu_ipc_server.c` 在 `-ESHUTDOWN`/`THERMAL_STOP` 时随错误码附带 72B/32B `proc_resp`，`dijun_vpu_codec_vdi.c` 与 `libomx_core_vpu.c` 原样回填 `out_flags`；(b) `dijun_vpu_hw_enc.c` `thermal_eval_locked` 改用 `max_dim`/`min_dim`/`px` 判定 8K/4K；(c) `dijun_vpu_oss_bridge.c` 锁定 `DIJUN_VPU_THERMAL_CEILING_PATH` 仅允许 `DEFAULT`/`MIRROR` 官方路径，`hw_enc.c` 将 `set_path`/`set_snapshot`/`clear_snapshot` 锁定为 `in_process_preflight!=0` 否则 `-EPERM` 并拒绝 `/dev/` 与 `/proc/`；(d) 增加 `O_NONBLOCK`、`stat` `(st_ino, mtime, size)` 缓存与 `ENOENT` 50ms 节流（`thermal_disk_reads` 可观测）; 实测验证: `test_cam_wave_c2_omx_ipc_e2e` 验证 IPC `-ESHUTDOWN` 保留 `EOS\|THERMAL_STOP`；`test_cam_wave_c2_vpu_enc_spatial_dap` 验证 `2160x3840->60fps`、`1440x3200->120fps`、`4320x7680->24fps`、非官方路径 `-EINVAL`、`preflight=0` `-EPERM`、重复 eval 缓存命中)
- P0-4 (原缺陷摘要: 合成 RPU 缺 `rpu_data_mapping()` 即封 CRC32；校验漏拒 `00 00 02` 及 `forbidden_zero_bit!=0`; 闭环修复（文件与关键逻辑）: `dijun_vpu_hw_rpu.c` `rpu_unescape_ebsp_strict` 严格拒未转义 `00 00 {00,01,02}`；`rpu_extract_rbsp_slice` 显式校验 `forbidden_zero_bit==0`、`nut==62`、`nuh_layer_id==0`、`nuh_temporal_id_plus1==1`；`dijun_vpu_rpu_validate_and_parse` 在 `seq_pres && !use_prev` 下完整解析 3 分量 `rpu_data_mapping()`；`dijun_vpu_rpu_build_profile8_passthrough_nal` 补齐 3 分量恒等线性多项式 `[0,1023]`（`c0=0, c1=1`）后再字节对齐并封装 CRC32/MPEG-2 + `0x80`; 实测验证: `test_cam_wave_c2_vpu_enc_spatial_dap` 正测 `len84>=40` 往返解析通过；负测全拒 `00 00 02`、`0xFC 0x01`、`0x7D 0x01`、`0x7C 0x02` 与缺 `mapping` 截断 RPU)
- P1-1 (原缺陷摘要: 热控限频覆写 `br`/`fps` 导致降温无法复原；RPU 错误漏清 `pending`/`pic_cnt`; 闭环修复（文件与关键逻辑）: `dijun_vpu_hw_core.h`/`hw_probe.c`/`hw_enc.c` 分离调用方目标 `target_req_{fps,bitrate}` 与生效 RC `{fps,bitrate}`，L0/L1 降温时自动下发 `set_rc`/`reconfigure_rc` 恢复满血；`set_dyn_hdr_rpu` 失败清空 pending；`encode_frame_vc8000e` 在 `rpu_rc!=0` 清空 pending、不递增 `hw_pic_cnt` 并置 `hw_force_next_idr=1`; 实测验证: `stock` 与 `oss` 双引擎实测 `L3(60M/60fps) -> L0(240M/120fps)` 自动复原；`set_dyn_hdr_rpu` 失败清 stale pending；真实 `>=11264B` 输出余量下 `-ENOSPC` 清 pending、保 `hw_pic_cnt`、置 `hw_force_next_idr=1`)
- P1-2 (原缺陷摘要: OSS 仅测 `64x64@60` 且 `reconfigure_rc` 缺上限; 闭环修复（文件与关键逻辑）: `dijun_vpu_oss_bridge.c` `dijun_vpu_oss_enc_reconfigure_rc` 强制校验 `<=240M`(`-EINVAL`)、`<=240fps`(`-ENOTSUP`) 与 `<=7,864,320 MB/s`(`-ERANGE`)；单测升级至真实 `libxring_vpu_vcmd.so` `3840x2160@120 / 240M` 编测 + `4096x2160@240` MB/s 超限负测 + `8K@30` 回落/`-ENOTSUP`; 实测验证: `test_cam_wave_c2_vpu_enc_spatial_dap` 三模覆盖真实 `4K@120@240M` OSS 会话与 `reconfigure_rc` 全边界)
- P1-3 (原缺陷摘要: `fps`/`br` 超限时静默钳位; 闭环修复（文件与关键逻辑）: `dijun_vpu_hw_probe.c` `session_create` 与 `dijun_vpu_hw_enc.c` `process_frame` 对 `fps>240`、`br>240M`、`0<br<100k` 严格返回 `-EINVAL`（保留 `0` 作为默认值兼容 `MOD03:12922`）；同步将依赖旧 `250M` 钳位契约的 `test_w44_vpu_v2_suite.c:2355` 升级为 `-EINVAL` 负测 + `240M` 正测; 实测验证: `test_cam_wave_c2_vpu_enc_spatial_dap` + `test_w44_vpu_v2_suite` 三模全绿)

## 2. 核心验证总览（全部纯离线实测）

- **XML 校验**：`configs/codec_caps.xml` 解析通过（`XML_OK encs=4 decs=14`）。
- **Wave C2 主单测**（带真实 `libxring_vpu_vcmd_{normal,asan_ubsan_lsan,tsan}.so`）：Normal / ASan+UBSan+LSan / TSan 全部 **`232/232 fd_delta=0`**。
- **Wave C2 端到端 OMX+IPC 闭环单测**（`c2.xring.spatial_dap.encoder` + 真实 `AF_UNIX SOCK_SEQPACKET` IPC）：Normal / ASan+UBSan+LSan / TSan 全部 **`39/39`**。
- **P1-12 `codec_caps` 诚实性单测**：三模全部 **`26/26 fd_delta=0`**。
- **P3-1B OSS 桥接单测**（`build_and_verify_p3_1b.py`）：三模全部 **`438/438`**（返修后未再改动 `dijun_vpu_oss_bridge.c` 逻辑后的复核均保持全绿）。
- **W44 / PostW48 VC8000E / W49B HDR / MOD03 / T6 / Watchdog 全量门禁**（`build_and_gate_w44_vpu_v2.py`）：`W44_GATE_RC=0`，`ALL_W48_P2_VPU_HEVC_BUILD_ELF_SCRIPT_AND_SANITIZER_GATES_PASS`。
- **OHOS ARM64 与 Bionic ARM64 双遍 `R1 == R2` 最新哈希**：
  - `libOMX_Core.z.so` (`205352 B`): `c1f90548d5147e31bcff8045bd73a2165cb61f6e9cec705ad48ebc7a9ba2bc0c`（`DT_NEEDED=[libc.so]`、`bti=146`、`pac=88`、`cfi=0x8000`）
  - `libdijun_vpu_codec_vdi.z.so` (`233864 B`): `1885d3b14bf26757a81bd6ab4850360a2470d6d5bdcbabb7aa108582a7cb35d1`（`DT_NEEDED=[libc.so]`、`bti=175`、`pac=115`、`cfi=0xa000`，导出 `dijun_vpu_client_set_dyn_hdr_rpu` / `dijun_vpu_client_query_thermal`）
  - `vpu_codec_probe` (`70264 B`): `5eee4f3faea2009ff762f14df03b1152ba35803398e9411ad05a15924a92d66f`（`DT_NEEDED=[libc.so]`、`bti=16`、`pac=20`）
  - `dijun_vpu_bridge` (`403344 B`): `5a5ae0e9d4794964b0a543e8316c3ef8baa78939773e30c286e0df04358ce98a`（`DT_NEEDED=[libc.so,libdl.so]`、`bti=90`、`pac=207`）
  - `libdijun_vpu_hw_core.a` (`483348 B`): `484cff7724b5cbb8846263f5e6bc0884e6d7e59cc5c940117859bdd176cb5415`（`socket_ipc_symbols=0`、`bti=79`、`pac=187`）
  - `dijun_sidecar_init` (`1093656 B`): `8c905384f187a2256754c42b1c66786835967f7dce9f80a86d96b8bde1f5d3b2`
  - `codec.para`: `27f8b0a162a9b1578e118f9e7bf673beaf5e1d156e250f1004ce36d9ee908200`
- **安全与卫生门禁**：`pac_plt=0`、`autia1716=0`、`emutls=0`、`abort=0`、`fchmod=0`、`dri=0`、`hygiene={pyc:0, middot:0, pii:0, keys:0, rm_rf:0}`，`bad_middot=0 bad_home=0`。

## 3. 诚实边界与存量发现

1. **离线边界**：本工位纯离线 `offline`，4K120 / 1080p240 / 8K30 实硅吞吐、温升、CMA 余量与 `Mpeg4Muxer` 对空间音效 `NAL_UNSPEC62` 的合流封装仍待真机窗口验真。
2. **空间音效动态元数据边界**：`dijun_vpu_rpu_build_profile8_passthrough_nal` 仅构造符合容器框架、完整 `rpu_data_mapping()` 与 CRC32/MPEG-2 校验的 P8.4/P8.1 结构帧，不包含闭源 `libspatial_dapencoderprocessor.so` 专有 L1/DM 动态调色曲线。
3. **存量未改测试**：`tests/test_fix_camera_video_vpu_20261206.c:379` 再次复现 `FIX_CAM_RC=134`（因既有提交 `b4d63127` 在 `libomx_core_vpu.c:2874` 将 CSD 拆为不含 `SYNCFRAME` 的独立 `CODECCONFIG(0x80)`，未接入 `build_and_gate_w44_vpu_v2.py`）；未擅自回退 `b4d63127`。

## 4. R2 定向红队复审闭环表（1 P0 + 2 P1）

| 编号 | 级别 |
| :--- | :--- |
| R2-P0 | P0 |
| R2-P1-1 | P1 |
| R2-P1-2 | P1 |

**Table Notes**

- R2-P0 (R2 复审发现: `rpu_data_mapping()` 混写 pivot/coef 循环、漏 `num_x/y_partitions_minus1`、`poly_m1>0` 多读 `linear_interp_flag`、硬编码 `10b`/`23b` 并拒收 MMR (`map_idc==1`); 闭环修复（文件与关键逻辑）: `dijun_vpu_hw_rpu.c` 严格按 ETSI GS CCM 001 / FFmpeg `dyn_hdr_rpudec.c` 重写：先独立 3 分量循环按动态 `BL_bit_depth` 读写 `num_pivots_minus2`/`pred_pivot_value` -> 读写 `num_x_partitions_minus1` / `num_y_partitions_minus1`（`>0` 返回 `-ENOTSUP`）-> 再独立 3 分量循环读写 `mapping_idc`（仅 `poly_m1==0` 读写 `linear_interp_flag`，系数位宽按动态 `coef_data_type` / `coef_log2_denom` 计算，合法解析/跳过 order 1..3 MMR，兼容 `use_prev` 与 `!disable_res` NLQ 跳过）; 交叉实证: `dyn_hdr_tool 2.3.4` 双向交叉实证：我方 `rpu_data_mapping()` 字节流喂入 `dyn_hdr_tool info` `RC=0`；`dyn_hdr_tool` 生成的独立 378B P8.4 HLG（7-pivot order-2 Poly + 2x order-3 MMR, `CRC32=0x425f2689`）与 143B P8.1 PQ（`CRC32=0xa3c503f3`）向量 + 12b/denom16/float 动态位宽向量全部解析通过；旧交错坏向量（合法 CRC）/`linear_interp_flag=1` 返回 `-EPROTO`，多分区返回 `-ENOTSUP`)
- R2-P1-1 (R2 复审发现: `handle_set_dyn_hdr_rpu()` 在 `submit_job_sync` 返回后无锁读取 `hw_sess->hw_dyn_hdr_profile` 与 `hw_sess->hw_dyn_hdr_pending_rpu_len`; 闭环修复（文件与关键逻辑）: `dijun_vpu_ipc_server.c` 在 `vpu_work_job` 新增 `rpu_out_profile`/`rpu_out_len`，于 `execute_worker_job()` 内持 `job->sess->op_mu` 捕获并经 `submit_job_timed()` 拷回 `job_in`；`handle_set_dyn_hdr_rpu()` 改为只读 `job.rpu_out_*`; 交叉实证: `test_cam_wave_c2_omx_ipc_e2e` 新增直连 `OP_SET_DYN_HDR_RPU` 回传校验，三模 **`42/42`** 全绿)
- R2-P1-2 (R2 复审发现: `dijun_vpu_oss_enc_reconfigure_rc()` 在加锁前读取 `sess->cur_rc.fps_den`/`fps_num` 存在 TSan 竞态; 闭环修复（文件与关键逻辑）: `dijun_vpu_oss_bridge.c` 将 `fden`/`fnum` 与 `MB/s` 上限校验整体移入 `pthread_mutex_lock(&sess->lock)` 临界区内（失败前解锁返回）; 交叉实证: `test_cam_wave_c2_vpu_enc_spatial_dap` 新增 3 线程并发 `reconfigure_rc` 压测（含 `fps=0` 默认路径与超限负测），TSan 零竞态，三模 **`243/243`** 全绿)

### R2 返修后最新全量验证

- `SUMMARY_WAVE_C2_VPU_ENC_SPATIAL_DAP`: Normal / ASan+UBSan+LSan / TSan 全部 **`243/243 fd_delta=0`**。
- `SUMMARY_WAVE_C2_OMX_IPC_E2E`: 三模全部 **`42/42`**。
- `SUMMARY_P1_12_CODEC_CAPS_HONESTY`: 三模全部 **`26/26 fd_delta=0`**。
- `SUMMARY_P3_1B_VPU_OSS_BRIDGE` (`build_and_verify_p3_1b.py`): 三模全部 **`438/438`**，`P3_1B_R3_RC=0`，`ALL_P3_1B_VPU_BRIDGE_GATES_PASS`，`ALL_W48_P2_VPU_HEVC_BUILD_ELF_SCRIPT_AND_SANITIZER_GATES_PASS`。
- 最新 ARM64 `R1 == R2` SHA-256（其余产物哈希不变）：
  - `dijun_vpu_bridge` (`404112 B`): `b0ef814e68d58c48676cd4edb3ed2d0e9b9cbb07e189581744334818cfdbe778`（`DT_NEEDED=[libc.so,libdl.so]`、`bti=91`、`pac=207`）
  - `libdijun_vpu_hw_core.a` (`484604 B`): `f601fcdb205ef326b3392fe7239e48d2bf6d02b3205128784cf768f7696e39ba`（`socket_ipc_symbols=0`、`bti=80`、`pac=187`）
- 卫生门禁：`hygiene={pyc:0, middot:0, pii:0, keys:0, rm_rf:0}`，`HYGIENE_R2_OK`。
