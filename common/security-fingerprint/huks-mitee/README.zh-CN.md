[English](README.md) | **简体中文**

# dijun `huks-mitee` 纯源码归仓目录（`#08.4` / `WS-B`）

本目录收录小米 15S Pro（`dijun` / XRING O1）HarmonyOS NEXT 7.0 硬件 MiTEE KeyMint 3.0 + Gatekeeper 1.0 跨运行时安全桥与 HUKS HDI 直通层纯源码（严格零二进制产物）。

## 1. 现役在槽二进制溯源与关键纠偏

归仓前逐字节核验了现役 `vendor_b_mod04_r4_fastdev.img` 与内嵌 `sidecar_m4_unified.erofs` 的真实 SHA-256，**纠正了 `PLAN-CARD-MOD08.md` 误指旧版 `hw-w38` 作为 `dijun_sec_fp_bridge` 源码的漂移**（`hw-w38` 落后 7 个波次，缺少 `w38` Gatekeeper 锁屏、`w38r2` auth96、`w38r4` JSON TLV、`w41r5` enforcing OTA、`w41r5p1` rc38、`w42` 历史 AES 解密与 **`w43` P0-1 假指纹 Fail-Closed 修复**）：

| 现役在槽目标 | 体积 (B) | 在槽 SHA-256 | 精确归仓源码来源 |
| :--- | ---: | :--- | :--- |
| `sidecar_m4_unified:/vendor/bin/dijun_sec_fp_bridge` | `118,016` | `7a0a97bd3128663ace7931a61f74ff829a4da988fed7cbf06bc5820e126a3694` | `local-build/w43-p0-fp-security-20261126/src/huks_mitee/{common,sec_bridge}` |
| `vendor_b:/lib64/passthrough/indirect/libhuks_ca_hdi.z.so` | `18,704` | `fc9375a39fe8efc188f883e0b7eca609fbd128f49828b8bd521561110c6c4501` | `local-build/hw-w38-nfc-ese-mitee-20261124/src/huks_mitee/hmos_vdi` |
| `vendor_b:/lib64/passthrough/libhuks_hdi_service_1.2.z.so` | `19,768` | `6186ab06c4d6f6d4d5647cfc25a57f940a8e04a092e0dec19db3e93f31f59a3d` | `hw-w38/.../hmos_vdi/huks_hdi_service_1_2.c` + `hotbind-huks-tee-hw-20261121/.../huks_hdi_service_1_2.map` |
| `vendor_b:/bin/sc_hw_ctl` | `909,880` | `db8e62fd3956812d0fa5d5900812538f4f39296da171a730452789f640d19002` | `local-build/hw-w38-nfc-ese-mitee-20261124/src/huks_mitee/probe` |

## 2. `#08.4` 核修与安全加固摘要

1. **`crypto_dyn.c` 流式 `DIJUN_KM_OP_UPDATE`（对应旧 `hw-w38:L3698` / 现 `w43:L4392`）**：
   - 此前 `UPDATE` 无条件缓冲至 `s->buf` 并返回 `0` 字节 `outData`（`pack_km_resp1(NULL, 0u, ...)`）。
   - 现对 `AES-GCM` **加密**、`AES-CBC` / `AES-CTR` / `AES-ECB` 加密与解密，在 `in_len > 0`、`wh.aux_u32 > 0`（调用方提供了输出缓冲）且 `user_auth_type == 0` 时启用持久 `EVP_CIPHER_CTX` 流式分片输出，`FINISH` 完成尾块 / GCM Tag（及自动 12B nonce）拼装并释放上下文。
   - **安全红线**：`AES-GCM` **解密**严格保持缓冲至 `FINISH` 验证认证标签后再释放明文（遵循 NIST SP 800-38D / RFC 5116，杜绝未验签明文预言机，同时完整保留 `try_historical_aes_decrypt_locked` 与尾标签剥离逻辑）；当调用方 `outData == NULL` 或 `outData->size == 0` 时自动兼容缓冲模式；`free_session_locked()` 统一释放 `evp_ctx` 并擦除 `stream_auto_nonce`。
2. **`crypto_dyn.c` `purpose` 按位掩码解析（对应旧 `hw-w38:L3778` / 现 `w43:L4491,L4503,L4533`）**：
   - 新增 `resolve_session_cipher_purpose()`：消除 `s->purpose == HKS_KEY_PURPOSE_ENCRYPT` 精确相等限制，正确放行 `ENCRYPT | WRAP`、`DECRYPT | UNWRAP`、`DERIVE | MAC` 等合法组合掩码。
   - 同步修复 `user_auth_type` 鉴权检查改为按位掩码（防止组合 `purpose` 绕过生物/PIN 认证门禁）。
   - 对 `ENCRYPT | DECRYPT`（`0x3`）双位同时置位：若 `purpose` 继承自密钥头且携带独立 `ae_tag`，唯一判定为解密；若显式传入双位或无 `ae_tag` 消歧，**严格 Fail-Closed 返回 `HKS_ERROR_INVALID_ARGUMENT`** 并记录 `ambiguous_dual_cipher_purpose` 诊断日志，绝不静默误把密文二次加密。
3. **`dijun_sec_fp_bridge.c` 套接字权限 `0666 -> 0660`（对应旧 `hw-w38:L153` / 现 `w43:L185`）**：
   - `bind()` 前后以互斥锁串行化的 `umask(0077)` 原子创建 `0700` 仅属主可见套接字（零群组/全局瞬态暴露、不放宽其他线程掩码，且保留 `S_IXUSR` 避免并发 `mkdir()` 生成无执行位 `0640`/`0600` 目录）；`lstat()` 校验目录与套接字类型（拒绝软链）并记录 `bound_ino`；`geteuid() == 0` 时在 `0700` 状态下按真实运行组 `lchown`（失败记 `SOCK_CHOWN_FAIL` 日志）：
     - `keymint.v1` -> `0:3510`（`root` `storage_daemon` + `huks_server` `huks_service`）
     - `gatekeeper.v1` -> `0:1113`（`pin_auth_host`）
     - `fp.v1` -> `0:1115`（`fingerprint_auth_host` / `dijun_fod_touch_bridge`）
   - 若后续新增 `useriam (1088)` 或 `user_auth_host (1112)` 直连 `gatekeeper.v1`，须在其 `.cfg` 的 `gid` 中加入 `pin_auth_host` 或共享组。
   - `lchown` 完成后再 `chmod(..., 0660)`（零 `fchmod()`）并二次 `lstat` 复核 `S_ISSOCK`、`st_ino == bound_ino` 与 `0660`（且全程早于 `listen()`）；`SO_PEERCRED` 增加 `clen == sizeof(cred)` 校验；`handle_client_frame()` 全部早退及正常退出路径擦除 `rx_buf`/`tx_payload` 并校验 `tx_len <= sizeof(tx_payload)`。
4. **文件 I/O 与栈密钥擦除加固**：
   - `crypto_dyn.c` 全部文件 `open()` 补 `O_NOFOLLOW | O_NONBLOCK` 与 `S_ISREG` 校验（防软链/FIFO 阻塞）；`sec_bridge_diag.log` 权限由 `0666` 收敛为 `0640` 且先 `fstat S_ISREG` 再 `ftruncate`；`write_file_atomic_0600()` 改用 `O_EXCL | O_NOFOLLOW` 与原子序号防碰撞。
   - `dijun_km_dispatch()` 退出路径全量 `secure_zero(secret/pub_spki/work, sizeof(...))`（消除错误路径与 `VERIFY` 重置 `work_len=0` 后的栈残留）；`huks_ca_hdi.c` `km_call_blobs()` 退出前 `hdi_secure_zero(req/resp)`。
   - *已知未改存量*：`probe/sc_hw_ctl.c` 保持与现役 `vendor_b:/bin/sc_hw_ctl`（`db8e62fd...`）同源未改动（其 `HAL_LOG_PATH` 仍使用 `0666`，待后续独立排查收敛）。

## 3. 目录结构

- `common/`: Android KeyMint V3 / Gatekeeper V1 AIDL NDK 客户端（`dlopen("libbinder_ndk.so")`）
- `sec_bridge/`: `dijun_sec_fp_bridge` 守护进程源码（`keymint.v1` / `gatekeeper.v1` / 备用 Fail-Closed `fp.v1`）
- `hmos_vdi/`: OpenHarmony musl `libhuks_ca_hdi.z.so` 与 `libhuks_hdi_service_1.2.z.so` 直通层及版本脚本
- `probe/`: `sc_hw_ctl` 静态 eBPF `/dev/rpmb0` 设备组控制工具
- `tests/`: 宿主机三模单测（`test_mod08_huks_mitee_and_stage1.c`）
