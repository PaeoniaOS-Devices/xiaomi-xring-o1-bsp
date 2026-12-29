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
   - **流式与缓冲解密边界（对齐现行 `crypto_dyn.c` 与 OHOS 分离 `AE_TAG` 契约）**：内联标签 `AES-GCM` 解密（无独立 `AE_TAG` 或带旧 `payload_len` 启发式）仍严格缓冲至 `FINISH` 验签后再输出明文（完整保留 `try_historical_aes_decrypt_locked` 与尾标签剥离逻辑）；分离 `AE_TAG` 的 `AES-GCM` 解密（显式提供 `HKS_TAG_AE_TAG`、无 `payload_len`、`nonce >= 12B` 且 `12 <= ae_tag_len <= 16`）在 `UPDATE` 按 OHOS `libhuks_engine_core_standard.z.so HksOpensslAesDecryptUpdate` 契约流式输出 `EVP_DecryptUpdate`，并在 `FINISH` 强制执行 `EVP_CTRL_GCM_SET_TAG` 与 `EVP_DecryptFinal_ex` 认证校验（验签失败仍严格返回 `-38`）。当调用方 `outData == NULL` 或 `outData->size == 0` 时自动兼容缓冲模式；`free_session_locked()` 统一释放 `evp_ctx` 并擦除 `stream_auto_nonce`。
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

## 3. P1-17A 安全止血、Tag 纠偏与匿名三证容器对齐

1. **Tag 数值纠偏与隔离域保护（`dijun_sec_fp_proto.h` / `crypto_dyn.c`）**：
   - 将 `DIJUN_HKS_TAG_KEY_ACCESS_GROUP` 修正为 `0x5000020b`（523），独立定义 `DIJUN_HKS_TAG_DEVELOPER_ID`（`0x5000020c` / 524）并加编译期 `DIJUN_STATIC_ASSERT` 锚点，确保 `HKS_TAG_DEVELOPER_ID` 仅独立解析、绝不污染 `alias_*.ref` 群组隔离域。
2. **消除全部静默回退（严格 Fail-Closed）**：
   - `select_md()`、`md_byte_len()` 与 `map_hks_digest_to_km3()` 移除静默回退 `SHA256` 的 `default` 分支；`SM3`/`MD5`/未知摘要在 HMAC/HKDF/PBKDF2/RSA/ECC/Ed25519 全调用点显式返回 `HKS_ERROR_NOT_SUPPORTED (-4)`，同时保留 `HKS_DIGEST_NONE` 既有语义。
   - `do_aes_cipher()`、`aes_session_can_stream()` 与 `aes_session_stream_init_locked()` 统一经 `select_aes_cipher()` 与显式 `switch` 分发；`OFB`/`CFB`/`CCM`/未知模式严格返回 `-4`（杜绝落入 `CBC`）。
   - `g_ossl` 动态按需加载 `EVP_aes_192_ecb` 与 `EVP_aes_192_ctr`：符号存在时按真实 AES-192 执行，运行时缺失时严格 Fail-Closed 返回 `-4`，绝不静默切换为 AES-256。
   - RSA 签名/验签与 `DIRECT_KM3` 解密改为显式 `switch` 填充：`HKS_PADDING_NONE` 及非法填充返回 `-4`（不再静默落入 `PKCS1`），同时完整保留 `RSA-OAEP`/`PSS`/`PKCS1_V1_5` 与软路径 `KM3_WRAPPED` `NONE` 原始加解密；新增 `HKS_TAG_MGF_DIGEST (31)` 与 `HKS_TAG_RSA_PSS_SALT_LEN_TYPE (30)` 解析与严格守卫，显式传入不支持组合一律返回 `-4`。
3. **非破坏性 `AttestKey` 与 HarmonyOS 7.0 匿名三证容器**：
   - 面对既有密钥换 `challenge` 调用 `AttestKey`，改为发起独立临时 KeyMint V3 证明生成并立即调用 `km3_delete_key()` 释放临时硬件 `key_blob`，`.mthw` 仅原子更新证明缓存字段（`cert_cnt`/`certs_blob`/`chal_sha256`），严禁覆写原主密钥 `key_blob`/`pub_spki` 或删除原 KeyMint 硬件密钥；由于 KeyMint V3 移除了独立 `attestKey(existingKeyBlob)` 接口，仅当在 `GenerateKey` 阶段传入 `challenge` 时叶证公钥与主签钥严格同一，事后换 `challenge` 证明返回的是当次临时硬件证链。
   - `pack_anon_attest_dcm_blob()` 严格对齐 HarmonyOS 7.0 `dcm_service` `ParseAppIdAndCert` + `CertChainParser::Parse(cert, 3)` 布局：`[u32 appId_len (1..512)][appId][pad4][u32 cert_size][u32 3][u32 len0][der0][pad4][u32 len1][der1][pad4][u32 len2][der2][pad4]`（取真实 MiTEE 硬件链 `certs[0..2]`、要求 `cert_count >= 3`、每证 `1..8192` 且末尾 `off == cert_size`），并强制整包总长 `<= 8192 B` 硬门禁；严禁伪造华为根证书或 CA 签名。

## 4. P1-17B 纯 C 零依赖国密套件、`X25519`、标准 `ImportWrappedKey` 套件与高频 Tag

为匹配真机 sidecar Bionic BoringSSL（不含 `SM2`/`SM3`/`SM4`、`AES-CCM`/`CFB`），新增 4 组纯 C11 零外部依赖模块并全路径接入 `crypto_dyn.c`，全部新增密钥均经 MiTEE `hw_wrap.km3blob` 硬件封签（`DIJUN_MTHW_KIND_KM3_WRAPPED`）：

1. **纯 C11 零依赖国密与解包模块（`-Wall -Wextra -Werror`、恒定时间比较、退出前 `gm_secure_zero`、零全局可变状态）**：
   - `sec_bridge/gm_sm3.{h,c}`：SM3（GB/T 32905-2016）、HMAC-SM3、HKDF-SM3、PBKDF2-SM3、KDF_SM3（GB/T 32918.4 / GM/T 0009）与 `GMKDF`（`HKS_ALG_GMKDF = 53`）。
   - `sec_bridge/gm_sm4.{h,c}`：SM4-128（GB/T 32907-2016）及 ECB、CBC（恒定时间 PKCS#7）、CTR、OFB、CFB128、GCM（RFC 8998，12..16 B 恒定时间 Tag），同时支持一段式与三段式流式上下文（`Init`/`Update`/`Finish`）。
   - `sec_bridge/gm_sm2.{h,c}`：SM2 素数域 `sm2p256v1`（OID `1.2.156.10197.1.301`）恒定时间 Montgomery 曲线算术与完整射影加法、`ZA`（默认 ID `"1234567812345678"` 及自定义 ID）、签名/验签（64 B raw 与 ASN.1 DER 互转）、加密/解密（`C1||C3||C2` 与 ASN.1 DER `SM2Ciphertext` 互转）及 `HksKeyMaterialEcc`/SPKI/PKCS#8 编解码。
   - `sec_bridge/hks_unwrap_suite.{h,c}`：严格按 OHOS r206 小端 `[u32 len][bytes[len]]` 无填充 TLV 格式实现标准 `ImportWrappedKey` 套件 1（`X25519 + AES-256-GCM`）、2（`ECDH + AES-256-GCM`）、3（`SM2 + SM4-128-CBC-PKCS7 + SM3 验签`）、4（`SM2 + SM4-128-CBC-PKCS7`）；套件 5 / 255 及未知套件严格 Fail-Closed 返回 `HKS_ERROR_NOT_SUPPORTED (-4)`。
2. **`X25519`、国密与高频 Tag 接入（`dijun_sec_fp_proto.h` / `crypto_dyn.c`）**：
   - 固化 r206 静态断言：`HKS_DIGEST_SM3 == 2`、`HKS_ALG_GMKDF = 53`、`HKS_ALG_X25519 = 101`、`HKS_ALG_SM2 = 150`、`HKS_ALG_SM3 = 151`、`HKS_ALG_SM4 = 152` 及高频 Tag（`PWD`、`KEY_GENERATE_TYPE`、`DERIVE_ALG`、`AGREE_ALG`、`IMPORT_KEY_TYPE`、`UNWRAP_ALGORITHM_SUITE`、`KEY_OVERRIDE`）。
   - `X25519` 参照 `Ed25519` 动态探测（BoringSSL NID 948 / OpenSSL 3/4 NID 1034）接入生成、导入、导出、协商（一段/三段式）及套件 1 解包；`ECC-P224` 按运行时 `OBJ_sn2nid("secp224r1")` 动态放行或 Fail-Closed `-4`。
   - `SM3`/`SM4`/`SM2`/`GMKDF` 完整接入生成、导入、导出、加解密、签验、MAC、派生与三段式流程；`MD5`/未知摘要/`AES-CCM`/`AES-CFB`/`AES-OFB` 继续 100% Fail-Closed 返回 `-4`。
3. **`dijun_sec_fp_bridge` 静态链接源码清单**：
   - `sec_bridge/bridge_main.c`
   - `sec_bridge/dijun_sec_fp_bridge.c`
   - `sec_bridge/crypto_dyn.c`
   - `sec_bridge/gm_sm3.c`
   - `sec_bridge/gm_sm4.c`
   - `sec_bridge/gm_sm2.c`
   - `sec_bridge/hks_unwrap_suite.c`
   - `sec_bridge/bionic_hal_adapter.c`
   - `common/aidl_km3_gk_client.c`

## 5. 目录结构

- `common/`: Android KeyMint V3 / Gatekeeper V1 AIDL NDK 客户端（`dlopen("libbinder_ndk.so")`）
- `sec_bridge/`: `dijun_sec_fp_bridge` 守护进程源码（含纯 C11 国密套件 `gm_sm3`/`gm_sm4`/`gm_sm2` 与标准解包 `hks_unwrap_suite`）
- `hmos_vdi/`: OpenHarmony musl `libhuks_ca_hdi.z.so` 与 `libhuks_hdi_service_1.2.z.so` 直通层及版本脚本
- `probe/`: `sc_hw_ctl` 静态 eBPF `/dev/rpmb0` 设备组控制工具
- `tests/`: 宿主机三模单测套件（含 `test_mod08_huks_mitee_and_stage1.c`、`test_ag_huks_ed25519_finish14_anonattest.c`、`test_p1_17a_huks_hardening.c`、`test_p1_17b_gm_x25519_unwrap.c` 等全部防回归单测）
