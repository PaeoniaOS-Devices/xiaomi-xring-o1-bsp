[English](README.md) | **简体中文**

# dijun 双红外通道桥接与 `XMRemoteController` 按需码库适配（A-6）

## 1. 实证硬件与双通道契约

基于 `6.18.21-os4.0.5.0` DTBO（`entry05_id090f0000_rev0.dts`、`entry06`、`entry07`）与 `xiaomi-modules/consumerir/ir-spi.c` 只读核查：

- **物理发射器拓扑**：`dijun`（小米 15S Pro / XRING O1）仅挂载 **1 枚**物理 SPI 红外发射节点 `dw_spi4/ir-spi@0`（`compatible = "ir-spi"`，杂项字符设备 `/dev/ir_spi`，`1.92 MHz` MSB-first SPI 波形编码，`IR_SPI_DATA_BUFFER = 150000 B`）。
- **双发射器逻辑路由**：接口显式支持 `AUTO(0)`、`TOP(1)`、`REAR(2)`。默认 `TOP` 映射 `/dev/ir_spi`；`REAR` 仅在显式配置 `DIJUN_IR_SPI_DEV_REAR` 且通过安全路径与字符设备校验时启用（使用独立互斥锁与独立锁文件），stock DTBO 缺失第二枚物理节点时严格 Fail-Closed 返回 `-ENODEV`，绝不伪造硬件。
- **双通道共享单硬件仲裁**：鸿蒙原生 `consumerir_host`（`DIJUN_IR_CHAN_NATIVE_HMOS`）与 Android Container 容器 `android.hardware.ir-service.dijun_Android Container`（`DIJUN_IR_CHAN_Android Container_CONT`）经 `/dev/unix/socket/dijun/ir.v1`（`SO_PEERCRED` 校验）串行化访问 `/dev/ir_spi`，严格守住 `ir-spi.c:181`（`nusers > 1 -> -EPERM`）不变量；本轮新增 `DIJUN_IR_OP_GET_CAPABILITIES(5)` 与 `DIJUN_IR_OP_TRANSMIT_EX(6)`（保留原有 24 B 请求/响应头完全兼容），支持占空比校验（`30%..50%`，默认 `40%`）、发包超时上限（默认 `2000 ms`、硬上限 `5000 ms`）与 `flock` 有界超时（返回 `-ETIMEDOUT`）。
- **本轮顺手修复的 3 项存量缺陷**：
  1. `is_custom_test_lock_configured()` 原先仅检查 `DIJUN_IR_LOCK_FILE`，现同步兼容 `DIJUN_IR_LOCK_PATH`；
  2. `acquire_external_flock()` 原先无超时阻塞 `flock(LOCK_EX)`，现改为 `LOCK_EX | LOCK_NB` 单调时钟有界重试返回 `-ETIMEDOUT`；
  3. `dijun_ir_v1_listen_open()` 的 `umask(0111)` 改由 `g_ir_umask_mu` 串行保护，避免并发调用竞争（维持零 `chmod`/`fchmod`）。

## 2. `XMRemoteController` 码库适配与按需零常驻加载

- 源码目录：`bsp/peripherals/ir-remote/`，产出 `libdijun_ir_remote.so` 与 `dijun_ir_remote_cli`。
- 协议编码与解码：内置 `NEC`、`NEC_REPEAT`、`Sony SIRC 12/15/20`、`RC5`、`RC6 Mode 0`、`Samsung 32` 标准编码器、`Pronto Hex (0000)` 解码器及脉冲 CSV 解析器。
- 码库容器与适配：`DJRM v1` 二进制索引格式（32 B 头 + 48 B 记录 + `int32_t` 脉冲池 + IEEE CRC-32）与轻量 JSON 索引清单加载器，支持 `(brand_id, device_type, remote_id, key_code)` 懒加载、有界 LRU 缓存（`<= 256`）与空闲自动卸载（`idle_unload_ms`，默认 `15000 ms`）。
- 资产与合规边界：私有 `XMRemoteController`（`com.duokan.phone.remotecontroller`）APK/数据库仅声明于 `configs/xmremote_seeded_manifest.json`（`distribution_tier = "SEEDED"`），**仓库零闭源二进制**；缺失私有索引返回 `-ENOENT`，未授权加密原始容器返回 `-ENOTSUP`，SHA-256 校验不匹配返回 `-EACCES`。

## 3. 2A 实用精选拍板与显式裁剪边界

按 Wave P4-A 拍板，永久裁剪并排除以下组件（零实现、零配置引用、零构建脚本引用，并由 `scripts/build_and_verify_ir_p4a.py` 静态反回归门禁强制断言）：

- `MIUIVirtualSim`
- `VsimCore`
- `vsimd_mitee`
- `com.xiaomi.macro`

## 4. SELinux 策略与验证状态

- 复用现有 `bsp/peripherals/consumerir-dual/vendor_postw48_ir_haptics.cil`，零新增域、Retail 与 Developer 双基线 `secilc35 -v -O` `neverallow` / `neverallowxperm` 增量 `+0 / +0`。
- 交付状态：`PATCHED_OFFLINE`（非 `LIVE_ACCEPTED`，待主线合流上机实测）。
