[English](README.md) | **简体中文**

# dijun MT6639 蓝牙 H4 桥接与厂商库（`bsp/peripherals/bt-mt6639`）

本目录归仓小米 15S Pro（`dijun` / XRING O1 / MediaTek MT6639 Connac3 / HarmonyOS NEXT 7.0）蓝牙子系统两个核心用户态组件，对应模块 `#06` 工位 B（`06.5` 与 `06.6`，设计依据 `PLAN-CARD-MOD06.md` §5 与 §7.1）：

- `vendor_b:/bin/dijun_bt_bridge`（静态 AArch64 Bionic 可执行文件，PAC+BTI，`DT_NEEDED=[]`）
- `vendor_b:/lib64/libbt_vendor.z.so`（OHOS musl 动态库，PAC+BTI，`DT_NEEDED=[libc.so]`，4096 B 页对齐 `__cfi_check`）

## 文件说明

| 文件 | 职责 |
| --- | --- |
| `dijun_bt_proto.h` | `.115` `libhci_interface_service_1.0.z.so` 精确 ABI（`40B` callbacks / `32B` interface）、H4 帧头解析、时序常量与 `0xFC72` 8 字节构造器 |
| `dijun_bt_core.h` / `dijun_bt_core.c` | 128 KiB 2 的幂 H4 环形缓冲（兼容完整 16 位 ACL `65540 B`）、63 处 VSC 精确分类器（含 OS4 MTK 原生表）、线程安全 64 项有界 LRU `neg_cache`（支持 `io_lock` 串行化原子落盘与 FIFO/NUL/扩容防护）、FIFO 晚到回复抑制与 NOP credit 同步、严格数值/模式解析器 |
| `dijun_bt_bridge.c` | Unix 域 H4 守护进程（支持 `/dev/stpbt` / UART TTY / `--mock-hci`）、后端 `open()` 后切 `O_NONBLOCK`（对齐 OS4 `init_uart` `0x902` 与 `btmtk_uart_unify.ko::__bt_write` `-EAGAIN` 语义，并带 `POLLOUT` 退避防忙等）、`--wait-dev` 冷启防竞态、跨会话 `neg_cache`、可开关 `0xFC72` 注入与有界诊断日志（`<= 64 KiB / 256` 行，零 PII） |
| `bt_vendor_dijun.c` | `libbt_vendor.z.so` 实现：`LPM_IDLE_TIMEOUT = 5000 ms`（对齐 OS4 `#0x1388`）、`CLOCK_MONOTONIC` 有界连接重试（默认 `2500 ms`，硬钳制 `[100, 4000] ms`）、`AF_UNIX` `EAGAIN` 安全重试与 `getpeername()` 连接校验、生命周期代际防并发 `POWER_OFF`/`CLOSE` 僵尸 `fd`、零 `abort`/`exit`、4096 B 对齐 `__cfi_check` |
| `bt_vendor_dijun.map` | 严格匿名版本脚本，仅导出 `BLUETOOTH_VENDOR_LIB_INTERFACE` 与 `__cfi_check` |
| `build_bt_mt6639.sh` | 两轮独立冷编译 `R1 == R2`、ELF 审计与三模宿主单测（Normal / ASan+UBSan+LSan / TSan）脚本 |
| `elf_audit_bt_mt6639.py` | 离线 ELF 契约门禁（`TEXTREL=0`、`PAC+BTI`、`emutls=0`、精确导出表、`__cfi_check` 4096 B 对齐与 GNU `readelf -sW` 交叉核验） |
| `tests/test_bt_bridge_asan.c` | 白盒 + 真实 PTY / Unix socket 黑盒全覆盖单测套件（含 20 次连开连关与 8 线程并发压测） |

## 关键行为与 A/B 开关规格

### 1. VSC 分类策略（基于 `libbt_bluetooth.z.so` 63 处调用与 OS4 `libbluetooth_mtk.so`）
- **Bluetooth Core HCI（`OGF != 0x3F`）**：绝对透传，不拦截、不计时、不入缓存。
- **Google/Android 标准 VSC（`0xFD53..0xFD5F`，12 处）**：绝对透传，不拦截、不加 800 ms 看门狗、不入缓存。
- **MTK 原生 VSC（OS4 实证 18 个非 Google opcode + `0xFC6F` WMT）**：绝对透传，不拦截、不加 800 ms 看门狗、不入缓存。
- **已知丢弃海思 VSC（`0xFD61` `HwBtmReadTransPerform`，1 处）**：零延迟拦截，直接回送 `04 0E 04 01 61 FD 01`（`num_hci_cmd_pkts=1`，`status=0x01`）。
- **其余 20 个静态海思 VSC（45 处）与未知/动态 VSC（5 处）**：
  - 默认走 **`--vsc-timeout-ms 800`**（硬钳制 `[100, 4000] ms`）看门狗；超时后合成 `CC(status=0x01)`、写入守护进程生命周期 64 项 LRU `neg_cache`（支持 `--neg-cache-file <path>` 或 `DIJUN_BT_NEG_CACHE_FILE` 跨重启原子持久化），并按 FIFO 抑制控制器迟到重复回复（若宿主机 `host_known_credits == 0` 且迟到回复 `num_pkts > 0`，自动发送标准 NOP `04 0E 03 <num_pkts> 00 00` 防止信用死锁）。
  - 热验期可通过 `--block-huawei-vsc` / `--no-block-huawei-vsc`（或 `DIJUN_BT_BLOCK_HUAWEI_VSC=1`，CLI 优先）一次性秒回或放行全部 20 个海思观测 opcode，或通过 `--block-vsc <hex>` 增量收口单个 opcode（拒绝封禁 Core / Google / MTK 保护集）。

### 2. `--open-retry-ms` 启动超时红线
- `bluetooth_service` `hci.startup_timer` 硬上限为 `4500 ms`。
- `dijun_bt_bridge` `--open-retry-ms` 与 `libbt_vendor.z.so` `DIJUN_BT_CONNECT_RETRY_MS` 默认均为 **`2500 ms`**，硬钳制区间 **`[100, 4000] ms`**；负数、非数字、溢出参数在 CLI 阶段直接拒绝（退出码 `2`），`4500`/`6000` 钳制至 `4000`，`0` 钳制至 `100` 并记录告警日志。

### 3. `0xFC72` 语音接口 8 字节 H4 帧注入开关（OS4 `GORMcmd_HCC_Set_Voice_interface`）
- 精确字节：**`01 72 FC 04 49 00 80 00`**（`opcode=0xFC72`, `plen=4`, `params=49 00 80 00`）。
- **默认状态**：`off`（严格对齐 `PLAN-CARD-MOD06.md` §5.2，首测先验原路径，HFP/SCO 无声或杂音时秒切 A/B）。
- **环境变量**（CLI 优先于环境变量）：
  - `DIJUN_BT_INJECT_FC72=0|off|false|no`：关闭（默认）。
  - `DIJUN_BT_INJECT_FC72=1|on|true|yes|fwcfg|pre`：在每轮真实 H4 会话打开后端 `/dev/stpbt` 后、转发首条客户端命令前注入（对应 OS4 `BT_VND_OP_FW_CFG`），0 字节 `POWER_ON` 探针不触发。
  - `DIJUN_BT_INJECT_FC72=post-reset`：在每轮会话首个 `HCI_Reset (0x0C03)` 返回 `CC(status=0x00)` 后、向客户端交付该 `CC` 前注入（防止 `HCI_Reset` 清除语音寄存器）。
- **CLI 参数**：`--no-inject-fc72` / `--inject-fc72` / `--fc72-mode <off|fwcfg|post-reset>` / `--fc72-timeout-ms <100..2000>`（默认 `800 ms`；超时不死锁、不中断蓝牙启动，自动将 `0xFC72` 压入迟到抑制表）。

## 离线构建与门禁

```sh
sh bsp/peripherals/bt-mt6639/build_bt_mt6639.sh
```

仓内严禁提交 `.so` / `.o` / 可执行二进制产物；默认输出目录为 `local-build/mod06-build-20261205/ws_b`，临时目录为 `.build_tmp/mod06_wsb`（可通过 `DIJUN_BT_OUT_DIR` / `DIJUN_BT_WORK_DIR` 覆盖，严禁使用 `/tmp` 或 `/dev/shm`）。
