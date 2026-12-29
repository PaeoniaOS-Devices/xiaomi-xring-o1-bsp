[English](README.md) | **简体中文**

# `bt-finder-beacon`（Wave H2-B B-8 MT6639 关机蓝牙离线查找信标控制器）

作为 Stage 3B（`bsp/mitee-find` 查找设备路线 1）二期硬件增量，本目录实现纯 HarmonyOS 第一层 musl 用户态控制面与状态机（零 Android Container 容器、零 `persist`/`frp` 写入、零伪造 TEE 证明、默认关闭零常驻功耗）。

## 目录结构

| 路径 | 职责 |
| --- | --- |
| `include/dijun_bt_finder_beacon.h` | 公共 C11 API、状态机、策略边界、HCI profile 抽象与错误码 |
| `src/dijun_bt_finder_internal.h` | 内部共享上下文与有界 JSON 解析声明 |
| `src/dijun_bt_finder_core.c` | FIPS 180-4 SHA-256、安全内存清零、`persist`/`frp` Fail-Closed 路径拦截、严格文件读取、单调高水位时钟、饱和算术、HCI 编码/ACK 校验与信标状态机 |
| `src/dijun_bt_finder_ipc.c` | 帧化非阻塞 `AF_UNIX` 服务端/客户端、`SO_PEERCRED` 鉴权、`claimed_uid` 反伪造、`connect()` 退避 + `getpeername()`、`poll(-1)` 零唤醒待机 |
| `src/dijun_bt_finder_beacond.c` | 按需拉起守护进程（`enabled=false` 时直接退出 `0`，零驻留） |
| `src/dijun_bt_finder_ctl.c` | 命令行控制端（装载 `0600` 封装槽文件后立即安全擦除内存缓冲） |
| `src/dijun_bt_finder_exports.map` | 精确导出符号版本脚本（含 4096 B 对齐 `__cfi_check`） |
| `src/ohos_crt_start.c` | AArch64 BTI 洁净 `_start` 垫片 |
| `configs/init.dijun.bt_finder_beacon.cfg` | OHOS 按需 init 服务声明（`disabled=1`、`ondemand=true`、`once=1`） |
| `configs/bt_finder_beacon.para` | `LOAD_PARAM_ONLY_ADD` 参数声明（`persist.dijun.bt_finder.enabled=false`） |
| `configs/bt_finder_beacon_policy.json` | 默认关闭策略与待反汇编确认的 `hci_profile` 声明 |
| `tests/test_bt_finder_beacon.c` | 三模（Normal / ASan+UBSan+LSan / TSan）全覆盖单测 |
| `scripts/build_and_verify_bt_finder_b8.py` | 宿主机三模单测、`strace` 零 `EBADF` 校验、OHOS AArch64 双遍 `R1 == R2` 与 ELF 门禁 |

## 安全不变量与真实硬件缺口声明

1. **解锁 BL `persist`/`frp` 永久 Fail-Closed**：任何触及 `persist`/`frp`/`rpmb`/`xloader`/`bl2`/`uefi`/`boot_logo`/`tee0`/`teepriv`/`nxp-nci`/Android Container 或 `..` 遍历的路径均立即返回 `-EPERM`。
2. **默认未校验厂商 HCI 命令字（零编造）**：本机尚未提供原厂 `android.hardware.bluetooth.finder-service-mediatek` 二进制，因此 `configs/bt_finder_beacon_policy.json` 默认 `verified_from_binary: false`、`opcode: "0x0000"`，在实机未填入经反汇编核实的 opcode 前严格返回 `-ENOTSUP`（Fail-Closed）。
3. **补齐真机 MT6639 HCI opcode 的最短取证路径**：
   - 在原厂 `vendor` 镜像提取 `android.hardware.bluetooth.finder-service-mediatek`（及所依赖的 `libbluetooth_mtk*.so`）。
   - 用 `readelf -sW` / `strings` 定位 `android.hardware.bluetooth.finder` AIDL 入口（如 `sendEids`、`setPoweredOffFinderMode`、`getPoweredOffFinderMode`）与 HCI command 构造字符串。
   - 在反汇编中确认 `OGF=0x3F` vendor opcode、subcommand 字节、参数字节序、最大 EID 槽数与控制器 ACK 布局，核验不与 `bsp/peripherals/bt-mt6639/dijun_bt_core.c` 既有 MTK 保护表冲突后写入策略。

## 构建与离线验证

```bash
python3 -B bsp/peripherals/bt-finder-beacon/scripts/build_and_verify_bt_finder_b8.py
```
