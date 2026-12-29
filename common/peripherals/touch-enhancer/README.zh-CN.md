[English](README.md) | **简体中文**

# `touch-enhancer`（Wave H2 B-5 洁净用户态触控增强控制器）

面向小米 15S Pro（`dijun` / `o2s`，XRING O1）的轻量 C11 用户态触控增强控制器，100% 对接在板加载的开源内核驱动 `xiaomi_touch_dijun.ko`（`xiaomi/`）与 `synaptics_tcm2.ko`（`o2/syna_xiaomi_driver.c`）及 `touch_boost.ko`，零闭源 `touchfeature` 二进制、零伪造节点或模式号。

## 内核接口字节级对照表（源码已核验）

| 能力 | 设备节点 / 属性 | 真实触达等级 | 内核源码与精确行号 | 真实协议与范围 |
| --- | --- | --- | --- | --- |
| 选择面板 | `/dev/xiaomi-touch` | 直达驱动 | `xiaomi_touch_operations.c:14, 289-311, 350` | `_IO('T', 3)`, `arg` ∈ `{0, 1}`（首次生效，不可重复设置） |
| 读硬件参数 | `/dev/xiaomi-touch` | 直达驱动 | `xiaomi_touch_operations.c:312-327`, `xiaomi_touch_type_common.h:297-313` | `_IOR('T', 1, hardware_param_t)`，`sizeof == 214`（64B 字符串强制补 `\0`） |
| 通用模式指令 | `/dev/xiaomi-touch` | 直达驱动 | `xiaomi_touch_operations.c:328-329`, `xiaomi_touch_mode.c:817`, `xiaomi_touch_type_common.h:289-295` | `_IOWR('T', 0, common_data_t)`，`sizeof == 1032` |
| 高采样报点率 | `DATA_MODE_62` (`1011`) | **直达 IC** | `o2/syna_xiaomi_driver.c:1160-1204, 1582-1587` | 严格 `{60, 68, 120, 135, 240, 300}` Hz（`PWR_ON` 生效）；**与 `DATA_MODE_137` 互斥**；**严禁用已废弃的 `DATA_MODE_9`（`xiaomi_touch_mode.c:663-746` 无分支）** |
| 动态报点率 | `DATA_MODE_137` (`1086`) | **直达 IC** | `o2/syna_xiaomi_driver.c:1102-1107, 1596-1599` | `0 -> 120Hz`, `1 -> 60Hz`（与 `DATA_MODE_62` 互斥，避免覆写） |
| 手套模式 | `DATA_MODE_143` (`1092`) | **直达 IC** | `o2/syna_xiaomi_driver.c:1126-1138, 1604-1607` | `SET_THP_GLOVE_STATUS`：`0xC8 0x07 0x00 0x5c` + 3 个 `u16le`（与 `wet_via_glove_fallback=1` 互斥） |
| 触控中断提频 | `/sys/devices/platform/touch_boost/config` | **直达内核调度** | `touch_boost.c:59-61, 179-335`, `6.18.21-os4.0.5.0/base.dts:1105-1110` | **唯一** sysfs 属性（默认 `0640 root:root`，无 `active` 节点）；写格式 `"<irq_type> <spi_or_irq> <lim_ns> <cpumask>\n"`，强制写后回读校验；配置解析强制 `tb_irq_type`/`tb_spi_or_irq`/`tb_lim_ns` 三项成对提供 |
| 游戏模式 | `DATA_MODE_0` (`0`) | **仅内核缓存** | `o2/syna_xiaomi_driver.c:2102`, `entry05_id090f0000_rev0.dts:18743` | `cmd_update_func == NULL`，无 IC 写出；按需下发并显式标注 `kernel_cache_only` |
| 边缘防误触 / 方向 / 矩形 | `DATA_MODE_7` / `8` / `15` | **仅内核缓存** | `o2/syna_xiaomi_driver.c:2103`, `xiaomi_touch_mode.c:258-260, 350-356, 593-602` | `set_mode_long_value == NULL`，`grid_update_work` 提前返回，无 IC 写出；按需下发并显式标注 `kernel_cache_only` |
| 手掌防误触 | `/sys/class/touch/touch_dev/palm_sensor` | **仅内核缓存 / THP** | `o2/syna_xiaomi_driver.c:2105`, `xiaomi_touch_sys.c:309-326, 610-620` | `palm_sensor_write == NULL`（默认 `0664 root:root`），无闭源 THP 时无 IC 写出；显式标注 `kernel_cache_only` |
| 湿手模式 | **无独立开源 mode** | **诚实门控** | `o2/syna_xiaomi_driver.c` 全文件核实 | 默认返回 `DIJUN_TE_ERR_UNSUP (-95)` (`unsupported_no_oss_mode`)；仅显式 `wet_via_glove_fallback=1` 且未设 `glove_mode` 时映射至 `DATA_MODE_143` (`glove_fallback_143`) |

## 权限前提与单写者边界

- 默认配置 `configs/dijun_touch_enhancer.conf.default` 设为 `disabled=1`，`configs/dijun_touch_enhancer.cfg` 设为 `uid=system`、`gid=["system"]`、`caps=[]`、`"disabled": 1`、`"ondemand": true`，确保不争抢 `dijun_touch_gesture_guard` 的 `/dev/xiaomi-touch` 写者所有权。
- **实机启用权限前提**：`touch_boost.c:60` 创建 `/sys/devices/platform/touch_boost/config` 默认为 `0640 root:root`，`xiaomi_touch_sys.c` 创建 `palm_sensor` 默认为 `0664 root:root`；仓内未附带 `chown system` init 命令，因此真机启用前须补充对应 `chown system` 规则（并配置最小特权 SELinux 策略）或收归特权单写者进程调用，否则 `uid=system` 启动将直接返回 `EACCES`。
- 直接调用 C API 时若置 `has_touch_boost=1`，调用方须显式填写 `tb_irq_type`、`tb_spi_or_irq` 与 `tb_lim_ns`（经配置文件加载时由解析器强制校验三项成对出现）。

## 离线构建与测试

```bash
# OHOS AArch64 musl PIE 双遍 R1 == R2 与 ELF 门禁
bash bsp/peripherals/touch-enhancer/scripts/build_touch_enhancer_arm64.sh
```
