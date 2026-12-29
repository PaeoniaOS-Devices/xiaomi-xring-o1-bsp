[English](REVERSE10W_AND_TYPEC_ALERT_CONTRACT.md) | **简体中文**

# 无线反向充电 (`reverse10w` / `wireless_tx_status`) 与 Type-C 安全告警后端契约

> 供第 4 站（`Settings.hap` 与 `dijun-control-app`）消费的 Wave P1 唯一后端契约。
> 状态：`PATCHED_OFFLINE`（离线宿主单测通过，未做真机验收，严禁标为 `LIVE_ACCEPTED`）。

## 1. B-1 无线反向充电真后端契约

### 1.1 状态机映射

| 内核 `reverse_chg_state` | `wireless_tx_status` | `reverse10w` | `reverse10w_state` | 语义 |
| :---: | :---: | :---: | :---: | --- |
| `0` (`OPEN`) / `5` (`WAITPING`) | `1` | `1` / `true` | `standby` | 已开启待机探测受电设备 |
| `4` (`TRANSFER`) | `2` | `1` / `true` | `transferring` | 正在执行 10W 反向无线充电 |
| `1` (`TIMEOUT`) 或用户态 30s 空载超时 | `19` | `0` / `false` | `timeout_closed` | 超时自动关闭（触发 `WIRELESS_TX_STATUS=19` 弹窗） |
| `2` (`ENDTRANS`) / `3` (`FORWARD`) / 未开启 | `0` | `0` / `false` | `off` | 已关闭 |

硬性安全约束：
- 会话态纯内存（RAM-only），开机与每次自动停止均会清洗历史磁盘 `reverse_10w_enabled=1` / `revchg=1`，严禁重启自动复活。
- 互锁与保护条件：`usb/online == 0`、`wireless/online == 0`、`capacity >= 25`、`batt_temp < 45.0C`、`skin_temp < 45.0C`、无 LPD/防烧/JEITA/FOD/救援窗口；任一不满足返回 `ERR BUSY` 并保持 `reverse10w=0`。
- 内核 `TIMEOUT(1)` 后用户再次显式调用 `SET wireless_tx_status 1` 或 `SET reverse10w 1`，守护会通过 `rev_rearm_pending` 跳过旧状态缓存并将 `reverse_chg_mode=1` 真实写入内核，避免死锁。

### 1.2 控制通道（`AF_UNIX /dev/unix/socket/dijun/pd_jeita.v1`，`SO_PEERCRED` 门控）

| 命令 | 返回示例 | 说明 |
| --- | --- | --- |
| `GET wireless_tx_status` | `OK 0\|1\|2\|19 fuses=0x...` | 兼容原厂 `Settings.hap` `WirelessReverseChargeSwitchController` |
| `SET wireless_tx_status 1\|0` | `OK 1\|0 fuses=0x...` 或 `ERR BUSY\|IO` | 与 `SET wireless_tx` 完全同源 |
| `GET reverse10w` | `OK <0\|1> status=<0\|1\|2\|19> state=<...> available=<0\|1> reason=<r> fuses=0x...` | 标准化 `reverse10w` 真后端查询（无假成功） |
| `SET reverse10w 1\|0` | 同 `SET wireless_tx_status 1\|0` | 严格共享全部安全互锁与会话态策略 |

### 1.3 状态发布文件（`dijun_sidecar_data_file`，现有 SELinux 规则可读）

1. `/data/vendor/dijun/charge_policy.state`（保留旧键，新增尾键）：
   - `wireless_tx_status=0|1|2|19`
   - `reverse10w=0|1`
   - `reverse10w_state=off|standby|transferring|timeout_closed`
   - `reverse10w_available=0|1`
   - `reverse10w_reason=none|hw_missing|rescue|fod|fod_cooldown|lpd|antiburn|jeita|overtemp|low_soc|usb_online|wls_rx_online|write_failed|timeout`
2. `/data/vendor/dijun/escape_hatch/pd_jeita_guard.status`（新字段紧随 `wireless_tx_status` 之后、位于前 1024 B 内，不挤出 `control_bridge.c` 读取的 `capacity`/`bypass_active`/`smart_chg_hex`）：
   - `"reverse10w":true|false`
   - `"reverse10w_state":"off|standby|transferring|timeout_closed"`
   - `"reverse10w_available":true|false`
   - `"reverse10w_reason":"..."`

### 1.4 第 4 站接入指引（本轮未改 `bsp/dijun-control-app/`）

- 第 4 站如恢复 `reverse10w` 开关，**不得**再以磁盘 `charging_policy.conf:reverse_10w_enabled` 作为真值源，应改为：
  - 状态读取：优先消费 `bms_hidl` / `pd_jeita.v1 GET reverse10w`，或读取 `charge_policy.state` 中的 `reverse10w` / `reverse10w_available` / `reverse10w_reason`。
  - 写入切换：经 `bms_hidl PowerHidlSetState("wireless_tx_status", "1"|"0")` 或 `pd_jeita.v1 SET reverse10w 1|0`；遇 `ERR BUSY` 时按 `reverse10w_reason` 回弹开关并提示真实原因。

## 2. B-2 USB-C 进液 / 防烧系统安全告警契约

- 触发链路：`fsa4480-i2c` (`LPD_STATUS=1/0`) 与 `mca_connector_antiburn` (`POWER_SUPPLY_NTC_ALARM=1/0`、`POWER_SUPPLY_CONNECTOR_TEMP=`、`POWER_SUPPLY_ADAPTER_RESET_VSAFE0V=1/0`) -> `dijun_pd_jeita_guard` 先执行强制断充（`charge_enable=0`、`input_suspend=1`、`iin/ichg=500mA`、`reverse_chg_mode=0`、`lpd_charging=1`） -> 发布 `/data/vendor/dijun/typec_safety_alert.{state,json}` -> `battery-hdi` (`power_host_40`) 发送 `TYPEC_SAFETY_ALERT=<TOKEN>$sendcommonevent`。
- 新增告警字段：`alert_token`（`LPD` / `ANTIBURN` / `LPD_ANTIBURN` / `CLEAR`）、`popup_event`、`action`、`dismiss`、`cutoff_confirmed`（仅当 `charge_enable=0` 与 `input_suspend=1` 写 sysfs 成功后才为 `1`/`true`）、`revchg_blocked`；未确认断充（`cutoff_confirmed == false`）期间严格门控 `alert_active`、`alert_seq` 与 `charge_policy.state` 中的 `typec_lpd_active` / `typec_antiburn_active`，保持故障锁存并持续重试直至断充确认。
- 弹窗配置叠加见 `bsp/typec-charging/configs/typec_safety_popup_overlay.json`（已对齐 `sys_prod_battery_config.json` 含 `icon`/`button` 架构，严格零新域、零新权限、`neverallow` 增量 `+0/+0`）；离线幂等合并与校验入口见 `bsp/typec-charging/scripts/merge_typec_safety_battery_config.py`（只读读取 `battery-hdi/configs/sys_prod_battery_config.json` 输出合并产物）。

## 3. B-4 硬件 RTC 关机冷启闹钟契约

- 双路径并存且互不覆盖：
  1. `time_service_40` 直接经 `/dev/rtc0` (`RTC_WKALM_SET/RD`, `RTC_AIE_OFF`) -> `dw_apb_rtc.c` -> `pmic_rtc_setwkalarm()`（`TOP_REG_SW_ALARM_T_CFG2_0` + `TOP_REG_SW_ALARM_CFG2_EN`）。
  2. `persist.dijun.power_off_alarm_ts` -> `dijun_power_off_alarm --boot-lead 60 apply-param`（参数为空时静默 `exit 0`，`"0"` 明确清闹钟）-> 关机钩子 `sync-shutdown` 保留更早的有效硬件闹钟。
- `s2idle` 零回退：`dw_rtc_cnt_refresh()` 在 `reset_control_deassert()` 后持 `slock` 完整恢复 `saved_ccr`（`RTC_EN`/`RTC_PSCLR_EN`/`WEN`/`MASK`/`IE`/`PROT_LEVEL`）；`pmic_rtc_poweroffalarm_enable(false)` 先关 `CFG2_EN` 再写 `0xffffffff`；`dijun_power_off_alarm` 仅在 `set_wkalrm(false)`、`aie_off` 均成功且读回 `enabled == false` 后才落盘 `armed=0`；`dijun_rtc0_alarm_s2idle_setup.sh` 只读追加 `pmic_rtc_wakeup_enabled` 与 `poa_*` 字段，绝不改写 `wakealarm`。
- 全链路使用 UTC epoch (`timegm`/`gmtime_r`)，免疫时区切换与夏令时跳变，并拦截非法日历日期（含 `tm_sec==60` 闰秒位，如 `2026-02-30 00:00:60`，合法闰秒如 `2016-12-31 23:59:60` 按 `tm_sec=59` 校验通过）。
