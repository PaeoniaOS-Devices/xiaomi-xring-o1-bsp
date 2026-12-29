[English](README.md) | **简体中文**

# WaveH4-B9: net-sla-guard

`dijun` 5G+Wi-Fi 双网策略、游戏低延迟流量跟踪与息屏 ICMP 唤醒守卫用户态控制组件。

## 真实内核接口对齐（零编造）

本模块严格基于 `xiaomi-xring-o1-kernel-modules/xiaomi-modules/mi_net/` 源码逐字节对齐，所有关键结构体大小与偏移均在 `include/net_sla_guard.h` 中由 `_Static_assert` 锁定：

| 子模块 | 真实通道 | 家族/路径与版本 | 关键边界说明 |
| --- | --- | --- | --- |
| `miicmpfilter` | Generic Netlink | `icmp_unreach` v1, 组播 `events` | 仅支持 `OPEN(1)`/`CLOSE(2)` 切换 `NF_INET_POST_ROUTING` 钩子与 `EVENT_ICMP_UNREACH(3)` 上报；内核钩子恒返 `NF_ACCEPT`，无按端口/IP 丢包表；属性 `IP`/`INTERFACE` 不保证尾 NUL |
| `minet` | Generic Netlink | `minet_genl` v1, 组播 `minet_event` | `MINET_CMD_SET(1)` 载荷 `set_app` (`8B + u32 uid[]`), `MINET_CMD_NOTIFY(2)` 载荷 `notify_flow` (`12B + 56B * cnt`)；内核 `add_app()` 不去重，由状态机去重后下发 |
| `miwillp` | Generic Netlink | `miwill_genl` v1, 组播 `miwill_event` | 模式名保持原厂拼写 `redudancy`（默认编入）与 `random`；`miwill_core.c:547-550` 只要携带 `port_5g` 即调用无空判的 `gw_addr` setter，用户态编码器与 FSM 强制 `port_5g` 与有效单播非零 6B `gw_addr` 双向绑定（缺任一即 `-EINVAL`/Fail-Closed）；`CMD_OPTIONS_GET(2)` 内核为空桩；`CMD_MINET_SET(4)` 走属性 `9` 且严格定长封装 |
| `slm`/`sla` | Procfs | `/proc/sla/{config,<iface>_mmap,<iface>_stats,sla_voip_state}` | 非 Netlink 接口；`sla_stats_entry` 为 `16B`，`sla_interface_stats` 为 `20480B`，魔数 `0x686A7379` |

## 产物与构建

- `libdijun_net_sla.so`：C11 核心库（导出表见 `src/libdijun_net_sla.map`）。
- `dijun_net_slad`：守护进程（`disabled=1` 默认按需，无温控/频点/TEE/NFC/persist/frp 权限）。
- `dijun_net_slactl`：控制 CLI（`ping`/`status`/`screen`/`game-add`/`game-del`/`game-clear`/`dual-link`/`reset`/`shutdown`）。

一键执行宿主机三模测试（Normal / ASan+UBSan+LSan / TSan）、并发 Slowloris 与 `<50ms` `SIGTERM` 压测、`strace` 零 `EBADF` 检查、OHOS AArch64 三产物 `R1 == R2` 双遍构建与 ELF 门禁、以及文本卫生扫描：

```bash
python3 bsp/peripherals/net-sla-guard/scripts/build_and_verify_net_sla_b9.py
```

## 安全与红队边界

- 全部文件与 UDS 路径拒绝 `//`/`.`/`..`/控制符/`/proc/*/fd`（仅 `allow_proc_sla=true` 允许 `/proc/sla/*` 且仍阻断 `fd`/`self`/`thread-self`/数字 PID），从 `/` 逐级 `openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` 锚定父 `dirfd`。
- 常规文件 I/O 强制 `O_NONBLOCK|O_NOFOLLOW` 并校验 `S_ISREG`，封死 FIFO 挂死与目录 Fail-Open。
- UDS 服务端以持久 `<leaf>.lock` `flock` 串行化启动，且 `destroy()` 仅对 `bound && (st_dev, st_ino)` 匹配的自身套接字执行 `unlinkat()`，杜绝并发启动或 `bind()` 失败误删存活节点。
- UDS 服务端为连接维护单次空闲超时与硬总生命周期上限（不可被 1B 滴灌续期），为 `root`/`admin_uid` 预留 4 槽位、限制单非特权 UID 并发 <=4、并在满槽时驱逐最旧未完成 RX 槽位，且早期校验魔数/版本/载荷上限。
- `sla_proc_dir` 精确锁定 `"/proc/sla"`，严禁任意文件路径写权。
- 守护进程启用时挂载只读 Generic Netlink 组播监听 fd 进入 `poll()`（缺失 `.ko` 优雅降级不阻塞启动）。
- 建套接字先 `fchmod(sock_fd, 0600)` 再 `bind()`，复核父目录链未变及 `S_ISSOCK` 后以 `SYS_fchmodat2(AT_SYMLINK_NOFOLLOW)`（不支持时回退至已核验的 `fchmodat`）精确设 `0600`/`0660`/`0666`，零全局 `umask()`。
- 客户端非阻塞 `connect()` 对 `EAGAIN` 按单调时钟退避重试，`EINPROGRESS` 后校验 `SO_ERROR` 与 `getpeername()`。
- 全模块经 `dijun_sla_close_fd()` 单一所有权清零句柄，零双重 `close()`。
