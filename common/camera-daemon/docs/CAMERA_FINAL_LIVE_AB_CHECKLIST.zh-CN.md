[English](CAMERA_FINAL_LIVE_AB_CHECKLIST.md) | **简体中文**

# dijun 相机终局（Wave C1 + C2 + C3 + C4）单页纸真机 A/B 验收清单

- **适用基线**：`dijun`（Xiaomi 15S Pro / XRING O1 / `25042PN24C` / HarmonyOS 7.0 `.130 SP10` / Linux `6.18.67-4k` / `Enforcing=1` / 仅限机主私有 `SEEDED` 包 / **`Alpha 1`**）
- **使用纪律**：本清单仅由**持有真机租约锁的主对话**统一排窗执行；在全部 `P0` 实硅条目拿到实机截图/日志原证前，一律保持 **`PACKED`（严禁提前标 `LIVE_ACCEPTED`）**；960fps 慢动作必须明确核验「**AI 插帧**」字样，严禁虚标物理 960fps。

---

## 一、刷包前前置门禁（Pre-Flight，5 秒快速自检）

1. **产物一致性**：确认本次封包已合入 Wave C1 (`78f6409c`) + Wave C2 (`d6db03d9`) + Wave C3 (`5f3b0e28`) + Wave C4 全部提交，`camera_os4050_assets.erofs` 内含 `6/6` `xr_tuning/*.bin`（`16,175,160 B`）且 `sidecar_m4_unified.erofs` 无 `xr_tuning` 残留。
2. **双哨兵与热调隔离**：开机确认 `getenforce == Enforcing`、`camera_provider.conf` 为 `enable=1 / backend_mode=aidl_dual`（零 `legacy_rci`），开启连续串口/日志抓取并记下基线电量与 SoC 温度。

---

## 二、核心真机 A/B 验收表（10 项全覆盖 C1..C4，逐项量化 PASS/FAIL）

| 编号 | 对应波次 |
| :---: | :---: |
| **A1** | C4 |
| **A2** | C3 |
| **A3** | C1/C3/C4 |
| **A4** | R6/C1/C4 |
| **A5** | C1/C2/C3 |
| **A6** | C2/C3 |
| **A7** | C1/C3 |
| **A8** | C1/C3 |
| **A9** | C1/C4 |
| **A10** | C4/SELinux |

**Table Notes**

- **A1** (验收项与操作步骤: **冷启 0 常驻与单一真引擎自检**：开机静置 60s 不打开任何相机 App; 客观量化 PASS 门槛: 进程表含 `vendor.xring.camera.provider` / `postprocservice` / `aidlbgservice` 数为 **`0`**；`/dev/cam_binderfs` 未挂载；`cam_host_summary.txt` 显示 `AIDL_ACTIVE` 或 `aidl_dual_standby_0_resident` 且零 `legacy_rci`; 留证命令 / 观察哨兵: `ps -ef \| grep -E "camera.provider\|postproc\|aidlbg"`; `mount \| grep cam_binderfs`; `cat /data/vendor/dijun/cam_host_summary.txt`)
- **A2** (验收项与操作步骤: **纯 ROM 零 Root `Camera.hap` 权限与 M90PM 清零**：冷启原生相机，遍历全部模式与设置页; 客观量化 PASS 门槛: 零闪退、无权限弹窗（44 特权完整生效）；界面零 `XMAGE` / `200MP` / `物理可变光圈` 残留；四摄焦段对齐 `0.6x (S5KJN1) / 1x (OVX9100) / 5x (IMX858) / 前摄 (OV32B)`; 留证命令 / 观察哨兵: `bm dump -n com.huawei.hmos.camera \| grep -E "versionName\|permission"`; 界面截图)
- **A3** (验收项与操作步骤: **经典胶片色彩 (Classic Film LUT)四档画质 + 大师镜头 + 经典胶片色彩 (Classic Film LUT)相框水印（零 CPU 假算法）**：分别拍经典胶片色彩 (Classic Film LUT)经典/生动/单色、大师镜头 35/50/75/90mm，开启经典底栏与四边经典胶片色彩 (Classic Film LUT)相框水印; 客观量化 PASS 门槛: 成像色彩与人像虚化均由 OS4 原厂 MIVI 生成（无椭圆假虚化硬边、无 CPU 软编降画质）；水印机型、焦段、光圈、ISO、快门与 EXIF 完全一致且无裁切错位; 留证命令 / 观察哨兵: 原图 JPEG 核查 `SOF0` + EXIF + 水印视觉截图；`cam_host_diag.log` 零 `fallback`/`reencode`)
- **A4** (验收项与操作步骤: **真 50MP 高像素与 1080p60 防回归**：切 50MP 拍高细节场景 + 切 1080p60 录 15s; 客观量化 PASS 门槛: 50MP 输出分辨率 `8192x6144`（零绿色 UV 尾带、零 OOM）；1080p60 实测帧率稳定 `>=58 fps` 且防抖生效无黑屏; 留证命令 / 观察哨兵: 导出原图与视频用 `ffprobe` 验分辨率/帧率；人工目检底部 UV 边带)
- **A5** (验收项与操作步骤: **8K30 + 不限时 4K120 + 超广角回避 + 前摄 4K60**：主摄/5x 切 4K120 录 30s、8K30 录 20s；4K120 下切 `0.6x`；前摄切 4K60 录 15s; 客观量化 PASS 门槛: 主摄/5x 4K120 稳定录制（无 30s 硬时限）；切 `0.6x` 自动回避 S5KJN1 4K120 切回主摄无崩溃；8K30 与前摄 4K60 音画同步可回放；高负载触发 `thermd` L2/L3 降码率或 L4 优雅停录不死机; 留证命令 / 观察哨兵: `ffprobe` 验 `3840x2160@~120`、`7680x4320@~30`、码率 `<=240Mbps`；查 `thermd` 与 VPU 日志)
- **A6** (验收项与操作步骤: **全焦段 4K60 动态 HDR（10-bit P8.4）**：主摄/超广角/5x 开动态 HDR录 4K60 15s; 客观量化 PASS 门槛: 成片可正常回放无绿屏/花屏，码流为 HEVC Main10 + BT.2020/HLG + 合法 `NAL_UNSPEC62` RPU（无花屏/丢帧）; 留证命令 / 观察哨兵: 导出 `.mp4` 跑 `ffprobe -show_streams` + `dyn_hdr_tool info` 核验 Profile 8.4)
- **A7** (验收项与操作步骤: **决策 2B：真 240fps 慢动作 + AI 4x SLMT 960fps**：录 `1080p@240fps`、`720p@240fps` 及 AI 4x 插帧 960fps 档位; 客观量化 PASS 门槛: 预览保持流畅（`~30fps` 零黑屏），240fps 录像零 47fps 瓶颈；960fps 档位 UI 与详情明确显示 **「AI 插帧」** 字样，成片流畅无花帧; 留证命令 / 观察哨兵: `ffprobe` 验原生 240fps 与 AI 插帧输出；检查 UI 截图确认标注「AI 插帧」)
- **A8** (验收项与操作步骤: **14-bit UltraRAW DNG + 二段式 DPS 连拍**：专业模式开 14-bit RAW 连拍 3 张；普通模式快速连按快门 5 次; 客观量化 PASS 门槛: 生成有效 DNG 1.4 文件（`BitsPerSample=16`, `WhiteLevel=16383`, 正确 Bayer CFA/白平衡）；连拍快门响应顺滑、后台 DPS 全部成片落库无卡死/丢图; 留证命令 / 观察哨兵: `exiftool` / `dcraw -i -v` 验 DNG 头；图库核点 5/5 完整成片)
- **A9** (验收项与操作步骤: **双端 `<120ms` 互斥仲裁（HMOS 原生 <-> Android Container 经典胶片色彩 (Classic Film LUT)）**：原生相机预览中拉起 Android Container `MiuiCamera.apk`，拍照退出后回到原生相机，重复 3 轮; 客观量化 PASS 门槛: 切换耗时 `<120ms`，零黑屏死锁、零闪光灯常亮残留、回到原生后预览自动恢复；VoLTE 通话抢占场景不卡死; 留证命令 / 观察哨兵: `cat /data/vendor/dijun/cam_host_summary.txt` 查 `last_handover_us < 120000`)
- **A10** (验收项与操作步骤: **退出 0 进程回收压实 + `Enforcing=1` 零 AVC**：彻底划掉所有相机进程，静置过 `idle_timeout_ms`（35s）; 客观量化 PASS 门槛: `camera_active.state == 0`；provider/postproc/aidlbg 常驻进程数归 **`0`**、僵尸进程 **`0`**、`/dev/cam_binderfs` 已卸载、`dijun_camera_daemon` 无残留 `cam.v1` UDS 连接、FD 无增长；整轮测后相机相关 SELinux `avc: denied` 为 **`0`**; 留证命令 / 观察哨兵: `cat /data/vendor/dijun/camera_active.state`; `ps -eo pid,stat,comm \| grep -E "Z\|camera.provider\|postproc"`; `ls /proc/$(pidof dijun_camera_daemon)/fd \| wc -l`; `dmesg \| grep -i "avc:.*denied" \| grep -i cam`)

---

## 三、签收判定与异常回退规则

- **签收门槛**：`A1..A10` 全部通过且无新发 CppCrash/AppFreeze/内核 Oops，方可由总控将对应议题从 `PACKED` 升格为 `LIVE_ACCEPTED`（仍守 `Alpha 1` 定级；升 `Beta` 另需连续 `>=3` 天日常无影响使用实测）。
- **两败即停**：任一项连续复现两次失败立即停测抓取 `hilog` + `dmesg` + `/data/vendor/dijun/cam_host_*.log` 回传离线工位定根，严禁盲目重刷或私改 `/vendor/etc/dijun/camera_provider.conf` 回退已物理清退的旧桥。

---

## 四、可执行 `pre-C4` 回滚入口与回滚后双哨兵验真

> 仅在持有真机租约锁的主对话排窗内执行；严禁执行 `flash_all_lock.sh`、严禁触碰 L2 引导链（`xloader_*`/`bl2_*`/`uefi_*`/`tee_*`/GPT）或 `boot_logo_*`，且禁止依赖 `hdc shell` 退出码判真。

### 1. 入口 A：全量槽位 / `pre-C4` 基线镜像回滚（已刷入只读分区场景）

1. **前置核对**：先在宿主机复核归档 `pre-C4` 基线镜像目录（记作 `<PRE_C4_DIR>`，例如 Wave C3 基线 `5f3b0e28` 封包目录）的 `SHA256SUMS` 与设备当前活动槽。
2. **双哨兵对齐后二选一回滚**（方式 A2 严格遵守「先刷小分区、最后刷 `super` 并同步 `reboot-bootloader`」红线；仅在已核验双槽 `super` 物理扇区零交集且对槽保留完好 `pre-C4` 基线时方可使用方式 A1）：

```bash
# 0) Bootloader 双哨兵对齐（必须连续两次返回 dijun）
fastboot getvar product && fastboot getvar product
fastboot getvar current-slot

# 方式 A1：直接回切保留有完好 pre-C4 基线的备用槽
fastboot set_active <pre_c4_slot> && fastboot reboot

# 方式 A2：从校验通过的 <PRE_C4_DIR> 原槽回刷（小分区置前，super 置末）
fastboot flash boot_<slot> <PRE_C4_DIR>/boot.img
fastboot flash init_boot_<slot> <PRE_C4_DIR>/init_boot.img
fastboot flash vendor_boot_<slot> <PRE_C4_DIR>/vendor_boot.img
fastboot flash super <PRE_C4_DIR>/super.img
fastboot reboot-bootloader
fastboot getvar product && fastboot getvar product
fastboot reboot
```

### 2. 入口 B：开发期 `MS_BIND` 热调无损回退（仅热绑未刷盘场景）

若本轮测试采用工作区 `tools/hmos-workflow/hotbind_test_harness.sh` 做单子系统热绑覆盖，直接卸载挂载并重启相机守护（或整机 `reboot`）即可 100% 回到只读 `EROFS` 基线：

```bash
hdc shell "umount /vendor/bin/dijun_camera_daemon /vendor/bin/xring_cam_host /vendor/etc/dijun/camera_provider.conf 2>/dev/null; killall -TERM dijun_camera_daemon xring_cam_host 2>/dev/null; echo UNBIND_OK"
```

### 3. 回滚后强制双哨兵验真（每步必须核对显式回显哨兵）

```bash
# 哨兵 1：SELinux Enforcing 与系统启动状态
hdc shell "E=$(getenforce); echo ENFORCE=$E; test \"$E\" = Enforcing && echo ROLLBACK_SENTINEL_1_OK || echo ROLLBACK_SENTINEL_1_FAIL"

# 哨兵 2：相机守护存活、活跃状态归零与摘要文件就绪
hdc shell "cat /data/vendor/dijun/camera_active.state; head -n 5 /data/vendor/dijun/cam_host_summary.txt; ps -ef | grep -E 'dijun_camera_daemon|xring_cam_host' | grep -v grep; echo ROLLBACK_SENTINEL_2_OK"
```

回滚后确认 `ROLLBACK_SENTINEL_1_OK`、`ROLLBACK_SENTINEL_2_OK`、原生相机基础预览/拍照与手电均恢复正常，即完成回滚收口，保持离线定级不变并将失败原证带回离线工位。
