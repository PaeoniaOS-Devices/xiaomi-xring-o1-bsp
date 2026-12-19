[English](FLASH-GUIDE.md) | **简体中文**

# 小米 15S Pro (`dijun` / XRING O1) HarmonyOS NEXT 7.0 R3.5.1 双槽 Bootloader 线刷与回退指南

- **版本标识**：`MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-安卓方案（安卓容器方案）-OPT1-S1S4B-FASTDEV-20261208`
- **适用机型**：小米 15S Pro（`dijun`，`25042PN24C`，官方已解锁 Bootloader）
- **唯一底包基线**：小米 HyperOS `OS4.0.5.0.XODCNXM`
- **刷机套件核心特性**：
  - 完整支持 `_a` / `_b` 双槽任选刷写、`--skip-recovery` 跳过重刷 Recovery、`--super-only` 增量单刷 `super`、`--wipe-data` 二次确认清数据与 `--dry-run` 零写入预检。
  - Linux / macOS（`flash_mainline_final_r3p5p1.sh`）与 Windows（`flash_mainline_final_r3p5p1.bat`，100% 纯 7-bit ASCII 与严格 `CRLF`，支持双击纯 ASCII 交互菜单与命令行双模式）功能完全对等。
  - 严格内置 2026-12-07 实硅物理红线防护：先刷小物理分区 -> 后刷 `super` -> 强制 `fastboot reboot-bootloader` 同步落盘 -> 再次双哨兵复验 -> 按需擦除 `userdata` -> `set_active` -> `reboot`。

---

## 一、本版 5 枚现役镜像清单与精确 SHA-256 锚点

本套件采用零复制清单引用模式（详见同目录 `RELEASE-MANIFEST.json`），所有镜像在触碰 `fastboot` 前均强制校验精确字节数与 64 位 SHA-256，任意 1 字节偏差均立即中止（Fail-Closed）：

| 顺序 | 逻辑角色 | 目标分区 | 精确体积 (Bytes) | 完整 64 位 SHA-256 | 来源锚点说明 |
| :---: | :--- | :--- | ---: | :--- | :--- |
| 1 | `boot` | `boot_<slot>` | `100,663,296` | `2f1bb44a370d4e740b925f3e064d583b1f0062dc73925668c7b555ea53f26c8a` | `#223` Linux `6.18.32-4k opt4-v3.3.7`（`hdr_sz=1584`） |
| 2 | `vendor_boot` | `vendor_boot_<slot>` | `100,663,296` | `e0bbd12eb42c0c87eae5b687c7b025bae51d175c6473863c9f6393bedbcd7caa` | `#305` 内核模块与 DTB（`hdr_sz=2128`） |
| 3 | `init_boot` | `init_boot_<slot>` | `16,777,216` | `1cb6077c530149c37095506350576dee2ec282b9d75f5fd7d9be69d51c70ff81` | `#305` Stage-1 引导与隔离救援串口 |
| 4 | `recovery` | `recovery_<slot>`（可选） | `104,857,600` | `9c140e29c5f89446aee53fb156ee80fa8b4316a714113faefb70b920936e800e` | `#390` 自研 UniOHOS Recovery（静态 `f2fs-tools 1.17.0`） |
| 5 | `super` | `super` | `8,152,374,708` | `abf89a4f020a2f8d65f84ef6c17354494434fa91fbfceb5440a5ba1fb11eb2c8` | `#454` `MAINLINE-FINAL-R3.5.1` 双槽稀疏镜像（净余 `2,956.20 MiB`） |

> 提示：若需把套件单独拷到另一台电脑或 U 盘，只需将上述 5 枚镜像按标准文件名（`boot_b.img`、`vendor_boot_b.img`、`init_boot_b.img`、`recovery_b.img`、`super.img`；亦兼容 `boot.img` / `boot_a.img` 等槽位变体）放进同一文件夹（例如同级 `images/` 目录），运行脚本时自动识别，或传入 `--images-dir <目录路径>` 指定位置。

---

## 二、为什么必须「先小分区、后 super、再 reboot-bootloader 与双哨兵」？

1. **防止 XRING O1 引导固件吞写小分区**：
   - 实硅块设备回读证实：若在同一轮 Fastboot 会话中先刷写约 7.59 GiB 的分片 `super`，紧随其后刷写 `vendor_boot`、`init_boot` 或 `recovery` 时，手机闭源引导固件的异步 UFS 写队列会返回假的 `OKAY` 并静默丢弃小分区数据。
   - 本套件脚本强制把全部小物理分区放在 `super` 之前刷完，最后才刷 `super`，随后**立即执行 `fastboot reboot-bootloader`** 逼迫手机把 UFS 写缓存全部冲刷落盘并重启回 Fastboot 界面。
2. **什么是「双哨兵对齐」？**
   - 刷前与 `reboot-bootloader` 重连后，脚本都会连续两次向手机询问 `fastboot getvar product`（确保两次都精确返回 `dijun`），同时核查 `unlocked == yes`（已解锁）与 `is-userspace == no`（处于原生 Bootloader Fastboot 界面而非用户态模式）。任意一项异常都会立刻熔断退出。
   - 刷写 `super` 后手机会短暂黑屏并自动重新回到 Fastboot 界面，这正是落盘同步过程，**期间请勿拔掉 USB 数据线**。
3. **`_a` / `_b` 双槽任选与物理扇区边界说明**：
   - 本版 `super.img` 内含 `Metadata slot count: 2`（`dual-ab` 元数据），因此用户可自由选择 `--slot b`（推荐）或 `--slot a` 刷入并启动。
   - 需要注意：`super.img` 的 `Slot 0` 与 `Slot 1` 默认共享物理扇区，用于同时兼容两槽启动，**未重新划分独立尾部扇区前，请勿把另一槽当成互不干扰的免损沙箱随意写入**。

---

## 三、刷前准备与离线干跑验证

1. **硬件与工具确认**：
   - 手机已官方解锁 Bootloader（`unlocked: yes`），当前固件底包为小米 HyperOS `OS4.0.5.0.XODCNXM`。
   - 首次跨刷前，请确认已经备份机内原厂校准分区与个人重要资料。
   - 电脑已安装 Google Android `platform-tools`（含 `fastboot`）并加入系统 `PATH`，或直接解压放在本套件同级 `platform-tools/` 文件夹下。
   - 手机彻底关机，长按 **「音量下 + 电源键」** 进入小米 Fastboot 界面，使用稳定 USB 数据线连接电脑。
2. **建议先跑一次 100% 离线只读 `--dry-run`（不触碰手机）**：
   - **Linux / macOS**：
     ```bash
     bash flash_mainline_final_r3p5p1.sh --slot b --dry-run
     ```
   - **Windows（CMD 或 PowerShell；PowerShell 中请加 `.\` 前缀）**：
     ```bat
     REM CMD:
     flash_mainline_final_r3p5p1.bat --slot b --dry-run

     REM PowerShell:
     .\flash_mainline_final_r3p5p1.bat --slot b --dry-run
     ```
   - 看到全部镜像 `[VERIFY OK]` 以及 `[DRY-RUN PASS]`，且计划顺序为「刷前双哨兵 -> 小分区 -> `super` -> `reboot-bootloader` + 二次双哨兵 -> `set_active` -> `reboot`」即可进入实刷。

---

## 四、常用刷机场景速查

### 场景 1：全量双槽刷写（保留现网 `/data`，推荐首次升级或切换槽位）

- **Linux / macOS**：
  ```bash
  # 刷入 _b 槽（推荐）
  bash flash_mainline_final_r3p5p1.sh --slot b

  # 刷入 _a 槽
  bash flash_mainline_final_r3p5p1.sh --slot a
  ```
- **Windows**：
  - **最简单方式**：直接鼠标双击 `flash_mainline_final_r3p5p1.bat`，在纯 ASCII 菜单中输入 `1`（刷入 Slot B）或 `2`（刷入 Slot A），再按提示确认即可（为避开 Windows `cmd.exe` 在 `CP65001` 下中文乱码和断行问题，脚本内提示为纯英文，请对照本手册选项操作）。
  - **命令行方式**：
    ```bat
    flash_mainline_final_r3p5p1.bat --slot b
    ```

### 场景 2：跳过重刷 Recovery（`--skip-recovery`）

若机内已安装新版 `#390` UniOHOS Recovery 且只想更新内核、引导与系统分区：
- **Linux / macOS**：`bash flash_mainline_final_r3p5p1.sh --slot b --skip-recovery`
- **Windows**：`flash_mainline_final_r3p5p1.bat --slot b --skip-recovery`

### 场景 3：增量升级仅单刷 `super`（`--super-only`）

若手机当前已在运行 R3 系列（`boot`/`vendor_boot`/`init_boot`/`recovery` 与本版锚点一致），只想快速增量升级至 `R3.5.1`（保留所有小物理分区与 `/data`）：
- **Linux / macOS**：
  ```bash
  bash flash_mainline_final_r3p5p1.sh --super-only
  ```
- **Windows**：双击菜单选 `3`，或命令行运行：
  ```bat
  flash_mainline_final_r3p5p1.bat --super-only
  ```
- 若增量单刷同时还希望明确指定活动槽位，可追加 `--slot b`（或 `--slot a`）。

### 场景 4：显式清空用户数据并重新开荒（`--wipe-data`）

脚本**默认永远保留 `/data`**。只有在需要彻底干净重装（例如启用全盘硬件加密与全新开机向导）时才显式加入 `--wipe-data`：
- **Linux / macOS**：`bash flash_mainline_final_r3p5p1.sh --slot b --wipe-data`
- **Windows**：`flash_mainline_final_r3p5p1.bat --slot b --wipe-data`
- 交互确认时需**先后输入 `WIPE_DATA` 与 `YES`** 两道确认词（非交互 `-y`/`--yes` 模式下必须同时附加 `--confirm-wipe-data`，绝不误删）。
- **重要后续动作**：擦除 `userdata` 后，脚本不会破坏 `/metadata` 与校准分区；建议开机前先进入自研 **UniOHOS Recovery**（关机后长按「音量上 + 电源键」），点击 **「清除数据 -> 格式化 /data（输入 yes）」** 以生成 UFS 几何对齐零压缩 F2FS 分区，再点击「重启系统」。

### 全部命令行选项汇总

| 参数 | Linux/macOS (`.sh`) | Windows (`.bat`) | 说明 |
| :--- | :---: | :---: | :--- |
| `--slot a\|b` | 支持 | 支持 | 指定目标槽位（仅允许精确小写 `a` 或 `b`） |
| `--skip-recovery` | 支持 | 支持 | 跳过刷写 `recovery_<slot>` |
| `--super-only` | 支持 | 支持 | 增量模式，仅校验并单刷 `super`（仍强制 `reboot-bootloader` + 二次双哨兵） |
| `--wipe-data` | 支持 | 支持 | 显式请求擦除 `userdata`（必须二次确认，绝不默认擦除，绝不触碰 `metadata`） |
| `--confirm-wipe-data` | 支持 | 支持 | 与 `--wipe-data --yes` 配套的非交互式二次确认开关 |
| `--images-dir <目录>` | 支持 | 支持 | 指定平铺镜像目录（覆盖默认的 `RELEASE-MANIFEST.json` 相对定位） |
| `--manifest <文件>` | 支持 | 支持 | 手动指定 `RELEASE-MANIFEST.json` 路径 |
| `--dry-run` | 支持 | 支持 | 离线校验镜像哈希并打印执行计划，零 `fastboot` 写入 |
| `-y` / `--yes` | 支持 | 支持 | 跳过普通确认（仍强制全量校验与双哨兵；全量模式必须显式传 `--slot`） |
| `--no-reboot` | 支持 | 支持 | 完成同步与设槽后停留在 Bootloader，不执行最后重启 |
| `-s` / `--serial <ID>` | 支持 | 支持 | 多设备连接时指定目标手机序列号 |
| `--no-pause` | 不适用 | 支持 | Windows 结束时不等待按任意键退出 |
| `-h` / `--help` | 支持 | 支持 | 显示参数帮助 |

---

## 五、安全禁令与回退路径

1. **永久红线（脚本内已硬编码白名单拦死）**：
   - 绝不执行任何回锁 Bootloader 操作；
   - 绝不向底层引导链分区、GPT 分区表、`metadata` 分区或原厂校准分区执行写入或擦除；
   - 绝不使用可能触发异常重入的跳转指令，所有重启与模式切换仅限标准 `reboot-bootloader` 与 `reboot`。
2. **刷机失败或系统无法启动时的回退路径**：
   - **情况 A（镜像哈希不匹配或双哨兵报错）**：脚本已在触碰手机前直接退出，设备未被改写，请重新核对镜像完整度或检查 USB 连接与 Fastboot 状态。
   - **情况 B（刷完无法正常进入系统）**：
     1. 长按「音量下 + 电源键」约 10 秒强制重启回到 Bootloader Fastboot 界面；
     2. 若此前仅升级了 `super`（`--super-only`），直接用上一个已知可启动版本的 `super.img` 重新执行单刷 + `fastboot reboot-bootloader` + 双哨兵对齐即可恢复；
     3. 若需要切换回另一套已知可用槽位，在确认另一槽物理分区完好且 `super` 元数据匹配的前提下，执行 `fastboot set_active <旧槽位>` 后重启；
     4. 若需要彻底回到小米原厂 HyperOS `OS4.0.5.0.XODCNXM`，在 Bootloader 下使用不回锁的原厂恢复方案刷回原厂分区镜像（切勿误选任何带回锁选项的脚本）。
   - **情况 C（需在 Recovery 下排查或重新格式化 `/data`）**：关机后长按「音量上 + 电源键」进入自研 UniOHOS Recovery，可使用触摸菜单格式化 `/data` 或连接电脑通过 `0x12d1:0x5000` 救援通道导出日志诊断。
