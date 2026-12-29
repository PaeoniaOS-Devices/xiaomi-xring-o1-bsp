[English](HARDWARE.md) | **简体中文**

# Xiaomi 15S Pro（`dijun`）硬件与驱动状态总表

本表按 **Xiaomi 15S Pro（`dijun` / `XRING O1`）** Linux 6.18 设备树（基础设备树位于上游 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) 的 `dts-reconstructed/6.18.21-os4.0.5.0/base.dts` 与 `dtbo/entry05_id090f0000_rev0.dts`，鸿蒙增量叠加层位于 [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)）逐项列出硬件模块及其当前驱动适配状态。

> 状态说明：**正常** = 真机实测功能正常；**部分正常** = 核心链路已通，存在少量待收口细节；**不支持** = 受硬件/底层固件限制无法支持。

| 子系统 | 硬件模块 | 状态 | 说明 |
| :--- | :--- | :--- | :--- |
| **SoC 与基础** | CPU / L3 / DDR 调频 | **正常** | `6.18.67-4k` LTS（兼容 `6.18.32`）稳定启动调频。 |
| **SoC 与基础** | UFS 存储 | **正常** | 动态 `super`，8 关键分区 `ro,norecovery`。 |
| **SoC 与基础** | PMIC / 按键 / RTC | **正常** | 稳压供电、电源键与实时时钟正常。 |
| **SoC 与基础** | 看门狗 / 总线 / GPIO | **正常** | 看门狗、UART/SPI/I2C 与 pinctrl 正常。 |
| **显示与视频** | DPU KMS | **正常** | DRM/KMS Atomic，8 硬件平面直出。 |
| **显示与视频** | 主屏 LTPO | **正常** | `1440x3200` `1-120Hz` 与 `1Hz` AOD 已验证。 |
| **显示与视频** | 外接 DP Alt-Mode | **部分正常** | `6.18.67-4k` 修复已合入上游，待联测复核。 |
| **GPU / 媒体** | GPU（`G925 MC16`） | **正常** | `TPIDR_EL0` 桥接 + 开源 Mesa `PanVK`。 |
| **GPU / 媒体** | 视频（`VC9000D/E`） | **正常** | 硬件解码与 `P010` 4K60 编码（`DMA-BUF`）。 |
| **GPU / 媒体** | 6 核 NPU | **正常** | 跨命名空间 NPU RPC 推理通道就绪。 |
| **影像与 ISP** | 多摄 ISP 与闪光灯 | **正常** | 多摄拍照与 `P010` 4K60 录像正常。 |
| **影像与 ISP** | 激光 ToF | **正常** | ToF 测距对焦正常。 |
| **音频与马达** | 音频 DSP 与声卡 | **正常** | 外放、听筒、蓝牙与 USB 音频正常。 |
| **音频与马达** | 双扬声器功放 | **正常** | 立体声双扬与硬件 DSP 保护正常。 |
| **音频与马达** | USB 音频直通 | **正常** | Type-C 耳机与外接 DAC 正常。 |
| **音频与马达** | 线性马达 | **正常** | 系统振感反馈正常。 |
| **无线与定位** | Wi-Fi / 蓝牙（`MT6639`） | **正常** | Wi-Fi 6GHz `320MHz`、AP 与高码率蓝牙。 |
| **无线与定位** | 5G 基带（`T800`） | **正常** | 5G NR 数据、VoLTE 与短信收发正常。 |
| **无线与定位** | GNSS 定位 | **部分正常** | 桥接与星历已通，冷启白名单待收口。 |
| **输入与传感** | 触控屏 | **正常** | 多点触控与触控加速正常。 |
| **输入与传感** | 超声波指纹 / TEE | **正常** | 录入与解锁已验证（`Fail-Closed`）。 |
| **输入与传感** | 传感器中枢 | **部分正常** | 基础光线方向在线，SCP 全量目录恢复中。 |
| **输入与传感** | NFC 与 eSE | **正常** | NFC 通信正常（`Fail-Closed`）。 |
| **输入与传感** | UWB 超宽带 | **正常** | 内核节点与用户态服务就绪。 |
| **输入与传感** | 红外发射（IR） | **部分正常** | SPI 节点就绪，冷启自启待收口。 |
| **USB 与充电** | USB 3.2 与 Type-C | **正常** | 10Gbps、`hdc` 与 OTG 正常（DP 部分正常）。 |
| **USB 与充电** | 快充与电量计 | **正常** | 90W `PD_PPS`、50W 无线、10W 反充、80% 旁路。 |
| **安全与虚拟化** | SELinux | **正常** | Day-0 `Enforcing=1`，`neverallow == 0`。 |
| **安全与虚拟化** | KVM 虚拟化 | **不支持** | 底层 `xhee` 占用 EL2，无 `/dev/kvm`。 |

### 设备树节点与 Compatible 锚点

- **SoC 与基础**：`XiaoMi,Xring_o1-o2s-phone`、`xring,xr-cpufreq`、`xring,l3_devfreq`、`xring,ddr_devfreq`、`xring,ufs`、`xring,pmic-regulator`、`xring,pmic-pwrkey`、`xring,pmic-rtc`、`snps,dw-wdt`、`xring,adsp-wdt`、`xring,dw-apb-uart`、`xring,dw-apb-ssi`、`xring,pinctrl`。
- **显示 / GPU / 媒体**：`xring,dpu-kms`、`xring,dpu-cmdlist`、`xring,dpu-wb`、`xring,dsi-ctrl`、`xring,dsi-phy`、`xring,dsi-display`、`wp,wp_panel`、`xring,dp-display`、`arm,mali-midgard`、`xring,gpufreq`、`xring,vpu-dec`、`xring,vpu-enc`、`xring,npu_freq`、`xring,npu_dym`、`xring,hpc`。
- **影像 / 音频 / 无线**：`xring,cam-device-manager`、`xring,csi-phy`、`xring,cam-sensor`、`xring,cam-i2c-flash`、`xring,cam-remote-proc`、`xring,stmvl53l8`、`xring,xr-asoc-snd`、`xring,xr-pcm-dsp`、`xring,xr-voip-dsp`、`cirrus,cs35l43`、`cirrus,cs35l45`、`xring,xr-audio-usb`、`cirrus,cs40l26a`、`xring,xr-haptic`、`xring,f1-connv3`、`xring,f1-wifi`、`xring,dw-pcie0`、`xring,dw-pcie1`、`xr,pcie-rawchan`。
- **输入 / 传感 / USB / 安全**：`xiaomi-touch-dijun`、`xring,touch_boost`、`xring,xrse`、`xsee`、`synaptics,sensorhub`（`als`、`amg`、`bar`、`mag`、`flicker`、`sar`）、`nxp,sn-nci`、`nxp,sr200`、`ir-spi`、`xring,o1,usb`、`xring,snps,dwc3`、`xring,o1,usb-combophy`、`usb-c-connector`、`usb-repeater,PTN3222`、`mca,buckchg_jeita`、`mca,protocol_pd`、`mca,quick_wireless`、`mca,wireless_revchg`、`ti,bq27z561_master`、`xring,xhee-xrvm`。
- **补充细节**：已开启 `KMI_GENERATION=6`、`O1_Xhee2KVM`、`rust_binder.ko`、`CONFIG_SND_VERBOSE_PROCFS`；`drm_dp_dpcd_read_link_status` 补丁已合入 `Hi-Jiajun/xiaomi-xring-o1-kernel-modules`；SELinux 满足 `t=0.0s`、`REQUIRE_HW_TEE=1`、`SOFTWARE_FALLBACK=0`（`Alpha 1`）。
