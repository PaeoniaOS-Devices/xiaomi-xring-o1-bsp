[English](HARDWARE.md) | **简体中文**

# Xiaomi 15S Pro（`dijun`）硬件与驱动状态总表

本表按 **Xiaomi 15S Pro（`dijun` / `XRING O1`）** Linux 6.18 设备树（基础设备树位于上游 [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) 的 `dts-reconstructed/6.18.21-os4.0.5.0/base.dts` 与 `dtbo/entry05_id090f0000_rev0.dts`，鸿蒙增量叠加层位于 [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)）逐项列出硬件模块及其当前驱动适配状态。

> 状态说明：**正常** = 真机实测功能正常；**部分正常** = 核心链路已通，存在少量待收口细节；**不支持** = 受硬件/底层固件限制无法支持。

| 子系统分类 | 硬件模块 | 设备树节点 / Compatible | 驱动状态 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **SoC 与基础平台** | 处理器 / L3 / DDR 调频 | `XiaoMi,Xring_o1-o2s-phone`、`xring,xr-cpufreq`、`xring,l3_devfreq`、`xring,ddr_devfreq` | **正常** | Linux `6.18.67-4k` LTS（`KMI_GENERATION=6`、`O1_Xhee2KVM`、纯内存 `rust_binder.ko`、`CONFIG_SND_VERBOSE_PROCFS`，兼容原厂 `6.18.32`）稳定启动，全核簇 DVFS 调频正常 |
| **SoC 与基础平台** | UFS 存储控制器 | `xring,ufs` | **正常** | 动态 `super` 映射正常，8 个关键基带/校准分区 `ro,norecovery` 只读保护 |
| **SoC 与基础平台** | PMIC 电源 / 按键 / RTC | `xring,pmic-regulator`、`xring,pmic-pwrkey`、`xring,pmic-rtc` | **正常** | 稳压供电、电源键与实时时钟正常 |
| **SoC 与基础平台** | 看门狗、总线与引脚复用 | `snps,dw-wdt`、`xring,adsp-wdt`、`xring,dw-apb-uart`、`xring,dw-apb-ssi`、`xring,pinctrl` | **正常** | 看门狗、UART/SPI/I2C 与 GPIO 控制正常 |
| **显示与视频输出** | 显示处理器（DPU KMS） | `xring,dpu-kms`、`xring,dpu-cmdlist`、`xring,dpu-wb` | **正常** | DRM/KMS Atomic 合成，8 硬件平面直出正常 |
| **显示与视频输出** | 主屏面板（MIPI DSI LTPO） | `xring,dsi-ctrl`、`xring,dsi-phy`、`xring,dsi-display`、`wp,wp_panel` | **正常** | `1440x3200` LTPO `1-120Hz` 自适应与硬件 `1Hz` GRAM AOD 已点亮验证 |
| **显示与视频输出** | 外接视频输出（DP Alt-Mode） | `xring,dp-display` | **部分正常** | `Linux 6.18.67-4k` 存在 `drm_dp_dpcd_read_link_status` 回归；补丁已合入 `Hi-Jiajun/xiaomi-xring-o1-kernel-modules`，待下轮联测复核 |
| **GPU、多媒体与 NPU** | GPU（`Immortalis-G925 MC16`） | `arm,mali-midgard`、`xring,gpufreq` | **正常** | `TPIDR_EL0` 进程内 EGL/GLES/Vulkan 桥接 + 开源 Mesa `PanVK` 回退 |
| **GPU、多媒体与 NPU** | 视频硬编解码（`VC9000D/E`） | `xring,vpu-dec`、`xring,vpu-enc` | **正常** | 硬件 AVC/HEVC/VP9/AV1 解码与 10-bit `P010` 4K60 编码（零拷贝 `DMA-BUF`） |
| **GPU、多媒体与 NPU** | 6 核 NPU 推理单元 | `xring,npu_freq`、`xring,npu_dym`、`xring,hpc` | **正常** | 跨命名空间 NPU RPC 推理通道就绪 |
| **影像与相机 ISP** | 多摄相机 ISP 与闪光灯 | `xring,cam-device-manager`、`xring,csi-phy`、`xring,cam-sensor`、`xring,cam-i2c-flash`、`xring,cam-remote-proc` | **正常** | 多摄拍照与 10-bit `P010` 4K60 录像正常 |
| **影像与相机 ISP** | 激光对焦 ToF | `xring,stmvl53l8` | **正常** | ToF 测距对焦正常 |
| **音频与马达** | 音频 DSP 与声卡 | `xring,xr-asoc-snd`、`xring,xr-pcm-dsp`、`xring,xr-voip-dsp` | **正常** | 外放、听筒、蓝牙音频与 USB 音频路由正常 |
| **音频与马达** | 双扬声器功放 | `cirrus,cs35l43`、`cirrus,cs35l45` | **正常** | 立体声双扬与硬件 DSP 保护正常 |
| **音频与马达** | USB 音频直通 | `xring,xr-audio-usb` | **正常** | Type-C 耳机与外接 USB DAC 正常 |
| **音频与马达** | 线性马达 | `cirrus,cs40l26a`、`xring,xr-haptic` | **正常** | 系统振感反馈正常 |
| **无线通信与定位** | Wi-Fi 与蓝牙（`MT6639`） | `xring,f1-connv3`、`xring,f1-wifi` | **正常** | 支持 Wi-Fi 6GHz `320MHz`、AP 热点与蓝牙高码率音频 |
| **无线通信与定位** | 蜂窝 5G 基带（PCIe `T800`） | `xring,dw-pcie0`、`xring,dw-pcie1`、`xr,pcie-rawchan` | **正常** | 5G NR 数据网络、VoLTE 通话与短信收发正常 |
| **无线通信与定位** | GNSS 卫星定位 | `xring,f1-connv3`（GNSS 子通道） | **部分正常** | 原生 GNSS 桥接与辅助星历通道已通，冷启后位置权限白名单自动同步持续完善中 |
| **触控、生物识别与外设** | 触控屏与触控加速 | `xiaomi-touch-dijun`、`xring,touch_boost` | **正常** | 多点触控与触控加速正常 |
| **触控、生物识别与外设** | 汇顶（Goodix）超声波指纹 | `xring,xrse`、`xsee` | **正常** | 指纹录入与锁屏解锁已验证，严格遵守 `Fail-Closed` |
| **触控、生物识别与外设** | 传感器中枢（光线/陀螺仪/气压/地磁/SAR） | `synaptics,sensorhub`（`sensorhub,als`、`amg`、`bar`、`mag`、`flicker`、`sar`） | **部分正常** | 基础光线与方向兜底在线，SCP 全量传感器子目录恢复持续完善中 |
| **触控、生物识别与外设** | NFC 与安全芯片（eSE） | `nxp,sn-nci` | **正常** | NFC 通信正常，硬件安全路径严格遵守 `Fail-Closed` |
| **触控、生物识别与外设** | UWB 超宽带 | `nxp,sr200` | **正常** | 内核驱动节点与用户态服务就绪 |
| **触控、生物识别与外设** | 红外发射（IR） | `ir-spi` | **部分正常** | 内核 SPI 红外节点就绪，冷启后服务自拉起持续完善中 |
| **USB Type-C 与充电** | USB 3.2 控制器与 Type-C PHY | `xring,o1,usb`、`xring,snps,dwc3`、`xring,o1,usb-combophy`、`usb-c-connector`、`usb-repeater,PTN3222` | **正常** | USB 3.2 Gen 2（10Gbps）、`hdc` 与 OTG 正常（DP Alt-Mode 当前在 6.18.67-4k 为部分正常，详见显示行） |
| **USB Type-C 与充电** | 有线/无线快充与电量计 | `mca,buckchg_jeita`、`mca,protocol_pd`、`mca,quick_wireless`、`mca,wireless_revchg`、`ti,bq27z561_master` | **正常** | 90W 有线 `PD_PPS`、50W 无线、10W 反向无线充与 80% 旁路供电正常 |
| **安全与虚拟化** | SELinux 强制访问控制 | Linux Security Module（`SELinux`） | **正常** | 已验证 Day-0 `SELinux Enforcing=1`（`t=0.0s`，`neverallow == 0`，`REQUIRE_HW_TEE=1`，`SOFTWARE_FALLBACK=0`，`Alpha 1`） |
| **安全与虚拟化** | 硬件虚拟化（KVM） | `xring,xhee-xrvm` | **不支持** | 底层固件 `xhee` 占用 EL2，硬件不对外开放 `/dev/kvm` |
