**English** | [简体中文](HARDWARE.zh-CN.md)

# Xiaomi 15S Pro (`dijun`) — Hardware & Driver Status Matrix

Hardware inventory grouped directly by the `Xiaomi 15S Pro` (`dijun` / `XRING O1`) Linux 6.18 DeviceTree (`dts-reconstructed/6.18.21-os4.0.5.0/base.dts` and `dtbo/entry05_id090f0000_rev0.dts` in upstream [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree), with OpenHarmony / HarmonyOS incremental overlays in [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)), paired with current verified driver status.

> Status Legend: **Working** = verified on device; **Partial** = core path online with known remaining edge item; **Unsupported** = hardware/firmware boundary prevents support.

| Subsystem | Module | Status | Notes |
| :--- | :--- | :--- | :--- |
| **SoC & Core** | CPU / L3 / DDR DVFS | **Working** | `6.18.67-4k` LTS (`KMI_GENERATION=6`, `O1_Xhee2KVM`, `rust_binder.ko`) boots cleanly; `6.18.32` compatible. |
| **SoC & Core** | UFS Storage | **Working** | Dynamic `super`; `8/8` modem/calib partitions `ro,norecovery`. |
| **SoC & Core** | PMIC, Key & RTC | **Working** | Regulators, power key, and RTC operational. |
| **SoC & Core** | WDT, Buses, Pinctrl | **Working** | Watchdog closure, UART/SPI/I2C, and GPIO pinctrl working. |
| **Display** | DPU KMS | **Working** | DRM/KMS Atomic across 8 hardware planes. |
| **Display** | Primary Panel | **Working** | `1440x3200` LTPO `1-120Hz` and `1Hz` GRAM AOD verified. |
| **Display** | External DP Alt-Mode | **Partial** | `6.18.67-4k` link-status fix merged upstream; retest pending. |
| **GPU / Media** | GPU (`G925 MC16`) | **Working** | `TPIDR_EL0` EGL/GLES/Vulkan bridge + Mesa `PanVK`. |
| **GPU / Media** | Video (`VC9000D/E`) | **Working** | AVC/HEVC/VP9/AV1 decode; `P010` 4K60 encode (`DMA-BUF`). |
| **GPU / Media** | 6-Core NPU | **Working** | Cross-namespace NPU RPC bridge operational. |
| **Camera ISP** | Multi-Cam & Flash | **Working** | Multi-lens photo and `P010` 4K60 video working. |
| **Camera ISP** | Laser ToF | **Working** | ToF ranging operational. |
| **Audio** | Audio DSP & Card | **Working** | Speaker, earpiece, BT audio, and USB audio working. |
| **Audio** | Dual Speaker Amps | **Working** | Stereo output with hardware DSP protection. |
| **Audio** | USB Audio Offload | **Working** | USB-C DAC and headset audio working. |
| **Audio** | Linear Haptics | **Working** | System haptic feedback working. |
| **Connectivity** | Wi-Fi / BT (`MT6639`) | **Working** | Wi-Fi 6GHz `320MHz`, SoftAP, and high-bitrate BT audio. |
| **Connectivity** | 5G Modem (`T800`) | **Working** | 5G NR data, VoLTE calls, and SMS/MMS working. |
| **Connectivity** | GNSS Positioning | **Partial** | Bridge and ephemeris online; cold-boot sync pending. |
| **Input / Bio** | Touchscreen | **Working** | Multi-touch input and touch boost operational. |
| **Input / Bio** | Ultrasonic FP & TEE | **Working** | Enrollment and unlock verified (`Fail-Closed`). |
| **Input / Bio** | SensorHub | **Partial** | Basic ALS/orientation online; full SCP catalog pending. |
| **Input / Bio** | NFC & eSE | **Working** | Reader/writer working (`Fail-Closed` hardware path). |
| **Input / Bio** | UWB | **Working** | Kernel node and userland service ready. |
| **Input / Bio** | IR Blaster | **Partial** | SPI driver node ready; cold-boot autostart pending. |
| **USB / Power** | USB 3.2 & Type-C | **Working** | 10Gbps, `hdc`, and OTG working (DP Alt-Mode Partial). |
| **USB / Power** | Charging & Gauge | **Working** | 90W `PD_PPS`, 50W wireless, 10W rev, 80% bypass. |
| **Security** | SELinux | **Working** | Day-0 `Enforcing=1`, `neverallow == 0`, `HW_TEE=1`. |
| **Security** | KVM Virtualization | **Unsupported** | OEM `xhee` occupies EL2; `/dev/kvm` unavailable. |

### DeviceTree Node / Compatible Anchors

- **SoC & Core**: `XiaoMi,Xring_o1-o2s-phone`, `xring,xr-cpufreq`, `xring,l3_devfreq`, `xring,ddr_devfreq`, `xring,ufs`, `xring,pmic-regulator`, `xring,pmic-pwrkey`, `xring,pmic-rtc`, `snps,dw-wdt`, `xring,adsp-wdt`, `xring,dw-apb-uart`, `xring,dw-apb-ssi`, `xring,pinctrl`.
- **Display & GPU/Media**: `xring,dpu-kms`, `xring,dpu-cmdlist`, `xring,dpu-wb`, `xring,dsi-ctrl`, `xring,dsi-phy`, `xring,dsi-display`, `wp,wp_panel`, `xring,dp-display`, `arm,mali-midgard`, `xring,gpufreq`, `xring,vpu-dec`, `xring,vpu-enc`, `xring,npu_freq`, `xring,npu_dym`, `xring,hpc`.
- **Camera, Audio & Connectivity**: `xring,cam-device-manager`, `xring,csi-phy`, `xring,cam-sensor`, `xring,cam-i2c-flash`, `xring,cam-remote-proc`, `xring,stmvl53l8`, `xring,xr-asoc-snd`, `xring,xr-pcm-dsp`, `xring,xr-voip-dsp`, `cirrus,cs35l43`, `cirrus,cs35l45`, `xring,xr-audio-usb`, `cirrus,cs40l26a`, `xring,xr-haptic`, `xring,f1-connv3`, `xring,f1-wifi`, `xring,dw-pcie0`, `xring,dw-pcie1`, `xr,pcie-rawchan`.
- **Input, Sensors, USB & Security**: `xiaomi-touch-dijun`, `xring,touch_boost`, `xring,xrse`, `xsee`, `synaptics,sensorhub` (`als`, `amg`, `bar`, `mag`, `flicker`, `sar`), `nxp,sn-nci`, `nxp,sr200`, `ir-spi`, `xring,o1,usb`, `xring,snps,dwc3`, `xring,o1,usb-combophy`, `usb-c-connector`, `usb-repeater,PTN3222`, `mca,buckchg_jeita`, `mca,protocol_pd`, `mca,quick_wireless`, `mca,wireless_revchg`, `ti,bq27z561_master`, `xring,xhee-xrvm`.
- **Detail notes**: `CONFIG_SND_VERBOSE_PROCFS` enabled; `drm_dp_dpcd_read_link_status` fix merged in `Hi-Jiajun/xiaomi-xring-o1-kernel-modules`; SELinux `t=0.0s`, `REQUIRE_HW_TEE=1`, `SOFTWARE_FALLBACK=0` (`Alpha 1`).
