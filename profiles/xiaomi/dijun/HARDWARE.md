**English** | [简体中文](HARDWARE.zh-CN.md)

# Xiaomi 15S Pro (`dijun`) — Hardware & Driver Status Matrix

Hardware inventory grouped directly by the `Xiaomi 15S Pro` (`dijun` / `XRING O1`) Linux 6.18 DeviceTree (`dts-reconstructed/6.18.21-os4.0.5.0/base.dts` and `dtbo/entry05_id090f0000_rev0.dts` in upstream [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree), with OpenHarmony / HarmonyOS incremental overlays in [`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)), paired with current verified driver status.

> Status Legend: **Working** = verified on device; **Partial** = core path online with known remaining edge item; **Unsupported** = hardware/firmware boundary prevents support.

| Subsystem | Hardware Component | DeviceTree Node / Compatible | Driver Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **SoC & Core** | CPU / L3 / DDR DVFS | `XiaoMi,Xring_o1-o2s-phone`, `xring,xr-cpufreq`, `xring,l3_devfreq`, `xring,ddr_devfreq` | **Working** | Linux `6.18.67-4k` LTS (`KMI_GENERATION=6`, `O1_Xhee2KVM`, `rust_binder.ko`, `CONFIG_SND_VERBOSE_PROCFS`; stock `6.18.32` compatible) boots with full cluster DVFS |
| **SoC & Core** | UFS Storage Controller | `xring,ufs` | **Working** | Dynamic `super` + `8/8` modem/calibration partitions mounted `ro,norecovery` |
| **SoC & Core** | PMIC, Power Key & RTC | `xring,pmic-regulator`, `xring,pmic-pwrkey`, `xring,pmic-rtc` | **Working** | Regulators, power key, and RTC operational |
| **SoC & Core** | Watchdog, Buses & Pinctrl | `snps,dw-wdt`, `xring,adsp-wdt`, `xring,dw-apb-uart`, `xring,dw-apb-ssi`, `xring,pinctrl` | **Working** | Watchdog closure, UART/SPI/I2C, and GPIO pinctrl working |
| **Display & Video** | Display Processor (DPU KMS) | `xring,dpu-kms`, `xring,dpu-cmdlist`, `xring,dpu-wb` | **Working** | DRM/KMS Atomic composition across 8 hardware planes |
| **Display & Video** | Primary Panel (MIPI DSI LTPO) | `xring,dsi-ctrl`, `xring,dsi-phy`, `xring,dsi-display`, `wp,wp_panel` | **Working** | `1440x3200` LTPO `1-120Hz` and hardware `1Hz` GRAM AOD lit and verified |
| **Display & Video** | External Video (DP Alt-Mode) | `xring,dp-display` | **Partial** | `drm_dp_dpcd_read_link_status` regression observed on `Linux 6.18.67-4k`; fix merged in `Hi-Jiajun/xiaomi-xring-o1-kernel-modules`, pending next joint on-device retest |
| **GPU, Media & NPU** | GPU (`Immortalis-G925 MC16`) | `arm,mali-midgard`, `xring,gpufreq` | **Working** | In-process `TPIDR_EL0` EGL/GLES/Vulkan bridge + open-source Mesa `PanVK` fallback |
| **GPU, Media & NPU** | Video Codec (`VC9000D/E`) | `xring,vpu-dec`, `xring,vpu-enc` | **Working** | Hardware AVC/HEVC/VP9/AV1 decode & 10-bit `P010` 4K60 encode via zero-copy `DMA-BUF` |
| **GPU, Media & NPU** | 6-Core NPU | `xring,npu_freq`, `xring,npu_dym`, `xring,hpc` | **Working** | Cross-namespace NPU RPC bridge operational |
| **Camera ISP** | Multi-Camera ISP & Flash | `xring,cam-device-manager`, `xring,csi-phy`, `xring,cam-sensor`, `xring,cam-i2c-flash`, `xring,cam-remote-proc` | **Working** | Multi-lens photo & 10-bit `P010` 4K60 video working |
| **Camera ISP** | Laser Focus ToF | `xring,stmvl53l8` | **Working** | ToF ranging operational |
| **Audio & Haptics** | Audio DSP & Sound Card | `xring,xr-asoc-snd`, `xring,xr-pcm-dsp`, `xring,xr-voip-dsp` | **Working** | Speaker, earpiece, Bluetooth audio, and USB audio routing working |
| **Audio & Haptics** | Dual Speaker Amplifiers | `cirrus,cs35l43`, `cirrus,cs35l45` | **Working** | Stereo dual-speaker output with hardware DSP protection |
| **Audio & Haptics** | USB Audio Offload | `xring,xr-audio-usb` | **Working** | USB-C DAC & headset audio working |
| **Audio & Haptics** | Linear Haptics Motor | `cirrus,cs40l26a`, `xring,xr-haptic` | **Working** | System haptic feedback working |
| **Connectivity & GNSS** | Wi-Fi & Bluetooth (`MT6639`) | `xring,f1-connv3`, `xring,f1-wifi` | **Working** | Wi-Fi 6GHz `320MHz`, SoftAP hotspot, and high-bitrate BT audio working |
| **Connectivity & GNSS** | Cellular 5G Modem (`T800` PCIe) | `xring,dw-pcie0`, `xring,dw-pcie1`, `xr,pcie-rawchan` | **Working** | 5G NR data, VoLTE calls, and SMS/MMS working |
| **Connectivity & GNSS** | GNSS Satellite Positioning | `xring,f1-connv3` (GNSS sub-channel) | **Partial** | Native GNSS bridge & ephemeris channel online; cold-boot location settings whitelist sync in progress |
| **Touch, Bio & Sensors** | Touchscreen & Touch Boost | `xiaomi-touch-dijun`, `xring,touch_boost` | **Working** | Multi-touch input and touch boost operational |
| **Touch, Bio & Sensors** | Ultrasonic Fingerprint & TEE | `xring,xrse`, `xsee` (Goodix ultrasonic) | **Working** | Enrollment & lockscreen unlock verified (`Fail-Closed`) |
| **Touch, Bio & Sensors** | SensorHub (ALS/IMU/Baro/Mag/SAR) | `synaptics,sensorhub` (`sensorhub,als`, `amg`, `bar`, `mag`, `flicker`, `sar`) | **Partial** | Basic ALS & orientation fallback online; full SCP sub-sensor catalog recovery in progress |
| **Touch, Bio & Sensors** | NFC & Embedded Secure Element | `nxp,sn-nci` | **Working** | NFC reader/writer working (`Fail-Closed` hardware path) |
| **Touch, Bio & Sensors** | Ultra-Wideband (UWB) | `nxp,sr200` | **Working** | Kernel node and userland service ready |
| **Touch, Bio & Sensors** | Infrared Blaster (IR) | `ir-spi` | **Partial** | Kernel SPI IR driver node ready; cold-boot service autostart in progress |
| **USB Type-C & Power** | USB 3.2 Controller & Type-C PHY | `xring,o1,usb`, `xring,snps,dwc3`, `xring,o1,usb-combophy`, `usb-c-connector`, `usb-repeater,PTN3222` | **Working** | USB 3.2 Gen 2 (10Gbps), `hdc`, and OTG working (DP Alt-Mode currently Partial on 6.18.67-4k; see Display row) |
| **USB Type-C & Power** | Wired/Wireless Charging & Fuel Gauge | `mca,buckchg_jeita`, `mca,protocol_pd`, `mca,quick_wireless`, `mca,wireless_revchg`, `ti,bq27z561_master` | **Working** | 90W `PD_PPS`, 50W wireless, 10W reverse wireless, and `80%` thermal bypass working |
| **Security & Virt** | SELinux Access Control | Linux Security Module (`SELinux`) | **Working** | Verified **Day-0 `Enforcing=1`** (`t=0.0s`, `neverallow == 0`, `REQUIRE_HW_TEE=1`, `SOFTWARE_FALLBACK=0`, `Alpha 1`) |
| **Security & Virt** | Hardware Virtualization (KVM) | `xring,xhee-xrvm` | **Unsupported** | OEM EL2 hypervisor (`xhee`) occupies EL2; `/dev/kvm` unavailable |
