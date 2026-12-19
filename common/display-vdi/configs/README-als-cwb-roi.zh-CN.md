[English](README-als-cwb-roi.md) | **简体中文**

# Stage 1D 屏下 ALS CWB ROI 与 Persist CIE 2015 部署说明

## 1. 配置模板（`als_cwb_roi.conf`）

- 只读默认模板路径：`/vendor/etc/dijun/als_cwb_roi.conf`（`0644 root:root`，按 `dijun_als_roi_parse_conf_file` 要求严格 `<= 511 B`）。
- 运行期覆盖路径：`/data/vendor/dijun/als_cwb_roi.conf`（`0644`，可选；优先级高于 `/vendor/etc/dijun/als_cwb_roi.conf`）。
- 默认值为 `enable=0`（Fail-Closed 显式启用）。完成真机 ALS ROI 基线验证后再设为 `enable=1`。
- Xiaomi 15S Pro（`dijun`）屏下 TCS3720 几何参数：`center_x=821`、`center_y=230`、`radius_px=30`。

## 2. 共享页跨命名空间路径与 DAC 要求（P0-1）

- 生产端（`composer_host`，`uid=3036`，`u:r:composer_host:s0`）写入并 mmap `/data/vendor/dijun/als_cwb_roi.bin`（4 KiB，64 字节 seqlock 记录，`u:object_r:dijun_sidecar_data_file:s0`）。
- 消费端（Sidecar 挂载命名空间内 `dijun_sensor_bridge`，`u:r:dijun_sidecar_bridge:s0`）经 `/data/vendor/dijun` 绑定挂载（`dijun_sidecar_init.c`）读取并 mmap 同一文件。
- 因 `composer_host` 无 `CAP_DAC_OVERRIDE` / `CAP_DAC_READ_SEARCH` 且 `/data/vendor/dijun` 为 `0775 root:system`，`post-fs-data` init 应预创建 `/data/vendor/dijun/als_cwb_roi.bin` 为 `0644 composer_host graphics` 并执行 `restorecon`（`display-vdi` 内零 `chmod`/`fchmod`）。

## 3. Persist CIE 2015 校准只读 DAC 与 SELinux 要求（P0-3）

- `/mnt/vendor/persist` 以 `ro,nosuid,nodev,noatime,noload,context=u:object_r:dijun_sidecar_file:s0` 只读挂载。
- `composer_host_40` 的只读 SELinux 授权定义于 `common/display-vdi/selinux/selinux_delta_r8r10_display_stage1d.cil`（`dijun_sidecar_file:dir { search }`、`dijun_sidecar_file:file { open read getattr }`）。
- DAC 前置条件：`composer_host`（`uid=3036`）无 `CAP_DAC_READ_SEARCH`，因此 `/mnt/vendor/persist/display` 须允许目录穿越（`>=0755` 或匹配附加组），`screenColorCal_panelInfo.txt` / `LUT_{sRGB,P3}_D{65,75}_0.txt` 须可读（`>=0644` 或组可读；内核屏体标识从 `/sys/class/mi_display/disp-DSI-0/wp_info` 读取）。严禁将 `/mnt/vendor/persist` 重新挂载为可写；若 persist DAC 拒绝读取，`dijun_vdi_apply_cie2015_for_gamut` Fail-Closed 回退至 3x4 PostPQ 色域矩阵。
