**English** | [简体中文](README-als-cwb-roi.zh-CN.md)

# Stage 1D ALS CWB ROI & Persist CIE 2015 Deployment Notes

## 1. Configuration Template (`als_cwb_roi.conf`)

- Read-only default template path: `/vendor/etc/dijun/als_cwb_roi.conf` (`0644 root:root`, size strictly `<= 511 B` per `dijun_als_roi_parse_conf_file`).
- Runtime override path: `/data/vendor/dijun/als_cwb_roi.conf` (`0644`, optional; takes precedence over `/vendor/etc/dijun/als_cwb_roi.conf`).
- Default template sets `enable=1` with Xiaomi 15S Pro (`dijun`) TCS3720 geometry `center_x=821`, `center_y=230`, `radius_px=30`. Setting `enable=0` in `/data/vendor/dijun/als_cwb_roi.conf` immediately reverts to Fail-Closed bypass.
- Low-DBV anti-black-crush & 4ch (C/R/G/B) spectral crosstalk compensation reversible switches (`anti_crush=1`, `low_dbv_knee=512`, `leak_cap_permille=850`, `low_dbv_ema_num=3`, `matrix_comp=1`): rolls off OLED leakage subtraction smoothly below DBV 512 and caps subtraction at <=85% with a >=1 count ambient floor to avoid dim-scene dead-black lockup. High-DBV (`>= low_dbv_knee`) linear ROI averages remain bit-exact.

## 2. Shared Page Cross-Namespace Path & DAC Requirements (P0-1)

- Producer (`composer_host`, `uid=3036`, `u:r:composer_host:s0`) writes and mmaps `/data/vendor/dijun/als_cwb_roi.bin` (4 KiB, 64-byte seqlock record, `u:object_r:dijun_sidecar_data_file:s0`).
- Consumer (`dijun_sensor_bridge` inside Sidecar mount namespace, `u:r:dijun_sidecar_bridge:s0`) reads and mmaps the same file via the `/data/vendor/dijun` bind-mount (`dijun_sidecar_init.c`).
- Because `composer_host` runs without `CAP_DAC_OVERRIDE` / `CAP_DAC_READ_SEARCH` and `/data/vendor/dijun` is `0775 root:system`, `post-fs-data` init should pre-create `/data/vendor/dijun/als_cwb_roi.bin` with `0644 composer_host graphics` + `restorecon` (zero `chmod`/`fchmod` in `display-vdi`).

## 3. Persist CIE 2015 Calibration Read-Only DAC & SELinux Requirements (P0-3)

- `/mnt/vendor/persist` is mounted `ro,nosuid,nodev,noatime,noload,context=u:object_r:dijun_sidecar_file:s0`.
- SELinux read-only access for `composer_host_40` is granted in `common/display-vdi/selinux/selinux_delta_r8r10_display_stage1d.cil` (`dijun_sidecar_file:dir { search }`, `dijun_sidecar_file:file { open read getattr }`).
- DAC prerequisite: `composer_host` (`uid=3036`) has no `CAP_DAC_READ_SEARCH`, so `/mnt/vendor/persist/display` must permit directory traversal (`>=0755` or matching supplementary group) and `screenColorCal_panelInfo.txt` / `LUT_{sRGB,P3}_D{65,75}_0.txt` must be readable (`>=0644` or group-readable; kernel panel identity is read from `/sys/class/mi_display/disp-DSI-0/wp_info`). Never remount `/mnt/vendor/persist` read-write; if persist DAC denies read, `dijun_vdi_apply_cie2015_for_gamut` fails closed to the 3x4 PostPQ gamut matrix.
