[English](README.md) | **简体中文**

# `common/display-vdi` — 显示合成与缓冲 VDI

## BYOF 亮度映射曲线表

原厂显示亮度曲线表（`configs/engine_brightness_mapping_lut.xml`）按 BYOF 策略已从本公开仓库剥离。请从自有设备提取的面板校准 JSON 在本地生成：

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --panel-json /path/to/panel_bl.json \
  --out common/display-vdi/configs/engine_brightness_mapping_lut.xml
```

如需在无原厂文件环境下运行离线主机单测，可生成纯数学合成曲线：

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --mode synthetic \
  --out /tmp/engine_brightness_mapping_lut.xml
```

当 `engine_brightness_mapping_lut.xml` 不存在时，`tests/test_fix_r3p3_c_display_lut_meta_hgm_bootanim.cpp` 会对 T1 打印 `[SKIP-BYOF]` 并继续完成其余显示测试。

## BYOF 背光校准 C 头文件

`src/composer_vdi/dijun_drm_o2s_bl_lut.h` 仅保留零原厂数据的通用 4 锚点线性回落表。如需使用自有设备实测曲线，请从本地面板 JSON 生成：

```bash
python3 tools/byof/generate_byof_configs.py bl-lut-header \
  --panel-json /path/to/panel_bl.json \
  --out-header common/display-vdi/src/composer_vdi/dijun_drm_o2s_bl_lut_byof.h
```
