**English** | [简体中文](README.zh-CN.md)

# `common/display-vdi` — Display Composer & Buffer VDI

## BYOF Brightness Mapping LUT

The vendor display brightness LUT XML (`configs/engine_brightness_mapping_lut.xml`) is excluded from this public repository under the BYOF policy. Generate it locally from your own device's panel calibration JSON:

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --panel-json /path/to/panel_bl.json \
  --out common/display-vdi/configs/engine_brightness_mapping_lut.xml
```

For offline host unit testing without OEM files, generate a synthetic mathematical curve:

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --mode synthetic \
  --out /tmp/engine_brightness_mapping_lut.xml
```

When `engine_brightness_mapping_lut.xml` is absent, `tests/test_fix_r3p3_c_display_lut_meta_hgm_bootanim.cpp` reports `[SKIP-BYOF]` for T1 and executes all remaining display checks normally.

## BYOF Backlight Calibration C Header

`src/composer_vdi/dijun_drm_o2s_bl_lut.h` ships only a generic 4-anchor linear fallback with zero measured OEM data. Generate the optional local calibration header from your own device's panel JSON:

```bash
python3 tools/byof/generate_byof_configs.py bl-lut-header \
  --panel-json /path/to/panel_bl.json \
  --out-header common/display-vdi/src/composer_vdi/dijun_drm_o2s_bl_lut_byof.h
```
