[English](README.md) | **简体中文**

# 本地 BYOF 配置生成工具（`tools/byof/`）

本公开仓库不托管原厂显示亮度曲线 LUT XML、NXP SN220U 射频调校头文件/配置文件及未经证实开源归属的调度 XML。请使用纯标准库工具 `generate_byof_configs.py`（`Apache-2.0`），从自有设备本地提取的文件现场生成。

## 常用命令

### 1. 生成 NFC SN220U 射频头文件与配置

```bash
python3 tools/byof/generate_byof_configs.py nfc \
  --nxp-conf /path/to/odm/etc/libnfc-nxp.conf \
  --rf-conf /path/to/odm/etc/libnfc-nxp_RF.conf \
  --nci-conf /path/to/odm/etc/libnfc-nci.conf \
  --out-header common/peripherals/nfc_ese/include/dijun_sn220u_rf_cfg.h \
  --out-conf-dir /path/to/local-stage/nfc
```

### 2. 生成显示亮度映射 LUT XML

基于自有设备面板校准 JSON 生成：

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --panel-json /path/to/panel_bl.json \
  --out common/display-vdi/configs/engine_brightness_mapping_lut.xml
```

或仅用于主机测试的纯数学合成曲线（零原厂数据）：

```bash
python3 tools/byof/generate_byof_configs.py display-lut \
  --mode synthetic \
  --out /tmp/engine_brightness_mapping_lut.xml
```

### 3. 生成显示背光校准 C 头文件

```bash
python3 tools/byof/generate_byof_configs.py bl-lut-header \
  --panel-json /path/to/panel_bl.json \
  --out-header common/display-vdi/src/composer_vdi/dijun_drm_o2s_bl_lut_byof.h
```

### 4. 本地修补 `gamesched_config.xml`

```bash
python3 tools/byof/generate_byof_configs.py gamesched \
  --input /path/to/local/gamesched_config.xml \
  --out common/perf-standby/configs/gamesched_config.xml
```

## 单测

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/byof/tests -v
```

> 严禁将本地生成的 BYOF 产物提交回公开仓库。
