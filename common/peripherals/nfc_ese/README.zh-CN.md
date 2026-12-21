[English](README.md) | **简体中文**

# `common/peripherals/nfc_ese` — NFC 与 eSE 适配

## BYOF SN220U 射频头文件与中间件配置

原厂/NXP 提取文件（`include/dijun_sn220u_rf_cfg.h`、`configs/libnfc-nci*.conf` 与 `configs/libnfc-nxp*.conf`）按 BYOF 策略已从本公开仓库剥离。

请从自有设备本地提取的 `/odm/etc/libnfc-nxp.conf`、`/odm/etc/libnfc-nxp_RF.conf` 与 `/odm/etc/libnfc-nci.conf` 现场生成头文件（可选暂存 `.conf`）：

```bash
python3 tools/byof/generate_byof_configs.py nfc \
  --nxp-conf /path/to/odm/etc/libnfc-nxp.conf \
  --rf-conf /path/to/odm/etc/libnfc-nxp_RF.conf \
  --nci-conf /path/to/odm/etc/libnfc-nci.conf \
  --out-header common/peripherals/nfc_ese/include/dijun_sn220u_rf_cfg.h \
  --out-conf-dir /path/to/local-stage/nfc
```

公开源码通过 `include/dijun_sn220u_rf_cfg_byof.h` 自动探测本地生成的 `dijun_sn220u_rf_cfg.h`（`__has_include`）；缺失时以空桩安全通过编译，并在运行期明确输出 `byof_missing` 提示。
