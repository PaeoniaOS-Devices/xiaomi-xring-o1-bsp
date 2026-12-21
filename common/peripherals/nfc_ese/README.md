**English** | [简体中文](README.zh-CN.md)

# `common/peripherals/nfc_ese` — NFC & eSE Adaptation

## BYOF SN220U RF Header & Middleware Configs

Vendor/NXP extracted files (`include/dijun_sn220u_rf_cfg.h`, `configs/libnfc-nci*.conf`, and `configs/libnfc-nxp*.conf`) are excluded from this public repository under the BYOF policy.

Generate the C header and optionally stage your local `.conf` files from your own device's `/odm/etc/libnfc-nxp.conf`, `/odm/etc/libnfc-nxp_RF.conf`, and `/odm/etc/libnfc-nci.conf`:

```bash
python3 tools/byof/generate_byof_configs.py nfc \
  --nxp-conf /path/to/odm/etc/libnfc-nxp.conf \
  --rf-conf /path/to/odm/etc/libnfc-nxp_RF.conf \
  --nci-conf /path/to/odm/etc/libnfc-nci.conf \
  --out-header common/peripherals/nfc_ese/include/dijun_sn220u_rf_cfg.h \
  --out-conf-dir /path/to/local-stage/nfc
```

Public builds include `include/dijun_sn220u_rf_cfg_byof.h`, which automatically detects a locally generated `dijun_sn220u_rf_cfg.h` via `__has_include` and otherwise compiles cleanly with an empty stub while logging an explicit `byof_missing` notice at runtime.
