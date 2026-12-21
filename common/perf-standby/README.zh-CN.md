[English](README.md) | **简体中文**

# `common/perf-standby` — 性能、待机与基准测试套件

## BYOF 游戏调度配置

`configs/gamesched_config.xml` 未能证实源自 OpenHarmony 公开 Apache-2.0 仓库，已按 BYOF 策略剥离。请使用自有设备本地提取的文件执行路径修正（将 `/devfreq/ddrfreq/` 修正为 `/devfreq/ddr_devfreq/`）：

```bash
python3 tools/byof/generate_byof_configs.py gamesched \
  --input /path/to/local/gamesched_config.xml \
  --out common/perf-standby/configs/gamesched_config.xml
```

当该文件缺失时，`tests/verify_mod08p4_fscrypt_contract.py` 会输出 `[SKIP-BYOF]` 并继续校验其余契约文件。
