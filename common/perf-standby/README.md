**English** | [简体中文](README.zh-CN.md)

# `common/perf-standby` — Performance, Standby & Bench Suite

## BYOF Game Scheduler Configuration

`configs/gamesched_config.xml` could not be verified as originating from a public OpenHarmony Apache-2.0 repository and has been excluded under the BYOF policy. Normalize your own locally extracted copy (fixes `/devfreq/ddrfreq/` to `/devfreq/ddr_devfreq/`):

```bash
python3 tools/byof/generate_byof_configs.py gamesched \
  --input /path/to/local/gamesched_config.xml \
  --out common/perf-standby/configs/gamesched_config.xml
```

When absent, `tests/verify_mod08p4_fscrypt_contract.py` emits `[SKIP-BYOF]` for `gamesched_config.xml` and continues checking the remaining contract targets.
