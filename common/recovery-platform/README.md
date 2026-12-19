**English** | [简体中文](README.zh-CN.md)

# XRING O1 Recovery Hardware Adaptation (`common/recovery-platform/`)

Xiaomi `XRING O1` hardware adaptation layer and Stage-1 dynamic A/B boot router pairing with the chipset-agnostic core engine in [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery).

## Layout

- `include/` -- Platform HAL headers (`xring_drm_fb.h`, `xring_haptics.h`, `xring_input_haptics.h`, `xring_platform.h`, `xring_usb_rescue.h`, `xring_charger_adapter.h`, `xring_stage1_router.h`).
- `recovery/` -- Atomic KMS `1440x3200@120Hz` DRM display (`xring_drm_display.c`), `CS40L26A` haptics (`xring_haptics.c`), touch/DT2W input (`xring_input_haptics.c`), non-blocking FunctionFS USB rescue & `Fastbootd` (`xring_usb_rescue.c`), topological `.ko` loader (`xring_kmod_loader.c`), block device mapper (`xring_block_devfs.c`), Wi-Fi teardown & `DJBC` power/slot controller (`xring_power_slot.c`), sanitized fault bundle glue (`xring_log_export_glue.{h,c}`), OLED-safe off-mode charger UI adapter (`xring_charger_adapter.c`), standalone `hdcd` LD_PRELOAD parameter provider (`rec_hdcd_param_shim.c`), and main entry (`dijun_recovery_main.c`).
- `stage1-init/` -- Stage-1 dynamic `_a`/`_b` smart boot router (`xring_stage1_router.{h,c}` and `dijun_stage1_main.c`).
- `tests/` -- Full integration test suite (`test_recovery_suite.c`, 680+ assertions in standalone cross-repo mode) linking `PaeoniaOS/recovery` `core/` with this XRING O1 platform layer under Normal, ASan+UBSan+LSan, and TSan.

## Joint Verification with `PaeoniaOS/recovery`

```bash
# Point PAEONIA_RECOVERY_DIR (legacy UNIOHOS_RECOVERY_DIR also accepted) to a local checkout of PaeoniaOS/recovery
make PAEONIA_RECOVERY_DIR=/path/to/PaeoniaOS/recovery verify
```
