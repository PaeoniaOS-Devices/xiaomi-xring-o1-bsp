**English** | [简体中文](README.zh-CN.md)

# Board Profile: Xiaomi 15S Pro (`dijun`)

Board-specific overlay profile consuming shared `XRING O1` hardware adapters in [`../../../common/`](../../../common/).

- **DeviceTree Hardware & Driver Matrix**: [`HARDWARE.md`](HARDWARE.md)
- **Canonical Device Manifest**: [`PaeoniaOS/devices/devices/xiaomi/dijun/`](https://github.com/PaeoniaOS/devices/tree/main/devices/xiaomi/dijun)
- **Board Parameters**: [`board.conf`](board.conf)
- **Board Storage & Mount Scripts**: [`fs/`](fs/) (external EROFS / F2FS / ZRAM mount scripts)
- **Board Android Container Properties**: [`android-container/`](android-container/) (`build.prop`, `default.prop`, `prop.default`)
- **Dual-Slot Bootloader Flasher**: [`flasher/`](flasher/) (`_a`/`_b`, `--skip-recovery`, `flash_mainline_final_r3p5p1.sh` & pure-ASCII CRLF `.bat`)

To add a sibling `XRING O1` device, create `profiles/<vendor>/<codename>/` alongside this directory instead of branching this repository.
