**English** | [简体中文](README.zh-CN.md)

# Board Profile: Xiaomi 15S Pro (`dijun`)

Board-specific overlay profile consuming shared `XRING O1` hardware adapters in [`../../../common/`](../../../common/).

- **DeviceTree Hardware & Driver Matrix**: [`HARDWARE.md`](HARDWARE.md)
- **Canonical Device Manifest**: [`UniOHOS/devices/devices/xiaomi/dijun/`](https://github.com/UniOHOS/devices/tree/main/devices/xiaomi/dijun)
- **Board Parameters**: [`board.conf`](board.conf)
- **Board Storage & Mount Scripts**: [`fs/`](fs/) (external EROFS / F2FS / ZRAM mount scripts)
- **Board Android Container Properties**: [`android-container/`](android-container/) (`build.prop`, `default.prop`, `prop.default`)

To add a sibling `XRING O1` device, create `profiles/<vendor>/<codename>/` alongside this directory instead of branching this repository.
