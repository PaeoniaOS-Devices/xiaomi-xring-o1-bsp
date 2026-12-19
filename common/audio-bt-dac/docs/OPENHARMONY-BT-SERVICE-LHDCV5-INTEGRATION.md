**English** | [简体中文](OPENHARMONY-BT-SERVICE-LHDCV5-INTEGRATION.zh-CN.md)

# OpenHarmony `bluetooth_service` Native High-Bitrate Codec Integration Guide

## 1. Architecture Overview

OpenHarmony's `libbt_bluetooth.z.so` is compiled with Clang Control-Flow Integrity (CFI) and exports C/C++ interfaces consumed by `libbtservice.z.so`. Rather than binary-patching closed-source libraries, `common/audio-bt-dac/` provides a clean C adapter layer (`libdijun_btaudio_offload_shim.z.so` + `sidecar-audio-bridge`):

1. **Multi-Codec Offload Shim (`libdijun_btaudio_offload_shim.z.so`)**:
   - Coordinates `LHDC V5`, `L2HC`, `LDAC`, `LC3`, `AAC`, and `SBC` negotiation with automatic fallback to `LDAC / AAC / SBC` when optional external encoder libraries on `/data` are absent or when voice calls (`IN_CALL`) preempt A2DP.
2. **OpenHarmony `bluetooth_service` Codec Factory Adapter (`src/ohos_bt_lhdcv5_plugin/`)**:
   - Exposes pure C entry points (`ohos_a2dp_lhdcv5_init`, `ohos_a2dp_lhdcv5_get_local_ie`, `ohos_a2dp_lhdcv5_is_peer_ie_compatible`, `ohos_a2dp_lhdcv5_negotiate_and_open`, `ohos_a2dp_lhdcv5_encode_to_rtp`, `ohos_a2dp_lhdcv5_update_abr`, `ohos_a2dp_lhdcv5_close`).

## 2. Source-Level Hook into `foundation/communication/bluetooth_service`

1. Register an A2DP Source SEP (`A2DP_CODEC_INDEX_SOURCE_LHDCV5`) advertising the capability IE from `ohos_a2dp_lhdcv5_get_local_ie()`.
2. Validate peer AVDTP vendor IEs via `ohos_a2dp_lhdcv5_is_peer_ie_compatible()`.
3. Invoke `ohos_a2dp_lhdcv5_negotiate_and_open()` on `OnAudioStart()`, falling back on non-zero return.
4. Pump PCM frames through `ohos_a2dp_lhdcv5_encode_to_rtp()` and link `libbt_bluetooth.z.so` against `libdijun_btaudio_offload_shim.z.so`.
