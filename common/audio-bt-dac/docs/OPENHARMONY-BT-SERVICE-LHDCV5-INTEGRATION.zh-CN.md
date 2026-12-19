[English](OPENHARMONY-BT-SERVICE-LHDCV5-INTEGRATION.md) | **简体中文**

# OpenHarmony `bluetooth_service` 高码率蓝牙音频编解码接入指南

## 1. 架构说明

为避免对启用了 Clang CFI 的闭源蓝牙库做二进制硬改，`common/audio-bt-dac/` 采用干净的纯 C 插件适配层（`libdijun_btaudio_offload_shim.z.so` 配合 `sidecar-audio-bridge`）：

1. **多编解码器协商与自动回退（`libdijun_btaudio_offload_shim.z.so`）**：
   - 支持 `LHDC V5`、`L2HC`、`LDAC`、`LC3`、`AAC` 与 `SBC` 协商；当外部可选编码库不存在或进入通话抢占状态（`IN_CALL`）时，自动无损回退至 `LDAC / AAC / SBC`。
2. **OpenHarmony `bluetooth_service` 纯 C 适配入口（`src/ohos_bt_lhdcv5_plugin/`）**：
   - 导出 `ohos_a2dp_lhdcv5_init`、`ohos_a2dp_lhdcv5_get_local_ie`、`ohos_a2dp_lhdcv5_is_peer_ie_compatible`、`ohos_a2dp_lhdcv5_negotiate_and_open`、`ohos_a2dp_lhdcv5_encode_to_rtp`、`ohos_a2dp_lhdcv5_update_abr` 与 `ohos_a2dp_lhdcv5_close`。

## 2. 在开源 `foundation/communication/bluetooth_service` 中源码级接入

1. 注册 `A2DP_CODEC_INDEX_SOURCE_LHDCV5` 端点并广播 `ohos_a2dp_lhdcv5_get_local_ie()` 返回的能力信息元；
2. 在编解码工厂中使用 `ohos_a2dp_lhdcv5_is_peer_ie_compatible()` 校验对端 AVDTP 参数；
3. 在音频流启动时调用 `ohos_a2dp_lhdcv5_negotiate_and_open()`，非零返回时自动回退至标准编解码器；
4. 在发送循环中调用 `ohos_a2dp_lhdcv5_encode_to_rtp()` 封装 RTP 帧，并将 `libbt_bluetooth.z.so` 链接至 `libdijun_btaudio_offload_shim.z.so`。
