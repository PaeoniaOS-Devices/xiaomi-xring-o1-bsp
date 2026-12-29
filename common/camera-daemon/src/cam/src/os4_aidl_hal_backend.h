/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_OS4_AIDL_HAL_BACKEND_H
#define DIJUN_OS4_AIDL_HAL_BACKEND_H

/* ============================================================================
 * CAM-S2 Lightweight Stock OS4 AIDL V2 Camera HAL Backend (`Os4AidlHalBackend`)
 *
 * Talks directly to stock OS4.0.5.0 `vendor.xring.camera.provider-service`
 * (with 79 MIVI plugins + 15 suite libs) over the isolated CAM-S1 binderfs
 * (`/dev/cam_binderfs/binder`) managed via Layer-4 control socket
 * `/dev/unix/socket/dijun/cam_provider.v1`.
 *
 * Key Architectural Invariants (`PLAN-ANCHORS.md` + 2026-12-18 finalization):
 *   1. Pure `-nostdlib++` C++17 (zero libc++/libstdc++ ABI dependency, zero
 *      `abort`/`assert`/`exit` imports, ASan/UBSan/LSan/TSan clean).
 *   2. Boot-time 0-resident lazy standby (`ConfigureStandby()`), persistent
 *      connected bound-lease keepalive (`lease_sock_fd_` + `HEARTBEAT`), clean
 *      idle lease release (`ReleaseIdleLease()`), and bounded auto-reconnect
 *      self-healing on `-EPIPE` / `BR_DEAD_REPLY` / `POLLHUP`.
 *   3. Direct Linux 6.18 64-bit Binder ioctl + binary-verified Android Stable
 *      AIDL V2 AParcel codec (`ICameraProvider` V2, `ICameraDevice` V2,
 *      `ICameraDeviceSession` V2, `ICameraDeviceCallback` V2), including:
 *      - Real XRING `private_handle` (`2fd + 45int`, `magic = 0x03141592`,
 *        sealed `attr_fd` shared metadata + `Parcel::writeDupParcelFileDescriptor`
 *        commChannel=0 wire prefix).
 *      - Complete Binder Looper command parser (handles `BR_NOOP` without
 *        dropping queued callbacks, `BC_INCREFS_DONE`, `BC_ACQUIRE_DONE`,
 *        `BC_REPLY`, `BC_DEAD_BINDER_DONE`, callback FD reclamation, HBM
 *        `requestStreamBuffers`/`returnStreamBuffers`, and FMQ results).
 *      - Real multi-stream routing (Preview/Video/Still-NV12/RAW16) with
 *        bounded wait-for-frame completion (never returns 0 on unwritten buf).
 *   4. >=256 KiB characteristics / 512 KiB parcel capacity and strict lock
 *      hierarchy (`io_mu_ -> mu_`, zero lock held across `cb_sink_` or
 *      `pump_callbacks`).
 *   5. Multi-camera enumeration (0.6x UW / 1x Wide / 5x Tele / Front) AND
 *      preserves logical multi-cam SAT (`0x9002`) instead of blacklisting it.
 *   6. Runtime dynamic `ICameraProvider::getVendorTags()` discovery + optional
 *      AnCo `MiuiCamera.apk` Ground-Truth Dictionary loader (fail-closed: NEVER
 *      invents or guesses unverified Xiaomi VendorTag IDs).
 *   7. `<120ms` Route-B hardware arbitration (`YieldForRouteB` /
 *      `ReacquireAfterRouteB`) cleanly flushing/closing AIDL session and
 *      releasing Layer-4 provider lease.
 *   8. Torch single-writer guard: `Os4AidlHalBackend` NEVER invokes AIDL
 *      `ICameraDevice::setTorchMode` / `turnOnTorchWithStrengthLevel`, leaving
 *      `/sys/kernel/xrisp/xrisp_flash` 100% single-writer owned by
 *      `libdijun_torch_bridge.so` (`dijun_camera_daemon` / `dijun_ctrl_agent`).
 *   9. Explicit structured failure diagnostics; single-engine Fail-Closed
 *      contract with zero fallback paths.
 * ============================================================================ */

#include "cam_hal_types.h"
#include "cam_hfr_slmt_pipeline.h"
#include "cam_ultraraw_dps.h"
#include "cam_wire_protocol.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Verified OS4.0.5.0 AIDL V2 interface descriptors & transaction codes
 * (`android.hardware.camera.{provider,device}-V2-ndk.so`, `libbinder.so`) */
#define DIJUN_AIDL_ISM_DESCRIPTOR          "android.os.IServiceManager"
#define DIJUN_AIDL_PROVIDER_DESCRIPTOR     "android.hardware.camera.provider.ICameraProvider"
#define DIJUN_AIDL_PROV_CB_DESCRIPTOR      "android.hardware.camera.provider.ICameraProviderCallback"
#define DIJUN_AIDL_DEVICE_DESCRIPTOR       "android.hardware.camera.device.ICameraDevice"
#define DIJUN_AIDL_SESSION_DESCRIPTOR      "android.hardware.camera.device.ICameraDeviceSession"
#define DIJUN_AIDL_DEV_CB_DESCRIPTOR       "android.hardware.camera.device.ICameraDeviceCallback"
#define DIJUN_AIDL_ALLOCATOR_DESCRIPTOR    "android.hardware.graphics.allocator.IAllocator"
#define DIJUN_AIDL_BGSERVICE_DESCRIPTOR    "vendor.xiaomi.hardware.aidlbgservice.IBGService"
#define DIJUN_AIDL_BG_CB_DESCRIPTOR        "vendor.xiaomi.hardware.aidlbgservice.IEventCallback"

#define DIJUN_AIDL_PROVIDER_SVC_NAME       "android.hardware.camera.provider.ICameraProvider/vendor_xring/0"
#define DIJUN_AIDL_ALLOCATOR_SVC_NAME      "android.hardware.graphics.allocator.IAllocator/default"
#define DIJUN_AIDL_BGSERVICE_SVC_NAME      "vendor.xiaomi.hardware.aidlbgservice.IBGService/default"
#define DIJUN_AIDL_DEFAULT_BINDER_PATH     "/dev/cam_binderfs/binder"
#define DIJUN_AIDL_DEFAULT_PROV_SOCK       "/dev/unix/socket/dijun/cam_provider.v1"
#define DIJUN_AIDL_DEFAULT_TRUTH_CONF      "/vendor/etc/dijun/camera_vendor_tags_truth.conf"
#define DIJUN_AIDL_OVERRIDE_TRUTH_CONF     "/data/vendor/dijun/camera_vendor_tags_truth.conf"

/* IServiceManager */
#define DIJUN_AIDL_TX_ISM_CHECK_SERVICE    3u

/* ICameraProvider V2 */
#define DIJUN_AIDL_TX_PROV_SET_CALLBACK    1u
#define DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS 2u
#define DIJUN_AIDL_TX_PROV_GET_CAM_IDS     3u
#define DIJUN_AIDL_TX_PROV_GET_CAM_DEV     4u
#define DIJUN_AIDL_TX_PROV_NOTIFY_STATE    5u
#define DIJUN_AIDL_TX_PROV_GET_CONCURRENT  6u

/* ICameraDevice V2 */
#define DIJUN_AIDL_TX_DEV_GET_CHARS        1u
#define DIJUN_AIDL_TX_DEV_GET_PHYS_CHARS   2u
#define DIJUN_AIDL_TX_DEV_GET_RES_COST     3u
#define DIJUN_AIDL_TX_DEV_IS_COMBO_SUPP    4u
#define DIJUN_AIDL_TX_DEV_OPEN             5u
#define DIJUN_AIDL_TX_DEV_SET_TORCH_FORBID 7u
#define DIJUN_AIDL_TX_DEV_TORCH_LVL_FORBID 8u

/* ICameraDeviceSession V2 */
#define DIJUN_AIDL_TX_SESS_CLOSE           1u
#define DIJUN_AIDL_TX_SESS_CONFIGURE       2u
#define DIJUN_AIDL_TX_SESS_DEFAULT_REQ     3u
#define DIJUN_AIDL_TX_SESS_FLUSH           4u
#define DIJUN_AIDL_TX_SESS_PROC_REQ        8u

/* ICameraProviderCallback V2 (`android.hardware.camera.provider-V2-ndk.so`) */
#define DIJUN_AIDL_TX_PROV_CB_CAM_STATUS      1u
#define DIJUN_AIDL_TX_PROV_CB_TORCH_STATUS    2u
#define DIJUN_AIDL_TX_PROV_CB_PHYS_CAM_STATUS 3u

/* ICameraDeviceCallback V2 (`android.hardware.camera.device-V2-ndk.so`) */
#define DIJUN_AIDL_TX_CB_NOTIFY            1u
#define DIJUN_AIDL_TX_CB_CAPTURE_RESULT    2u
#define DIJUN_AIDL_TX_CB_REQ_BUFFERS       3u
#define DIJUN_AIDL_TX_CB_RET_BUFFERS       4u

/* IAllocator V2 (`android.hardware.graphics.allocator-V2-ndk.so` BpAllocator::allocate2 @ 0xa100) */
#define DIJUN_AIDL_TX_ALLOC_ALLOCATE2      2u

/* IBGService V1 (`vendor.xiaomi.hardware.aidlbgservice-V1-ndk.so` BpBGService::setEventCallback @ 0x9dc4) */
#define DIJUN_AIDL_TX_BGS_SET_EVENT_CB     2u
/* IEventCallback V1 (`vendor.xiaomi.hardware.aidlbgservice-V1-ndk.so` BpEventCallback) */
#define DIJUN_AIDL_TX_BG_CB_NOTIFY         1u
#define DIJUN_AIDL_TX_BG_CB_SNAPSHOT_AVAIL 2u
#define DIJUN_AIDL_TX_BG_CB_NOTIFY_INFO    3u
#define DIJUN_AIDL_TX_BG_CB_CAPTURE_DONE   4u
#define DIJUN_AIDL_TX_BG_CB_CAPTURE_FAIL   5u
#define DIJUN_AIDL_BG_V1_VERSION           1
#define DIJUN_AIDL_BG_CB_HASH              "47adb550fc6511f9d2e7e89d485edf4b45f48fae"
#define DIJUN_AIDL_LOCAL_BG_CB_PTR         0x44494A554E424743ULL /* "DIJUNBGC" */

/* Linux 6.18 Binder UAPI BC_EXIT_LOOPER == _IO('c', 13) == 0x630d */
#define DIJUN_AIDL_BC_EXIT_LOOPER          0x630du

/* Standard Android Binder protocol meta-transactions (`libbinder.so` BBinder::transact/onTransact) */
#define DIJUN_AIDL_TX_INTERFACE            0x5f4e5446u /* "_NTF" INTERFACE_TRANSACTION */
#define DIJUN_AIDL_TX_PING                 0x5f504e47u /* "_PNG" PING_TRANSACTION */
#define DIJUN_AIDL_TX_EXTENSION            0x5f455854u /* "_EXT" EXTENSION_TRANSACTION */
#define DIJUN_AIDL_TX_DEBUG_PID            0x5f504944u /* "_PID" DEBUG_PID_TRANSACTION */
#define DIJUN_AIDL_TX_SYSPROPS             0x5f535052u /* "_SPR" SYSPROPS_TRANSACTION */
#define DIJUN_AIDL_TX_GET_IFACE_VERSION    0x00ffffffu /* AIDL getInterfaceVersion */
#define DIJUN_AIDL_TX_GET_IFACE_HASH       0x00fffffeu /* AIDL getInterfaceHash */

/* Binary-verified OS4.0.5.0 AIDL V2 interface version, hashes, stability levels & local cb tags */
#define DIJUN_AIDL_CAMERA_V2_VERSION       2
#define DIJUN_AIDL_PROV_CB_HASH            "5c3de5da344a2cf7f68e1078a9ed9d6770e59136"
#define DIJUN_AIDL_DEV_CB_HASH             "c03791dc9ced356c793cc487d0de3266dcb06ac9"
#define DIJUN_AIDL_STABILITY_VENDOR        0x03
#define DIJUN_AIDL_STABILITY_SYSTEM        0x0c
#define DIJUN_AIDL_STABILITY_VINTF         0x3f /* libbinder.so Stability::markVintf */
#define DIJUN_AIDL_LOCAL_PROV_CB_PTR       0x44494A554E504342ULL /* "DIJUNPCB" */
#define DIJUN_AIDL_LOCAL_DEV_CB_PTR        0x44494A554E444342ULL /* "DIJUNDCB" */

/* Android Binder status_t transport error codes (TF_STATUS_CODE BC_REPLY / BR_REPLY) */
#define DIJUN_AIDL_STATUS_OK                  0
#define DIJUN_AIDL_STATUS_NO_MEMORY           (-12)
#define DIJUN_AIDL_STATUS_BAD_VALUE           (-22)
#define DIJUN_AIDL_STATUS_DEAD_OBJECT         (-32)
#define DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION (-74)

/* Dedicated logical stream IDs */
#define DIJUN_AIDL_STREAM_PREVIEW          1
#define DIJUN_AIDL_STREAM_VIDEO            2
#define DIJUN_AIDL_STREAM_STILL            3
#define DIJUN_AIDL_STREAM_RAW16            4

/* Android HAL Pixel Formats & Dataspaces (verified OS4.0.5.0) */
#define DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP   0x11
#define DIJUN_HAL_PIXEL_FMT_RAW16          0x20
#define DIJUN_HAL_PIXEL_FMT_BLOB           0x21
#define DIJUN_HAL_PIXEL_FMT_IMPL_DEFINED   0x22
#define DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED DIJUN_HAL_PIXEL_FMT_IMPL_DEFINED
#define DIJUN_HAL_PIXEL_FMT_YCBCR_420_888  0x23
#define DIJUN_HAL_PIXEL_FMT_YCBCR_P010     0x36
#define DIJUN_HAL_DATASPACE_BT709          0x08020000
#define DIJUN_HAL_DATASPACE_BT2020_HLG     0x08c60000
#define DIJUN_HAL_DATASPACE_JFIF           0x08c20000

/* Stock OS4 Logical SAT / Photo / Video / HFR / SuperHD Operation Modes (NEVER blacklist 0x9002!)
 * Binary-verified against OS4.0.5.0 librcam_rci_entry_utils.so::StreamOperationModeToString,
 * librcam_rci_capability.so::GetUserTransitionType, librcam.suite.realtime.so::GetVideoMode,
 * and odm/etc/camera/xiaomi/mivivendorstreamconfig.json:
 *   - 0x0001 (ConstrainedHighSpeed) on physical camId=0 -> RciVideoMode=5 SingleHFRVideoMode
 *     (prior 0x800D was MiuiSUPEREISVideo, rejected on logicalCameraId=4 with rc=-5 / 0 B mp4);
 *   - 0x8004 (MiuiVideo) with stabMode=1 (PREVIEW_STABILIZATION=2) on role=60 -> MultiCameraVideoTopo;
 *   - 0x9002 (AlgoDualSAT) on role=60 -> 3-cam logical photo SAT;
 *   - 0x9004 (AlgoQCFAMFNR) on physical role=0/20 -> 50MP SuperHD Remosaic. */
#define DIJUN_OS4_OPMODE_NORMAL                 0x0000u
#define DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED 0x0001u
#define DIJUN_OS4_OPMODE_VIDEO_STD              0x8004u
#define DIJUN_OS4_OPMODE_HFR_SLOWMO             DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED
#define DIJUN_OS4_OPMODE_SAT_MULTI_CAM          0x9002u
#define DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC      0x9004u
#define DIJUN_OS4_OPMODE_ULTRARAW               0x900Bu
#define DIJUN_OS4_OPMODE_HD_ULTRARAW            0x900Cu

/* Binary-verified Xiaomi xiaomi.app.module (0x807c0000, INT32) module IDs
 * (libcom.xiaomi.sensorpolicy.so / librcam.node.rtasd.so / MiuiCamera ModuleIndex) */
#define DIJUN_XIAOMI_APP_MODULE_VIDEO           0xA2
#define DIJUN_XIAOMI_APP_MODULE_PHOTO           0xA3
#define DIJUN_XIAOMI_APP_MODULE_PRO             0xA7
#define DIJUN_XIAOMI_APP_MODULE_PORTRAIT        0xAB
#define DIJUN_XIAOMI_APP_MODULE_SLOWMO          0xAC
#define DIJUN_XIAOMI_APP_MODULE_NIGHT           0xAD
#define DIJUN_XIAOMI_APP_MODULE_SUPER_HD        0xAF

/* Standard Android camera_metadata_t tag IDs (byte-verified against OS4.0.5.0
 * /vendor/lib64/libcamera_metadata.so section/tag tables at 0x10008/0x14000/0x14118) */
#define DIJUN_ANDROID_COLOR_CORRECTION_GAINS             0x00000002u /* FLOAT */
#define DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE        0x00010000u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION   0x00010001u /* INT32 */
#define DIJUN_ANDROID_CONTROL_AE_LOCK                    0x00010002u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AE_MODE                    0x00010003u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE        0x00010005u /* INT32 */
#define DIJUN_ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER      0x00010006u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AF_MODE                    0x00010007u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AF_TRIGGER                 0x00010009u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AWB_LOCK                   0x0001000Au /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AWB_MODE                   0x0001000Bu /* BYTE  */
#define DIJUN_ANDROID_CONTROL_CAPTURE_INTENT             0x0001000Du /* BYTE  */
#define DIJUN_ANDROID_CONTROL_MODE                       0x0001000Fu /* BYTE  */
#define DIJUN_ANDROID_CONTROL_SCENE_MODE                 0x00010010u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE   0x00010011u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AE_STATE                   0x0001001Fu /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AF_STATE                   0x00010020u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_AWB_STATE                  0x00010022u /* BYTE  */
#define DIJUN_ANDROID_CONTROL_ZOOM_RATIO                 0x0001002Fu /* FLOAT */
#define DIJUN_ANDROID_FLASH_MODE                         0x00040002u /* BYTE  */
#define DIJUN_ANDROID_FLASH_INFO_AVAILABLE               0x00050000u /* BYTE  */
#define DIJUN_ANDROID_JPEG_ORIENTATION                   0x00070003u /* INT32 */
#define DIJUN_ANDROID_JPEG_QUALITY                       0x00070004u /* BYTE  */
#define DIJUN_ANDROID_JPEG_THUMBNAIL_QUALITY             0x00070005u /* BYTE  */
#define DIJUN_ANDROID_JPEG_THUMBNAIL_SIZE                0x00070006u /* INT32[2] */
#define DIJUN_ANDROID_JPEG_AVAILABLE_THUMBNAIL_SIZES     0x00070007u /* INT32[] */
#define DIJUN_ANDROID_JPEG_MAX_SIZE                      0x00070008u /* INT32 */
#define DIJUN_CAMERA3_JPEG_BLOB_ID                       0x00FFu
#define DIJUN_AIDL_DEFAULT_MAX_JPEG_BYTES                (16u * 1024u * 1024u)
#define DIJUN_ANDROID_LENS_FACING                        0x00080005u /* BYTE  */
#define DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS  0x00090002u /* FLOAT */
#define DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES     0x000C000Cu /* BYTE  */
#define DIJUN_ANDROID_SCALER_CROP_REGION                 0x000D0000u /* INT32 */
#define DIJUN_ANDROID_SENSOR_EXPOSURE_TIME               0x000E0000u /* INT64 */
#define DIJUN_ANDROID_SENSOR_SENSITIVITY                 0x000E0002u /* INT32 */
#define DIJUN_ANDROID_SENSOR_ORIENTATION                 0x000E000Eu /* INT32 */
#define DIJUN_ANDROID_SENSOR_TIMESTAMP                   0x000E0010u /* INT64 */
#define DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE      0x000F0000u /* INT32 */
#define DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION 0x00150002u /* BYTE */
#define DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS  0x001A0000u /* BYTE  */

#define DIJUN_ANDROID_LENS_FACING_FRONT                  0u
#define DIJUN_ANDROID_LENS_FACING_BACK                   1u
#define DIJUN_ANDROID_LENS_FACING_EXTERNAL               2u
#define DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA           11u
#define DIJUN_OHOS_SENSOR_ID_UNMAPPED                    0xFFFFFFFFu

/* Byte-verified OS4.0.5.0 librci_camerainfo.so Xiaomi camera role IDs
 * (`com.xiaomi.cameraid.role.cameraId`, INT32, dynamically discovered via getVendorTags). */
#define DIJUN_XIAOMI_ROLE_REAR_WIDE                      0
#define DIJUN_XIAOMI_ROLE_FRONT_MAIN                     1
#define DIJUN_XIAOMI_ROLE_REAR_TELE                      20
#define DIJUN_XIAOMI_ROLE_REAR_ULTRA                     21
#define DIJUN_XIAOMI_ROLE_REAR_SAT                       60
#define DIJUN_XIAOMI_ROLE_REAR_STREET_SNAPSHOT           65
#define DIJUN_XIAOMI_ROLE_FRONT_AON                      201
#define DIJUN_XIAOMI_ROLE_FRONT_SEC_FACE                 202
#define DIJUN_XIAOMI_ROLE_FRONT_NS_FACE                  203

/* Limits (fixed-capacity -nostdlib++ safe, >=256 KiB characteristics / 512 KiB parcel) */
#define DIJUN_AIDL_MAX_CAMERAS             24u
#define DIJUN_AIDL_MAX_PHYSICAL_PER_LOGIC  8u
#define DIJUN_AIDL_MAX_VENDOR_TAGS         2048u
#define DIJUN_AIDL_MAX_TRUTH_ENTRIES       192u
#define DIJUN_AIDL_MAX_STREAMS             4u
#define DIJUN_AIDL_MAX_CHARS_BYTES         262144u /* 256 KiB */
#define DIJUN_AIDL_MAX_PARCEL_BYTES        524288u /* 512 KiB */
#define DIJUN_AIDL_MAX_PARCEL_OFFSETS      64u
#define DIJUN_AIDL_MAX_INFLIGHT_FRAMES     24u
#define DIJUN_AIDL_MAX_HBM_POOL            24u
#define DIJUN_AIDL_DEFAULT_YIELD_BUDGET_MS 120u
#define DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS   1500u
#define DIJUN_AIDL_DEFAULT_PREVIEW_PROC_REQ_TIMEOUT_MS 3500u
#define DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS            8000u
#define DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS      12000u
#define DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS   5000u
#define DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS              1500u
#define DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS              250u
#define DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS           2000u
#define DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS     3250u
#define DIJUN_AIDL_DEFAULT_PREVIEW_PIPE_DEPTH          3u
#define DIJUN_AIDL_MAX_PREVIEW_PIPE_DEPTH              4u
#define DIJUN_AIDL_VIDEO_SNAP_CACHE_INTERVAL_US        500000ULL

enum dijun_aidl_backend_state : uint32_t {
    DIJUN_AIDL_STATE_UNINIT         = 0u,
    DIJUN_AIDL_STATE_READY          = 1u,
    DIJUN_AIDL_STATE_STREAMING      = 2u,
    DIJUN_AIDL_STATE_YIELDED_ROUTEB = 3u,
    DIJUN_AIDL_STATE_FAILED         = 4u,
    DIJUN_AIDL_STATE_STANDBY_IDLE   = 5u,
};

enum dijun_aidl_fail_stage : uint32_t {
    DIJUN_AIDL_STAGE_NONE               = 0u,
    DIJUN_AIDL_STAGE_CONFIG_LOAD        = 1u,
    DIJUN_AIDL_STAGE_CONFIG_DISABLED    = 2u,
    DIJUN_AIDL_STAGE_PROVIDER_LEASE     = 3u,
    DIJUN_AIDL_STAGE_BINDER_OPEN        = 4u,
    DIJUN_AIDL_STAGE_CHECK_SERVICE      = 5u,
    DIJUN_AIDL_STAGE_SET_CALLBACK       = 6u,
    DIJUN_AIDL_STAGE_GET_VENDOR_TAGS    = 7u,
    DIJUN_AIDL_STAGE_GET_CAMERA_IDS     = 8u,
    DIJUN_AIDL_STAGE_GET_CHARS          = 9u,
    DIJUN_AIDL_STAGE_OPEN_DEVICE        = 10u,
    DIJUN_AIDL_STAGE_CONFIGURE_STREAMS  = 11u,
    DIJUN_AIDL_STAGE_CAPTURE_REQUEST    = 12u,
    DIJUN_AIDL_STAGE_ARBITRATION_YIELD  = 13u,
    DIJUN_AIDL_STAGE_FRAME_WAIT_TIMEOUT = 14u,
    DIJUN_AIDL_STAGE_STILL_CAPTURE      = 15u,
};

enum dijun_aidl_chroma_order : uint32_t {
    DIJUN_AIDL_CHROMA_UV_YCBCR = 0u,
    DIJUN_AIDL_CHROMA_VU_YCRCB = 1u,
};

enum dijun_aidl_still_kind : uint32_t {
    DIJUN_AIDL_STILL_NV12_JPEG = 0u,
    DIJUN_AIDL_STILL_FLASH_AE  = 1u,
    DIJUN_AIDL_STILL_NIGHT     = 2u,
    DIJUN_AIDL_STILL_RAW16     = 3u,
};

/* Binary parcel buffer & Binder object offsets (matching Linux 6.18 binder UAPI) */
struct dijun_aidl_parcel_buf {
    uint8_t  *data;
    size_t    size;
    size_t    cap;
    size_t    pos;
    uint64_t  offsets[DIJUN_AIDL_MAX_PARCEL_OFFSETS];
    size_t    offset_count;
    int       fds[DIJUN_AIDL_MAX_PARCEL_OFFSETS];
    size_t    fd_count;
};

/* Pluggable low-level Binder transport (real /dev/cam_binderfs/binder OR host mock) */
struct dijun_aidl_binder_ops {
    int  (*open_binder)(const char *binder_path, void *ctx);
    void (*close_binder)(void *ctx);
    int  (*transact)(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply,
        void *ctx);
    int  (*acquire_handle)(uint32_t handle, void *ctx);
    int  (*release_handle)(uint32_t handle, void *ctx);
    int  (*pump_callbacks)(uint32_t timeout_ms, void *ctx);
    uint64_t (*now_us)(void *ctx);
};

/* Pluggable Layer-4 cam_provider.v1 control socket lease ops */
struct dijun_aidl_lease_ops {
    int (*request)(
        const char *sock_path,
        const char *req_cmd,
        char *resp_buf,
        size_t resp_cap,
        uint32_t timeout_ms,
        void *ctx);
};

/* Low-level Binder wire action trace (used by real ioctl loop & deterministic unit tests) */
struct dijun_aidl_binder_wire_ops {
    int (*write_cmd)(const void *buf, size_t len, void *ctx);
    int (*send_reply)(const struct dijun_aidl_parcel_buf *reply, void *ctx);
    int (*free_buffer)(uint64_t ptr, void *ctx);
    int (*acquire_handle)(uint32_t handle, void *ctx);
    void *ctx;
    int (*send_status_reply)(int32_t status_code, void *ctx) = nullptr;
};

struct dijun_aidl_vendor_tag {
    uint32_t tag_id;
    int32_t  tag_type; /* 0=BYTE, 1=INT32, 2=FLOAT, 3=INT64, 4=DOUBLE, 5=RATIONAL */
    char     section[64];
    char     name[64];
};

struct dijun_aidl_truth_binding {
    char     semantic_key[48];   /* e.g. "sat_opmode", "hald8_color_style_tag" */
    char     full_tag_name[128]; /* e.g. "com.xiaomi.camera.sat.mode" */
    uint32_t resolved_tag_id;    /* 0 until matched against provider getVendorTags() */
    int32_t  resolved_tag_type;
    bool     matched_in_provider;
};

struct dijun_aidl_camera_entry {
    bool     valid;
    char     aidl_id[64];        /* e.g. "device@1.1/vendor_xring/0" */
    uint32_t numeric_id;
    uint32_t ohos_sensor_id;     /* 0=logical rear, 1=front, 2=0.6x UW, 3=5x tele, 4=1x wide */
    uint8_t  facing;             /* 0=back, 1=front (DIJUN_CAM_FACING_*) */
    bool     is_logical;
    bool     is_external;        /* ANDROID_LENS_FACING_EXTERNAL (e.g. MIVI MockCamera 9/10) */
    bool     is_auxiliary;       /* auxiliary/secondary alias (e.g. FrontAON/SecFace/NSFace, StreetSnapshot) */
    int32_t  xiaomi_role_id;     /* com.xiaomi.cameraid.role.cameraId (-1 if absent) */
    bool     sat_capable;        /* preserves 0x9002 SAT capability */
    bool     hbm_supported;      /* ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION == 0 (HIDL_DEVICE_3_5) */
    bool     flash_available;
    int32_t  orientation;
    float    focal_length_mm;
    int32_t  equiv_focal_mm;     /* 14 / 24 / 120 / 26 */
    uint32_t active_w;
    uint32_t active_h;
    uint32_t max_jpeg_size;      /* ANDROID_JPEG_MAX_SIZE (clamped [4 MiB..64 MiB], 4 KiB aligned) */
    uint32_t physical_count;
    char     physical_ids[DIJUN_AIDL_MAX_PHYSICAL_PER_LOGIC][32];
    uint32_t device_handle;      /* acquired ICameraDevice handle (0 if closed) */
};

struct dijun_aidl_stream_spec {
    int32_t  stream_id;
    int32_t  stream_type;        /* 0=OUTPUT, 1=INPUT */
    int32_t  width;
    int32_t  height;
    int32_t  format;             /* DIJUN_HAL_PIXEL_FMT_* */
    uint64_t usage;
    int32_t  dataspace;          /* DIJUN_HAL_DATASPACE_* */
    int32_t  rotation;
    char     physical_camera_id[32];
    int32_t  buffer_size;
    int32_t  group_id;
    int64_t  dynamic_range_profile; /* 1=STANDARD, 2=HLG10 */
    int64_t  stream_use_case;
};

struct dijun_aidl_hal_stream_info {
    int32_t  id;
    int32_t  override_format;
    uint64_t producer_usage;
    uint64_t consumer_usage;
    int32_t  max_buffers;
    int32_t  override_dataspace;
    char     physical_camera_id[32];
    bool     support_offline;
};

struct dijun_aidl_backend_cfg {
    char     control_sock_path[256];
    char     binder_dev_path[256];
    char     provider_service_name[128];
    char     truth_dict_path[256];
    char     truth_dict_override_path[256];
    uint32_t lease_timeout_ms;
    uint32_t yield_budget_ms;
    uint32_t frame_wait_timeout_ms;
    uint32_t transact_timeout_ms; /* 0 = per-opcode bounded default; >0 overrides DefaultTransact deadline */
    bool     allow_sat_0x9002;   /* MUST default to true; never blacklist 0x9002 */
    uint32_t preview_pipeline_depth; /* 0 = auto 3..4 when pool allows; 1..4 = explicit cap */
    bool     allow_afbc_zero_copy;   /* false (default): preserve linear CPU readback; true: strip 0x03 on preview/video */
    bool     allow_super_hd_0x9004;  /* false (default): align sensor=4 HIGH-RES onto verified 0x0000 NORMAL; true: opt-in 0x9004 with runtime -32 fallback */
    bool     highres_gpm_upscale_supported; /* false (default Fail-Closed): safe 4096x3072 zero-SIGABRT route; true (explicit DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE=1 + live isolated OpenCL probe pass): attempt 8192x6144 */
    uint32_t night_supernight_stage_timeout_ms; /* 0 = DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS (5000ms) */
    uint32_t night_reconnect_budget_ms;         /* 0 = DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS (2000ms) */
};

struct dijun_aidl_backend_diag {
    uint32_t state;              /* dijun_aidl_backend_state */
    uint32_t fail_stage;         /* dijun_aidl_fail_stage */
    int32_t  last_errno;
    uint32_t provider_handle;
    uint32_t allocator_handle;
    uint32_t active_device_handle;
    uint32_t active_session_handle;
    uint64_t provider_lease_id;
    bool     lease_keepalive_active;
    uint32_t lease_heartbeats_ok;
    uint32_t reconnect_attempts;
    uint32_t reconnect_successes;
    uint32_t idle_lease_releases;
    uint32_t discovered_camera_count;
    uint32_t physical_camera_count;
    bool     logical_rear_ready;
    bool     sat_0x9002_enabled;
    bool     active_hbm_enabled;
    bool     uw_06x_ready;
    bool     wide_1x_ready;
    bool     tele_5x_ready;
    bool     front_ready;
    uint32_t vendor_tag_count;
    uint32_t truth_dict_loaded_count;
    uint32_t truth_dict_matched_count;
    uint32_t truth_dict_unmatched_count;
    uint32_t active_ohos_sensor_id;
    uint32_t active_physical_sensor_id;
    char     active_aidl_id[64];
    uint32_t route_zoom_x100;
    uint32_t active_rel_zoom_x100;
    uint32_t active_op_mode;
    uint32_t lens_switch_count;
    uint32_t configured_stream_count;
    int32_t  video_pixel_format;
    int32_t  video_dataspace;
    uint32_t video_chroma_order; /* dijun_aidl_chroma_order */
    uint32_t capture_requests_sent;
    uint32_t frames_delivered_ok;
    uint32_t frame_wait_timeouts;
    uint32_t transact_timeouts;
    uint32_t alloc_buffers_allocated;
    uint32_t alloc_buffers_active;
    uint32_t still_captures_ok;
    uint32_t raw16_captures_ok;
    uint32_t callback_results_received;
    uint32_t callback_shutter_events;
    uint32_t callback_error_events;
    uint32_t callback_fds_reclaimed;
    uint32_t callback_meta_queries;
    uint32_t provider_status_events;
    uint32_t hbm_buffer_requests;
    uint32_t hbm_buffer_returns;
    uint32_t fmq_results_observed;
    uint32_t binder_ref_acks;
    uint64_t last_yield_us;
    uint64_t max_yield_us;
    uint32_t yield_count;
    uint32_t reacquire_count;
    uint32_t yield_budget_exceeded_count;
    uint32_t blocked_aidl_torch_calls;
    bool     torch_single_writer_guarded;
    char     provider_status_line[160];
    char     reason[160];
    uint32_t bgservice_handle;
    int32_t  bgservice_client_id;
    bool     bgservice_registered;
    uint32_t bgservice_cb_events;
    uint32_t preview_pipeline_depth;
    uint32_t preview_inflight_peak;
    uint32_t hbm_mmap_cache_hits;
    uint32_t hbm_mmap_cache_misses;
    bool     cb_looper_active;
    uint32_t still_blob_captures_ok;
    uint32_t still_blob_integrity_rejects;
    uint32_t still_yuv_stride_rejects;
    uint32_t dead_transport_fast_fails;
    int32_t  last_still_stream_format;
    uint32_t last_still_buffer_size;
    uint32_t still_sof_dim_mismatches;
    bool     sdk_sync_snapshot_enabled;
    uint32_t death_notifications_registered;
    uint32_t hfr_fallback_60fps_count;
    uint32_t macro_physical_tele_routes;
    uint32_t high_res_physical_wide_routes;
    uint32_t video_sat_sessions_configured;
    uint32_t rear_blob_exif_tz_patched;
    uint32_t rear_blob_exif_tz_skipped;
    uint32_t rear_blob_exif_tz_failed;
    uint32_t video_cap_dims_sanitized_count;
    uint32_t super_hd_runtime_fallback_normal_count;
    /* Wave C1 (CAM-S2 Deep Engine Completion) telemetry */
    uint32_t postproc_handle;
    bool     postproc_registered;
    uint32_t hfr_batches_submitted;
    uint32_t hfr_frames_batched;
    uint32_t hfr_cap_rejects;
    uint32_t ultraraw_captures_ok;
    uint32_t dps_bg_completed;
    uint32_t dps_bg_failed;
    uint32_t dps_timeouts_reaped;
    uint32_t vendor_tag_type_mismatches;
    uint32_t gralloc_copy_truncation_errors;
    uint32_t highres_blob_sessions_configured;
    uint32_t video_cinema_sat_bypass_count;
    uint32_t highres_dual_out_requests;
    /* b000046-r3 Track 4 (P0-A/P0-B/P0-C) diagnostics */
    uint32_t highres_normal_reconnect_retry_count;
    uint32_t highres_gpm_preflight_guarded;
    uint32_t night_still_timeout_fallback_count;
    uint32_t night_still_flush_count;
    uint32_t night_still_force_reclaim_count;
    uint32_t hfr_overlap_batches_submitted;
    bool     night_supernight_latched_off;
    bool     normal_highres_8192_gpm_latched_off;
};

/* Callback observer notified on incoming AIDL ICameraDeviceCallback frames/events */
struct dijun_aidl_callback_sink {
    void (*on_shutter)(uint32_t frame_number, int64_t timestamp_ns, void *ctx);
    void (*on_error)(uint32_t frame_number, int32_t stream_id, int32_t error_code, void *ctx);
    void (*on_result)(uint32_t frame_number, int32_t partial_result, const uint8_t *meta, size_t meta_len, void *ctx);
    void *ctx;
};

/* ---- Android Stable AIDL V2 AParcel Binary Wire Codec ---- */
bool dijun_aidl_parcel_init(struct dijun_aidl_parcel_buf *p, uint8_t *storage, size_t cap);
bool dijun_aidl_parcel_write_i32(struct dijun_aidl_parcel_buf *p, int32_t v);
bool dijun_aidl_parcel_write_u32(struct dijun_aidl_parcel_buf *p, uint32_t v);
bool dijun_aidl_parcel_write_i64(struct dijun_aidl_parcel_buf *p, int64_t v);
bool dijun_aidl_parcel_write_bool(struct dijun_aidl_parcel_buf *p, bool v);
bool dijun_aidl_parcel_write_string16(struct dijun_aidl_parcel_buf *p, const char *ascii);
bool dijun_aidl_parcel_write_interface_token(struct dijun_aidl_parcel_buf *p, const char *descriptor);
bool dijun_aidl_parcel_write_byte_array(struct dijun_aidl_parcel_buf *p, const uint8_t *bytes, size_t len);
bool dijun_aidl_parcel_write_i32_array(struct dijun_aidl_parcel_buf *p, const int32_t *vals, size_t count);
bool dijun_aidl_parcel_write_strong_binder_local(struct dijun_aidl_parcel_buf *p, uint64_t ptr, uint64_t cookie, int32_t stability);
bool dijun_aidl_parcel_write_strong_binder_handle(struct dijun_aidl_parcel_buf *p, uint32_t handle, int32_t stability);
bool dijun_aidl_parcel_write_null_strong_binder(struct dijun_aidl_parcel_buf *p);
bool dijun_aidl_parcel_write_fd_object(struct dijun_aidl_parcel_buf *p, int fd);
bool dijun_aidl_parcel_write_pfd(struct dijun_aidl_parcel_buf *p, int fd);
bool dijun_aidl_parcel_write_xring_native_handle(
    struct dijun_aidl_parcel_buf *p,
    const struct dijun_xring_private_handle *ph);
bool dijun_aidl_parcel_begin_parcelable(struct dijun_aidl_parcel_buf *p, size_t *out_start_pos);
bool dijun_aidl_parcel_end_parcelable(struct dijun_aidl_parcel_buf *p, size_t start_pos);

bool dijun_aidl_parcel_read_i32(struct dijun_aidl_parcel_buf *p, int32_t *out);
bool dijun_aidl_parcel_read_u32(struct dijun_aidl_parcel_buf *p, uint32_t *out);
bool dijun_aidl_parcel_read_i64(struct dijun_aidl_parcel_buf *p, int64_t *out);
bool dijun_aidl_parcel_read_bool(struct dijun_aidl_parcel_buf *p, bool *out);
bool dijun_aidl_parcel_read_string16(struct dijun_aidl_parcel_buf *p, char *out, size_t out_cap);
bool dijun_aidl_parcel_read_status_header(struct dijun_aidl_parcel_buf *p, int32_t *out_exc, int32_t *out_service_err);
bool dijun_aidl_parcel_read_byte_array(struct dijun_aidl_parcel_buf *p, uint8_t *out, size_t out_cap, size_t *out_len);
bool dijun_aidl_parcel_read_i32_array(struct dijun_aidl_parcel_buf *p, int32_t *out, size_t out_cap_elems, size_t *out_cnt);
bool dijun_aidl_parcel_read_strong_binder_handle(struct dijun_aidl_parcel_buf *p, uint32_t *out_handle);
bool dijun_aidl_parcel_read_pfd(struct dijun_aidl_parcel_buf *p, int *out_fd);
bool dijun_aidl_parcel_read_native_handle(
    struct dijun_aidl_parcel_buf *p,
    int *out_fds,
    size_t max_fds,
    size_t *out_fd_cnt,
    int32_t *out_ints,
    size_t max_ints,
    size_t *out_int_cnt);
bool dijun_aidl_parcel_begin_read_parcelable(struct dijun_aidl_parcel_buf *p, size_t *out_end_pos);
bool dijun_aidl_parcel_end_read_parcelable(struct dijun_aidl_parcel_buf *p, size_t end_pos);

/* XRING private_handle (2fd + 45int, magic=0x03141592) & shared metadata memfd helper */
int dijun_aidl_create_xring_attr_fd(const char *name, uint64_t combined_usage, uint64_t *out_attr_size);
void dijun_aidl_fill_xring_private_handle(
    struct dijun_xring_private_handle *out,
    int share_fd,
    int attr_fd,
    uint64_t attr_size,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t format,
    uint32_t byte_size);

/* Compact Android camera_metadata_t binary tag parser & builder */
bool dijun_android_meta_find_u8(const uint8_t *blob, size_t len, uint32_t tag, uint8_t *out, size_t max_n, size_t *out_n);
bool dijun_android_meta_find_i32(const uint8_t *blob, size_t len, uint32_t tag, int32_t *out, size_t max_n, size_t *out_n);
bool dijun_android_meta_find_i64(const uint8_t *blob, size_t len, uint32_t tag, int64_t *out, size_t max_n, size_t *out_n);
bool dijun_android_meta_find_f32(const uint8_t *blob, size_t len, uint32_t tag, float *out, size_t max_n, size_t *out_n);
size_t dijun_android_meta_build_simple(
    uint8_t *out_buf,
    size_t out_cap,
    const uint32_t *tags,
    const uint8_t *types,
    const uint32_t *counts,
    const void *const *datas,
    size_t entry_count);

const char *dijun_aidl_state_name(uint32_t st);
const char *dijun_aidl_stage_name(uint32_t stage);

/* NV21 (VU) <-> NV12 (UV) byte-pair chroma swap (AArch64 NEON + portable scalar) */
void dijun_swap_vu_to_uv_scalar(uint8_t *dst, const uint8_t *src, size_t n) noexcept;
void dijun_swap_vu_to_uv(uint8_t *dst, const uint8_t *src, size_t n) noexcept;

class Os4AidlHalBackend {
public:
    Os4AidlHalBackend();
    ~Os4AidlHalBackend();

    Os4AidlHalBackend(const Os4AidlHalBackend &) = delete;
    Os4AidlHalBackend &operator=(const Os4AidlHalBackend &) = delete;

    static void InitDefaultConfig(struct dijun_aidl_backend_cfg *cfg);

    /* Attach mock transport/lease ops for deterministic 3-mode host unit testing */
    void SetTransportOps(const struct dijun_aidl_binder_ops *ops, void *ctx);
    void SetLeaseOps(const struct dijun_aidl_lease_ops *ops, void *ctx);
    void SetCallbackSink(const struct dijun_aidl_callback_sink *sink);

    /* Boot-time 0-resident standby: saves config WITHOUT acquiring lease or spawning provider */
    int ConfigureStandby(const struct dijun_aidl_backend_cfg *cfg);
    /* Acquire persistent Layer-4 lease, connect isolated binderfs, discover provider/tags/4 lenses */
    int Init(const struct dijun_aidl_backend_cfg *cfg);
    /* On-demand connect OR bounded auto-reconnect self-healing after idle reclaim / -EPIPE */
    int EnsureReady(uint32_t budget_ms_override = 0u, uint64_t abs_deadline_us = 0ULL);
    /* Send HEARTBEAT over persistent lease socket; detects broken/reclaimed leases */
    int SendLeaseHeartbeat();
    /* Tier 3: Lightweight stateless PREWARM relay to cam_provider.v1 (<=1500ms, zero camera/session/frame) */
    int PrewarmProvider(
        uint32_t ttl_ms,
        const char *tag,
        uint32_t *out_clamped_ttl_ms,
        uint32_t *out_state_code,
        uint32_t *out_prewarm_flag);
    /* Cleanly close session/binderfs & release Layer-4 lease so CAM-S1 reclaims to 0 resident.
     * Wave C4 R1 P0-1: Returns -EBUSY and defers lease release when two-stage DPS jobs are in flight. */
    int ReleaseIdleLease();
    uint32_t ActiveDpsJobCount();
    bool DeferredIdleReclaimPending() const noexcept
    {
        return __atomic_load_n(&deferred_idle_reclaim_pending_, __ATOMIC_ACQUIRE) != 0;
    }
    void Shutdown();

    /* Load optional AnCo MiuiCamera.apk VendorTag truth dictionary & reconcile against getVendorTags() */
    int LoadVendorTagTruthDictionary(const char *override_path, const char *default_path);
    bool LookupVerifiedVendorTag(const char *semantic_key, uint32_t *out_tag_id, int32_t *out_type) const;
    bool LookupVerifiedVendorTagTyped(const char *semantic_key, int32_t expected_type, uint32_t *out_tag_id) const;
    bool FindProviderVendorTagByName(const char *full_name, uint32_t *out_tag_id, int32_t *out_type) const;
    bool ResolveVendorTagTyped(
        const char *semantic_key,
        const char *fallback_full_name,
        int32_t expected_type,
        uint32_t *out_tag_id) const;

    /* Populate OHOS-compatible multi-sensor descriptor table from discovered AIDL cameras */
    uint32_t PopulateSensorDescs(struct dijun_cam_sensor_desc *out_descs, uint32_t max_descs) const;
    bool GetCameraEntryByOhosSensor(uint32_t ohos_sensor_id, struct dijun_aidl_camera_entry *out) const;

    /* Session lifecycle, multi-stream configuration & zoom routing */
    static void ResolveSessionFpsRange(
        uint32_t hal_op_mode,
        int32_t req_fps_min,
        int32_t req_fps_max,
        int32_t out_fps[2]) noexcept;
    static bool SanitizeVideoStreamDimsForXringIsp(
        uint32_t w,
        uint32_t h,
        uint32_t *out_w,
        uint32_t *out_h) noexcept;
    static bool SanitizeVideoCaptureDimsForXringIsp(
        uint32_t cap_w,
        uint32_t cap_h,
        bool video_dims_sanitized,
        uint32_t *out_w,
        uint32_t *out_h) noexcept;

    /* b000041 Track T4 (P1-1): Pure helpers for 0x800D 2-stream pruning, throttled
     * video-snapshot caching (4K60/1080p60 bandwidth relief), and dynamic VIP9000 NPU
     * RawSR/SuperNight vendor-tag gating. */
    static bool ShouldPruneStillStreamsForOpMode(uint32_t hal_op_mode) noexcept;
    static bool ShouldCacheVideoSnapNow(
        bool valid,
        uint32_t cached_sh,
        uint32_t cur_sh,
        uint32_t cached_w,
        uint32_t cached_h,
        uint32_t cur_w,
        uint32_t cur_h,
        uint64_t last_cache_us,
        uint64_t now_us) noexcept;
    static bool ShouldEmitSuperNightVtags(
        bool is_blob_req,
        uint32_t hal_op_mode,
        bool is_night_req,
        uint8_t flash_mode,
        bool supernight_latched_off = false) noexcept;
    static bool ShouldEmitRawSrVtag(
        bool is_blob_req,
        uint32_t hal_op_mode,
        bool is_night_req,
        float zoom_ratio) noexcept;
    /* b000046-r3 Track 4: Pure helpers for P0-A GPM OpenCL preflight guard,
     * P0-B 0x0001 HFR stream format (0x22 -> RciStreamIntentVideo), and P0-C timeout hierarchy. */
    static bool ShouldUseHighResGpmSafeFallback(
        bool is_front,
        uint32_t ohos_op_mode,
        uint32_t capture_w,
        uint32_t capture_h,
        bool include_raw16,
        bool allow_super_hd_0x9004,
        bool gpm_upscale_supported,
        bool normal_highres_latched_off) noexcept;
    static bool ProbeHighResOpenClUpscaleSupport(
        const char *opencl_path,
        const char *mali_egl_path,
        const char *mali_hybris_path,
        const char *mali_dev_path,
        const char *env_override = nullptr,
        uint32_t timeout_ms = 2000u) noexcept;
    static int32_t ResolveVideoStreamFormat(
        uint32_t hal_op_mode,
        bool try_allows_p010,
        int32_t vid_hal_fmt) noexcept;
    static bool ValidateNightTimeoutHierarchy(
        uint32_t stage1_ms,
        uint32_t flush_ms,
        uint32_t stage2_ms,
        uint32_t client_rpc_ms,
        uint32_t reclaim_ms = DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS,
        uint32_t reconnect_ms = DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS) noexcept;

    int OpenCameraSession(uint32_t ohos_sensor_id);
    int ConfigureStreams(
        uint32_t ohos_sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        int32_t preview_ohos_fmt,
        uint32_t video_w,
        uint32_t video_h,
        int32_t video_ohos_fmt,
        uint32_t capture_w,
        uint32_t capture_h,
        uint32_t ohos_op_mode,
        bool hdr_vivid_p010,
        struct dijun_aidl_hal_stream_info *out_hal_streams,
        size_t max_hal_streams,
        size_t *out_hal_stream_count,
        bool include_raw16_stream = false,
        int32_t fps_min = 0,
        int32_t fps_max = 0,
        uint8_t ultraraw_mode = 0u);
    int RouteZoom(uint32_t logical_zoom_x100, uint32_t ohos_op_mode, uint32_t *out_physical_sensor_id, uint32_t *out_rel_zoom_x100);
    int RouteZoomForSensor(
        uint32_t base_ohos_sensor_id,
        uint32_t logical_zoom_x100,
        uint32_t ohos_op_mode,
        uint32_t *out_physical_sensor_id,
        uint32_t *out_rel_zoom_x100);
    /* Hot-path settings check: fails fast in <=100ms (-EPIPE) if transport/provider is dead */
    int UpdateSettings(const struct dijun_cam_settings *settings);
    bool IsTransportDeadFast() const noexcept;

    /* Multi-stream frame submission with real XRING private_handle & wait-for-frame completion */
    int SubmitCaptureRequestEx(
        uint32_t frame_number,
        int32_t stream_id,
        int dmabuf_fd,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        const struct dijun_cam_settings *settings,
        uint32_t wait_timeout_ms,
        uint32_t *out_num_processed,
        size_t *out_blob_jpeg_len = nullptr,
        bool allow_async_pipe = true,
        bool emit_explicit_supernight_off = false,
        uint64_t abs_deadline_us = 0ULL);
    int SubmitCaptureRequest(
        uint32_t frame_number,
        int32_t stream_id,
        int dmabuf_fd,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed);

    /* Wave C1 Pillar 3: AOSP ConstrainedHighSpeed 4-request batched submission with
     * physical sensor capability gating (`1080p@120/240fps`, `720p@240fps`, `4K@120fps`). */
    int SubmitConstrainedHighSpeedBatch(
        uint32_t base_frame_number,
        int32_t stream_id,
        const int *dmabuf_fds,
        uint32_t batch_count,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        uint32_t target_fps,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed,
        uint32_t wait_timeout_ms = 0u);

    static constexpr uint32_t kHfrConsecErrorFallbackThreshold = 5u;

    bool IsConstrainedHighSpeedActive() const;

    int SubmitConstrainedHighSpeedFrame(
        uint32_t frame_number,
        int32_t stream_id,
        int dmabuf_fd,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        uint32_t target_fps,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed = nullptr,
        uint32_t wait_timeout_ms = 0u,
        bool allow_pipeline_overlap = false);

    /* Wave C1 Pillar 4: 14-bit UltraRAW + IPostProcService / IBGService two-stage DPS hooks */
    void AttachDpsSessionManager(DijunDpsSessionManager *dps_mgr);
    DijunDpsSessionManager *GetDpsSessionManager() noexcept;
    uint32_t ReapExpiredDpsJobs(uint64_t now_ms = 0ULL);
    int ProbePostProcService();
    int ClosePostProcService();
    int NotifyBgServiceRequestCompleted(int64_t frame_number, const char *image_name, uint64_t abs_deadline_us = 0ULL);
    int CaptureUltraRaw14Bit(
        uint32_t capture_mode,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        uint8_t *mapped_buf,
        size_t buf_bytes,
        const struct dijun_cam_settings *settings,
        uint8_t *out_dng_buf,
        size_t out_dng_cap,
        size_t *out_dng_len,
        struct dijun_dng_validation_result *out_verify);

    /* Decoupled N-in-flight preview pipeline primitives (3..4 in-flight over pre-allocated HBM slots) */
    int SubmitPreviewRequestAsync(
        uint32_t frame_number,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed = nullptr);
    int DequeueCompletedFrame(
        int dmabuf_fd,
        uint32_t wait_timeout_ms,
        uint32_t *out_frame_number = nullptr,
        uint32_t copy_w = 0u,
        uint32_t copy_h = 0u,
        uint32_t copy_stride = 0u,
        uint32_t copy_bytes = 0u);
    int DrainPreviewPipeline(uint32_t max_wait_ms = 300u);

    /* Non-blocking async cold-start cancellation hooks (for <120ms Route-B preemption / early close) */
    void CancelPendingAcquire() noexcept
    {
        __atomic_store_n(&cancel_acquire_atomic_, 1, __ATOMIC_RELEASE);
    }
    void ClearCancelPendingAcquire() noexcept
    {
        __atomic_store_n(&cancel_acquire_atomic_, 0, __ATOMIC_RELEASE);
    }
    bool IsAcquireCanceled() const noexcept
    {
        return __atomic_load_n(&cancel_acquire_atomic_, __ATOMIC_ACQUIRE) != 0;
    }

    /* Still capture (0x21 BLOB native JPEG on rear 0x9002 SAT, 0x23 NV12 on front 0x0,
     * Flash AE, Night, and Fail-Closed RAW16 DNG). Sets *out_blob_jpeg_len > 0 when BLOB JPEG returned. */
    int CaptureStill(
        uint32_t still_kind,
        const struct dijun_isp_render_params *params,
        int dmabuf_fd,
        uint8_t *mapped_buf,
        size_t buf_bytes,
        uint32_t flash_flags,
        const struct dijun_cam_settings *settings,
        uint32_t *out_raw_w,
        uint32_t *out_raw_h,
        uint8_t *out_raw_cfa,
        float out_cc_gains[4],
        uint8_t *out_cc_valid,
        struct dijun_flash_converge_stats *out_fstats,
        size_t *out_blob_jpeg_len = nullptr);

    int FlushAndCloseSession();

    /* HBM pre-queued buffer registration (for HAL Buffer Management requestStreamBuffers) */
    int RegisterHbmBuffer(
        int32_t stream_id,
        int64_t buffer_id,
        int dmabuf_fd,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        uint32_t byte_size);

    /* Incoming callback dispatcher (unlocks mu_ before invoking cb_sink_) */
    int HandleCallbackTransaction(
        uint32_t tx_code,
        const struct dijun_aidl_parcel_buf *in_parcel,
        struct dijun_aidl_parcel_buf *out_reply = nullptr);
    int HandleCallbackTransactionForTarget(
        uint64_t target_ptr,
        uint32_t tx_code,
        const struct dijun_aidl_parcel_buf *in_parcel,
        struct dijun_aidl_parcel_buf *out_reply = nullptr);

    /* Full Linux Binder read-buffer protocol engine (handles BR_NOOP/BR_INCREFS/BR_ACQUIRE/
     * BR_TRANSACTION/BR_REPLY/BR_DEAD_BINDER/FD reclamation without dropping callbacks) */
    int ProcessBinderReadStream(
        const uint8_t *rbuf,
        size_t consumed,
        struct dijun_aidl_parcel_buf *reply_out,
        bool *out_got_reply,
        const struct dijun_aidl_binder_wire_ops *wire_ops,
        bool defer_cb_sink);

    /* <120ms Route-B hardware arbitration (for AnCo MiuiCamera.apk coexistence) */
    int YieldForRouteB(uint32_t max_budget_ms, uint64_t *out_elapsed_us);
    int ReacquireAfterRouteB();

    /* Torch single-writer guard: ALWAYS refuses AIDL torch calls to avoid dual-path overcurrent */
    static bool IsTorchDelegatedToSingleWriter() noexcept { return true; }
    int RejectForbiddenAidlTorchCall(uint32_t tx_code);

    /* Observable status, HW metadata & diagnostics */
    void GetDiag(struct dijun_aidl_backend_diag *out) const;
    void FillHalStatus(struct dijun_os4_hal_status *out) const;
    void GetLatestHwMeta(struct dijun_hw_result_meta *out) const;
    void FillHwDiag(struct dijun_os4_hw_diag *out) const;
    size_t FormatDiagSummary(char *buf, size_t cap) const;

    /* Pure helper: map OHOS video format + HDR flag -> safe OS4 AIDL HAL format/dataspace */
    static void ResolveVideoColorFormat(
        int32_t ohos_video_fmt,
        bool hdr_vivid_p010,
        bool is_front,
        int32_t *out_hal_fmt,
        int32_t *out_hal_dataspace,
        uint32_t *out_chroma_order) noexcept;

    /* Single source of truth for mapping OHOS operation_mode -> stock OS4 HAL opMode
     * and deriving rear 0x9002 SAT / 0x9004 SuperHD BLOB (0x21) eligibility. */
    static uint32_t ResolveHalOpMode(
        bool is_front,
        uint32_t ohos_sensor_id,
        uint32_t ohos_op_mode,
        bool sat_enabled,
        uint32_t capture_w = 0u,
        uint32_t capture_h = 0u,
        bool include_raw16 = false,
        bool allow_super_hd_0x9004 = false,
        uint8_t ultraraw_mode = 0u) noexcept;
    static bool IsRearSatStillBlobOpMode(
        bool is_front,
        uint32_t ohos_sensor_id,
        uint32_t ohos_op_mode,
        bool sat_enabled,
        uint32_t capture_w = 0u,
        uint32_t capture_h = 0u,
        bool include_raw16 = false,
        bool allow_super_hd_0x9004 = false,
        uint8_t ultraraw_mode = 0u) noexcept;
    static uint32_t ResolveBlobStillBufferSizeBytes(
        uint32_t camera_max_jpeg_size,
        uint32_t capture_w,
        uint32_t capture_h) noexcept;

    /* B43-3 / R6-1 pure helpers (binary-verified OS4.0.5.0 contracts):
     *   - ResolveXiaomiAppModule: OHOS/HAL opMode -> xiaomi.app.module INT32;
     *   - ResolveEffectiveOhosSensorId: bind SlowMo(6/13) & HighRes(14) to physical wide camId=0 (sid=4)
     *     and Macro(8/9) to physical 5x tele camId=3 (sid=3);
     *   - ResolveVideoStabilizationSessionMode: arm PREVIEW_STABILIZATION(2)->EIS2(1)->MultiCameraVideoTopo
     *     on rear logical 0x8004 <=30fps while keeping all >=60fps (1080p60 & 4K60) & 0x0001 HFR on stabMode=0;
     *   - ResolveStreamUsage: strip CPU_READ_OFTEN(0x03) on preview/video when AFBC zero-copy is enabled
     *     while ALWAYS preserving CPU_READ_OFTEN(0x03) on STILL/RAW16 and linear CPU readback paths. */
    static int32_t ResolveXiaomiAppModule(
        uint32_t ohos_op_mode,
        uint32_t hal_op_mode) noexcept;
    static uint32_t ResolveEffectiveOhosSensorId(
        uint32_t req_ohos_sensor_id,
        uint32_t ohos_op_mode,
        uint32_t capture_w,
        uint32_t capture_h,
        bool include_raw16,
        bool has_wide_phys,
        bool has_tele_phys) noexcept;
    static uint8_t ResolveVideoStabilizationSessionMode(
        bool is_front,
        uint32_t eff_ohos_sensor_id,
        uint32_t hal_op_mode,
        uint32_t video_w,
        uint32_t video_h,
        int32_t fps_max,
        uint32_t ohos_op_mode = 0u,
        bool video_dims_sanitized = false) noexcept;
    static bool ShouldAttachCompanionPreviewForStill(
        uint32_t hal_op_mode,
        int32_t stream_id,
        bool is_blob_req,
        bool has_preview_stream) noexcept;
    static uint64_t ResolveStreamUsage(
        int32_t stream_id,
        bool allow_afbc_zero_copy) noexcept;

    /* Resolve vendor tag preferring truth dictionary binding, falling back to live provider table */
    bool ResolveVendorTag(
        const char *semantic_key,
        const char *fallback_full_name,
        uint32_t *out_tag_id,
        int32_t *out_type) const;

#if defined(DIJUN_HOST_UNITTEST)
    /* Host-only Linux Binder ioctl seam for exercising real DefaultPumpCallbacks /
     * DefaultCloseBinder / DefaultTransact / binder_rwlock_ / looper_tids under TSan. */
    using HostBinderIoctlFn = int (*)(int fd, unsigned long req, void *arg, void *ctx);
    static void SetHostBinderIoctlHook(HostBinderIoctlFn fn, void *ctx);
    using HostHfrEarlyExitHookFn = void (*)(void *ctx);
    static void SetHostHfrEarlyExitHookForTest(HostHfrEarlyExitHookFn fn, void *ctx);
    int  InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(
        uint32_t timeout_ms,
        uint64_t abs_deadline_us);
    int  AttachHostBinderFdForTest(int fd, bool register_current_tid_as_looper);
    int  InvokeDefaultPumpCallbacksForTest(uint32_t timeout_ms);
    void InvokeDefaultCloseBinderForTest();
    int  InvokeDefaultTransactForTest(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply);
    int  InvokeDefaultTransactWithDeadlineForTest(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply,
        uint64_t abs_deadline_us);
    int  GetHostBinderFdForTest() const;
    int  StartHostCallbackLooperForTest();
    void StopHostCallbackLooperForTest();
    uint32_t ResolveTransactTimeoutMsForTest(uint32_t code, uint32_t override_ms) const;
    uint32_t GetActiveTransactTimeoutOverrideMsForTest() const;
    uint64_t GetActiveTransactDeadlineUsForTest() const;
    uint32_t GetLastStreamCfgOpModeForTest() const;
    void SetTransportDeadForTest(bool dead);
    int  InvokeRegisterDeathNotificationForTest(uint32_t handle, uint64_t cookie);
    int  InvokeClearDeathNotificationForTest(uint32_t handle, uint64_t cookie);
    void SetLeaseSockFdForTest(int fd);
    bool IsTidDirtyForTest(int tid) const;
    void SetActiveSessionHandleForTest(uint32_t sh, bool invalidated);
    uint32_t GetActiveIsolatedWorkersForTest() const;
    uint32_t GetActiveInflightCountForTest() const;
    uint32_t GetCheckedOutHbmCountForTest(int32_t stream_id = 0) const;
    static int CopyGrallocSlotToCallerFdForTest(
        int src_fd,
        const void *pre_mapped_src,
        size_t pre_mapped_size,
        uint32_t src_bytes,
        uint32_t src_p0_off,
        uint32_t src_p0_stride,
        uint32_t src_p1_off,
        uint32_t src_p1_stride,
        int32_t src_fmt,
        int dst_fd,
        uint32_t dst_w,
        uint32_t dst_h,
        uint32_t dst_stride,
        uint32_t dst_bytes,
        int32_t dst_fmt,
        size_t *out_blob_jpeg_len,
        uint32_t src_w = 0u,
        uint32_t src_h = 0u);
#endif

private:
    struct LinuxBinderState {
        static constexpr size_t kMaxLooperTids = 16u;
        static constexpr size_t kMaxDirtyTids  = 16u;
        int      fd;
        void    *mmap_base;
        size_t   mmap_size;
        int      looper_tids[kMaxLooperTids];
        size_t   looper_tid_count;
        int      dirty_tids[kMaxDirtyTids];
        size_t   dirty_tid_count;
        bool     dirty_tids_overflow;
    };

    struct ConfiguredStreamCache {
        bool     valid;
        int32_t  stream_id;
        uint32_t width;
        uint32_t height;
        int32_t  format;
        uint64_t usage;
        int32_t  override_format;
        uint64_t producer_usage;
        int32_t  max_buffers;
        int32_t  override_dataspace;
        int32_t  buffer_size;
    };

    struct LastStreamConfig {
        bool     valid;
        uint32_t ohos_sensor_id;
        uint32_t preview_w;
        uint32_t preview_h;
        int32_t  preview_ohos_fmt;
        uint32_t video_w;
        uint32_t video_h;
        int32_t  video_ohos_fmt;
        uint32_t capture_w;
        uint32_t capture_h;
        uint32_t ohos_op_mode;
        bool     hdr_vivid_p010;
        bool     include_raw16;
        uint8_t  ultraraw_mode;
        int32_t  fps_min;
        int32_t  fps_max;
    };

    struct InFlightFrameSlot {
        bool     active;
        bool     auto_release_pool_slot;
        uint32_t frame_number;
        int32_t  stream_id;
        int64_t  buffer_id;
        int64_t  delivered_buffer_id;
        int      release_fence_fd;
        bool     shutter_seen;
        bool     result_seen;
        bool     buffer_delivered;
        int32_t  buffer_status;
        int32_t  error_code;
        int64_t  shutter_ts_ns;
    };

    struct HbmCachedMap {
        int      dmabuf_fd;
        bool     owns_fd;
        void    *mapped_ptr;
        size_t   mapped_size;
        uint32_t refs;
    };

    struct PreviewPipeEntry {
        bool     active;
        uint32_t frame_number;
        int32_t  stream_id;
        int64_t  req_buffer_id;
        size_t   alloc_slot_idx;
        bool     used_owned_alloc;
        bool     send_hbm_empty;
        uint32_t eff_w;
        uint32_t eff_h;
        uint32_t eff_stride;
        uint32_t eff_bytes;
        int32_t  eff_fmt;
    };

    struct HbmBufferSlot {
        bool     in_use;
        bool     checked_out;
        bool     owns_fds;
        bool     has_raw_ints;
        bool     is_alloc_slot;
        bool     hal_cached;
        int32_t  stream_id;
        int64_t  buffer_id;
        int      dmabuf_fd;
        int      attr_fd;
        uint32_t width;
        uint32_t height;
        uint32_t stride;
        int32_t  hal_format;
        uint32_t byte_size;
        uint32_t p0_off;
        uint32_t p0_stride;
        uint32_t p1_off;
        uint32_t p1_stride;
        int32_t  raw_ints[DIJUN_XRING_HANDLE_NUM_INTS];
        HbmCachedMap *cached_map;
    };

    struct DeferredCbEvent;
    struct DeferredCbBatch;

    bool IsLeasePeerBrokenLocked() const;
    bool IsTransportBrokenLocked() const;
    int AcquireProviderLeaseIo(uint32_t budget_ms_override = 0u);
    void ReleaseProviderLeaseIo();
    void ReclaimProviderStackIo(bool force, uint32_t budget_ms);
    int OpenBinderTransportIo();
    void CloseBinderTransportIo();
    void StartCallbackLooperIo();
    void StopCallbackLooperIo();
    static void *CallbackLooperThreadEntry(void *arg);
    void RunCallbackLooperThread();
    int CheckProviderServiceIo();
    int RegisterDeathNotificationIo(uint32_t handle, uint64_t cookie);
    int ClearDeathNotificationIo(uint32_t handle, uint64_t cookie);
    int CheckAllocatorServiceIo();
    int RegisterBgServiceCallbackIo();
    int ProbePostProcServiceIo();
    void ClosePostProcServiceIo();
    int AllocateGrallocSlotIo(
        int32_t stream_id,
        uint32_t width,
        uint32_t height,
        int32_t hal_format,
        uint64_t usage,
        size_t *out_pool_idx);
    void PopulateStreamAllocPoolIo();
    void FreeOwnedHbmSlotsLocked();
    void ReleaseHbmCachedMap(HbmCachedMap *cm);
    void ClearInflightFramesLocked();
    void ClearPreviewPipelineLocked();
    uint32_t ComputePreviewPipelineTargetLocked(int32_t stream_id) const;
    int SubmitStreamRequestAsyncCoreIo(
        int32_t stream_id,
        uint32_t frame_number,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed,
        DeferredCbBatch *deferred_target);
    int SubmitPreviewRequestAsyncCoreIo(
        uint32_t frame_number,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        const struct dijun_cam_settings *settings,
        uint32_t *out_num_processed,
        DeferredCbBatch *deferred_target);
    void ClearVideoSnapshotCache(bool free_mem);
    void CacheLatestVideoFrame(
        int src_fd,
        uint32_t width,
        uint32_t height,
        uint32_t stride,
        int32_t hal_format,
        uint32_t session_handle);
    int ExtractCachedVideoFrameToNv12(
        uint32_t expect_session_handle,
        uint32_t dst_w,
        uint32_t dst_h,
        uint32_t dst_stride,
        uint8_t *dst_buf,
        size_t dst_bytes);
    int CopyDeliveredSlotToCallerFd(
        int64_t target_bid,
        int dst_fd,
        uint32_t eff_w,
        uint32_t eff_h,
        uint32_t eff_stride,
        uint32_t eff_bytes,
        int32_t eff_fmt,
        bool require_pool_slot,
        size_t *out_blob_jpeg_len = nullptr,
        bool fail_on_short_dst = true);
    void DrainPreviewPipelineCoreIo(uint32_t max_wait_ms, bool allow_wait);
    int FlushActiveSessionForRecoveryCoreIo(uint32_t timeout_ms);
    bool RecordHfrFrameOutcomeLocked(uint32_t op_mode, int frame_rc);
    int TriggerHfrRuntimeFallbackTo60Fps();
    uint32_t ResolveTransactTimeoutMsLocked(uint32_t code) const;
    int TransactBoundedIo(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *rep,
        uint32_t default_timeout_ms);
    int RegisterProviderCallbackIo();
    int FetchVendorTagsIo();
    int DiscoverCamerasIo();
    int QueryCharacteristicsIo(uint32_t dev_handle, const char *phys_id_or_null, uint8_t *out_meta, size_t cap, size_t *out_len);
    void ParseCameraCharacteristicsIntoEntry(
        const uint8_t *meta,
        size_t meta_len,
        struct dijun_aidl_camera_entry *ent,
        uint32_t xiaomi_role_tag_id = 0u);
    void AssignOhosSensorRolesLocked();
    size_t SelectBestCameraIndexLocked(uint32_t ohos_sensor_id) const;
    void PopulateBaselineStandbyCamerasLocked();
    void EnsureThreadInLooperLocked(int bfd);
    bool IsTidDirty(int tid) const;
    void MarkTidDirty(int tid);
    void ClearDirtyTids();
    int OpenDeviceHandleIo(size_t cam_idx);
    void CloseActiveSessionIo();
    void CloseAllDeviceHandlesIo();
    int InitCoreIo(
        const struct dijun_aidl_backend_cfg *cfg,
        uint32_t budget_ms_override = 0u,
        bool preserve_runtime_latches = false);
    int ReconnectCoreIo(bool restore_streams, uint32_t budget_ms_override = 0u);
    int ConfigureStreamsWithDeadline(
        uint32_t ohos_sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        int32_t preview_ohos_fmt,
        uint32_t video_w,
        uint32_t video_h,
        int32_t video_ohos_fmt,
        uint32_t capture_w,
        uint32_t capture_h,
        uint32_t ohos_op_mode,
        bool hdr_vivid_p010,
        struct dijun_aidl_hal_stream_info *out_hal_streams,
        size_t max_hal_streams,
        size_t *out_hal_stream_count,
        bool include_raw16_stream,
        int32_t fps_min,
        int32_t fps_max,
        uint8_t ultraraw_mode,
        uint64_t abs_deadline_us);
    int ConfigureStreamsCoreIo(
        uint32_t ohos_sensor_id,
        uint32_t preview_w,
        uint32_t preview_h,
        int32_t preview_ohos_fmt,
        uint32_t video_w,
        uint32_t video_h,
        int32_t video_ohos_fmt,
        uint32_t capture_w,
        uint32_t capture_h,
        uint32_t ohos_op_mode,
        bool hdr_vivid_p010,
        bool include_raw16_stream,
        struct dijun_aidl_hal_stream_info *out_hal_streams,
        size_t max_hal_streams,
        size_t *out_hal_stream_count,
        int32_t fps_min = 0,
        int32_t fps_max = 0,
        uint8_t ultraraw_mode = 0u);
    int OpenCameraSessionCoreIo(uint32_t ohos_sensor_id);
    int WaitForFrameCompletion(
        uint32_t frame_number,
        int32_t stream_id,
        uint32_t timeout_ms,
        int64_t *out_delivered_buffer_id = nullptr,
        int *out_release_fence_fd = nullptr,
        bool record_timeout_as_fault = true,
        uint64_t abs_deadline_us = 0ULL);
    uint32_t AllocMonotonicHalFrameNumberLocked(uint32_t requested_fn) noexcept;
    int HandleCallbackInternal(
        uint64_t target_ptr,
        uint32_t tx_code,
        const struct dijun_aidl_parcel_buf *in_parcel,
        struct dijun_aidl_parcel_buf *out_reply,
        DeferredCbBatch *deferred_out,
        int *out_owned_attr_fds,
        size_t max_owned_attr_fds,
        size_t *out_owned_attr_fd_cnt);
    int ProcessBinderReadStreamInternal(
        const uint8_t *rbuf,
        size_t consumed,
        struct dijun_aidl_parcel_buf *reply_out,
        bool *out_got_reply,
        const struct dijun_aidl_binder_wire_ops *wire_ops,
        DeferredCbBatch *deferred_out);
    void DispatchDeferredCallbacks(DeferredCbBatch *batch);
    void UpdateHwMetaFromResultLocked(const uint8_t *meta, size_t meta_len, int64_t shutter_ts_ns);

    int ParseTruthDictFileLocked(const char *path);
    void ReconcileTruthDictLocked();
    void LatchFailLocked(enum dijun_aidl_fail_stage stage, int err, const char *reason);
    uint64_t NowUs() const;

    static int DefaultOpenBinder(const char *binder_path, void *ctx);
    static void DefaultCloseBinder(void *ctx);
    static int DefaultTransactCore(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply,
        Os4AidlHalBackend *self,
        uint32_t timeout_ms,
        DeferredCbBatch *deferred_target);
    static int RunIsolatedSyncTransact(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply,
        Os4AidlHalBackend *self,
        uint32_t timeout_ms,
        DeferredCbBatch *deferred_out);
    static int DefaultTransact(
        uint32_t handle,
        uint32_t code,
        uint32_t flags,
        const struct dijun_aidl_parcel_buf *req,
        struct dijun_aidl_parcel_buf *reply,
        void *ctx);
    static int DefaultAcquireHandle(uint32_t handle, void *ctx);
    static int DefaultReleaseHandle(uint32_t handle, void *ctx);
    static int DefaultPumpCallbacks(uint32_t timeout_ms, void *ctx);
    static uint64_t DefaultNowUs(void *ctx);
    static int DefaultLeaseRequest(
        const char *sock_path,
        const char *req_cmd,
        char *resp_buf,
        size_t resp_cap,
        uint32_t timeout_ms,
        void *ctx);

    /* Strict lock order: io_mu_ -> binder_rwlock_ -> mu_ (binder_tid_mu_ is leaf under binder_rwlock_;
     * NEVER invert; NEVER hold any lock across cb_sink_!) */
    mutable pthread_mutex_t io_mu_;
    mutable pthread_rwlock_t binder_rwlock_;
    mutable pthread_mutex_t binder_tid_mu_;
    mutable pthread_mutex_t map_mu_;
    mutable pthread_mutex_t video_snap_mu_; /* leaf lock: never acquires io_mu_/binder_rwlock_/mu_ */
    mutable pthread_mutex_t mu_;
    pthread_cond_t          frame_cv_;
    bool                    frame_cv_init_;
    pthread_t               cb_looper_thread_;
    bool                    cb_looper_started_;
    int                     cb_looper_stop_flag_;
    int                     cb_looper_active_atomic_;
    int                     cb_looper_wake_efd_;

    struct dijun_aidl_backend_cfg cfg_;
    struct dijun_aidl_binder_ops  binder_ops_;
    void *binder_ctx_;
    struct dijun_aidl_lease_ops   lease_ops_;
    void *lease_ctx_;
    bool  custom_lease_ops_;
    struct dijun_aidl_callback_sink cb_sink_;
    LinuxBinderState linux_binder_;
    int   lease_sock_fd_;

    mutable struct dijun_aidl_backend_diag  diag_;
    struct dijun_aidl_camera_entry  cameras_[DIJUN_AIDL_MAX_CAMERAS];
    size_t                          camera_count_;
    struct dijun_aidl_vendor_tag   *vendor_tags_;
    size_t                          vendor_tag_count_;
    struct dijun_aidl_truth_binding truth_bindings_[DIJUN_AIDL_MAX_TRUTH_ENTRIES];
    size_t                          truth_binding_count_;

    ConfiguredStreamCache configured_streams_[DIJUN_AIDL_MAX_STREAMS];
    LastStreamConfig      last_stream_cfg_;
    InFlightFrameSlot     inflight_frames_[DIJUN_AIDL_MAX_INFLIGHT_FRAMES];
    PreviewPipeEntry      preview_pipe_[DIJUN_AIDL_MAX_INFLIGHT_FRAMES];
    size_t                preview_pipe_head_;
    size_t                preview_pipe_count_;
    uint32_t              preview_pipe_next_fn_;
    uint32_t              session_next_hal_fn_;
    HbmBufferSlot         hbm_pool_[DIJUN_AIDL_MAX_HBM_POOL];
    uint64_t              next_buffer_id_;

    struct dijun_hw_result_meta latest_hw_meta_;
    float                 latest_cc_gains_[4];
    uint8_t               latest_cc_valid_;

    /* Guarded solely by video_snap_mu_ (leaf lock, zero std::vector for -nostdlib++) */
    uint8_t              *video_snap_buf_;
    size_t                video_snap_cap_;
    uint32_t              video_snap_w_;
    uint32_t              video_snap_h_;
    uint32_t              video_snap_session_handle_;
    uint64_t              video_snap_last_cache_us_;
    bool                  video_snap_valid_;

    uint8_t *tx_buf_;
    uint8_t *rx_buf_;
    bool     binder_open_;
    bool     transport_dead_;
    int      transport_dead_atomic_;
    int      cancel_acquire_atomic_;
    int      acquire_canceled_dirty_atomic_;
    uint32_t active_isolated_workers_atomic_;
    bool     initialized_;
    bool     has_cfg_;
    bool     active_camera_hbm_;
    uint32_t active_camera_w_;
    uint32_t active_camera_h_;
    uint32_t active_camera_max_jpeg_size_;
    int32_t  last_settings_fps_min_;
    int32_t  last_settings_fps_max_;
    uint32_t active_transact_timeout_override_ms_;
    uint64_t active_transact_deadline_us_;
    bool     session_invalidated_;
    bool     super_hd_0x9004_runtime_latched_off_;
    bool     normal_highres_8192_gpm_latched_off_;
    bool     night_supernight_latched_off_;
    bool     hfr_0x0001_runtime_latched_off_;
    bool     hfr_overlap_latched_off_;
    uint32_t hfr_consec_error_frames_;
    uint32_t hfr_batch_index_;
    uint64_t reconnect_not_before_us_;
    DeferredCbBatch *active_transact_deferred_;
    DijunDpsSessionManager  owned_dps_mgr_;
    DijunDpsSessionManager *dps_mgr_;
    int                     deferred_idle_reclaim_pending_;

    inline void SetTransportDeadLocked(bool dead) noexcept
    {
        transport_dead_ = dead;
        __atomic_store_n(&transport_dead_atomic_, dead ? 1 : 0, __ATOMIC_RELEASE);
        if (dead && frame_cv_init_) {
            pthread_cond_broadcast(&frame_cv_);
        }
    }
};

#endif /* DIJUN_OS4_AIDL_HAL_BACKEND_H */
