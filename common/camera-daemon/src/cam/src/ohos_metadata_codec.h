/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_OHOS_METADATA_CODEC_H
#define DIJUN_OHOS_METADATA_CODEC_H

/* ============================================================================
 * Binary-Exact HarmonyOS `.115` `OHOS::Camera::MetadataUtils` Wire Codec &
 * `libbuffer_handle.z.so` `BufferHandle` Layout Adapter
 *
 * Verified against `.115` `libmetadata.z.so` (`ConvertMetadataToVec` 0x13bd0 /
 * `ConvertVecToMetadata` 0x14b68) & `libbuffer_handle.z.so`.
 *
 * Wire Format (`std::vector<uint8_t>`):
 *   Header (12 bytes):
 *     int32_t item_count
 *     int32_t item_capacity
 *     int32_t data_capacity
 *   Followed by `item_count` entries:
 *     uint32_t index
 *     uint32_t tag_id
 *     uint32_t data_type   (0=u8[1B], 1=i32[4B], 2=u32[4B], 3=f32[4B],
 *                           4=i64[8B], 5=f64[8B], 6=rational[8B])
 *     uint32_t count
 *     uint8_t  raw_data[count * elem_size]
 * ============================================================================ */

#include "cam_wire_protocol.h"

#include <stddef.h>
#include <stdint.h>
#include <vector>

namespace OHOS {
namespace Camera {

/* Verified `.115` OHOS metadata tag enum IDs (`libmetadata.z.so` static type table &
 * `libcamera_framework.z.so` / `libcamera_framework_ex.z.so` / `libcamera_service.z.so`) */
enum DijunOhosMetaTag : uint32_t {
    OHOS_ABILITY_CAMERA_POSITION                   = 0x00000000u, /* u8: 0=FRONT(->FW 2), 1=BACK(->FW 1) */
    OHOS_ABILITY_CAMERA_TYPE                       = 0x00000001u, /* u8: 5=DEFAULT(->FW 0), 0=WIDE(->FW 1), 1=UW(->FW 2), 2=TELE(->FW 3) */
    OHOS_ABILITY_CAMERA_CONNECTION_TYPE            = 0x00000002u, /* u8: 0=BUILTIN */
    OHOS_ABILITY_FPS_RANGES                        = 0x00000004u, /* i32[] */
    OHOS_ABILITY_FLASH_AVAILABLE                   = 0x00000005u, /* u8 */
    OHOS_ABILITY_PRELAUNCH_AVAILABLE               = 0x00000007u, /* u8: 1=prelaunch supported (IsPrelaunchSupported @ 0x1d9f18) */
    OHOS_ABILITY_CAMERA_IS_RETRACTABLE             = 0x00000007u, /* legacy alias kept for source compat */
    OHOS_ABILITY_CAMERA_MODES                      = 0x00000009u, /* u8[]: 21 .115 OperationModes (incl. HIGH_FRAME_RATE=13) */
    OHOS_ABILITY_SKETCH_ENABLE_RATIO               = 0x0000000Au, /* f32[]: sketchEnableRatio (.130 libmetadata=FLOAT; {-1,-1}=unsupported) */
    OHOS_ABILITY_SKETCH_REFERENCE_FOV_RATIO        = 0x0000000Bu, /* f32[]: sketchReferenceFovRatio (.130 libmetadata=FLOAT; {-1,-1}=unsupported) */
    OHOS_ABILITY_CAMERA_FOLDSCREEN_TYPE            = 0x0000000Du, /* u8: 0=non-fold */
    OHOS_ABILITY_AVAILABLE_COLOR_SPACES            = 0x0000000Eu, /* i32[]: [mode, cm_cs..., -1, -1, ...] */
    OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME = 0x0000000Fu, /* i32[]: nightModeSupportedExposureTime (ms, flat array) */
    OHOS_CONTROL_NIGHT_SUB_MODE_LEGACY             = 0x00000010u, /* legacy alias (cameraMesureExposureTime in .115) */
    OHOS_ABILITY_CAPTURE_DURATION_SUPPORTED        = 0x00000016u, /* u8[1]: captureDurationSupported */
    OHOS_STATUS_CUSTOM_SNAPSHOT_DURATION           = 0x00000017u, /* u32[1]: customSnapshotDuration */
    OHOS_ABILITY_FLASH_SUGGESTION_SUPPORTED        = 0x00000019u, /* u32[]: cameraAbilityFlashSuggestionSupported */
    OHOS_CONTROL_FLASH_SUGGESTION_SWITCH           = 0x0000001Au, /* u8[1]: cameraControlFlashSuggestionSwitch */
    OHOS_STATUS_FLASH_SUGGESTION                   = 0x0000001Bu, /* u32[1]: cameraStatusFlashSuggestion */
    OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES = 0x00000021u, /* i32[]: {0=QUICK_THUMBNAIL, 2=RAW} */
    OHOS_STATUS_TOF_SENSOR_ABNORMAL                = 0x00000033u, /* i32[1]: vi530x dToF abnormal flag (0=ok, 1=absent/err) */
    OHOS_ABILITY_FLASH_ADJUST_AVAILABLE            = 0x00000040u, /* u8[1]: flashAdjustAvailable (IsTorchLevelControlSupported @ 0x1c9db0) */
    OHOS_ABILITY_AUTO_EXTENDED_GAINMAP_DELIVERY    = 0x00000043u, /* u8[]: abilityAutoExtendedGainmapDelivery (PhotoOutput @ 0x1f2a80) */
    OHOS_ABILITY_CAMERA_SPECTRUM_AVAILABLE         = 0x00000046u, /* u8[1]: sip2326 flicker/spectrum sensor available */
    OHOS_STATUS_CAMERA_SPECTRUM_INFO               = 0x00000047u, /* f32[]: [flicker_hz, cct_kelvin] */
    OHOS_CONTROL_CAMERA_TARGET_ZOOM                = 0x00000049u, /* u32[1]: .115 cameraTargetzoom smooth zoom mode (compat f32 fallback) */
    OHOS_CONTROL_SENSOR_EXPOSURE_TIME              = 0x00020000u, /* i64[1]: sensorExposureTime (ns) */
    OHOS_SENSOR_ORIENTATION                        = 0x00020002u, /* i32 */
    OHOS_ABILITY_MUTE_MODES                        = 0x00020003u, /* u8[]: muteAvailableModes ({0=OFF}) */
    OHOS_CONTROL_SENSOR_SENSITIVITY                = 0x00020004u, /* i32[1]: sensorSensitivity (ISO) */
    OHOS_CONTROL_VARIABLE_ORIENTATION              = 0x00020006u, /* i32[1]: sensorOrientationVariable (.115 libmetadata=INT32, InitVariableOrientation @ 0x16cd78) */
    OHOS_SENSOR_INFO_ACTIVE_ARRAY_SIZE             = 0x00030000u, /* i32[4] */
    OHOS_SENSOR_INFO_SENSITIVITY_RANGE             = 0x00030001u, /* i32[2]: [min_iso, max_iso] */
    OHOS_SENSOR_INFO_MAX_FRAME_DURATION            = 0x00030002u, /* i64[1]: maxFrameDuration (ns) */
    OHOS_SENSOR_INFO_PHYSICAL_SIZE                 = 0x00030003u, /* f32[2]: CameraDevice::InitSensorPhysicalSize (0x16c6f4) */
    OHOS_SENSOR_INFO_PIXEL_ARRAY_SIZE              = 0x00030004u, /* i32[2]: CameraDevice::InitSensorPixelArraySize (0x16c924) */
    OHOS_CONTROL_AE_ANTIBANDING_MODE               = 0x10000000u, /* u8[1]: 0=OFF, 1=50HZ, 2=60HZ, 3=AUTO */
    OHOS_CONTROL_AE_EXPOSURE_COMPENSATION          = 0x10000001u, /* i32[1]: aeExposureCompensation */
    OHOS_CONTROL_AE_LOCK                           = 0x10000002u, /* u8[1]: aeLock (0=OFF, 1=ON) */
    OHOS_CONTROL_AE_MODE                           = 0x10000003u, /* u8 */
    OHOS_CONTROL_AE_TARGET_FPS_RANGE               = 0x10000005u, /* i32[2]: aeTargetFpsRange (legacy/compat) */
    OHOS_CONTROL_FPS_RANGES                        = 0x10000006u, /* i32[2]: fpsRange (.115 HStreamRepeat::SetFrameRate / CaptureSession::SetFrameRateRange) */
    OHOS_CONTROL_AF_MODE                           = 0x10000007u, /* u8 */
    OHOS_CONTROL_AF_REGIONS                        = 0x10000008u, /* f32[2] normalized {x, y} */
    OHOS_CONTROL_AF_TRIGGER                        = 0x10000009u, /* u8: 0=IDLE, 1=START, 2=CANCEL */
    OHOS_CONTROL_AWB_LOCK                          = 0x1000000Cu, /* u8: 0=OFF, 1=ON */
    OHOS_CONTROL_AWB_MODE                          = 0x1000000Du, /* u8 */
    OHOS_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES    = 0x1000000Fu, /* u8[]: {0=OFF, 1=50HZ, 2=60HZ, 3=AUTO} */
    OHOS_CONTROL_AE_AVAILABLE_MODES                = 0x10000010u, /* u8[] */
    OHOS_ABILITY_AE_COMPENSATION_RANGE             = 0x10000012u, /* i32[2]: abilityAeCompensationRange [-12, 12] */
    OHOS_ABILITY_AE_COMPENSATION_STEP              = 0x10000013u, /* rational[1]: abilityAeCompensationStep {1, 3} */
    OHOS_CONTROL_AF_AVAILABLE_MODES                = 0x10000016u, /* u8[] */
    OHOS_CONTROL_AWB_AVAILABLE_MODES               = 0x10000017u, /* u8[] */
    OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED          = 0x10000018u, /* u8[]: captureMirrorSupported ({0, 1}) */
    OHOS_CONTROL_CAPTURE_MIRROR                    = 0x10000019u, /* u8[1]: captureMirror (0=off, 1=on) */
    OHOS_CONTROL_FOCUS_STATE                       = 0x1000001Au, /* u8: 0=SCAN, 1=FOCUSED, 2=UNFOCUSED */
    OHOS_CONTROL_EXPOSURE_STATE                    = 0x1000001Du, /* u8[1]: exposureState (0=SCAN, 1=CONVERGED) */
    OHOS_CONTROL_EXPOSURE_TIME                     = 0x10000020u, /* u32[1]: exposureTime (us) */
    OHOS_STATUS_CAMERA_CURRENT_FPS                 = 0x10000021u, /* u32[1]: currentFps (HCaptureSession::QueryFpsAndZoomRatio) */
    OHOS_ABILITY_ISO_VALUES                        = 0x10000022u, /* i32[]: supported ISO ladder */
    OHOS_CONTROL_ISO_VALUE                         = 0x10000023u, /* i32[1]: manual ISO value (0=auto) */
    OHOS_STATUS_ISO_VALUE                          = 0x10000024u, /* i32[1]: live ISO value */
    OHOS_ABILITY_SENSOR_EXPOSURE_TIME_RANGE        = 0x10000025u, /* rational[2]: min/max shutter seconds */
    OHOS_CONTROL_SENSOR_EXPOSURE_TIME_RATIONAL     = 0x10000026u, /* rational[1]: manual shutter {num, den}s */
    OHOS_STATUS_SENSOR_EXPOSURE_TIME               = 0x10000027u, /* rational[1]: live shutter {num, den}s */
    OHOS_ABILITY_SENSOR_WB_VALUES                  = 0x10000029u, /* i32[2]: [min_kelvin, max_kelvin] */
    OHOS_CONTROL_SENSOR_WB_VALUE                   = 0x1000002Au, /* i32[1]: manual WB Kelvin (0=auto) */
    OHOS_ABILITY_ORIGINAL_IMAGE_SUPPORTED          = 0x10000043u, /* u8[]: PhotoOutput::IsGenerateOriginalImageSupported @ 0x1f201c */
    OHOS_ABILITY_SENSOR_EXPOSURE_TIME_VALUES       = 0x1000004Eu, /* rational[]: shutter speed ladder */
    OHOS_ABILITY_EXPOSURE_MODES                    = 0x10010000u, /* u8[]: {0=LOCKED,1=AUTO,2=CONT_AUTO,3=MANUAL} */
    OHOS_CONTROL_EXPOSURE_MODE                     = 0x10010003u, /* u8[1]: exMode */
    OHOS_ABILITY_METERING_MODES                    = 0x10010004u, /* u8[]: {0=SPOT,1=CENTER,2=MATRIX,3=OVERALL} */
    OHOS_CONTROL_METERING_MODE                     = 0x10010005u, /* u8[1]: meteringMode */
    OHOS_ABILITY_FOCUS_MODES                       = 0x10020002u, /* u8[]: {0,1,2,3} */
    OHOS_CONTROL_FOCUS_MODE                        = 0x10020003u, /* u8: 0=MANUAL, 1=CONT_AUTO, 2=AUTO, 3=LOCKED */
    OHOS_ABILITY_FOCAL_LENGTH                      = 0x10020004u, /* f32 */
    OHOS_CONTROL_LENS_FOCUS_DISTANCE               = 0x10020006u, /* f32[1]: lensFocusDistance */
    OHOS_ABILITY_LENS_INFO_MINIMUM_FOCUS_DISTANCE  = 0x10020008u, /* f32[1]: min focus distance (diopters) */
    OHOS_CONTROL_MANUAL_FOCUS_DISTANCE             = 0x10020009u, /* f32[1]: manual focus distance */
    OHOS_ABILITY_EQUIVALENT_FOCUS                  = 0x1002000Au, /* i32[]: [mode, eq_focal_mm, ...] */
    OHOS_ABILITY_LENS_EQUIVALENT_FOCAL_LENGTH      = 0x1002000Bu, /* i32[]: CameraDevice::InitLensEquivalentFocalLength (0x16cb4c) */
    OHOS_CONTROL_FOCUS_DISTANCE                    = 0x1002000Cu, /* f32[1]: ProfSession::SetFocusDistance */
    OHOS_STATUS_FOCUS_DISTANCE                     = 0x1002000Du, /* f32[1]: live focus distance */
    OHOS_ABILITY_TYPICAL_SCENE_ZOOM_POINTS         = 0x10020018u, /* i32[]: [mode, pair_cnt, (zoom_x100, eq_focal_x100)*pair_cnt, ...] */
    OHOS_ABILITY_AWB_MODES                         = 0x10030000u, /* u8[]: {0..6}, 5=MANUAL */
    OHOS_CONTROL_WHITE_BALANCE_MODE                = 0x10030001u, /* u8[1]: AWB mode */
    OHOS_ABILITY_FLASH_MODES                       = 0x10040000u, /* u8[]: flashAvailablesModes */
    OHOS_CONTROL_FLASH_MODE                        = 0x10040001u, /* u8[1]: flashMode (0=CLOSE,1=OPEN,2=AUTO,3=ALWAYS_OPEN) */
    OHOS_ABILITY_FLASH_SUPPORTIVE_MODES            = 0x10040002u, /* u8[]: flashSupportiveModes (CaptureSession::GetSupportedFlashModes) */
    OHOS_CONTROL_FLASH_RECOVERY_MODE               = 0x10040003u, /* u8[1]: flaMode (CaptureSession::SetFlashMode/GetFlashMode @ 0x235634) */
    OHOS_CONTROL_FLASH_STATE                       = 0x10040004u, /* u8[1]: flashstate (HCameraDevice::CheckOnResultData @ 0x175468) */
    OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES      = 0x10040005u, /* i32[]: sceneFlashSupportiveModes */
    OHOS_ABILITY_ZOOM_RATIO_RANGE                  = 0x10050000u, /* f32[2]: [minZoom, maxZoom] */
    OHOS_CONTROL_ZOOM_RATIO                        = 0x10050001u, /* f32[1]: zoomRatio */
    OHOS_CONTROL_ZOOM_CROP_REGION                  = 0x10050002u, /* i32[4] */
    OHOS_ABILITY_SCENE_ZOOM_CAP                    = 0x10050004u, /* i32[]: [mode, specId=0, minZoom_x100, maxZoom_x100, -1, -1] (FillZoomRatioRange @ 0x15ba90) */
    OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO          = 0x10050005u, /* u32[1]: currentStatusZoomRatio (val / 100.0f; 100 = 1.0x) */
    OHOS_CONTROL_SMOOTH_ZOOM_RATIOS                = 0x10050006u, /* u32[]: controlZoomRatios smooth zoom pairs [(zoom_x100, wait_ms), ...] */
    OHOS_CONTROL_ZOOM_RATIOS                       = 0x10050006u, /* legacy alias for OHOS_CONTROL_SMOOTH_ZOOM_RATIOS */
    OHOS_CONTROL_TARGET_ZOOM_RATIOS                = 0x10050007u, /* f32[1]: .115 controlTargetZoomRatios (compat u32 fallback) */
    OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH            = 0x10050008u, /* u32[1]: 1 -> smooth bezier/HAL zoom supported */
    OHOS_CONTROL_PREPARE_ZOOM                      = 0x10050009u, /* u8[1]: .115 controlPreZoom (0=PREPARE_DISABLE, 1=PREPARE_ENABLE) */
    OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE            = 0x1005000Bu, /* u32[]: .115 statusZoomPerformance */
    OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT           = 0x1005000Cu, /* f32[5]: bezier curve control points */
    OHOS_STATUS_CAMERA_ZOOM_INFO                   = 0x1005000Du, /* f32[2]: [minZoom, maxZoom] (VideoSessionForSys/SlowMotionSession::ProcessZoomInfoChange @ 0xaf644/0x9ab64) */
    OHOS_CONTROL_ZOOM_DIRECTION                    = 0x10050010u, /* u8[1]: .115 controlZoomDirection */
    OHOS_ABILITY_LIGHT_STATUS_SUPPORTED            = 0x10060000u, /* u8[1]: cameraLightStatusSupported */
    OHOS_CONTROL_LIGHT_STATUS                      = 0x10060001u, /* u8[1]: cameraLightStatusControl */
    OHOS_STATUS_LIGHT_STATUS                       = 0x10060002u, /* u8[1]: cameraLightStatus (0=NORMAL, 1=INSUFFICIENT) */
    OHOS_ABILITY_AUTO_BOKEH_DATA_DELIVERY          = 0x10070002u, /* u8[]: autoBokehDataDelivery ({0, 1}) */
    OHOS_CONTROL_AUTO_BOKEH_DATA_DELIVERY          = 0x10070003u, /* u8[1]: autoBokehDataDelivery switch */
    OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES      = 0x20000000u, /* u8[]: sceneAvailableFilterTypes ({0..8}) */
    OHOS_CONTROL_FILTER_TYPE                       = 0x20000001u, /* u8[1]: filterType (0=NONE, 1..8=active) */
    OHOS_ABILITY_SCENE_AVAILABLE_PORTRAIT_TYPES    = 0x20000002u, /* u8[]: sceneAvailablePortraitTypes ({0, 1}) */
    OHOS_CONTROL_PORTRAIT_TYPE                     = 0x20000003u, /* u8[1]: portraitType */
    OHOS_ABILITY_SCENE_AVAILABLE_BEAUTY_TYPES      = 0x20000004u, /* u8[]: sceneAvailableBeautyTypes */
    OHOS_ABILITY_MACRO_SUPPORTED_VALUE             = 0x2000001Au, /* u8[4]: macroSupportedValue (libmetadata=BYTE, IsMacroSupported loads u32) */
    OHOS_ABILITY_SCENE_MACRO_CAP                   = 0x2000001Bu, /* i32[]: sceneMacroCap */
    OHOS_CONTROL_CAMERA_MACRO                      = 0x2000001Cu, /* u8[1]: cameraMacroSwitch */
    OHOS_ABILITY_VIRTUAL_APERTURES                 = 0x2000001Eu, /* f32[]: virtualApertures */
    OHOS_CONTROL_VIRTUAL_APERTURE_VALUE            = 0x2000001Fu, /* f32[1]: virtualApertureValue */
    OHOS_ABILITY_LENS_APERTURES                    = 0x20000020u, /* f32[]: cameraPhysicalApertureRange (GetSupportedPhysicalApertures @ 0x27c128) */
    OHOS_STATUS_SLOW_MOTION_DETECTION              = 0x20000026u, /* u8[1]: superSlowMotionStatus (0=DISABLED; SlowMotionSession::OnSlowMotionStateChange @ 0x9a754) */
    OHOS_ABILITY_MOTION_DETECTION_SUPPORT          = 0x20000027u, /* u8[1]: motionDetectionSupportValue (0=unsupported; SlowMotionSession::IsSlowMotionDetectionSupported @ 0x9b3e8) */
    OHOS_STATUS_PREVIEW_PHYSICAL_CAMERA_ID         = 0x2000002Cu, /* u8[1]: .130 previewPhysicalCameraId (live active physical lens ID) */
    OHOS_ABILITY_NIGHT_SUB_MODES                   = 0x20000033u, /* i32[]: supportedNightSubModes [mode=4, spec=0, 0,1,2, -1,-1] */
    OHOS_CONTROL_NIGHT_SUB_MODE                    = 0x20000034u, /* u8[1]: controlNightSubMode (NightSession::SetNightSubModeType @ 0x89424) */
    OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL           = 0x2000003Eu, /* i32[]: availableProfileLevel (mode, spec, type, (fmt,w,h,fixed,min,max,-1)+, -1, -1, -1) */
    OHOS_ABILITY_AVAILABLE_CONFIGURATIONS          = 0x20000043u, /* i32[]: CameraAbilityParseUtil::GetAvailableConfiguration @ 0x15ec0c */
    OHOS_ABILITY_CONFLICT_CONFIGURATIONS           = 0x20000044u, /* i32[]: CameraAbilityParseUtil::GetConflictConfiguration @ 0x15f238 */
    OHOS_ABILITY_LCD_FLASH                         = 0x20000051u, /* i32[1]: lcdFlash (0=unsupported, 1=supported) */
    OHOS_ABILITY_IS_LOGICAL_CAMERA                 = 0x2000006Cu, /* u8[1]: .130 isLogicalCamera (CameraDevice::init @ 0x16fc3c) */
    OHOS_ABILITY_CONSTITUENT_CAMERA_DEVICES        = 0x2000006Du, /* u8[]: .130 constituentCameraDevices (SetConstituentCameraDevices @ 0x189ab4) */
    OHOS_ABILITY_LENS_DISTORTION                   = 0x2000006Eu, /* f32[5]: lensDistortion (CameraDevice::InitLensDistortion @ 0x16c2c8) */
    OHOS_ABILITY_LENS_INTRINSIC_CALIBRATION        = 0x2000006Fu, /* f32[5]: lensIntrinsicCalibration (CameraDevice::InitLensIntrinsicCalibration @ 0x16c4fc) */
    OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT      = 0x20000070u, /* u8[1]: colorFilterArrangement (0=BGGR, 1=GBRG, 2=GRBG, 3=RGGB) */
    OHOS_ABILITY_IS_CAMERA_PUBLIC                  = 0x20000073u, /* u8[1]: isCameraPublic (1=public; IsCameraPublic @ 0x199e08) */
    OHOS_ABILITY_RAW_CAPTURE_SCENE_ZOOM_CAP        = 0x20000074u, /* f32[]: rawZoomCap [mode, minZoom, maxZoom, ...] (GetRAWZoomRatioRange @ 0x235b3c) */
    OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS    = 0x30000000u, /* i32[]: (meta_format, w, h) tuples; meta 3->FW 1003, meta 5->FW 2000 */
    OHOS_ABILITY_SUPPORTED_PHOTO_FORMATS           = 0x30000001u, /* i32[]: (mode, meta_format..., -1) tuples */
    OHOS_ABILITY_STREAM_AVAILABLE_FORMATS          = 0x30000001u, /* legacy alias */
    OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS = 0x30000002u, /* i32[]: (mode, type, (fmt, w, h, fixedFps, minFps, maxFps, -1)+, -1)+, -1 */
    OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE       = 0x30000003u, /* u8[1]: streamQuickThumbnailAvailable (1=supported) */
    OHOS_ABILITY_CAMERA_QUICK_THUMBNAIL_AVAILABLE       = 0x30000003u, /* alias */
    OHOS_ABILITY_AUTO_VIDEO_FRAME_RATE             = 0x30000008u, /* u8[]: autoVideoFrameRate support (0xFF=unsupported) */
    OHOS_CONTROL_AUTO_VIDEO_FRAME_RATE             = 0x30010000u, /* u8[1]: autoVideoFrameRate toggle */
    OHOS_CONTROL_HDR_VIVID_MODE                    = 0x30010004u, /* u8[1]: HDR Vivid 10-bit P010 video toggle */
    OHOS_JPEG_ORIENTATION                          = 0x30020003u, /* i32 */
    OHOS_ABILITY_VIDEO_STABILIZATION_MODES         = 0x30030000u, /* u8[]: CaptureSession::GetSupportedStabilizationMode (0=OFF) */
    OHOS_CONTROL_VIDEO_STABILIZATION_MODE          = 0x30030001u, /* u8[1]: video stabilization control mode (0=OFF) */
    OHOS_ABILITY_CUSTOM_COLOR_STYLES               = 0x50000000u, /* i32[]: cameraXmageSupportMode (.130 libmetadata=INT32) */
    OHOS_ABILITY_SCENE_COLOR_STYLES                = 0x50000001u, /* i32[]: sceneXmageSupportMode [mode, spec=0, 0..3, -1,-1] */
    OHOS_CONTROL_COLOR_EFFECT                      = 0x50000002u, /* u8[1]: cameraXmageControlMode (.130 libmetadata=BYTE) */
    OHOS_ABILITY_COLOR_STYLE_AVAILABLE             = 0x50000003u, /* u8[1]: colorStyleAvailable (0=unsupported, 1=supported) */
    OHOS_ABILITY_COLOR_STYLE_DEFAULT_SETTINGS      = 0x50000004u, /* f32[N*7]: colorStyleDefaultSettings (.130 libmetadata=FLOAT) */
    OHOS_CONTROL_COLOR_STYLE_SETTING               = 0x50000004u, /* legacy alias kept for older unit tests */
    OHOS_CONTROL_COLOR_STYLE_PARAMS                = 0x50000005u, /* f32[7|4]: colorStyleSetting [type,hue,sat,tone,vignette,noise,lambency] */
    OHOS_STATUS_COLOR_STYLE_APPLIED                = 0x50000005u, /* legacy alias kept for older unit tests (never emitted in result!) */
    OHOS_STATUS_COLOR_STYLE_SETTING_STATUS         = 0x50000006u, /* f32[7]: colorStyleSettingStatus (.130 libmetadata=FLOAT) */
    OHOS_ABILITY_COLOR_STYLE_SUPPORT_PHOTO_TYPE    = 0x50000007u, /* u8[1]: colorStyleSupportPhotoType (.130 libmetadata=BYTE) */
    OHOS_ABILITY_COLOR_STYLE_SETTING_STRIDE        = 0x5000000Eu, /* u8[1]: colorStyleSettingStride=7 (.130 libmetadata=BYTE; 0x50000004+0xa) */
    /* Wave C1 private vendor-extension OHOS control/status tags (0x80C10000..0x80C1001F).
     * Strictly disjoint from stock .130 libmetadata.z.so 0x00000000..0x5000000E schema;
     * decoded by DecodeControlSettings & emitted ONLY via BuildWaveC1ExtStatus (never in stock BuildCaptureResult). */
    OHOS_DIJUN_EXT_HALD8_COLOR_STYLE                     = 0x80C10001u, /* u8[1]: 0=Classic,1=Vivid,2=MonoNat,3=MonoHC,0xFF=Off */
    OHOS_DIJUN_EXT_MASTER_LENS_MM                  = 0x80C10002u, /* i32[1]: 0=Off, 35, 50, 75, 90 */
    OHOS_DIJUN_EXT_SPATIAL_DAP_VISION_MODE               = 0x80C10003u, /* u8[1]: 0=Off, 1=HLG_P84, 2=PQ_P81 */
    OHOS_DIJUN_EXT_HFR_SLMT_MODE                   = 0x80C10004u, /* u8[1]: 0=Off, 1=120fps, 2=240fps, 3=AI4x_960fps */
    OHOS_DIJUN_EXT_ULTRARAW_MODE                   = 0x80C10005u, /* u8[1]: 0=Off, 1=12MP_14bit, 2=50MP_14bit */
    OHOS_DIJUN_EXT_SDSR_120X_MODE                  = 0x80C10006u, /* u8[1]: 0=Auto, 1=Enable, 2=Disable */
    OHOS_DIJUN_EXT_DPS_STAGE_MODE                  = 0x80C10007u, /* u8[1]: 0=Auto, 1=TwoStageDps, 2=SyncSingle */
    OHOS_DIJUN_EXT_WATERMARK_MODE                  = 0x80C10008u, /* u8[1]: 0=Off, 1=Hald8ColorBar, 2=Hald8Color4Side */
    OHOS_DIJUN_EXT_AI_INTERP_STATUS                = 0x80C10010u, /* u8[1]: 0=Native, 1=AI_Interpolated_4x */
    OHOS_DIJUN_EXT_NATIVE_SENSOR_FPS               = 0x80C10011u, /* u32[1]: True physical readout FPS */
    OHOS_DIJUN_EXT_EFFECTIVE_OUTPUT_FPS            = 0x80C10012u, /* u32[1]: Output stream FPS (with AI interp flag) */
};

/* Verified `.115` `g_metaColorSpaceMap_` @ 0xdb9fc (`libcamera_framework.z.so`):
 *   2294278 (0x00230206) -> FW 3  (DISPLAY_P3)
 *   2294273 (0x00230201) -> FW 4  (SRGB)
 *   2162945 (0x00210101) -> FW 6  (BT709)
 *   4391430 (0x00430206) -> FW 14 (DISPLAY_P3_LIMIT)
 *   4391425 (0x00430201) -> FW 15 (SRGB_LIMIT)
 *   4260097 (0x00410101) -> FW 16 (BT709_LIMIT, required by Video/Cinema/SlowMo!)
 *   4457732 (0x00440504) -> FW 19 (BT2020_HLG_LIMIT)
 */
enum DijunOhosMetaColorSpace : int32_t {
    OHOS_META_COLOR_SPACE_DISPLAY_P3       = 2294278, /* -> FW 3 */
    OHOS_META_COLOR_SPACE_SRGB             = 2294273, /* -> FW 4 */
    OHOS_META_COLOR_SPACE_BT709            = 2162945, /* -> FW 6 */
    OHOS_META_COLOR_SPACE_DISPLAY_P3_LIMIT = 4391430, /* -> FW 12 */
    OHOS_META_COLOR_SPACE_SRGB_LIMIT       = 4391425, /* -> FW 14 */
    OHOS_META_COLOR_SPACE_BT709_LIMIT      = 4260097, /* -> FW 15 (Video/SlowMo/Cinema) */
    OHOS_META_COLOR_SPACE_BT2020_HLG_LIMIT = 4457732, /* -> FW 16 */
};

/* Verified `.115` `g_metaToFwSupportedMode_` @ 0xdbb6c (`libcamera_framework.z.so`, 22 entries:
 * 0,1,2,3,4,6,7,8,9,11,12,13,14,15,16,17,18,19,20,21,23,24) and OHOS camera v1_3/Types.idl:72.
 * `.115` uses identity mapping `OperationMode == SceneMode` for all 21 emitted modes:
 * `HIGH_FRAME_RATE(13)` is entered dynamically from `VIDEO(2)` by `CaptureSession::AdaptOutputVideoHighFrameRate`
 * (@ 0x239014) when a 120/240fps video output is added (`SetFeatureMode(13)` + `SetMode(13)`), even though
 * `CreateCaptureSessionForSysImpl` (@ 0x401f8) switches on `{5,7,10,13,22}` to default.
 * `SCAN(7)` remains deferred (DOCUMENT_SCAN is gated out in CameraProfiles.json).
 */
enum DijunOhosOperationMode : uint32_t {
    OHOS_OP_MODE_NORMAL             = 0u,
    OHOS_OP_MODE_CAPTURE            = 1u,
    OHOS_OP_MODE_VIDEO              = 2u,
    OHOS_OP_MODE_PORTRAIT           = 3u,
    OHOS_OP_MODE_NIGHT              = 4u,
    OHOS_OP_MODE_SLOW_MOTION        = 6u,
    OHOS_OP_MODE_CAPTURE_MACRO      = 8u,
    OHOS_OP_MODE_VIDEO_MACRO        = 9u,
    OHOS_OP_MODE_PROFESSIONAL_PHOTO = 11u,
    OHOS_OP_MODE_PROFESSIONAL_VIDEO = 12u,
    OHOS_OP_MODE_HIGH_FRAME_RATE    = 13u,
    OHOS_OP_MODE_HIGH_RES_PHOTO     = 14u,
    OHOS_OP_MODE_SECURE             = 15u,
    OHOS_OP_MODE_QUICK_SHOT_PHOTO   = 16u,
    OHOS_OP_MODE_LIGHT_PAINTING     = 17u,
    OHOS_OP_MODE_PANORAMA_PHOTO     = 18u,
    OHOS_OP_MODE_TIMELAPSE_PHOTO    = 19u,
    OHOS_OP_MODE_APERTURE_VIDEO     = 20u,
    OHOS_OP_MODE_FLUORESCENCE_PHOTO = 21u,
    OHOS_OP_MODE_STITCHING_PHOTO    = 23u,
    OHOS_OP_MODE_CINEMA_VIDEO       = 24u,
};

static inline bool IsSlowMoOrHfrOpMode(uint32_t op_mode)
{
    return op_mode == OHOS_OP_MODE_SLOW_MOTION || op_mode == OHOS_OP_MODE_HIGH_FRAME_RATE;
}

/* Verified `.115`/`.130` metadata enum values from `libcamera_framework.z.so`:
 *   metaToFwCameraType_   : 0->1(WIDE_ANGLE), 1->2(ULTRA_WIDE), 2->3(TELEPHOTO),
 *                           3->4(TRUE_DEPTH), 4->-1(LOGICAL),
 *                           5->0(CAMERA_TYPE_DEFAULT; required by stock Camera.hap on device/0 & device/1)
 *   metaToFwCameraFormat_ : 1->3(RGBA), 3->1003(YUV_420_SP), 4->1004, 5->2000(JPEG),
 *                           8->4(CAMERA_FORMAT_DNG, authentic 14-bit Bayer RAW16)
 */
enum DijunOhosMetaCameraType : uint8_t {
    OHOS_META_CAMERA_TYPE_WIDE_ANGLE  = 0u, /* -> FW 1 */
    OHOS_META_CAMERA_TYPE_ULTRA_WIDE  = 1u, /* -> FW 2 */
    OHOS_META_CAMERA_TYPE_TELEPHOTO   = 2u, /* -> FW 3 */
    OHOS_META_CAMERA_TYPE_TRUE_DEPTH  = 3u, /* -> FW 4 */
    OHOS_META_CAMERA_TYPE_LOGICAL     = 4u, /* -> FW -1 */
    OHOS_META_CAMERA_TYPE_UNSPECIFIED = 5u, /* -> FW 0 (CAMERA_TYPE_DEFAULT) */
};

enum DijunOhosMetaCameraFormat : int32_t {
    OHOS_META_CAMERA_FORMAT_RGBA_8888    = 1,  /* -> FW 3 */
    OHOS_META_CAMERA_FORMAT_YCRCB_420_SP = 3,  /* -> FW 1003 (CAMERA_FORMAT_YUV_420_SP) */
    OHOS_META_CAMERA_FORMAT_YCBCR_420_SP = 4,  /* -> FW 1004 */
    OHOS_META_CAMERA_FORMAT_JPEG         = 5,  /* -> FW 2000 (CAMERA_FORMAT_JPEG) */
    OHOS_META_CAMERA_FORMAT_YCBCR_P010   = 6,  /* -> FW 2001 (CAMERA_FORMAT_YCBCR_P010) */
    OHOS_META_CAMERA_FORMAT_YCRCB_P010   = 7,  /* -> FW 2002 (CAMERA_FORMAT_YCRCB_P010) */
    OHOS_META_CAMERA_FORMAT_DNG          = 8,  /* -> FW 4    (CAMERA_FORMAT_DNG) */
    OHOS_META_CAMERA_FORMAT_DNG_XDRAW    = 13, /* -> FW 5    (CAMERA_FORMAT_DNG_XDRAW) */
};

enum DijunOhosBayerCfaPattern : uint8_t {
    OHOS_BAYER_CFA_BGGR = 0u,
    OHOS_BAYER_CFA_GBRG = 1u,
    OHOS_BAYER_CFA_GRBG = 2u,
    OHOS_BAYER_CFA_RGGB = 3u,
};

/* Verified `.115` `CaptureSession::metaFlashStateMap_` @ 0xdc57c (`libcamera_framework.z.so`):
 *   raw 0 -> FW 0 (FLASH_STATE_UNAVAILABLE)
 *   raw 1 -> FW 0 (CHARGING -> UNAVAILABLE)
 *   raw 2 -> FW 1 (FLASH_STATE_READY)
 *   raw 3 -> FW 2 (FLASH_STATE_FLASHING)
 */
enum DijunOhosMetaFlashState : uint8_t {
    OHOS_META_FLASH_STATE_UNAVAILABLE = 0u,
    OHOS_META_FLASH_STATE_READY       = 2u,
    OHOS_META_FLASH_STATE_FLASHING    = 3u,
};

/* Verified `.115` `CaptureSession::metaExposureStateMap_` @ 0xdc5a8 (`libcamera_framework.z.so`):
 *   raw 4 -> FW 4 (EXPOSURE_STATE_SCAN)
 *   raw 5 -> FW 1 (EXPOSURE_STATE_CONVERGED)
 */
enum DijunOhosMetaExposureState : uint8_t {
    OHOS_META_EXPOSURE_STATE_SCAN      = 4u,
    OHOS_META_EXPOSURE_STATE_CONVERGED = 5u,
};

enum DijunOhosMetaType : uint32_t {
    OHOS_META_TYPE_BYTE     = 0u,
    OHOS_META_TYPE_INT32    = 1u,
    OHOS_META_TYPE_UINT32   = 2u,
    OHOS_META_TYPE_FLOAT    = 3u,
    OHOS_META_TYPE_INT64    = 4u,
    OHOS_META_TYPE_DOUBLE   = 5u,
    OHOS_META_TYPE_RATIONAL = 6u,
};

struct MetaEntry {
    uint32_t tag_id;
    uint32_t data_type;
    uint32_t count;
    std::vector<uint8_t> raw;
};

/* Binary-exact `.115` `BufferHandle` layout (`libbuffer_handle.z.so`) */
struct DijunBufferHandle {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t  reserve[2];
};

typedef char check_dijun_bh_fd_[(__builtin_offsetof(DijunBufferHandle, fd) == 0x00) ? 1 : -1];
typedef char check_dijun_bh_w_[(__builtin_offsetof(DijunBufferHandle, width) == 0x04) ? 1 : -1];
typedef char check_dijun_bh_s_[(__builtin_offsetof(DijunBufferHandle, stride) == 0x08) ? 1 : -1];
typedef char check_dijun_bh_h_[(__builtin_offsetof(DijunBufferHandle, height) == 0x0c) ? 1 : -1];
typedef char check_dijun_bh_sz_[(__builtin_offsetof(DijunBufferHandle, size) == 0x10) ? 1 : -1];
typedef char check_dijun_bh_fmt_[(__builtin_offsetof(DijunBufferHandle, format) == 0x14) ? 1 : -1];
typedef char check_dijun_bh_use_[(__builtin_offsetof(DijunBufferHandle, usage) == 0x18) ? 1 : -1];
typedef char check_dijun_bh_vir_[(__builtin_offsetof(DijunBufferHandle, virAddr) == 0x20) ? 1 : -1];
typedef char check_dijun_bh_phy_[(__builtin_offsetof(DijunBufferHandle, phyAddr) == 0x28) ? 1 : -1];
typedef char check_dijun_bh_rfds_[(__builtin_offsetof(DijunBufferHandle, reserveFds) == 0x30) ? 1 : -1];
typedef char check_dijun_bh_rints_[(__builtin_offsetof(DijunBufferHandle, reserveInts) == 0x34) ? 1 : -1];
typedef char check_dijun_bh_res_[(__builtin_offsetof(DijunBufferHandle, reserve) == 0x38) ? 1 : -1];

class OhosMetadataCodec {
public:
    /* Verified `.115` `libutils.z.so` MessageParcel & `libmetadata.z.so` `ConvertVecToMetadata` hard bounds */
    static constexpr uint32_t kOhosIpcParcelHardMaxBytes     = 204800u;
    static constexpr uint32_t kCameraAbilityMaxBytes         = 96000u;
    static constexpr uint32_t kCameraAbilitySoftBudgetBytes  = 58000u;
    static constexpr float    kMinZoomRatio                  = 0.5f;
    static constexpr float    kMaxZoomRatio                  = 120.0f;
    static constexpr uint32_t kMinZoomRatioX100              = 50u;
    static constexpr uint32_t kMaxZoomRatioX100              = 12000u;
    static constexpr uint32_t kMaxMetadataItemCount          = 1000u;
    static constexpr uint32_t kMaxMetadataItemCapacity   = 10000u;
    static constexpr uint32_t kMaxMetadataDataCapacity   = 1000000u;
    static constexpr uint32_t kMaxMetadataPerTagCount    = 48000u;

    static size_t ElementSize(uint32_t data_type);

    static bool EncodeEntries(const std::vector<MetaEntry> &entries, std::vector<uint8_t> &out);
    static bool DecodeEntries(const std::vector<uint8_t> &blob, std::vector<MetaEntry> &out);
    static const MetaEntry *FindEntry(const std::vector<MetaEntry> &entries, uint32_t tag_id);

    static void BuildCameraAbility(const struct dijun_cam_sensor_desc &desc, std::vector<uint8_t> &out);
    static void BuildDefaultSettings(const struct dijun_cam_sensor_desc &desc, std::vector<uint8_t> &out);
    static bool DecodeControlSettings(const std::vector<uint8_t> &blob, struct dijun_cam_settings &io_settings);
    /* Extract an explicit positive FPS range from control metadata blob.
     * Prefers `.115` OHOS_CONTROL_FPS_RANGES (0x10000006) over legacy OHOS_CONTROL_AE_TARGET_FPS_RANGE
     * (0x10000005) regardless of entry ordering, and ignores unset [0,0] or negative sentinels. */
    static bool ExtractControlFpsRange(const std::vector<uint8_t> &blob, int32_t &out_min, int32_t &out_max, bool *out_from_fps_ranges_tag = nullptr);
    static bool DecodeZoomRatioSetting(const std::vector<uint8_t> &blob, uint32_t &io_zoom_x100);
    static void ResolveSensorZoomRange(uint32_t sensor_id, float &out_min, float &out_max);
    static bool IsZoomOnlyControlBlob(
        const std::vector<uint8_t> &blob,
        bool *out_has_zoom = nullptr,
        bool *out_has_prepare = nullptr,
        uint8_t *out_prepare_val = nullptr);
    static bool IsLowLightAmbient(
        uint32_t exposure_us,
        uint32_t iso_gain,
        uint8_t ae_state = 0u,
        uint8_t mean_luma_y = 0u);
    static void BuildCaptureResult(
        const struct dijun_cam_frame_meta &meta,
        std::vector<uint8_t> &out,
        uint32_t current_zoom_x100 = 100u,
        uint8_t video_stab_mode = 0u,
        float zoom_range_min = 1.0f,
        float zoom_range_max = 10.0f);
    static void BuildDeviceStatus(
        const struct dijun_cam_frame_meta &meta,
        uint32_t current_zoom_x100,
        std::vector<uint8_t> &out,
        uint8_t video_stab_mode = 0u,
        float zoom_range_min = 1.0f,
        float zoom_range_max = 10.0f);
    /* Wave C1 primary control-plane metadata passthrough & AI-interpolation status codec */
    static bool EncodeWaveC1ExtControl(const struct dijun_cam_settings &settings, std::vector<uint8_t> &out);
    static void BuildWaveC1ExtStatus(const struct dijun_cam_frame_meta &meta, std::vector<uint8_t> &out);
};

} // namespace Camera
} // namespace OHOS

#endif /* DIJUN_OHOS_METADATA_CODEC_H */
