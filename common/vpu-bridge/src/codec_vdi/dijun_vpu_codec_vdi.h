/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_codec_vdi.h - Pure OHOS Musl VPU V2 Client + OpenMAX IL 1.1.2 ABI
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Upgraded from W43 for VPU-V2-FULL-THROTTLE:
 *   - 8K (8192x4320), 4K60 NV12/NV21/P010, AV1 (OMX_VIDEO_CodingAV1 = 10)
 *   - External OH_NativeBuffer DMA-BUF Zero-Copy Pool (OP_REG_OUT_BUF /
 *     OP_RETURN_OUT_BUF / OP_UNREG_OUT_POOL, 34-slot cap)
 *   - Lock-free SpatialDap Vision NAL_UNSPEC62 RPU side-channel (`dijun_vpu_omx_pop_rpu`)
 *     and MSB P010 -> 10-bit code unpacker for `libdijun_cb1_dyn_hdr.so` Profile 7 FEL
 *   - Unconditional Anti-Gray Contract: ZERO fake gray frames on disconnect/HW fail
 * ============================================================================ */

#ifndef DIJUN_VPU_CODEC_VDI_H
#define DIJUN_VPU_CODEC_VDI_H

#include "../vpu_hw_core/dijun_vpu_codec_sw.h"
#include "../vpu_oss_bridge/dijun_vpu_oss_bridge.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t OMX_U32;
typedef int32_t  OMX_S32;
typedef uint8_t  OMX_U8;
typedef char    *OMX_STRING;
typedef void    *OMX_PTR;
typedef void    *OMX_HANDLETYPE;
typedef int64_t  OMX_TICKS;

#define OMX_ErrorNone                   0x00000000u
#define OMX_ErrorInsufficientResources  0x80001000u
#define OMX_ErrorUndefined              0x80001001u
#define OMX_ErrorInvalidComponentName   0x80001002u
#define OMX_ErrorComponentNotFound      0x80001003u
#define OMX_ErrorInvalidComponent       0x80001004u
#define OMX_ErrorBadParameter           0x80001005u
#define OMX_ErrorNotImplemented         0x80001006u
#define OMX_ErrorHardware               0x80001009u
#define OMX_ErrorInvalidState           0x8000100Au
#define OMX_ErrorNoMore                 0x8000100Fu
#define OMX_ErrorUnsupportedSetting     0x80001019u
#define OMX_ErrorUnsupportedIndex       0x8000101Au
#define OMX_ErrorBadPortIndex           0x8000101Bu

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(OMX_ErrorHardware == 0x80001009u,
               "OMX_ErrorHardware must match OpenMAX IL 1.1.2 (0x80001009)");
_Static_assert(OMX_ErrorInvalidState == 0x8000100Au,
               "OMX_ErrorInvalidState must match OpenMAX IL 1.1.2 (0x8000100A)");
_Static_assert(OMX_ErrorNoMore == 0x8000100Fu,
               "OMX_ErrorNoMore must match OpenMAX IL 1.1.2 (0x8000100F)");
_Static_assert(OMX_ErrorUnsupportedSetting == 0x80001019u,
               "OMX_ErrorUnsupportedSetting must match OpenMAX IL 1.1.2 (0x80001019)");
#endif

#define OMX_CommandStateSet    0u
#define OMX_CommandFlush       1u
#define OMX_CommandPortDisable 2u
#define OMX_CommandPortEnable  3u
#define OMX_ALL                0xFFFFFFFFu

#define OMX_StateInvalid          0u
#define OMX_StateLoaded           1u
#define OMX_StateIdle             2u
#define OMX_StateExecuting        3u
#define OMX_StatePause            4u
#define OMX_StateWaitForResources 5u

#define OMX_EventCmdComplete         0u
#define OMX_EventError               1u
#define OMX_EventMark                2u
#define OMX_EventPortSettingsChanged 3u
#define OMX_EventBufferFlag          4u

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(OMX_EventPortSettingsChanged == 3u,
               "OMX_EventPortSettingsChanged must match OpenMAX IL 1.1.2 (3)");
#endif

#define OMX_BUFFERFLAG_EOS         0x00000001u
#define OMX_BUFFERFLAG_SYNCFRAME   0x00000020u
#define OMX_BUFFERFLAG_CODECCONFIG 0x00000080u

#define OMX_IndexParamVideoInit                 0x01000002u
#define OMX_IndexParamStandardComponentRole     0x01000017u
#define OMX_IndexParamPortDefinition            0x02000001u
#define OMX_IndexParamVideoPortFormat           0x06000001u
#define OMX_IndexParamVideoBitrate              0x06000004u
#define OMX_IndexParamVideoAvc                  0x0600000Du
#define OMX_IndexParamVideoProfileLevelQuery    0x0600000Fu
#define OMX_IndexParamVideoHevc                 0x06000010u
#define OMX_IndexConfigVideoBitrate             0x06000011u
#define OMX_IndexConfigVideoFramerate           0x06000012u
#define OMX_IndexConfigVideoIntraVOPRefresh     0x06000013u
#define OMX_IndexConfigCommonOutputCrop         0x0700000Fu
#define OMX_IndexConfigCommonOutputCropAlt      0x0700001Eu
#define OMX_IndexConfigOperatingRate            0x08000003u

/* .115 libhcodec.z.so & libcodec_component_manager_service_4.0.z.so CodecOmxExt indices */
#define OMX_IndexExtSupportBufferTypeLegacy     0x6FA00001u
#define OMX_IndexExtUseBufferType               0x6FA00002u
#define OMX_IndexExtGetBufferHandleUsage        0x6FA00003u
#define OMX_IndexExtCodecVideoPortFormat        0x6FA00004u
#define OMX_IndexExtCodecVideoHevc              0x6FA00007u
#define OMX_IndexExtVideoColorspace             0x6FA00008u
#define OMX_IndexExtOperatingRate               0x6FA00010u
#define OMX_IndexParamControlRateSQR            0x6FA00024u /* libhcodec HEncoder::SetSQRMode / SetSqrParam */
#define OMX_IndexExtGetChannelId                0x6FA0002Au
/* .130 libhcodec.z.so HDecoder HDR static metadata indices (verified via llvm-objdump):
 * 0x6FA00031 MUST NOT alias OMX_IndexExtCodecVideoPortFormat, otherwise HDR10/HDR Vivid
 * MasteringDisplayColourVolume (52B) overwrites port 1 pixelFormat & xFramerate! */
#define OMX_IndexExtHdrMasteringDisplayColourVolume 0x6FA00031u
#define OMX_IndexExtHdrContentLightLevel            0x6FA00032u
#define OMX_IndexExtSupportBufferType           0x6FA00033u
#define OMX_IndexExtGetVendorBufferConfig       0x6FA00033u
#define OMX_IndexExtAllocateBufferType          0x6FA00034u
#define OMX_IndexExtSetBufferHandleUsage        0x6FA00035u

/* Dijun VPU V2 Vendor Extensions (AFBC, Zero-Copy Diagnostics, SpatialDap Vision CB1 RPU) */
#define OMX_IndexExtDijunPopSpatialDapRpu            0x7F000200u
#define OMX_IndexExtDijunEnableAfbc             0x7F000201u
#define OMX_IndexExtDijunLastFrameFlags         0x7F000202u
#define OMX_IndexExtDijunSwFallbackFrames       0x7F000203u
#define OMX_IndexExtDijunLastBackendUsed        0x7F000204u
/* Wave C2 (CAM-S4) Additive Vendor Extension Indices (header-only, zero ABI break) */
#define OMX_IndexExtDijunSpatialDapEncConfig         0x7F000205u
#define OMX_IndexExtDijunThermalState           0x7F000206u

/* OHOS CodecBufferType bitflags */
#define OHOS_CODEC_BUF_TYPE_AVSHARE             0x01u
#define OHOS_CODEC_BUF_TYPE_DMA_FD              0x02u
#define OHOS_CODEC_BUF_TYPE_HANDLE              0x04u
#define OHOS_CODEC_BUF_TYPE_DYN_HDL             0x08u
#define OHOS_CODEC_BUF_TYPE_DMA_MEM_FD          0x10u

#define OMX_COLOR_FormatYUV420Planar         19u
#define OMX_COLOR_FormatYUV420SemiPlanar     21u
#define OMX_COLOR_FormatYVU420SemiPlanar     39u
#define OMX_COLOR_FormatYUV420Planar10bit    54u
#define OMX_COLOR_FormatVendorNV12           0x7F000001u
#define OMX_COLOR_FormatVendorNV21           0x7F000002u
#define OMX_COLOR_FormatVendorP010           0x7F000100u

#define OHOS_PIXEL_FMT_RGBA_8888             12
#define OHOS_PIXEL_FMT_BGRA_8888             20
#define OHOS_PIXEL_FMT_YCBCR_420_SP          24
#define OHOS_PIXEL_FMT_YCRCB_420_SP          25
#define OHOS_PIXEL_FMT_YCBCR_P010            35
#define OHOS_PIXEL_FMT_YCRCB_P010            36

/* FourCC constants aligned with hw-w38-cb1-dyn_hdr-arm64-20261124/src/dijun_cb1_dyn_hdr.h */
#define DIJUN_DRM_FORMAT_P010                0x30313050u /* 'P','0','1','0' */
#define DIJUN_DRM_FORMAT_ABGR2101010         0x30334241u /* 'A','B','3','0' */

#define OMX_VIDEO_CodingAVC                  7u
#define OMX_VIDEO_CodingHEVC                 8u
#define OMX_VIDEO_CodingVP9                  9u
#define OMX_VIDEO_CodingAV1                  10u

typedef struct OMX_CALLBACKTYPE {
    OMX_U32 (*EventHandler)(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData);
    OMX_U32 (*EmptyBufferDone)(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer);
    OMX_U32 (*FillBufferDone)(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer);
} OMX_CALLBACKTYPE;

typedef struct OMX_BUFFERHEADERTYPE {
    OMX_U32   nSize;               /* +0x00 */
    OMX_U32   nVersion;            /* +0x04 */
    OMX_U8   *pBuffer;             /* +0x08 */
    OMX_U32   nAllocLen;           /* +0x10 */
    OMX_U32   nFilledLen;          /* +0x14 */
    OMX_U32   nOffset;             /* +0x18 */
    OMX_U32   _pad_offset;         /* +0x1c */
    OMX_PTR   pAppPrivate;         /* +0x20 */
    OMX_PTR   pPlatformPrivate;    /* +0x28 */
    OMX_PTR   pInputPortPrivate;   /* +0x30 */
    OMX_PTR   pOutputPortPrivate;  /* +0x38 */
    OMX_PTR   hMarkTargetComponent;/* +0x40 */
    OMX_PTR   pMarkData;           /* +0x48 */
    OMX_U32   nTickCount;          /* +0x50 */
    OMX_U32   _pad_tick;           /* +0x54 */
    OMX_TICKS nTimeStamp;          /* +0x58 */
    OMX_U32   nFlags;              /* +0x60 */
    OMX_U32   nOutputPortIndex;    /* +0x64 */
    OMX_U32   nInputPortIndex;     /* +0x68 */
    OMX_U32   _pad_end;            /* +0x6c (112B total) */
} OMX_BUFFERHEADERTYPE;

typedef struct OMX_PARAM_PORTDEFINITIONTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 eDir;
    OMX_U32 nBufferCountActual;
    OMX_U32 nBufferCountMin;
    OMX_U32 nBufferSize;
    OMX_U32 bEnabled;
    OMX_U32 bPopulated;
    OMX_U32 eDomain;
    struct {
        OMX_STRING cMIMEType;
        OMX_PTR    pNativeRender;
        OMX_U32    nFrameWidth;
        OMX_U32    nFrameHeight;
        OMX_S32    nStride;
        OMX_U32    nSliceHeight;
        OMX_U32    nBitrate;
        OMX_U32    xFramerate;
        OMX_U32    bFlagErrorConcealment;
        OMX_U32    eCompressionFormat;
        OMX_U32    eColorFormat;
        OMX_PTR    pNativeWindow;
    } video;
    OMX_U32 bBuffersContiguous;
    OMX_U32 nBufferAlignment;
} OMX_PARAM_PORTDEFINITIONTYPE;

typedef struct OMX_VIDEO_PARAM_PORTFORMATTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 nIndex;
    OMX_U32 eCompressionFormat;
    OMX_U32 eColorFormat;
    OMX_U32 xFramerate;
} OMX_VIDEO_PARAM_PORTFORMATTYPE;

typedef struct OMX_VIDEO_PARAM_BITRATETYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 eControlRate;
    OMX_U32 nTargetBitrate;
} OMX_VIDEO_PARAM_BITRATETYPE;

/* OpenHarmony HCodec SQR rate-control payload (0x6FA00024, 28 bytes).
 * Layout verified against libhcodec.z.so HEncoder::SetSQRMode & SetSqrParam:
 *   +0x0c sqrFactor, +0x10 maxBitrate (bps), +0x14 targetBitrate (bps),
 *   +0x18 useTargetBitrate (bool: 0=maxBitrate, 1=targetBitrate). */
typedef struct OMX_EXT_VIDEO_PARAM_SQR {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 sqrFactor;
    OMX_U32 maxBitrate;
    OMX_U32 targetBitrate;
    OMX_U8  useTargetBitrate;
    OMX_U8  reserved[3];
} OMX_EXT_VIDEO_PARAM_SQR;

typedef struct OMX_VIDEO_PARAM_AVCTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 nSliceHeaderSpacing;
    OMX_U32 nPFrames;
    OMX_U32 nBFrames;
    OMX_U32 bUseHadamard;
    OMX_U32 nRefFrames;
    OMX_U32 nRefIdx10ActiveMinus1;
    OMX_U32 nRefIdx11ActiveMinus1;
    OMX_U32 bEnableUEP;
    OMX_U32 bEnableFMO;
    OMX_U32 bEnableASO;
    OMX_U32 bEnableRS;
    OMX_U32 eProfile;
    OMX_U32 eLevel;
    OMX_U32 nAllowedPictureTypes;
    OMX_U32 bFrameMBsOnly;
    OMX_U32 bMBAFF;
    OMX_U32 bEntropyCodingCABAC;
    OMX_U32 bWeightedPPrediction;
    OMX_U32 nWeightedBipredicitonMode;
    OMX_U32 bconstIpred;
    OMX_U32 bDirect8x8Inference;
    OMX_U32 bDirectSpatialTemporal;
    OMX_U32 nCabacInitIdc;
    OMX_U32 eLoopFilterMode;
} OMX_VIDEO_PARAM_AVCTYPE;

typedef struct OMX_VIDEO_CONFIG_BITRATETYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 nEncodeBitrate;
} OMX_VIDEO_CONFIG_BITRATETYPE;

typedef struct OMX_CONFIG_FRAMERATETYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 xEncodeFramerate;
} OMX_CONFIG_FRAMERATETYPE;

typedef struct OMX_CONFIG_INTRAREFRESHVOPTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 IntraRefreshVOP;
} OMX_CONFIG_INTRAREFRESHVOPTYPE;

typedef struct OMX_CONFIG_RECTTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_S32 nLeft;
    OMX_S32 nTop;
    OMX_U32 nWidth;
    OMX_U32 nHeight;
} OMX_CONFIG_RECTTYPE;

typedef struct OMX_EXT_SUPPORT_BUFFER_TYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 bufferTypes;
    OMX_U32 reserved;
} OMX_EXT_SUPPORT_BUFFER_TYPE;

typedef struct OMX_EXT_VENDOR_BUFFER_CONFIG {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 allocateBufferTypes;
    OMX_U32 useBufferTypes;
} OMX_EXT_VENDOR_BUFFER_CONFIG;

typedef struct ohos_buffer_handle_full {
    int32_t  fd;          /* +0x00 */
    int32_t  width;       /* +0x04 */
    int32_t  stride;      /* +0x08 */
    int32_t  height;      /* +0x0c */
    int32_t  size;        /* +0x10 */
    int32_t  format;      /* +0x14 */
    uint64_t usage;       /* +0x18 */
    void    *virAddr;     /* +0x20 */
    uint64_t phyAddr;     /* +0x28 */
    uint32_t reserveFds;  /* +0x30 */
    uint32_t reserveInts; /* +0x34 */
} ohos_buffer_handle_full;

typedef struct OMX_EXT_USE_BUFFER_TYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 bufferType;
} OMX_EXT_USE_BUFFER_TYPE;

typedef struct OMX_EXT_BUFFER_HANDLE_USAGE {
    OMX_U32  nSize;
    OMX_U32  nVersion;
    OMX_U32  nPortIndex;
    OMX_U32  reserved;
    uint64_t usage;
} OMX_EXT_BUFFER_HANDLE_USAGE;

typedef struct OMX_EXT_CODEC_VIDEO_PORT_FORMAT {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 colorFormatIndex;
    OMX_U32 compressionFormat;
    OMX_S32 pixelFormat;
    OMX_U32 xFramerate;
} OMX_EXT_CODEC_VIDEO_PORT_FORMAT;

typedef struct OMX_EXT_CODEC_PARAM_HEVC {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 profile;
    OMX_U32 level;
    OMX_U32 keyFrameInterval;
} OMX_EXT_CODEC_PARAM_HEVC;

typedef struct OMX_VIDEO_PARAM_PROFILELEVELTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 eProfile;
    OMX_U32 eLevel;
    OMX_U32 nProfileIndex;
} OMX_VIDEO_PARAM_PROFILELEVELTYPE;

typedef struct OMX_EXT_VIDEO_COLORSPACE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 isFullRange;
    OMX_U32 primary;
    OMX_U32 transfer;
    OMX_U32 matrix;
    OMX_U32 reserved;
} OMX_EXT_VIDEO_COLORSPACE;

typedef struct OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    uint8_t payload[40];
} OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME;

typedef struct OMX_EXT_HDR_CONTENT_LIGHT_LEVEL {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    uint8_t payload[8];
} OMX_EXT_HDR_CONTENT_LIGHT_LEVEL;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME) == 52u,
               "OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME must be 52 bytes");
_Static_assert(offsetof(OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME, nPortIndex) == 8u,
               "OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME nPortIndex @ +8");
_Static_assert(offsetof(OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME, payload) == 12u,
               "OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME payload @ +12");
_Static_assert(sizeof(OMX_EXT_HDR_CONTENT_LIGHT_LEVEL) == 20u,
               "OMX_EXT_HDR_CONTENT_LIGHT_LEVEL must be 20 bytes");
_Static_assert(offsetof(OMX_EXT_HDR_CONTENT_LIGHT_LEVEL, nPortIndex) == 8u,
               "OMX_EXT_HDR_CONTENT_LIGHT_LEVEL nPortIndex @ +8");
_Static_assert(offsetof(OMX_EXT_HDR_CONTENT_LIGHT_LEVEL, payload) == 12u,
               "OMX_EXT_HDR_CONTENT_LIGHT_LEVEL payload @ +12");
#endif

typedef struct OMX_EXT_CHANNEL_ID {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_S32 channelId;
} OMX_EXT_CHANNEL_ID;

typedef struct OMX_PARAM_COMPONENTROLETYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U8  cRole[128];
} OMX_PARAM_COMPONENTROLETYPE;

typedef struct OMX_PORT_PARAM_TYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPorts;
    OMX_U32 nStartPortNumber;
} OMX_PORT_PARAM_TYPE;

typedef struct OMX_PARAM_U32TYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 nU32;
} OMX_PARAM_U32TYPE;

typedef struct OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    OMX_U32 dyn_hdrProfile;   /* 0=off, 81=Profile 8.1 (PQ), 84=Profile 8.4 (HLG) */
    OMX_U32 verifyCrc;     /* 1 = strict MPEG-2 CRC32 + 0x80 terminator check */
    OMX_U32 rpuLen;        /* Optional RPU payload bytes in rpuData (0..DIJUN_VPU_MAX_RPU_BYTES) */
    OMX_U32 reserved;
    uint8_t rpuData[DIJUN_VPU_MAX_RPU_BYTES];
} OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG;

typedef struct OMX_EXT_DIJUN_THERMAL_STATE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_U32 nPortIndex;
    struct dijun_vpu_thermal_state_resp state;
} OMX_EXT_DIJUN_THERMAL_STATE;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(OMX_BUFFERHEADERTYPE) == 112u, "OMX_BUFFERHEADERTYPE == 112B");
_Static_assert(offsetof(OMX_BUFFERHEADERTYPE, nFilledLen) == 0x14u, "nFilledLen @ +0x14");
_Static_assert(offsetof(OMX_BUFFERHEADERTYPE, nOffset)    == 0x18u, "nOffset @ +0x18");
_Static_assert(offsetof(OMX_BUFFERHEADERTYPE, pAppPrivate)== 0x20u, "pAppPrivate @ +0x20");
_Static_assert(offsetof(OMX_BUFFERHEADERTYPE, nTimeStamp) == 0x58u, "nTimeStamp @ +0x58");
_Static_assert(offsetof(OMX_BUFFERHEADERTYPE, nFlags)     == 0x60u, "nFlags @ +0x60");
_Static_assert(sizeof(OMX_VIDEO_PARAM_BITRATETYPE) == 20u, "BITRATETYPE == 20B");
_Static_assert(sizeof(OMX_EXT_VIDEO_PARAM_SQR) == 28u, "PARAM_SQR == 28B");
_Static_assert(offsetof(OMX_EXT_VIDEO_PARAM_SQR, sqrFactor) == 0x0cu, "sqrFactor @ +0x0c");
_Static_assert(offsetof(OMX_EXT_VIDEO_PARAM_SQR, maxBitrate) == 0x10u, "maxBitrate @ +0x10");
_Static_assert(offsetof(OMX_EXT_VIDEO_PARAM_SQR, targetBitrate) == 0x14u, "targetBitrate @ +0x14");
_Static_assert(offsetof(OMX_EXT_VIDEO_PARAM_SQR, useTargetBitrate) == 0x18u, "useTargetBitrate @ +0x18");
_Static_assert(sizeof(OMX_VIDEO_PARAM_AVCTYPE) == 108u, "AVCTYPE == 108B");
_Static_assert(sizeof(OMX_VIDEO_CONFIG_BITRATETYPE) == 16u, "CONFIG_BITRATE == 16B");
_Static_assert(sizeof(OMX_CONFIG_FRAMERATETYPE) == 16u, "CONFIG_FRAMERATE == 16B");
_Static_assert(sizeof(OMX_CONFIG_INTRAREFRESHVOPTYPE) == 16u, "INTRAREFRESHVOP == 16B");
_Static_assert(sizeof(OMX_EXT_VENDOR_BUFFER_CONFIG) == 20u, "VENDOR_BUFFER_CONFIG == 20B");
_Static_assert(sizeof(ohos_buffer_handle_full) == 56u, "ohos_buffer_handle_full == 56B");
_Static_assert(offsetof(ohos_buffer_handle_full, usage) == 0x18u, "usage @ +0x18");
_Static_assert(offsetof(ohos_buffer_handle_full, phyAddr) == 0x28u, "phyAddr @ +0x28");
_Static_assert(offsetof(ohos_buffer_handle_full, reserveFds) == 0x30u, "reserveFds @ +0x30");
_Static_assert(offsetof(ohos_buffer_handle_full, reserveInts) == 0x34u, "reserveInts @ +0x34");
_Static_assert(sizeof(OMX_EXT_DIJUN_THERMAL_STATE) == 52u, "OMX_EXT_DIJUN_THERMAL_STATE == 52B");
_Static_assert(offsetof(OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG, rpuData) == 28u, "SPATIAL_DAP_ENC_CONFIG rpuData @ +28");
#endif

typedef struct OMX_COMPONENTTYPE {
    OMX_U32 nSize;
    OMX_U32 nVersion;
    OMX_PTR pComponentPrivate;
    OMX_PTR pApplicationPrivate;
    OMX_U32 (*GetComponentVersion)(OMX_HANDLETYPE hComp, OMX_STRING pName, OMX_U32 *pCompVer, OMX_U32 *pSpecVer, OMX_U8 *pUUID);
    OMX_U32 (*SendCommand)(OMX_HANDLETYPE hComp, OMX_U32 Cmd, OMX_U32 nParam1, OMX_PTR pCmdData);
    OMX_U32 (*GetParameter)(OMX_HANDLETYPE hComp, OMX_U32 nParamIndex, OMX_PTR pCompParam);
    OMX_U32 (*SetParameter)(OMX_HANDLETYPE hComp, OMX_U32 nParamIndex, OMX_PTR pCompParam);
    OMX_U32 (*GetConfig)(OMX_HANDLETYPE hComp, OMX_U32 nIndex, OMX_PTR pCompConfig);
    OMX_U32 (*SetConfig)(OMX_HANDLETYPE hComp, OMX_U32 nIndex, OMX_PTR pCompConfig);
    OMX_U32 (*GetExtensionIndex)(OMX_HANDLETYPE hComp, OMX_STRING cParameterName, OMX_U32 *pIndexType);
    OMX_U32 (*GetState)(OMX_HANDLETYPE hComp, OMX_U32 *pState);
    OMX_U32 (*ComponentTunnelRequest)(OMX_HANDLETYPE hComp, OMX_U32 nPort, OMX_HANDLETYPE hTunneledComp, OMX_U32 nTunneledPort, OMX_PTR pTunnelSetup);
    OMX_U32 (*UseBuffer)(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufferHdr, OMX_U32 nPortIndex, OMX_PTR pAppPrivate, OMX_U32 nSizeBytes, OMX_U8 *pBuffer);
    OMX_U32 (*AllocateBuffer)(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBuffer, OMX_U32 nPortIndex, OMX_PTR pAppPrivate, OMX_U32 nSizeBytes);
    OMX_U32 (*FreeBuffer)(OMX_HANDLETYPE hComp, OMX_U32 nPortIndex, OMX_BUFFERHEADERTYPE *pBuffer);
    OMX_U32 (*EmptyThisBuffer)(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuffer);
    OMX_U32 (*FillThisBuffer)(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuffer);
    OMX_U32 (*SetCallbacks)(OMX_HANDLETYPE hComp, OMX_CALLBACKTYPE *pCallbacks, OMX_PTR pAppData);
    OMX_U32 (*ComponentDeInit)(OMX_HANDLETYPE hComp);
    OMX_U32 (*UseEGLImage)(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufferHdr, OMX_U32 nPortIndex, OMX_PTR pAppPrivate, void *eglImage);
    OMX_U32 (*ComponentRoleEnum)(OMX_HANDLETYPE hComp, OMX_U8 *cRole, OMX_U32 nIndex);
} OMX_COMPONENTTYPE;

#define DIJUN_HDF_ERR_NOT_SUPPORT   (-2)
#define DIJUN_HDF_ERR_INVALID_PARAM (-3)

struct CodecJpegHwi {
    int32_t (*JpegInit)(void);
    int32_t (*JpegDeInit)(void);
    int32_t (*AllocateInBuffer)(void **buffer, uint32_t size);
    int32_t (*FreeInBuffer)(void *buffer);
    int32_t (*DoDecode)(void *inBuffer, void *outBuffer, const void *decInfo);
    int32_t (*NotifyPowerOn)(void);
};

struct dijun_vpu_client {
    int      sock_fd;
    char     sock_path[128];
    uint32_t next_req_id;
};

void dijun_vpu_set_socket_override(const char *path);
void dijun_vpu_set_mode_file_override(const char *path);
int  dijun_vpu_hw_decode_enabled(void);
int  dijun_vpu_hw_encode_enabled(void);
int  dijun_vpu_client_connect(struct dijun_vpu_client *cli, const char *path);
void dijun_vpu_client_close(struct dijun_vpu_client *cli);

/* Wire v1 Client RPCs (100% preserved) */
int  dijun_vpu_client_probe(struct dijun_vpu_client *cli, struct dijun_vpu_probe_resp *out);
int  dijun_vpu_client_alloc_dmabuf(struct dijun_vpu_client *cli, uint32_t size, int *out_fd);
int  dijun_vpu_client_alloc_dmabuf_ex(struct dijun_vpu_client *cli, uint32_t size,
                                      int *out_fd, uint32_t *out_heap_used);
int  dijun_vpu_client_create_session(struct dijun_vpu_client *cli,
                                     const struct dijun_vpu_create_req *req,
                                     struct dijun_vpu_create_resp *resp);
int  dijun_vpu_client_process_frame(struct dijun_vpu_client *cli,
                                    const struct dijun_vpu_process_req *req,
                                    int in_fd, int out_fd,
                                    struct dijun_vpu_process_resp *resp);
int  dijun_vpu_client_flush_session(struct dijun_vpu_client *cli, uint32_t session_id, uint32_t port_mask);
int  dijun_vpu_client_drain_eos(struct dijun_vpu_client *cli,
                                const struct dijun_vpu_process_req *req,
                                int out_fd,
                                struct dijun_vpu_process_resp *resp);
int  dijun_vpu_client_destroy_session(struct dijun_vpu_client *cli, uint32_t session_id);
int  dijun_vpu_probe_host(struct dijun_vpu_probe_resp *out);

/* Wire v2 Client RPCs (Zero-Copy External Pool, Dynamic Caps, & SpatialDap Vision RPU) */
int  dijun_vpu_client_query_caps(struct dijun_vpu_client *cli,
                                 struct dijun_vpu_probe_resp_v2 *out);
int  dijun_vpu_client_create_session_v2(struct dijun_vpu_client *cli,
                                        const struct dijun_vpu_create_req_v2 *req,
                                        struct dijun_vpu_create_resp_v2 *resp);
int  dijun_vpu_client_reg_out_buf(struct dijun_vpu_client *cli,
                                  const struct dijun_vpu_reg_buf_req *req,
                                  int dmabuf_fd,
                                  struct dijun_vpu_reg_buf_resp *resp);
int  dijun_vpu_client_return_out_buf(struct dijun_vpu_client *cli,
                                     uint32_t session_id, uint32_t pool_gen, uint32_t buf_id);
int  dijun_vpu_client_unreg_out_pool(struct dijun_vpu_client *cli,
                                     uint32_t session_id, uint32_t pool_gen,
                                     struct dijun_vpu_unreg_pool_resp *resp);
int  dijun_vpu_client_process_frame_v2(struct dijun_vpu_client *cli,
                                       const struct dijun_vpu_process_req_v2 *req,
                                       int in_fd, int out_fd,
                                       struct dijun_vpu_process_resp_v2 *resp,
                                       uint8_t *out_rpu, uint32_t rpu_cap);
int  dijun_vpu_client_drain_eos_v2(struct dijun_vpu_client *cli,
                                   const struct dijun_vpu_process_req_v2 *req,
                                   int out_fd,
                                   struct dijun_vpu_process_resp_v2 *resp,
                                   uint8_t *out_rpu, uint32_t rpu_cap);
int  dijun_vpu_client_set_dyn_hdr_rpu(struct dijun_vpu_client *cli,
                                   uint32_t session_id, uint8_t profile,
                                   int verify_crc,
                                   const uint8_t *rpu_buf, uint32_t rpu_len,
                                   struct dijun_vpu_set_dyn_hdr_rpu_resp *resp);
int  dijun_vpu_client_query_thermal(struct dijun_vpu_client *cli,
                                    uint32_t session_id,
                                    struct dijun_vpu_thermal_state_resp *out);

/* CB1 SpatialDap Vision Profile 7 Full FEL / Profile 5 / Profile 8.1 Side-Channel Helpers */
uint32_t dijun_vpu_omx_pop_rpu(OMX_HANDLETYPE hComp, int64_t *out_pts,
                               uint8_t *out_rpu, uint32_t rpu_cap);
int  dijun_vpu_unpack_p010_msb_to_u16(const uint16_t *p010_y, const uint16_t *p010_uv,
                                      uint32_t width, uint32_t height, uint32_t stride_bytes,
                                      uint16_t *out_y, uint16_t *out_cb, uint16_t *out_cr);

OMX_U32 OMX_Init(void);
OMX_U32 OMX_Deinit(void);
OMX_U32 OMX_ComponentNameEnum(OMX_STRING cComponentName, OMX_U32 nNameLength, OMX_U32 nIndex);
OMX_U32 OMX_GetHandle(OMX_HANDLETYPE *pHandle, OMX_STRING cComponentName,
                      OMX_PTR pAppData, OMX_CALLBACKTYPE *pCallBacks);
OMX_U32 OMX_FreeHandle(OMX_HANDLETYPE hComponent);
OMX_U32 OMX_GetComponentsOfRole(OMX_STRING role, OMX_U32 *pNumComps, OMX_U8 **compNames);
OMX_U32 OMX_GetRolesOfComponent(OMX_STRING compName, OMX_U32 *pNumRoles, OMX_U8 **roles);
OMX_U32 OMX_SetupTunnel(OMX_HANDLETYPE hOutput, OMX_U32 nPortOutput,
                        OMX_HANDLETYPE hInput, OMX_U32 nPortInput);
OMX_U32 OMX_GetContentPipe(OMX_HANDLETYPE *hPipe, OMX_STRING szURI);
struct CodecJpegHwi *GetCodecJpegHwi(void);

/* P3-1B Reversible OSS VPU Still-Image & Sanitized Telemetry VDI Exports */
int  dijun_vpu_vdi_get_engine_status(char *out_buf, size_t out_cap);
int  dijun_vpu_vdi_still_jpeg_decode(const uint8_t *jpeg_data, size_t jpeg_len,
                                     const struct dijun_vpu_oss_jpeg_dec_req *req,
                                     uint8_t **out_pix, size_t *out_pix_len,
                                     struct dijun_vpu_oss_jpeg_dec_meta *out_meta);
int  dijun_vpu_vdi_still_jpeg_encode(const uint8_t *raw_in, size_t raw_in_len,
                                     const struct dijun_vpu_oss_jpeg_enc_req *req,
                                     uint8_t **out_jpeg, size_t *out_jpeg_len,
                                     struct dijun_vpu_oss_jpeg_enc_meta *out_meta);
int  dijun_vpu_vdi_still_heif_decode(const uint8_t *heif_data, size_t heif_len,
                                     const struct dijun_vpu_oss_heif_dec_req *req,
                                     uint8_t **out_pix, size_t *out_pix_len,
                                     struct dijun_vpu_oss_heif_dec_meta *out_meta);
int  dijun_vpu_vdi_still_heif_encode(const uint8_t *raw_in, size_t raw_in_len,
                                     const struct dijun_vpu_oss_heif_enc_req *req,
                                     uint8_t **out_heif, size_t *out_heif_len,
                                     struct dijun_vpu_oss_heif_enc_meta *out_meta);
void dijun_vpu_vdi_still_free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_CODEC_VDI_H */
