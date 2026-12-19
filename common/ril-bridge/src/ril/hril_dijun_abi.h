/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HRIL_DIJUN_ABI_H
#define HRIL_DIJUN_ABI_H

/* ============================================================================
 * Exact Binary ABI Contract for HMOS 207.0.0.115 `riladapter_host`
 *
 * Verified instruction-by-instruction against donor binaries:
 *   - libhril_hdf.z.so (16,752 B, sha256 d8432966...)
 *   - libhril.z.so     (711,616 B, sha256 a865801a...)
 *   - libril_vendor.z.so (313,448 B, sha256 2c312986...)
 *
 * Key Huawei 207.0.0.115 ABI findings:
 *   1. HRilReport is 64 bytes (8 function pointers): slot 6 (+0x30) is
 *      OnEmcRescueReport, shifting OnTimerCallback to slot 7 (+0x38).
 *   2. HRilOps is 64 bytes (verified at libhril.z.so:0x6e9c4 memcpy_s 0x40):
 *      +0x00 version, +0x08 callOps, +0x10 simOps, +0x18 smsOps,
 *      +0x20 dataOps, +0x28 networkOps, +0x30 modemOps, +0x38 emcRescueOps.
 *   3. ReportInfo is 32 bytes (passed indirectly in x1 per AAPCS64).
 * ============================================================================ */

#include <stddef.h>
#include <stdint.h>
#include <sys/time.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__cplusplus)
#define DIJUN_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DIJUN_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

typedef enum {
    HRIL_SIM_SLOT_0 = 0,
    HRIL_SIM_SLOT_1 = 1,
    HRIL_MAX_SLOTS  = 2,
} HRilSimSlotId;

typedef enum {
    HRIL_RESPONSE     = 0,
    HRIL_NOTIFICATION = 1,
} HRilReportType;

typedef enum {
    HRIL_ERR_NULL_POINT         = -1,
    HRIL_ERR_SUCCESS            = 0,
    HRIL_ERR_GENERIC_FAILURE    = 1,
    HRIL_ERR_INVALID_PARAMETER  = 2,
    HRIL_ERR_MEMORY_FULL        = 3,
    HRIL_ERR_CMD_SEND_FAILURE   = 4,
    HRIL_ERR_CMD_NO_CARRIER     = 5,
    HRIL_ERR_INVALID_RESPONSE   = 6,
    HRIL_ERR_REPEAT_STATUS      = 7,
    HRIL_ERR_NETWORK_SEARCHING  = 8,
    HRIL_ERR_RADIO_NOT_AVAILABLE = 10,
} HRilErrNumber;

/* Unsolicited notification IDs verified in libhril.z.so AddNotification*ToMap */
enum HRilNotificationId {
    HNOTI_CALL_STATE_UPDATED             = 1001,
    HNOTI_CALL_USSD_REPORT               = 1002,
    HNOTI_CALL_RINGBACK_VOICE_REPORT     = 1003,
    HNOTI_CALL_SRVCC_STATUS_REPORT       = 1004,
    HNOTI_CALL_EMERGENCY_NUMBER_REPORT   = 1005,

    HNOTI_SMS_NEW_SMS                    = 1101,
    HNOTI_SMS_NEW_CDMA_SMS               = 1102,
    HNOTI_SMS_STATUS_REPORT              = 1103,
    HNOTI_SMS_NEW_SMS_STORED_ON_SIM      = 1104, /* verified libhril.z.so:0x9b22c (4B int32) */
    HNOTI_SMS_CB_REPORT                  = 1105, /* verified .115 libhril.z.so:0x89c40 -> CBConfigNotify */

    HNOTI_SIM_STATUS_CHANGED             = 1201,
    HNOTI_SIM_STK_SESSION_END_NOTIFY     = 1202,
    HNOTI_SIM_STK_PROACTIVE_NOTIFY       = 1203,
    HNOTI_SIM_RADIO_PROTOCOL_UPDATED     = 1208, /* OHOS .115 libhril.z.so IsNrSupported bit 12 */

    HNOTI_DATA_PDP_CONTEXT_LIST_UPDATED  = 1301,
    HNOTI_DATA_LINK_CAPABILITY_UPDATED   = 1302,

    HNOTI_NETWORK_CS_REG_STATUS_UPDATED  = 1401,
    HNOTI_NETWORK_SIGNAL_STRENGTH_UPDATED = 1402,
    HNOTI_NETWORK_TIME_UPDATED           = 1403,
    HNOTI_NETWORK_TIME_ZONE_UPDATED      = 1404,
    HNOTI_NETWORK_IMS_REG_STATUS_UPDATED = 1405,
    HNOTI_NETWORK_PS_REG_STATUS_UPDATED  = 1406, /* verified libhril.z.so:0x73c78 -> 0x79fa8 */
    HNOTI_NETWORK_PHY_CHNL_CFG_UPDATED   = 1407, /* verified libhril.z.so:0x73d60 -> 0x799f8 */
    HNOTI_NETWORK_CURRENT_CELL_UPDATED   = 1408, /* verified libhril.z.so:0x73e48 -> 0x797ac */
    HNOTI_NETWORK_RRC_CONN_STATE_UPDATED = 1409, /* verified libhril.z.so:0x73f30 -> 0x795f8 */

    HNOTI_MODEM_RADIO_STATE_UPDATED      = 1501,
    HNOTI_MODEM_IMS_REG_STATUS_UPDATED   = 1502,
    HNOTI_MODEM_VOICE_TECH_UPDATED       = 1503,

    /* OHOS .115 libhril_ext.z.so IMS notifications (4001..4027) */
    HNOTI_IMS_NETWORK_STATE_CHANGED      = 4001,
    HNOTI_IMS_SRV_STATUS_UPDATE          = 4002,
    HNOTI_IMS_GET_IMS_CALL_DATA_FAILED   = 4003,
    HNOTI_IMS_REG_ERR_REPORT             = 4003,
    HNOTI_IMS_REG_STATE_UPDATE           = 4004,
    HNOTI_IMS_CALL_STATE_CHANGED         = 4005,
    HNOTI_IMS_RINGBACK_TONE_IND          = 4006,
    HNOTI_IMS_CALL_RING_IND              = 4007,
    HNOTI_IMS_VOICE_BAND_IND             = 4008,
    HNOTI_IMS_HOLD_TONE_IND              = 4009,
    HNOTI_IMS_CALL_MODIFY_END_CAUSE_IND  = 4010,
    HNOTI_IMS_CALL_MODIFY_IND            = 4011,
    HNOTI_IMS_HANDOVER_IND               = 4012,
};

/* OHOS RilRequestIds for SMS (libhril.z.so) & IMS SMS (libhril_ext.z.so) */
enum HRilSmsRequestId {
    HREQ_SMS_SEND_GSM_SMS          = 101,
    HREQ_SMS_SEND_CDMA_SMS         = 102,
    HREQ_SMS_ADD_SIM_MESSAGE       = 103,
    HREQ_SMS_DEL_SIM_MESSAGE       = 104,
    HREQ_SMS_UPDATE_SIM_MESSAGE    = 105,
    HREQ_SMS_SEND_SMS_MORE_MODE    = 106,
    HREQ_SMS_SEND_SMS_ACK          = 107,
    HREQ_SMS_SET_SMSC_ADDR         = 108,
    HREQ_SMS_GET_SMSC_ADDR         = 109,
    HREQ_SMS_SET_CB_CONFIG         = 110,
    HREQ_SMS_GET_CB_CONFIG         = 111, /* verified .115 libhril.z.so:0x8fd7c (0x6f) */
    HREQ_SMS_GET_CDMA_CB_CONFIG    = 112, /* verified .115 libhril.z.so:0x9001c (0x70) */
    HREQ_SMS_SET_CDMA_CB_CONFIG    = 113,
    HREQ_IMS_SET_SMS_CONFIG        = 3018,
    HREQ_IMS_GET_SMS_CONFIG        = 3019,
    HREQ_IMS_SEND_SMS              = 3022,
    HREQ_IMS_SET_SERVICE_FOR_SMS   = 3054,
    HREQ_IMS_SET_LONG_MESSAGE      = 3055,
    HREQ_IMS_GET_DM_SMS            = 3065,
    HREQ_IMS_SET_DM_SMS            = 3066,
};

/* OHOS ImsServiceType enum verified in libtel_sms_mms.z.so:0x10e8cc (0=VOICE) & 0x10e944 (3=SMS) */
enum HRilImsServiceType {
    HRIL_IMS_TYPE_VOICE = 0,
    HRIL_IMS_TYPE_VIDEO = 1,
    HRIL_IMS_TYPE_UT    = 2,
    HRIL_IMS_TYPE_SMS   = 3,
};

/* OHOS .115 libtel_ims.z.so (0xf1fbc..0xf2cc4) RILImsCallType & SrvStatus values */
enum HRilImsCallType {
    HRIL_IMS_CALL_TYPE_VOICE = 0,
    HRIL_IMS_CALL_TYPE_VT_TX = 1,
    HRIL_IMS_CALL_TYPE_VT_RX = 2,
    HRIL_IMS_CALL_TYPE_VT    = 3,
    HRIL_IMS_CALL_TYPE_SMS   = 10,
    HRIL_IMS_CALL_TYPE_UT    = 11,
};

enum HRilImsSrvStatusVal {
    HRIL_IMS_SRV_INACTIVE = 0,
    HRIL_IMS_SRV_LIMITED  = 1,
    HRIL_IMS_SRV_FULL     = 2,
};

/* Radio technology values matching OHOS RilRadioTech */
enum HRilRadioTech {
    HRIL_TECH_UNKNOWN = 0,
    HRIL_TECH_GSM     = 1,
    HRIL_TECH_1XRTT   = 2,
    HRIL_TECH_WCDMA   = 3,
    HRIL_TECH_HSPA    = 4,
    HRIL_TECH_HSPAP   = 5,
    HRIL_TECH_TDSCDMA = 6,
    HRIL_TECH_EVDO    = 7,
    HRIL_TECH_EHRPD   = 8,
    HRIL_TECH_LTE     = 9,
    HRIL_TECH_LTE_CA  = 10,
    HRIL_TECH_IWLAN   = 11,
    HRIL_TECH_NR      = 12,
};

/* SIM state values matching .115 donor libril_vendor.z.so (0x31378..0x31a28)
 * and libtel_core_service.z.so SimStateHandle::ProcessIccCardState (0x1cd7f8..0x1ce084):
 *   -1=UNKNOWN/NOT_READY, 0=NOT_INSERTED, 1=READY (triggers 0x204 -> LoadSimFiles!),
 *    2=PIN, 3=PUK, 6=NETWORK_LOCK. (Never pass Android's 5!) */
enum HRilSimState {
    HRIL_SIM_UNKNOWN      = -1,
    HRIL_SIM_NOT_READY    = -1,
    HRIL_SIM_NOT_INSERTED = 0,
    HRIL_SIM_READY        = 1,
    HRIL_SIM_PIN          = 2,
    HRIL_SIM_PUK          = 3,
    HRIL_SIM_NETWORK_LOCK = 6,
};
DIJUN_STATIC_ASSERT(HRIL_SIM_NOT_INSERTED == 0, "HRIL_SIM_NOT_INSERTED must be 0");
DIJUN_STATIC_ASSERT(HRIL_SIM_READY == 1, "HRIL_SIM_READY must be 1 per .115 ProcessIccCardState");
DIJUN_STATIC_ASSERT(HRIL_SIM_PIN == 2, "HRIL_SIM_PIN must be 2");
DIJUN_STATIC_ASSERT(HRIL_SIM_PUK == 3, "HRIL_SIM_PUK must be 3");
DIJUN_STATIC_ASSERT(HRIL_SIM_NETWORK_LOCK == 6, "HRIL_SIM_NETWORK_LOCK must be 6");

/* 16-byte ReqDataInfo allocated by CreateHRilRequest in libhril.z.so */
typedef struct ReqDataInfo {
    int32_t serial;      /* +0x00 */
    int32_t request;     /* +0x04 */
    int32_t slotId;      /* +0x08 (HRilSimSlotId) */
    int32_t reserved;    /* +0x0c */
} ReqDataInfo;
DIJUN_STATIC_ASSERT(sizeof(ReqDataInfo) == 16, "ReqDataInfo must be 16 bytes");

/* 32-byte ReportInfo passed by value (AAPCS64 indirect pointer in x1) to On*Report */
typedef struct ReportInfo {
    ReqDataInfo *requestInfo; /* +0x00 (NULL for HRIL_NOTIFICATION) */
    int32_t notifyId;         /* +0x08 (HNOTI_* for HRIL_NOTIFICATION) */
    int32_t type;             /* +0x0c (HRilReportType: 0=RESP, 1=NOTI) */
    int32_t error;            /* +0x10 (HRilErrNumber) */
    int32_t ack;              /* +0x14 */
    uint64_t reserved_cb;     /* +0x18 */
} ReportInfo;
DIJUN_STATIC_ASSERT(sizeof(ReportInfo) == 32, "ReportInfo must be 32 bytes");

typedef void (*HRilCallbackFun)(uint8_t *param);

/* 64-byte HRilReport table at libhril_hdf.z.so:0x64b8 */
struct HRilReport {
    void (*OnCallReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnDataReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnModemReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnNetworkReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnSimReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnSmsReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnEmcRescueReport)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
    void (*OnTimerCallback)(HRilCallbackFun func, uint8_t *param, const struct timeval *tv);
};
DIJUN_STATIC_ASSERT(sizeof(struct HRilReport) == 64, "HRilReport must be 64 bytes");

/* 80-byte HRilReportExt table at libhril_hdf_ext.z.so:0x6db0..0x6df8
 * NOTE: OnImsReport takes `const struct ReportInfo *` pointer (verified libhril_ext.z.so:0x4b7e8),
 * NOT by-value `struct ReportInfo` like HRilReport::On*Report! */
struct HRilReportExt {
    void (*OnImsReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x00 */
    void (*OnDataServiceReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x08 */
    void (*OnChrReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x10 */
    void (*OnCardReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x18 */
    void (*OnDistributedReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x20 */
    void (*OnNetworkReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x28 */
    void (*OnRfReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x30 */
    void (*OnModemReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x38 */
    void (*OnSatelliteReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x40 */
    void (*OnD2daReport)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen); /* +0x48 */
};
DIJUN_STATIC_ASSERT(sizeof(struct HRilReportExt) == 80, "HRilReportExt must be 80 bytes");

/* ==================== Exact Request / Response Payloads ==================== */

/* GetSimStatus response: 24 bytes (verified at libhril.z.so:0x82bcc) */
typedef struct {
    int32_t index;       /* +0x00 */
    int32_t simType;     /* +0x04 (0=UNKNOWN, 1=SIM, 2=USIM) */
    int32_t simState;    /* +0x08 (HRilSimState: 0=NOT_INSERTED, 1=READY, 2=PIN, 3=PUK) */
    int32_t pad0;        /* +0x0c */
    char *iccid;         /* +0x10 (optional C-string ICCID/lock info) */
} HRilCardState;
DIJUN_STATIC_ASSERT(sizeof(HRilCardState) == 24, "HRilCardState must be 24 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilCardState, index) == 0x00, "HRilCardState.index must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilCardState, simType) == 0x04, "HRilCardState.simType must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilCardState, simState) == 0x08, "HRilCardState.simState must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCardState, iccid) == 0x10, "HRilCardState.iccid must be +0x10");

/* GetSimIO request: 48 bytes
 * Verified at .115 libhril.z.so HRilSim::GetSimIO (0x83e00..0x83f58) and
 * donor libril_vendor.z.so ReqGetSimIO (0x31ce4..0x31d80) */
typedef struct {
    int32_t command;     /* +0x00 (176=READ_BINARY, 178=READ_RECORD, 192=GET_RESPONSE, ...) */
    int32_t fileid;      /* +0x04 (0x2fe2=EF_ICCID, 0x6fad=EF_AD, 0x6f38=EF_UST, ...) */
    int32_t p1;          /* +0x08 */
    int32_t p2;          /* +0x0c */
    int32_t p3;          /* +0x10 */
    int32_t pad0;        /* +0x14 */
    char *data;          /* +0x18 (hex payload, may be NULL or "") */
    char *path;          /* +0x20 (DF path e.g. "3F00" or "3F007FFF") */
    char *pin2;          /* +0x28 (optional PIN2) */
} HRilSimIO;
DIJUN_STATIC_ASSERT(sizeof(HRilSimIO) == 48, "HRilSimIO must be 48 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, command) == 0x00, "HRilSimIO.command must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, fileid) == 0x04, "HRilSimIO.fileid must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, p1) == 0x08, "HRilSimIO.p1 must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, p2) == 0x0c, "HRilSimIO.p2 must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, p3) == 0x10, "HRilSimIO.p3 must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, data) == 0x18, "HRilSimIO.data must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, path) == 0x20, "HRilSimIO.path must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIO, pin2) == 0x28, "HRilSimIO.pin2 must be +0x28");

/* GetSimIO response: 16 bytes
 * Verified at .115 libhril.z.so HRilSim::ProcessIccIoResponse (0x80a84: cmp x3,#0x10) */
typedef struct {
    int32_t sw1;         /* +0x00 */
    int32_t sw2;         /* +0x04 */
    char *response;      /* +0x08 (hex C-string) */
} HRilSimIOResponse;
DIJUN_STATIC_ASSERT(sizeof(HRilSimIOResponse) == 16, "HRilSimIOResponse must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIOResponse, sw1) == 0x00, "HRilSimIOResponse.sw1 must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIOResponse, sw2) == 0x04, "HRilSimIOResponse.sw2 must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilSimIOResponse, response) == 0x08, "HRilSimIOResponse.response must be +0x08");

/* SimOpenLogicalChannel response: 24 bytes
 * Verified at .115 libhril.z.so::HRilSim::SimOpenLogicalChannelResponse (0x815f8..0x81680) */
typedef struct {
    int32_t sw1;         /* +0x00 */
    int32_t sw2;         /* +0x04 */
    int32_t channelId;   /* +0x08 */
    int32_t pad0;        /* +0x0c */
    char *response;      /* +0x10 (hex selectResponse C-string) */
} HRilOpenLogicalChannelResponse;
DIJUN_STATIC_ASSERT(sizeof(HRilOpenLogicalChannelResponse) == 24, "HRilOpenLogicalChannelResponse must be 24 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilOpenLogicalChannelResponse, sw1) == 0x00, "HRilOpenLogicalChannelResponse.sw1 must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilOpenLogicalChannelResponse, sw2) == 0x04, "HRilOpenLogicalChannelResponse.sw2 must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilOpenLogicalChannelResponse, channelId) == 0x08, "HRilOpenLogicalChannelResponse.channelId must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilOpenLogicalChannelResponse, response) == 0x10, "HRilOpenLogicalChannelResponse.response must be +0x10");

/* SimTransmitApduLogicalChannel request: 32 bytes
 * Verified at .115 libhril.z.so::HRilSim::SimTransmitApduLogicalChannel (0x868c4..0x86920, len=0x20) */
typedef struct {
    int32_t channelId;   /* +0x00 */
    int32_t type;        /* +0x04 (CLA) */
    int32_t instruction; /* +0x08 (INS) */
    int32_t p1;          /* +0x0c */
    int32_t p2;          /* +0x10 */
    int32_t p3;          /* +0x14 */
    char *data;          /* +0x18 (hex C-string, may be NULL) */
} HRilApduSimIO;
DIJUN_STATIC_ASSERT(sizeof(HRilApduSimIO) == 32, "HRilApduSimIO must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, channelId) == 0x00, "HRilApduSimIO.channelId must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, type) == 0x04, "HRilApduSimIO.type must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, instruction) == 0x08, "HRilApduSimIO.instruction must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, p1) == 0x0c, "HRilApduSimIO.p1 must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, p2) == 0x10, "HRilApduSimIO.p2 must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, p3) == 0x14, "HRilApduSimIO.p3 must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilApduSimIO, data) == 0x18, "HRilApduSimIO.data must be +0x18");

/* GetSimLockStatus request: 32 bytes
 * Verified at .115 libhril.z.so HRilSim::GetSimLockStatus (0x84608..0x84678) and
 * donor libril_vendor.z.so ReqGetSimLockStatus (0x33ad0..0x33ae8) */
typedef struct {
    char *fac;           /* +0x00 (e.g. "SC", "FD") */
    int32_t mode;        /* +0x08 (2=query) */
    int32_t status;      /* +0x0c (classx / status) */
    char *passwd;        /* +0x10 (optional password) */
    int32_t serial;      /* +0x18 */
    int32_t pad0;        /* +0x1c */
} HRilSimLockInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilSimLockInfo) == 32, "HRilSimLockInfo must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilSimLockInfo, fac) == 0x00, "HRilSimLockInfo.fac must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSimLockInfo, mode) == 0x08, "HRilSimLockInfo.mode must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSimLockInfo, status) == 0x0c, "HRilSimLockInfo.status must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilSimLockInfo, passwd) == 0x10, "HRilSimLockInfo.passwd must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilSimLockInfo, serial) == 0x18, "HRilSimLockInfo.serial must be +0x18");

/* GetRadioProtocol response: 20 bytes
 * Verified at .115 libhril.z.so HRilSim::GetRadioProtocolResponse (0x825bc: cmp x4,#0x14)
 * and donor libril_vendor.z.so ReqGetRadioProtocol (0x39004..0x39058) */
typedef struct {
    int32_t sessionId;   /* +0x00 */
    int32_t phase;       /* +0x04 (0=INITIAL) */
    int32_t technology;  /* +0x08 (bitmask, donor default 0x063a / 0x163a with NR) */
    int32_t modemId;     /* +0x0c (slotId) */
    int32_t status;      /* +0x10 (0=NONE) */
} HRilRadioProtocol;
DIJUN_STATIC_ASSERT(sizeof(HRilRadioProtocol) == 20, "HRilRadioProtocol must be 20 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilRadioProtocol, sessionId) == 0x00, "HRilRadioProtocol.sessionId must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilRadioProtocol, phase) == 0x04, "HRilRadioProtocol.phase must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilRadioProtocol, technology) == 0x08, "HRilRadioProtocol.technology must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilRadioProtocol, modemId) == 0x0c, "HRilRadioProtocol.modemId must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilRadioProtocol, status) == 0x10, "HRilRadioProtocol.status must be +0x10");

/* Dial request: 16 bytes (verified at libril_vendor.z.so:0x142d0..0x14300) */
typedef struct {
    char *address;       /* +0x00 */
    int32_t clir;        /* +0x08 */
    int32_t pad0;        /* +0x0c */
} HRilDial;
DIJUN_STATIC_ASSERT(sizeof(HRilDial) == 16, "HRilDial must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilDial, address) == 0x00, "HRilDial.address must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilDial, clir) == 0x08, "HRilDial.clir must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilDial, pad0) == 0x0c, "HRilDial.pad0 must be +0x0c");

/* GetCallList response item: 72 bytes (verified modulo 0x48 in libhril.z.so BuildICallList) */
typedef struct {
    int32_t index;       /* +0x00 (1-based call ID) */
    int32_t dir;         /* +0x04 (0=MO, 1=MT) */
    int32_t state;       /* +0x08 (0=ACTIVE, 1=HOLDING, 2=DIALING, 3=ALERTING, 4=INCOMING, 5=WAITING, 6=DISCONNECTED) */
    int32_t mode;        /* +0x0c (0=VOICE, 1=DATA) */
    int32_t mpty;        /* +0x10 */
    int32_t voiceDomain; /* +0x14 (0=CS, 1=IMS/VoLTE/VoNR) */
    int32_t callType;    /* +0x18 (0=VOICE_NORMAL) */
    int32_t pad0;        /* +0x1c */
    char *number;        /* +0x20 */
    int32_t type;        /* +0x28 (TOA: 129 or 145) */
    int32_t pad1;        /* +0x2c */
    char *alpha;         /* +0x30 */
    char *achievability; /* +0x38 */
    int32_t crsType;     /* +0x40 */
    int32_t imsCallMode; /* +0x44 */
} HRilCallInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilCallInfo) == 72, "HRilCallInfo must be 72 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, index) == 0x00, "HRilCallInfo.index must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, dir) == 0x04, "HRilCallInfo.dir must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, state) == 0x08, "HRilCallInfo.state must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, mode) == 0x0c, "HRilCallInfo.mode must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, mpty) == 0x10, "HRilCallInfo.mpty must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, voiceDomain) == 0x14, "HRilCallInfo.voiceDomain must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, callType) == 0x18, "HRilCallInfo.callType must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, number) == 0x20, "HRilCallInfo.number must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, type) == 0x28, "HRilCallInfo.type must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, alpha) == 0x30, "HRilCallInfo.alpha must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, achievability) == 0x38, "HRilCallInfo.achievability must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, crsType) == 0x40, "HRilCallInfo.crsType must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilCallInfo, imsCallMode) == 0x44, "HRilCallInfo.imsCallMode must be +0x44");

/* GetCsRegStatus / GetPsRegStatus response: 40 bytes
 * Verified instruction-by-instruction at .115 libhril.z.so:
 *   GetPsRegStatusResponse (0x78a70..0x78a84), GetCsRegStatusResponse (0x78d5c..0x78d90),
 *   NetworkPsRegStatusUpdated (0x79fd8..0x79fec), NetworkCsRegStatusUpdated (0x7ab80..0x7abb4):
 *     +0x00 regType (1=CS, 2=PS; donor libril_vendor ProcessRegStatus 0x26940/0x26b18)
 *     +0x04 flag (0)
 *     +0x08 notifyType (ldp w8, w9, [x3, #0x8])
 *     +0x0c regStatus  (1=REG_HOME, 5=REG_ROAMING)
 *     +0x10 lacCode    (ldr d0, [x3, #0x10] low 32b)
 *     +0x14 cellId     (ldr d0, [x3, #0x10] high 32b)
 *     +0x18 radioTechnology  (ldp w12, w11, [x3, #0x18])
 *     +0x1c isDcNrRestricted
 *     +0x20 isNrAvailable    (ldp w13, w10, [x3, #0x20])
 *     +0x24 isEnDcAvailable
 */
typedef struct {
    int32_t regType;          /* +0x00 (1=CS, 2=PS) */
    int32_t flag;             /* +0x04 (0) */
    int32_t notifyType;       /* +0x08 (2=REG_NOTIFY_STAT_LAC_CELLID) */
    int32_t regStatus;        /* +0x0c (1=REG_HOME, 5=REG_ROAMING) */
    uint32_t lacCode;         /* +0x10 (4B LAC/TAC) */
    uint32_t cellId;          /* +0x14 (4B CID/NCI low 32b) */
    int32_t radioTechnology;  /* +0x18 (12 = HRIL_TECH_NR) */
    int32_t isDcNrRestricted; /* +0x1c */
    int32_t isNrAvailable;    /* +0x20 */
    int32_t isEnDcAvailable;  /* +0x24 */
} HRilRegStatusInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilRegStatusInfo) == 40, "HRilRegStatusInfo must be 40 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, regType) == 0x00, "HRilRegStatusInfo.regType must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, flag) == 0x04, "HRilRegStatusInfo.flag must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, notifyType) == 0x08, "HRilRegStatusInfo.notifyType must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, regStatus) == 0x0c, "HRilRegStatusInfo.regStatus must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, lacCode) == 0x10, "HRilRegStatusInfo.lacCode must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, cellId) == 0x14, "HRilRegStatusInfo.cellId must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, radioTechnology) == 0x18, "HRilRegStatusInfo.radioTechnology must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, isDcNrRestricted) == 0x1c, "HRilRegStatusInfo.isDcNrRestricted must be +0x1c");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, isNrAvailable) == 0x20, "HRilRegStatusInfo.isNrAvailable must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, isEnDcAvailable) == 0x24, "HRilRegStatusInfo.isEnDcAvailable must be +0x24");

/* GetSignalStrength response: 64 bytes (verified at libhril.z.so:0x7901c cmp x4,#0x40,
 * HRilNetwork::ExchangeRilRssiToHdf 0x7be9c..0x7bf18 & libtel_core_service 0x21ddf:
 * lte layout is rxlev(+0x20), rsrq(+0x24), rsrp(+0x28), snr(+0x2c)) */
typedef struct {
    struct { int32_t rxlev; int32_t ber; } gw;                             /* +0x00..0x07 */
    struct { int32_t absoluteRssi; int32_t ecno; } cdma;                   /* +0x08..0x0f */
    struct { int32_t rxlev; int32_t ecio; int32_t rscp; int32_t ber; } wcdma; /* +0x10..0x1f */
    struct { int32_t rxlev; int32_t rsrq; int32_t rsrp; int32_t snr; } lte;   /* +0x20..0x2f */
    struct { int32_t rscp; } tdScdma;                                      /* +0x30..0x33 */
    struct { int32_t rsrp; int32_t rsrq; int32_t sinr; } nr;               /* +0x34..0x3f */
} HRilRssi;
DIJUN_STATIC_ASSERT(sizeof(HRilRssi) == 64, "HRilRssi must be 64 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, lte.rxlev) == 0x20, "HRilRssi.lte.rxlev must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, lte.rsrq) == 0x24, "HRilRssi.lte.rsrq must be +0x24");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, lte.rsrp) == 0x28, "HRilRssi.lte.rsrp must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, lte.snr) == 0x2c, "HRilRssi.lte.snr must be +0x2c");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, nr.rsrp) == 0x34, "HRilRssi.nr.rsrp must be +0x34");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, nr.rsrq) == 0x38, "HRilRssi.nr.rsrq must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilRssi, nr.sinr) == 0x3c, "HRilRssi.nr.sinr must be +0x3c");

/* GetNrSsbId response: 56 bytes (verified .115 libhril.z.so:
 *   HRilNetwork::HRilNetwork(0x73810) loads (8,4) from 0x2ccc8 into [this+0x78]=8, [this+0x7c]=4, [this+0x80]=4;
 *   GetNrSsbIdResponse(0x776d4) checks response != NULL && responseLen == 0x38 (56);
 *   BuildNrCellSsbIdsInfo(0x77940..0x77b48) unconditionally reads sCellSsbList (+0x20)
 *   for 8 HRilSsbId elements (ldp w20,w19,[x9]), and if nbCellCount(+0x28) >= 1 reads
 *   nbCellSsbList (+0x30) with stride 24B (0x18). */
typedef struct {
    int32_t ssbId;           /* +0x00 */
    int32_t rsrp;            /* +0x04 */
} HRilSsbId;
DIJUN_STATIC_ASSERT(sizeof(HRilSsbId) == 8, "HRilSsbId must be 8 bytes");

typedef struct {
    int32_t pci;                   /* +0x00 */
    int32_t arfcn;                 /* +0x04 */
    int32_t rsrp;                  /* +0x08 */
    int32_t sinr;                  /* +0x0c */
    const HRilSsbId *sCellSsbList; /* +0x10 (4 items when active) */
} HRilNeighboringCellSsbInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilNeighboringCellSsbInfo) == 24, "HRilNeighboringCellSsbInfo must be 24 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilNeighboringCellSsbInfo, sCellSsbList) == 0x10, "HRilNeighboringCellSsbInfo.sCellSsbList must be +0x10");

typedef struct {
    int32_t arfcn;                                  /* +0x00 */
    int32_t pad0;                                   /* +0x04 */
    int64_t cid;                                    /* +0x08 */
    int32_t pci;                                    /* +0x10 */
    int32_t rsrp;                                   /* +0x14 */
    int32_t sinr;                                   /* +0x18 */
    int32_t timeAdvance;                            /* +0x1c */
    const HRilSsbId *sCellSsbList;                  /* +0x20 (MUST point to >=8 valid items!) */
    int32_t nbCellCount;                            /* +0x28 (0..4) */
    int32_t pad1;                                   /* +0x2c */
    const HRilNeighboringCellSsbInfo *nbCellSsbList;/* +0x30 (valid array when nbCellCount >= 1) */
} HRilNrSsbIdInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilNrSsbIdInfo) == 56, "HRilNrSsbIdInfo must be 56 bytes (0x38)");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, arfcn) == 0x00, "HRilNrSsbIdInfo.arfcn must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, cid) == 0x08, "HRilNrSsbIdInfo.cid must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, pci) == 0x10, "HRilNrSsbIdInfo.pci must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, rsrp) == 0x14, "HRilNrSsbIdInfo.rsrp must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, sinr) == 0x18, "HRilNrSsbIdInfo.sinr must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, timeAdvance) == 0x1c, "HRilNrSsbIdInfo.timeAdvance must be +0x1c");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, sCellSsbList) == 0x20, "HRilNrSsbIdInfo.sCellSsbList must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, nbCellCount) == 0x28, "HRilNrSsbIdInfo.nbCellCount must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilNrSsbIdInfo, nbCellSsbList) == 0x30, "HRilNrSsbIdInfo.nbCellSsbList must be +0x30");

/* ActivatePdpContext / DeactivatePdpContext input: 64 bytes (verified at libhril.z.so:0x53cc8) */
typedef struct {
    int32_t cid;           /* +0x00 */
    int32_t pad0;          /* +0x04 */
    int32_t rat;           /* +0x08 */
    int32_t roamingEnable; /* +0x0c */
    int32_t verType;       /* +0x10 */
    int32_t pad1;          /* +0x14 */
    char *userName;        /* +0x18 */
    char *password;        /* +0x20 */
    char *apn;             /* +0x28 */
    char *type;            /* +0x30 ("IP", "IPV6", "IPV4V6") */
    char *roamingType;     /* +0x38 */
} HRilDataInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilDataInfo) == 64, "HRilDataInfo must be 64 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, cid) == 0x00, "HRilDataInfo.cid must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, rat) == 0x08, "HRilDataInfo.rat must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, roamingEnable) == 0x0c, "HRilDataInfo.roamingEnable must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, verType) == 0x10, "HRilDataInfo.verType must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, userName) == 0x18, "HRilDataInfo.userName must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, password) == 0x20, "HRilDataInfo.password must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, apn) == 0x28, "HRilDataInfo.apn must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, type) == 0x30, "HRilDataInfo.type must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfo, roamingType) == 0x38, "HRilDataInfo.roamingType must be +0x38");

/* ActivatePdpContextWithApnTypes V1_3 input: 72 bytes
 * Verified at libhril.z.so:0x53ffc..0x540e4 (blr [x23, #0x60] passes 2 args: ReqDataInfo*, HRilDataInfoWithApnTypes*) */
typedef struct {
    HRilDataInfo base;                /* +0x00..+0x3f (64B) */
    int32_t supportedApnTypesBitmap;  /* +0x40 */
    int32_t pad2;                     /* +0x44 */
} HRilDataInfoWithApnTypes;
DIJUN_STATIC_ASSERT(sizeof(HRilDataInfoWithApnTypes) == 72, "HRilDataInfoWithApnTypes must be 72 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypes, base) == 0x00, "HRilDataInfoWithApnTypes.base must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypes, supportedApnTypesBitmap) == 0x40, "HRilDataInfoWithApnTypes.supportedApnTypesBitmap must be +0x40");

/* ActivatePdpContextWithApnTypesforSlice V1_4 input: 88 bytes */
typedef struct {
    HRilDataInfo base;                /* +0x00..+0x3f (64B) */
    int32_t supportedApnTypesBitmap;  /* +0x40 */
    int32_t pad2;                     /* +0x44 */
    const char *sscMode;              /* +0x48 */
    const char *snssai;               /* +0x50 */
} HRilDataInfoWithApnTypesForSlice;
DIJUN_STATIC_ASSERT(sizeof(HRilDataInfoWithApnTypesForSlice) == 88, "HRilDataInfoWithApnTypesForSlice must be 88 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypesForSlice, base) == 0x00, "HRilDataInfoWithApnTypesForSlice.base must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypesForSlice, supportedApnTypesBitmap) == 0x40, "HRilDataInfoWithApnTypesForSlice.supportedApnTypesBitmap must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypesForSlice, sscMode) == 0x48, "HRilDataInfoWithApnTypesForSlice.sscMode must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilDataInfoWithApnTypesForSlice, snssai) == 0x50, "HRilDataInfoWithApnTypesForSlice.snssai must be +0x50");

/* ActivatePdpContext / GetPdpContextList response item: 96 bytes (verified at libhril.z.so:0x5b6a0 0x60) */
typedef struct {
    int32_t reason;          /* +0x00 (0 = NONE/OK) */
    int32_t retryTime;       /* +0x04 (-1) */
    int32_t cid;             /* +0x08 */
    int32_t active;          /* +0x0c (2 = ACTIVE_PHYSICAL_LINK_UP, 0 = INACTIVE) */
    char *type;              /* +0x10 ("IPV4V6") */
    char *netPortName;       /* +0x18 ("ccmni0" / "ccmni1") */
    char *address;           /* +0x20 ("192.0.2.17/24 2001:db8::17/64") */
    char *dns;               /* +0x28 ("198.51.100.53 2001:db8::a") */
    char *dnsSec;            /* +0x30 ("198.51.100.54 2001:db8::b") */
    char *gateway;           /* +0x38 ("192.0.2.1 fe80::1") */
    int32_t maxTransferUnit; /* +0x40 (1500) */
    int32_t pad0;            /* +0x44 */
    char *pCscfPrimAddr;     /* +0x48 */
    char *pCscfSecAddr;      /* +0x50 */
    int32_t pduSessionId;    /* +0x58 */
    int32_t pad1;            /* +0x5c */
} HRilDataCallResponse;
DIJUN_STATIC_ASSERT(sizeof(HRilDataCallResponse) == 96, "HRilDataCallResponse must be 96 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, reason) == 0x00, "HRilDataCallResponse.reason must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, retryTime) == 0x04, "HRilDataCallResponse.retryTime must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, cid) == 0x08, "HRilDataCallResponse.cid must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, active) == 0x0c, "HRilDataCallResponse.active must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, type) == 0x10, "HRilDataCallResponse.type must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, netPortName) == 0x18, "HRilDataCallResponse.netPortName must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, address) == 0x20, "HRilDataCallResponse.address must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, dns) == 0x28, "HRilDataCallResponse.dns must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, dnsSec) == 0x30, "HRilDataCallResponse.dnsSec must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, gateway) == 0x38, "HRilDataCallResponse.gateway must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, maxTransferUnit) == 0x40, "HRilDataCallResponse.maxTransferUnit must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, pCscfPrimAddr) == 0x48, "HRilDataCallResponse.pCscfPrimAddr must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, pCscfSecAddr) == 0x50, "HRilDataCallResponse.pCscfSecAddr must be +0x50");
DIJUN_STATIC_ASSERT(offsetof(HRilDataCallResponse, pduSessionId) == 0x58, "HRilDataCallResponse.pduSessionId must be +0x58");

/* SendGsmSms / SendCdmaSms / NewSmsNotify / NewCdmaSmsNotify / SendImsSms response: 24 bytes
 * Verified at libhril.z.so:0x8b934, 0x8b264, 0x8af90 and libhril_ext.z.so:0x3f524 (cmp #0x18) */
typedef struct {
    int32_t msgRef;          /* +0x00 */
    int32_t pad0;            /* +0x04 */
    char *pdu;               /* +0x08 */
    int32_t errCode;         /* +0x10 */
    int32_t pad1;            /* +0x14 */
} HRilSmsResponse;
DIJUN_STATIC_ASSERT(sizeof(HRilSmsResponse) == 24, "HRilSmsResponse must be 24 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsResponse, msgRef) == 0x00, "HRilSmsResponse.msgRef must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsResponse, pdu) == 0x08, "HRilSmsResponse.pdu must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsResponse, errCode) == 0x10, "HRilSmsResponse.errCode must be +0x10");

/* SendImsSms input: 24 bytes
 * Verified in the reference baseline .115 libhril_ext.z.so::HRilIms::SendImsSms(HdfSBuf*)
 * (0x34d68..0x350e0, 0x34f14..0x34fa8):
 *   +0x00 int32_t tech (1=3GPP, 2=3GPP2)
 *   +0x04 uint8_t retry (+ 3B pad0)
 *   +0x08 int32_t msgRef (+ 4B pad1)
 *   +0x10 char **gsmMessage (malloc(16) -> { smscPdu, pdu }, freed on return at 0x34fa8) */
typedef struct {
    int32_t tech;            /* +0x00 (1 = 3GPP GSM, 2 = 3GPP2 CDMA) */
    uint8_t retry;           /* +0x04 */
    uint8_t pad0[3];         /* +0x05..+0x07 */
    int32_t msgRef;          /* +0x08 */
    int32_t pad1;            /* +0x0c */
    union {
        char **gsmMessage;   /* +0x10 ({ smscPdu, pdu }) */
        void *cdmaMessage;   /* +0x10 */
    } message;
} HRilImsSmsMessage;
DIJUN_STATIC_ASSERT(sizeof(HRilImsSmsMessage) == 24, "HRilImsSmsMessage must be 24 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSmsMessage, tech) == 0x00, "HRilImsSmsMessage.tech must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSmsMessage, retry) == 0x04, "HRilImsSmsMessage.retry must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSmsMessage, msgRef) == 0x08, "HRilImsSmsMessage.msgRef must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSmsMessage, message) == 0x10, "HRilImsSmsMessage.message must be +0x10");

/* SendCdmaSmsAck input: 8 bytes */
typedef struct {
    int32_t errorClass;      /* +0x00 (0 = NO_ERROR, nonzero = error) */
    int32_t causeCode;       /* +0x04 */
} HRilCdmaSmsAck;
DIJUN_STATIC_ASSERT(sizeof(HRilCdmaSmsAck) == 8, "HRilCdmaSmsAck must be 8 bytes");

/* GetCurrentCellInfo / GetNeighboringCellInfoList response: 16 bytes
 * Verified at libhril.z.so:
 *   0x75c9c (GetCurrentCellInfoResponse_1_2)       cmp x4, #0x10
 *   0x76228 (GetNeighboringCellInfoListResponse_1_2) cmp x4, #0x10
 *   0x76504 (BuildNeighboringCellList)             cbz x9 ([x19+8] cellPtr must be non-NULL even if itemNum==0)
 */
typedef struct {
    int32_t itemNum;         /* +0x00 */
    int32_t pad0;            /* +0x04 */
    const void *cellPtr;     /* +0x08 */
} HRilCellListVendor;
DIJUN_STATIC_ASSERT(sizeof(HRilCellListVendor) == 16, "HRilCellListVendor must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilCellListVendor, itemNum) == 0x00, "itemNum offset must be 0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilCellListVendor, cellPtr) == 0x08, "cellPtr offset must be 0x08");

/* CurrentCellInfoVendor element: 56 bytes (0x38) verified at .115 libhril.z.so:0x75e50,0x7db54,0x7dd14 */
typedef struct {
    int32_t ratType; /* +0x00: 1=GSM, 2=CDMA, 3=WCDMA, 4=TDSCDMA, 5=LTE, 6=NR */
    int32_t mcc;     /* +0x04 */
    int32_t mnc;     /* +0x08 */
    int32_t pad0;    /* +0x0c */
    union {
        struct {
            int32_t arfcn;  /* +0x10 */
            int32_t cellId; /* +0x14 */
            int32_t pci;    /* +0x18 */
            int32_t tac;    /* +0x1c */
            int32_t rsrp;   /* +0x20 */
            int32_t rsrq;   /* +0x24 */
            int32_t rssi;   /* +0x28 */
        } lte;
        struct {
            int32_t nrArfcn; /* +0x10 */
            int32_t pci;     /* +0x14 */
            int32_t tac;     /* +0x18 */
            int32_t pad_nr;  /* +0x1c */
            int64_t nci;     /* +0x20 */
            int32_t rsrp;    /* +0x28 */
            int32_t sinr;    /* +0x2c */
        } nr;
        int32_t raw_words[10];
    } cellInfo; /* +0x10..+0x37 (40 bytes) */
} HRilCurrentCellInfoVendor;
DIJUN_STATIC_ASSERT(sizeof(HRilCurrentCellInfoVendor) == 56, "HRilCurrentCellInfoVendor must be 56 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilCurrentCellInfoVendor, mcc) == 0x04, "mcc offset must be 0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilCurrentCellInfoVendor, cellInfo) == 0x10, "cellInfo offset must be 0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilCurrentCellInfoVendor, cellInfo.nr.nci) == 0x20, "nr.nci offset must be 0x20");

/* HRilCallDtmfInfo: 32 bytes verified at .115 libhril.z.so:0x4d628 */
typedef struct {
    int32_t callId;       /* +0x00 */
    int32_t pad0;         /* +0x04 */
    const char *dtmfKey;  /* +0x08 */
    int32_t onLength;     /* +0x10 */
    int32_t offLength;    /* +0x14 */
    int32_t stringLength; /* +0x18 */
    int32_t pad1;         /* +0x1c */
} HRilCallDtmfInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilCallDtmfInfo) == 32, "HRilCallDtmfInfo must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilCallDtmfInfo, dtmfKey) == 0x08, "dtmfKey offset must be 0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCallDtmfInfo, stringLength) == 0x18, "stringLength offset must be 0x18");

/* HRilImsFailCauseInfo: 16 bytes verified at .115 libhril_ext.z.so:0x3c440..0x3c52c */
typedef struct {
    int32_t failCause;       /* +0x00 */
    int32_t pad0;            /* +0x04 */
    const char *vendorCause; /* +0x08 (must be non-NULL) */
} HRilImsFailCauseInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilImsFailCauseInfo) == 16, "HRilImsFailCauseInfo must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilImsFailCauseInfo, vendorCause) == 0x08, "vendorCause offset must be 0x08");

/* GetSmscAddr / SetSmscAddr payload: 16 bytes
 * Verified at libhril.z.so:0x8c990 (GetSmscAddrResponse cmp x4,#0x10) & 0x8e758..0x8e7c4 (SetSmscAddr) */
typedef struct {
    int32_t tosca;   /* +0x00 (145 for international '+' or 129) */
    int32_t pad0;    /* +0x04 */
    char *address;   /* +0x08 */
} HRilServiceCenterAddress;
DIJUN_STATIC_ASSERT(sizeof(HRilServiceCenterAddress) == 16, "HRilServiceCenterAddress must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilServiceCenterAddress, tosca) == 0x00, "HRilServiceCenterAddress.tosca must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilServiceCenterAddress, address) == 0x08, "HRilServiceCenterAddress.address must be +0x08");

/* SetNetworkSelectionMode input: 16 bytes
 * Verified at libhril.z.so:0x7b0f4..0x7b1c4 (selectMode at +0x04, oper at +0x08) */
typedef struct {
    int32_t serial;     /* +0x00 */
    int32_t selectMode; /* +0x04 (0=AUTOMATIC, 1=MANUAL) */
    char *oper;         /* +0x08 */
} HRilSetNetworkModeInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilSetNetworkModeInfo) == 16, "HRilSetNetworkModeInfo must be 16 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilSetNetworkModeInfo, serial) == 0x00, "HRilSetNetworkModeInfo.serial must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSetNetworkModeInfo, selectMode) == 0x04, "HRilSetNetworkModeInfo.selectMode must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilSetNetworkModeInfo, oper) == 0x08, "HRilSetNetworkModeInfo.oper must be +0x08");

/* GetNetworkSearchInformation response item: 32 bytes
 * Verified at libhril.z.so:0x770e0..0x773bc (BuildOperatorList takes const HRilAvailableOperInfo* array) */
typedef struct {
    char *longName;   /* +0x00 */
    char *shortName;  /* +0x08 */
    char *numeric;    /* +0x10 */
    int32_t status;   /* +0x18 (0=UNKNOWN, 1=AVAILABLE, 2=CURRENT, 3=FORBIDDEN) */
    int32_t rat;      /* +0x1c (OHOS HRilRadioTech, e.g. 9=LTE, 12=NR) */
} HRilAvailableOperInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilAvailableOperInfo) == 32, "HRilAvailableOperInfo must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilAvailableOperInfo, longName) == 0x00, "HRilAvailableOperInfo.longName must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilAvailableOperInfo, shortName) == 0x08, "HRilAvailableOperInfo.shortName must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilAvailableOperInfo, numeric) == 0x10, "HRilAvailableOperInfo.numeric must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilAvailableOperInfo, status) == 0x18, "HRilAvailableOperInfo.status must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilAvailableOperInfo, rat) == 0x1c, "HRilAvailableOperInfo.rat must be +0x1c");

/* GetVoiceRadioTechnology response: 48 bytes
 * Verified at libhril.z.so:0x70f90 (cmp x4,#0x2f; b.hi) & +0x18 sysModeName, +0x20 actType, +0x28 actName */
typedef struct {
    int32_t srvStatus;   /* +0x00 */
    int32_t srvDomain;   /* +0x04 */
    int32_t roamStatus;  /* +0x08 */
    int32_t simStatus;   /* +0x0c */
    int32_t lockStatus;  /* +0x10 */
    int32_t sysMode;     /* +0x14 */
    char *sysModeName;   /* +0x18 */
    int32_t actType;     /* +0x20 */
    int32_t pad0;        /* +0x24 */
    char *actName;       /* +0x28 */
} HRilVoiceRadioInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilVoiceRadioInfo) == 48, "HRilVoiceRadioInfo must be 48 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilVoiceRadioInfo, srvStatus) == 0x00, "HRilVoiceRadioInfo.srvStatus must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilVoiceRadioInfo, sysMode) == 0x14, "HRilVoiceRadioInfo.sysMode must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilVoiceRadioInfo, sysModeName) == 0x18, "HRilVoiceRadioInfo.sysModeName must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilVoiceRadioInfo, actType) == 0x20, "HRilVoiceRadioInfo.actType must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilVoiceRadioInfo, actName) == 0x28, "HRilVoiceRadioInfo.actName must be +0x28");

/* SendSimMatchedOperatorInfo input: 32 bytes (verified .115 libhril.z.so:0x87450..0x87518) */
typedef struct {
    char *operName; /* +0x00 */
    char *operKey;  /* +0x08 */
    int32_t state;  /* +0x10 */
    int32_t pad0;   /* +0x14 */
    char *reserve;  /* +0x18 */
} HRilNcfgOperatorInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilNcfgOperatorInfo) == 32, "HRilNcfgOperatorInfo must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilNcfgOperatorInfo, operKey) == 0x08, "HRilNcfgOperatorInfo.operKey must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilNcfgOperatorInfo, state) == 0x10, "HRilNcfgOperatorInfo.state must be +0x10");

/* SendDataPerformanceMode (8B) & SendDataSleepMode (4B) inputs (verified .115 libhril.z.so:0x54820, 0x54b2c) */
typedef struct {
    int32_t performanceEnable; /* +0x00 */
    int32_t enforce;           /* +0x04 */
} HRilDataPerformanceInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilDataPerformanceInfo) == 8, "HRilDataPerformanceInfo must be 8 bytes");

typedef struct {
    int32_t sleepEnable;       /* +0x00 */
} HRilDataSleepInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilDataSleepInfo) == 4, "HRilDataSleepInfo must be 4 bytes");

/* GetEmergencyCallList / SetEmergencyCallList item: 40 bytes (0x28)
 * Verified .115 libhril.z.so BuildIEmergencyCallList (0x49174..0x492b0) & GetEmergencyCallListResponse (0x48f0c) */
typedef struct {
    int32_t index;           /* +0x00 (1..total) */
    int32_t total;           /* +0x04 (N) */
    char *eccNum;            /* +0x08 */
    int32_t category;        /* +0x10 */
    int32_t simpresent;      /* +0x14 */
    char *mcc;               /* +0x18 */
    int32_t abnormalService; /* +0x20 */
    int32_t pad0;            /* +0x24 */
} HRilEmergencyInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilEmergencyInfo) == 40, "HRilEmergencyInfo must be 40 bytes (0x28)");
DIJUN_STATIC_ASSERT(offsetof(HRilEmergencyInfo, eccNum) == 0x08, "HRilEmergencyInfo.eccNum must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilEmergencyInfo, simpresent) == 0x14, "HRilEmergencyInfo.simpresent must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilEmergencyInfo, mcc) == 0x18, "HRilEmergencyInfo.mcc must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilEmergencyInfo, abnormalService) == 0x20, "HRilEmergencyInfo.abnormalService must be +0x20");

/* GetLinkCapability response: 16 bytes
 * Verified .115 libhril.z.so::GetLinkCapabilityResponse (0x55ca0..0x55ce8:
 *   cmp x4,#0; and x8,x4,#0xf; nonzero & multiple of 16; ldr q0,[x3]) */
typedef struct {
    int32_t supportDownBandwidthKbps; /* +0x00 */
    int32_t supportUpBandwidthKbps;   /* +0x04 */
    int32_t activeDownBandwidthKbps;  /* +0x08 */
    int32_t activeUpBandwidthKbps;    /* +0x0c */
} HRilLinkCapability;
DIJUN_STATIC_ASSERT(sizeof(HRilLinkCapability) == 16, "HRilLinkCapability must be 16 bytes");

/* GetLinkBandwidthInfo response: 36 bytes
 * Verified .115 libhril.z.so::GetLinkBandwidthInfoResponse (0x5231c mov w9,#0x24; ldp q0,q1,[x3]; ldr w8,[x3,#0x20]) */
typedef struct {
    int32_t cid;             /* +0x00 */
    int32_t qi;              /* +0x04 */
    int32_t dlGfbr;          /* +0x08 */
    int32_t ulGfbr;          /* +0x0c */
    int32_t dlMfbr;          /* +0x10 */
    int32_t ulMfbr;          /* +0x14 */
    int32_t dlSambr;         /* +0x18 */
    int32_t ulSambr;         /* +0x1c */
    int32_t averagingWindow; /* +0x20 */
} HRilLinkBandwidthInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilLinkBandwidthInfo) == 36, "HRilLinkBandwidthInfo must be 36 bytes");

/* GetCBConfig response: 20 bytes
 * Verified .115 libhril.z.so::GetCBConfigResponse (0x8c0ac cmp x4,#0x14) & GetCBConfigInfo (0x8c388 ldrb w8,[x1,#0x10]) */
typedef struct {
    int32_t fromServiceId;  /* +0x00 */
    int32_t toServiceId;    /* +0x04 */
    int32_t fromCodeScheme; /* +0x08 */
    int32_t toCodeScheme;   /* +0x0c */
    uint8_t selected;       /* +0x10 */
    uint8_t pad0[3];        /* +0x11..+0x13 */
} HRilCBConfigInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilCBConfigInfo) == 20, "HRilCBConfigInfo must be 20 bytes (0x14)");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigInfo, selected) == 0x10, "HRilCBConfigInfo.selected must be +0x10");

/* GetCdmaCBConfig response: 12 bytes
 * Verified .115 libhril.z.so::GetCdmaCBConfigResponse (0x8bde8 cmp x4,#0xc; ldp w10,w9,[x3]; ldrb w22,[x3,#8]) */
typedef struct {
    int32_t service;  /* +0x00 */
    int32_t language; /* +0x04 */
    uint8_t checked;  /* +0x08 */
    uint8_t pad0[3];  /* +0x09..+0x0b */
} HRilCdmaCBConfigInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilCdmaCBConfigInfo) == 12, "HRilCdmaCBConfigInfo must be 12 bytes (0x0c)");

/* HNOTI_SMS_CB_REPORT (1105) payload: 48 bytes
 * Verified .115 libhril.z.so::MakeCBConfigResult (0x8a354 cmp x2,#0x30; ldr q0,[x1]; ldr x8,[x1,#0x10/0x18/0x28]; ldr w9,[x1,#0x20])
 * and libril_stub_1.1.z.so::CBConfigReportInfoBlockMarshalling (0x76d8c: sn, mid, page, pages, length, data, dcs, pdu).
 * Note: pdu (+0x28) points to raw binary CBS PDU bytes of byte length `length` (+0x20),
 * which MakeCBConfigResult converts via HRilBase::StringToHex(pdu, length). */
typedef struct {
    int32_t sn;      /* +0x00 */
    int32_t mid;     /* +0x04 */
    int32_t page;    /* +0x08 */
    int32_t pages;   /* +0x0c */
    char *dcs;       /* +0x10 */
    char *data;      /* +0x18 */
    int32_t length;  /* +0x20 */
    int32_t pad0;    /* +0x24 */
    char *pdu;       /* +0x28 */
} HRilCBConfigReportInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilCBConfigReportInfo) == 48, "HRilCBConfigReportInfo must be 48 bytes (0x30)");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, sn) == 0x00, "HRilCBConfigReportInfo.sn must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, mid) == 0x04, "HRilCBConfigReportInfo.mid must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, page) == 0x08, "HRilCBConfigReportInfo.page must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, pages) == 0x0c, "HRilCBConfigReportInfo.pages must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, dcs) == 0x10, "HRilCBConfigReportInfo.dcs must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, data) == 0x18, "HRilCBConfigReportInfo.data must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, length) == 0x20, "HRilCBConfigReportInfo.length must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilCBConfigReportInfo, pdu) == 0x28, "HRilCBConfigReportInfo.pdu must be +0x28");

/* PhysicalChannelConfig element: 48 bytes (0x30)
 * Verified instruction-by-instruction at .115 libhril.z.so:
 *   GetPhysicalChannelConfigResponse (0x753f4: mov w28,#0x30) &
 *   NetworkPhyChnlCfgUpdated (0x79ab8: mov w23,#0x30; 0x79b08..0x79b68:
 *     +0x00..0x1f 8x int32 copied via 2x ldr q0, +0x20 contextIdNum, +0x28 contextIds*)
 * and OHOS RIL V1_1 Types.idl:3194-3244. */
typedef struct {
    int32_t cellConnStatus;           /* +0x00 (0=UNKNOWN, 1=PRIMARY_SERVING, 2=SECONDARY_SERVING) */
    int32_t ratType;                  /* +0x04 (HRilRadioTech: 9=LTE, 10=LTE_CA, 12=NR) */
    int32_t cellBandwidthDownlinkKhz; /* +0x08 (e.g. 100000 = 100MHz) */
    int32_t cellBandwidthUplinkKhz;   /* +0x0c */
    int32_t freqRange;                /* +0x10 (0=UNKNOWN, 1=LOW, 2=MID, 3=HIGH, 4=MMWAVE) */
    int32_t downlinkChannelNum;       /* +0x14 (DL ARFCN) */
    int32_t uplinkChannelNum;         /* +0x18 (UL ARFCN) */
    int32_t physicalCellId;           /* +0x1c (PCI) */
    int32_t contextIdNum;             /* +0x20 (0..100) */
    int32_t pad0;                     /* +0x24 */
    const int32_t *contextIds;        /* +0x28 (valid pointer when contextIdNum >= 1) */
} HRilPhysicalChannelConfig;
DIJUN_STATIC_ASSERT(sizeof(HRilPhysicalChannelConfig) == 48, "HRilPhysicalChannelConfig must be 48 bytes (0x30)");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, cellConnStatus) == 0x00, "cellConnStatus must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, ratType) == 0x04, "ratType must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, cellBandwidthDownlinkKhz) == 0x08, "cellBandwidthDownlinkKhz must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, cellBandwidthUplinkKhz) == 0x0c, "cellBandwidthUplinkKhz must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, freqRange) == 0x10, "freqRange must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, downlinkChannelNum) == 0x14, "downlinkChannelNum must be +0x14");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, uplinkChannelNum) == 0x18, "uplinkChannelNum must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, physicalCellId) == 0x1c, "physicalCellId must be +0x1c");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, contextIdNum) == 0x20, "contextIdNum must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilPhysicalChannelConfig, contextIds) == 0x28, "contextIds must be +0x28");

/* GetPhysicalChannelConfig response / 1407 notification list header: 16 bytes
 * Verified .115 libhril.z.so::GetPhysicalChannelConfigResponse (0x753a8..0x753e4 cbz x3; cmp x4,#0x10; ldr w8,[x3]) */
typedef struct {
    int32_t itemNum;            /* +0x00 (0..100) */
    int32_t pad0;               /* +0x04 */
    const void *channelConfigs; /* +0x08 */
} HRilChannelConfigInfoList;
DIJUN_STATIC_ASSERT(sizeof(HRilChannelConfigInfoList) == 16, "HRilChannelConfigInfoList must be 16 bytes");

/* ==================== Exact 6 Subtables + HRilOps ==================== */

/* 43 slots = 344 bytes (verified at libril_vendor.z.so g_callReqOps) */
typedef struct {
    void (*GetCallList)(const ReqDataInfo *requestInfo);                                    /* [0] */
    void (*Dial)(const ReqDataInfo *requestInfo, const HRilDial *data, size_t dataLen);     /* [1] */
    void (*Hangup)(const ReqDataInfo *requestInfo, const uint32_t *data, size_t dataLen);   /* [2] */
    void (*Reject)(const ReqDataInfo *requestInfo);                                         /* [3] */
    void (*Answer)(const ReqDataInfo *requestInfo);                                         /* [4] */
    void (*GetClip)(const ReqDataInfo *requestInfo);                                        /* [5] */
    void (*SetClip)(const ReqDataInfo *requestInfo, int32_t action);                        /* [6] */
    void (*HoldCall)(const ReqDataInfo *requestInfo);                                       /* [7] */
    void (*UnHoldCall)(const ReqDataInfo *requestInfo);                                     /* [8] */
    void (*SwitchCall)(const ReqDataInfo *requestInfo);                                     /* [9] */
    void (*CombineConference)(const ReqDataInfo *requestInfo, int32_t callType);            /* [10] */
    void (*SeparateConference)(const ReqDataInfo *requestInfo, int32_t nThCall, int32_t callType); /* [11] */
    void (*CallSupplement)(const ReqDataInfo *requestInfo, int32_t type);                   /* [12] */
    void (*GetCallWaiting)(const ReqDataInfo *requestInfo);                                 /* [13] */
    void (*SetCallWaiting)(const ReqDataInfo *requestInfo, int32_t active);                 /* [14] */
    void (*SetCallTransferInfo)(const ReqDataInfo *requestInfo, const void *data);          /* [15] */
    void (*GetCallTransferInfo)(const ReqDataInfo *requestInfo, int32_t reason);            /* [16] */
    void (*GetCallRestriction)(const ReqDataInfo *requestInfo, const char *fac);            /* [17] */
    void (*SetCallRestriction)(const ReqDataInfo *requestInfo, const void *data);           /* [18] */
    void (*GetClir)(const ReqDataInfo *requestInfo);                                        /* [19] */
    void (*SetClir)(const ReqDataInfo *requestInfo, int32_t action);                        /* [20] */
    void (*StartDtmf)(const ReqDataInfo *requestInfo, const void *data);                    /* [21] */
    void (*SendDtmf)(const ReqDataInfo *requestInfo, const void *data);                     /* [22] */
    void (*StopDtmf)(const ReqDataInfo *requestInfo, const void *data);                     /* [23] */
    void *reserved24;                                                                       /* [24] */
    void (*GetCallPreferenceMode)(const ReqDataInfo *requestInfo);                          /* [25] */
    void (*SetCallPreferenceMode)(const ReqDataInfo *requestInfo, int32_t mode);            /* [26] */
    void *reserved27;                                                                       /* [27] */
    void *reserved28;                                                                       /* [28] */
    void (*SetUssd)(const ReqDataInfo *requestInfo, const char *str);                       /* [29] */
    void (*GetUssd)(const ReqDataInfo *requestInfo);                                        /* [30] */
    void (*SetMute)(const ReqDataInfo *requestInfo, int32_t mute);                          /* [31] */
    void (*GetMute)(const ReqDataInfo *requestInfo);                                        /* [32] */
    void (*GetEmergencyCallList)(const ReqDataInfo *requestInfo);                           /* [33] +0x108 */
    void (*GetCallFailReason)(const ReqDataInfo *requestInfo);                              /* [34] */
    void (*SetEmergencyCallList)(const ReqDataInfo *requestInfo, const HRilEmergencyInfo *data, int32_t count); /* [35] +0x118 */
    void (*SetBarringPassword)(const ReqDataInfo *requestInfo, const void *data);           /* [36] */
    void (*CloseUnFinishedUssd)(const ReqDataInfo *requestInfo);                            /* [37] */
    void *reserved38;                                                                       /* [38] */
    void (*SetVonrSwitch)(const ReqDataInfo *requestInfo, int32_t status);                  /* [39] */
    void *reserved40;                                                                       /* [40] */
    void *reserved41;                                                                       /* [41] */
    void *reserved42;                                                                       /* [42] */
} HRilCallOps;
DIJUN_STATIC_ASSERT(sizeof(HRilCallOps) == 344, "HRilCallOps must be 344 bytes (43 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, GetCallList) == 0x00, "HRilCallOps.GetCallList must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, Dial) == 0x08, "HRilCallOps.Dial must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, Hangup) == 0x10, "HRilCallOps.Hangup must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, Reject) == 0x18, "HRilCallOps.Reject must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, Answer) == 0x20, "HRilCallOps.Answer must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, HoldCall) == 0x38, "HRilCallOps.HoldCall must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, UnHoldCall) == 0x40, "HRilCallOps.UnHoldCall must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SwitchCall) == 0x48, "HRilCallOps.SwitchCall must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, StartDtmf) == 0xa8, "HRilCallOps.StartDtmf must be +0xa8");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SendDtmf) == 0xb0, "HRilCallOps.SendDtmf must be +0xb0");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, StopDtmf) == 0xb8, "HRilCallOps.StopDtmf must be +0xb8");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SetMute) == 0xf8, "HRilCallOps.SetMute must be +0xf8");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, GetMute) == 0x100, "HRilCallOps.GetMute must be +0x100");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, GetCallFailReason) == 0x110, "HRilCallOps.GetCallFailReason must be +0x110");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SetVonrSwitch) == 0x138, "HRilCallOps.SetVonrSwitch must be +0x138");

/* 31 slots = 248 bytes */
typedef struct {
    void (*GetSimStatus)(const ReqDataInfo *requestInfo);                                             /* [0] +0x00 */
    void (*GetSimIO)(const ReqDataInfo *requestInfo, const HRilSimIO *data, size_t len);              /* [1] +0x08 */
    void (*GetSimImsi)(const ReqDataInfo *requestInfo);                                               /* [2] +0x10 */
    void (*GetSimLockStatus)(const ReqDataInfo *requestInfo, const HRilSimLockInfo *data, size_t len);/* [3] +0x18 */
    void (*SetSimLock)(const ReqDataInfo *requestInfo, const void *data, size_t len);                 /* [4] +0x20 */
    void (*ChangeSimPassword)(const ReqDataInfo *requestInfo, const void *data, size_t len);          /* [5] +0x28 */
    void (*UnlockPin)(const ReqDataInfo *requestInfo, const char *pin);                               /* [6] +0x30 */
    void (*UnlockPuk)(const ReqDataInfo *requestInfo, const char *puk, const char *pin);              /* [7] +0x38 */
    void *reserved8;                                                                                  /* [8] +0x40 */
    void (*UnlockPin2)(const ReqDataInfo *requestInfo, const char *pin2);                             /* [9] +0x48 */
    void (*UnlockPuk2)(const ReqDataInfo *requestInfo, const char *puk2, const char *pin2);           /* [10] +0x50 */
    void *reserved11;                                                                                 /* [11] +0x58 */
    void (*SetActiveSim)(const ReqDataInfo *requestInfo, int32_t index, int32_t enable);              /* [12] +0x60 */
    void (*SimStkSendTerminalResponse)(const ReqDataInfo *requestInfo, const char *strCmd);           /* [13] +0x68 */
    void (*SimStkSendEnvelope)(const ReqDataInfo *requestInfo, const char *strCmd);                   /* [14] +0x70 */
    void *reserved15;                                                                                 /* [15] +0x78 */
    void (*SimStkSendCallSetupRequestResult)(const ReqDataInfo *requestInfo, int32_t accept);         /* [16] +0x80 */
    void (*SimStkIsReady)(const ReqDataInfo *requestInfo);                                            /* [17] +0x88 */
    void (*GetRadioProtocol)(const ReqDataInfo *requestInfo);                                         /* [18] +0x90 */
    void (*SetRadioProtocol)(const ReqDataInfo *requestInfo, const void *data);                       /* [19] +0x98 */
    void (*SimOpenLogicalChannel)(const ReqDataInfo *requestInfo, const char *appID, int32_t p2);     /* [20] +0xa0 */
    void (*SimCloseLogicalChannel)(const ReqDataInfo *requestInfo, int32_t channelId);                /* [21] +0xa8 */
    void (*SimTransmitApduLogicalChannel)(const ReqDataInfo *requestInfo, const HRilApduSimIO *data, size_t len); /* [22] +0xb0 */
    void *reserved23;                                                                                 /* [23] +0xb8 */
    void (*SimAuthentication)(const ReqDataInfo *requestInfo, const void *data);                      /* [24] +0xc0 */
    void (*UnlockSimLock)(const ReqDataInfo *requestInfo, int32_t lockType, const char *key);         /* [25] +0xc8 */
    void (*SendSimMatchedOperatorInfo)(const ReqDataInfo *requestInfo, const HRilNcfgOperatorInfo *data, size_t len); /* [26] +0xd0 */
    void *reserved27;                                                                                 /* [27] +0xd8 */
    void (*GetPrimarySlot)(const ReqDataInfo *requestInfo);                                           /* [28] +0xe0 */
    void (*SetPrimarySlot)(const ReqDataInfo *requestInfo);                                           /* [29] +0xe8 */
    void *reserved30;                                                                                 /* [30] +0xf0 */
} HRilSimOps;
DIJUN_STATIC_ASSERT(sizeof(HRilSimOps) == 248, "HRilSimOps must be 248 bytes (31 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetSimStatus) == 0x00, "HRilSimOps.GetSimStatus must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetSimIO) == 0x08, "HRilSimOps.GetSimIO must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetSimImsi) == 0x10, "HRilSimOps.GetSimImsi must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetSimLockStatus) == 0x18, "HRilSimOps.GetSimLockStatus must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SimStkIsReady) == 0x88, "HRilSimOps.SimStkIsReady must be +0x88");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetRadioProtocol) == 0x90, "HRilSimOps.GetRadioProtocol must be +0x90");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SetRadioProtocol) == 0x98, "HRilSimOps.SetRadioProtocol must be +0x98");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SimOpenLogicalChannel) == 0xa0, "HRilSimOps.SimOpenLogicalChannel must be +0xa0");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SimCloseLogicalChannel) == 0xa8, "HRilSimOps.SimCloseLogicalChannel must be +0xa8");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SimTransmitApduLogicalChannel) == 0xb0, "HRilSimOps.SimTransmitApduLogicalChannel must be +0xb0");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, GetPrimarySlot) == 0xe0, "HRilSimOps.GetPrimarySlot must be +0xe0");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SetPrimarySlot) == 0xe8, "HRilSimOps.SetPrimarySlot must be +0xe8");

/* 18 slots = 144 bytes */
typedef struct {
    void (*SendGsmSms)(const ReqDataInfo *requestInfo, const char * const *data, size_t len);         /* [0] +0x00 (101 & 106) */
    void (*SendSmsAck)(const ReqDataInfo *requestInfo, const int32_t *data, size_t len);              /* [1] +0x08 (107; len quirk=4 in .115) */
    void (*SendCdmaSms)(const ReqDataInfo *requestInfo, const char *data, size_t len);                /* [2] +0x10 (102) */
    void (*SendCdmaSmsAck)(const ReqDataInfo *requestInfo, const HRilCdmaSmsAck *data, size_t len);   /* [3] +0x18 */
    void (*AddSimMessage)(const ReqDataInfo *requestInfo, const void *data, size_t len);              /* [4] +0x20 */
    void (*DelSimMessage)(const ReqDataInfo *requestInfo, const int32_t *gsmIndex, size_t len);       /* [5] +0x28 */
    void (*UpdateSimMessage)(const ReqDataInfo *requestInfo, const void *data, size_t len);           /* [6] +0x30 */
    void (*SetSmscAddr)(const ReqDataInfo *requestInfo, const HRilServiceCenterAddress *data, size_t dataLen); /* [7] +0x38 */
    void (*GetSmscAddr)(const ReqDataInfo *requestInfo);                                                        /* [8] +0x40 */
    void (*SetCBConfig)(const ReqDataInfo *requestInfo, const void *data, size_t len);       /* [9] */
    void (*GetCBConfig)(const ReqDataInfo *requestInfo);                                     /* [10] */
    void (*GetCdmaCBConfig)(const ReqDataInfo *requestInfo);                                 /* [11] */
    void (*SetCdmaCBConfig)(const ReqDataInfo *requestInfo, const void *data, size_t len);   /* [12] */
    void *reserved13;                                                                        /* [13] */
    void (*AddCdmaSimMessage)(const ReqDataInfo *requestInfo, const void *data, size_t len); /* [14] */
    void (*DelCdmaSimMessage)(const ReqDataInfo *requestInfo, const int32_t *cdmaIndex, size_t len);/* [15] */
    void (*UpdateCdmaSimMessage)(const ReqDataInfo *requestInfo, const void *data, size_t len);/* [16] */
    void *reserved17;                                                                        /* [17] */
} HRilSmsOps;
DIJUN_STATIC_ASSERT(sizeof(HRilSmsOps) == 144, "HRilSmsOps must be 144 bytes (18 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SendGsmSms) == 0x00, "HRilSmsOps.SendGsmSms must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SendSmsAck) == 0x08, "HRilSmsOps.SendSmsAck must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SendCdmaSms) == 0x10, "HRilSmsOps.SendCdmaSms must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SendCdmaSmsAck) == 0x18, "HRilSmsOps.SendCdmaSmsAck must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SetSmscAddr) == 0x38, "HRilSmsOps.SetSmscAddr must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, GetSmscAddr) == 0x40, "HRilSmsOps.GetSmscAddr must be +0x40");

/* 19 slots = 152 bytes */
typedef struct {
    void (*SetInitApnInfo)(const ReqDataInfo *requestInfo, const HRilDataInfo *data);        /* [0] +0x00 */
    void (*ActivatePdpContext)(const ReqDataInfo *requestInfo, const HRilDataInfo *data);    /* [1] +0x08 */
    void (*DeactivatePdpContext)(const ReqDataInfo *requestInfo, const HRilDataInfo *data);  /* [2] +0x10 */
    void (*GetPdpContextList)(const ReqDataInfo *requestInfo);                               /* [3] +0x18 */
    void (*GetLinkBandwidthInfo)(const ReqDataInfo *requestInfo, int32_t cid);               /* [4] */
    void (*SetLinkBandwidthReportingRule)(const ReqDataInfo *requestInfo, const void *data); /* [5] +0x28 */
    void (*SetDataProfileInfo)(const ReqDataInfo *requestInfo, const HRilDataInfo *data, int32_t count); /* [6] +0x30 */
    void (*SendDataPerformanceMode)(const ReqDataInfo *requestInfo, const HRilDataPerformanceInfo *data); /* [7] +0x38 */
    void (*SendDataSleepMode)(const ReqDataInfo *requestInfo, const HRilDataSleepInfo *data);             /* [8] +0x40 */
    void (*SetDataPermitted)(const ReqDataInfo *requestInfo, int32_t enabled);               /* [9] +0x48 */
    void (*GetLinkCapability)(const ReqDataInfo *requestInfo);                               /* [10] */
    void (*CleanAllConnections)(const ReqDataInfo *requestInfo);                             /* [11] */
    void (*ActivatePdpContextWithApnTypes)(const ReqDataInfo *requestInfo, const HRilDataInfoWithApnTypes *data); /* [12] +0x60 */
    void (*SendUrspDecodeResult)(const ReqDataInfo *requestInfo, const void *data);                              /* [13] +0x68 */
    void (*SendUePolicySectionIdentifier)(const ReqDataInfo *requestInfo, const void *data);                     /* [14] +0x70 */
    void (*SendImsRsdList)(const ReqDataInfo *requestInfo, const void *data);                                    /* [15] +0x78 */
    void (*GetNetworkSliceAllowedNssai)(const ReqDataInfo *requestInfo, const void *data);                       /* [16] +0x80 */
    void (*GetNetworkSliceEhplmn)(const ReqDataInfo *requestInfo);                                               /* [17] +0x88 */
    void (*ActivatePdpContextWithApnTypesforSlice)(const ReqDataInfo *requestInfo, const HRilDataInfoWithApnTypesForSlice *data); /* [18] +0x90 */
} HRilDataOps;
DIJUN_STATIC_ASSERT(sizeof(HRilDataOps) == 152, "HRilDataOps must be 152 bytes (19 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, GetLinkBandwidthInfo) == 0x20, "HRilDataOps.GetLinkBandwidthInfo must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, SetLinkBandwidthReportingRule) == 0x28, "HRilDataOps.SetLinkBandwidthReportingRule must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, SetDataProfileInfo) == 0x30, "HRilDataOps.SetDataProfileInfo must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, SendDataPerformanceMode) == 0x38, "HRilDataOps.SendDataPerformanceMode must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, SendDataSleepMode) == 0x40, "HRilDataOps.SendDataSleepMode must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, GetLinkCapability) == 0x50, "HRilDataOps.GetLinkCapability must be +0x50");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, CleanAllConnections) == 0x58, "HRilDataOps.CleanAllConnections must be +0x58");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, ActivatePdpContextWithApnTypes) == 0x60, "HRilDataOps.ActivatePdpContextWithApnTypes must be +0x60");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, SendUrspDecodeResult) == 0x68, "HRilDataOps.SendUrspDecodeResult must be +0x68");
DIJUN_STATIC_ASSERT(offsetof(HRilDataOps, ActivatePdpContextWithApnTypesforSlice) == 0x90, "HRilDataOps.ActivatePdpContextWithApnTypesforSlice must be +0x90");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, GetCallPreferenceMode) == 0xc8, "HRilCallOps.GetCallPreferenceMode must be +0xc8");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SetCallPreferenceMode) == 0xd0, "HRilCallOps.SetCallPreferenceMode must be +0xd0");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, GetEmergencyCallList) == 0x108, "HRilCallOps.GetEmergencyCallList must be +0x108");
DIJUN_STATIC_ASSERT(offsetof(HRilCallOps, SetEmergencyCallList) == 0x118, "HRilCallOps.SetEmergencyCallList must be +0x118");
DIJUN_STATIC_ASSERT(offsetof(HRilSimOps, SendSimMatchedOperatorInfo) == 0xd0, "HRilSimOps.SendSimMatchedOperatorInfo must be +0xd0");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SetCBConfig) == 0x48, "HRilSmsOps.SetCBConfig must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilSmsOps, SetCdmaCBConfig) == 0x60, "HRilSmsOps.SetCdmaCBConfig must be +0x60");

/* 20 slots = 160 bytes */
typedef struct {
    void *reserved0;                                                                         /* [0] */
    void (*GetSignalStrength)(const ReqDataInfo *requestInfo);                               /* [1] */
    void (*GetCsRegStatus)(const ReqDataInfo *requestInfo);                                  /* [2] */
    void (*GetPsRegStatus)(const ReqDataInfo *requestInfo);                                  /* [3] */
    void (*GetOperatorInfo)(const ReqDataInfo *requestInfo);                                 /* [4] */
    void (*GetNeighboringCellInfoList)(const ReqDataInfo *requestInfo);                      /* [5] */
    void (*GetCurrentCellInfo)(const ReqDataInfo *requestInfo);                              /* [6] */
    void (*GetNetworkSearchInformation)(const ReqDataInfo *requestInfo);                     /* [7] +0x38 */
    void (*GetNetworkSelectionMode)(const ReqDataInfo *requestInfo);                         /* [8] +0x40 */
    void (*SetNetworkSelectionMode)(const ReqDataInfo *requestInfo, const HRilSetNetworkModeInfo *data); /* [9] +0x48 */
    void (*GetPreferredNetwork)(const ReqDataInfo *requestInfo);                             /* [10] */
    void (*SetPreferredNetwork)(const ReqDataInfo *requestInfo, const int32_t *preferredNetworkType); /* [11] */
    void (*GetPhysicalChannelConfig)(const ReqDataInfo *requestInfo);                        /* [12] */
    void (*SetLocateUpdates)(const ReqDataInfo *requestInfo, int32_t regNotifyMode);         /* [13] +0x68 (verified libhril.z.so:0x7b7bc) */
    void (*SetNotificationFilter)(const ReqDataInfo *requestInfo, const int32_t *newFilter); /* [14] +0x70 */
    void (*SetDeviceState)(const ReqDataInfo *requestInfo, const int32_t *deviceStateType, const int32_t *deviceStateOn); /* [15] +0x78 (verified libhril.z.so:0x7bb50-0x7bb58) */
    void (*GetRrcConnectionState)(const ReqDataInfo *requestInfo);                           /* [16] +0x80 (verified libhril.z.so:0x7be0c) */
    void (*SetNrOptionMode)(const ReqDataInfo *requestInfo, const int32_t *mode);            /* [17] +0x88 (verified libhril.z.so:0x7bd88 const int32_t*) */
    void (*GetNrOptionMode)(const ReqDataInfo *requestInfo);                                 /* [18] +0x90 (verified libhril.z.so:0x7bdfc) */
    void (*GetNrSsbId)(const ReqDataInfo *requestInfo);                                      /* [19] +0x98 (verified libhril.z.so:0x7be20) */
} HRilNetworkOps;
DIJUN_STATIC_ASSERT(sizeof(HRilNetworkOps) == 160, "HRilNetworkOps must be 160 bytes (20 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetNeighboringCellInfoList) == 0x28, "GetNeighboringCellInfoList must be at +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetCurrentCellInfo) == 0x30, "GetCurrentCellInfo must be at +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetNetworkSearchInformation) == 0x38, "GetNetworkSearchInformation must be at +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetNetworkSelectionMode) == 0x40, "GetNetworkSelectionMode must be at +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, SetNetworkSelectionMode) == 0x48, "SetNetworkSelectionMode must be at +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, SetLocateUpdates) == 0x68, "SetLocateUpdates must be at +0x68");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, SetNotificationFilter) == 0x70, "SetNotificationFilter must be at +0x70");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, SetDeviceState) == 0x78, "SetDeviceState must be at +0x78");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetRrcConnectionState) == 0x80, "GetRrcConnectionState must be at +0x80");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, SetNrOptionMode) == 0x88, "SetNrOptionMode must be at +0x88");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetNrOptionMode) == 0x90, "GetNrOptionMode must be at +0x90");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkOps, GetNrSsbId) == 0x98, "GetNrSsbId must be at +0x98");

/* 17 slots = 136 bytes */
typedef struct {
    void (*SetRadioState)(const ReqDataInfo *requestInfo, int32_t fun, int32_t rst);         /* [0] +0x00 */
    void (*GetRadioState)(const ReqDataInfo *requestInfo);                                   /* [1] +0x08 */
    void (*GetImei)(const ReqDataInfo *requestInfo);                                         /* [2] +0x10 */
    void (*GetImeiSv)(const ReqDataInfo *requestInfo);                                       /* [3] +0x18 */
    void (*GetMeid)(const ReqDataInfo *requestInfo);                                         /* [4] +0x20 (verified libhril.z.so:0x73588) */
    void (*GetVoiceRadioTechnology)(const ReqDataInfo *requestInfo);                         /* [5] +0x28 */
    void (*GetBasebandVersion)(const ReqDataInfo *requestInfo);                              /* [6] +0x30 */
    void (*ShutDown)(const ReqDataInfo *requestInfo);                                        /* [7] +0x38 */
    void *reserved8;                                                                         /* [8] */
    void *reserved9;                                                                         /* [9] */
    void *reserved10;                                                                        /* [10] */
    void *reserved11;                                                                        /* [11] */
    void *reserved12;                                                                        /* [12] */
    void *reserved13;                                                                        /* [13] */
    void *reserved14;                                                                        /* [14] */
    void *reserved15;                                                                        /* [15] */
    void *reserved16;                                                                        /* [16] */
} HRilModemOps;
DIJUN_STATIC_ASSERT(sizeof(HRilModemOps) == 136, "HRilModemOps must be 136 bytes (17 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilModemOps, GetMeid) == 0x20, "HRilModemOps.GetMeid must be at +0x20");

/* 64-byte top-level HRilOps struct (exact .115 field order!) */
typedef struct {
    int32_t version;                  /* +0x00 (0) */
    int32_t pad0;                     /* +0x04 */
    const HRilCallOps *callOps;       /* +0x08 */
    const HRilSimOps *simOps;         /* +0x10 */
    const HRilSmsOps *smsOps;         /* +0x18 */
    const HRilDataOps *dataOps;       /* +0x20 */
    const HRilNetworkOps *networkOps; /* +0x28 */
    const HRilModemOps *modemOps;     /* +0x30 */
    const void *emcRescueOps;         /* +0x38 (NULL) */
} HRilOps;
DIJUN_STATIC_ASSERT(sizeof(HRilOps) == 64, "HRilOps must be 64 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, callOps) == 0x08, "callOps offset must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, simOps) == 0x10, "simOps offset must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, smsOps) == 0x18, "smsOps offset must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, dataOps) == 0x20, "dataOps offset must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, networkOps) == 0x28, "networkOps offset must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, modemOps) == 0x30, "modemOps offset must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilOps, emcRescueOps) == 0x38, "emcRescueOps offset must be +0x38");

/* Primary entry point loaded via dlsym(handle, "RilInitOps") in libhril_hdf.z.so */
const HRilOps *RilInitOps(const struct HRilReport *reportOps);

/* ==================== .115 ril_ext / IMS Extension ABI ==================== */

/* ImsDial profile & payload: 32 bytes (verified .115 libhril_ext.z.so:0x34a70..0x34b0c) */
typedef struct {
    int32_t videoState; /* +0x00 */
    int32_t emergency;  /* +0x04 */
} HRilImsDialProfile;
DIJUN_STATIC_ASSERT(sizeof(HRilImsDialProfile) == 8, "HRilImsDialProfile must be 8 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDialProfile, videoState) == 0x00, "HRilImsDialProfile.videoState must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDialProfile, emergency) == 0x04, "HRilImsDialProfile.emergency must be +0x04");

typedef struct {
    char *address;                     /* +0x00 */
    int32_t clir;                      /* +0x08 */
    int32_t pad0;                      /* +0x0c */
    const HRilImsDialProfile *profile; /* +0x10 */
    int32_t isRtt;                     /* +0x18 (logged as 'isRTT: %{public}d' at 0x34a8c) */
    int32_t isEncrypted;               /* +0x1c */
} HRilImsDial;
DIJUN_STATIC_ASSERT(sizeof(HRilImsDial) == 32, "HRilImsDial must be 32 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, address) == 0x00, "HRilImsDial.address must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, clir) == 0x08, "HRilImsDial.clir must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, pad0) == 0x0c, "HRilImsDial.pad0 must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, profile) == 0x10, "HRilImsDial.profile must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, isRtt) == 0x18, "HRilImsDial.isRtt must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilImsDial, isEncrypted) == 0x1c, "HRilImsDial.isEncrypted must be +0x1c");

#define HRIL_IMS_CALL_DOMAIN_CS       1
#define HRIL_IMS_CALL_DOMAIN_PS       2
/* Verified against HMOS 207.0.0.115 CallUI.hap (callui_modules.abc 0x23ded0..0x23df2a):
 * IMS_DOMAIN_VOLTE=0, IMS_DOMAIN_VOWIFI=1, IMS_DOMAIN_VONR=2.
 * HangUp routing to imsControl uses CallReportInfo.callType==1 (set from callDomain==2 PS),
 * NOT imsDomain; hardcoding imsDomain=1 made CallUI display a false white VoWiFi pill. */
#define HRIL_IMS_DOMAIN_VOLTE         0
#define HRIL_IMS_DOMAIN_VOWIFI        1
#define HRIL_IMS_DOMAIN_VONR          2

/* GetCurrentImsCalls response item: 120 bytes (0x78), passed via `const HRilImsCallInfo * const *ptrs`
 * Byte-exact .115 layout verified across:
 *   - libbalong-ril.z.so (0xd3e80..0xd47d4)
 *   - libhril_ext.z.so::HRilIms::BuildImsCallList (0x3f804..0x3fbc8)
 *   - libtel_ims.z.so::OnGetImsCallsDataResponseInner (0x74740..0x74d10, callDomain==1 CS dropped at 0x74a34!)
 *   - libtel_cellular_call.z.so::IMSControl::EncapsulationCallReportInfo (0x80720..0x80b00)
 *   - libtel_call_manager.z.so::SetImsDomain (0xd4b7c) */
typedef struct {
    int32_t state;               /* +0x00 (0=ACTIVE, 1=HOLDING, 2=DIALING, 3=ALERTING, 4=INCOMING, 5=WAITING, 6=END) */
    int32_t index;               /* +0x04 (1..N call index) */
    int32_t toa;                 /* +0x08 (129=national, 145=international) */
    uint8_t isMpty;              /* +0x0c (0=single, 1=multiparty) */
    uint8_t isMT;                /* +0x0d (0=MO outgoing, 1=MT incoming) */
    uint8_t als;                 /* +0x0e (0) */
    uint8_t isVoice;             /* +0x0f (1=voice, 0=non-voice) */
    uint8_t isVoicePrivacy;      /* +0x10 (0) */
    uint8_t pad0[7];             /* +0x11..+0x17 */
    char *number;                /* +0x18 (non-empty party number or "unknown") */
    int32_t numberPresentation;  /* +0x20 (0=ALLOWED, 1=RESTRICTED) */
    int32_t pad1;                /* +0x24 */
    char *name;                  /* +0x28 (non-NULL C-string) */
    int32_t namePresentation;    /* +0x30 (0=ALLOWED) */
    int32_t callType;            /* +0x34 (0=VOICE, 1=VT_TX, 2=VT_RX, 3=VT) */
    int32_t callDomain;          /* +0x38 (MUST be 2 = HRIL_IMS_CALL_DOMAIN_PS; 1=CS is ignored!) */
    int32_t isEConf;             /* +0x3c (0) */
    int32_t srvType;             /* +0x40 (0) */
    int32_t imsDomain;           /* +0x44 (0=VoLTE, 1=VoWiFi [real ePDG only], 2=VoNR; CallUI.hap verified) */
    int32_t rttState;            /* +0x48 (0) */
    int32_t rttChannelId;        /* +0x4c (0) */
    int32_t rttMode;             /* +0x50 (0) */
    int32_t pad2;                /* +0x54 */
    char *extras;                /* +0x58 (remoteParty / SIP extras C-string) */
    int32_t localCapsCount;      /* +0x60 (0) */
    int32_t peerCapsCount;       /* +0x64 (0) */
    int32_t failCause;           /* +0x68 (0) */
    int32_t crsType;             /* +0x6c (0) */
    int32_t originalCallType;    /* +0x70 (0) */
    int32_t pad3;                /* +0x74 */
} HRilImsCallInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilImsCallInfo) == 120, "HRilImsCallInfo must be 120 bytes (0x78)");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, state) == 0x00, "HRilImsCallInfo.state must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, index) == 0x04, "HRilImsCallInfo.index must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, toa) == 0x08, "HRilImsCallInfo.toa must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, isMpty) == 0x0c, "HRilImsCallInfo.isMpty must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, isMT) == 0x0d, "HRilImsCallInfo.isMT must be +0x0d");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, als) == 0x0e, "HRilImsCallInfo.als must be +0x0e");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, isVoice) == 0x0f, "HRilImsCallInfo.isVoice must be +0x0f");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, isVoicePrivacy) == 0x10, "HRilImsCallInfo.isVoicePrivacy must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, pad0) == 0x11, "HRilImsCallInfo.pad0 must be +0x11");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, number) == 0x18, "HRilImsCallInfo.number must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, numberPresentation) == 0x20, "HRilImsCallInfo.numberPresentation must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, pad1) == 0x24, "HRilImsCallInfo.pad1 must be +0x24");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, name) == 0x28, "HRilImsCallInfo.name must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, namePresentation) == 0x30, "HRilImsCallInfo.namePresentation must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, callType) == 0x34, "HRilImsCallInfo.callType must be +0x34");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, callDomain) == 0x38, "HRilImsCallInfo.callDomain must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, isEConf) == 0x3c, "HRilImsCallInfo.isEConf must be +0x3c");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, srvType) == 0x40, "HRilImsCallInfo.srvType must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, imsDomain) == 0x44, "HRilImsCallInfo.imsDomain must be +0x44");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, rttState) == 0x48, "HRilImsCallInfo.rttState must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, rttChannelId) == 0x4c, "HRilImsCallInfo.rttChannelId must be +0x4c");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, rttMode) == 0x50, "HRilImsCallInfo.rttMode must be +0x50");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, pad2) == 0x54, "HRilImsCallInfo.pad2 must be +0x54");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, extras) == 0x58, "HRilImsCallInfo.extras must be +0x58");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, localCapsCount) == 0x60, "HRilImsCallInfo.localCapsCount must be +0x60");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, peerCapsCount) == 0x64, "HRilImsCallInfo.peerCapsCount must be +0x64");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, failCause) == 0x68, "HRilImsCallInfo.failCause must be +0x68");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, crsType) == 0x6c, "HRilImsCallInfo.crsType must be +0x6c");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, originalCallType) == 0x70, "HRilImsCallInfo.originalCallType must be +0x70");
DIJUN_STATIC_ASSERT(offsetof(HRilImsCallInfo, pad3) == 0x74, "HRilImsCallInfo.pad3 must be +0x74");

/* GetImsCapabilities response: 16 bytes (verified libhril_ext.z.so:0x3f01c & 0x3f2e4) */
typedef struct {
    int32_t imsCapabilityType; /* +0x00 */
    int32_t enable;            /* +0x04 */
    int32_t rat;               /* +0x08 */
    int32_t status;            /* +0x0c */
} HRilImsCapability;
DIJUN_STATIC_ASSERT(sizeof(HRilImsCapability) == 16, "HRilImsCapability must be 16 bytes");

/* ImsSrvStatusInd item: 56 bytes (0x38); list total 232 bytes (0xe8)
 * Verified in .115 libhril_ext.z.so (0x403b4..0x40470) & libtel_ims.z.so (0xf1fbc..0xf2cc4):
 *   +0x00 currSrvStatus, +0x04 callType (0=VOICE, 1=VT_TX, 10=SMS, 11=UT),
 *   +0x24 networkMode (14=LTE, 20=NR), +0x28 status (1=LIMITED, 2=FULL),
 *   validServiceNum MUST be 4 so libtel_ims loops 0..3 without zeroing items[0]. */
typedef struct {
    int32_t networkMode;   /* +0x00 (14=LTE, 20=NR) */
    int32_t status;        /* +0x04 (0=INACTIVE, 1=LIMITED, 2=FULL) */
    int32_t restrictCause; /* +0x08 */
    int32_t regState;      /* +0x0c (1=REGISTERED) */
} HRilImsStatusForAccTech;
DIJUN_STATIC_ASSERT(sizeof(HRilImsStatusForAccTech) == 16, "HRilImsStatusForAccTech must be 16 bytes");

typedef struct {
    int32_t currSrvStatus;                /* +0x00 */
    int32_t callType;                     /* +0x04 (HRilImsCallType: 0=VOICE, 1=VT_TX, 10=SMS, 11=UT) */
    int32_t network;                      /* +0x08 (14=LTE, 20=NR) */
    int32_t pad0;                         /* +0x0c */
    int32_t universal;                    /* +0x10 */
    int32_t pad1;                         /* +0x14 */
    const char *userdata;                 /* +0x18 */
    int32_t accTechNum;                   /* +0x20 (must be <= 1) */
    HRilImsStatusForAccTech accTech[1];   /* +0x24..+0x33 */
    int32_t pad2;                         /* +0x34 */
} HRilImsSrvStatusItem;
DIJUN_STATIC_ASSERT(sizeof(HRilImsSrvStatusItem) == 56, "HRilImsSrvStatusItem must be 56 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSrvStatusItem, currSrvStatus) == 0x00, "HRilImsSrvStatusItem.currSrvStatus must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSrvStatusItem, callType) == 0x04, "HRilImsSrvStatusItem.callType must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSrvStatusItem, accTechNum) == 0x20, "HRilImsSrvStatusItem.accTechNum must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSrvStatusItem, accTech) == 0x24, "HRilImsSrvStatusItem.accTech must be +0x24");

typedef struct {
    int32_t validServiceNum;              /* +0x00 (1..4) */
    int32_t pad0;                         /* +0x04 */
    HRilImsSrvStatusItem items[4];        /* +0x08..+0xe7 */
} HRilImsSrvStatusList;
DIJUN_STATIC_ASSERT(sizeof(HRilImsSrvStatusList) == 232, "HRilImsSrvStatusList must be 232 bytes (0xe8)");
DIJUN_STATIC_ASSERT(offsetof(HRilImsSrvStatusList, items) == 0x08, "HRilImsSrvStatusList.items must be +0x08");

/* 76 slots = 608 bytes (0x260): exact libhril_ext.z.so HRilImsReq function table */
typedef struct {
    void (*GetImsSwitch)(const ReqDataInfo *requestInfo);                                              /* [0] +0x00 */
    void (*SetImsSwitch)(const ReqDataInfo *requestInfo, int32_t imsSwitch);                           /* [1] +0x08 */
    void (*GetImsRegStatus)(const ReqDataInfo *requestInfo);                                           /* [2] +0x10 */
    void (*SetImsRegErrReport)(const ReqDataInfo *requestInfo, int32_t errReport);                     /* [3] +0x18 */
    void (*ImsDial)(const ReqDataInfo *requestInfo, const HRilImsDial *data, size_t dataLen);          /* [4] +0x20 */
    void (*ImsHangup)(const ReqDataInfo *requestInfo, const int32_t *callId, size_t dataLen);          /* [5] +0x28 */
    void (*ImsReject)(const ReqDataInfo *requestInfo);                                                 /* [6] +0x30 */
    void (*GetImsDomain)(const ReqDataInfo *requestInfo);                                              /* [7] +0x38 */
    void (*ImsRejectCallWithReason)(const ReqDataInfo *requestInfo, int32_t callIndex, int32_t reason); /* [8] +0x40 (0x342b0: w1=callIndex, w2=reason) */
    void (*ImsAnswer)(const ReqDataInfo *requestInfo, const int32_t *callType, size_t dataLen);        /* [9] +0x48 */
    void (*ImsSwitchWaitingOrHoldingAndActive)(const ReqDataInfo *requestInfo);                        /* [10] +0x50 */
    void (*SwitchImsWaitingOrHoldingAndActiveWithType)(const ReqDataInfo *requestInfo, int32_t type);  /* [11] +0x58 */
    void (*StartDtmf)(const ReqDataInfo *requestInfo, const char *dtmf, size_t len);                   /* [12] +0x60 */
    void (*SendDtmf)(const ReqDataInfo *requestInfo, const char *dtmf, size_t len);                    /* [13] +0x68 */
    void (*StopDtmf)(const ReqDataInfo *requestInfo);                                                  /* [14] +0x70 */
    void (*GetCurrentImsCalls)(const ReqDataInfo *requestInfo);                                        /* [15] +0x78 */
    void (*ImsSetMute)(const ReqDataInfo *requestInfo, int32_t mute);                                  /* [16] +0x80 */
    void (*SetImsCallWaiting)(const ReqDataInfo *requestInfo, int32_t activate, int32_t cls);          /* [17] +0x88 */
    void (*GetLastImsCallFailCause)(const ReqDataInfo *requestInfo);                                   /* [18] +0x90 */
    void (*GetImsSmsConfig)(const ReqDataInfo *requestInfo);                                           /* [19] +0x98 (verified libhril_ext.z.so:0x34538) */
    void (*SetImsSmsConfig)(const ReqDataInfo *requestInfo, int32_t enable);                           /* [20] +0xa0 (verified libhril_ext.z.so:0x346b8) */
    void (*SendImsSms)(const ReqDataInfo *requestInfo, const HRilImsSmsMessage *data, size_t dataLen); /* [21] +0xa8 (verified libhril_ext.z.so:0x34d68) */
    void (*GetImsImpu)(const ReqDataInfo *requestInfo, int32_t type);                                  /* [22] +0xb0 */
    void *reserved23;                                                                                  /* [23] +0xb8 */
    void (*SetClir)(const ReqDataInfo *requestInfo, int32_t action);                                   /* [24] +0xc0 */
    void *reserved25[7];                                                                               /* [25..31] +0xc8..+0xf8 */
    void (*Conference)(const ReqDataInfo *requestInfo);                                                /* [32] +0x100 */
    void *reserved33[2];                                                                               /* [33..34] +0x108..+0x110 */
    void (*SetImsvtCapability)(const ReqDataInfo *requestInfo, int32_t cap1, int32_t cap2);            /* [35] +0x118 (verified libhril_ext.z.so:0x35df0) */
    void *reserved36[3];                                                                               /* [36..38] +0x120..+0x130 */
    void (*GetVolteDomain)(const ReqDataInfo *requestInfo);                                            /* [39] +0x138 */
    void (*GetVolteImpi)(const ReqDataInfo *requestInfo);                                              /* [40] +0x140 */
    void *reserved41;                                                                                  /* [41] +0x148 */
    void (*HangupForegroundResumeBackground)(const ReqDataInfo *requestInfo);                          /* [42] +0x150 */
    void (*HangupWaitingOrBackground)(const ReqDataInfo *requestInfo);                                 /* [43] +0x158 */
    void *reserved44[2];                                                                               /* [44..45] +0x160..+0x168 */
    void (*RejCall)(const ReqDataInfo *requestInfo, const int32_t *data, size_t dataLen);              /* [46] +0x170 */
    void *reserved47[4];                                                                               /* [47..50] +0x178..+0x190 */
    void (*SetServiceForSms)(const ReqDataInfo *requestInfo, const int32_t *data, size_t dataLen);     /* [51] +0x198 (verified libhril_ext.z.so:0x39508) */
    void (*SetLongMessage)(const ReqDataInfo *requestInfo, const int32_t *data, size_t dataLen);       /* [52] +0x1a0 (verified libhril_ext.z.so:0x396b4) */
    void *reserved53[2];                                                                               /* [53..54] +0x1a8..+0x1b0 */
    void (*ImsGetClir)(const ReqDataInfo *requestInfo);                                                /* [55] +0x1b8 */
    void (*ImsRegister)(const ReqDataInfo *requestInfo);                                               /* [56] +0x1c0 */
    void *reserved57[5];                                                                               /* [57..61] +0x1c8..+0x1e8 */
    void (*ImsGetDmSms)(const ReqDataInfo *requestInfo);                                               /* [62] +0x1f0 (verified libhril_ext.z.so:0x3a774) */
    void (*ImsSetDmSms)(const ReqDataInfo *requestInfo, const char *sms, size_t len);                  /* [63] +0x1f8 (verified libhril_ext.z.so:0x3a8f4) */
    void *reserved64[3];                                                                               /* [64..66] +0x200..+0x210 */
    void (*ImsSetVideoRingBackToneSwitch)(const ReqDataInfo *requestInfo, const int32_t *data, size_t dataLen); /* [67] +0x218 (verified libhril_ext.z.so:0x32c4c) */
    void (*ImsSetNewCallSwitch)(const ReqDataInfo *requestInfo, int32_t enable);                       /* [68] +0x220 (verified .115 libhril_ext.z.so:0x32df8, reqId=0xbff=3071 -> CommonResponse) */
    void (*GetImsCapabilities)(const ReqDataInfo *requestInfo);                                        /* [69] +0x228 */
    void (*ImsSetRttSwitch)(const ReqDataInfo *requestInfo, const int32_t *rttSwitch);                 /* [70] +0x230 (verified .115 libhril_ext.z.so:0x3b174) */
    void *reserved71;                                                                                  /* [71] +0x238 */
    void (*ImsAnswerVideo)(const ReqDataInfo *requestInfo, const int32_t *params);                     /* [72] +0x240 */
    void (*SwitchImsVideoWaitingOrHoldingAndActive)(const ReqDataInfo *requestInfo, const int32_t *params); /* [73] +0x248 */
    void *reserved74;                                                                                  /* [74] +0x250 */
    void (*GetVonrSwitch)(const ReqDataInfo *requestInfo);                                             /* [75] +0x258 */
} HRilImsReq;
DIJUN_STATIC_ASSERT(sizeof(HRilImsReq) == 608, "HRilImsReq must be 608 bytes (76 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsSwitch) == 0x00, "HRilImsReq.GetImsSwitch must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetImsSwitch) == 0x08, "HRilImsReq.SetImsSwitch must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsRegStatus) == 0x10, "HRilImsReq.GetImsRegStatus must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetImsRegErrReport) == 0x18, "HRilImsReq.SetImsRegErrReport must be +0x18");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsDial) == 0x20, "HRilImsReq.ImsDial must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsHangup) == 0x28, "HRilImsReq.ImsHangup must be +0x28");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsReject) == 0x30, "HRilImsReq.ImsReject must be +0x30");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsDomain) == 0x38, "HRilImsReq.GetImsDomain must be +0x38");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsRejectCallWithReason) == 0x40, "HRilImsReq.ImsRejectCallWithReason must be +0x40");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsAnswer) == 0x48, "HRilImsReq.ImsAnswer must be +0x48");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSwitchWaitingOrHoldingAndActive) == 0x50, "HRilImsReq.ImsSwitchWaitingOrHoldingAndActive must be +0x50");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, StartDtmf) == 0x60, "HRilImsReq.StartDtmf must be +0x60");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SendDtmf) == 0x68, "HRilImsReq.SendDtmf must be +0x68");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, StopDtmf) == 0x70, "HRilImsReq.StopDtmf must be +0x70");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetCurrentImsCalls) == 0x78, "HRilImsReq.GetCurrentImsCalls must be +0x78");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSetMute) == 0x80, "HRilImsReq.ImsSetMute must be +0x80");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsSmsConfig) == 0x98, "HRilImsReq.GetImsSmsConfig must be +0x98");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetImsSmsConfig) == 0xa0, "HRilImsReq.SetImsSmsConfig must be +0xa0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SendImsSms) == 0xa8, "HRilImsReq.SendImsSms must be +0xa8");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsImpu) == 0xb0, "HRilImsReq.GetImsImpu must be +0xb0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetClir) == 0xc0, "HRilImsReq.SetClir must be +0xc0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, Conference) == 0x100, "HRilImsReq.Conference must be +0x100");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetImsvtCapability) == 0x118, "HRilImsReq.SetImsvtCapability must be +0x118");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetVolteDomain) == 0x138, "HRilImsReq.GetVolteDomain must be +0x138");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetVolteImpi) == 0x140, "HRilImsReq.GetVolteImpi must be +0x140");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSetNewCallSwitch) == 0x220, "HRilImsReq.ImsSetNewCallSwitch must be +0x220");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, HangupForegroundResumeBackground) == 0x150, "HRilImsReq.HangupForegroundResumeBackground must be +0x150");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, HangupWaitingOrBackground) == 0x158, "HRilImsReq.HangupWaitingOrBackground must be +0x158");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, RejCall) == 0x170, "HRilImsReq.RejCall must be +0x170");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetServiceForSms) == 0x198, "HRilImsReq.SetServiceForSms must be +0x198");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SetLongMessage) == 0x1a0, "HRilImsReq.SetLongMessage must be +0x1a0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsGetClir) == 0x1b8, "HRilImsReq.ImsGetClir must be +0x1b8");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsRegister) == 0x1c0, "HRilImsReq.ImsRegister must be +0x1c0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsGetDmSms) == 0x1f0, "HRilImsReq.ImsGetDmSms must be +0x1f0");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSetDmSms) == 0x1f8, "HRilImsReq.ImsSetDmSms must be +0x1f8");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSetVideoRingBackToneSwitch) == 0x218, "HRilImsReq.ImsSetVideoRingBackToneSwitch must be +0x218");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetImsCapabilities) == 0x228, "HRilImsReq.GetImsCapabilities must be +0x228");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsSetRttSwitch) == 0x230, "HRilImsReq.ImsSetRttSwitch must be +0x230");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, ImsAnswerVideo) == 0x240, "HRilImsReq.ImsAnswerVideo must be +0x240");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, SwitchImsVideoWaitingOrHoldingAndActive) == 0x248, "HRilImsReq.SwitchImsVideoWaitingOrHoldingAndActive must be +0x248");
DIJUN_STATIC_ASSERT(offsetof(HRilImsReq, GetVonrSwitch) == 0x258, "HRilImsReq.GetVonrSwitch must be +0x258");

/* GetSimMatchedFileFromRilCacheResponse payload: 24 bytes
 * Verified .115 libhril_ext.z.so (0x5d08c..0x5d184), libbalong-ril.z.so (0x164558),
 * and libtelephony_ext_service.z.so::SimFileExt::GetCachedFileResult (0x222eb4):
 *   result(+0x00)==0 -> SimFileExt invokes ExecutOriginalSimIoRequest(fileId(+0x04), eventId)
 *   result(+0x00)!=0 -> SimFileExt uses sw1(+0x08), sw2(+0x0c), response(+0x10) directly */
typedef struct {
    int32_t result;          /* +0x00: 0 = cache miss fallback, 1 = cache hit */
    int32_t fileId;          /* +0x04: echoed EF ID (e.g. 0x6FAD) */
    int32_t sw1;             /* +0x08 */
    int32_t sw2;             /* +0x0c */
    const char *response;    /* +0x10 */
} HRilSimMatchedFileResponse;
DIJUN_STATIC_ASSERT(sizeof(HRilSimMatchedFileResponse) == 24, "HRilSimMatchedFileResponse must be 24 bytes (0x18)");
DIJUN_STATIC_ASSERT(offsetof(HRilSimMatchedFileResponse, result) == 0x00, "HRilSimMatchedFileResponse.result must be +0x00");
DIJUN_STATIC_ASSERT(offsetof(HRilSimMatchedFileResponse, fileId) == 0x04, "HRilSimMatchedFileResponse.fileId must be +0x04");
DIJUN_STATIC_ASSERT(offsetof(HRilSimMatchedFileResponse, sw1) == 0x08, "HRilSimMatchedFileResponse.sw1 must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilSimMatchedFileResponse, sw2) == 0x0c, "HRilSimMatchedFileResponse.sw2 must be +0x0c");
DIJUN_STATIC_ASSERT(offsetof(HRilSimMatchedFileResponse, response) == 0x10, "HRilSimMatchedFileResponse.response must be +0x10");

/* SetTime payload: 24 bytes (3 C-strings read at libhril_ext.z.so:0x71c40..0x71c74) */
typedef struct {
    const char *str0;        /* +0x00 */
    const char *str1;        /* +0x08 */
    const char *str2;        /* +0x10 */
} HRilSetTimeInfo;
DIJUN_STATIC_ASSERT(sizeof(HRilSetTimeInfo) == 24, "HRilSetTimeInfo must be 24 bytes (0x18)");

/* 44 slots = 352 bytes (verified libhril_ext.z.so::HRilCard) */
typedef struct {
    void *reserved0;                                                                         /* [0] +0x00 */
    void (*GetIccid)(const ReqDataInfo *requestInfo);                                        /* [1] +0x08 (0x58b30) */
    void *reserved2[7];                                                                      /* [2..8] +0x10..+0x40 */
    void (*GetSimMatchedFileFromRilCache)(const ReqDataInfo *requestInfo, int32_t fileId);   /* [9] +0x48 (0x59758) */
    void *reserved10[34];                                                                    /* [10..43] +0x50..+0x158 */
} HRilCardReq;
DIJUN_STATIC_ASSERT(sizeof(HRilCardReq) == 352, "HRilCardReq must be 352 bytes (44 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilCardReq, GetIccid) == 0x08, "HRilCardReq.GetIccid must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilCardReq, GetSimMatchedFileFromRilCache) == 0x48, "HRilCardReq.GetSimMatchedFileFromRilCache must be +0x48");

/* 20 slots = 160 bytes (verified libhril_ext.z.so::HRilBooster) */
typedef struct {
    void (*SendBoosterRaw)(const ReqDataInfo *requestInfo, const uint8_t *data, uint32_t len); /* [0] +0x00 (0x52e48) */
    void *reserved1[19];                                                                       /* [1..19] +0x08..+0x98 */
} HRilDataServiceReq;
DIJUN_STATIC_ASSERT(sizeof(HRilDataServiceReq) == 160, "HRilDataServiceReq must be 160 bytes (20 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilDataServiceReq, SendBoosterRaw) == 0x00, "HRilDataServiceReq.SendBoosterRaw must be +0x00");

/* 31 slots = 248 bytes (verified libhril_ext.z.so::HRilNetwork) */
typedef struct {
    void *reserved0[20];                                                                       /* [0..19] +0x00..+0x98 */
    void (*SetTime)(const ReqDataInfo *requestInfo, const HRilSetTimeInfo *data);             /* [20] +0xa0 (0x71b38) */
    void *reserved21[10];                                                                      /* [21..30] +0xa8..+0xf0 */
} HRilNetworkExtReq;
DIJUN_STATIC_ASSERT(sizeof(HRilNetworkExtReq) == 248, "HRilNetworkExtReq must be 248 bytes (31 slots)");
DIJUN_STATIC_ASSERT(offsetof(HRilNetworkExtReq, SetTime) == 0xa0, "HRilNetworkExtReq.SetTime must be +0xa0");

/* 88-byte top-level HRilOpsExt struct (verified libhril_ext.z.so::HRilRegOpsExt 0x4ef24..0x4f030) */
typedef struct {
    int32_t version;                          /* +0x00 */
    int32_t pad0;                             /* +0x04 */
    const HRilImsReq *imsOps;                 /* +0x08 (RegisterImsFuncs) */
    const HRilDataServiceReq *dataServiceOps; /* +0x10 (RegisterDataServiceFuncs) */
    const void *chrOps;                       /* +0x18 */
    const HRilCardReq *cardOps;               /* +0x20 (RegisterCardFuncs) */
    const void *distributedOps;               /* +0x28 */
    const HRilNetworkExtReq *networkExtOps;   /* +0x30 (RegisterNetworkFuncs) */
    const void *rfOps;                        /* +0x38 */
    const void *modemExtOps;                  /* +0x40 */
    const void *satelliteOps;                 /* +0x48 */
    const void *d2daOps;                      /* +0x50 */
} HRilOpsExt;
DIJUN_STATIC_ASSERT(sizeof(HRilOpsExt) == 88, "HRilOpsExt must be 88 bytes (0x58)");
DIJUN_STATIC_ASSERT(offsetof(HRilOpsExt, imsOps) == 0x08, "HRilOpsExt.imsOps must be +0x08");
DIJUN_STATIC_ASSERT(offsetof(HRilOpsExt, dataServiceOps) == 0x10, "HRilOpsExt.dataServiceOps must be +0x10");
DIJUN_STATIC_ASSERT(offsetof(HRilOpsExt, cardOps) == 0x20, "HRilOpsExt.cardOps must be +0x20");
DIJUN_STATIC_ASSERT(offsetof(HRilOpsExt, networkExtOps) == 0x30, "HRilOpsExt.networkExtOps must be +0x30");

/* Extension entry point loaded via dlsym(handle, "RilInitOpsExt") in libhril_hdf_ext.z.so */
const HRilOpsExt *RilInitOpsExt(const struct HRilReportExt *reportOpsExt);

/* Optional host/test lifecycle & audio in-call state callback hooks */
typedef void (*DijunAudioCallStateHookFn)(int32_t slotId, int32_t inCall, int32_t voiceDomain);
void DijunRilRegisterAudioCallHook(DijunAudioCallStateHookFn fn);
void DijunRilVendorShutdown(void);
int DijunRilDebugTriggerUnsol(int32_t slotId, uint16_t evtOpcode, const char *extra);
int DijunRilDebugSetSimState(int32_t slotId, int32_t simState, const char *iccid, const char *imsi,
                             const char *opLong, const char *opShort, const char *opNum);
int DijunRilQueryBackendStatus(int32_t slotId, int32_t *outMode, int32_t *outSimState,
                               char *outBaseband, size_t bbCap, char *outImei, size_t imeiCap);

#ifdef __cplusplus
}
#endif

#endif /* HRIL_DIJUN_ABI_H */
