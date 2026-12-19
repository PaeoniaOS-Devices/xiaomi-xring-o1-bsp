/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RIL_WIRE_PROTOCOL_H
#define RIL_WIRE_PROTOCOL_H

/* ============================================================================
 * Wire Protocol for `/dev/unix/socket/dijun/ril.v1` (Subsystem W4 = 5)
 *
 * Carried inside `dijun_sc_hdr24` (24-byte `SOCK_SEQPACKET` header, zero
 * embedded pointers, explicit slotId=0,1 dual-SIM routing).
 * M6 upgrade adds backend status telemetry, raw AT probe, and virtual SIM
 * state-machine debug transitions while preserving 100% M4 wire compatibility.
 * ============================================================================ */

#include <stdint.h>
#include "dijun_sidecar_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

enum dijun_ril_opcode {
    /* Handshake / Modem */
    DIJUN_RIL_OP_HELLO                  = 0x0001,
    DIJUN_RIL_OP_SET_RADIO_STATE        = 0x0100,
    DIJUN_RIL_OP_GET_RADIO_STATE        = 0x0101,
    DIJUN_RIL_OP_GET_IMEI               = 0x0102,
    DIJUN_RIL_OP_GET_IMEISV             = 0x0103,
    DIJUN_RIL_OP_GET_BASEBAND_VERSION   = 0x0104,
    DIJUN_RIL_OP_GET_VOICE_RADIO_TECH   = 0x0105,
    DIJUN_RIL_OP_SHUTDOWN               = 0x0106,
    DIJUN_RIL_OP_GET_BACKEND_STATUS     = 0x0107,
    DIJUN_RIL_OP_RAW_AT_EXEC            = 0x0108,
    DIJUN_RIL_OP_GET_MEID               = 0x0109,

    /* SIM */
    DIJUN_RIL_OP_GET_SIM_STATUS         = 0x0200,
    DIJUN_RIL_OP_GET_IMSI               = 0x0201,
    DIJUN_RIL_OP_SET_ACTIVE_SIM         = 0x0202,
    DIJUN_RIL_OP_UNLOCK_PIN             = 0x0203,
    DIJUN_RIL_OP_GET_SIM_IO             = 0x0204,
    DIJUN_RIL_OP_GET_SIM_LOCK_STATUS    = 0x0205,
    DIJUN_RIL_OP_GET_ICCID              = 0x0206,
    DIJUN_RIL_OP_GET_SIM_MATCHED_FILE   = 0x0207,
    /* MOD11-W4: Physical eUICC / OMAPI ISO-7816 Logical Channel APDU */
    DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL   = 0x0210,
    DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL  = 0x0211,
    DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL  = 0x0212,

    /* Network (5G NR SA/NSA + Signal + Operator + Ext SetTime) */
    DIJUN_RIL_OP_GET_SIGNAL_STRENGTH       = 0x0300,
    DIJUN_RIL_OP_GET_CS_REG_STATUS         = 0x0301,
    DIJUN_RIL_OP_GET_PS_REG_STATUS         = 0x0302,
    DIJUN_RIL_OP_GET_OPERATOR_INFO         = 0x0303,
    DIJUN_RIL_OP_GET_PREFERRED_NETWORK     = 0x0304,
    DIJUN_RIL_OP_SET_PREFERRED_NETWORK     = 0x0305,
    DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE = 0x0306,
    DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE = 0x0307,
    DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS    = 0x0308,
    DIJUN_RIL_OP_SET_NR_OPTION_MODE        = 0x0309,
    DIJUN_RIL_OP_GET_NR_OPTION_MODE        = 0x030A,
    DIJUN_RIL_OP_GET_NR_SSB_ID             = 0x030B,
    DIJUN_RIL_OP_SET_TIME                  = 0x030C,
    DIJUN_RIL_OP_GET_CELL_INFO             = 0x030D,
    DIJUN_RIL_OP_SET_DEVICE_STATE          = 0x030E,
    DIJUN_RIL_OP_GET_PHY_CHNL_CFG          = 0x030F,
    DIJUN_RIL_OP_SET_NOTIFICATION_FILTER   = 0x0310,

    /* Data (PDP / ccmni* / wwan* / Booster) */
    DIJUN_RIL_OP_SET_INIT_APN           = 0x0400,
    DIJUN_RIL_OP_ACTIVATE_PDP           = 0x0401,
    DIJUN_RIL_OP_DEACTIVATE_PDP         = 0x0402,
    DIJUN_RIL_OP_GET_PDP_LIST           = 0x0403,
    DIJUN_RIL_OP_SET_DATA_PERMITTED     = 0x0404,
    DIJUN_RIL_OP_SEND_BOOSTER_RAW       = 0x0405,
    DIJUN_RIL_OP_SET_LINK_BW_RULE       = 0x0406,
    DIJUN_RIL_OP_SET_DATA_PROFILE       = 0x0407,
    DIJUN_RIL_OP_GET_DUALSIM_POLICY_STATUS = 0x0408,

    /* Voice / IMS VoNR / VoLTE */
    DIJUN_RIL_OP_GET_CALL_LIST          = 0x0500,
    DIJUN_RIL_OP_DIAL                   = 0x0501,
    DIJUN_RIL_OP_HANGUP                 = 0x0502,
    DIJUN_RIL_OP_REJECT                 = 0x0503,
    DIJUN_RIL_OP_ANSWER                 = 0x0504,
    DIJUN_RIL_OP_SET_MUTE               = 0x0505,
    DIJUN_RIL_OP_GET_MUTE               = 0x0506,
    DIJUN_RIL_OP_SET_VONR_SWITCH        = 0x0507,
    DIJUN_RIL_OP_GET_VONR_SWITCH        = 0x0508,
    DIJUN_RIL_OP_IMS_GET_SWITCH         = 0x0509,
    DIJUN_RIL_OP_IMS_SET_SWITCH         = 0x050A,
    DIJUN_RIL_OP_IMS_GET_REG_STATUS     = 0x050B,
    DIJUN_RIL_OP_IMS_GET_CAPABILITIES   = 0x050C,
    DIJUN_RIL_OP_IMS_DIAL               = 0x050D,
    DIJUN_RIL_OP_IMS_GET_CALL_LIST      = 0x050E,
    DIJUN_RIL_OP_IMS_ANSWER             = 0x050F,
    DIJUN_RIL_OP_IMS_REJECT             = 0x0510,
    DIJUN_RIL_OP_IMS_HANGUP             = 0x0511,
    DIJUN_RIL_OP_IMS_HOLD_SWITCH        = 0x0512,
    DIJUN_RIL_OP_IMS_SEND_DTMF          = 0x0513,
    DIJUN_RIL_OP_IMS_GET_SMS_CONFIG     = 0x0514,
    DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH = 0x0515,
    DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY  = 0x0516,
    DIJUN_RIL_OP_SEND_DTMF              = 0x0517,
    DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE    = 0x0518,
    DIJUN_RIL_OP_IMS_SET_MUTE           = 0x0519,
    DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE    = 0x051A,
    DIJUN_RIL_OP_HOLD_SWITCH_CS         = 0x051B,
    DIJUN_RIL_OP_IMS_GET_IMPU           = 0x051C,
    DIJUN_RIL_OP_IMS_GET_IMPI           = 0x051D,

    /* SMS */
    DIJUN_RIL_OP_SEND_GSM_SMS           = 0x0600,
    DIJUN_RIL_OP_SEND_SMS_ACK           = 0x0601,
    DIJUN_RIL_OP_GET_SMSC_ADDR          = 0x0602,
    DIJUN_RIL_OP_SET_SMSC_ADDR          = 0x0603,
    DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE   = 0x0604,
    DIJUN_RIL_OP_SEND_IMS_SMS           = 0x0605,
    DIJUN_RIL_OP_SEND_CDMA_SMS          = 0x0606,
    DIJUN_RIL_OP_SEND_CDMA_SMS_ACK      = 0x0607,
    DIJUN_RIL_OP_SET_IMS_SMS_CONFIG     = 0x0608,
    DIJUN_RIL_OP_SET_CB_CONFIG          = 0x0609,
    DIJUN_RIL_OP_GET_CB_CONFIG          = 0x060A,
    DIJUN_RIL_OP_SET_CDMA_CB_CONFIG     = 0x060B,
    DIJUN_RIL_OP_GET_CDMA_CB_CONFIG     = 0x060C,

    /* Unsolicited notifications (Server -> Client, DIJUN_SC_FLAG_EVT) */
    DIJUN_RIL_EVT_RADIO_STATE_CHANGED   = 0x8100,
    DIJUN_RIL_EVT_SIM_STATUS_CHANGED    = 0x8200,
    DIJUN_RIL_EVT_NET_REG_CHANGED       = 0x8300,
    DIJUN_RIL_EVT_SIGNAL_CHANGED        = 0x8301,
    DIJUN_RIL_EVT_CELL_INFO_CHANGED     = 0x8302,
    DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED  = 0x8303,
    DIJUN_RIL_EVT_DATA_CALL_CHANGED     = 0x8400,
    DIJUN_RIL_EVT_CALL_STATE_CHANGED    = 0x8500,
    DIJUN_RIL_EVT_IMS_REG_CHANGED       = 0x8501,
    DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED = 0x8502,
    DIJUN_RIL_EVT_IMS_RING              = 0x8503,
    DIJUN_RIL_EVT_IMS_SRV_STATUS        = 0x8504,
    DIJUN_RIL_EVT_IMS_RINGBACK_TONE     = 0x8505,
    DIJUN_RIL_EVT_NEW_SMS               = 0x8600,
    DIJUN_RIL_EVT_SMS_STATUS_REPORT     = 0x8601,
    DIJUN_RIL_EVT_NEW_CDMA_SMS          = 0x8602,
    DIJUN_RIL_EVT_NEW_SMS_ON_SIM        = 0x8603,
    DIJUN_RIL_EVT_CB_REPORT             = 0x8604,

    /* Deterministic test triggers for host ASan E2E verification */
    DIJUN_RIL_OP_DEBUG_TRIGGER_UNSOL    = 0x0F00,
    DIJUN_RIL_OP_DEBUG_SET_SIM_STATE    = 0x0F01,
    DIJUN_RIL_OP_DEBUG_INJECT_DDS_FAIL  = 0x0F02,
};

enum dijun_ril_backend_mode {
    DIJUN_BACKEND_UNAVAILABLE = 0,
    DIJUN_BACKEND_AIDL_V3     = 1,
    DIJUN_BACKEND_AT_DIRECT   = 2,
    DIJUN_BACKEND_MOCK        = 3,
};

/* Common 16-byte request prefix correlating HRIL ReqDataInfo */
struct dijun_ril_req_base {
    int32_t slot_id;     /* 0 or 1 */
    int32_t ril_serial;  /* ReqDataInfo.serial */
    int32_t ril_request; /* ReqDataInfo.request */
    int32_t arg0;        /* optional scalar argument */
};

struct dijun_ril_set_radio_req {
    struct dijun_ril_req_base base;
    int32_t fun;
    int32_t rst;
};

struct dijun_ril_set_sim_req {
    struct dijun_ril_req_base base;
    int32_t index;
    int32_t enable;
};

struct dijun_ril_sim_io_req {
    struct dijun_ril_req_base base;
    int32_t command;
    int32_t file_id;
    int32_t p1;
    int32_t p2;
    int32_t p3;
    int32_t reserved;
    char path[64];
    char data[256];
    char pin2[32];
    char aid[64];
};

struct dijun_ril_sim_lock_req {
    struct dijun_ril_req_base base;
    int32_t mode;
    int32_t service_class;
    char fac[16];
    char passwd[32];
};

struct dijun_ril_activate_pdp_req {
    struct dijun_ril_req_base base;
    int32_t cid;
    int32_t rat;
    int32_t auth_type;
    int32_t roaming_enable;
    char apn[64];
    char protocol[16];
    char username[64];
    char password[64];
};

#define DIJUN_RIL_MAX_DATA_PROFILES 6
struct dijun_ril_data_profile_item_wire {
    int32_t profile_id;
    int32_t auth_type;
    int32_t apn_types_bitmap;
    int32_t flags; /* bit0=preferred, bit1=persistent */
    char apn[64];
    char protocol[16];
    char username[64];
    char password[64];
};

struct dijun_ril_set_data_profile_req {
    struct dijun_ril_req_base base;
    uint32_t count;
    uint32_t reserved;
    struct dijun_ril_data_profile_item_wire items[DIJUN_RIL_MAX_DATA_PROFILES];
};

struct dijun_ril_dial_req {
    struct dijun_ril_req_base base;
    int32_t clir;
    int32_t reserved;
    char address[64];
};

struct dijun_ril_sms_req {
    struct dijun_ril_req_base base;
    char smsc_pdu[64];
    char pdu[560];
    int32_t tech;        /* 0=auto/3GPP, 1=3GPP, 2=3GPP2 (CDMA) */
    int32_t retry;       /* 0=initial, 1=retry */
    int32_t msg_ref;
    int32_t expect_more; /* 1 for SendSmsMoreMode / SendCdmaSmsExpectMore */
};

struct dijun_ril_sms_ack_req {
    struct dijun_ril_req_base base;
    int32_t success;     /* 1 = ACK OK, 0 = RP-ERROR/NACK */
    int32_t cause;       /* TP-FCS / CDMA errorClass/causeCode */
    int32_t is_cdma;     /* 0 = auto/GSM, 1 = CDMA explicit */
    int32_t reserved;
};

struct dijun_ril_trigger_unsol_req {
    struct dijun_ril_req_base base;
    uint16_t target_evt_opcode;
    uint16_t reserved;
    char extra[560];
};

struct dijun_ril_raw_at_req {
    struct dijun_ril_req_base base;
    char cmd[128];
};

struct dijun_ril_debug_sim_req {
    struct dijun_ril_req_base base;
    int32_t sim_state; /* 0=ABSENT, 1=READY (OHOS HRilSimState) */
    int32_t sim_type;  /* 0=UNKNOWN, 2=USIM */
    char iccid[32];
    char imsi[32];
    char op_long[64];
    char op_short[32];
    char op_num[16];
};

/* Common 16-byte response/event prefix */
struct dijun_ril_resp_base {
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t hril_error;  /* HRilErrNumber (0 = HRIL_ERR_SUCCESS) */
};

struct dijun_ril_scalar_msg {
    struct dijun_ril_resp_base base;
    int32_t value0;
    int32_t value1;
};

struct dijun_ril_string_msg {
    struct dijun_ril_resp_base base;
    char text[128];
};

struct dijun_ril_raw_at_resp {
    struct dijun_ril_resp_base base;
    int32_t at_rc;
    int32_t reserved;
    char response[512];
};

struct dijun_ril_backend_status_msg {
    struct dijun_ril_resp_base base;
    int32_t backend_mode;
    int32_t aidl_ready;
    int32_t at_ready;
    int32_t rild_pid;
    int32_t radio_state[2];
    int32_t sim_state[2];
    char at_dev_path[64];
    char baseband[96];
    char imei[32];
    char imei_slot1[32];
    int32_t t2_rf_present;
    int32_t t2_gpio_count;
    uint32_t t2_gpio_mask;
    int32_t sar_hx9035_present;
    int32_t sar_near_state;
    int32_t sar_tx_power_backoff;
};

struct dijun_ril_sim_status_msg {
    struct dijun_ril_resp_base base;
    int32_t index;
    int32_t sim_type;
    int32_t sim_state;
    int32_t reserved;
    char iccid[32];
};

struct dijun_ril_sim_io_resp {
    struct dijun_ril_resp_base base;
    int32_t sw1;
    int32_t sw2;
    char response[544];
    int32_t hit;     /* 1 = valid cache hit, 0 = miss fallback to standard GetSimIO */
    int32_t file_id; /* echoed EF ID (e.g. 0x6FAD) */
};

struct dijun_ril_operator_msg {
    struct dijun_ril_resp_base base;
    char long_name[64];
    char short_name[32];
    char numeric[16];
};

struct dijun_ril_reg_status_msg {
    struct dijun_ril_resp_base base;
    int32_t notify_mode;
    int32_t reg_status;
    int32_t lac_code;
    int32_t radio_technology;
    int64_t cell_id;
    int32_t is_dc_nr_restricted;
    int32_t is_endc_available;
    int32_t is_nr_available;
    int32_t reserved;
};

struct dijun_ril_signal_msg {
    struct dijun_ril_resp_base base;
    int32_t gw_rxlev;
    int32_t gw_ber;
    int32_t cdma_rssi;
    int32_t cdma_ecno;
    int32_t wcdma_rxlev;
    int32_t wcdma_ecio;
    int32_t wcdma_rscp;
    int32_t wcdma_ber;
    int32_t lte_rxlev;
    int32_t lte_rsrp;
    int32_t lte_rsrq;
    int32_t lte_snr;
    int32_t tdscdma_rscp;
    int32_t nr_rsrp;
    int32_t nr_rsrq;
    int32_t nr_sinr;
};

struct dijun_ril_pdp_item_wire {
    int32_t reason;
    int32_t retry_time;
    int32_t cid;
    int32_t active;
    int32_t mtu;
    int32_t pdu_session_id;
    char type[16];
    char net_port_name[16];
    char address[96];
    char dns[96];
    char dns_sec[96];
    char gateway[64];
    char pcscf_prim[64];
    char pcscf_sec[64];
};

#define DIJUN_RIL_MAX_PDP_ITEMS 4
struct dijun_ril_pdp_list_msg {
    struct dijun_ril_resp_base base;
    uint32_t count;
    uint32_t reserved;
    struct dijun_ril_pdp_item_wire items[DIJUN_RIL_MAX_PDP_ITEMS];
};

struct dijun_ril_call_item_wire {
    int32_t index;
    int32_t dir;
    int32_t state;
    int32_t mode;
    int32_t mpty;
    int32_t voice_domain;
    int32_t call_type;
    int32_t toa_type;
    char number[64];
    char alpha[64];
};

#define DIJUN_RIL_MAX_CALL_ITEMS 8
struct dijun_ril_call_list_msg {
    struct dijun_ril_resp_base base;
    uint32_t count;
    uint32_t reserved;
    struct dijun_ril_call_item_wire items[DIJUN_RIL_MAX_CALL_ITEMS];
};

struct dijun_ril_sms_resp_msg {
    struct dijun_ril_resp_base base;
    int32_t msg_ref;
    int32_t err_code;
    char pdu[560];
};

struct dijun_ril_unsol_sms_msg {
    struct dijun_ril_resp_base base;
    int32_t sms_type;    /* 0=GSM, 1=CDMA, 2=STATUS_REPORT, 3=ON_SIM */
    int32_t sim_index;   /* SIM record index for NEW_SMS_ON_SIM */
    char text[560];
};

struct dijun_ril_smsc_req {
    struct dijun_ril_req_base base;
    int32_t tosca;
    int32_t reserved;
    char address[64];
};

struct dijun_ril_smsc_msg {
    struct dijun_ril_resp_base base;
    int32_t tosca;
    int32_t reserved;
    char address[64];
};

struct dijun_ril_set_net_sel_req {
    struct dijun_ril_req_base base;
    int32_t select_mode;
    int32_t reserved;
    char oper[32];
};

#define DIJUN_RIL_MAX_OPER_ITEMS 16
struct dijun_ril_oper_item_wire {
    char long_name[48];
    char short_name[24];
    char numeric[16];
    int32_t status;
    int32_t rat;
};

struct dijun_ril_oper_list_msg {
    struct dijun_ril_resp_base base;
    int32_t count;
    int32_t reserved;
    struct dijun_ril_oper_item_wire items[DIJUN_RIL_MAX_OPER_ITEMS];
};

struct dijun_ril_route_mode_anchor_noop;

#define DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP 0x40000000

/* OpenHarmony ImsRegTech wire convention (must NEVER be confused with AOSP 1=LTE, 2=NR!) */
#define DIJUN_IMS_REG_TECH_NONE   0
#define DIJUN_IMS_REG_TECH_LTE    1
#define DIJUN_IMS_REG_TECH_IWLAN  2
#define DIJUN_IMS_REG_TECH_NR     3

struct dijun_ril_ims_reg_msg {
    struct dijun_ril_resp_base base;
    int32_t is_registered; /* 0 = unregistered, 1 = registered */
    int32_t reg_tech;      /* DIJUN_IMS_REG_TECH_*: 0=NONE, 1=LTE, 2=IWLAN, 3=NR */
    union {
        int32_t service_flags; /* bit0=voice, bit1=video, bit2=sms, bit3=ut */
        int32_t srv_status;
    };
    int32_t error_code;
};

struct dijun_ril_ims_dial_req {
    struct dijun_ril_req_base base;
    int32_t clir;
    int32_t is_rtt;
    int32_t call_type;
    int32_t reserved;
    char address[64];
};

struct dijun_ril_ims_dtmf_req {
    struct dijun_ril_req_base base;
    int32_t call_id;
    int32_t action;
    char dtmf_char[8];
};

struct dijun_ril_dtmf_req {
    struct dijun_ril_req_base base;
    int32_t call_id;
    int32_t action; /* 0=send/pulse, 1=start, 2=stop */
    int32_t on_ms;
    int32_t off_ms;
    char digits[32];
};

struct dijun_ril_fail_cause_resp {
    struct dijun_ril_resp_base base;
    int32_t fail_cause;
    int32_t reserved;
    char vendor_cause[96];
};

struct dijun_ril_cell_info_msg {
    struct dijun_ril_resp_base base;
    int32_t valid;         /* 1 when camped cell info populated */
    int32_t rat_type;      /* 1=GSM, 2=CDMA, 3=WCDMA, 4=TDSCDMA, 5=LTE, 6=NR */
    int32_t mcc;
    int32_t mnc;
    int32_t arfcn;         /* LTE earfcn or NR nrarfcn */
    int32_t pci;
    int32_t tac;
    int32_t rsrp;
    int32_t rsrq_or_sinr;
    int32_t rssi;
    int64_t cell_id;       /* LTE ci or NR nci */
    int64_t cell_time_ns;  /* Monotonic / boottime timestamp in nanoseconds (> 0 when valid) */
};

struct dijun_ril_sim_matched_file_req {
    struct dijun_ril_req_base base;
    int32_t file_id;
    int32_t reserved;
};

/* MOD11-W4: Logical Channel APDU wire structs (appended without altering any existing struct) */
struct dijun_ril_sim_open_ch_req {
    struct dijun_ril_req_base base;
    int32_t p2;          /* ISO 7816-4 P2 parameter (usually 0x00 or 0x04) */
    uint32_t reserved;
    char aid[64];        /* Uppercase hex AID (e.g. ISD-R A0000005591010FFFFFFFF8900000100) */
};

struct dijun_ril_sim_open_ch_resp {
    struct dijun_ril_resp_base base;
    int32_t channel_id;       /* 1..19 on success, 0 on failure */
    int32_t sw1;              /* SELECT response SW1 (0x90 on OK) */
    int32_t sw2;              /* SELECT response SW2 (0x00 on OK) */
    uint32_t select_resp_len; /* byte length of raw select_resp (hex len = 2 * select_resp_len) */
    char select_resp_hex[520];
};

struct dijun_ril_sim_apdu_logical_req {
    struct dijun_ril_req_base base;
    int32_t channel_id;
    int32_t cla;
    int32_t ins;
    int32_t p1;
    int32_t p2;
    int32_t p3;          /* Lc or Le (-1 if omitted) */
    int32_t is_es10;     /* 1 for SGP.22 ES10x APDUs */
    uint32_t reserved;
    char data[544];      /* Hex-encoded command payload */
};

struct dijun_ril_sim_close_ch_req {
    struct dijun_ril_req_base base;
    int32_t channel_id;
    uint32_t reserved;
};

struct dijun_ril_booster_raw_req {
    struct dijun_ril_req_base base;
    uint32_t data_len;
    uint32_t reserved;
    uint8_t data[256];
};

struct dijun_ril_set_time_req {
    struct dijun_ril_req_base base;
    char str0[64];
    char str1[64];
    char str2[64];
};

struct dijun_ril_imsvt_cap_req {
    struct dijun_ril_req_base base;
    int32_t cap1;
    int32_t cap2;
};

struct dijun_ril_device_state_req {
    struct dijun_ril_req_base base;
    /* 0=POWER_SAVE, 1=CHARGING, 2=LOW_DATA_EXPECTED, 3=SAR_NEAR,
     * 4=EXIT_ELEVATOR_PULSE (fast <=3s 5G re-camp), 5=DEADZONE_STATIONARY (exponential backoff) */
    int32_t device_state_type;
    int32_t device_state_on;   /* 0=off/far, >=1=on/near_level (for type=5, 2=enter OOS deadzone) */
};

struct dijun_ril_dualsim_policy_msg {
    struct dijun_ril_resp_base base;
    int32_t primary_dds_slot;
    int32_t active_dds_slot;
    int32_t temp_call_dds_active;
    int32_t dds_switch_seq;
    int32_t old_pdp_teardown_count;
    int32_t netdev_refresh_count;
    int32_t fast_recamp_pulse_count;
    int32_t last_recamp_ms;
    int32_t deadzone_backoff_sec;
    int32_t sim_hotplug_recovery_count[2];
};

struct dijun_ril_ims_reject_req {
    struct dijun_ril_req_base base;
    int32_t call_index;
    int32_t reason;
};

/* W46 Cell Broadcast (GSM 3GPP TS 23.041 + CDMA) bidirectional wire structs */
#define DIJUN_RIL_MAX_CB_RANGES    16
#define DIJUN_RIL_MAX_CB_PDU_BYTES 256

struct dijun_ril_cb_config_item_wire {
    int32_t from_service_id;
    int32_t to_service_id;
    int32_t from_code_scheme;
    int32_t to_code_scheme;
    uint8_t selected;
    uint8_t pad0[3];
};

struct dijun_ril_set_cb_config_req {
    struct dijun_ril_req_base base;
    uint32_t count;
    uint32_t activate;
    struct dijun_ril_cb_config_item_wire items[DIJUN_RIL_MAX_CB_RANGES];
};

struct dijun_ril_get_cb_config_resp {
    struct dijun_ril_resp_base base;
    uint32_t count;
    uint32_t reserved;
    struct dijun_ril_cb_config_item_wire items[DIJUN_RIL_MAX_CB_RANGES];
};

struct dijun_ril_cdma_cb_item_wire {
    int32_t service;
    int32_t language;
    uint8_t checked;
    uint8_t pad0[3];
};

struct dijun_ril_set_cdma_cb_config_req {
    struct dijun_ril_req_base base;
    uint32_t count;
    uint32_t activate;
    struct dijun_ril_cdma_cb_item_wire items[DIJUN_RIL_MAX_CB_RANGES];
};

struct dijun_ril_get_cdma_cb_config_resp {
    struct dijun_ril_resp_base base;
    uint32_t count;
    uint32_t reserved;
    struct dijun_ril_cdma_cb_item_wire items[DIJUN_RIL_MAX_CB_RANGES];
};

struct dijun_ril_unsol_cb_msg {
    struct dijun_ril_resp_base base;
    int32_t sn;
    int32_t mid;
    int32_t page;
    int32_t pages;
    uint32_t pdu_len;
    uint32_t is_cdma;
    char dcs[16];
    char data[256];
    uint8_t pdu[DIJUN_RIL_MAX_CB_PDU_BYTES];
};

/* W49G 5G / 5G-A (NR-CA) PhysicalChannelConfig wire payload (HNOTI 1407 & GetPhysicalChannelConfig) */
#define DIJUN_RIL_MAX_PHY_CHNL_ITEMS 16
#define DIJUN_RIL_MAX_PHY_CTX_IDS    8

struct dijun_ril_phy_chnl_item_wire {
    int32_t cell_conn_status;        /* 0=NONE, 1=PRIMARY_SERVING, 2=SECONDARY_SERVING */
    int32_t rat_type;                /* OHOS HRilRadioTech (9=LTE, 10=LTE_CA, 12=NR) */
    int32_t dl_bw_khz;
    int32_t ul_bw_khz;
    int32_t freq_range;              /* 0=UNKNOWN, 1=LOW, 2=MID, 3=HIGH, 4=MMWAVE */
    int32_t dl_arfcn;
    int32_t ul_arfcn;
    int32_t pci;
    int32_t context_id_num;          /* 0..DIJUN_RIL_MAX_PHY_CTX_IDS */
    int32_t band_num;                /* 3GPP band number for diagnostics */
    int32_t context_ids[DIJUN_RIL_MAX_PHY_CTX_IDS];
};

struct dijun_ril_phy_chnl_list_msg {
    struct dijun_ril_resp_base base;
    int32_t count;                   /* 0..DIJUN_RIL_MAX_PHY_CHNL_ITEMS */
    int32_t nr_cc_count;             /* active NR component carrier count */
    int32_t total_nr_dl_bw_khz;      /* aggregated NR DL bandwidth in kHz */
    int32_t reserved;
    struct dijun_ril_phy_chnl_item_wire items[DIJUN_RIL_MAX_PHY_CHNL_ITEMS];
};

/* Audio call-state linkage notification sent to `/dev/unix/socket/dijun/audio.v1` */
#define DIJUN_AUDIO_OP_SET_VOICE_CALL_STATE 0x0701
struct dijun_audio_voice_call_msg {
    int32_t slot_id;
    int32_t in_call;       /* 1 = active/dialing/alerting voice call, 0 = idle */
    int32_t voice_domain;  /* 1 = IMS VoNR/VoLTE, 0 = CS */
    int32_t sample_rate_hz;/* 48000 for VoNR EVS-SWB/FB */
};

#define DIJUN_AUDIO_OP_SET_CALL_MODE 0x0021
struct dijun_audio_route_mode_msg {
    uint32_t route_id;
    uint32_t call_mode;
};

#ifdef __cplusplus
}
#endif

#endif /* RIL_WIRE_PROTOCOL_H */
