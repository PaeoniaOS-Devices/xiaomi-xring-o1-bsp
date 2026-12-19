/* SPDX-License-Identifier: Apache-2.0
 * dijun_nfc_hce_proto.h - Dual-Layer NFC (On-Host HCE/NDEF/Access Card +
 * Off-Host eSE Screen-Off Transit) and eSE Container TSMClient Sidecar wire protocol.
 *
 * 100% backward-compatible with S4D-PERIPH-R5 and dijun_nfc_hce_proto.h.
 */
#ifndef DIJUN_NFC_HCE_PROTO_H
#define DIJUN_NFC_HCE_PROTO_H

#include <stdint.h>

/* ============================================================================
 * 1. Kernel /dev/nxp-nci & xiaomi_nfcese ioctl contracts (verified from nfc-mi)
 * ============================================================================ */
#define DIJUN_NFC_DEV_NODE           "/dev/nxp-nci"
#define DIJUN_ESE_DEV_NODE           "/dev/xiaomi-nfcese"
#define DIJUN_NFC_SIDECAR_SOCK       "/dev/unix/socket/dijun/nfc.v1"
#define DIJUN_ESE_SIDECAR_SOCK       "/dev/unix/socket/dijun/ese.v1"

#define DIJUN_NFC_IOCTL_SET_PWR      0x4004e901U
#define DIJUN_NFC_IOCTL_ESE_PWR      0x4004e902U
#define DIJUN_NFC_IOCTL_ESE_GET      0x8004e903U
#define DIJUN_NFC_IOCTL_SET_FWDWL    0x4004e904U
#define DIJUN_NFC_IOCTL_GPIO_INFO    0x8004e905U

#define DIJUN_NFC_PWR_OFF            0UL
#define DIJUN_NFC_PWR_ON             1UL
#define DIJUN_NFC_PWR_FW_DWL         2UL
#define DIJUN_NFC_PWR_DWL_HIGH       4UL
#define DIJUN_NFC_PWR_VEN_RESET      5UL
#define DIJUN_NFC_PWR_DWL_LOW        6UL
#define DIJUN_NFC_PWR_CLK_ON         7UL
#define DIJUN_NFC_PWR_CLK_OFF        8UL

/* nfc-mi/common_ese.h enum ese_ioctl_request values for DIJUN_NFC_IOCTL_ESE_PWR */
#define DIJUN_ESE_PWR_ON             0UL
#define DIJUN_ESE_PWR_OFF            1UL
#define DIJUN_ESE_PWR_STATE          2UL
#define DIJUN_ESE_CLD_RST            3UL
#define DIJUN_ESE_RST_PROT_EN        4UL
#define DIJUN_ESE_RST_PROT_DIS       5UL

/* OHOS HDI NfcStatus / Hal events */
#define DIJUN_NFC_EVT_OPEN_CPLT           0x00U
#define DIJUN_NFC_EVT_CLOSE_CPLT          0x01U
#define DIJUN_NFC_EVT_POST_INIT_CPLT      0x02U
#define DIJUN_NFC_EVT_PRE_DISCOVER_CPLT   0x03U
#define DIJUN_NFC_EVT_REQUEST_CONTROL     0x04U
#define DIJUN_NFC_EVT_RELEASE_CONTROL     0x05U
#define DIJUN_NFC_EVT_ERROR               0x06U
#define DIJUN_NFC_EVT_HCI_NETWORK_RESET   0x07U

#define DIJUN_NFC_STATUS_OK               0x00U
#define DIJUN_NFC_STATUS_FAILED           0x01U

/* ============================================================================
 * 2. NCI 2.0 Listen Mode, Dual-Layer Routing & HCE Constants
 * ============================================================================ */
#define NCI_MT_DATA                  0x00U
#define NCI_MT_CMD                   0x20U
#define NCI_MT_RSP                   0x40U
#define NCI_MT_NTF                   0x60U
#define NCI_MT_MASK                  0xE0U

#define NCI_GID_CORE                 0x00U
#define NCI_GID_RF_MGMT              0x01U
#define NCI_GID_NFCEE_MGMT           0x02U
#define NCI_GID_PROP                 0x0FU

#define NCI_OID_CORE_RESET           0x00U
#define NCI_OID_CORE_INIT            0x01U
#define NCI_OID_CORE_SET_CONFIG      0x02U
#define NCI_OID_CORE_GET_CONFIG      0x03U

#define NCI_OID_RF_DISCOVER_MAP      0x00U
#define NCI_OID_RF_SET_ROUTING       0x01U
#define NCI_OID_RF_GET_ROUTING       0x02U
#define NCI_OID_RF_DISCOVER          0x03U
#define NCI_OID_RF_INTF_ACTIVATED    0x05U
#define NCI_OID_RF_DEACTIVATE        0x06U

#define NCI_OID_NFCEE_DISCOVER       0x00U

/* NCI 2.0 RF Technology & Mode */
#define NCI_RF_TECH_A_PASSIVE_POLL   0x00U
#define NCI_RF_TECH_B_PASSIVE_POLL   0x01U
#define NCI_RF_TECH_F_PASSIVE_POLL   0x02U
#define NCI_RF_TECH_A_PASSIVE_LISTEN 0x80U
#define NCI_RF_TECH_B_PASSIVE_LISTEN 0x81U
#define NCI_RF_TECH_F_PASSIVE_LISTEN 0x82U

/* NCI 2.0 RF Protocols & Interfaces */
#define NCI_RF_PROTO_T2T             0x02U
#define NCI_RF_PROTO_T3T             0x03U
#define NCI_RF_PROTO_ISO_DEP         0x04U
#define NCI_RF_PROTO_NFC_DEP         0x05U
#define NCI_RF_PROTO_MIFARE          0x80U

#define NCI_RF_INTF_FRAME            0x01U
#define NCI_RF_INTF_ISO_DEP          0x02U
#define NCI_RF_INTF_NFC_DEP          0x03U

#define NCI_MODE_POLL                0x01U
#define NCI_MODE_LISTEN              0x02U
#define NCI_MODE_POLL_AND_LISTEN     0x03U

/* NCI 2.0 Listen-A CORE_SET_CONFIG parameter tags */
#define NCI_PARAM_LA_BIT_FRAME_SDD   0x30U
#define NCI_PARAM_LA_PLATFORM_CONFIG 0x31U
#define NCI_PARAM_LA_SEL_INFO        0x32U
#define NCI_PARAM_LA_NFCID1          0x33U
#define NCI_PARAM_LF_CON_BITR_F      0x54U
#define NCI_PARAM_LI_A_HIST_BY       0x59U

/* NCI 2.0 Listen Mode Routing table types & targets */
#define NCI_ROUTE_TYPE_TECH          0x00U
#define NCI_ROUTE_TYPE_PROTO         0x01U
#define NCI_ROUTE_TYPE_AID           0x02U

#define NCI_NFCEE_ID_DH              0x00U
#define NCI_NFCEE_ID_ESE             0xC0U

#define NCI_PWR_STATE_FULL_HCE       0x3BU /* Screen on/off/locked + battery */
#define NCI_PWR_STATE_OFFHOST_ALL    0x3FU /* Screen on/locked/off + switched-off/battery-off eSE transit */

/* ============================================================================
 * 3. NFC Sidecar Wire Protocol (/dev/unix/socket/dijun/nfc.v1)
 * ============================================================================ */
#define DIJUN_NFC_MAGIC              0x444E4643U /* "DNFC" */
#define DIJUN_NFC_MAX_PAYLOAD        4096U

enum dijun_nfc_msg_type {
    DIJUN_NFC_MSG_PING               = 1,
    DIJUN_NFC_MSG_OPEN               = 2,
    DIJUN_NFC_MSG_MIN_OPEN           = 3,
    DIJUN_NFC_MSG_CLOSE              = 4,
    DIJUN_NFC_MSG_MIN_CLOSE          = 5,
    DIJUN_NFC_MSG_WRITE              = 6,
    DIJUN_NFC_MSG_CORE_INITIALIZED   = 7,
    DIJUN_NFC_MSG_PRE_DISCOVER       = 8,
    DIJUN_NFC_MSG_CONTROL_GRANTED    = 9,
    DIJUN_NFC_MSG_POWER_CYCLE        = 10,
    DIJUN_NFC_MSG_IOCTL              = 11,
    DIJUN_NFC_MSG_FACTORY_RESET      = 12,
    DIJUN_NFC_MSG_DISC_SHUTDOWN      = 13,
    DIJUN_NFC_MSG_GET_CONFIG         = 14,
    /* HCE + eSE extensions (fully backward compatible) */
    DIJUN_NFC_MSG_SET_HCE_CONFIG     = 15,
    DIJUN_NFC_MSG_GET_HCE_STATE      = 16,
    DIJUN_NFC_MSG_ESE_POWER_CTL      = 17,
    /* Dual-Layer Routing & Access Card Vault extensions */
    DIJUN_NFC_MSG_SELECT_ACCESS_CARD = 18,
    DIJUN_NFC_MSG_LOAD_DUAL_ROUTE    = 19,
    DIJUN_NFC_MSG_GET_ACCESS_VAULT   = 20,
    /* Stage 5A Managed RFST_DISCOVERY route commit (deactivate -> set routing -> restore discover) */
    DIJUN_NFC_MSG_COMMIT_MANAGED_ROUTE = 21,

    DIJUN_NFC_MSG_REPLY              = 0x80,
    DIJUN_NFC_MSG_ASYNC_EVENT        = 0x81,
    DIJUN_NFC_MSG_ASYNC_DATA         = 0x82,
};

struct __attribute__((packed)) dijun_nfc_hdr {
    uint32_t magic;
    uint16_t type;
    uint16_t flags;
    int32_t  arg0;
    uint32_t seq;
    uint32_t payload_len;
};

struct __attribute__((packed)) dijun_nfc_event_body {
    uint8_t event;
    uint8_t status;
    uint8_t hw_present;
    uint8_t reserved;
};

struct __attribute__((packed)) dijun_nfc_hce_state_snap {
    uint8_t  listen_a_enabled;
    uint8_t  isodep_listen_mapped;
    uint8_t  isodep_poll_mapped;
    uint8_t  active_rf_mode;      /* 0=idle, 1=poll_reader, 2=listen_hce */
    uint8_t  uid_len;
    uint8_t  la_sel_info;
    uint8_t  la_bit_frame_sdd;
    uint8_t  la_platform_config;
    uint8_t  uid[10];
    uint8_t  default_isodep_route;
    uint8_t  aid_route_count;
    uint32_t hce_apdu_rx_count;
    uint32_t hce_apdu_tx_count;
    uint32_t reader_ntf_count;
    /* dual-layer telemetry suffix */
    uint8_t  ese_route_count;
    uint8_t  active_access_card;
    uint8_t  access_card_count;
    uint8_t  screen_off_ese_enabled;
    uint32_t offhost_ese_route_hits;
    uint32_t ndef_tap_count;
    uint32_t access_card_emul_count;
};

/* ============================================================================
 * 4. eSE Sidecar Wire Protocol (/dev/unix/socket/dijun/ese.v1)
 * ============================================================================ */
#define DIJUN_ESE_MAGIC              0x44455345U /* "DESE" */
#define DIJUN_ESE_MAX_PAYLOAD        4096U

/* Verified .115 & OS4 Container UIDs */
#define DIJUN_UID_SYSTEM             1000U /* system / OS4 container TSMClient proxy */
#define DIJUN_UID_NFC                1027U
#define DIJUN_UID_NFC_HOST           3042U
#define DIJUN_UID_SE_HOST            3047U /* secure_element_host */
#define DIJUN_UID_SE_SERVICE         3064U /* se_service */
#define DIJUN_UID_ANCO_CONTAINER     10000U /* OS4 Android 17 container app proxy */

/* OHOS SecureElementStatus aligned codes (libse_vendor_adaptor.z.so) */
#define DIJUN_SE_OK                      0
#define DIJUN_SE_ERR_GENERAL             (-1)
#define DIJUN_SE_ERR_UNAVAILABLE         (-2)
#define DIJUN_SE_ERR_IO                  (-3)
#define DIJUN_SE_ERR_NO_CHANNEL          (-4)
#define DIJUN_SE_ERR_NO_SUCH_ELEMENT     (-6)
#define DIJUN_SE_ERR_UNSUPPORTED         (-8)
#define DIJUN_SE_ERR_INVALID_ARG         (-9)

enum dijun_ese_msg_type {
    DIJUN_ESE_MSG_PING               = 1,
    DIJUN_ESE_MSG_ON_START           = 2,
    DIJUN_ESE_MSG_INIT               = 3,
    DIJUN_ESE_MSG_UNINIT             = 4,
    DIJUN_ESE_MSG_IS_PRESENT         = 5,
    DIJUN_ESE_MSG_GET_ATR            = 6,
    DIJUN_ESE_MSG_OPEN_BASIC         = 7,
    DIJUN_ESE_MSG_OPEN_LOGICAL       = 8,
    DIJUN_ESE_MSG_CLOSE_CHANNEL      = 9,
    DIJUN_ESE_MSG_TRANSMIT           = 10,
    DIJUN_ESE_MSG_RESET              = 11,
    DIJUN_ESE_MSG_REPLY              = 0x80,
};

struct __attribute__((packed)) dijun_ese_hdr {
    uint32_t magic;       /* DIJUN_ESE_MAGIC ("DESE") */
    uint16_t type;        /* enum dijun_ese_msg_type */
    uint8_t  p2_or_chan;  /* p2 for openLogical, channel_num for close/reply */
    uint8_t  flags;       /* bit0: hw_online, bit1: basic_open */
    int32_t  status;      /* 0 on OK, negative DIJUN_SE_ERR_* on failure */
    uint32_t seq;
    uint32_t payload_len;
};

#endif /* DIJUN_NFC_HCE_PROTO_H */
