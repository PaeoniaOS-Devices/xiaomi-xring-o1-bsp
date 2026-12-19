/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BT_PROTO_H
#define DIJUN_BT_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default inner HMOS path and outer pre-switch_root path */
#define DIJUN_BT_DEFAULT_INNER_SOCK "/dev/unix/socket/dijun.bt.h4"
#define DIJUN_BT_DEFAULT_OUTER_SOCK "/hmos-root/dev/unix/socket/dijun.bt.h4"

/* HMOS .115 numeric UIDs/GIDs verified from /system/etc/passwd & fusion_host.cfg */
#define DIJUN_UID_ROOT        0U
#define DIJUN_UID_BLUETOOTH   1002U
#define DIJUN_UID_BLUE_HOST   3021U
#define DIJUN_UID_FUSION_HOST 3067U
#define DIJUN_GID_BLUE_HOST   3021U

/* Timing contracts aligned with bluetooth_service (hci.startup_timer = 4500ms) & OS4 libbt-vendor */
#define DIJUN_BT_OPEN_RETRY_DEFAULT_MS  2500U
#define DIJUN_BT_OPEN_RETRY_MIN_MS       100U
#define DIJUN_BT_OPEN_RETRY_MAX_MS      4000U /* Hard ceiling strictly < 4500ms startup_timer */

#define DIJUN_BT_VSC_TIMEOUT_DEFAULT_MS  800U
#define DIJUN_BT_VSC_TIMEOUT_MIN_MS      100U
#define DIJUN_BT_VSC_TIMEOUT_MAX_MS     4000U

#define DIJUN_BT_FC72_TIMEOUT_DEFAULT_MS 800U
#define DIJUN_BT_FC72_TIMEOUT_MIN_MS     100U
#define DIJUN_BT_FC72_TIMEOUT_MAX_MS    2000U

/* OS4 libbt-vendor.so::mtk_bt_op (0x413c: mov w8, #0x1388) returns 5000ms */
#define DIJUN_BT_LPM_IDLE_TIMEOUT_MS    5000U

/* OS4 libbluetooth_mtk.so::GORMcmd_HCC_Set_Voice_interface (0xb880..0xb8d8) */
#define DIJUN_BT_OP_MTK_VOICE_IF        0xfc72U
#define DIJUN_BT_FC72_H4_LEN            8U
#define DIJUN_BT_FC72_ENV_NAME          "DIJUN_BT_INJECT_FC72"

/* Standard Bluetooth UART H4 packet indicators */
#define HCI_PKT_COMMAND 0x01U
#define HCI_PKT_ACL     0x02U
#define HCI_PKT_SCO     0x03U
#define HCI_PKT_EVENT   0x04U
#define HCI_PKT_ISO     0x05U

/* Common HCI Event / Opcode / Status constants */
#define HCI_EVT_CMD_COMPLETE     0x0eU
#define HCI_EVT_CMD_STATUS       0x0fU
#define HCI_EVT_HARDWARE_ERROR   0x10U
#define HCI_ERR_SUCCESS          0x00U
#define HCI_ERR_UNKNOWN_CMD      0x01U
#define HCI_ERR_HARDWARE_FAILURE 0x03U
#define HCI_OP_NOP               0x0000U
#define HCI_OP_RESET             0x0c03U

/*
 * SEC-2 synchronous backend-open handshake (pre-H4 stream on dijun.bt.h4).
 * Lead byte 0x44 ('D') is strictly disjoint from valid H4 indicators (0x01..0x05),
 * preserving 100% compatibility with 0-byte POWER_ON probes and raw H4 clients.
 *   Request : "DBH1" (0x44 0x42 0x48 0x31)
 *   Success : "DBOK" (0x44 0x42 0x4f 0x4b) -> socket transitions to raw H4 stream
 *   Failure : "DBE" <errno_u8>             -> backend open failed; client closes cleanly
 */
#define DIJUN_BT_HS_LEN               4U
#define DIJUN_BT_HS_REQ_0             0x44U /* 'D' */
#define DIJUN_BT_HS_REQ_1             0x42U /* 'B' */
#define DIJUN_BT_HS_REQ_2             0x48U /* 'H' */
#define DIJUN_BT_HS_REQ_3             0x31U /* '1' */
#define DIJUN_BT_HS_OK_0              0x44U /* 'D' */
#define DIJUN_BT_HS_OK_1              0x42U /* 'B' */
#define DIJUN_BT_HS_OK_2              0x4fU /* 'O' */
#define DIJUN_BT_HS_OK_3              0x4bU /* 'K' */
#define DIJUN_BT_HS_ERR_0             0x44U /* 'D' */
#define DIJUN_BT_HS_ERR_1             0x42U /* 'B' */
#define DIJUN_BT_HS_ERR_2             0x45U /* 'E' */
#define DIJUN_BT_HS_TIMEOUT_MS        1000U
#define DIJUN_BT_FAULT_HOLD_DEFAULT_MS 0U   /* 0 = hold until peer close, new peer, or signal */
#define DIJUN_BT_FAULT_HOLD_MAX_MS    600000U

#define DIJUN_BT_HW_ERR_BACKEND_IO    0x01U
#define DIJUN_BT_HW_ERR_OPEN_FAIL     0x02U
#define DIJUN_BT_HW_ERR_TX_TIMEOUT    0x03U

/*
 * Exact .115 libhci_interface_service_1.0.z.so <-> libbt_vendor.z.so ABI
 * Disassembly verified:
 *   VendorInterface::Initialize @ 0xca9c..0xd1a0
 *   BtVendorCallbacksT = 40 bytes, BtVendorInterfaceT = 32 bytes
 */
typedef enum {
    DIJUN_BT_OP_POWER_ON          = 0,
    DIJUN_BT_OP_POWER_OFF         = 1,
    DIJUN_BT_OP_HCI_CHANNEL_OPEN  = 2,
    DIJUN_BT_OP_HCI_CHANNEL_CLOSE = 3,
    DIJUN_BT_OP_INIT              = 4,
    DIJUN_BT_OP_GET_LPM_TIMER     = 5,
    DIJUN_BT_OP_LPM_ENABLE        = 6,
    DIJUN_BT_OP_LPM_DISABLE       = 7,
    DIJUN_BT_OP_WAKEUP_LOCK       = 8,
    DIJUN_BT_OP_WAKEUP_UNLOCK     = 9,
    DIJUN_BT_OP_EVENT_CALLBACK    = 10,
} DijunBtOpcodeT;

typedef enum {
    DIJUN_BT_OP_RESULT_SUCCESS = 0,
    DIJUN_BT_OP_RESULT_FAIL    = 1,
} DijunBtOpResultT;

typedef void  (*DijunBtInitCb)(DijunBtOpResultT result);
typedef void *(*DijunBtMallocCb)(int size);
typedef void  (*DijunBtFreeCb)(void *buf);
typedef size_t (*DijunBtCmdXmitCb)(uint16_t opcode, void *buf, void (*cb)(void *));

typedef struct {
    size_t           size;      /* +0x00 = 40 */
    DijunBtInitCb    init_cb;   /* +0x08 */
    DijunBtMallocCb  malloc_cb; /* +0x10 */
    DijunBtFreeCb    free_cb;   /* +0x18 */
    DijunBtCmdXmitCb xmit_cb;   /* +0x20 */
} DijunBtVendorCallbacksT;

typedef struct {
    size_t  size;                                                                     /* +0x00 = 32 */
    int   (*init)(const DijunBtVendorCallbacksT *p_cb, unsigned char *local_bdaddr);  /* +0x08 */
    int   (*op)(DijunBtOpcodeT opcode, void *param);                                  /* +0x10 */
    void  (*cleanup)(void);                                                           /* +0x18 */
} DijunBtVendorInterfaceT;

#if defined(__LP64__)
_Static_assert(sizeof(DijunBtVendorCallbacksT) == 40, "BtVendorCallbacksT must be 40B");
_Static_assert(sizeof(DijunBtVendorInterfaceT) == 32, "BtVendorInterfaceT must be 32B");
#endif

/* Returns header size (including 1B H4 indicator) for H4 packet type, or 0 if invalid. */
static inline size_t dijun_h4_header_len(uint8_t pkt_type) {
    switch (pkt_type) {
        case HCI_PKT_COMMAND: return 4U; /* type(1) + opcode(2) + plen(1) */
        case HCI_PKT_ACL:     return 5U; /* type(1) + handle(2) + dlen(2) */
        case HCI_PKT_SCO:     return 4U; /* type(1) + handle(2) + dlen(1) */
        case HCI_PKT_EVENT:   return 3U; /* type(1) + evtcode(1) + plen(1) */
        case HCI_PKT_ISO:     return 5U; /* type(1) + handle(2) + dlen_flags(2) */
        default:              return 0U;
    }
}

/* Given a complete H4 header (`hdr` of length `dijun_h4_header_len(hdr[0])`), returns payload len. */
static inline size_t dijun_h4_payload_len(const uint8_t *hdr) {
    switch (hdr[0]) {
        case HCI_PKT_COMMAND: return (size_t)hdr[3];
        case HCI_PKT_ACL:     return (size_t)hdr[3] | ((size_t)hdr[4] << 8);
        case HCI_PKT_SCO:     return (size_t)hdr[3];
        case HCI_PKT_EVENT:   return (size_t)hdr[2];
        case HCI_PKT_ISO:     return ((size_t)hdr[3] | ((size_t)hdr[4] << 8)) & 0x3fffU;
        default:              return 0U;
    }
}

/* Writes exact 8-byte OS4 MT6639 voice interface H4 frame: 01 72 FC 04 49 00 80 00 */
static inline void dijun_bt_build_fc72_frame(uint8_t out[DIJUN_BT_FC72_H4_LEN]) {
    out[0] = HCI_PKT_COMMAND;
    out[1] = 0x72U;
    out[2] = 0xfcU;
    out[3] = 0x04U;
    out[4] = 0x49U;
    out[5] = 0x00U;
    out[6] = 0x80U;
    out[7] = 0x00U;
}

/* Writes standard Bluetooth Core HCI Hardware Error event (Vol 4 Part E s7.7.16). */
static inline void dijun_bt_build_hw_error(uint8_t hw_code, uint8_t out[4]) {
    out[0] = HCI_PKT_EVENT;
    out[1] = HCI_EVT_HARDWARE_ERROR;
    out[2] = 0x01U;
    out[3] = hw_code;
}

/* Writes standard 7-byte HCI Command Complete event with explicit status code. */
static inline void dijun_bt_build_cc_status(uint16_t opcode, uint8_t status, uint8_t out[7]) {
    out[0] = HCI_PKT_EVENT;
    out[1] = HCI_EVT_CMD_COMPLETE;
    out[2] = 0x04U;
    out[3] = 0x01U;
    out[4] = (uint8_t)(opcode & 0xffU);
    out[5] = (uint8_t)(opcode >> 8);
    out[6] = status;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BT_PROTO_H */
