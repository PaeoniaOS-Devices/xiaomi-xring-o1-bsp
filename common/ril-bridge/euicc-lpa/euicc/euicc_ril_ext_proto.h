/* SPDX-License-Identifier: Apache-2.0
 * euicc_ril_ext_proto.h - baseline Removable Physical eUICC (9eSIM/ESTKme/5ber)
 * OMAPI / ISO-7816 Logical Channel, Dual-Slot & T800 RIL Extension Wire Contract
 *
 * Verified against OS4.0.5.0 vendor.img:/lib64/android.hardware.radio.sim-V3-ndk.so:
 *   - BpRadioSim::iccCloseLogicalChannel          tx = 13 (0x0d), resp = 14 (0x0e)
 *   - BpRadioSim::iccOpenLogicalChannel           tx = 15 (0x0f), resp = 16 (0x10)
 *   - BpRadioSim::iccTransmitApduBasicChannel     tx = 16 (0x10), resp = 17 (0x11)
 *   - BpRadioSim::iccTransmitApduLogicalChannel   tx = 17 (0x11), resp = 18 (0x12)
 */
#ifndef DIJUN_EUICC_RIL_EXT_PROTO_H
#define DIJUN_EUICC_RIL_EXT_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_EUICC_BRIDGE_BUILD_TAG "mod11-w4-euicc-bridge-20261206"
#define DIJUN_EUICC_CLI_BUILD_TAG    "mod11-w4-euicc-lpa-20261206"
#define DIJUN_EUICC_NAPI_BUILD_TAG   "mod11-w4-euicc-napi-20261206"

#define DIJUN_EUICC_DEFAULT_SOCK     "/dev/unix/socket/dijun/euicc.v1"
#define DIJUN_EUICC_DEFAULT_RIL_SOCK "/dev/unix/socket/dijun/ril.v1"
#define DIJUN_EUICC_ISDR_AID_HEX     "A0000005591010FFFFFFFF8900000100"
#define DIJUN_EUICC_MAX_SLOTS        2u
#define DIJUN_EUICC_MAX_CHANNELS     4u

/* T800 RIL Wire Protocol Extension Opcodes (non-overlapping with 0x0200..0x0207) */
#define DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL   0x0210u
#define DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL  0x0211u
#define DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL  0x0212u
#define DIJUN_RIL_OP_ICC_TRANSMIT_APDU_BASIC    0x0213u
#define DIJUN_RIL_OP_ICC_SIM_REFRESH            0x0214u
#define DIJUN_RIL_OP_EUICC_PROBE_SLOTS          0x0215u

/* OS4.0.5.0 IRadioSim AIDL V3 verified transaction codes */
#define OS4_IRADIOSIM_DESC                      "android.hardware.radio.sim.IRadioSim"
#define OS4_IRADIOSIM_RESP_DESC                 "android.hardware.radio.sim.IRadioSimResponse"
#define OS4_IRADIOSIM_IND_DESC                  "android.hardware.radio.sim.IRadioSimIndication"
#define OS4_IRADIOSIM_TX_CLOSE_LOGICAL_CHANNEL  13u
#define OS4_IRADIOSIM_TX_OPEN_LOGICAL_CHANNEL   15u
#define OS4_IRADIOSIM_TX_TRANSMIT_APDU_BASIC    16u
#define OS4_IRADIOSIM_TX_TRANSMIT_APDU_LOGICAL  17u

#define OS4_IRADIOSIM_RESP_CLOSE_LOGICAL        14u
#define OS4_IRADIOSIM_RESP_OPEN_LOGICAL         16u
#define OS4_IRADIOSIM_RESP_TRANSMIT_BASIC       17u
#define OS4_IRADIOSIM_RESP_TRANSMIT_LOGICAL     18u

/* IPC Frame Header on /dev/unix/socket/dijun/euicc.v1 */
#define DIJUN_EUICC_IPC_MAGIC 0x45554943u /* "EUIC" */
#define DIJUN_EUICC_MAX_APDU  1024u
#define DIJUN_EUICC_JSON_MAX  32768u

struct dijun_euicc_ipc_hdr {
    uint32_t magic;
    uint16_t opcode;      /* DIJUN_RIL_OP_ICC_* */
    uint16_t slot_id;     /* 0 = slot1, 1 = slot2 */
    uint32_t payload_len;
    int32_t  status;      /* 0 on OK, negative -errno on transport error */
} __attribute__((packed));

struct dijun_euicc_open_ch_req {
    int32_t  p2;          /* usually 0x00 or 0x04 */
    uint32_t aid_len;
    char     aid_hex[64]; /* e.g. A0000005591010FFFFFFFF8900000100 */
} __attribute__((packed));

struct dijun_euicc_open_ch_resp {
    int32_t  channel_id;  /* 1..19 */
    uint32_t select_resp_len;
    uint8_t  select_resp[258];
} __attribute__((packed));

struct dijun_euicc_close_ch_req {
    int32_t channel_id;
} __attribute__((packed));

struct dijun_euicc_apdu_req {
    int32_t  channel_id;
    uint8_t  cla;
    uint8_t  ins;
    uint8_t  p1;
    uint8_t  p2;
    int32_t  p3;          /* Lc or Le (-1 if absent) */
    uint8_t  is_es10;
    uint8_t  reserved[3];
    uint32_t data_len;
    uint8_t  data[512];
} __attribute__((packed));

struct dijun_euicc_apdu_resp {
    uint8_t  sw1;
    uint8_t  sw2;
    uint16_t reserved;
    uint32_t data_len;
    uint8_t  data[512];
} __attribute__((packed));

struct dijun_euicc_refresh_req {
    uint32_t refresh_type; /* 0 = SIM_INIT, 1 = SIM_FILE_UPDATE, 2 = SIM_RESET */
    uint32_t flags;
} __attribute__((packed));

struct dijun_euicc_refresh_resp {
    int32_t  ril_rc;
    uint32_t refresh_seq;
    int32_t  nr_reattached;
    int32_t  volte_ready;
} __attribute__((packed));

/* Dual-SIM slot probe summary */
struct dijun_euicc_slot_probe_entry {
    uint16_t slot_id;
    uint8_t  card_present;
    uint8_t  is_euicc;
    uint32_t free_nvram_bytes;
    uint32_t active_profiles;
    uint32_t total_profiles;
    char     eid[40];
    char     backend[24]; /* "aidl_v3", "at", "mock", "none" */
} __attribute__((packed));

struct dijun_euicc_probe_resp {
    uint32_t slot_count;
    struct dijun_euicc_slot_probe_entry slots[DIJUN_EUICC_MAX_SLOTS];
} __attribute__((packed));

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EUICC_RIL_EXT_PROTO_H */
