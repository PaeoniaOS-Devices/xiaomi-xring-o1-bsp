/* SPDX-License-Identifier: Apache-2.0
 * dijun_lhdcv5_avdtp_proxy.h - Bluetooth LHDC V5 Path 1 Transparent AVDTP Proxy & Codec Bridge.
 *
 * Design Invariants (R4P10-R4 / R4P10-W6):
 *   1. ZERO modification to .130 closed-source libbt_bluetooth.z.so Clang CFI vtables or
 *      No-Go Kirin a2dp_offload paths.
 *   2. Operates cleanly at the HCI H4 ACL (0x02) / Event (0x04) + L2CAP (CID 0x0001 / PSM 0x0019)
 *      + AVDTP v1.3 signaling/media layer.
 *   3. 100% byte-identical transparent passthrough for all non-LHDC headsets (SBC / AAC / LDAC /
 *      L2HC / aptX) and all non-AVDTP traffic.
 *   4. Full HiResBt LHDC V5 (Vendor ID 0x053A / Codec ID 0x4C35) forward & reverse negotiation:
 *      48/96 kHz, 24-bit/16-bit, Low Latency (LL), Adaptive Bitrate (ABR), Lossless capability,
 *      HFP/eSCO preemption fallback, HCI ACL credit ledger, RTP/L2CAP/ACL packetizer, and strict
 *      Fail-Closed malformed-packet protection.
 */
#ifndef DIJUN_LHDCV5_AVDTP_PROXY_H
#define DIJUN_LHDCV5_AVDTP_PROXY_H

#include "bt_audio_offload_abi.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* HCI H4 packet types */
#define DIJUN_H4_TYPE_CMD   0x01u
#define DIJUN_H4_TYPE_ACL   0x02u
#define DIJUN_H4_TYPE_SCO   0x03u
#define DIJUN_H4_TYPE_EVT   0x04u

/* HCI Event codes tracked by Path 1 proxy */
#define DIJUN_HCI_EVT_DISCONN_COMPLETE      0x05u
#define DIJUN_HCI_EVT_NUM_COMPLETED_PKTS    0x13u
#define DIJUN_HCI_EVT_SYNC_CONN_COMPLETE    0x2Cu

/* L2CAP fixed CIDs & signaling codes */
#define DIJUN_L2CAP_CID_SIGNALING           0x0001u
#define DIJUN_L2CAP_PSM_AVDTP               0x0019u
#define DIJUN_L2CAP_SIG_CONN_REQ            0x02u
#define DIJUN_L2CAP_SIG_CONN_RSP            0x03u
#define DIJUN_L2CAP_SIG_CONF_REQ            0x04u
#define DIJUN_L2CAP_SIG_CONF_RSP            0x05u
#define DIJUN_L2CAP_SIG_DISCONN_REQ         0x06u
#define DIJUN_L2CAP_SIG_DISCONN_RSP         0x07u
#define DIJUN_L2CAP_DEFAULT_MTU             672u
#define DIJUN_L2CAP_MIN_MTU                 48u
#define DIJUN_L2CAP_MAX_MTU                 1024u

/* AVDTP v1.3 Signal Identifiers */
#define DIJUN_AVDTP_SIG_DISCOVER            0x01u
#define DIJUN_AVDTP_SIG_GET_CAPABILITIES    0x02u
#define DIJUN_AVDTP_SIG_SET_CONFIGURATION   0x03u
#define DIJUN_AVDTP_SIG_GET_CONFIGURATION   0x04u
#define DIJUN_AVDTP_SIG_RECONFIGURE         0x05u
#define DIJUN_AVDTP_SIG_OPEN                0x06u
#define DIJUN_AVDTP_SIG_START               0x07u
#define DIJUN_AVDTP_SIG_CLOSE               0x08u
#define DIJUN_AVDTP_SIG_SUSPEND             0x09u
#define DIJUN_AVDTP_SIG_ABORT               0x0Au
#define DIJUN_AVDTP_SIG_GET_ALL_CAPS        0x0Cu
#define DIJUN_AVDTP_SIG_DELAYREPORT         0x0Du

/* AVDTP Message Types (bits 1..0 of header byte 0) */
#define DIJUN_AVDTP_MSG_COMMAND             0x00u
#define DIJUN_AVDTP_MSG_GENERAL_REJECT      0x01u
#define DIJUN_AVDTP_MSG_RESPONSE_ACCEPT     0x02u
#define DIJUN_AVDTP_MSG_RESPONSE_REJECT     0x03u

/* AVDTP Packet Types (bits 3..2 of header byte 0) */
#define DIJUN_AVDTP_PKT_SINGLE              0x00u
#define DIJUN_AVDTP_PKT_START               0x01u
#define DIJUN_AVDTP_PKT_CONTINUE            0x02u
#define DIJUN_AVDTP_PKT_END                 0x03u

/* AVDTP Service Categories */
#define DIJUN_AVDTP_SC_MEDIA_TRANSPORT      0x01u
#define DIJUN_AVDTP_SC_MEDIA_CODEC          0x07u
#define DIJUN_AVDTP_SC_DELAY_REPORTING      0x08u

/* AVDTP Codec Types */
#define DIJUN_AVDTP_CODEC_SBC               0x00u
#define DIJUN_AVDTP_CODEC_AAC               0x02u
#define DIJUN_AVDTP_CODEC_NON_A2DP          0xFFu

/* AVDTP Error Codes */
#define DIJUN_AVDTP_ERR_BAD_HEADER_FORMAT   0x01u
#define DIJUN_AVDTP_ERR_BAD_LENGTH          0x11u
#define DIJUN_AVDTP_ERR_BAD_ACP_SEID        0x12u
#define DIJUN_AVDTP_ERR_SEP_IN_USE          0x13u
#define DIJUN_AVDTP_ERR_BAD_SERV_CATEGORY   0x17u
#define DIJUN_AVDTP_ERR_BAD_PAYLOAD_FORMAT  0x18u
#define DIJUN_AVDTP_ERR_NOT_SUPPORTED_CMD   0x19u
#define DIJUN_AVDTP_ERR_UNSUP_CONFIG        0x29u
#define DIJUN_AVDTP_ERR_BAD_STATE           0x31u

#define DIJUN_LHDCV5_PROXY_MAX_SEPS         16u
#define DIJUN_LHDCV5_PROXY_MAX_ACL_FRAGS    16u
#define DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES  2048u
#define DIJUN_LHDCV5_RTP_HDR_LEN            12u
#define DIJUN_LHDCV5_MEDIA_HDR_LEN          2u

enum dijun_lhdcv5_proxy_mode {
    DIJUN_LHDCV5_MODE_DETECTING        = 0, /* Waiting for peer capabilities */
    DIJUN_LHDCV5_MODE_TRANSPARENT      = 1, /* Non-LHDC headset: 100% byte-identical passthrough */
    DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE    = 2, /* LHDC V5 negotiated & active via Path 1 proxy */
    DIJUN_LHDCV5_MODE_FALLBACK_NATIVE  = 3, /* Peer rejected LHDC V5 -> safe transparent fallback */
};

enum dijun_avdtp_stream_state {
    DIJUN_AVDTP_ST_IDLE                = 0,
    DIJUN_AVDTP_ST_CONFIGURED          = 1,
    DIJUN_AVDTP_ST_OPEN                = 2,
    DIJUN_AVDTP_ST_STREAMING           = 3,
    DIJUN_AVDTP_ST_CLOSING             = 4,
    DIJUN_AVDTP_ST_ABORTING            = 5,
};

enum dijun_lhdcv5_proxy_action {
    DIJUN_PROXY_ACT_PASSTHROUGH        = 0, /* Forward original frame byte-for-byte */
    DIJUN_PROXY_ACT_REWRITTEN          = 1, /* Forward rewritten frame in out_buf */
    DIJUN_PROXY_ACT_DROP_FAIL_CLOSED   = 2, /* Malformed or forbidden frame dropped safely */
    DIJUN_PROXY_ACT_LOCAL_REPLY        = 3, /* Synthesized AVDTP reject/accept reply to sender */
};

struct dijun_avdtp_sep_entry {
    bool     valid;
    uint8_t  seid;
    bool     in_use;
    uint8_t  media_type;
    uint8_t  tsep;            /* 0 = SRC, 1 = SNK */
    uint32_t codec_type;      /* DIJUN_BT_CODEC_* */
    uint8_t  raw_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
    uint8_t  raw_ie_len;
    bool     delay_reporting;
};

struct dijun_lhdcv5_proxy_policy {
    bool     enable_lhdcv5_proxy;
    uint32_t prefer_sample_rate_hz;  /* 96000 or 48000 */
    uint8_t  prefer_bits_per_sample; /* 24 or 16 */
    bool     prefer_low_latency;
    bool     enable_abr;
    uint32_t max_bitrate_kbps;       /* up to 1000 (or 1400 lossless) */
    uint32_t min_bitrate_kbps;       /* down to 128 */
    uint16_t acl_max_data_len;       /* controller HCI ACL payload max (default 672) */
    uint16_t initial_acl_credits;    /* controller buffer pool (default 8) */
    uint8_t  virtual_sbc_seid;       /* SEP ID presented to .130 closed BT stack (default 1) */
};

struct dijun_lhdcv5_abr_metrics {
    int8_t   rssi_dbm;               /* e.g., -45 strong .. -85 weak */
    uint16_t tx_queue_depth;         /* pending media packets */
    uint16_t pkt_loss_permille;      /* 0..1000 */
    uint64_t now_ms;
};

struct dijun_lhdcv5_proxy_stats {
    uint32_t mode;
    uint32_t avdtp_state;
    uint16_t acl_handle;
    uint16_t sig_local_cid;
    uint16_t sig_remote_cid;
    uint16_t media_local_cid;
    uint16_t media_remote_cid;
    uint16_t peer_mtu;
    uint16_t acl_credits_avail;
    uint16_t acl_credits_max;
    uint8_t  peer_lhdcv5_seid;
    uint8_t  active_acp_seid;
    uint8_t  active_int_seid;
    uint32_t negotiated_sr_hz;
    uint8_t  negotiated_bits;
    uint32_t active_bitrate_kbps;
    bool     low_latency_active;
    bool     abr_enabled;
    bool     sco_preempted;
    uint16_t peer_delay_tenth_ms;
    uint64_t pkts_passthrough;
    uint64_t pkts_rewritten;
    uint64_t pkts_dropped_malformed;
    uint64_t pkts_media_packed;
    uint64_t acl_frags_emitted;
    uint64_t acl_credit_stalls;
    uint64_t acl_credits_tx_passthrough;
    uint64_t acl_credits_reclaimed;
    uint64_t acl_multi_frags_passthrough;
    uint64_t avdtp_frags_passthrough;
    uint64_t abr_step_downs;
    uint64_t abr_step_ups;
    uint64_t fallback_events;
    uint64_t sco_preemptions;
};

struct dijun_acl_frag_track {
    bool     active;
    uint16_t handle;
    uint16_t cid;
    uint16_t expected_l2cap_len;
    uint16_t received_len;
};

struct dijun_avdtp_frag_track {
    bool    active;
    uint8_t tx_label;
    uint8_t remain_pkts;
};

struct dijun_lhdcv5_proxy_ctx {
    pthread_mutex_t                   lock;
    bool                              initialized;
    struct dijun_lhdcv5_proxy_policy  policy;
    uint32_t                          mode;
    uint32_t                          avdtp_state;
    uint16_t                          acl_handle;
    bool                              acl_connected;
    uint16_t                          sco_handle;
    bool                              sco_active;

    /* Pending L2CAP connection tracking */
    uint16_t                          pending_l2cap_scid;
    uint16_t                          pending_l2cap_psm;
    bool                              pending_l2cap_from_host;

    /* Active L2CAP AVDTP channels */
    uint16_t                          sig_local_cid;
    uint16_t                          sig_remote_cid;
    uint16_t                          media_local_cid;
    uint16_t                          media_remote_cid;
    uint16_t                          peer_mtu;

    /* Discovered peer SEPs */
    struct dijun_avdtp_sep_entry      peer_seps[DIJUN_LHDCV5_PROXY_MAX_SEPS];
    size_t                            peer_sep_count;
    uint8_t                           peer_lhdcv5_seid;
    uint8_t                           peer_lhdcv5_caps_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
    bool                              has_peer_lhdcv5_caps;
    bool                              saw_non_lhdc_only;

    /* Pending AVDTP transaction tracking */
    uint8_t                           last_host_tx_label;
    uint8_t                           last_host_sig_id;
    uint8_t                           last_host_query_seid;
    bool                              host_set_cfg_rewritten;
    bool                              host_reconf_rewritten;
    uint8_t                           active_acp_seid;
    uint8_t                           active_int_seid;

    /* Negotiated LHDC V5 runtime parameters */
    uint8_t                           negotiated_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
    struct dijun_bt_offload_lhdcv5_cfg negotiated_params;
    uint32_t                          active_bitrate_kbps;
    bool                              low_latency_active;
    uint64_t                          last_abr_change_ms;
    uint32_t                          abr_good_streak;
    uint16_t                          peer_delay_tenth_ms;

    /* HCI ACL credit ledger */
    uint16_t                          acl_credits_max;
    uint16_t                          acl_credits_avail;

    /* Bidirectional L2CAP/ACL and AVDTP fragmentation trackers */
    struct dijun_acl_frag_track       tx_acl_frag;
    struct dijun_acl_frag_track       rx_acl_frag;
    struct dijun_avdtp_frag_track     tx_avdtp_frag;
    struct dijun_avdtp_frag_track     rx_avdtp_frag;

    /* RTP/HiResBt media packetizer state */
    uint16_t                          rtp_seq;
    uint32_t                          rtp_ts;
    uint32_t                          rtp_ssrc;
    uint8_t                           lhdc_frame_seq;

    /* Counters */
    uint64_t                          pkts_passthrough;
    uint64_t                          pkts_rewritten;
    uint64_t                          pkts_dropped_malformed;
    uint64_t                          pkts_media_packed;
    uint64_t                          acl_frags_emitted;
    uint64_t                          acl_credit_stalls;
    uint64_t                          acl_credits_tx_passthrough;
    uint64_t                          acl_credits_reclaimed;
    uint64_t                          acl_multi_frags_passthrough;
    uint64_t                          avdtp_frags_passthrough;
    uint64_t                          abr_step_downs;
    uint64_t                          abr_step_ups;
    uint64_t                          fallback_events;
    uint64_t                          sco_preemptions;
};

/* Lifecycle */
void dijun_lhdcv5_proxy_default_policy(struct dijun_lhdcv5_proxy_policy *out);
int  dijun_lhdcv5_proxy_init(struct dijun_lhdcv5_proxy_ctx *ctx,
                             const struct dijun_lhdcv5_proxy_policy *policy);
void dijun_lhdcv5_proxy_deinit(struct dijun_lhdcv5_proxy_ctx *ctx);
void dijun_lhdcv5_proxy_reset_session(struct dijun_lhdcv5_proxy_ctx *ctx);

/* Core H4 directional processors (Host->Controller TX & Controller->Host RX) */
enum dijun_lhdcv5_proxy_action dijun_lhdcv5_proxy_process_host_tx(
    struct dijun_lhdcv5_proxy_ctx *ctx,
    const uint8_t *in_h4, size_t in_len,
    uint8_t *out_h4, size_t out_cap, size_t *out_len);

enum dijun_lhdcv5_proxy_action dijun_lhdcv5_proxy_process_ctrl_rx(
    struct dijun_lhdcv5_proxy_ctx *ctx,
    const uint8_t *in_h4, size_t in_len,
    uint8_t *out_h4, size_t out_cap, size_t *out_len);

/* Dynamic runtime controls (48/96 kHz, 24-bit, LL, ABR) */
int dijun_lhdcv5_proxy_set_low_latency(struct dijun_lhdcv5_proxy_ctx *ctx, bool enable_ll);
int dijun_lhdcv5_proxy_update_abr(struct dijun_lhdcv5_proxy_ctx *ctx,
                                  const struct dijun_lhdcv5_abr_metrics *m,
                                  uint32_t *out_new_bitrate_kbps);
int dijun_lhdcv5_proxy_build_reconfigure_h4(struct dijun_lhdcv5_proxy_ctx *ctx,
                                            uint8_t tx_label,
                                            uint32_t target_sr_hz,
                                            uint8_t target_bits,
                                            bool target_ll,
                                            uint8_t *out_h4, size_t out_cap, size_t *out_len);

/* RTP + HiResBt 2B + L2CAP + HCI ACL fragmentation packetizer & parser */
struct dijun_lhdcv5_acl_frag {
    uint8_t data[DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES];
    size_t  len;
};

int dijun_lhdcv5_proxy_pack_media_to_acl(struct dijun_lhdcv5_proxy_ctx *ctx,
                                         const uint8_t *encoded_payload,
                                         size_t payload_len,
                                         uint8_t frame_count,
                                         uint32_t pcm_samples_per_pkt,
                                         struct dijun_lhdcv5_acl_frag *out_frags,
                                         size_t max_frags,
                                         size_t *out_frag_count);

int dijun_lhdcv5_proxy_reassemble_media_acl(const struct dijun_lhdcv5_acl_frag *frags,
                                            size_t frag_count,
                                            uint16_t expected_handle,
                                            uint16_t expected_cid,
                                            uint16_t *out_rtp_seq,
                                            uint32_t *out_rtp_ts,
                                            uint8_t *out_frame_count,
                                            uint8_t *out_payload,
                                            size_t out_cap,
                                            size_t *out_payload_len);

/* Telemetry */
void dijun_lhdcv5_proxy_get_stats(struct dijun_lhdcv5_proxy_ctx *ctx,
                                  struct dijun_lhdcv5_proxy_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LHDCV5_AVDTP_PROXY_H */
