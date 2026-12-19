/* SPDX-License-Identifier: Apache-2.0
 * dijun_lhdcv5_avdtp_proxy.c - Bluetooth LHDC V5 Path 1 Transparent AVDTP Proxy Engine.
 *
 * Implements HCI H4 ACL/Event + L2CAP Signaling (PSM 0x0019) + AVDTP v1.3 bidirectional
 * negotiation state machine, 100% byte-identical passthrough for non-LHDC headsets,
 * HiResBt LHDC V5 (0x053A / 0x4C35) 48/96 kHz 24-bit LL/ABR negotiation & reconfiguration,
 * HFP/eSCO preemption fallback, HCI ACL credit ledger, RTP/L2CAP/ACL fragmentation packetizer,
 * and strict Fail-Closed malformed-packet guards.
 *
 * Strict hygiene: ZERO abort(), assert(), exit(), fchmod().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_lhdcv5_avdtp_proxy.h"

#include <errno.h>
#include <string.h>

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static const uint32_t k_abr_ladder_kbps[] = { 128u, 256u, 400u, 600u, 900u, 1000u };
#define ABR_LADDER_LEN (sizeof(k_abr_ladder_kbps) / sizeof(k_abr_ladder_kbps[0]))

static uint32_t lhdcv5_inx_to_kbps(uint8_t inx)
{
    if (inx == 0u) return 64u;
    if (inx <= 1u) return 128u;
    if (inx <= 3u) return 256u;
    if (inx <= 5u) return 400u;
    if (inx <= 6u) return 600u;
    if (inx <= 7u) return 900u;
    return 1000u;
}

static uint32_t clamp_abr_bitrate(const struct dijun_lhdcv5_proxy_ctx *ctx, uint32_t target)
{
    uint32_t lo = ctx->policy.min_bitrate_kbps ? ctx->policy.min_bitrate_kbps : 128u;
    uint32_t hi = ctx->policy.max_bitrate_kbps ? ctx->policy.max_bitrate_kbps : 1000u;
    uint32_t neg_min = lhdcv5_inx_to_kbps(ctx->negotiated_params.min_bitrate_inx);
    uint32_t neg_max = ctx->negotiated_params.max_bitrate_inx
                           ? lhdcv5_inx_to_kbps(ctx->negotiated_params.max_bitrate_inx)
                           : 0u;
    if (neg_min > lo) lo = neg_min;
    if (neg_max > 0u && neg_max < hi) hi = neg_max;
    if (ctx->low_latency_active && hi > 600u) {
        /* Low-Latency mode caps bitrate to 600 kbps to protect 5ms air-time budget */
        hi = 600u;
    }
    if (lo > hi) lo = hi;
    if (target < lo) target = lo;
    if (target > hi) target = hi;
    /* Snap to highest ladder step <= target */
    uint32_t best = k_abr_ladder_kbps[0];
    for (size_t i = 0u; i < ABR_LADDER_LEN; i++) {
        if (k_abr_ladder_kbps[i] <= target && k_abr_ladder_kbps[i] >= lo) {
            best = k_abr_ladder_kbps[i];
        }
    }
    return best;
}

static void reset_session_locked(struct dijun_lhdcv5_proxy_ctx *ctx)
{
    ctx->mode                    = DIJUN_LHDCV5_MODE_DETECTING;
    ctx->avdtp_state             = DIJUN_AVDTP_ST_IDLE;
    ctx->acl_handle              = 0u;
    ctx->acl_connected           = false;
    ctx->sco_handle              = 0u;
    ctx->sco_active              = false;
    ctx->pending_l2cap_scid      = 0u;
    ctx->pending_l2cap_psm       = 0u;
    ctx->pending_l2cap_from_host = false;
    ctx->sig_local_cid           = 0u;
    ctx->sig_remote_cid          = 0u;
    ctx->media_local_cid         = 0u;
    ctx->media_remote_cid        = 0u;
    ctx->peer_mtu                = DIJUN_L2CAP_DEFAULT_MTU;
    memset(ctx->peer_seps, 0, sizeof(ctx->peer_seps));
    ctx->peer_sep_count          = 0u;
    ctx->peer_lhdcv5_seid        = 0u;
    memset(ctx->peer_lhdcv5_caps_ie, 0, sizeof(ctx->peer_lhdcv5_caps_ie));
    ctx->has_peer_lhdcv5_caps    = false;
    ctx->saw_non_lhdc_only       = false;
    ctx->last_host_tx_label      = 0u;
    ctx->last_host_sig_id        = 0u;
    ctx->last_host_query_seid    = 0u;
    ctx->host_set_cfg_rewritten  = false;
    ctx->host_reconf_rewritten   = false;
    ctx->active_acp_seid         = 0u;
    ctx->active_int_seid         = 0u;
    memset(ctx->negotiated_ie, 0, sizeof(ctx->negotiated_ie));
    memset(&ctx->negotiated_params, 0, sizeof(ctx->negotiated_params));
    ctx->active_bitrate_kbps     = ctx->policy.max_bitrate_kbps ? ctx->policy.max_bitrate_kbps : 900u;
    ctx->low_latency_active      = ctx->policy.prefer_low_latency;
    ctx->last_abr_change_ms      = 0u;
    ctx->abr_good_streak         = 0u;
    ctx->peer_delay_tenth_ms     = 0u;
    ctx->acl_credits_avail       = ctx->acl_credits_max;
    memset(&ctx->tx_acl_frag, 0, sizeof(ctx->tx_acl_frag));
    memset(&ctx->rx_acl_frag, 0, sizeof(ctx->rx_acl_frag));
    memset(&ctx->tx_avdtp_frag, 0, sizeof(ctx->tx_avdtp_frag));
    memset(&ctx->rx_avdtp_frag, 0, sizeof(ctx->rx_avdtp_frag));
    ctx->rtp_seq                 = 1u;
    ctx->rtp_ts                  = 0u;
    ctx->lhdc_frame_seq          = 0u;
}

void dijun_lhdcv5_proxy_default_policy(struct dijun_lhdcv5_proxy_policy *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->enable_lhdcv5_proxy    = true;
    out->prefer_sample_rate_hz  = 96000u;
    out->prefer_bits_per_sample = 24u;
    out->prefer_low_latency     = false;
    out->enable_abr             = true;
    out->max_bitrate_kbps       = 1000u;
    out->min_bitrate_kbps       = 128u;
    out->acl_max_data_len       = 672u;
    out->initial_acl_credits    = 8u;
    out->virtual_sbc_seid       = 1u;
}

int dijun_lhdcv5_proxy_init(struct dijun_lhdcv5_proxy_ctx *ctx,
                            const struct dijun_lhdcv5_proxy_policy *policy)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    if (policy) {
        ctx->policy = *policy;
    } else {
        dijun_lhdcv5_proxy_default_policy(&ctx->policy);
    }
    if (ctx->policy.acl_max_data_len < 64u || ctx->policy.acl_max_data_len > 1021u) {
        ctx->policy.acl_max_data_len = 672u;
    }
    if (ctx->policy.initial_acl_credits == 0u || ctx->policy.initial_acl_credits > 64u) {
        ctx->policy.initial_acl_credits = 8u;
    }
    if (ctx->policy.virtual_sbc_seid == 0u || ctx->policy.virtual_sbc_seid > 62u) {
        ctx->policy.virtual_sbc_seid = 1u;
    }
    ctx->acl_credits_max = ctx->policy.initial_acl_credits;
    ctx->rtp_ssrc        = 0x4C484435u; /* "LHD5" */
    reset_session_locked(ctx);
    ctx->initialized = true;
    return 0;
}

void dijun_lhdcv5_proxy_deinit(struct dijun_lhdcv5_proxy_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

void dijun_lhdcv5_proxy_reset_session(struct dijun_lhdcv5_proxy_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    reset_session_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);
}

static bool build_h4_acl_l2cap_frame(uint16_t handle, uint16_t dst_cid,
                                     const uint8_t *payload, size_t plen,
                                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out || !out_len || !payload) return false;
    size_t l2cap_total = 4u + plen;
    size_t total = 1u + 4u + l2cap_total;
    if (total > out_cap || l2cap_total > 0xFFFFu || plen > 0xFFFFu) return false;
    out[0] = DIJUN_H4_TYPE_ACL;
    /* PB = 0b00 (First Non-Automatically-Flushable / Host->Ctrl), BC = 0b00 */
    wr_le16(out + 1, (uint16_t)(handle & 0x0FFFu));
    wr_le16(out + 3, (uint16_t)l2cap_total);
    wr_le16(out + 5, (uint16_t)plen);
    wr_le16(out + 7, dst_cid);
    memcpy(out + 9, payload, plen);
    *out_len = total;
    return true;
}

static bool build_avdtp_reject_h4(uint16_t handle, uint16_t dst_cid,
                                  uint8_t tx_label, uint8_t sig_id,
                                  uint8_t first_param, bool has_first_param,
                                  uint8_t err_code,
                                  uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t av[4];
    size_t alen = 0u;
    av[alen++] = (uint8_t)(((tx_label & 0x0Fu) << 4) |
                           (DIJUN_AVDTP_PKT_SINGLE << 2) |
                           DIJUN_AVDTP_MSG_RESPONSE_REJECT);
    av[alen++] = (uint8_t)(sig_id & 0x3Fu);
    if (has_first_param) {
        av[alen++] = first_param;
    }
    av[alen++] = err_code;
    return build_h4_acl_l2cap_frame(handle, dst_cid, av, alen, out, out_cap, out_len);
}

enum acl_parse_kind {
    ACL_PARSE_MALFORMED  = 0,
    ACL_PARSE_COMPLETE   = 1,
    ACL_PARSE_FRAG_PASS  = 2,
};

static enum acl_parse_kind parse_acl_l2cap_tracked(
    struct dijun_acl_frag_track *frag,
    const uint8_t *in, size_t len,
    uint16_t *out_handle, uint8_t *out_pb,
    uint16_t *out_cid,
    const uint8_t **out_pay, size_t *out_plen)
{
    if (!frag || !in || len < 5u || in[0] != DIJUN_H4_TYPE_ACL) return ACL_PARSE_MALFORMED;
    uint16_t raw_h   = rd_le16(in + 1);
    uint16_t acl_len = rd_le16(in + 3);
    if ((size_t)acl_len + 5u != len || acl_len == 0u) return ACL_PARSE_MALFORMED;

    uint16_t handle = (uint16_t)(raw_h & 0x0FFFu);
    uint8_t  pb     = (uint8_t)((raw_h >> 12) & 0x03u);
    if (pb == 0x03u) return ACL_PARSE_MALFORMED; /* Reserved PB value in HCI ACL */

    *out_handle = handle;
    *out_pb     = pb;
    *out_cid    = 0u;
    *out_pay    = NULL;
    *out_plen   = 0u;

    /* Continuation fragment (PB == 0x01): validate against active fragmented L2CAP PDU */
    if (pb == 0x01u) {
        if (!frag->active || frag->handle != handle) {
            return ACL_PARSE_MALFORMED; /* Orphan continuation fragment */
        }
        uint32_t next_rx = (uint32_t)frag->received_len + (uint32_t)acl_len;
        if (next_rx > (uint32_t)frag->expected_l2cap_len) {
            memset(frag, 0, sizeof(*frag));
            return ACL_PARSE_MALFORMED; /* Overflow beyond declared L2CAP length */
        }
        frag->received_len = (uint16_t)next_rx;
        *out_cid = frag->cid;
        if (frag->received_len == frag->expected_l2cap_len) {
            memset(frag, 0, sizeof(*frag));
        }
        return ACL_PARSE_FRAG_PASS;
    }

    /* First fragment (PB == 0x00 or 0x02): must carry full 4-byte L2CAP header */
    if (acl_len < 4u) return ACL_PARSE_MALFORMED;
    uint16_t l2cap_len = rd_le16(in + 5);
    uint16_t cid       = rd_le16(in + 7);
    size_t   avail_l2  = (size_t)acl_len - 4u;

    /* ACL payload exceeding declared L2CAP SDU length is malformed */
    if (avail_l2 > (size_t)l2cap_len) {
        return ACL_PARSE_MALFORMED;
    }

    /* Legitimate multi-fragment L2CAP first packet (l2cap_len > acl_len - 4): track & passthrough */
    if (avail_l2 < (size_t)l2cap_len) {
        frag->active             = true;
        frag->handle             = handle;
        frag->cid                = cid;
        frag->expected_l2cap_len = l2cap_len;
        frag->received_len       = (uint16_t)avail_l2;
        *out_cid = cid;
        return ACL_PARSE_FRAG_PASS;
    }

    /* Complete single-ACL L2CAP PDU */
    memset(frag, 0, sizeof(*frag));
    *out_cid  = cid;
    *out_pay  = in + 9u;
    *out_plen = l2cap_len;
    return ACL_PARSE_COMPLETE;
}

static void account_host_tx_acl_credit_locked(struct dijun_lhdcv5_proxy_ctx *ctx, uint16_t handle)
{
    if (!ctx) return;
    if (!ctx->acl_connected && handle != 0u) {
        ctx->acl_handle = handle;
        ctx->acl_connected = true;
    }
    if (ctx->acl_connected && handle == ctx->acl_handle) {
        if (ctx->acl_credits_avail > 0u) {
            ctx->acl_credits_avail--;
        } else {
            ctx->acl_credit_stalls++;
        }
        ctx->acl_credits_tx_passthrough++;
    }
}

/* Validate & track legitimate AVDTP v1.3 fragmented signaling packets (START / CONTINUE / END).
 * Returns: 1 = valid fragment (passthrough), 0 = SINGLE packet (parse normally), -1 = malformed (drop). */
static int handle_avdtp_frag_pkt_locked(struct dijun_lhdcv5_proxy_ctx *ctx,
                                        struct dijun_avdtp_frag_track *ft,
                                        const uint8_t *pay, size_t plen)
{
    if (!ft || !pay || plen < 1u) return -1;
    uint8_t tx_label = (uint8_t)((pay[0] >> 4) & 0x0Fu);
    uint8_t pkt_type = (uint8_t)((pay[0] >> 2) & 0x03u);

    if (pkt_type == DIJUN_AVDTP_PKT_SINGLE) {
        if (plen < 2u) return -1;
        return 0;
    }
    if (pkt_type == DIJUN_AVDTP_PKT_START) {
        /* AVDTP v1.3 Start Packet: [hdr(1B)][num_signal_packets(1B)][signal_id(1B)][params...] */
        if (plen < 3u || pay[1] < 2u) return -1;
        ft->active      = true;
        ft->tx_label    = tx_label;
        ft->remain_pkts = (uint8_t)(pay[1] - 1u);
        ctx->avdtp_frags_passthrough++;
        return 1;
    }
    if (pkt_type == DIJUN_AVDTP_PKT_CONTINUE) {
        if (!ft->active || ft->tx_label != tx_label || ft->remain_pkts < 2u) return -1;
        ft->remain_pkts--;
        ctx->avdtp_frags_passthrough++;
        return 1;
    }
    /* DIJUN_AVDTP_PKT_END */
    if (!ft->active || ft->tx_label != tx_label || ft->remain_pkts != 1u) return -1;
    memset(ft, 0, sizeof(*ft));
    ctx->avdtp_frags_passthrough++;
    return 1;
}

static void track_l2cap_signaling_locked(struct dijun_lhdcv5_proxy_ctx *ctx,
                                         uint16_t handle,
                                         bool from_host,
                                         const uint8_t *pay, size_t plen)
{
    if (plen < 4u) return;
    uint8_t code = pay[0];
    uint16_t slen = rd_le16(pay + 2);
    if ((size_t)slen + 4u > plen) return;
    const uint8_t *sp = pay + 4u;

    if (!ctx->acl_connected) {
        ctx->acl_handle = handle;
        ctx->acl_connected = true;
    }

    if (code == DIJUN_L2CAP_SIG_CONN_REQ && slen == 4u) {
        uint16_t psm  = rd_le16(sp + 0);
        uint16_t scid = rd_le16(sp + 2);
        if (psm == DIJUN_L2CAP_PSM_AVDTP && scid >= 0x0040u) {
            ctx->pending_l2cap_psm       = psm;
            ctx->pending_l2cap_scid      = scid;
            ctx->pending_l2cap_from_host = from_host;
        }
    } else if (code == DIJUN_L2CAP_SIG_CONN_RSP && slen == 8u) {
        uint16_t dcid   = rd_le16(sp + 0);
        uint16_t scid   = rd_le16(sp + 2);
        uint16_t result = rd_le16(sp + 4);
        if (result == 0u && ctx->pending_l2cap_psm == DIJUN_L2CAP_PSM_AVDTP &&
            scid == ctx->pending_l2cap_scid && dcid >= 0x0040u) {
            uint16_t lcid = ctx->pending_l2cap_from_host ? scid : dcid;
            uint16_t rcid = ctx->pending_l2cap_from_host ? dcid : scid;
            if (ctx->sig_local_cid == 0u) {
                ctx->sig_local_cid  = lcid;
                ctx->sig_remote_cid = rcid;
            } else if (ctx->media_local_cid == 0u) {
                ctx->media_local_cid  = lcid;
                ctx->media_remote_cid = rcid;
            }
            ctx->pending_l2cap_psm  = 0u;
            ctx->pending_l2cap_scid = 0u;
        }
    } else if (code == DIJUN_L2CAP_SIG_CONF_REQ && slen >= 4u) {
        uint16_t dcid = rd_le16(sp + 0);
        /* Peer configuring our media/sig channel tells us peer's accepted MTU */
        if (!from_host && (dcid == ctx->media_local_cid || dcid == ctx->sig_local_cid)) {
            size_t off = 4u;
            while (off + 2u <= slen) {
                uint8_t opt_type = sp[off] & 0x7Fu;
                uint8_t opt_len  = sp[off + 1u];
                if (off + 2u + opt_len > slen) break;
                if (opt_type == 0x01u && opt_len == 2u) {
                    uint16_t mtu = rd_le16(sp + off + 2u);
                    if (mtu >= DIJUN_L2CAP_MIN_MTU && mtu <= DIJUN_L2CAP_MAX_MTU) {
                        ctx->peer_mtu = mtu;
                    }
                }
                off += 2u + opt_len;
            }
        }
    } else if ((code == DIJUN_L2CAP_SIG_DISCONN_REQ || code == DIJUN_L2CAP_SIG_DISCONN_RSP) && slen == 4u) {
        uint16_t dcid = rd_le16(sp + 0);
        uint16_t scid = rd_le16(sp + 2);
        if (dcid == ctx->media_local_cid || scid == ctx->media_local_cid ||
            dcid == ctx->media_remote_cid || scid == ctx->media_remote_cid) {
            ctx->media_local_cid  = 0u;
            ctx->media_remote_cid = 0u;
            if (ctx->avdtp_state == DIJUN_AVDTP_ST_STREAMING || ctx->avdtp_state == DIJUN_AVDTP_ST_OPEN) {
                ctx->avdtp_state = DIJUN_AVDTP_ST_IDLE;
            }
        } else if (dcid == ctx->sig_local_cid || scid == ctx->sig_local_cid ||
                   dcid == ctx->sig_remote_cid || scid == ctx->sig_remote_cid) {
            ctx->sig_local_cid  = 0u;
            ctx->sig_remote_cid = 0u;
            ctx->avdtp_state = DIJUN_AVDTP_ST_IDLE;
        }
    }
}

static struct dijun_avdtp_sep_entry *find_or_add_sep_locked(struct dijun_lhdcv5_proxy_ctx *ctx, uint8_t seid)
{
    for (size_t i = 0u; i < ctx->peer_sep_count; i++) {
        if (ctx->peer_seps[i].valid && ctx->peer_seps[i].seid == seid) {
            return &ctx->peer_seps[i];
        }
    }
    if (ctx->peer_sep_count >= DIJUN_LHDCV5_PROXY_MAX_SEPS) return NULL;
    struct dijun_avdtp_sep_entry *e = &ctx->peer_seps[ctx->peer_sep_count++];
    memset(e, 0, sizeof(*e));
    e->valid = true;
    e->seid  = seid;
    return e;
}

static bool parse_avdtp_caps_tlvs(const uint8_t *tlvs, size_t len,
                                  uint32_t *out_codec_type,
                                  uint8_t out_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN],
                                  uint8_t *out_ie_len,
                                  bool *out_delay_rep)
{
    *out_codec_type = DIJUN_BT_CODEC_UNKNOWN;
    *out_ie_len = 0u;
    if (out_delay_rep) *out_delay_rep = false;
    bool saw_codec = false;
    size_t off = 0u;
    while (off < len) {
        if (off + 2u > len) return false; /* truncated TLV header */
        uint8_t cat  = tlvs[off];
        uint8_t losc = tlvs[off + 1u];
        if (off + 2u + losc > len) return false; /* truncated TLV body */
        const uint8_t *val = tlvs + off + 2u;
        if (cat == DIJUN_AVDTP_SC_MEDIA_CODEC) {
            if (losc < 2u) return false;
            uint8_t mtype = (uint8_t)((val[0] >> 4) & 0x0Fu);
            uint8_t ctype = val[1];
            if (mtype != 0x00u) return false; /* Audio media type only */
            saw_codec = true;
            if (ctype == DIJUN_AVDTP_CODEC_SBC) {
                *out_codec_type = DIJUN_BT_CODEC_SBC;
            } else if (ctype == DIJUN_AVDTP_CODEC_AAC) {
                *out_codec_type = DIJUN_BT_CODEC_AAC;
            } else if (ctype == DIJUN_AVDTP_CODEC_NON_A2DP) {
                size_t vlen = (size_t)losc - 2u;
                uint32_t vc = dijun_bt_identify_vendor_avdtp_ie(val + 2u, vlen);
                *out_codec_type = vc;
                if (vc == DIJUN_BT_CODEC_LHDC_V5) {
                    if (vlen != DIJUN_BT_LHDCV5_AVDTP_IE_LEN) return false;
                    memcpy(out_ie, val + 2u, DIJUN_BT_LHDCV5_AVDTP_IE_LEN);
                    *out_ie_len = DIJUN_BT_LHDCV5_AVDTP_IE_LEN;
                }
            }
        } else if (cat == DIJUN_AVDTP_SC_DELAY_REPORTING) {
            if (losc != 0u) return false;
            if (out_delay_rep) *out_delay_rep = true;
        }
        off += 2u + losc;
    }
    return saw_codec;
}

static bool build_negotiated_lhdcv5_ie_locked(struct dijun_lhdcv5_proxy_ctx *ctx,
                                              uint32_t prefer_sr,
                                              uint8_t prefer_bits,
                                              bool prefer_ll,
                                              uint8_t out_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN],
                                              struct dijun_bt_offload_lhdcv5_cfg *out_params)
{
    if (!ctx->has_peer_lhdcv5_caps) return false;
    uint8_t local_caps[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
    dijun_bt_lhdcv5_get_local_caps_ie(local_caps);
    /* Constrain local advertised SR/bits mask to preferred ceiling when explicitly selected */
    if (prefer_sr == 48000u) {
        local_caps[6] &= 0x30u; /* 48k | 44.1k */
    } else if (prefer_sr == 96000u) {
        local_caps[6] &= 0x34u; /* 96k | 48k | 44.1k */
    }
    if (prefer_bits == 16u) {
        local_caps[7] = (uint8_t)((local_caps[7] & 0xF8u) | 0x04u);
    } else if (prefer_bits == 24u) {
        local_caps[7] = (uint8_t)((local_caps[7] & 0xF8u) | 0x06u); /* 24b | 16b */
    }
    if (!prefer_ll) {
        local_caps[9] &= (uint8_t)(~0x40u);
    }

    int nrc = dijun_bt_lhdcv5_negotiate_ie(local_caps, ctx->peer_lhdcv5_caps_ie, out_params);
    if (nrc != 0) return false;
    /* Honor explicit 48kHz / 96kHz & 24-bit preference if supported in peer caps */
    struct dijun_bt_offload_lhdcv5_cfg p = *out_params;
    if (prefer_sr == 48000u && (ctx->peer_lhdcv5_caps_ie[6] & 0x10u)) p.sample_rate_hz = 48000u;
    if (prefer_sr == 96000u && (ctx->peer_lhdcv5_caps_ie[6] & 0x04u)) p.sample_rate_hz = 96000u;
    if (prefer_bits == 24u && (ctx->peer_lhdcv5_caps_ie[7] & 0x02u)) p.bits_per_sample = 24u;
    if (prefer_bits == 16u && (ctx->peer_lhdcv5_caps_ie[7] & 0x04u)) p.bits_per_sample = 16u;
    if (prefer_ll && (ctx->peer_lhdcv5_caps_ie[9] & 0x40u)) p.low_latency = 1u;
    else if (!prefer_ll) p.low_latency = 0u;

    if (dijun_bt_lhdcv5_build_avdtp_ie(&p, out_ie) != 0) return false;
    *out_params = p;
    return true;
}

static bool build_avdtp_set_or_reconf_lhdcv5_h4(uint16_t handle, uint16_t dst_cid,
                                                uint8_t tx_label, uint8_t sig_id,
                                                uint8_t acp_seid, uint8_t int_seid,
                                                bool include_transport,
                                                bool include_delay_rep,
                                                const uint8_t ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN],
                                                uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t av[48];
    size_t pos = 0u;
    av[pos++] = (uint8_t)(((tx_label & 0x0Fu) << 4) |
                          (DIJUN_AVDTP_PKT_SINGLE << 2) |
                          DIJUN_AVDTP_MSG_COMMAND);
    av[pos++] = (uint8_t)(sig_id & 0x3Fu);
    av[pos++] = (uint8_t)((acp_seid & 0x3Fu) << 2);
    if (sig_id == DIJUN_AVDTP_SIG_SET_CONFIGURATION) {
        av[pos++] = (uint8_t)((int_seid & 0x3Fu) << 2);
    }
    if (include_transport) {
        av[pos++] = DIJUN_AVDTP_SC_MEDIA_TRANSPORT;
        av[pos++] = 0x00u;
    }
    if (include_delay_rep) {
        av[pos++] = DIJUN_AVDTP_SC_DELAY_REPORTING;
        av[pos++] = 0x00u;
    }
    /* Media Codec Service Category: 0x07, len = 2 + 11 = 13 */
    av[pos++] = DIJUN_AVDTP_SC_MEDIA_CODEC;
    av[pos++] = (uint8_t)(2u + DIJUN_BT_LHDCV5_AVDTP_IE_LEN);
    av[pos++] = 0x00u; /* Media Type = Audio */
    av[pos++] = DIJUN_AVDTP_CODEC_NON_A2DP;
    memcpy(av + pos, ie, DIJUN_BT_LHDCV5_AVDTP_IE_LEN);
    pos += DIJUN_BT_LHDCV5_AVDTP_IE_LEN;

    return build_h4_acl_l2cap_frame(handle, dst_cid, av, pos, out, out_cap, out_len);
}

static bool is_avdtp_sig_cid_locked(const struct dijun_lhdcv5_proxy_ctx *ctx, uint16_t cid, bool from_host)
{
    if (ctx->sig_local_cid == 0u || ctx->sig_remote_cid == 0u) return false;
    return from_host ? (cid == ctx->sig_remote_cid) : (cid == ctx->sig_local_cid);
}

enum dijun_lhdcv5_proxy_action dijun_lhdcv5_proxy_process_host_tx(
    struct dijun_lhdcv5_proxy_ctx *ctx,
    const uint8_t *in_h4, size_t in_len,
    uint8_t *out_h4, size_t out_cap, size_t *out_len)
{
    if (!ctx || !ctx->initialized || !in_h4 || in_len == 0u) {
        if (out_len) *out_len = 0u;
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (out_len) *out_len = 0u;

    pthread_mutex_lock(&ctx->lock);

    /* Non-ACL H4 frames (HCI Command 0x01 / SCO 0x03) pass through byte-for-byte */
    if (in_h4[0] != DIJUN_H4_TYPE_ACL) {
        if (in_h4[0] != DIJUN_H4_TYPE_CMD && in_h4[0] != DIJUN_H4_TYPE_SCO) {
            ctx->pkts_dropped_malformed++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
        }
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    uint16_t handle = 0u, cid = 0u;
    uint8_t pb = 0u;
    const uint8_t *pay = NULL;
    size_t plen = 0u;
    enum acl_parse_kind apk = parse_acl_l2cap_tracked(&ctx->tx_acl_frag, in_h4, in_len,
                                                      &handle, &pb, &cid, &pay, &plen);
    if (apk == ACL_PARSE_MALFORMED) {
        ctx->pkts_dropped_malformed++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (apk == ACL_PARSE_FRAG_PASS) {
        account_host_tx_acl_credit_locked(ctx, handle);
        ctx->acl_multi_frags_passthrough++;
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (cid == DIJUN_L2CAP_CID_SIGNALING) {
        track_l2cap_signaling_locked(ctx, handle, true, pay, plen);
        account_host_tx_acl_credit_locked(ctx, handle);
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (!is_avdtp_sig_cid_locked(ctx, cid, true)) {
        /* Non-AVDTP-signaling ACL (HID / GATT / AVRCP / native media) -> 100% transparent */
        account_host_tx_acl_credit_locked(ctx, handle);
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    int av_frag = handle_avdtp_frag_pkt_locked(ctx, &ctx->tx_avdtp_frag, pay, plen);
    if (av_frag < 0) {
        ctx->pkts_dropped_malformed++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (av_frag > 0) {
        /* Legitimate fragmented AVDTP signaling packet: transparent passthrough */
        account_host_tx_acl_credit_locked(ctx, handle);
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    uint8_t tx_label = (uint8_t)((pay[0] >> 4) & 0x0Fu);
    uint8_t msg_type = (uint8_t)(pay[0] & 0x03u);
    uint8_t sig_id   = (uint8_t)(pay[1] & 0x3Fu);

    if (msg_type == DIJUN_AVDTP_MSG_COMMAND) {
        ctx->last_host_tx_label = tx_label;
        ctx->last_host_sig_id   = sig_id;

        if (sig_id == DIJUN_AVDTP_SIG_GET_CAPABILITIES || sig_id == DIJUN_AVDTP_SIG_GET_ALL_CAPS) {
            if (plen != 3u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            uint8_t acp_seid = (uint8_t)((pay[2] >> 2) & 0x3Fu);
            if (acp_seid == 0u || acp_seid > 62u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            ctx->last_host_query_seid = acp_seid;
            account_host_tx_acl_credit_locked(ctx, handle);
            ctx->pkts_passthrough++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_PASSTHROUGH;
        }

        if (sig_id == DIJUN_AVDTP_SIG_SET_CONFIGURATION) {
            if (plen < 6u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            if (ctx->avdtp_state != DIJUN_AVDTP_ST_IDLE) {
                if (out_h4 && out_cap > 0u &&
                    build_avdtp_reject_h4(handle, ctx->sig_local_cid, tx_label, sig_id,
                                          0x00u, true, DIJUN_AVDTP_ERR_BAD_STATE,
                                          out_h4, out_cap, out_len)) {
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_LOCAL_REPLY;
                }
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            uint8_t acp_seid = (uint8_t)((pay[2] >> 2) & 0x3Fu);
            uint8_t int_seid = (uint8_t)((pay[3] >> 2) & 0x3Fu);
            uint32_t req_codec = DIJUN_BT_CODEC_UNKNOWN;
            uint8_t req_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
            uint8_t req_ie_len = 0u;
            bool req_delay = false;
            if (acp_seid == 0u || int_seid == 0u ||
                !parse_avdtp_caps_tlvs(pay + 4u, plen - 4u, &req_codec, req_ie, &req_ie_len, &req_delay)) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }

            ctx->active_int_seid = int_seid;
            ctx->host_set_cfg_rewritten = false;

            /* Rewrite virtual SBC SET_CONFIGURATION into HiResBt LHDC V5 when peer supports LHDC V5 */
            if (ctx->policy.enable_lhdcv5_proxy &&
                ctx->mode != DIJUN_LHDCV5_MODE_TRANSPARENT &&
                ctx->mode != DIJUN_LHDCV5_MODE_FALLBACK_NATIVE &&
                ctx->peer_lhdcv5_seid != 0u &&
                ctx->has_peer_lhdcv5_caps &&
                (req_codec == DIJUN_BT_CODEC_SBC || req_codec == DIJUN_BT_CODEC_LHDC_V5)) {
                uint8_t neg_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
                struct dijun_bt_offload_lhdcv5_cfg neg_p;
                if (build_negotiated_lhdcv5_ie_locked(ctx,
                                                      ctx->policy.prefer_sample_rate_hz,
                                                      ctx->policy.prefer_bits_per_sample,
                                                      ctx->policy.prefer_low_latency,
                                                      neg_ie, &neg_p)) {
                    bool delay_cap = req_delay;
                    for (size_t i = 0u; i < ctx->peer_sep_count; i++) {
                        if (ctx->peer_seps[i].seid == ctx->peer_lhdcv5_seid) {
                            delay_cap = delay_cap && ctx->peer_seps[i].delay_reporting;
                            break;
                        }
                    }
                    if (build_avdtp_set_or_reconf_lhdcv5_h4(handle, cid, tx_label,
                                                            DIJUN_AVDTP_SIG_SET_CONFIGURATION,
                                                            ctx->peer_lhdcv5_seid, int_seid,
                                                            true, delay_cap, neg_ie,
                                                            out_h4, out_cap, out_len)) {
                        memcpy(ctx->negotiated_ie, neg_ie, sizeof(neg_ie));
                        ctx->negotiated_params   = neg_p;
                        ctx->active_acp_seid     = ctx->peer_lhdcv5_seid;
                        ctx->low_latency_active  = (neg_p.low_latency != 0u);
                        ctx->active_bitrate_kbps = clamp_abr_bitrate(ctx, lhdcv5_inx_to_kbps(neg_p.max_bitrate_inx));
                        ctx->host_set_cfg_rewritten = true;
                        account_host_tx_acl_credit_locked(ctx, handle);
                        ctx->pkts_rewritten++;
                        pthread_mutex_unlock(&ctx->lock);
                        return DIJUN_PROXY_ACT_REWRITTEN;
                    }
                }
            }

            /* Non-LHDC headset or fallback mode: 100% byte-identical passthrough */
            ctx->active_acp_seid = acp_seid;
            if (!ctx->has_peer_lhdcv5_caps) {
                ctx->mode = DIJUN_LHDCV5_MODE_TRANSPARENT;
            }
            account_host_tx_acl_credit_locked(ctx, handle);
            ctx->pkts_passthrough++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_PASSTHROUGH;
        }

        if (sig_id == DIJUN_AVDTP_SIG_RECONFIGURE) {
            if (plen < 5u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            if (ctx->avdtp_state != DIJUN_AVDTP_ST_OPEN) {
                if (out_h4 && out_cap > 0u &&
                    build_avdtp_reject_h4(handle, ctx->sig_local_cid, tx_label, sig_id,
                                          0x00u, true, DIJUN_AVDTP_ERR_BAD_STATE,
                                          out_h4, out_cap, out_len)) {
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_LOCAL_REPLY;
                }
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            ctx->host_reconf_rewritten = false;
            uint32_t rc_codec = DIJUN_BT_CODEC_UNKNOWN;
            uint8_t rc_ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
            uint8_t rc_ie_len = 0u;
            if (!parse_avdtp_caps_tlvs(pay + 3u, plen - 3u, &rc_codec, rc_ie, &rc_ie_len, NULL)) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            if (ctx->mode == DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE && rc_codec == DIJUN_BT_CODEC_LHDC_V5) {
                struct dijun_bt_offload_lhdcv5_cfg p;
                if (rc_ie_len != DIJUN_BT_LHDCV5_AVDTP_IE_LEN ||
                    dijun_bt_lhdcv5_parse_avdtp_ie(rc_ie, &p) != 0) {
                    ctx->pkts_dropped_malformed++;
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
                }
                memcpy(ctx->negotiated_ie, rc_ie, sizeof(rc_ie));
                ctx->negotiated_params   = p;
                ctx->low_latency_active  = (p.low_latency != 0u);
                ctx->active_bitrate_kbps = clamp_abr_bitrate(ctx, lhdcv5_inx_to_kbps(p.max_bitrate_inx));
                ctx->host_reconf_rewritten = true;
            }
            account_host_tx_acl_credit_locked(ctx, handle);
            ctx->pkts_passthrough++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_PASSTHROUGH;
        }

        if (sig_id == DIJUN_AVDTP_SIG_OPEN || sig_id == DIJUN_AVDTP_SIG_START ||
            sig_id == DIJUN_AVDTP_SIG_CLOSE || sig_id == DIJUN_AVDTP_SIG_SUSPEND ||
            sig_id == DIJUN_AVDTP_SIG_ABORT) {
            if (plen != 3u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            /* State guards matching AVDTP v1.3 specification */
            bool state_ok = true;
            if (sig_id == DIJUN_AVDTP_SIG_OPEN && ctx->avdtp_state != DIJUN_AVDTP_ST_CONFIGURED) state_ok = false;
            if (sig_id == DIJUN_AVDTP_SIG_START && ctx->avdtp_state != DIJUN_AVDTP_ST_OPEN) state_ok = false;
            if (sig_id == DIJUN_AVDTP_SIG_SUSPEND && ctx->avdtp_state != DIJUN_AVDTP_ST_STREAMING) state_ok = false;
            if (sig_id == DIJUN_AVDTP_SIG_CLOSE &&
                ctx->avdtp_state != DIJUN_AVDTP_ST_OPEN && ctx->avdtp_state != DIJUN_AVDTP_ST_STREAMING) state_ok = false;
            if (!state_ok || (sig_id == DIJUN_AVDTP_SIG_START && ctx->sco_active)) {
                if (out_h4 && out_cap > 0u &&
                    build_avdtp_reject_h4(handle, ctx->sig_local_cid, tx_label, sig_id,
                                          pay[2], (sig_id == DIJUN_AVDTP_SIG_START || sig_id == DIJUN_AVDTP_SIG_SUSPEND),
                                          DIJUN_AVDTP_ERR_BAD_STATE,
                                          out_h4, out_cap, out_len)) {
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_LOCAL_REPLY;
                }
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }

            /* Remap virtual ACP SEID -> peer LHDC V5 SEID when proxy active */
            if (ctx->mode == DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE &&
                ctx->peer_lhdcv5_seid != 0u &&
                ((pay[2] >> 2) & 0x3Fu) != ctx->peer_lhdcv5_seid) {
                uint8_t av[3] = { pay[0], pay[1], (uint8_t)((ctx->peer_lhdcv5_seid & 0x3Fu) << 2) };
                if (build_h4_acl_l2cap_frame(handle, cid, av, sizeof(av), out_h4, out_cap, out_len)) {
                    account_host_tx_acl_credit_locked(ctx, handle);
                    ctx->pkts_rewritten++;
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_REWRITTEN;
                }
            }
        }
    }

    account_host_tx_acl_credit_locked(ctx, handle);
    ctx->pkts_passthrough++;
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_PROXY_ACT_PASSTHROUGH;
}

static void handle_hci_event_locked(struct dijun_lhdcv5_proxy_ctx *ctx, const uint8_t *in_h4, size_t in_len)
{
    if (in_len < 3u) return;
    uint8_t evt_code = in_h4[1];
    uint8_t param_len = in_h4[2];
    if ((size_t)param_len + 3u != in_len) {
        ctx->pkts_dropped_malformed++;
        return;
    }
    const uint8_t *p = in_h4 + 3u;

    if (evt_code == DIJUN_HCI_EVT_DISCONN_COMPLETE && param_len == 4u) {
        uint8_t status = p[0];
        uint16_t handle = rd_le16(p + 1) & 0x0FFFu;
        if (status == 0u) {
            if (ctx->sco_active && handle == ctx->sco_handle) {
                ctx->sco_active = false;
                ctx->sco_handle = 0u;
            } else if (ctx->acl_connected && handle == ctx->acl_handle) {
                reset_session_locked(ctx);
            }
        }
    } else if (evt_code == DIJUN_HCI_EVT_NUM_COMPLETED_PKTS && param_len >= 1u) {
        uint8_t n_handles = p[0];
        if ((size_t)1u + (size_t)n_handles * 4u != (size_t)param_len) {
            ctx->pkts_dropped_malformed++;
            return;
        }
        for (uint8_t i = 0u; i < n_handles; i++) {
            uint16_t h   = rd_le16(p + 1u + (size_t)i * 4u) & 0x0FFFu;
            uint16_t cnt = rd_le16(p + 3u + (size_t)i * 4u);
            if (ctx->acl_connected && h == ctx->acl_handle) {
                uint32_t next = (uint32_t)ctx->acl_credits_avail + (uint32_t)cnt;
                if (next > ctx->acl_credits_max) {
                    /* Guard against bogus/forged credit over-reclaim */
                    next = ctx->acl_credits_max;
                }
                ctx->acl_credits_reclaimed += (uint64_t)(next - ctx->acl_credits_avail);
                ctx->acl_credits_avail = (uint16_t)next;
            }
        }
    } else if (evt_code == DIJUN_HCI_EVT_SYNC_CONN_COMPLETE && param_len >= 3u) {
        uint8_t status = p[0];
        uint16_t sco_h = rd_le16(p + 1) & 0x0FFFu;
        if (status == 0u) {
            ctx->sco_handle = sco_h;
            ctx->sco_active = true;
            ctx->sco_preemptions++;
            if (ctx->avdtp_state == DIJUN_AVDTP_ST_STREAMING) {
                ctx->avdtp_state = DIJUN_AVDTP_ST_OPEN;
            }
        }
    }
}

enum dijun_lhdcv5_proxy_action dijun_lhdcv5_proxy_process_ctrl_rx(
    struct dijun_lhdcv5_proxy_ctx *ctx,
    const uint8_t *in_h4, size_t in_len,
    uint8_t *out_h4, size_t out_cap, size_t *out_len)
{
    if (!ctx || !ctx->initialized || !in_h4 || in_len == 0u) {
        if (out_len) *out_len = 0u;
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (out_len) *out_len = 0u;

    pthread_mutex_lock(&ctx->lock);

    if (in_h4[0] == DIJUN_H4_TYPE_EVT) {
        if (in_len < 3u || (size_t)in_h4[2] + 3u != in_len) {
            ctx->pkts_dropped_malformed++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
        }
        handle_hci_event_locked(ctx, in_h4, in_len);
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (in_h4[0] == DIJUN_H4_TYPE_SCO) {
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (in_h4[0] != DIJUN_H4_TYPE_ACL) {
        ctx->pkts_dropped_malformed++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }

    uint16_t handle = 0u, cid = 0u;
    uint8_t pb = 0u;
    const uint8_t *pay = NULL;
    size_t plen = 0u;
    enum acl_parse_kind apk = parse_acl_l2cap_tracked(&ctx->rx_acl_frag, in_h4, in_len,
                                                      &handle, &pb, &cid, &pay, &plen);
    if (apk == ACL_PARSE_MALFORMED) {
        ctx->pkts_dropped_malformed++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (apk == ACL_PARSE_FRAG_PASS) {
        ctx->acl_multi_frags_passthrough++;
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (cid == DIJUN_L2CAP_CID_SIGNALING) {
        track_l2cap_signaling_locked(ctx, handle, false, pay, plen);
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    if (!is_avdtp_sig_cid_locked(ctx, cid, false)) {
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    int av_frag = handle_avdtp_frag_pkt_locked(ctx, &ctx->rx_avdtp_frag, pay, plen);
    if (av_frag < 0) {
        ctx->pkts_dropped_malformed++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
    }
    if (av_frag > 0) {
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    uint8_t tx_label = (uint8_t)((pay[0] >> 4) & 0x0Fu);
    uint8_t msg_type = (uint8_t)(pay[0] & 0x03u);
    uint8_t sig_id   = (uint8_t)(pay[1] & 0x3Fu);

    /* Peer-initiated reverse AVDTP commands (e.g., headset initiates SET_CONFIGURATION / DELAYREPORT / ABORT) */
    if (msg_type == DIJUN_AVDTP_MSG_COMMAND) {
        if (sig_id == DIJUN_AVDTP_SIG_DELAYREPORT) {
            if (plen != 5u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            ctx->peer_delay_tenth_ms = rd_be16(pay + 3u);
            ctx->pkts_passthrough++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_PASSTHROUGH;
        }
        if (sig_id == DIJUN_AVDTP_SIG_SET_CONFIGURATION) {
            if (plen < 6u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            uint32_t ctype = DIJUN_BT_CODEC_UNKNOWN;
            uint8_t ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
            uint8_t ielen = 0u;
            if (!parse_avdtp_caps_tlvs(pay + 4u, plen - 4u, &ctype, ie, &ielen, NULL)) {
                if (out_h4 && out_cap > 0u &&
                    build_avdtp_reject_h4(handle, ctx->sig_remote_cid, tx_label, sig_id,
                                          DIJUN_AVDTP_SC_MEDIA_CODEC, true,
                                          DIJUN_AVDTP_ERR_UNSUP_CONFIG,
                                          out_h4, out_cap, out_len)) {
                    ctx->pkts_dropped_malformed++;
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_LOCAL_REPLY;
                }
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            if (ctype == DIJUN_BT_CODEC_LHDC_V5) {
                struct dijun_bt_offload_lhdcv5_cfg p;
                if (!ctx->policy.enable_lhdcv5_proxy ||
                    ielen != DIJUN_BT_LHDCV5_AVDTP_IE_LEN ||
                    dijun_bt_lhdcv5_parse_avdtp_ie(ie, &p) != 0) {
                    if (out_h4 && out_cap > 0u &&
                        build_avdtp_reject_h4(handle, ctx->sig_remote_cid, tx_label, sig_id,
                                              DIJUN_AVDTP_SC_MEDIA_CODEC, true,
                                              DIJUN_AVDTP_ERR_UNSUP_CONFIG,
                                              out_h4, out_cap, out_len)) {
                        pthread_mutex_unlock(&ctx->lock);
                        return DIJUN_PROXY_ACT_LOCAL_REPLY;
                    }
                    ctx->pkts_dropped_malformed++;
                    pthread_mutex_unlock(&ctx->lock);
                    return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
                }
                memcpy(ctx->negotiated_ie, ie, sizeof(ie));
                ctx->negotiated_params   = p;
                ctx->active_acp_seid     = (uint8_t)((pay[2] >> 2) & 0x3Fu);
                ctx->active_int_seid     = (uint8_t)((pay[3] >> 2) & 0x3Fu);
                ctx->low_latency_active  = (p.low_latency != 0u);
                ctx->active_bitrate_kbps = clamp_abr_bitrate(ctx, lhdcv5_inx_to_kbps(p.max_bitrate_inx));
                ctx->mode                = DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE;
                ctx->avdtp_state         = DIJUN_AVDTP_ST_CONFIGURED;
            } else {
                ctx->mode        = DIJUN_LHDCV5_MODE_TRANSPARENT;
                ctx->avdtp_state = DIJUN_AVDTP_ST_CONFIGURED;
            }
            ctx->pkts_passthrough++;
            pthread_mutex_unlock(&ctx->lock);
            return DIJUN_PROXY_ACT_PASSTHROUGH;
        }
        if (sig_id == DIJUN_AVDTP_SIG_ABORT || sig_id == DIJUN_AVDTP_SIG_CLOSE) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_IDLE;
        } else if (sig_id == DIJUN_AVDTP_SIG_SUSPEND && ctx->avdtp_state == DIJUN_AVDTP_ST_STREAMING) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_OPEN;
        } else if (sig_id == DIJUN_AVDTP_SIG_START && ctx->avdtp_state == DIJUN_AVDTP_ST_OPEN && !ctx->sco_active) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_STREAMING;
        }
        ctx->pkts_passthrough++;
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_PROXY_ACT_PASSTHROUGH;
    }

    /* Peer Responses to Host AVDTP commands */
    if (msg_type == DIJUN_AVDTP_MSG_RESPONSE_ACCEPT) {
        if (sig_id == DIJUN_AVDTP_SIG_DISCOVER) {
            if (plen < 4u || ((plen - 2u) % 2u) != 0u) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            for (size_t off = 2u; off + 2u <= plen; off += 2u) {
                uint8_t seid   = (uint8_t)((pay[off] >> 2) & 0x3Fu);
                bool in_use    = ((pay[off] & 0x02u) != 0u);
                uint8_t mtype  = (uint8_t)((pay[off + 1u] >> 4) & 0x0Fu);
                uint8_t tsep   = (uint8_t)((pay[off + 1u] >> 3) & 0x01u);
                if (seid == 0u || seid > 62u) continue;
                struct dijun_avdtp_sep_entry *e = find_or_add_sep_locked(ctx, seid);
                if (e) {
                    e->in_use     = in_use;
                    e->media_type = mtype;
                    e->tsep       = tsep;
                }
            }
        } else if (sig_id == DIJUN_AVDTP_SIG_GET_CAPABILITIES || sig_id == DIJUN_AVDTP_SIG_GET_ALL_CAPS) {
            uint32_t ctype = DIJUN_BT_CODEC_UNKNOWN;
            uint8_t ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
            uint8_t ielen = 0u;
            bool drep = false;
            if (!parse_avdtp_caps_tlvs(pay + 2u, plen - 2u, &ctype, ie, &ielen, &drep)) {
                ctx->pkts_dropped_malformed++;
                pthread_mutex_unlock(&ctx->lock);
                return DIJUN_PROXY_ACT_DROP_FAIL_CLOSED;
            }
            uint8_t qseid = ctx->last_host_query_seid;
            struct dijun_avdtp_sep_entry *e = qseid ? find_or_add_sep_locked(ctx, qseid) : NULL;
            if (e) {
                e->codec_type = ctype;
                e->delay_reporting = drep;
                if (ielen > 0u) {
                    memcpy(e->raw_ie, ie, ielen);
                    e->raw_ie_len = ielen;
                }
            }
            if (ctype == DIJUN_BT_CODEC_LHDC_V5 && ielen == DIJUN_BT_LHDCV5_AVDTP_IE_LEN) {
                ctx->peer_lhdcv5_seid     = qseid;
                ctx->has_peer_lhdcv5_caps = true;
                memcpy(ctx->peer_lhdcv5_caps_ie, ie, DIJUN_BT_LHDCV5_AVDTP_IE_LEN);
                ctx->saw_non_lhdc_only    = false;
            } else if (!ctx->has_peer_lhdcv5_caps) {
                ctx->saw_non_lhdc_only = true;
            }
        } else if (sig_id == DIJUN_AVDTP_SIG_SET_CONFIGURATION) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_CONFIGURED;
            if (ctx->host_set_cfg_rewritten) {
                ctx->mode = DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE;
            } else if (!ctx->has_peer_lhdcv5_caps) {
                ctx->mode = DIJUN_LHDCV5_MODE_TRANSPARENT;
            }
        } else if (sig_id == DIJUN_AVDTP_SIG_OPEN) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_OPEN;
        } else if (sig_id == DIJUN_AVDTP_SIG_START) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_STREAMING;
        } else if (sig_id == DIJUN_AVDTP_SIG_SUSPEND) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_OPEN;
        } else if (sig_id == DIJUN_AVDTP_SIG_CLOSE || sig_id == DIJUN_AVDTP_SIG_ABORT) {
            ctx->avdtp_state = DIJUN_AVDTP_ST_IDLE;
        }
    } else if (msg_type == DIJUN_AVDTP_MSG_RESPONSE_REJECT || msg_type == DIJUN_AVDTP_MSG_GENERAL_REJECT) {
        if (sig_id == DIJUN_AVDTP_SIG_SET_CONFIGURATION && ctx->host_set_cfg_rewritten) {
            /* Peer rejected our LHDC V5 SET_CONFIGURATION -> Fail-Safe native fallback */
            ctx->host_set_cfg_rewritten = false;
            ctx->mode = DIJUN_LHDCV5_MODE_FALLBACK_NATIVE;
            ctx->avdtp_state = DIJUN_AVDTP_ST_IDLE;
            ctx->fallback_events++;
        }
    }

    ctx->pkts_passthrough++;
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_PROXY_ACT_PASSTHROUGH;
}

int dijun_lhdcv5_proxy_set_low_latency(struct dijun_lhdcv5_proxy_ctx *ctx, bool enable_ll)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    ctx->low_latency_active = enable_ll;
    ctx->policy.prefer_low_latency = enable_ll;
    ctx->active_bitrate_kbps = clamp_abr_bitrate(ctx, ctx->active_bitrate_kbps);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_lhdcv5_proxy_update_abr(struct dijun_lhdcv5_proxy_ctx *ctx,
                                  const struct dijun_lhdcv5_abr_metrics *m,
                                  uint32_t *out_new_bitrate_kbps)
{
    if (!ctx || !ctx->initialized || !m) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    if (!ctx->policy.enable_abr) {
        if (out_new_bitrate_kbps) *out_new_bitrate_kbps = ctx->active_bitrate_kbps;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    size_t idx = 0u;
    for (size_t i = 0u; i < ABR_LADDER_LEN; i++) {
        if (k_abr_ladder_kbps[i] <= ctx->active_bitrate_kbps) idx = i;
    }

    bool severe_drop = (m->rssi_dbm <= -78 || m->pkt_loss_permille >= 30u || m->tx_queue_depth >= 10u);
    bool mild_drop   = (m->rssi_dbm <= -72 || m->pkt_loss_permille >= 10u || m->tx_queue_depth >= 6u);
    bool strong_link = (m->rssi_dbm >= -60 && m->pkt_loss_permille == 0u && m->tx_queue_depth <= 2u);

    uint32_t next_kbps = ctx->active_bitrate_kbps;
    if (severe_drop) {
        ctx->abr_good_streak = 0u;
        size_t target_idx = (idx >= 2u) ? (idx - 2u) : 0u;
        next_kbps = clamp_abr_bitrate(ctx, k_abr_ladder_kbps[target_idx]);
        if (next_kbps < ctx->active_bitrate_kbps) {
            ctx->active_bitrate_kbps = next_kbps;
            ctx->last_abr_change_ms  = m->now_ms;
            ctx->abr_step_downs++;
        }
    } else if (mild_drop) {
        ctx->abr_good_streak = 0u;
        if (idx > 0u) {
            next_kbps = clamp_abr_bitrate(ctx, k_abr_ladder_kbps[idx - 1u]);
            if (next_kbps < ctx->active_bitrate_kbps) {
                ctx->active_bitrate_kbps = next_kbps;
                ctx->last_abr_change_ms  = m->now_ms;
                ctx->abr_step_downs++;
            }
        }
    } else if (strong_link) {
        ctx->abr_good_streak++;
        /* Hysteresis: require >= 3 consecutive good samples AND >= 1500ms dwell before stepping up */
        bool dwell_ok = (ctx->last_abr_change_ms == 0u) ||
                        (m->now_ms >= ctx->last_abr_change_ms + 1500ull);
        if (ctx->abr_good_streak >= 3u && dwell_ok && idx + 1u < ABR_LADDER_LEN) {
            next_kbps = clamp_abr_bitrate(ctx, k_abr_ladder_kbps[idx + 1u]);
            if (next_kbps > ctx->active_bitrate_kbps) {
                ctx->active_bitrate_kbps = next_kbps;
                ctx->last_abr_change_ms  = m->now_ms;
                ctx->abr_good_streak     = 0u;
                ctx->abr_step_ups++;
            }
        }
    } else {
        ctx->abr_good_streak = 0u;
    }

    if (out_new_bitrate_kbps) *out_new_bitrate_kbps = ctx->active_bitrate_kbps;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_lhdcv5_proxy_build_reconfigure_h4(struct dijun_lhdcv5_proxy_ctx *ctx,
                                            uint8_t tx_label,
                                            uint32_t target_sr_hz,
                                            uint8_t target_bits,
                                            bool target_ll,
                                            uint8_t *out_h4, size_t out_cap, size_t *out_len)
{
    if (!ctx || !ctx->initialized || !out_h4 || !out_len) return -EINVAL;
    if ((target_sr_hz != 48000u && target_sr_hz != 96000u) ||
        (target_bits != 16u && target_bits != 24u)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->mode != DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE ||
        ctx->avdtp_state != DIJUN_AVDTP_ST_OPEN ||
        ctx->sig_remote_cid == 0u || ctx->peer_lhdcv5_seid == 0u) {
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }
    uint8_t ie[DIJUN_BT_LHDCV5_AVDTP_IE_LEN];
    struct dijun_bt_offload_lhdcv5_cfg p;
    if (!build_negotiated_lhdcv5_ie_locked(ctx, target_sr_hz, target_bits, target_ll, ie, &p)) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOTSUP;
    }
    bool ok = build_avdtp_set_or_reconf_lhdcv5_h4(ctx->acl_handle, ctx->sig_remote_cid,
                                                  tx_label, DIJUN_AVDTP_SIG_RECONFIGURE,
                                                  ctx->peer_lhdcv5_seid, 0u,
                                                  false, false, ie,
                                                  out_h4, out_cap, out_len);
    if (ok) {
        memcpy(ctx->negotiated_ie, ie, sizeof(ie));
        ctx->negotiated_params   = p;
        ctx->low_latency_active  = (p.low_latency != 0u);
        ctx->active_bitrate_kbps = clamp_abr_bitrate(ctx, lhdcv5_inx_to_kbps(p.max_bitrate_inx));
        ctx->pkts_rewritten++;
    }
    pthread_mutex_unlock(&ctx->lock);
    return ok ? 0 : -ENOSPC;
}

int dijun_lhdcv5_proxy_pack_media_to_acl(struct dijun_lhdcv5_proxy_ctx *ctx,
                                         const uint8_t *encoded_payload,
                                         size_t payload_len,
                                         uint8_t frame_count,
                                         uint32_t pcm_samples_per_pkt,
                                         struct dijun_lhdcv5_acl_frag *out_frags,
                                         size_t max_frags,
                                         size_t *out_frag_count)
{
    if (!ctx || !ctx->initialized || !encoded_payload || payload_len == 0u ||
        frame_count == 0u || !out_frags || max_frags == 0u || !out_frag_count) {
        return -EINVAL;
    }
    *out_frag_count = 0u;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->mode != DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE ||
        ctx->avdtp_state != DIJUN_AVDTP_ST_STREAMING ||
        ctx->sco_active ||
        ctx->media_remote_cid == 0u) {
        pthread_mutex_unlock(&ctx->lock);
        return -EPIPE;
    }

    size_t l2cap_payload_len = DIJUN_LHDCV5_RTP_HDR_LEN + DIJUN_LHDCV5_MEDIA_HDR_LEN + payload_len;
    if (l2cap_payload_len > ctx->peer_mtu || l2cap_payload_len > (DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES - 16u)) {
        pthread_mutex_unlock(&ctx->lock);
        return -EMSGSIZE;
    }

    /* Assemble full L2CAP SDU: [l2cap_len 2B][media_remote_cid 2B][RTP 12B][HiResBt 2B][payload] */
    uint8_t l2cap_sdu[DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES];
    size_t sdu_len = 4u + l2cap_payload_len;
    wr_le16(l2cap_sdu + 0u, (uint16_t)l2cap_payload_len);
    wr_le16(l2cap_sdu + 2u, ctx->media_remote_cid);

    /* RFC 3550 RTP Header (12 bytes) */
    uint8_t *rtp = l2cap_sdu + 4u;
    rtp[0] = 0x80u; /* V=2, P=0, X=0, CC=0 */
    rtp[1] = 0x60u; /* M=0, PT=96 (dynamic A2DP vendor payload) */
    wr_be16(rtp + 2u, ctx->rtp_seq);
    wr_be32(rtp + 4u, ctx->rtp_ts);
    wr_be32(rtp + 8u, ctx->rtp_ssrc);

    /* HiResBt LHDC V5 2-byte media payload header */
    uint8_t *mh = rtp + DIJUN_LHDCV5_RTP_HDR_LEN;
    mh[0] = (uint8_t)((ctx->low_latency_active ? 0x80u : 0x00u) |
                      ((frame_count & 0x0Fu) << 2));
    mh[1] = ctx->lhdc_frame_seq;

    memcpy(mh + DIJUN_LHDCV5_MEDIA_HDR_LEN, encoded_payload, payload_len);

    /* Fragment SDU into HCI H4 ACL fragments bounded by acl_max_data_len */
    size_t max_acl = ctx->policy.acl_max_data_len;
    size_t needed_frags = (sdu_len + max_acl - 1u) / max_acl;
    if (needed_frags > max_frags || needed_frags > DIJUN_LHDCV5_PROXY_MAX_ACL_FRAGS) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOSPC;
    }
    if (needed_frags > ctx->acl_credits_avail) {
        ctx->acl_credit_stalls++;
        pthread_mutex_unlock(&ctx->lock);
        return -EAGAIN;
    }

    size_t off = 0u;
    size_t fidx = 0u;
    while (off < sdu_len) {
        size_t chunk = sdu_len - off;
        if (chunk > max_acl) chunk = max_acl;
        uint8_t pb = (fidx == 0u) ? 0x00u : 0x01u; /* First Non-Auto-Flushable vs Continuation */
        uint16_t hdr_h = (uint16_t)((ctx->acl_handle & 0x0FFFu) | ((uint16_t)pb << 12));
        uint8_t *dst = out_frags[fidx].data;
        dst[0] = DIJUN_H4_TYPE_ACL;
        wr_le16(dst + 1u, hdr_h);
        wr_le16(dst + 3u, (uint16_t)chunk);
        memcpy(dst + 5u, l2cap_sdu + off, chunk);
        out_frags[fidx].len = 5u + chunk;
        off += chunk;
        fidx++;
    }

    /* Commit credit deduction & sequence advance atomically */
    ctx->acl_credits_avail = (uint16_t)(ctx->acl_credits_avail - (uint16_t)fidx);
    ctx->rtp_seq++;
    ctx->rtp_ts += pcm_samples_per_pkt;
    ctx->lhdc_frame_seq++;
    ctx->pkts_media_packed++;
    ctx->acl_frags_emitted += fidx;
    *out_frag_count = fidx;

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_lhdcv5_proxy_reassemble_media_acl(const struct dijun_lhdcv5_acl_frag *frags,
                                            size_t frag_count,
                                            uint16_t expected_handle,
                                            uint16_t expected_cid,
                                            uint16_t *out_rtp_seq,
                                            uint32_t *out_rtp_ts,
                                            uint8_t *out_frame_count,
                                            uint8_t *out_payload,
                                            size_t out_cap,
                                            size_t *out_payload_len)
{
    if (!frags || frag_count == 0u || !out_payload || !out_payload_len) return -EINVAL;
    uint8_t sdu[DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES];
    size_t sdu_pos = 0u;

    for (size_t i = 0u; i < frag_count; i++) {
        const uint8_t *d = frags[i].data;
        size_t n = frags[i].len;
        if (n < 6u || d[0] != DIJUN_H4_TYPE_ACL) return -EBADMSG;
        uint16_t raw_h = rd_le16(d + 1u);
        uint16_t h = raw_h & 0x0FFFu;
        uint8_t pb = (uint8_t)((raw_h >> 12) & 0x03u);
        uint16_t acl_len = rd_le16(d + 3u);
        if ((size_t)acl_len + 5u != n) return -EBADMSG;
        if (h != expected_handle) return -EBADMSG;
        if (i == 0u && pb != 0x00u && pb != 0x02u) return -EBADMSG;
        if (i > 0u && pb != 0x01u) return -EBADMSG;
        if (sdu_pos + acl_len > sizeof(sdu)) return -EMSGSIZE;
        memcpy(sdu + sdu_pos, d + 5u, acl_len);
        sdu_pos += acl_len;
    }

    if (sdu_pos < 4u + DIJUN_LHDCV5_RTP_HDR_LEN + DIJUN_LHDCV5_MEDIA_HDR_LEN) return -EBADMSG;
    uint16_t l2cap_len = rd_le16(sdu + 0u);
    uint16_t cid       = rd_le16(sdu + 2u);
    if ((size_t)l2cap_len + 4u != sdu_pos || cid != expected_cid) return -EBADMSG;

    const uint8_t *rtp = sdu + 4u;
    if ((rtp[0] & 0xC0u) != 0x80u) return -EBADMSG;
    if (out_rtp_seq) *out_rtp_seq = rd_be16(rtp + 2u);
    if (out_rtp_ts)  *out_rtp_ts  = rd_be32(rtp + 4u);

    const uint8_t *mh = rtp + DIJUN_LHDCV5_RTP_HDR_LEN;
    if (out_frame_count) *out_frame_count = (uint8_t)((mh[0] >> 2) & 0x0Fu);

    size_t pay_len = (size_t)l2cap_len - DIJUN_LHDCV5_RTP_HDR_LEN - DIJUN_LHDCV5_MEDIA_HDR_LEN;
    if (pay_len > out_cap) return -ENOSPC;
    memcpy(out_payload, mh + DIJUN_LHDCV5_MEDIA_HDR_LEN, pay_len);
    *out_payload_len = pay_len;
    return 0;
}

void dijun_lhdcv5_proxy_get_stats(struct dijun_lhdcv5_proxy_ctx *ctx,
                                  struct dijun_lhdcv5_proxy_stats *out)
{
    if (!ctx || !out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    out->mode                 = ctx->mode;
    out->avdtp_state          = ctx->avdtp_state;
    out->acl_handle           = ctx->acl_handle;
    out->sig_local_cid        = ctx->sig_local_cid;
    out->sig_remote_cid       = ctx->sig_remote_cid;
    out->media_local_cid      = ctx->media_local_cid;
    out->media_remote_cid     = ctx->media_remote_cid;
    out->peer_mtu             = ctx->peer_mtu;
    out->acl_credits_avail    = ctx->acl_credits_avail;
    out->acl_credits_max      = ctx->acl_credits_max;
    out->peer_lhdcv5_seid     = ctx->peer_lhdcv5_seid;
    out->active_acp_seid      = ctx->active_acp_seid;
    out->active_int_seid      = ctx->active_int_seid;
    out->negotiated_sr_hz     = ctx->negotiated_params.sample_rate_hz;
    out->negotiated_bits      = ctx->negotiated_params.bits_per_sample;
    out->active_bitrate_kbps  = ctx->active_bitrate_kbps;
    out->low_latency_active   = ctx->low_latency_active;
    out->abr_enabled          = ctx->policy.enable_abr;
    out->sco_preempted        = ctx->sco_active;
    out->peer_delay_tenth_ms  = ctx->peer_delay_tenth_ms;
    out->pkts_passthrough     = ctx->pkts_passthrough;
    out->pkts_rewritten       = ctx->pkts_rewritten;
    out->pkts_dropped_malformed = ctx->pkts_dropped_malformed;
    out->pkts_media_packed    = ctx->pkts_media_packed;
    out->acl_frags_emitted           = ctx->acl_frags_emitted;
    out->acl_credit_stalls           = ctx->acl_credit_stalls;
    out->acl_credits_tx_passthrough  = ctx->acl_credits_tx_passthrough;
    out->acl_credits_reclaimed       = ctx->acl_credits_reclaimed;
    out->acl_multi_frags_passthrough = ctx->acl_multi_frags_passthrough;
    out->avdtp_frags_passthrough     = ctx->avdtp_frags_passthrough;
    out->abr_step_downs              = ctx->abr_step_downs;
    out->abr_step_ups         = ctx->abr_step_ups;
    out->fallback_events      = ctx->fallback_events;
    out->sco_preemptions      = ctx->sco_preemptions;
    pthread_mutex_unlock(&ctx->lock);
}
