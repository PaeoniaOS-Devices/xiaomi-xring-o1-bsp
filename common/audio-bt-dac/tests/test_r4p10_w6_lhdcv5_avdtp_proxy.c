/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w6_lhdcv5_avdtp_proxy.c - Comprehensive Host 5-Mode Tests for Deliverable 2:
 *   Bluetooth LHDC V5 Path 1 Transparent AVDTP Proxy & Codec Negotiation Bridge.
 */
#define _GNU_SOURCE
#include "dijun_lhdcv5_avdtp_proxy.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void wr16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static size_t mk_acl_l2cap(uint16_t h, uint16_t cid, const uint8_t *pay, size_t plen, uint8_t *out)
{
    out[0] = DIJUN_H4_TYPE_ACL;
    wr16_le(out + 1, h);
    wr16_le(out + 3, (uint16_t)(4u + plen));
    wr16_le(out + 5, (uint16_t)plen);
    wr16_le(out + 7, cid);
    if (plen > 0u && pay) memcpy(out + 9, pay, plen);
    return 9u + plen;
}

static void setup_avdtp_channels(struct dijun_lhdcv5_proxy_ctx *ctx, uint16_t handle, uint16_t peer_mtu)
{
    uint8_t pkt[128], out[128];
    size_t olen = 0u;

    /* Signaling channel: host 0x0040 <-> peer 0x0050 */
    uint8_t creq1[8] = { DIJUN_L2CAP_SIG_CONN_REQ, 1, 4, 0, 0x19, 0x00, 0x40, 0x00 };
    uint8_t crsp1[12] = { DIJUN_L2CAP_SIG_CONN_RSP, 1, 8, 0, 0x50, 0x00, 0x40, 0x00, 0, 0, 0, 0 };
    size_t n = mk_acl_l2cap(handle, DIJUN_L2CAP_CID_SIGNALING, creq1, sizeof(creq1), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "L2CAP sig CONN_REQ passthrough");
    n = mk_acl_l2cap(handle, DIJUN_L2CAP_CID_SIGNALING, crsp1, sizeof(crsp1), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "L2CAP sig CONN_RSP passthrough");

    /* Media channel: host 0x0041 <-> peer 0x0051 */
    uint8_t creq2[8] = { DIJUN_L2CAP_SIG_CONN_REQ, 2, 4, 0, 0x19, 0x00, 0x41, 0x00 };
    uint8_t crsp2[12] = { DIJUN_L2CAP_SIG_CONN_RSP, 2, 8, 0, 0x51, 0x00, 0x41, 0x00, 0, 0, 0, 0 };
    n = mk_acl_l2cap(handle, DIJUN_L2CAP_CID_SIGNALING, creq2, sizeof(creq2), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(ctx, pkt, n, out, sizeof(out), &olen);
    n = mk_acl_l2cap(handle, DIJUN_L2CAP_CID_SIGNALING, crsp2, sizeof(crsp2), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(ctx, pkt, n, out, sizeof(out), &olen);

    /* Peer L2CAP CONFIGURE_REQ advertising MTU */
    uint8_t cfg[12] = {
        DIJUN_L2CAP_SIG_CONF_REQ, 3, 8, 0,
        0x41, 0x00, 0x00, 0x00,
        0x01, 0x02, (uint8_t)(peer_mtu & 0xFFu), (uint8_t)((peer_mtu >> 8) & 0xFFu)
    };
    n = mk_acl_l2cap(handle, DIJUN_L2CAP_CID_SIGNALING, cfg, sizeof(cfg), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(ctx, pkt, n, out, sizeof(out), &olen);
}

/* --- Test 1: Full Forward LHDC V5 Negotiation, 96k/48k 24-bit Reconf, LL/ABR & Delay Report --- */
static void test_lhdcv5_forward_negotiation_and_reconf(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    struct dijun_lhdcv5_proxy_policy pol;
    dijun_lhdcv5_proxy_default_policy(&pol);
    pol.prefer_sample_rate_hz = 96000u;
    pol.prefer_bits_per_sample = 24u;
    pol.acl_max_data_len = 180u; /* force multi-fragment ACL splitting */
    pol.initial_acl_credits = 6u;
    CHECK(dijun_lhdcv5_proxy_init(&ctx, &pol) == 0, "proxy init");

    const uint16_t H = 0x0042u;
    setup_avdtp_channels(&ctx, H, 672u);

    uint8_t pkt[256], out[256];
    size_t olen = 0u;

    /* AVDTP DISCOVER */
    uint8_t disc_cmd[2] = { 0x10u, DIJUN_AVDTP_SIG_DISCOVER };
    size_t n = mk_acl_l2cap(H, 0x0050u, disc_cmd, sizeof(disc_cmd), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "DISCOVER cmd passthrough");

    /* Peer reports 3 SEPs: SEID 1 (SBC), SEID 2 (LDAC), SEID 5 (LHDC V5) */
    uint8_t disc_rsp[8] = {
        0x12u, DIJUN_AVDTP_SIG_DISCOVER,
        (uint8_t)(1u << 2), 0x08u,
        (uint8_t)(2u << 2), 0x08u,
        (uint8_t)(5u << 2), 0x08u
    };
    n = mk_acl_l2cap(H, 0x0040u, disc_rsp, sizeof(disc_rsp), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "DISCOVER rsp passthrough");

    /* Host queries SEP 5 -> Peer returns HiResBt LHDC V5 (0x053A / 0x4C35) + Delay Reporting */
    uint8_t gcap[3] = { 0x20u, DIJUN_AVDTP_SIG_GET_ALL_CAPS, (uint8_t)(5u << 2) };
    n = mk_acl_l2cap(H, 0x0050u, gcap, sizeof(gcap), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);

    uint8_t gcap_rsp[21];
    gcap_rsp[0] = 0x22u;
    gcap_rsp[1] = DIJUN_AVDTP_SIG_GET_ALL_CAPS;
    gcap_rsp[2] = DIJUN_AVDTP_SC_MEDIA_TRANSPORT; gcap_rsp[3] = 0;
    gcap_rsp[4] = DIJUN_AVDTP_SC_DELAY_REPORTING; gcap_rsp[5] = 0;
    gcap_rsp[6] = DIJUN_AVDTP_SC_MEDIA_CODEC; gcap_rsp[7] = 13;
    gcap_rsp[8] = 0x00; gcap_rsp[9] = 0xFF;
    dijun_bt_lhdcv5_get_local_caps_ie(gcap_rsp + 10);
    n = mk_acl_l2cap(H, 0x0040u, gcap_rsp, sizeof(gcap_rsp), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "GET_ALL_CAPS LHDC V5 parsed cleanly");

    /* Host (.130 closed stack) sends SBC SET_CONFIGURATION to virtual SEID 1 -> Proxy transparently rewrites to SEID 5 LHDC V5 96kHz 24-bit */
    uint8_t set_sbc[14] = {
        0x30u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(1u << 2), (uint8_t)(1u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_DELAY_REPORTING, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 6, 0x00, 0x00, 0x21, 0x15
    };
    /* SBC needs 4 info bytes -> make 16B */
    uint8_t set_sbc_full[16];
    memcpy(set_sbc_full, set_sbc, 14);
    set_sbc_full[14] = 2; set_sbc_full[15] = 53;
    n = mk_acl_l2cap(H, 0x0050u, set_sbc_full, sizeof(set_sbc_full), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_REWRITTEN,
          "SET_CONFIGURATION transparently rewritten to LHDC V5");
    CHECK(olen > 24u && ((out[9 + 2] >> 2) & 0x3Fu) == 5u, "rewritten ACP SEID == peer LHDC V5 SEID 5");
    /* Verify embedded HiResBt 0x053A / 0x4C35 vendor IE inside rewritten frame */
    const uint8_t *rew_ie = out + olen - DIJUN_BT_LHDCV5_AVDTP_IE_LEN;
    CHECK(dijun_bt_identify_vendor_avdtp_ie(rew_ie, DIJUN_BT_LHDCV5_AVDTP_IE_LEN) == DIJUN_BT_CODEC_LHDC_V5,
          "rewritten frame carries authentic 0x053A/0x4C35 LHDC V5 IE");

    /* Peer accepts SET_CONFIGURATION */
    uint8_t acc[2] = { 0x32u, DIJUN_AVDTP_SIG_SET_CONFIGURATION };
    n = mk_acl_l2cap(H, 0x0040u, acc, sizeof(acc), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    struct dijun_lhdcv5_proxy_stats st;
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.mode == DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE && st.avdtp_state == DIJUN_AVDTP_ST_CONFIGURED,
          "LHDC V5 active & CONFIGURED");
    CHECK(st.negotiated_sr_hz == 96000u && st.negotiated_bits == 24u, "negotiated 96 kHz / 24-bit");

    /* OPEN (host uses virtual SEID 1 -> proxy remaps to SEID 5) */
    uint8_t open_c[3] = { 0x40u, DIJUN_AVDTP_SIG_OPEN, (uint8_t)(1u << 2) };
    n = mk_acl_l2cap(H, 0x0050u, open_c, sizeof(open_c), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_REWRITTEN,
          "OPEN SEID remapped to peer SEID 5");
    CHECK(((out[9 + 2] >> 2) & 0x3Fu) == 5u, "OPEN carries SEID 5");
    uint8_t open_a[2] = { 0x42u, DIJUN_AVDTP_SIG_OPEN };
    n = mk_acl_l2cap(H, 0x0040u, open_a, sizeof(open_a), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    /* DELAYREPORT from peer: 185.0 ms (1850 tenth-ms = 0x073A) */
    uint8_t drep[5] = { 0x50u, DIJUN_AVDTP_SIG_DELAYREPORT, (uint8_t)(1u << 2), 0x07u, 0x3Au };
    n = mk_acl_l2cap(H, 0x0040u, drep, sizeof(drep), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "DELAYREPORT accepted");

    /* Dynamic RECONFIGURE in OPEN state: switch to 48 kHz / 24-bit / Low Latency ON */
    uint8_t reconf_h4[128];
    size_t reconf_len = 0u;
    CHECK(dijun_lhdcv5_proxy_build_reconfigure_h4(&ctx, 6u, 48000u, 24u, true,
                                                  reconf_h4, sizeof(reconf_h4), &reconf_len) == 0,
          "build RECONFIGURE 48kHz 24-bit LL");
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.negotiated_sr_hz == 48000u && st.negotiated_bits == 24u && st.low_latency_active,
          "reconfigured to 48 kHz / 24-bit / Low Latency");
    CHECK(st.active_bitrate_kbps <= 600u, "Low Latency clamps bitrate <= 600 kbps");
    CHECK(st.peer_delay_tenth_ms == 1850u, "peer delay telemetry captured (185.0 ms)");

    /* START -> STREAMING */
    uint8_t start_c[3] = { 0x70u, DIJUN_AVDTP_SIG_START, (uint8_t)(1u << 2) };
    n = mk_acl_l2cap(H, 0x0050u, start_c, sizeof(start_c), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_REWRITTEN,
          "START SEID remapped");
    uint8_t start_a[2] = { 0x72u, DIJUN_AVDTP_SIG_START };
    n = mk_acl_l2cap(H, 0x0040u, start_a, sizeof(start_a), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    /* RECONFIGURE while STREAMING must be rejected with AVDTP BAD_STATE (0x31) */
    CHECK(dijun_lhdcv5_proxy_build_reconfigure_h4(&ctx, 8u, 96000u, 24u, false,
                                                  reconf_h4, sizeof(reconf_h4), &reconf_len) == -EBUSY,
          "RECONFIGURE blocked during STREAMING");

    /* W6 P1-07: Unified ACL credit ledger accounted signaling TX; reclaim via NOCP before media burst */
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.acl_credits_tx_passthrough >= 6u, "W6 P1-07: signaling ACL TX accounted in unified credit ledger");
    {
        uint8_t nocp_sig[8] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_NUM_COMPLETED_PKTS, 5u, 1u,
                                (uint8_t)(H & 0xFFu), (uint8_t)(H >> 8), 0x10u, 0x00u };
        CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, nocp_sig, sizeof(nocp_sig), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
              "NOCP reclaims signaling credits before media burst");
        dijun_lhdcv5_proxy_get_stats(&ctx, &st);
        CHECK(st.acl_credits_avail == 6u && st.acl_credits_reclaimed >= 1u,
              "W6 P1-07: unified NOCP restored full 6 credits");
    }
    uint64_t stalls_before_media = st.acl_credit_stalls;

    /* RTP + HiResBt 2B + L2CAP + HCI ACL multi-fragment pack + credit ledger + reassemble */
    uint8_t enc_pay[420];
    for (size_t i = 0u; i < sizeof(enc_pay); i++) enc_pay[i] = (uint8_t)((i * 7u + 13u) & 0xFFu);
    struct dijun_lhdcv5_acl_frag frags[8];
    size_t fcnt = 0u;
    /* SDU = 4 + 12 + 2 + 420 = 438B; with acl_max=180B -> ceil(438/180)=3 frags */
    CHECK(dijun_lhdcv5_proxy_pack_media_to_acl(&ctx, enc_pay, sizeof(enc_pay), 2u, 480u, frags, 8u, &fcnt) == 0,
          "pack 420B media packet");
    CHECK(fcnt == 3u, "438B SDU splits into 3 ACL fragments at 180B ceiling");
    uint8_t re_pay[512];
    size_t re_len = 0u;
    uint16_t rseq = 0u;
    uint32_t rts = 0u;
    uint8_t rfc = 0u;
    CHECK(dijun_lhdcv5_proxy_reassemble_media_acl(frags, fcnt, H, 0x0051u, &rseq, &rts, &rfc,
                                                  re_pay, sizeof(re_pay), &re_len) == 0,
          "reassemble 3 ACL fragments");
    CHECK(rseq == 1u && rts == 0u && rfc == 2u && re_len == sizeof(enc_pay) &&
          memcmp(re_pay, enc_pay, sizeof(enc_pay)) == 0,
          "reassembled LHDC V5 payload & RTP metadata bit-exact");

    /* Exhaust remaining 3 credits (6 - 3 = 3 left -> 1 more 3-frag pkt succeeds, next stalls -EAGAIN) */
    CHECK(dijun_lhdcv5_proxy_pack_media_to_acl(&ctx, enc_pay, sizeof(enc_pay), 2u, 480u, frags, 8u, &fcnt) == 0,
          "second 3-frag pkt consumes remaining 3 credits");
    CHECK(dijun_lhdcv5_proxy_pack_media_to_acl(&ctx, enc_pay, sizeof(enc_pay), 2u, 480u, frags, 8u, &fcnt) == -EAGAIN,
          "zero credits triggers Fail-Closed -EAGAIN stall");

    /* Reclaim credits via HCI Event 0x13 (Number_Of_Completed_Packets) with bogus huge count -> clamped to max 6 */
    uint8_t nocp[8] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_NUM_COMPLETED_PKTS, 5u, 1u,
                        (uint8_t)(H & 0xFFu), (uint8_t)(H >> 8), 0xFFu, 0x00u };
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, nocp, sizeof(nocp), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "NOCP event processed");
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.acl_credits_avail == 6u && st.acl_credit_stalls == stalls_before_media + 1u,
          "credits reclaimed & clamped strictly to max=6");

    /* ABR hysteresis & Low Latency toggle */
    CHECK(dijun_lhdcv5_proxy_set_low_latency(&ctx, false) == 0, "disable LL");
    uint32_t br = 0u;
    struct dijun_lhdcv5_abr_metrics m_bad = { .rssi_dbm = -82, .tx_queue_depth = 12u, .pkt_loss_permille = 40u, .now_ms = 1000ull };
    CHECK(dijun_lhdcv5_proxy_update_abr(&ctx, &m_bad, &br) == 0 && br < 600u, "ABR rapid step-down on bad RF");
    uint32_t br_low = br;
    struct dijun_lhdcv5_abr_metrics m_good = { .rssi_dbm = -50, .tx_queue_depth = 1u, .pkt_loss_permille = 0u, .now_ms = 2000ull };
    /* Within 1500ms dwell -> must NOT jump up yet */
    (void)dijun_lhdcv5_proxy_update_abr(&ctx, &m_good, &br);
    CHECK(br == br_low, "ABR hysteresis holds bitrate during dwell window");
    /* After 3 consecutive good samples & >=1500ms dwell -> steps up cleanly */
    m_good.now_ms = 3000ull; (void)dijun_lhdcv5_proxy_update_abr(&ctx, &m_good, &br);
    m_good.now_ms = 3100ull; (void)dijun_lhdcv5_proxy_update_abr(&ctx, &m_good, &br);
    CHECK(br > br_low, "ABR steps up cleanly after sustained good link");

    /* HFP/eSCO preemption suspends media & blocks START until SCO disconnect */
    uint8_t sco_evt[6] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_SYNC_CONN_COMPLETE, 3u, 0u, 0x09u, 0x00u };
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, sco_evt, sizeof(sco_evt), out, sizeof(out), &olen);
    CHECK(dijun_lhdcv5_proxy_pack_media_to_acl(&ctx, enc_pay, 64u, 1u, 240u, frags, 4u, &fcnt) == -EPIPE,
          "media packing suspended during HFP/eSCO call");
    n = mk_acl_l2cap(H, 0x0050u, start_c, sizeof(start_c), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_LOCAL_REPLY,
          "START rejected locally during active SCO call");
    /* SCO disconnect releases preemption */
    uint8_t sco_disc[7] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_DISCONN_COMPLETE, 4u, 0u, 0x09u, 0x00u, 0x13u };
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, sco_disc, sizeof(sco_disc), out, sizeof(out), &olen);
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(!st.sco_preempted && st.sco_preemptions == 1u, "SCO disconnect clears preemption cleanly");

    /* ACL disconnect resets full session */
    uint8_t acl_disc[7] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_DISCONN_COMPLETE, 4u, 0u,
                            (uint8_t)(H & 0xFFu), (uint8_t)(H >> 8), 0x13u };
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, acl_disc, sizeof(acl_disc), out, sizeof(out), &olen);
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.avdtp_state == DIJUN_AVDTP_ST_IDLE && st.sig_local_cid == 0u && st.acl_credits_avail == 6u,
          "ACL disconnect cleanly resets channels, state & credits");

    dijun_lhdcv5_proxy_deinit(&ctx);
}

/* --- Test 2: Non-LHDC Headsets 100% Byte-Identical Transparent Passthrough (SBC/AAC/LDAC/L2HC) --- */
static void test_non_lhdc_100pct_transparent_passthrough(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    CHECK(dijun_lhdcv5_proxy_init(&ctx, NULL) == 0, "init transparent test");
    const uint16_t H = 0x0055u;
    setup_avdtp_channels(&ctx, H, 672u);

    uint8_t pkt[256], out[256];
    size_t olen = 0u;

    /* Peer advertises ONLY LDAC (0x012D / 0x00AA) + L2HC (0x027D / 0x4C37) + AAC + SBC */
    uint8_t gcap1[3] = { 0x10u, DIJUN_AVDTP_SIG_GET_CAPABILITIES, (uint8_t)(2u << 2) };
    size_t n = mk_acl_l2cap(H, 0x0050u, gcap1, sizeof(gcap1), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "LDAC query passthrough");

    /* LDAC Vendor IE: VID=0x0000012D, CID=0x00AA + 2B config */
    uint8_t ldac_rsp[16] = {
        0x12u, DIJUN_AVDTP_SIG_GET_CAPABILITIES,
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 10, 0x00, 0xFF,
        0x2D, 0x01, 0x00, 0x00, 0xAA, 0x00, 0x3C, 0x07
    };
    n = mk_acl_l2cap(H, 0x0040u, ldac_rsp, sizeof(ldac_rsp), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "LDAC caps 100% passthrough");

    /* L2HC Vendor IE: VID=0x0000027D, CID=0x4C37 */
    uint8_t gcap2[3] = { 0x20u, DIJUN_AVDTP_SIG_GET_CAPABILITIES, (uint8_t)(3u << 2) };
    n = mk_acl_l2cap(H, 0x0050u, gcap2, sizeof(gcap2), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);
    uint8_t l2hc_rsp[16] = {
        0x22u, DIJUN_AVDTP_SIG_GET_CAPABILITIES,
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 10, 0x00, 0xFF,
        0x7D, 0x02, 0x00, 0x00, 0x37, 0x4C, 0x01, 0x02
    };
    n = mk_acl_l2cap(H, 0x0040u, l2hc_rsp, sizeof(l2hc_rsp), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "L2HC caps 100% passthrough");

    /* Host configures LDAC on SEID 2 -> MUST stay 100% passthrough (zero rewrite!) */
    uint8_t set_ldac[18] = {
        0x30u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(2u << 2), (uint8_t)(1u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 10, 0x00, 0xFF,
        0x2D, 0x01, 0x00, 0x00, 0xAA, 0x00, 0x04, 0x01
    };
    n = mk_acl_l2cap(H, 0x0050u, set_ldac, sizeof(set_ldac), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "non-LHDC LDAC SET_CONFIGURATION 100% transparent passthrough");

    /* Non-AVDTP HID/GATT ACL & HCI CMD pass through untouched */
    uint8_t hci_cmd[4] = { DIJUN_H4_TYPE_CMD, 0x03, 0x0C, 0x00 };
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, hci_cmd, sizeof(hci_cmd), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "HCI CMD passthrough");
    uint8_t gatt_pay[5] = { 0x1B, 0x12, 0x00, 0xAA, 0xBB };
    n = mk_acl_l2cap(H, 0x0004u, gatt_pay, sizeof(gatt_pay), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "ATT/GATT CID 0x0004 passthrough");

    struct dijun_lhdcv5_proxy_stats st;
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.mode == DIJUN_LHDCV5_MODE_TRANSPARENT && st.pkts_rewritten == 0u,
          "zero packets rewritten for non-LHDC headsets");
    dijun_lhdcv5_proxy_deinit(&ctx);
}

/* --- Test 3: Peer Reject Fallback & Reverse Peer-Initiated Negotiation --- */
static void test_peer_reject_fallback_and_reverse_signaling(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    CHECK(dijun_lhdcv5_proxy_init(&ctx, NULL) == 0, "init fallback/reverse test");
    const uint16_t H = 0x0066u;
    setup_avdtp_channels(&ctx, H, 672u);

    uint8_t pkt[256], out[256];
    size_t olen = 0u;

    /* Discover LHDC V5 SEP 4, then peer rejects our rewritten SET_CONFIGURATION -> fallback native */
    uint8_t gcap[3] = { 0x10u, DIJUN_AVDTP_SIG_GET_ALL_CAPS, (uint8_t)(4u << 2) };
    size_t n = mk_acl_l2cap(H, 0x0050u, gcap, sizeof(gcap), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);
    uint8_t gcap_rsp[19] = {
        0x12u, DIJUN_AVDTP_SIG_GET_ALL_CAPS,
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 13, 0x00, 0xFF
    };
    dijun_bt_lhdcv5_get_local_caps_ie(gcap_rsp + 8);
    n = mk_acl_l2cap(H, 0x0040u, gcap_rsp, sizeof(gcap_rsp), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    uint8_t set_sbc[14] = {
        0x20u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(1u << 2), (uint8_t)(1u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 6, 0x00, 0x00, 0x21, 0x15, 2, 53
    };
    n = mk_acl_l2cap(H, 0x0050u, set_sbc, sizeof(set_sbc), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_REWRITTEN,
          "first attempt rewrites to LHDC V5");

    /* Peer rejects with UNSUP_CONFIG (0x29) */
    uint8_t rej[4] = { 0x23u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, DIJUN_AVDTP_SC_MEDIA_CODEC, DIJUN_AVDTP_ERR_UNSUP_CONFIG };
    n = mk_acl_l2cap(H, 0x0040u, rej, sizeof(rej), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    struct dijun_lhdcv5_proxy_stats st;
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.mode == DIJUN_LHDCV5_MODE_FALLBACK_NATIVE && st.fallback_events == 1u,
          "peer reject triggers clean FALLBACK_NATIVE");

    /* Retry SBC now passes through natively without rewrite */
    n = mk_acl_l2cap(H, 0x0050u, set_sbc, sizeof(set_sbc), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "fallback SBC passes through without rewrite");

    /* Reset & test peer-initiated reverse SET_CONFIGURATION (valid LHDC V5 vs malformed IE) */
    dijun_lhdcv5_proxy_reset_session(&ctx);
    setup_avdtp_channels(&ctx, H, 672u);

    uint8_t rev_bad[21] = {
        0x50u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(1u << 2), (uint8_t)(4u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 13, 0x00, 0xFF,
        0x3A, 0x05, 0x00, 0x00, 0x35, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00 /* invalid 0 sr/bits/ver */
    };
    n = mk_acl_l2cap(H, 0x0040u, rev_bad, sizeof(rev_bad), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_LOCAL_REPLY,
          "reverse invalid LHDC V5 IE rejected with local AVDTP reject");
    CHECK(olen >= 13u && (out[9] & 0x03u) == DIJUN_AVDTP_MSG_RESPONSE_REJECT &&
          out[olen - 1u] == DIJUN_AVDTP_ERR_UNSUP_CONFIG,
          "local reply carries AVDTP Response Reject (0x29)");

    /* Valid reverse LHDC V5 48 kHz / 24-bit */
    struct dijun_bt_offload_lhdcv5_cfg rp;
    memset(&rp, 0, sizeof(rp));
    rp.sample_rate_hz = 48000u; rp.bits_per_sample = 24u;
    rp.min_bitrate_inx = 3u; rp.max_bitrate_inx = 7u;
    rp.frame_dur_01ms = DIJUN_BT_LHDCV5_FRAME_DUR_5MS; rp.version = 1u; rp.low_latency = 1u;
    uint8_t rev_ok[21] = {
        0x60u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(1u << 2), (uint8_t)(4u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 13, 0x00, 0xFF
    };
    CHECK(dijun_bt_lhdcv5_build_avdtp_ie(&rp, rev_ok + 10) == 0, "build valid reverse LHDC V5 IE");
    n = mk_acl_l2cap(H, 0x0040u, rev_ok, sizeof(rev_ok), pkt);
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "valid reverse LHDC V5 SET_CONFIGURATION accepted");
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.mode == DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE && st.negotiated_sr_hz == 48000u && st.low_latency_active,
          "reverse negotiation populated 48 kHz LL active state");

    dijun_lhdcv5_proxy_deinit(&ctx);
}

/* --- Test 4: Malformed & Adversarial Fail-Closed Fuzz Battery --- */
static void test_malformed_fail_closed_battery(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    CHECK(dijun_lhdcv5_proxy_init(&ctx, NULL) == 0, "init fuzz test");
    const uint16_t H = 0x0077u;
    setup_avdtp_channels(&ctx, H, 672u);

    uint8_t out[128];
    size_t olen = 0u;

    /* 1. Null / empty / invalid H4 type */
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, NULL, 0u, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "NULL frame Fail-Closed");
    uint8_t bad_h4[4] = { 0x99u, 0, 0, 0 };
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, bad_h4, sizeof(bad_h4), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "unknown H4 type TX Fail-Closed");
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, bad_h4, sizeof(bad_h4), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "unknown H4 type RX Fail-Closed");

    /* 2. Truncated ACL & W6 P1-06 valid vs invalid L2CAP/ACL fragmentation */
    uint8_t trunc_acl[7] = { DIJUN_H4_TYPE_ACL, 0x77, 0x00, 0x10, 0x00, 0x0C, 0x00 };
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, trunc_acl, sizeof(trunc_acl), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "truncated ACL Fail-Closed");

    /* Valid 2-fragment L2CAP/ACL TX (l2cap_len=8 split across 4B start + 4B PB=1 continuation) -> PASSTHROUGH */
    uint8_t l2_start[13] = { DIJUN_H4_TYPE_ACL, 0x77, 0x20, 0x08, 0x00, 0x08, 0x00, 0x04, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
    uint8_t l2_cont[9]   = { DIJUN_H4_TYPE_ACL, 0x77, 0x10, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44 };
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, l2_start, sizeof(l2_start), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "W6 P1-06: valid multi-fragment L2CAP/ACL start passthrough");
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, l2_cont, sizeof(l2_cont), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "W6 P1-06: valid PB=1 continuation fragment passthrough");

    /* Orphan PB=1 continuation without active L2CAP start -> DROP_FAIL_CLOSED */
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, l2_cont, sizeof(l2_cont), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "W6 P1-06: orphan PB=1 continuation strictly dropped Fail-Closed");

    /* Reserved PB=3 ACL fragment -> DROP_FAIL_CLOSED */
    uint8_t pb3_acl[10] = { DIJUN_H4_TYPE_ACL, 0x77, 0x30, 0x05, 0x00, 0x01, 0x00, 0x04, 0x00, 0xEE };
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pb3_acl, sizeof(pb3_acl), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "W6 P1-06: reserved PB=3 ACL packet strictly dropped Fail-Closed");

    /* 3. Truncated AVDTP, valid vs invalid multi-packet AVDTP signaling, truncated TLV, invalid SEID 0 */
    uint8_t pkt[64];
    uint8_t av_1b[1] = { 0x10u };
    size_t n = mk_acl_l2cap(H, 0x0050u, av_1b, 1u, pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "1-byte AVDTP Fail-Closed");

    /* Valid 3-packet AVDTP START (num_sig_pkts=3) -> CONTINUE -> END -> transparent PASSTHROUGH */
    uint8_t av_start[4] = { 0x14u, 0x03u, DIJUN_AVDTP_SIG_GET_ALL_CAPS, 0x04u };
    uint8_t av_cont[2]  = { 0x18u, 0xAAu };
    uint8_t av_end[2]   = { 0x1Cu, 0xBBu };
    n = mk_acl_l2cap(H, 0x0050u, av_start, sizeof(av_start), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "W6 P1-06: valid AVDTP START (num_sig_pkts=3) passthrough");
    n = mk_acl_l2cap(H, 0x0050u, av_cont, sizeof(av_cont), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "W6 P1-06: valid AVDTP CONTINUE passthrough");
    n = mk_acl_l2cap(H, 0x0050u, av_end, sizeof(av_end), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_PASSTHROUGH,
          "W6 P1-06: valid AVDTP END passthrough");

    /* Invalid AVDTP START with num_sig_pkts=1 (<2) and orphan AVDTP CONTINUE -> DROP_FAIL_CLOSED */
    uint8_t av_bad_start[3] = { 0x24u, 0x01u, DIJUN_AVDTP_SIG_OPEN };
    n = mk_acl_l2cap(H, 0x0050u, av_bad_start, sizeof(av_bad_start), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "W6 P1-06: AVDTP START with num_sig_pkts<2 dropped Fail-Closed");
    n = mk_acl_l2cap(H, 0x0050u, av_cont, sizeof(av_cont), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "W6 P1-06: orphan AVDTP CONTINUE dropped Fail-Closed");

    uint8_t av_seid0[3] = { 0x20u, DIJUN_AVDTP_SIG_GET_CAPABILITIES, 0x00u };
    n = mk_acl_l2cap(H, 0x0050u, av_seid0, sizeof(av_seid0), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "SEID 0 GET_CAPABILITIES Fail-Closed");

    uint8_t av_bad_tlv[12] = {
        0x30u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, 0x04u, 0x04u,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 0x40u, 0x00, 0xFF, 0x3A, 0x05, 0x00, 0x00 /* losc overflows */
    };
    n = mk_acl_l2cap(H, 0x0050u, av_bad_tlv, sizeof(av_bad_tlv), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "TLV length overflow Fail-Closed");

    /* 4. Illegal state transition: START while IDLE */
    uint8_t av_start_idle[3] = { 0x40u, DIJUN_AVDTP_SIG_START, 0x04u };
    n = mk_acl_l2cap(H, 0x0050u, av_start_idle, sizeof(av_start_idle), pkt);
    CHECK(dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) == DIJUN_PROXY_ACT_LOCAL_REPLY,
          "START in IDLE returns local AVDTP BAD_STATE reject");

    /* 5. Truncated HCI Event */
    uint8_t bad_evt[5] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_NUM_COMPLETED_PKTS, 10u, 1u, 0x77u };
    CHECK(dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, bad_evt, sizeof(bad_evt), out, sizeof(out), &olen) == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED,
          "truncated HCI event Fail-Closed");

    /* 6. Malformed reassembly fragment (bad PB flag / wrong CID) */
    struct dijun_lhdcv5_acl_frag bad_f;
    memset(&bad_f, 0, sizeof(bad_f));
    bad_f.data[0] = DIJUN_H4_TYPE_ACL;
    wr16_le(bad_f.data + 1, (uint16_t)(H | (1u << 12))); /* Continuation as first frag! */
    wr16_le(bad_f.data + 3, 2u);
    bad_f.len = 7u;
    uint8_t dummy[32];
    size_t dlen = 0u;
    CHECK(dijun_lhdcv5_proxy_reassemble_media_acl(&bad_f, 1u, H, 0x0051u, NULL, NULL, NULL,
                                                  dummy, sizeof(dummy), &dlen) == -EBADMSG,
          "continuation fragment at index 0 rejected Fail-Closed");

    struct dijun_lhdcv5_proxy_stats st;
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    CHECK(st.pkts_dropped_malformed >= 8u, "malformed packet drop counter accurate");
    dijun_lhdcv5_proxy_deinit(&ctx);
}

/* --- Test 5: 8-Thread TSan Concurrency Stress --- */
struct proxy_thr_arg {
    struct dijun_lhdcv5_proxy_ctx *ctx;
    int tid;
    int errs;
};

static void *proxy_stress_worker(void *arg)
{
    struct proxy_thr_arg *a = (struct proxy_thr_arg *)arg;
    uint8_t out[256];
    size_t olen = 0u;
    uint8_t gatt[14];
    uint8_t gpay[5] = { 0x1B, 0x01, 0x00, 0x11, 0x22 };
    size_t gn = mk_acl_l2cap(0x0042u, 0x0004u, gpay, sizeof(gpay), gatt);
    for (int i = 0; i < 80; i++) {
        if ((a->tid & 3) == 0) {
            struct dijun_lhdcv5_abr_metrics m = {
                .rssi_dbm = (int8_t)(-55 - (i % 30)),
                .tx_queue_depth = (uint16_t)(i % 8),
                .pkt_loss_permille = (uint16_t)((i % 5) * 8),
                .now_ms = 1000ull + (uint64_t)i * 200ull,
            };
            uint32_t br = 0u;
            if (dijun_lhdcv5_proxy_update_abr(a->ctx, &m, &br) != 0) a->errs++;
        } else if ((a->tid & 3) == 1) {
            if (dijun_lhdcv5_proxy_process_host_tx(a->ctx, gatt, gn, out, sizeof(out), &olen) != DIJUN_PROXY_ACT_PASSTHROUGH) {
                a->errs++;
            }
        } else if ((a->tid & 3) == 2) {
            (void)dijun_lhdcv5_proxy_set_low_latency(a->ctx, (i & 1) != 0);
        } else {
            struct dijun_lhdcv5_proxy_stats st;
            dijun_lhdcv5_proxy_get_stats(a->ctx, &st);
        }
    }
    return NULL;
}

static void test_8thread_concurrency(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    CHECK(dijun_lhdcv5_proxy_init(&ctx, NULL) == 0, "stress proxy init");
    pthread_t th[8];
    struct proxy_thr_arg ta[8];
    for (int i = 0; i < 8; i++) {
        ta[i].ctx = &ctx; ta[i].tid = i; ta[i].errs = 0;
        CHECK(pthread_create(&th[i], NULL, proxy_stress_worker, &ta[i]) == 0, "spawn proxy thread");
    }
    int tot = 0;
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
        tot += ta[i].errs;
    }
    CHECK(tot == 0, "8-thread proxy concurrency zero errors");
    dijun_lhdcv5_proxy_deinit(&ctx);
}

int main(void)
{
    int fd0 = count_open_fds();
    test_lhdcv5_forward_negotiation_and_reconf();
    test_non_lhdc_100pct_transparent_passthrough();
    test_peer_reject_fallback_and_reverse_signaling();
    test_malformed_fail_closed_battery();
    test_8thread_concurrency();
    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "fd_delta == 0");
    printf("TEST_R4P10_W6_LHDCV5_AVDTP_PROXY pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
