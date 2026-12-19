/* SPDX-License-Identifier: Apache-2.0
 * dijun_lhdcv5_proxy_bridge.c - OHOS musl shared library bridge (libdijun_lhdcv5_avdtp_proxy.z.so)
 * AND standalone Bionic PIE control/selftest binary (dijun_lhdcv5_proxy_ctl).
 *
 * Strictly zero modification to .130 closed-source libbt_bluetooth.z.so Clang CFI vtables.
 * Provides 4K-aligned __cfi_check stub for OHOS musl dlopen compatibility when compiled as shared lib.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_lhdcv5_avdtp_proxy.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef DIJUN_LHDCV5_OHOS_SHLIB
/* OHOS .130 Clang CFI cross-DSO loader check stub (aligned to 4096B) */
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}

__attribute__((visibility("default")))
uint32_t dijun_lhdcv5_proxy_abi_version(void)
{
    return 0x00010000u; /* v1.0 */
}

__attribute__((visibility("default")))
struct dijun_lhdcv5_proxy_ctx *dijun_lhdcv5_proxy_create(const struct dijun_lhdcv5_proxy_policy *policy)
{
    struct dijun_lhdcv5_proxy_ctx *ctx =
        (struct dijun_lhdcv5_proxy_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) return NULL;
    if (dijun_lhdcv5_proxy_init(ctx, policy) != 0) {
        free(ctx);
        return NULL;
    }
    return ctx;
}

__attribute__((visibility("default")))
void dijun_lhdcv5_proxy_destroy(struct dijun_lhdcv5_proxy_ctx *ctx)
{
    if (!ctx) return;
    dijun_lhdcv5_proxy_deinit(ctx);
    free(ctx);
}
#endif /* DIJUN_LHDCV5_OHOS_SHLIB */

#ifdef DIJUN_LHDCV5_PROXY_CTL_MAIN
static void wr16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static size_t mk_acl(uint16_t h, uint16_t cid, const uint8_t *pay, size_t plen, uint8_t *out)
{
    out[0] = DIJUN_H4_TYPE_ACL;
    wr16_le(out + 1, h);
    wr16_le(out + 3, (uint16_t)(4u + plen));
    wr16_le(out + 5, (uint16_t)plen);
    wr16_le(out + 7, cid);
    memcpy(out + 9, pay, plen);
    return 9u + plen;
}

static int run_proxy_selftest(void)
{
    struct dijun_lhdcv5_proxy_ctx ctx;
    struct dijun_lhdcv5_proxy_policy pol;
    dijun_lhdcv5_proxy_default_policy(&pol);
    if (dijun_lhdcv5_proxy_init(&ctx, &pol) != 0) return 1;

    uint8_t pkt[256], out[256];
    size_t olen = 0u;
    const uint16_t H = 0x0041u;

    /* Establish AVDTP signaling (0x0040 <-> 0x0050) and media (0x0041 <-> 0x0051) */
    uint8_t l2_creq[8] = { DIJUN_L2CAP_SIG_CONN_REQ, 1, 4, 0, 0x19, 0x00, 0x40, 0x00 };
    uint8_t l2_crsp[12] = { DIJUN_L2CAP_SIG_CONN_RSP, 1, 8, 0, 0x50, 0x00, 0x40, 0x00, 0, 0, 0, 0 };
    size_t n = mk_acl(H, 1, l2_creq, sizeof(l2_creq), pkt);
    if (dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) != DIJUN_PROXY_ACT_PASSTHROUGH) return 2;
    n = mk_acl(H, 1, l2_crsp, sizeof(l2_crsp), pkt);
    if (dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) != DIJUN_PROXY_ACT_PASSTHROUGH) return 3;

    l2_creq[6] = 0x41; l2_crsp[4] = 0x51; l2_crsp[6] = 0x41;
    n = mk_acl(H, 1, l2_creq, sizeof(l2_creq), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);
    n = mk_acl(H, 1, l2_crsp, sizeof(l2_crsp), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    /* Query SEP 3 capabilities -> Peer responds HiResBt LHDC V5 0x053A/0x4C35 */
    uint8_t get_caps[3] = { 0x10u, DIJUN_AVDTP_SIG_GET_ALL_CAPS, (uint8_t)(3u << 2) };
    n = mk_acl(H, 0x0050u, get_caps, sizeof(get_caps), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);

    uint8_t caps_rsp[21];
    caps_rsp[0] = 0x12u;
    caps_rsp[1] = DIJUN_AVDTP_SIG_GET_ALL_CAPS;
    caps_rsp[2] = DIJUN_AVDTP_SC_MEDIA_TRANSPORT; caps_rsp[3] = 0;
    caps_rsp[4] = DIJUN_AVDTP_SC_DELAY_REPORTING; caps_rsp[5] = 0;
    caps_rsp[6] = DIJUN_AVDTP_SC_MEDIA_CODEC; caps_rsp[7] = 13;
    caps_rsp[8] = 0x00; caps_rsp[9] = 0xFF;
    dijun_bt_lhdcv5_get_local_caps_ie(caps_rsp + 10);
    n = mk_acl(H, 0x0040u, caps_rsp, sizeof(caps_rsp), pkt);
    if (dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen) != DIJUN_PROXY_ACT_PASSTHROUGH) return 4;

    /* Host sends virtual SBC SET_CONFIGURATION -> Proxy rewrites to LHDC V5 96kHz 24-bit */
    uint8_t set_sbc[14] = {
        0x20u, DIJUN_AVDTP_SIG_SET_CONFIGURATION, (uint8_t)(1u << 2), (uint8_t)(1u << 2),
        DIJUN_AVDTP_SC_MEDIA_TRANSPORT, 0,
        DIJUN_AVDTP_SC_MEDIA_CODEC, 6, 0x00, 0x00, 0x21, 0x15, 2, 53
    };
    n = mk_acl(H, 0x0050u, set_sbc, sizeof(set_sbc), pkt);
    if (dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen) != DIJUN_PROXY_ACT_REWRITTEN) return 5;

    uint8_t set_acc[2] = { 0x22u, DIJUN_AVDTP_SIG_SET_CONFIGURATION };
    n = mk_acl(H, 0x0040u, set_acc, sizeof(set_acc), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    uint8_t open_cmd[3] = { 0x30u, DIJUN_AVDTP_SIG_OPEN, (uint8_t)(1u << 2) };
    n = mk_acl(H, 0x0050u, open_cmd, sizeof(open_cmd), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);
    uint8_t open_acc[2] = { 0x32u, DIJUN_AVDTP_SIG_OPEN };
    n = mk_acl(H, 0x0040u, open_acc, sizeof(open_acc), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    uint8_t start_cmd[3] = { 0x40u, DIJUN_AVDTP_SIG_START, (uint8_t)(1u << 2) };
    n = mk_acl(H, 0x0050u, start_cmd, sizeof(start_cmd), pkt);
    (void)dijun_lhdcv5_proxy_process_host_tx(&ctx, pkt, n, out, sizeof(out), &olen);
    uint8_t start_acc[2] = { 0x42u, DIJUN_AVDTP_SIG_START };
    n = mk_acl(H, 0x0040u, start_acc, sizeof(start_acc), pkt);
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, pkt, n, out, sizeof(out), &olen);

    /* Reclaim signaling ACL credits via HCI Number_Of_Completed_Packets (0x13) */
    uint8_t nocp[8] = { DIJUN_H4_TYPE_EVT, DIJUN_HCI_EVT_NUM_COMPLETED_PKTS, 5u, 1u,
                        (uint8_t)(H & 0xFFu), (uint8_t)(H >> 8), 6u, 0u };
    (void)dijun_lhdcv5_proxy_process_ctrl_rx(&ctx, nocp, sizeof(nocp), out, sizeof(out), &olen);

    uint8_t dummy_enc[240];
    for (size_t i = 0u; i < sizeof(dummy_enc); i++) dummy_enc[i] = (uint8_t)(i ^ 0x5Au);
    struct dijun_lhdcv5_acl_frag frags[4];
    size_t fcnt = 0u;
    if (dijun_lhdcv5_proxy_pack_media_to_acl(&ctx, dummy_enc, sizeof(dummy_enc), 2u, 480u, frags, 4u, &fcnt) != 0) return 6;

    uint8_t re_pay[300];
    size_t re_len = 0u;
    uint16_t rseq = 0u;
    uint32_t rts = 0u;
    uint8_t rfc = 0u;
    if (dijun_lhdcv5_proxy_reassemble_media_acl(frags, fcnt, H, 0x0051u, &rseq, &rts, &rfc,
                                                re_pay, sizeof(re_pay), &re_len) != 0 ||
        re_len != sizeof(dummy_enc) || memcmp(re_pay, dummy_enc, sizeof(dummy_enc)) != 0) {
        return 7;
    }

    struct dijun_lhdcv5_proxy_stats st;
    dijun_lhdcv5_proxy_get_stats(&ctx, &st);
    printf("LHDCV5_PROXY_SELFTEST mode=%u state=%u sr=%u bits=%u kbps=%u frags=%zu credits=%u/%u\n",
           st.mode, st.avdtp_state, st.negotiated_sr_hz, st.negotiated_bits,
           st.active_bitrate_kbps, fcnt, st.acl_credits_avail, st.acl_credits_max);
    dijun_lhdcv5_proxy_deinit(&ctx);
    return (st.mode == DIJUN_LHDCV5_MODE_LHDCV5_ACTIVE &&
            st.negotiated_sr_hz == 96000u && st.negotiated_bits == 24u) ? 0 : 8;
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            return run_proxy_selftest();
        }
    }
    return run_proxy_selftest();
}
#endif /* DIJUN_LHDCV5_PROXY_CTL_MAIN */
