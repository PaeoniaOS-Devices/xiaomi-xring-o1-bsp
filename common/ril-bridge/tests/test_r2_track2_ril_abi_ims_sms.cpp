/* SPDX-License-Identifier: Apache-2.0
 * R2-Track2 Comprehensive 3-Mode Host Verification Suite (`test_r2_track2_ril_abi_ims_sms.cpp`)
 * Runs under: Normal (-O2 -Wall -Wextra -Werror), ASan+UBSan+LSan, and TSan.
 *
 * Covers ALL 3 Track-1 regressions + ALL 3 live-verified <additional_task> SMS defects:
 *   1. Exact .115 libhril.z.so & libhril_ext.z.so ABI struct sizes & non-NULL typed responses
 *      on BOTH success and error/early-boot paths:
 *        - GetCsRegStatusResponse (40B), GetPsRegStatusResponse (40B),
 *        - GetOperatorInfoResponse (24B, 3 non-NULL char*), GetSignalStrengthResponse (64B),
 *        - GetPreferredNetworkResponse (4B), GetNetworkSelectionModeResponse (4B),
 *        - GetImeiResponse (non-empty, cached or error-tagged "-"),
 *        - GetBasebandVersionResponse (non-empty, cached or error-tagged "-"),
 *        - GetSimStatusResponse (24B, non-NULL iccid),
 *        - PdpContextListUpdated / GetPdpContextList (non-NULL sentinel with len=0 when cnt==0),
 *        - ActivatePdpContextResponse (96B with cid=-1, reason=err on failure),
 *        - Zero notification 1405 on emit_ims_reg_reports (only 4001/4002 via OnImsReport),
 *        - ImsGetSmsConfigResponse (4B int32_t, default 0, NEVER NULL on error or invalid slot).
 *   2. dijun_ril_bridge.cpp IMS & SMS-over-IP state machine:
 *        - Slot 0 activate_xm_ims_slot gated on SIM_READY (no premature cooldown burn),
 *        - handle_xm_ims_resp clears last_xm_activate_ms_ on activate-phase errors,
 *        - activate_xm_ims_slot sends sms_over_ip=0,sms_over_sgs=1 before IMS registration,
 *        - sync_xm_ims_sms_domain enables sms_over_ip=1 ONLY when ims_reg==1 AND sms_cfg==1,
 *          and immediately reverts to sms_over_ip=0,sms_over_sgs=1 on IMS deregistration,
 *        - request_ims_pdn_if_needed gated on SIM_READY + PS_ATTACHED with true NR rat=2,
 *          and failed setupDataCall(ims) (cause=65535) applies 5s retry floor.
 *   3. Multipart 4-segment SMS ACK FIFO routing + overflow wrap + 4-thread TSan stress.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

#include "hril_dijun_abi.h"

extern "C" {
typedef int (*DijunSetParamFn)(const char *key, const char *value);
void dijun_ril_vendor_test_dispatch_wire(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, uint32_t len);
void dijun_ril_vendor_test_emit_ims_reg(int32_t slot, int is_reg, int32_t tech, int32_t srv_status);
void dijun_ril_vendor_test_set_nr_ca_hooks(DijunSetParamFn set_fn, int64_t (*clock_ms_fn)(void));
void dijun_ril_vendor_test_nr_ca_tick(void);
void dijun_ril_vendor_test_nr_ca_reset(void);
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            ++g_fail;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            ++n;
        }
    }
    closedir(d);
    return n;
}

/* ==================== Captured Vendor Callback State ==================== */
struct VendorCapture {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int modem_calls = 0;
    int sim_calls = 0;
    int net_calls = 0;
    int data_calls = 0;
    int ims_calls = 0;
    int net_noti_1405_calls = 0;

    int32_t last_slot = -1;
    int32_t last_err = -999;
    int32_t last_type = -1;
    int32_t last_noti = -1;
    bool last_resp_non_null = false;
    size_t last_resp_len = 0;
    uint8_t last_bytes[256]{};
    char last_op_long[64]{};
    char last_op_short[64]{};
    char last_op_num[32]{};
    char last_iccid[64]{};
    int32_t last_pdp_cid = 0;
    int32_t last_pdp_reason = 0;
    int32_t last_ims_int = -1;
    int ims_noti_4001_calls = 0;
    int ims_noti_4002_calls = 0;

    void Reset() {
        pthread_mutex_lock(&mu);
        modem_calls = sim_calls = net_calls = data_calls = ims_calls = 0;
        net_noti_1405_calls = ims_noti_4001_calls = ims_noti_4002_calls = 0;
        last_slot = -1;
        last_err = -999;
        last_type = -1;
        last_noti = -1;
        last_resp_non_null = false;
        last_resp_len = 0;
        memset(last_bytes, 0, sizeof(last_bytes));
        last_op_long[0] = last_op_short[0] = last_op_num[0] = last_iccid[0] = '\0';
        last_pdp_cid = last_pdp_reason = 0;
        last_ims_int = -1;
        pthread_mutex_unlock(&mu);
    }
};

static VendorCapture g_cap;

static void cap_common_locked(int32_t slot, const struct ReportInfo *ri,
                              const uint8_t *resp, size_t len)
{
    g_cap.last_slot = slot;
    g_cap.last_err = ri ? ri->error : -999;
    g_cap.last_type = ri ? ri->type : -1;
    g_cap.last_noti = ri ? ri->notifyId : -1;
    g_cap.last_resp_non_null = (resp != nullptr);
    g_cap.last_resp_len = len;
    memset(g_cap.last_bytes, 0, sizeof(g_cap.last_bytes));
    if (resp && len > 0) {
        size_t cp = len < sizeof(g_cap.last_bytes) ? len : sizeof(g_cap.last_bytes);
        memcpy(g_cap.last_bytes, resp, cp);
    }
}

static void on_modem_report(int32_t slot, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_cap.mu);
    ++g_cap.modem_calls;
    cap_common_locked(slot, &ri, resp, len);
    pthread_mutex_unlock(&g_cap.mu);
}

static void on_sim_report(int32_t slot, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_cap.mu);
    ++g_cap.sim_calls;
    cap_common_locked(slot, &ri, resp, len);
    if (resp && len == sizeof(HRilCardState)) {
        HRilCardState cs{};
        memcpy(&cs, resp, sizeof(cs));
        if (cs.iccid) {
            snprintf(g_cap.last_iccid, sizeof(g_cap.last_iccid), "%s", cs.iccid);
        }
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void on_network_report(int32_t slot, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_cap.mu);
    ++g_cap.net_calls;
    if (ri.type == HRIL_NOTIFICATION && ri.notifyId == HNOTI_NETWORK_IMS_REG_STATUS_UPDATED) {
        ++g_cap.net_noti_1405_calls;
    }
    cap_common_locked(slot, &ri, resp, len);
    if (resp && len == 3 * sizeof(char *)) {
        char *ptrs[3]{};
        memcpy(ptrs, resp, sizeof(ptrs));
        snprintf(g_cap.last_op_long, sizeof(g_cap.last_op_long), "%s", ptrs[0] ? ptrs[0] : "<NULL>");
        snprintf(g_cap.last_op_short, sizeof(g_cap.last_op_short), "%s", ptrs[1] ? ptrs[1] : "<NULL>");
        snprintf(g_cap.last_op_num, sizeof(g_cap.last_op_num), "%s", ptrs[2] ? ptrs[2] : "<NULL>");
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void on_data_report(int32_t slot, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_cap.mu);
    ++g_cap.data_calls;
    cap_common_locked(slot, &ri, resp, len);
    if (resp && len == sizeof(HRilDataCallResponse)) {
        HRilDataCallResponse dcr{};
        memcpy(&dcr, resp, sizeof(dcr));
        g_cap.last_pdp_cid = dcr.cid;
        g_cap.last_pdp_reason = dcr.reason;
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void on_call_report(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void on_sms_report(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void on_emc_report(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void on_timer_cb(HRilCallbackFun, uint8_t *, const struct timeval *) {}

static void on_ims_report(int32_t slot, const struct ReportInfo *ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_cap.mu);
    ++g_cap.ims_calls;
    cap_common_locked(slot, ri, resp, len);
    if (ri && ri->type == HRIL_NOTIFICATION) {
        if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED) ++g_cap.ims_noti_4001_calls;
        if (ri->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE) ++g_cap.ims_noti_4002_calls;
    }
    if (resp && len == sizeof(int32_t)) {
        memcpy(&g_cap.last_ims_int, resp, sizeof(int32_t));
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void on_ext_noop(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static struct dijun_sc_hdr40 make_resp_hdr(uint16_t opcode, uint32_t payload_len, uint32_t seq, bool is_evt = false)
{
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = 1;
    h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.opcode = opcode;
    h.flags = is_evt ? DIJUN_SC_FLAG_EVT : DIJUN_SC_FLAG_RESP;
    h.seq_id = seq;
    h.payload_len = payload_len;
    return h;
}

/* ==================== Suite 1: Vendor ABI & Error-Path Compliance ==================== */
static void test_vendor_abi_and_errors(void)
{
    /* Point socket to guaranteed nonexistent path so Vendor* calls hit early-boot fail paths */
    setenv("DIJUN_RIL_SOCKET", "/nonexistent/r2_track2_ril_missing.sock", 1);
    unsetenv("DIJUN_RIL_AT_DEV");
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);

    struct HRilReport rep {};
    rep.OnCallReport = on_call_report;
    rep.OnDataReport = on_data_report;
    rep.OnModemReport = on_modem_report;
    rep.OnNetworkReport = on_network_report;
    rep.OnSimReport = on_sim_report;
    rep.OnSmsReport = on_sms_report;
    rep.OnEmcRescueReport = on_emc_report;
    rep.OnTimerCallback = on_timer_cb;

    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = on_ims_report;
    rep_ext.OnDataServiceReport = on_ext_noop;
    rep_ext.OnChrReport = on_ext_noop;
    rep_ext.OnCardReport = on_ext_noop;
    rep_ext.OnDistributedReport = on_ext_noop;
    rep_ext.OnNetworkReport = on_ext_noop;
    rep_ext.OnRfReport = on_ext_noop;
    rep_ext.OnModemReport = on_ext_noop;
    rep_ext.OnSatelliteReport = on_ext_noop;
    rep_ext.OnD2daReport = on_ext_noop;

    const HRilOps *ops = RilInitOps(&rep);
    const HRilOpsExt *ops_ext = RilInitOpsExt(&rep_ext);
    CHECK(ops != nullptr && ops->networkOps != nullptr && ops->modemOps != nullptr &&
          ops->simOps != nullptr && ops->dataOps != nullptr, "RilInitOps non-null");
    CHECK(ops_ext != nullptr && ops_ext->imsOps != nullptr, "RilInitOpsExt non-null");

    /* 1a. Early-boot disconnected Vendor* calls MUST return exact struct size + real error */
    ReqDataInfo r0 {101, 1, 0, 0};

    g_cap.Reset();
    ops->networkOps->GetPsRegStatus(&r0);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 40u,
          "GetPsRegStatus early-boot err: non_null=%d len=%zu err=%d",
          g_cap.last_resp_non_null ? 1 : 0, g_cap.last_resp_len, g_cap.last_err);

    g_cap.Reset();
    ops->networkOps->GetCsRegStatus(&r0);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 40u,
          "GetCsRegStatus early-boot err: len=%zu", g_cap.last_resp_len);

    g_cap.Reset();
    ops->networkOps->GetOperatorInfo(&r0);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 24u &&
          strcmp(g_cap.last_op_long, "<NULL>") != 0 &&
          strcmp(g_cap.last_op_short, "<NULL>") != 0 &&
          strcmp(g_cap.last_op_num, "<NULL>") != 0,
          "GetOperatorInfo early-boot err: len=%zu", g_cap.last_resp_len);

    g_cap.Reset();
    ops->networkOps->GetSignalStrength(&r0);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 64u,
          "GetSignalStrength early-boot err: len=%zu", g_cap.last_resp_len);

    g_cap.Reset();
    ops->networkOps->GetPreferredNetwork(&r0);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 4u,
          "GetPreferredNetwork early-boot err: len=%zu", g_cap.last_resp_len);

    ReqDataInfo r_bad {102, 2, 5, 0}; /* invalid slot 5 */
    g_cap.Reset();
    ops->networkOps->GetNetworkSelectionMode(&r_bad);
    CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_INVALID_PARAMETER &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 4u,
          "GetNetworkSelectionMode invalid-slot: len=%zu err=%d", g_cap.last_resp_len, g_cap.last_err);

    g_cap.Reset();
    ops->modemOps->GetImei(&r0);
    CHECK(g_cap.modem_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len >= 1u,
          "GetImei early-boot err: len=%zu err=%d", g_cap.last_resp_len, g_cap.last_err);

    g_cap.Reset();
    ops->modemOps->GetBasebandVersion(&r0);
    CHECK(g_cap.modem_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len >= 1u,
          "GetBasebandVersion early-boot err: len=%zu err=%d", g_cap.last_resp_len, g_cap.last_err);

    g_cap.Reset();
    ops->simOps->GetSimStatus(&r0);
    CHECK(g_cap.sim_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 24u,
          "GetSimStatus early-boot err: len=%zu", g_cap.last_resp_len);

    g_cap.Reset();
    ops->dataOps->GetPdpContextList(&r0);
    CHECK(g_cap.data_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 0u,
          "GetPdpContextList early-boot err MUST pass non-NULL sentinel with len=0");

    HRilDataInfo dinfo {};
    g_cap.Reset();
    ops->dataOps->ActivatePdpContext(&r0, &dinfo);
    CHECK(g_cap.data_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 96u &&
          g_cap.last_pdp_cid == -1 && g_cap.last_pdp_reason == HRIL_ERR_RADIO_NOT_AVAILABLE,
          "ActivatePdpContext early-boot err: len=%zu cid=%d reason=%d",
          g_cap.last_resp_len, g_cap.last_pdp_cid, g_cap.last_pdp_reason);

    /* 1b. ImsGetSmsConfig: tri-state default (-1 unconfigured -> effective 1 when IMS enabled),
     *     explicit SetImsSmsConfig(0) -> 0, invalid slot STILL passes 4B non-NULL */
    g_cap.Reset();
    ops_ext->imsOps->GetImsSmsConfig(&r0);
    CHECK(g_cap.ims_calls == 1 && g_cap.last_err == HRIL_ERR_SUCCESS &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 4u && g_cap.last_ims_int == 1,
          "ImsGetSmsConfig default(-1)->effective 1: calls=%d len=%zu val=%d",
          g_cap.ims_calls, g_cap.last_resp_len, g_cap.last_ims_int);

    g_cap.Reset();
    ops_ext->imsOps->SetImsSmsConfig(&r0, 0);
    g_cap.Reset();
    ops_ext->imsOps->GetImsSmsConfig(&r0);
    CHECK(g_cap.ims_calls == 1 && g_cap.last_err == HRIL_ERR_SUCCESS &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 4u && g_cap.last_ims_int == 0,
          "ImsGetSmsConfig after explicit SetImsSmsConfig(0) == 0: val=%d", g_cap.last_ims_int);

    g_cap.Reset();
    ops_ext->imsOps->GetImsSmsConfig(&r_bad);
    CHECK(g_cap.ims_calls == 1 && g_cap.last_err == HRIL_ERR_INVALID_PARAMETER &&
          g_cap.last_resp_non_null && g_cap.last_resp_len == 4u,
          "ImsGetSmsConfig invalid-slot MUST pass 4B non-NULL");

    /* 1c. Wire dispatch tests: success + error + empty PDP noti + zero 1405 */
    {
        /* PS reg success (5G NR) */
        struct dijun_ril_reg_status_msg pm {};
        pm.base = {0, 201, 1, HRIL_ERR_SUCCESS};
        pm.reg_status = 1;
        pm.lac_code = 0x1234;
        pm.cell_id = 0x56789abcULL;
        pm.radio_technology = HRIL_TECH_NR;
        pm.is_nr_available = 1;
        auto h = make_resp_hdr(DIJUN_RIL_OP_GET_PS_REG_STATUS, sizeof(pm), 1);
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&pm), sizeof(pm));
        HRilRegStatusInfo got{};
        memcpy(&got, g_cap.last_bytes, sizeof(got));
        CHECK(g_cap.net_calls == 1 && g_cap.last_err == 0 && g_cap.last_resp_len == 40u &&
              got.regType == 2 && got.regStatus == 1 && got.radioTechnology == HRIL_TECH_NR &&
              got.isNrAvailable == 1 && got.lacCode == 0x1234u,
              "PS reg NR wire dispatch exact ABI");

        /* PS reg error -> non-NULL 40B + real error */
        pm.base.hril_error = HRIL_ERR_GENERIC_FAILURE;
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&pm), sizeof(pm));
        CHECK(g_cap.net_calls == 1 && g_cap.last_err == HRIL_ERR_GENERIC_FAILURE &&
              g_cap.last_resp_non_null && g_cap.last_resp_len == 40u,
              "PS reg wire error non-NULL 40B");

        /* Empty PDP list unsolicited notification (cnt=0) -> non-NULL sentinel + len=0 */
        struct dijun_ril_pdp_list_msg empty_pdp {};
        empty_pdp.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        empty_pdp.count = 0;
        auto hp = make_resp_hdr(DIJUN_RIL_EVT_DATA_CALL_CHANGED, sizeof(empty_pdp), 0, true);
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&hp, reinterpret_cast<const uint8_t *>(&empty_pdp), sizeof(empty_pdp));
        CHECK(g_cap.data_calls == 1 && g_cap.last_type == HRIL_NOTIFICATION &&
              g_cap.last_noti == HNOTI_DATA_PDP_CONTEXT_LIST_UPDATED &&
              g_cap.last_resp_non_null && g_cap.last_resp_len == 0u,
              "PdpContextListUpdated cnt=0 non-NULL sentinel len=0");

        /* IMEI & Baseband caching + error response */
        struct dijun_ril_string_msg sm {};
        sm.base = {0, 202, 2, HRIL_ERR_SUCCESS};
        snprintf(sm.text, sizeof(sm.text), "860001020304056");
        auto hi = make_resp_hdr(DIJUN_RIL_OP_GET_IMEI, sizeof(sm), 2);
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&hi, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK(g_cap.modem_calls == 1 && g_cap.last_err == 0 && g_cap.last_resp_len == 15u,
              "IMEI wire ok");

        sm.base.hril_error = HRIL_ERR_RADIO_NOT_AVAILABLE;
        sm.text[0] = '\0';
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&hi, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK(g_cap.modem_calls == 1 && g_cap.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
              g_cap.last_resp_non_null && g_cap.last_resp_len == 15u,
              "IMEI error delivers cached string + preserves real error");

        /* Baseband success then error */
        sm.base = {0, 203, 3, HRIL_ERR_SUCCESS};
        snprintf(sm.text, sizeof(sm.text), "MOLY.NR17.R2.MP1");
        auto hb = make_resp_hdr(DIJUN_RIL_OP_GET_BASEBAND_VERSION, sizeof(sm), 3);
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&hb, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK(g_cap.modem_calls == 1 && g_cap.last_err == 0 && g_cap.last_resp_len == 16u,
              "Baseband wire ok");

        /* ImsGetSmsConfig wire error MUST still pass 4-byte non-NULL int32_t */
        struct dijun_ril_scalar_msg ims_sm {};
        ims_sm.base = {0, 204, 3019, HRIL_ERR_GENERIC_FAILURE};
        auto hs = make_resp_hdr(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, sizeof(ims_sm), 4);
        g_cap.Reset();
        dijun_ril_vendor_test_dispatch_wire(&hs, reinterpret_cast<const uint8_t *>(&ims_sm), sizeof(ims_sm));
        CHECK(g_cap.ims_calls == 1 && g_cap.last_err == HRIL_ERR_GENERIC_FAILURE &&
              g_cap.last_resp_non_null && g_cap.last_resp_len == 4u,
              "ImsGetSmsConfig wire error non-NULL 4B");

        /* emit_ims_reg_reports MUST emit 4001 + 4002 via OnImsReport and ZERO 1405 via OnNetworkReport */
        g_cap.Reset();
        dijun_ril_vendor_test_emit_ims_reg(0, 1, 2, 1);
        CHECK(g_cap.ims_noti_4001_calls == 1 && g_cap.ims_noti_4002_calls == 1 &&
              g_cap.net_noti_1405_calls == 0 && g_cap.net_calls == 0,
              "IMS reg report emits 4001+4002 only, zero 1405: 4001=%d 4002=%d 1405=%d net=%d",
              g_cap.ims_noti_4001_calls, g_cap.ims_noti_4002_calls,
              g_cap.net_noti_1405_calls, g_cap.net_calls);
    }

    DijunRilVendorShutdown();
    printf("[PASS] Suite 1: Vendor ABI + 8 callbacks + PDP sentinel + zero-1405 + ImsGetSmsConfig\n");
}

/* ==================== Mock Binder Recorder for Bridge State Machine ==================== */
struct MockParcelBuf {
    uint8_t data[2048]{};
    int32_t pos = 0;
    int32_t size = 0;
};

struct RecordedTx {
    void *binder = nullptr;
    transaction_code_t code = 0;
    int32_t i32_0 = 0;
    int32_t i32_1 = 0;
    char str0[128]{};
    char str1[128]{};
};

struct MockBinderRecorder {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    RecordedTx txs[64]{};
    size_t count = 0;

    void Reset() {
        pthread_mutex_lock(&mu);
        count = 0;
        memset(txs, 0, sizeof(txs));
        pthread_mutex_unlock(&mu);
    }
};

static MockBinderRecorder g_rec;
static uint8_t g_fake_xm_ims_binder[8] = {1};
static uint8_t g_fake_data_binder[8] = {2};
static uint8_t g_fake_msg_binder[8] = {3};

static binder_status_t m_prepare_tx(AIBinder *, AParcel **out)
{
    auto *p = new MockParcelBuf();
    *out = reinterpret_cast<AParcel *>(p);
    return 0;
}

static void m_parcel_del(AParcel *p)
{
    delete reinterpret_cast<MockParcelBuf *>(p);
}

static binder_status_t m_write_i32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcelBuf *>(p);
    if (b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOSPC;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}

static binder_status_t m_read_i32(const AParcel *p, int32_t *v)
{
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (b->pos + 4 > b->size) return -EINVAL;
    memcpy(v, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}

static binder_status_t m_write_bool(AParcel *p, bool v)
{
    return m_write_i32(p, v ? 1 : 0);
}

static binder_status_t m_write_str(AParcel *p, const char *s, int32_t len)
{
    if (!s) return m_write_i32(p, -1);
    if (len < 0) len = (int32_t)strlen(s);
    if (m_write_i32(p, len) != 0) return -ENOSPC;
    auto *b = reinterpret_cast<MockParcelBuf *>(p);
    if (b->pos + len + 1 > (int32_t)sizeof(b->data)) return -ENOSPC;
    memcpy(b->data + b->pos, s, (size_t)len);
    b->data[b->pos + len] = '\0';
    b->pos += len + 1;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}

static binder_status_t m_read_str(const AParcel *p, void *data, ParcelStringAllocFn alloc)
{
    int32_t len = 0;
    if (m_read_i32(p, &len) != 0) return -EINVAL;
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (len < 0) {
        char *buf = nullptr;
        alloc(data, -1, &buf);
        return 0;
    }
    if (b->pos + len + 1 > b->size) return -EINVAL;
    char *buf = nullptr;
    if (!alloc(data, len + 1, &buf) || !buf) return -ENOMEM;
    memcpy(buf, b->data + b->pos, (size_t)len);
    buf[len] = '\0';
    b->pos += len + 1;
    return 0;
}

static int32_t m_get_pos(const AParcel *p)
{
    return reinterpret_cast<const MockParcelBuf *>(p)->pos;
}

static binder_status_t m_set_pos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p))->pos = pos;
    return 0;
}

static bool m_is_alive(const AIBinder *b) { return b != nullptr; }

static binder_status_t m_transact(AIBinder *binder, transaction_code_t code,
                                  AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *b = (in && *in) ? reinterpret_cast<MockParcelBuf *>(*in) : nullptr;
    pthread_mutex_lock(&g_rec.mu);
    if (g_rec.count < 64) {
        RecordedTx &r = g_rec.txs[g_rec.count++];
        r.binder = binder;
        r.code = code;
        if (b && b->size >= 4) {
            int32_t saved = b->pos;
            b->pos = 0;
            (void)m_read_i32(reinterpret_cast<AParcel *>(b), &r.i32_0);
            /* For tx44 (setModemImsCfg): (serial, keys, vals, cfg_type, clientId) */
            if (static_cast<const void *>(binder) == g_fake_xm_ims_binder && code == 44u) {
                int32_t kl = 0;
                if (m_read_i32(reinterpret_cast<AParcel *>(b), &kl) == 0 && kl >= 0 && kl < 127 &&
                    b->pos + kl + 1 <= b->size) {
                    memcpy(r.str0, b->data + b->pos, (size_t)kl);
                    r.str0[kl] = '\0';
                    b->pos += kl + 1;
                }
                int32_t vl = 0;
                if (m_read_i32(reinterpret_cast<AParcel *>(b), &vl) == 0 && vl >= 0 && vl < 127 &&
                    b->pos + vl + 1 <= b->size) {
                    memcpy(r.str1, b->data + b->pos, (size_t)vl);
                    r.str1[vl] = '\0';
                    b->pos += vl + 1;
                }
            } else if (static_cast<const void *>(binder) == g_fake_xm_ims_binder && code == 41u && b->size >= 24) {
                /* tx41 (setImscfg): (serial, volte, vilte, vowifi, viwifi, sms, eims, clientId) -> capture sms @ +20 */
                b->pos = 20;
                (void)m_read_i32(reinterpret_cast<AParcel *>(b), &r.i32_1);
            } else if (b->size >= 8) {
                (void)m_read_i32(reinterpret_cast<AParcel *>(b), &r.i32_1);
            }
            b->pos = saved;
        }
    }
    pthread_mutex_unlock(&g_rec.mu);
    if (in && *in) {
        m_parcel_del(*in);
        *in = nullptr;
    }
    return 0;
}

static void setup_mock_bridge_client(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.prepareTx = m_prepare_tx;
    cli.api_.transact = m_transact;
    cli.api_.parcelDelete = m_parcel_del;
    cli.api_.writeInt32 = m_write_i32;
    cli.api_.readInt32 = m_read_i32;
    cli.api_.writeBool = m_write_bool;
    cli.api_.writeString = m_write_str;
    cli.api_.readString = m_read_str;
    cli.api_.getDataPos = m_get_pos;
    cli.api_.setDataPos = m_set_pos;
    cli.api_.isAlive = m_is_alive;
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(g_fake_xm_ims_binder);
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(g_fake_data_binder);
    cli.slots_[0].messaging = reinterpret_cast<AIBinder *>(g_fake_msg_binder);
}

/* ==================== Suite 2: Bridge IMS Cooldown, SMS-over-IP Gating & IMS PDN ==================== */
static void test_bridge_ims_sms_domain_and_pdn(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_FALLBACK");

    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    setup_mock_bridge_client(cli, &hub);

    /* 2a. Default cache_ims_sms_cfg_ MUST be -1 (tri-state unconfigured: off while ims_reg==0, on once ims_reg==1) */
    CHECK(cli.cache_ims_sms_cfg_[0] == -1 && cli.cache_ims_sms_cfg_[1] == -1,
          "bridge default cache_ims_sms_cfg_ == -1");

    /* 2b. Early-boot activate_xm_ims_slot(0) BEFORE SIM_READY MUST skip & NOT burn cooldown */
    g_rec.Reset();
    cli.cache_sim_[0] = kSimNotInserted;
    cli.activate_xm_ims_slot(0, false);
    CHECK(g_rec.count == 0 && cli.last_xm_activate_ms_[0] == 0,
          "slot 0 early-boot skip preserves cooldown=0 (tx=%zu cd=%lld)",
          g_rec.count, (long long)cli.last_xm_activate_ms_[0]);

    /* 2c. Once SIM_READY, activate_xm_ims_slot(0) sends sms_over_ip=0,sms_over_sgs=1 (NEVER 1,1!) */
    g_rec.Reset();
    cli.cache_sim_[0] = kSimReady;
    cli.activate_xm_ims_slot(0, false);
    bool found_tx44 = false;
    for (size_t i = 0; i < g_rec.count; ++i) {
        if (g_rec.txs[i].binder == g_fake_xm_ims_binder && g_rec.txs[i].code == 44u) {
            found_tx44 = true;
            CHECK(strcmp(g_rec.txs[i].str0, "sms_over_ip,sms_over_sgs") == 0 &&
                  strcmp(g_rec.txs[i].str1, "0,1") == 0,
                  "activate_xm_ims_slot MUST send sms_over_ip=0,sms_over_sgs=1 before IMS reg (got %s=%s)",
                  g_rec.txs[i].str0, g_rec.txs[i].str1);
        }
    }
    CHECK(found_tx44 && cli.last_xm_activate_ms_[0] > 0, "tx44 emitted on SIM_READY");

    /* 2d. Activate error (radio_err=1) in handle_xm_ims_resp MUST clear cooldown so retry is immediate */
    {
        MockParcelBuf resp_p;
        /* AIDL RadioResponseInfo parcelable: (non_null=1, psz=16, type=0, serial=77, error=1), then empty result string */
        m_write_i32(reinterpret_cast<AParcel *>(&resp_p), 1);
        m_write_i32(reinterpret_cast<AParcel *>(&resp_p), 16);
        m_write_i32(reinterpret_cast<AParcel *>(&resp_p), 0);
        m_write_i32(reinterpret_cast<AParcel *>(&resp_p), 77);
        m_write_i32(reinterpret_cast<AParcel *>(&resp_p), 1);
        m_write_str(reinterpret_cast<AParcel *>(&resp_p), "", 0);
        resp_p.pos = 0;
        cli.handle_xm_ims_resp(0, 36u, reinterpret_cast<const AParcel *>(&resp_p));
        CHECK(cli.last_xm_activate_ms_[0] == 0, "handle_xm_ims_resp err=1 clears cooldown");
    }

    /* 2e. Tri-state sms_cfg: explicit sms_cfg=0 keeps sms_over_ip=0 even when ims_reg=1;
     *     default (-1) or explicit sms_cfg=1 promotes tx44(1,1) + tx41(sms=1) once ims_reg=1;
     *     IMS deregistration immediately reverts BOTH to 0! */
    g_rec.Reset();
    cli.cache_ims_sms_cfg_[0] = 0;
    cli.broadcast_ims_reg_state(0, true, 2);
    CHECK(g_rec.count == 0, "ims_reg=1 with explicit sms_cfg=0 does NOT send sms_over_ip=1 (tx=%zu)", g_rec.count);

    g_rec.Reset();
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.sync_xm_ims_sms_domain(0, false);
    CHECK(g_rec.count == 2 && g_rec.txs[0].code == 44u &&
          strcmp(g_rec.txs[0].str1, "1,1") == 0 &&
          g_rec.txs[1].code == 41u && g_rec.txs[1].i32_1 == 1,
          "ims_reg=1 + default sms_cfg=-1 promotes tx44(1,1) AND tx41(sms=1) (cnt=%zu s1=%s sms=%d)",
          g_rec.count, g_rec.txs[0].str1, g_rec.count > 1 ? g_rec.txs[1].i32_1 : -1);

    g_rec.Reset();
    cli.broadcast_ims_reg_state(0, false, 0);
    CHECK(g_rec.count == 2 && g_rec.txs[0].code == 44u &&
          strcmp(g_rec.txs[0].str1, "0,1") == 0 &&
          g_rec.txs[1].code == 41u && g_rec.txs[1].i32_1 == 0,
          "ims dereg immediately reverts tx44(0,1) AND tx41(sms=0) (cnt=%zu s1=%s sms=%d)",
          g_rec.count, g_rec.txs[0].str1, g_rec.count > 1 ? g_rec.txs[1].i32_1 : -1);

    g_rec.Reset();
    cli.cache_ims_sms_cfg_[0] = 1;
    cli.broadcast_ims_reg_state(0, true, 2);
    CHECK(g_rec.count == 2 && g_rec.txs[0].code == 44u &&
          strcmp(g_rec.txs[0].str1, "1,1") == 0 &&
          g_rec.txs[1].code == 41u && g_rec.txs[1].i32_1 == 1,
          "ims_reg=1 + explicit sms_cfg=1 promotes tx44(1,1) AND tx41(sms=1)");

    g_rec.Reset();
    cli.broadcast_ims_reg_state(0, false, 0);
    CHECK(g_rec.count == 2 && g_rec.txs[0].code == 44u &&
          strcmp(g_rec.txs[0].str1, "0,1") == 0 &&
          g_rec.txs[1].code == 41u && g_rec.txs[1].i32_1 == 0,
          "ims dereg after explicit sms_cfg=1 reverts tx44(0,1) AND tx41(sms=0)");

    /* 2f. request_ims_pdn_if_needed gated on SIM_READY + PS_ATTACHED, uses NR rat=2 -> accessNet=6 */
    g_rec.Reset();
    cli.cache_ps_valid_[0] = false;
    cli.request_ims_pdn_if_needed(0, 1);
    CHECK(g_rec.count == 0, "IMS PDN skipped before PS attach");

    cli.cache_ps_valid_[0] = true;
    cli.cache_ps_reg_[0].reg_status = 1;
    cli.cache_ps_reg_[0].radio_technology = kTechNr;
    cli.request_ims_pdn_if_needed(0, 1);
    CHECK(g_rec.count == 1 && g_rec.txs[0].binder == g_fake_data_binder &&
          g_rec.txs[0].code == 13u && g_rec.txs[0].i32_1 == 6,
          "IMS PDN uses NR accessNetwork=6 after PS attach (code=%u net=%d)",
          g_rec.txs[0].code, g_rec.txs[0].i32_1);

    /* Failed setupDataCall(ims) shortens cooldown to ~5s retry floor */
    {
        MockParcelBuf dp;
        int32_t pdn_ser = cli.internal_ims_pdn_serial_[0];
        m_write_i32(reinterpret_cast<AParcel *>(&dp), 1);
        m_write_i32(reinterpret_cast<AParcel *>(&dp), 16);
        m_write_i32(reinterpret_cast<AParcel *>(&dp), 0);
        m_write_i32(reinterpret_cast<AParcel *>(&dp), pdn_ser);
        m_write_i32(reinterpret_cast<AParcel *>(&dp), 6); /* radio_err != 0 */
        dp.pos = 0;
        int64_t before = monotonic_ms();
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&dp));
        CHECK(cli.internal_ims_pdn_serial_[0] == 0 &&
              (before - cli.last_ims_pdn_req_ms_[0]) >= 9000,
              "failed IMS PDN applies 5s retry floor");
    }

    /* 2g. sendVopsIndication(vops=1) triggers NR IMS PDN when unregistered on CMCC */
    {
        g_rec.Reset();
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        cli.cache_ims_reg_[0] = false;
        cli.last_ims_pdn_req_ms_[0] = 0;
        MockParcelBuf vp;
        m_write_i32(reinterpret_cast<AParcel *>(&vp), 0); /* indType = unsolicited */
        m_write_i32(reinterpret_cast<AParcel *>(&vp), 1); /* vops = 1 */
        vp.pos = 0;
        cli.handle_xm_ims_ind(0, 12u, reinterpret_cast<const AParcel *>(&vp));
        CHECK(g_rec.count == 1 && g_rec.txs[0].binder == g_fake_data_binder &&
              g_rec.txs[0].code == 13u && g_rec.txs[0].i32_1 == 6,
              "sendVopsIndication(vops=1) triggers NR setupDataCall(ims) on CMCC (cnt=%zu code=%u net=%d)",
              g_rec.count, g_rec.txs[0].code, g_rec.txs[0].i32_1);
    }

    printf("[PASS] Suite 2: Bridge IMS cooldown, SMS-over-IP gating, VoPS & IMS PDN PS-attach gate\n");
}

/* ==================== Suite 3: Multipart SMS ACK FIFO + Concurrency (TSan) ==================== */
struct SmsFifoThreadArg {
    AidlRadioV3Client *cli;
    int slot;
    int iters;
    std::atomic<int> *errors;
};

static void *sms_fifo_worker(void *arg)
{
    auto *a = static_cast<SmsFifoThreadArg *>(arg);
    for (int i = 0; i < a->iters; ++i) {
        bool cdma = (i & 1) != 0;
        bool xm = ((i >> 1) & 1) != 0;
        pthread_mutex_lock(&a->cli->mu_);
        a->cli->push_rx_sms_ack_route_locked(a->slot, cdma, xm, 1000 + i);
        bool oc = false, ox = false;
        int64_t oms = 0;
        bool ok = a->cli->pop_rx_sms_ack_route_locked(a->slot, &oc, &ox, &oms);
        pthread_mutex_unlock(&a->cli->mu_);
        if (!ok) {
            a->errors->fetch_add(1);
        }
    }
    return nullptr;
}

static void test_multipart_sms_ack_fifo(void)
{
    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    setup_mock_bridge_client(cli, &hub);

    /* 4 rapid back-to-back segments on mixed channels: FIFO MUST preserve exact order! */
    pthread_mutex_lock(&cli.mu_);
    cli.push_rx_sms_ack_route_locked(0, false, false, 100); /* seg 1: GSM AIDL */
    cli.push_rx_sms_ack_route_locked(0, false, true,  105); /* seg 2: GSM XM-IMS */
    cli.push_rx_sms_ack_route_locked(0, true,  false, 110); /* seg 3: CDMA AIDL */
    cli.push_rx_sms_ack_route_locked(0, true,  true,  115); /* seg 4: CDMA XM-IMS */
    pthread_mutex_unlock(&cli.mu_);

    const bool exp_cdma[4] = {false, false, true, true};
    const bool exp_xm[4] = {false, true, false, true};
    const int64_t exp_ms[4] = {100, 105, 110, 115};
    for (int i = 0; i < 4; ++i) {
        bool c = false, x = false;
        int64_t t = 0;
        pthread_mutex_lock(&cli.mu_);
        bool ok = cli.pop_rx_sms_ack_route_locked(0, &c, &x, &t);
        pthread_mutex_unlock(&cli.mu_);
        CHECK(ok && c == exp_cdma[i] && x == exp_xm[i] && t == exp_ms[i],
              "multipart FIFO seg %d mismatch: ok=%d c=%d x=%d t=%lld",
              i + 1, ok ? 1 : 0, c ? 1 : 0, x ? 1 : 0, (long long)t);
    }
    {
        bool c = false, x = false;
        int64_t t = 0;
        pthread_mutex_lock(&cli.mu_);
        bool ok = cli.pop_rx_sms_ack_route_locked(0, &c, &x, &t);
        pthread_mutex_unlock(&cli.mu_);
        CHECK(!ok, "empty FIFO returns false");
    }

    /* Ring overflow (>16) drops oldest cleanly */
    pthread_mutex_lock(&cli.mu_);
    for (int i = 0; i < 20; ++i) {
        cli.push_rx_sms_ack_route_locked(1, (i % 2) != 0, (i >= 10), 2000 + i);
    }
    CHECK(cli.rx_sms_ack_q_count_[1] == AidlRadioV3Client::kRxSmsAckQueueCap, "ring capped at 16");
    bool c0 = false, x0 = false;
    int64_t t0 = 0;
    bool pop_ok = cli.pop_rx_sms_ack_route_locked(1, &c0, &x0, &t0);
    pthread_mutex_unlock(&cli.mu_);
    CHECK(pop_ok && t0 == 2004, "ring overflow dropped oldest 4, head ts=%lld", (long long)t0);

    /* 4-thread TSan concurrency stress */
    std::atomic<int> errs{0};
    pthread_t th[4];
    SmsFifoThreadArg args[4] = {
        {&cli, 0, 500, &errs},
        {&cli, 0, 500, &errs},
        {&cli, 1, 500, &errs},
        {&cli, 1, 500, &errs},
    };
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&th[i], nullptr, sms_fifo_worker, &args[i]) == 0, "pthread_create %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }
    CHECK(errs.load() == 0, "TSan 4-thread FIFO stress zero errors");
    printf("[PASS] Suite 3: Multipart SMS ACK FIFO + ring wrap + 4-thread TSan stress\n");
}

/* ==================== Suite 4: True 5G-A (telephony.dijun.nr_ca) Publisher ==================== */
struct NrCaParamRecorder {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int calls = 0;
    char last_key[64]{};
    char last_val[32]{};
    std::atomic<int64_t> fake_now_ms{100000};

    void Reset() {
        pthread_mutex_lock(&mu);
        calls = 0;
        last_key[0] = '\0';
        last_val[0] = '\0';
        pthread_mutex_unlock(&mu);
        fake_now_ms.store(100000, std::memory_order_release);
    }

    void Snapshot(int *out_calls, char *out_key, size_t kcap, char *out_val, size_t vcap) {
        pthread_mutex_lock(&mu);
        if (out_calls) *out_calls = calls;
        if (out_key && kcap) snprintf(out_key, kcap, "%s", last_key);
        if (out_val && vcap) snprintf(out_val, vcap, "%s", last_val);
        pthread_mutex_unlock(&mu);
    }
};

static NrCaParamRecorder g_nrca_rec;

static int mock_set_param_nr_ca(const char *key, const char *val)
{
    pthread_mutex_lock(&g_nrca_rec.mu);
    ++g_nrca_rec.calls;
    snprintf(g_nrca_rec.last_key, sizeof(g_nrca_rec.last_key), "%s", key ? key : "");
    snprintf(g_nrca_rec.last_val, sizeof(g_nrca_rec.last_val), "%s", val ? val : "");
    pthread_mutex_unlock(&g_nrca_rec.mu);
    return 0;
}

static int64_t mock_clock_nr_ca(void)
{
    return g_nrca_rec.fake_now_ms.load(std::memory_order_acquire);
}

static void send_phy_evt(int32_t slot, int32_t nr_cc, int32_t total_nr_bw_khz)
{
    struct dijun_ril_phy_chnl_list_msg m {};
    m.base = {slot, 0, 0, HRIL_ERR_SUCCESS};
    m.count = nr_cc;
    m.nr_cc_count = nr_cc;
    m.total_nr_dl_bw_khz = total_nr_bw_khz;
    for (int32_t i = 0; i < nr_cc && i < DIJUN_RIL_MAX_PHY_CHNL_ITEMS; ++i) {
        m.items[i].cell_conn_status = (i == 0) ? 1 : 2;
        m.items[i].rat_type = HRIL_TECH_NR;
        m.items[i].dl_bw_khz = (nr_cc > 0) ? (total_nr_bw_khz / nr_cc) : 0;
    }
    auto h = make_resp_hdr(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, sizeof(m), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
}

static void send_ps_evt(int32_t slot, int32_t reg_status, int32_t tech)
{
    struct dijun_ril_reg_status_msg pm {};
    pm.base = {slot, 0, 2, HRIL_ERR_SUCCESS};
    pm.reg_status = reg_status;
    pm.radio_technology = tech;
    pm.is_nr_available = (tech == HRIL_TECH_NR) ? 1 : 0;
    auto h = make_resp_hdr(DIJUN_RIL_EVT_NET_REG_CHANGED, sizeof(pm), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&pm), sizeof(pm));
}

static void send_radio_evt(int32_t slot, int32_t state)
{
    struct dijun_ril_scalar_msg rm {};
    rm.base = {slot, 0, 0, HRIL_ERR_SUCCESS};
    rm.value0 = state;
    auto h = make_resp_hdr(DIJUN_RIL_EVT_RADIO_STATE_CHANGED, sizeof(rm), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&rm), sizeof(rm));
}

static void *nrca_tsan_worker(void *arg)
{
    int tid = *static_cast<int *>(arg);
    int32_t slot = tid & 1;
    for (int i = 0; i < 60; ++i) {
        if ((i % 4) == 0) {
            send_phy_evt(slot, 2, 200000);
        } else if ((i % 4) == 1) {
            send_phy_evt(slot, 1, 100000);
        } else if ((i % 4) == 2) {
            g_nrca_rec.fake_now_ms.fetch_add(4000, std::memory_order_acq_rel);
            dijun_ril_vendor_test_nr_ca_tick();
        } else {
            send_ps_evt(slot, 1, HRIL_TECH_NR);
        }
    }
    return nullptr;
}

static void test_true_5ga_nr_ca_publisher(void)
{
    setenv("DIJUN_RIL_SOCKET", "/nonexistent/r2_track2_ril_missing.sock", 1);
    unsetenv("DIJUN_RIL_AT_DEV");

    g_nrca_rec.Reset();
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_nr_ca_hooks(mock_set_param_nr_ca, mock_clock_nr_ca);

    struct HRilReport rep {};
    rep.OnCallReport = on_call_report;
    rep.OnDataReport = on_data_report;
    rep.OnModemReport = on_modem_report;
    rep.OnNetworkReport = on_network_report;
    rep.OnSimReport = on_sim_report;
    rep.OnSmsReport = on_sms_report;
    rep.OnEmcRescueReport = on_emc_report;
    rep.OnTimerCallback = on_timer_cb;

    const HRilOps *ops = RilInitOps(&rep);
    CHECK(ops != nullptr, "5G-A: RilInitOps non-null");
    int scalls = 0;
    char skey[64]{}, sval[32]{};

    /* Startup scrubs parameter once to "0,0" */
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 1 &&
          strcmp(skey, "telephony.dijun.nr_ca") == 0 &&
          strcmp(sval, "0,0") == 0,
          "5G-A startup publishes 0,0 once (calls=%d key=%s val=%s)",
          scalls, skey, sval);

    /* 1. Ordinary 1CC 100MHz 5G -> strictly 0, NO duplicate SetParameter! */
    g_cap.Reset();
    send_ps_evt(0, 1, HRIL_TECH_NR);
    {
        HRilRegStatusInfo got {};
        pthread_mutex_lock(&g_cap.mu);
        memcpy(&got, g_cap.last_bytes, sizeof(got));
        pthread_mutex_unlock(&g_cap.mu);
        CHECK(got.radioTechnology == HRIL_TECH_NR,
              "5G-A MUST keep CoreService RAT == 12 (NR), got %d", got.radioTechnology);
    }
    send_phy_evt(0, 1, 100000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 1 && strcmp(sval, "0,0") == 0,
          "1CC 100MHz stays 0,0 with zero redundant writes (calls=%d val=%s)", scalls, sval);

    /* Boundary: 2CC with total bw == 100000 (not > 100000) -> stays 0 */
    send_phy_evt(0, 2, 100000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 1 && strcmp(sval, "0,0") == 0,
          "2CC 100MHz boundary stays 0,0 (calls=%d val=%s)", scalls, sval);

    /* 2. 2CC 200MHz -> immediate 0ms promotion to "1,0" */
    send_phy_evt(0, 2, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 2 && strcmp(sval, "1,0") == 0,
          "2CC 200MHz immediately publishes 1,0 (calls=%d val=%s)", scalls, sval);

    /* Dedup: repeating 2CC 200MHz MUST NOT call SetParameter again */
    send_phy_evt(0, 2, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 2, "unchanged 1,0 does NOT re-call SetParameter (calls=%d)", scalls);

    /* 3. Brief RRC Idle (0CC) for 5s then re-aggregate 2CC 200MHz -> NEVER drops! */
    send_phy_evt(0, 0, 0);
    g_nrca_rec.fake_now_ms.fetch_add(5000, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 2 && strcmp(sval, "1,0") == 0,
          "5s RRC Idle does NOT drop 5G-A (calls=%d val=%s)", scalls, sval);
    send_phy_evt(0, 2, 200000); /* cancels countdown */
    g_nrca_rec.fake_now_ms.fetch_add(15000, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 2 && strcmp(sval, "1,0") == 0,
          "re-aggregation cancels 12s timer cleanly (calls=%d val=%s)", scalls, sval);

    /* 4. Continuous 12s non-CA (1CC 100MHz) while still on NR -> holds at 11.999s, drops at 12.000s */
    send_phy_evt(0, 1, 100000);
    g_nrca_rec.fake_now_ms.fetch_add(11999, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 2 && strcmp(sval, "1,0") == 0,
          "at 11.999s still holds 1,0 (calls=%d val=%s)", scalls, sval);
    g_nrca_rec.fake_now_ms.fetch_add(1, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 3 && strcmp(sval, "0,0") == 0,
          "at 12.000s drops to 0,0 (calls=%d val=%s)", scalls, sval);

    /* 5. Single-carrier ultra-wideband 1CC 200MHz -> immediate 0ms "1,0" */
    send_phy_evt(0, 1, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 4 && strcmp(sval, "1,0") == 0,
          "1CC 200MHz immediately publishes 1,0 (calls=%d val=%s)", scalls, sval);

    /* 6. Leaving NR to LTE (14) -> immediate 0ms clear to "0,0" (NO 12s wait!) */
    send_ps_evt(0, 1, HRIL_TECH_LTE);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 5 && strcmp(sval, "0,0") == 0,
          "LTE fallback immediately clears to 0,0 (calls=%d val=%s)", scalls, sval);

    /* No-service (reg_status=0) immediate clear */
    send_phy_evt(0, 2, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 6 && strcmp(sval, "1,0") == 0, "re-enter 1,0");
    send_ps_evt(0, 0, HRIL_TECH_NR);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 7 && strcmp(sval, "0,0") == 0,
          "no-service immediately clears to 0,0 (calls=%d val=%s)", scalls, sval);

    /* Radio OFF / airplane mode immediate clear */
    send_phy_evt(0, 2, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 8 && strcmp(sval, "1,0") == 0, "re-enter 1,0 before radio off");
    send_radio_evt(0, 0);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(scalls == 9 && strcmp(sval, "0,0") == 0,
          "radio off immediately clears to 0,0 (calls=%d val=%s)", scalls, sval);
    send_radio_evt(0, 1); /* radio back ON */

    /* 7. Dual-SIM independent states: "1,0" -> "1,1" -> "0,1" -> "0,0" */
    send_phy_evt(0, 2, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(strcmp(sval, "1,0") == 0, "dual-SIM slot0 only -> 1,0");
    send_phy_evt(1, 1, 200000);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(strcmp(sval, "1,1") == 0, "dual-SIM both slots -> 1,1");
    send_ps_evt(0, 1, HRIL_TECH_LTE);
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(strcmp(sval, "0,1") == 0, "dual-SIM slot0 LTE leaves slot1 -> 0,1");
    send_phy_evt(1, 1, 100000);
    g_nrca_rec.fake_now_ms.fetch_add(12000, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    g_nrca_rec.Snapshot(&scalls, skey, sizeof(skey), sval, sizeof(sval));
    CHECK(strcmp(sval, "0,0") == 0, "dual-SIM slot1 expires 12s -> 0,0");

    /* 8. 4-thread TSan concurrency stress */
    pthread_t th[4];
    int tids[4] = {0, 1, 2, 3};
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&th[i], nullptr, nrca_tsan_worker, &tids[i]) == 0, "5G-A pthread_create %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }

    DijunRilVendorShutdown();
    dijun_ril_vendor_test_set_nr_ca_hooks(nullptr, nullptr);
    printf("[PASS] Suite 4: True 5G-A (telephony.dijun.nr_ca) dual-SIM + 12s hysteresis + dedup + TSan\n");
}

int main(void)
{
    int fd0 = count_open_fds();
    test_vendor_abi_and_errors();
    test_bridge_ims_sms_domain_and_pdn();
    test_multipart_sms_ack_fifo();
    test_true_5ga_nr_ca_publisher();
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK(fd_delta == 0, "fd_delta == 0 (before=%d after=%d)", fd0, fd1);
    printf("R2_TRACK2_RIL_ABI_IMS_SMS_TEST %s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
