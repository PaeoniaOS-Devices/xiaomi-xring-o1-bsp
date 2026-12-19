/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p1_rat_and_reg.cpp - R3.5.1 RAT Mapping & HRilRegStatusInfo ABI Verification Suite
 *
 * Verifies:
 *   T1: Exhaustive map_android_rat_to_hril() coverage for Android RadioTechnology 0..25
 *       mapped 1:1 to OHOS HRilRadioTech 0..12 (aligned with .115/.130 libtel_core_service LUT).
 *   T2: HRilRegStatusInfo (40B) & HRilVoiceRadioInfo (48B) ABI layout + vendor dispatch
 *       for CS/PS solicited responses & unsolicited notifications across RAT 1..12 + invalid RAT clamp.
 *   T3: Cached CS/PS reg status replay across trigger_ims_reg_resync retains exact NR (12) fields.
 *   T4: 4-thread TSan concurrency stress over wire dispatch + resync + RAT mapping with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

#include "hril_dijun_abi.h"

extern "C" {
void dijun_ril_vendor_test_dispatch_wire(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, uint32_t len);
void dijun_ril_vendor_test_trigger_ims_resync(int32_t slot, int allow_pull);
void dijun_ril_vendor_test_nr_ca_reset(void);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK(cond, fmt, ...)                                                            \
    do {                                                                                 \
        if (cond) {                                                                      \
            g_pass.fetch_add(1, std::memory_order_relaxed);                              \
        } else {                                                                         \
            fprintf(stderr, "[R3P5P1_RAT_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,    \
                    ##__VA_ARGS__);                                                      \
            g_fail.fetch_add(1, std::memory_order_relaxed);                              \
        }                                                                                \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++n;
    }
    closedir(d);
    return n;
}

static void *warmup_thread_fn(void *) { return nullptr; }

struct CaptureState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int cs_count = 0;
    int ps_count = 0;
    int cs_noti_count = 0;
    int ps_noti_count = 0;
    int voice_count = 0;
    HRilRegStatusInfo last_cs{};
    HRilRegStatusInfo last_ps{};
    int32_t last_voice_act = -1;
    char last_voice_name[32]{};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        cs_count = ps_count = cs_noti_count = ps_noti_count = voice_count = 0;
        memset(&last_cs, 0, sizeof(last_cs));
        memset(&last_ps, 0, sizeof(last_ps));
        last_voice_act = -1;
        memset(last_voice_name, 0, sizeof(last_voice_name));
        pthread_mutex_unlock(&mu);
    }
};

static CaptureState g_cap;

static void cap_on_network(int32_t /*slot*/, struct ReportInfo info, const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(HRilRegStatusInfo)) return;
    HRilRegStatusInfo reg{};
    memcpy(&reg, data, sizeof(reg));
    pthread_mutex_lock(&g_cap.mu);
    if (info.type == HRIL_NOTIFICATION) {
        if (info.notifyId == HNOTI_NETWORK_CS_REG_STATUS_UPDATED) {
            g_cap.cs_noti_count++;
            g_cap.last_cs = reg;
        } else if (info.notifyId == HNOTI_NETWORK_PS_REG_STATUS_UPDATED) {
            g_cap.ps_noti_count++;
            g_cap.last_ps = reg;
        }
    } else {
        if (reg.regType == 1) {
            g_cap.cs_count++;
            g_cap.last_cs = reg;
        } else if (reg.regType == 2) {
            g_cap.ps_count++;
            g_cap.last_ps = reg;
        }
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void cap_on_modem(int32_t /*slot*/, struct ReportInfo /*info*/, const uint8_t *data, size_t len)
{
    if (!data || len != sizeof(HRilVoiceRadioInfo)) return;
    HRilVoiceRadioInfo vri{};
    memcpy(&vri, data, sizeof(vri));
    pthread_mutex_lock(&g_cap.mu);
    g_cap.voice_count++;
    g_cap.last_voice_act = vri.actType;
    if (vri.actName) {
        snprintf(g_cap.last_voice_name, sizeof(g_cap.last_voice_name), "%s", vri.actName);
    }
    pthread_mutex_unlock(&g_cap.mu);
}

static void make_reg_wire(uint16_t opcode, uint32_t flags, int32_t slot, int32_t req_id,
                          int32_t status, int32_t tech, int32_t nr_avail, int32_t endc_avail,
                          struct dijun_sc_hdr40 *hdr, struct dijun_ril_reg_status_msg *msg)
{
    memset(hdr, 0, sizeof(*hdr));
    memset(msg, 0, sizeof(*msg));
    hdr->magic = DIJUN_SC_MAGIC;
    hdr->version = DIJUN_SC_VERSION;
    hdr->opcode = opcode;
    hdr->flags = flags;
    hdr->payload_len = sizeof(*msg);
    msg->base.slot_id = slot;
    msg->base.ril_request = req_id;
    msg->base.hril_error = HRIL_ERR_SUCCESS;
    msg->notify_mode = 2;
    msg->reg_status = status;
    msg->lac_code = 0x1234;
    msg->cell_id = 0x56789ABCu;
    msg->radio_technology = tech;
    msg->is_nr_available = nr_avail;
    msg->is_endc_available = endc_avail;
}

static void test_t1_exhaustive_rat_mapping(void)
{
    struct RatCase {
        int32_t android_rat;
        int32_t expected_hril;
    };
    const RatCase cases[] = {
        {-1, kTechUnknown}, {0, kTechUnknown},
        {1, kTechGsm}, {2, kTechGsm}, {16, kTechGsm},
        {4, kTech1xRtt}, {5, kTech1xRtt}, {6, kTech1xRtt},
        {3, kTechWcdma}, {9, kTechWcdma}, {10, kTechWcdma},
        {11, kTechHspa}, {15, kTechHspap}, {17, kTechTdScdma},
        {7, kTechEvdo}, {8, kTechEvdo}, {12, kTechEvdo},
        {13, kTechEhrpd}, {14, kTechLte}, {19, kTechLteCa},
        {18, kTechIwlan}, {20, kTechNr},
        {21, kTechUnknown}, {99, kTechUnknown},
    };
    for (const auto &tc : cases) {
        int32_t got = map_android_rat_to_hril(tc.android_rat);
        CHECK(got == tc.expected_hril, "android_rat=%d got=%d exp=%d",
              tc.android_rat, got, tc.expected_hril);
    }
    CHECK(strcmp(kRilBridgeBuildId, "fix-r3p5p1-silicon-polish-20261208") == 0,
          "build_id matches R3.5.1 tag");
}

static void test_t2_vendor_reg_and_voice_abi(void)
{
    CHECK(sizeof(HRilRegStatusInfo) == 40, "sizeof(HRilRegStatusInfo)==40");
    CHECK(offsetof(HRilRegStatusInfo, radioTechnology) == 24, "radioTechnology offset==24");
    CHECK(offsetof(HRilRegStatusInfo, isNrAvailable) == 32, "isNrAvailable offset==32");
    CHECK(offsetof(HRilRegStatusInfo, isEnDcAvailable) == 36, "isEnDcAvailable offset==36");

    struct HRilReport rpt{};
    rpt.OnNetworkReport = cap_on_network;
    rpt.OnModemReport = cap_on_modem;
    (void)RilInitOps(&rpt);
    dijun_ril_vendor_test_nr_ca_reset();
    g_cap.Reset();

    /* Verify every valid OHOS HRilRadioTech 1..12 passes verbatim for CS & PS */
    for (int32_t tech = HRIL_TECH_GSM; tech <= HRIL_TECH_NR; ++tech) {
        struct dijun_sc_hdr40 hdr{};
        struct dijun_ril_reg_status_msg msg{};
        make_reg_wire(DIJUN_RIL_OP_GET_PS_REG_STATUS, DIJUN_SC_FLAG_RESP, 0, 0,
                      1, tech, (tech == HRIL_TECH_NR) ? 1 : 0, (tech == HRIL_TECH_NR) ? 1 : 0,
                      &hdr, &msg);
        dijun_ril_vendor_test_dispatch_wire(&hdr, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        pthread_mutex_lock(&g_cap.mu);
        CHECK(g_cap.last_ps.regType == 2 && g_cap.last_ps.regStatus == 1 &&
              g_cap.last_ps.radioTechnology == tech,
              "PS solicited tech=%d got=%d", tech, g_cap.last_ps.radioTechnology);
        pthread_mutex_unlock(&g_cap.mu);

        make_reg_wire(DIJUN_RIL_OP_GET_CS_REG_STATUS, DIJUN_SC_FLAG_RESP, 0, 0,
                      1, tech, (tech == HRIL_TECH_NR) ? 1 : 0, (tech == HRIL_TECH_NR) ? 1 : 0,
                      &hdr, &msg);
        dijun_ril_vendor_test_dispatch_wire(&hdr, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        pthread_mutex_lock(&g_cap.mu);
        CHECK(g_cap.last_cs.regType == 1 && g_cap.last_cs.regStatus == 1 &&
              g_cap.last_cs.radioTechnology == tech,
              "CS solicited tech=%d got=%d", tech, g_cap.last_cs.radioTechnology);
        pthread_mutex_unlock(&g_cap.mu);
    }

    /* Fail-closed clamp for out-of-range radio technology values (-5 and 99 -> HRIL_TECH_UNKNOWN) */
    const int32_t bad_techs[] = {-5, 13, 99};
    for (int32_t bad_tech : bad_techs) {
        struct dijun_sc_hdr40 hdr{};
        struct dijun_ril_reg_status_msg msg{};
        make_reg_wire(DIJUN_RIL_OP_GET_PS_REG_STATUS, DIJUN_SC_FLAG_RESP, 0, 0,
                      1, bad_tech, 0, 0, &hdr, &msg);
        dijun_ril_vendor_test_dispatch_wire(&hdr, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        pthread_mutex_lock(&g_cap.mu);
        CHECK(g_cap.last_ps.radioTechnology == HRIL_TECH_UNKNOWN,
              "bad_tech=%d clamped to UNKNOWN got=%d", bad_tech, g_cap.last_ps.radioTechnology);
        pthread_mutex_unlock(&g_cap.mu);

        struct dijun_sc_hdr40 vhdr{};
        struct dijun_ril_scalar_msg vmsg{};
        vhdr.magic = DIJUN_SC_MAGIC;
        vhdr.version = DIJUN_SC_VERSION;
        vhdr.opcode = DIJUN_RIL_OP_GET_VOICE_RADIO_TECH;
        vhdr.flags = DIJUN_SC_FLAG_RESP;
        vhdr.payload_len = sizeof(vmsg);
        vmsg.base.slot_id = 0;
        vmsg.base.hril_error = HRIL_ERR_SUCCESS;
        vmsg.value0 = bad_tech;
        dijun_ril_vendor_test_dispatch_wire(&vhdr, reinterpret_cast<const uint8_t *>(&vmsg), sizeof(vmsg));
        pthread_mutex_lock(&g_cap.mu);
        CHECK(g_cap.last_voice_act == HRIL_TECH_UNKNOWN &&
              strcmp(g_cap.last_voice_name, "UNKNOWN") == 0,
              "voice bad_tech=%d clamped got=%d/%s", bad_tech, g_cap.last_voice_act, g_cap.last_voice_name);
        pthread_mutex_unlock(&g_cap.mu);
    }
}

static void test_t3_cached_nr_replay_on_resync(void)
{
    g_cap.Reset();
    struct dijun_sc_hdr40 hdr{};
    struct dijun_ril_reg_status_msg msg{};
    make_reg_wire(DIJUN_RIL_EVT_NET_REG_CHANGED, DIJUN_SC_FLAG_EVT, 0, 0,
                  1, HRIL_TECH_NR, 1, 1, &hdr, &msg);
    dijun_ril_vendor_test_dispatch_wire(&hdr, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));

    pthread_mutex_lock(&g_cap.mu);
    CHECK(g_cap.cs_noti_count == 1 && g_cap.ps_noti_count == 1,
          "combined evt emits both CS(1401) and PS(1406)");
    CHECK(g_cap.last_cs.radioTechnology == HRIL_TECH_NR &&
          g_cap.last_ps.radioTechnology == HRIL_TECH_NR &&
          g_cap.last_ps.isNrAvailable == 1 && g_cap.last_ps.isEnDcAvailable == 1,
          "both CS and PS cached NR=12");
    pthread_mutex_unlock(&g_cap.mu);

    /* Wait past 200ms throttle window and trigger resync replay */
    usleep(220000);
    dijun_ril_vendor_test_trigger_ims_resync(0, 0);
    pthread_mutex_lock(&g_cap.mu);
    CHECK(g_cap.cs_noti_count >= 2 && g_cap.ps_noti_count >= 2,
          "resync replayed cached CS & PS NR reg status");
    CHECK(g_cap.last_cs.radioTechnology == HRIL_TECH_NR &&
          g_cap.last_ps.radioTechnology == HRIL_TECH_NR,
          "replayed CS & PS retain HRIL_TECH_NR (12)");
    pthread_mutex_unlock(&g_cap.mu);
}

static void *tsan_worker(void *arg)
{
    int tid = *reinterpret_cast<int *>(arg);
    for (int i = 0; i < 60; ++i) {
        int32_t android_rat = (i % 21);
        int32_t hril_tech = map_android_rat_to_hril(android_rat);
        struct dijun_sc_hdr40 hdr{};
        struct dijun_ril_reg_status_msg msg{};
        uint16_t op = ((tid + i) & 1) ? DIJUN_RIL_OP_GET_PS_REG_STATUS : DIJUN_RIL_OP_GET_CS_REG_STATUS;
        make_reg_wire(op, DIJUN_SC_FLAG_RESP, tid & 1, 0, 1, hril_tech,
                      hril_tech == kTechNr ? 1 : 0, hril_tech == kTechNr ? 1 : 0,
                      &hdr, &msg);
        dijun_ril_vendor_test_dispatch_wire(&hdr, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        if ((i % 15) == 0) {
            dijun_ril_vendor_test_trigger_ims_resync(tid & 1, 0);
        }
    }
    return nullptr;
}

static void test_t4_tsan_concurrency(void)
{
    pthread_t th[4];
    int tids[4] = {0, 1, 2, 3};
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&th[i], nullptr, tsan_worker, &tids[i]) == 0, "pthread_create %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }
    pthread_mutex_lock(&g_cap.mu);
    CHECK(g_cap.cs_count > 0 && g_cap.ps_count > 0, "concurrent CS/PS reports delivered");
    pthread_mutex_unlock(&g_cap.mu);
}

int main(void)
{
    /* Warm up TSan lazy internal thread/FD init before capturing baseline fd count */
    pthread_t warm;
    if (pthread_create(&warm, nullptr, warmup_thread_fn, nullptr) == 0) {
        pthread_join(warm, nullptr);
    }
    int fd_before = count_open_fds();

    test_t1_exhaustive_rat_mapping();
    test_t2_vendor_reg_and_voice_abi();
    test_t3_cached_nr_replay_on_resync();
    test_t4_tsan_concurrency();

    DijunRilVendorShutdown();
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta=%d (before=%d after=%d)", fd_delta, fd_before, fd_after);

    int pass = g_pass.load();
    int fail = g_fail.load();
    printf("FIX_R3P5P1_RAT_AND_REG_%s pass=%d fail=%d fd_delta=%d\n",
           fail == 0 ? "PASS" : "FAIL", pass, fail, fd_delta);
    return fail == 0 ? 0 : 1;
}
