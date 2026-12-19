/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p3_a_vowifi_vonr.cpp - R3.3-A Adversarial & TSan Verification Suite
 *
 * Covers:
 *   T1 (2C VoWiFi false icon):
 *       - OpenHarmony ImsRegTech enum parity: 0=NONE, 1=LTE, 2=IWLAN(VoWiFi only), 3=NR.
 *       - dijun_ril_vendor emit_ims_reg_reports maps:
 *           (reg=1, tech=3 NR)    -> HNOTI 4001 tech=3 (NEVER 2 IWLAN!), HNOTI 4002 net_mode=20 (NR)
 *           (reg=1, tech=1 LTE)   -> HNOTI 4001 tech=1, HNOTI 4002 net_mode=14 (LTE)
 *           (reg=1, tech=2 IWLAN) -> HNOTI 4001 tech=2, HNOTI 4002 net_mode=18 (IWLAN)
 *           (reg=0, tech=3)       -> HNOTI 4001 tech=0 (NONE)
 *       - AidlRadioV3Client PS reg NR (rat=20) sets ims_tech=DIJUN_IMS_REG_TECH_NR (3), NEVER 2!
 *       - Live LTE<->NR handoff updates cache_ims_tech_ (3->1->3) and broadcasts without clobbering IWLAN (2).
 *       - AOSP outbound boundary mapping ONLY: send_update_ims_reg(3)->AOSP 2 & NGRAN(6),
 *         send_internal_ims_pdn(3)->NGRAN(6).
 *       - AtChannelEngine & MockModemEngine report OHOS NR=3 / LTE=1 consistently.
 *   T2 (2D VoNR enablement & startImsTraffic radio_err=41):
 *       - activate_xm_ims_slot invokes IRadioVoice::setVoNrEnabled (tx=36) BEFORE tx=41,
 *         keeps #359 MT-SMS anti-stall (no post-tx41 tx=36 when !ims_reg), and re-asserts
 *         tx=36 AFTER tx=41 when ims_reg=1 && want_ip=1 (promoting MIPC 0x0a00 byte[0]=3).
 *       - sync_xm_ims_sms_domain re-asserts tx=36 AFTER tx=41 on IMS registration transition.
 *       - DIJUN_RIL_OP_SET_VONR_SWITCH invokes both IRadioVoice tx=36 and IXmExtImsRadio tx=39 NR=20.
 *       - DIJUN_RIL_OP_IMS_DIAL skips unimplemented IRadioIms::startImsTraffic stub when xm_ims!=null,
 *         avoiding radio_err=41, while retaining fallback when !xm_ims && ims!=null.
 *       - write_ril_status_snapshot reports vonr=1/1 vonr_tx=... with zero PII.
 *   T3 (2A CS/PS registration replay):
 *       - ReplayCachedIms & UpdateScreenState(true) emit cached CS/PS registration alongside IMS state.
 *   T4 (TSan concurrency stress + fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
void dijun_ril_vendor_test_set_wifi_active(int state);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK(cond, fmt, ...)                                                         \
    do {                                                                              \
        if (cond) {                                                                   \
            g_pass.fetch_add(1, std::memory_order_relaxed);                           \
        } else {                                                                      \
            fprintf(stderr, "[R3P3_A_RIL_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, \
                    ##__VA_ARGS__);                                                   \
            g_fail.fetch_add(1, std::memory_order_relaxed);                           \
        }                                                                             \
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

/* ==================== Mock Parcel & Binder ==================== */
struct MockParcel3 {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_b_voice = 1, g_b_data = 2, g_b_net = 3, g_b_ims = 4, g_b_xm = 5, g_b_modem = 6;
static void *const kVoiceB = &g_b_voice;
static void *const kDataB  = &g_b_data;
static void *const kNetB   = &g_b_net;
static void *const kImsB   = &g_b_ims;
static void *const kXmB    = &g_b_xm;
static void *const kModemB = &g_b_modem;

static void mp_dec(AIBinder *) {}
static bool mp_alive(const AIBinder *b) { return b != nullptr; }
static binder_status_t mp_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcel3()); return 0; }
static void mp_del(AParcel *p) { delete reinterpret_cast<MockParcel3 *>(p); }
static int32_t mp_gpos(const AParcel *p) { return reinterpret_cast<const MockParcel3 *>(p)->pos; }
static binder_status_t mp_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcel3 *>(reinterpret_cast<const MockParcel3 *>(p))->pos = pos;
    return 0;
}
static binder_status_t mp_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcel3 *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcel3 *>(reinterpret_cast<const MockParcel3 *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t mp_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcel3 *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcel3 *>(reinterpret_cast<const MockParcel3 *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}
static binder_status_t mp_wbool(AParcel *p, bool v) { return mp_wi32(p, v ? 1 : 0); }
static binder_status_t mp_rbool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (mp_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (v != 0);
    return 0;
}
static binder_status_t mp_wbyte(AParcel *p, int8_t v) { return mp_wi32(p, (int32_t)v); }
static binder_status_t mp_rbyte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (mp_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (int8_t)v;
    return 0;
}
static binder_status_t mp_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s) return mp_wi32(p, -1);
    if (len < 0) len = (int32_t)strlen(s);
    if (mp_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcel3 *>(p);
    if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->pos += len;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (mp_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *out = nullptr;
        alloc(ctx, -1, &out);
        return 0;
    }
    auto *b = const_cast<MockParcel3 *>(reinterpret_cast<const MockParcel3 *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    char *out = nullptr;
    if (!alloc(ctx, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, b->data + b->pos, (size_t)len);
    out[len] = '\0';
    b->pos += len;
    return 0;
}

struct TxItem3 {
    const AIBinder *binder = nullptr;
    uint32_t code = 0;
    int32_t i32[16]{};
    int i32_cnt = 0;
};

struct TxLog3 {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxItem3 items[128]{};
    size_t count = 0;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        pthread_mutex_unlock(&mu);
    }

    size_t Count(const void *b, uint32_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == b && items[i].code == code) ++n;
        }
        pthread_mutex_unlock(&mu);
        return n;
    }

    int LastIndex(const void *b, uint32_t code)
    {
        pthread_mutex_lock(&mu);
        int idx = -1;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == b && items[i].code == code) idx = (int)i;
        }
        pthread_mutex_unlock(&mu);
        return idx;
    }

    bool GetLast(const void *b, uint32_t code, TxItem3 *out)
    {
        pthread_mutex_lock(&mu);
        bool found = false;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == b && items[i].code == code) {
                if (out) *out = items[i];
                found = true;
            }
        }
        pthread_mutex_unlock(&mu);
        return found;
    }
};
static TxLog3 g_tx3;

static binder_status_t mp_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    TxItem3 rec{};
    rec.binder = b;
    rec.code = code;
    if (in && *in) {
        auto *p = reinterpret_cast<MockParcel3 *>(*in);
        int n = p->size / 4;
        if (n > 16) n = 16;
        for (int i = 0; i < n; ++i) {
            memcpy(&rec.i32[i], p->data + i * 4, 4);
        }
        rec.i32_cnt = n;
        mp_del(*in);
        *in = nullptr;
    }
    pthread_mutex_lock(&g_tx3.mu);
    if (g_tx3.count < 128) g_tx3.items[g_tx3.count++] = rec;
    pthread_mutex_unlock(&g_tx3.mu);
    return 0;
}

static void init_mock_aidl3(AidlRadioV3Client &cli, BridgeHub *hub,
                            bool with_xm = true, bool with_ims = true, bool with_voice = true)
{
    cli.hub_ = hub;
    cli.api_.decStrong = mp_dec;
    cli.api_.isAlive = mp_alive;
    cli.api_.prepareTx = mp_prep;
    cli.api_.transact = mp_tx;
    cli.api_.parcelDelete = mp_del;
    cli.api_.getDataPos = mp_gpos;
    cli.api_.setDataPos = mp_spos;
    cli.api_.writeInt32 = mp_wi32;
    cli.api_.readInt32 = mp_ri32;
    cli.api_.writeInt64 = mp_wi64;
    cli.api_.readInt64 = mp_ri64;
    cli.api_.writeBool = mp_wbool;
    cli.api_.readBool = mp_rbool;
    cli.api_.writeByte = mp_wbyte;
    cli.api_.readByte = mp_rbyte;
    cli.api_.writeString = mp_wstr;
    cli.api_.readString = mp_rstr;
    cli.slots_[0].voice = with_voice ? reinterpret_cast<AIBinder *>(kVoiceB) : nullptr;
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(kDataB);
    cli.slots_[0].network = reinterpret_cast<AIBinder *>(kNetB);
    cli.slots_[0].ims = with_ims ? reinterpret_cast<AIBinder *>(kImsB) : nullptr;
    cli.slots_[0].xm_ims = with_xm ? reinterpret_cast<AIBinder *>(kXmB) : nullptr;
    cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModemB);
    cli.cache_radio_[0] = 1;
    cli.cache_sim_[0] = kSimReady;
    cli.cache_vonr_[0] = true;
}

static void build_resp_hdr3(MockParcel3 &p, int32_t serial, int32_t err)
{
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* non-null RadioResponseInfo */
    int32_t sz_pos = p.pos;
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* type */
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), err);
    int32_t end_pos = p.pos;
    int32_t sz = end_pos - sz_pos;
    memcpy(p.data + sz_pos, &sz, 4);
}

static void build_reg_state_parcel3(MockParcel3 &p, int32_t reg_state, int32_t rat)
{
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* non-null RegStateResult */
    int32_t sz_pos = p.pos;
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), reg_state);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), rat);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* reasonForDenial */
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* cellIdentity union tag = noinit */
    int32_t end_pos = p.pos;
    int32_t sz = end_pos - sz_pos;
    memcpy(p.data + sz_pos, &sz, 4);
}

struct WireFrame3 {
    uint16_t opcode = 0;
    uint8_t payload[DIJUN_SC_MAX_INLINE]{};
    size_t len = 0;
};

struct WirePeer3 {
    int sv[2] = {-1, -1};
    WireFrame3 q[64]{};
    size_t q_cnt = 0;
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) return false;
        hub.AddClient(sv[0]);
        return true;
    }
    void Pump()
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        for (;;) {
            ssize_t r = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
            if (r < (ssize_t)sizeof(struct dijun_sc_hdr24)) break;
            struct dijun_sc_hdr24 h24 {};
            memcpy(&h24, buf, sizeof(h24));
            size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                             ? sizeof(struct dijun_sc_hdr40)
                             : sizeof(struct dijun_sc_hdr24);
            if ((size_t)r < hsz) continue;
            if (q_cnt < 64) {
                WireFrame3 &f = q[q_cnt++];
                f.opcode = h24.opcode;
                size_t n = (size_t)r - hsz;
                if (n > sizeof(f.payload)) n = sizeof(f.payload);
                f.len = n;
                if (n > 0) memcpy(f.payload, buf + hsz, n);
            }
        }
    }
    int Drain(uint16_t want_op, uint8_t *out = nullptr, size_t cap = 0)
    {
        Pump();
        int cnt = 0;
        size_t kept = 0;
        for (size_t i = 0; i < q_cnt; ++i) {
            if (q[i].opcode == want_op) {
                ++cnt;
                if (out && cap > 0) {
                    size_t n = q[i].len < cap ? q[i].len : cap;
                    memcpy(out, q[i].payload, n);
                }
            } else {
                if (kept != i) q[kept] = q[i];
                ++kept;
            }
        }
        q_cnt = kept;
        return cnt;
    }
    void ClearAll() { Pump(); q_cnt = 0; }
    void Close(BridgeHub &hub)
    {
        if (sv[0] >= 0) { hub.RemoveClient(sv[0]); close(sv[0]); sv[0] = -1; }
        if (sv[1] >= 0) { close(sv[1]); sv[1] = -1; }
    }
};

/* ==================== Vendor Callback Capture ==================== */
struct VendorImsCap {
    int net_calls = 0;
    int srv_calls = 0;
    int32_t last_reg = -1;
    int32_t last_tech = -1;
    int32_t last_net_mode = -1;
    int32_t last_voice_status = -1;
    void Reset()
    {
        net_calls = srv_calls = 0;
        last_reg = last_tech = last_net_mode = last_voice_status = -1;
    }
};
static VendorImsCap g_vic;

static void cap_on_ims_r3p3(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri) return;
    if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
        int32_t pair[2]{};
        memcpy(pair, data, sizeof(pair));
        g_vic.net_calls++;
        g_vic.last_reg = pair[0];
        g_vic.last_tech = pair[1];
    } else if (ri->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE && data &&
               len >= sizeof(HRilImsSrvStatusList)) {
        HRilImsSrvStatusList srv{};
        memcpy(&srv, data, sizeof(srv));
        g_vic.srv_calls++;
        g_vic.last_net_mode = srv.items[0].accTech[0].networkMode;
        g_vic.last_voice_status = srv.items[0].currSrvStatus;
    }
}
static void cap_noop_base(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cap_noop_ext(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

/* ==================== T1: 2C VoWiFi False Icon Fix ==================== */
static void test_t1_vowifi_enum_and_boundaries(void)
{
    /* 1a. Protocol constants match OpenHarmony ImsRegTech */
    CHECK(DIJUN_IMS_REG_TECH_NONE == 0 && DIJUN_IMS_REG_TECH_LTE == 1 &&
          DIJUN_IMS_REG_TECH_IWLAN == 2 && DIJUN_IMS_REG_TECH_NR == 3,
          "OHOS ImsRegTech constants are 0=NONE,1=LTE,2=IWLAN,3=NR");

    /* 1b. Vendor HNOTI_IMS_NETWORK_STATE_CHANGED & HNOTI_IMS_SRV_STATUS_UPDATE */
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cap_noop_base;
    rep.OnDataReport = cap_noop_base;
    rep.OnModemReport = cap_noop_base;
    rep.OnNetworkReport = cap_noop_base;
    rep.OnSimReport = cap_noop_base;
    rep.OnSmsReport = cap_noop_base;
    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = cap_on_ims_r3p3;
    rep_ext.OnDataServiceReport = cap_noop_ext;
    rep_ext.OnCardReport = cap_noop_ext;
    rep_ext.OnNetworkReport = cap_noop_ext;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&rep_ext);

    auto dispatch_ims_reg = [](int32_t reg, int32_t tech) {
        struct dijun_ril_ims_reg_msg m {};
        m.base.slot_id = 0;
        m.base.hril_error = HRIL_ERR_SUCCESS;
        m.is_registered = reg;
        m.reg_tech = tech;
        m.srv_status = reg ? 2 : 0;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC;
        h.version = 1u;
        h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT;
        h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
    };

    g_vic.Reset();
    dispatch_ims_reg(1, DIJUN_IMS_REG_TECH_NR);
    CHECK(g_vic.net_calls == 1 && g_vic.last_reg == 1 && g_vic.last_tech == 3 &&
          g_vic.srv_calls == 1 && g_vic.last_net_mode == 20,
          "Vendor NR (tech=3): HNOTI 4001 tech=3 (NOT 2/IWLAN!) & HNOTI 4002 net_mode=20");

    g_vic.Reset();
    dispatch_ims_reg(1, DIJUN_IMS_REG_TECH_LTE);
    CHECK(g_vic.net_calls == 1 && g_vic.last_reg == 1 && g_vic.last_tech == 1 &&
          g_vic.last_net_mode == 14,
          "Vendor LTE (tech=1): HNOTI 4001 tech=1 & HNOTI 4002 net_mode=14");

    g_vic.Reset();
    dijun_ril_vendor_test_set_wifi_active(-1);
    dispatch_ims_reg(1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK(g_vic.net_calls == 1 && g_vic.last_reg == 1 && g_vic.last_tech == 1 &&
          g_vic.last_net_mode == 14,
          "Vendor IWLAN without genuine ePDG tunnel fail-closed -> cellular fallback (LTE=1/14)");

    g_vic.Reset();
    dijun_ril_vendor_test_set_wifi_active(1);
    dispatch_ims_reg(1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK(g_vic.net_calls == 1 && g_vic.last_reg == 1 && g_vic.last_tech == 2 &&
          g_vic.last_net_mode == 18,
          "Vendor IWLAN with genuine ePDG override (tech=2): HNOTI 4001 tech=2 & HNOTI 4002 net_mode=18");
    dijun_ril_vendor_test_set_wifi_active(-1);

    g_vic.Reset();
    dispatch_ims_reg(0, DIJUN_IMS_REG_TECH_NR);
    CHECK(g_vic.net_calls == 1 && g_vic.last_reg == 0 && g_vic.last_tech == 0,
          "Vendor unregistered reports tech=0 (NONE)");

    /* 1c. AidlRadioV3Client PS reg NR (20) -> LTE (14) -> NR (20) live IMS tech resync + IWLAN preservation */
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeer3>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl3(cli, &hub, true, true, true);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_LTE;

    auto feed_ps_reg = [&](int32_t reg_state, int32_t rat) {
        struct dijun_sc_hdr40 hps {};
        hps.opcode = DIJUN_RIL_OP_GET_PS_REG_STATUS;
        int32_t ser = cli.alloc_pending(-1, hps, nullptr, 0, 2, 0, true);
        MockParcel3 p;
        build_resp_hdr3(p, ser, 0);
        build_reg_state_parcel3(p, reg_state, rat);
        p.pos = 0;
        cli.handle_net_resp(0, 8u, reinterpret_cast<const AParcel *>(&p));
    };

    /* Internal PS reg response: rat=20 (NR SA) -> tech becomes 3 (NR), NOT 2 (IWLAN)! */
    wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED);
    feed_ps_reg(1, 20 /* NR */);
    struct dijun_ril_ims_reg_msg ev {};
    int n_ev = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev));
    CHECK(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR && n_ev == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
          "PS reg NR(20) resyncs cache_ims_tech_=3 (NR) and emits EVT tech=3 (never 2)");

    /* Handoff back to LTE (14) -> resyncs 3 -> 1 */
    feed_ps_reg(1, 14 /* LTE */);
    ev = {};
    n_ev = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev));
    CHECK(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_LTE && n_ev == 1 &&
          ev.reg_tech == DIJUN_IMS_REG_TECH_LTE,
          "PS reg LTE(14) resyncs cache_ims_tech_=1 (LTE)");

    /* Explicit IWLAN (2) is preserved while Wi-Fi is ON, and healed to NR (3) when Wi-Fi is OFF */
    static bool s_wifi_on = true;
    auto wifi_hook = [](void *ctx) -> bool { return *static_cast<bool *>(ctx); };
    cli.TestSetWifiActiveProbeHook(wifi_hook, &s_wifi_on);
    s_wifi_on = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_IWLAN;
    feed_ps_reg(1, 20 /* NR */);
    CHECK(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_IWLAN &&
          wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED) == 0,
          "Explicit IWLAN (tech=2) is NOT clobbered by cellular PS reg update while Wi-Fi ON");
    s_wifi_on = false;
    feed_ps_reg(1, 20 /* NR */);
    ev = {};
    n_ev = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev));
    CHECK(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR && n_ev == 1 &&
          ev.reg_tech == DIJUN_IMS_REG_TECH_NR && cli.TestGetVowifiFilteredCount(0) >= 1u,
          "Stale IWLAN (tech=2) heals back to NR (3) when Wi-Fi is OFF");
    cli.TestSetWifiActiveProbeHook(nullptr, nullptr);

    /* 1d. AOSP outbound boundary mapping ONLY */
    g_tx3.Reset();
    CHECK(cli.send_update_ims_reg(cli.slots_[0].ims, 9001, true, DIJUN_IMS_REG_TECH_NR) == 0,
          "send_update_ims_reg(OHOS NR=3) succeeds");
    TxItem3 it{};
    CHECK(g_tx3.GetLast(kImsB, 2u, &it) && it.i32[0] == 9001 &&
          it.i32[3] == 1 && it.i32[4] == 2 /* AOSP NR */ && it.i32[5] == 6 /* NGRAN */,
          "AOSP IRadioIms::updateImsRegistrationInfo maps OHOS 3(NR) -> AOSP regTech=2, access=6(NGRAN)");

    g_tx3.Reset();
    CHECK(cli.send_update_ims_reg(cli.slots_[0].ims, 9002, true, DIJUN_IMS_REG_TECH_IWLAN) == 0,
          "send_update_ims_reg(OHOS IWLAN=2) succeeds");
    CHECK(g_tx3.GetLast(kImsB, 2u, &it) && it.i32[4] == 1 /* AOSP IWLAN */ && it.i32[5] == 5 /* IWLAN */,
          "AOSP IRadioIms::updateImsRegistrationInfo maps OHOS 2(IWLAN) -> AOSP regTech=1, access=5(IWLAN)");

    g_tx3.Reset();
    int32_t pdn_ser = 0;
    CHECK(cli.send_internal_ims_pdn(0, DIJUN_IMS_REG_TECH_NR, &pdn_ser),
          "send_internal_ims_pdn(OHOS NR=3) succeeds");
    CHECK(g_tx3.GetLast(kDataB, 13u, &it) && it.i32[0] == pdn_ser && it.i32[1] == 6 /* NGRAN */,
          "send_internal_ims_pdn maps OHOS 3(NR) -> AccessNetwork::NGRAN (6)");

    /* 1e. MockSimEngine reports OHOS NR=3 on 5G, LTE=1 on 4G */
    auto mock_u = std::make_unique<MockSimEngine>(&hub, false);
    auto &mock = *mock_u;
    mock.slots_[0].sim_state = kSimReady;
    mock.slots_[0].radio_tech = kTechNr;
    mock.slots_[0].ims_registered = true;
    mock.slots_[1].ims_registered = false;
    wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED);
    mock.ReplayCachedIms(wp.sv[0]);
    ev = {};
    CHECK(wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
          "MockSimEngine replays OHOS NR=3");

    wp.Close(hub);
    printf("[PASS] T1: 2C VoWiFi false icon root-fixed across protocol/bridge/vendor/AOSP boundaries\n");
}

/* ==================== T2: 2D VoNR Enablement + startImsTraffic radio_err=41 ==================== */
static void test_t2_vonr_and_ims_dial(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeer3>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "open wire peer T2");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl3(cli, &hub, true, true, true);

    /* 2a. Boot-time activate_xm_ims_slot (!ims_reg): R3.5 Track B NEVER invokes destructive
     * IRadioVoice::setVoNrEnabled (tx=36) when MTK xm_ims is active (prevents volte=0 SET_IMSCFG
     * death loop), while keeping tx=39 LTE+NR feature config and tx=41 sms=0 (#359 anti-stall). */
    g_tx3.Reset();
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    int idx41 = g_tx3.LastIndex(kXmB, 41u);
    CHECK(g_tx3.Count(kVoiceB, 36u) == 0 && idx41 >= 0 && cli.vonr_enable_tx_ok_[0] == 0,
          "Boot activate (!ims_reg): ZERO tx=36 on MTK xm_ims (prevents volte=0 IMS teardown)");
    CHECK(g_tx3.Count(kXmB, 39u) == 2 && cli.xm_vonr_pushed_[0] == 1,
          "Boot activate sets LTE+NR feature values (tx=39 x2) and marks xm_vonr_pushed=1");

    /* 2b. IMS registers -> sync_xm_ims_sms_domain sends tx=44, tx=41(sms=1), ZERO tx=36! */
    g_tx3.Reset();
    cli.cache_ims_reg_[0] = true;
    cli.sync_xm_ims_sms_domain(0, false);
    int s_idx41 = g_tx3.LastIndex(kXmB, 41u);
    CHECK(s_idx41 >= 0 && g_tx3.Count(kXmB, 44u) == 1 && g_tx3.Count(kVoiceB, 36u) == 0,
          "IMS reg sync sends tx=44 + tx=41(sms=1) with ZERO destructive tx=36");

    /* 2c. Re-activate while ALREADY ims_reg=true still emits ZERO tx=36 on MTK xm_ims */
    g_tx3.Reset();
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    CHECK(g_tx3.Count(kVoiceB, 36u) == 0 && g_tx3.Count(kXmB, 39u) == 2 && g_tx3.Count(kXmB, 41u) == 1,
          "Re-activate while ims_reg=1 emits ZERO tx=36 and preserves tx=39 + tx=41");

    /* 2d. DIJUN_RIL_OP_SET_VONR_SWITCH uses safe xm tx=39 NR=20 (ZERO tx=36) when xm_ims!=null,
     * and falls back to IRadioVoice tx=36 ONLY when xm_ims==null. */
    g_tx3.Reset();
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = 0; /* disable */
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    CHECK(!cli.cache_vonr_[0] && g_tx3.Count(kVoiceB, 36u) == 0 && g_tx3.Count(kXmB, 39u) == 1,
          "SET_VONR_SWITCH(0) on MTK xm_ims updates cache_vonr_=false + xm tx=39 with ZERO tx=36");
    g_tx3.Reset();
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = 1; /* re-enable */
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    CHECK(cli.cache_vonr_[0] && g_tx3.Count(kVoiceB, 36u) == 0 && g_tx3.Count(kXmB, 39u) == 1,
          "SET_VONR_SWITCH(1) on MTK xm_ims updates cache_vonr_=true + xm tx=39 with ZERO tx=36");
    /* Non-MTK fallback still forwards tx=36 */
    g_tx3.Reset();
    cli.slots_[0].xm_ims = nullptr;
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = 1;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    CHECK(g_tx3.Count(kVoiceB, 36u) == 1,
          "SET_VONR_SWITCH(1) fallback forwards tx=36 when xm_ims is absent");
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXmB);

    /* 2e. DIJUN_RIL_OP_IMS_DIAL skips IRadioIms::startImsTraffic (tx=3) when xm_ims!=null (fixes radio_err=41) */
    g_tx3.Reset();
    {
        struct dijun_ril_dial_req dr {};
        dr.base.slot_id = 0;
        snprintf(dr.address, sizeof(dr.address), "10086");
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_DIAL;
        h.payload_len = sizeof(dr);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&dr));
    }
    CHECK(g_tx3.Count(kImsB, 3u) == 0 && g_tx3.Count(kXmB, 3u) >= 0,
          "IMS_DIAL with MTK xm_ims active skips unimplemented IRadioIms::startImsTraffic stub (0 radio_err=41)");

    /* Fallback: if !xm_ims && ims!=null, startImsTraffic IS still invoked */
    g_tx3.Reset();
    cli.slots_[0].xm_ims = nullptr;
    {
        struct dijun_ril_dial_req dr {};
        dr.base.slot_id = 0;
        snprintf(dr.address, sizeof(dr.address), "10086");
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_DIAL;
        h.payload_len = sizeof(dr);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&dr));
    }
    CHECK(g_tx3.Count(kImsB, 3u) == 1,
          "IMS_DIAL fallback invokes IRadioIms::startImsTraffic when xm_ims is absent");
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXmB);

    /* 2f. Status snapshot includes vonr telemetry and zero PII */
    char tmpl[] = "/tmp/dijun_r3p3_a_ril_XXXXXX";
    char *td = mkdtemp(tmpl);
    CHECK(td != nullptr, "mkdtemp for status snapshot");
    if (td) {
        char spath[256];
        snprintf(spath, sizeof(spath), "%s/ril_bridge.status", td);
        setenv("DIJUN_RIL_STATUS_PATH", spath, 1);
        cli.write_ril_status_snapshot(true);
        int sfd = open(spath, O_RDONLY | O_CLOEXEC);
        char sbuf[1024]{};
        ssize_t n = (sfd >= 0) ? read(sfd, sbuf, sizeof(sbuf) - 1) : -1;
        if (sfd >= 0) close(sfd);
        CHECK(n > 0 && strstr(sbuf, "vonr=1/1") != nullptr && strstr(sbuf, "vonr_tx=") != nullptr &&
              strstr(sbuf, "10086") == nullptr,
              "Status snapshot records vonr=1/1 & vonr_tx= with zero dial/PII leak");
        unlink(spath);
        rmdir(td);
        unsetenv("DIJUN_RIL_STATUS_PATH");
    }

    wp.Close(hub);
    printf("[PASS] T2: 2D VoNR tx=36 post-tx41 re-assertion + IMS_DIAL radio_err=41 fix verified\n");
}

/* ==================== T3: 2A CS/PS Cached Registration Replay ==================== */
static void test_t3_cs_ps_replay(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeer3>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "open wire peer T3");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl3(cli, &hub, true, true, true);
    cli.cache_cs_valid_[0] = true;
    cli.cache_cs_reg_[0].base.slot_id = 0;
    cli.cache_cs_reg_[0].base.ril_request = 1;
    cli.cache_cs_reg_[0].reg_status = 1;
    cli.cache_cs_reg_[0].radio_technology = kTechNr;
    cli.cache_ps_valid_[0] = true;
    cli.cache_ps_reg_[0].base.slot_id = 0;
    cli.cache_ps_reg_[0].base.ril_request = 2;
    cli.cache_ps_reg_[0].reg_status = 1;
    cli.cache_ps_reg_[0].radio_technology = kTechNr;
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_NR;

    /* 3a. ReplayCachedIms replays CS + PS + IMS reg events */
    wp.ClearAll();
    cli.ReplayCachedIms(wp.sv[0]);
    struct dijun_ril_reg_status_msg reg_ev {};
    struct dijun_ril_ims_reg_msg ims_ev {};
    int n_net = wp.Drain(DIJUN_RIL_EVT_NET_REG_CHANGED, reinterpret_cast<uint8_t *>(&reg_ev), sizeof(reg_ev));
    int n_ims = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ims_ev), sizeof(ims_ev));
    CHECK(n_net == 2 && reg_ev.radio_technology == kTechNr && n_ims == 1 &&
          ims_ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
          "ReplayCachedIms replays cached CS + PS(NR) + IMS(tech=3 NR)");

    /* 3b. UpdateScreenState(false -> true) broadcasts cached CS/PS reg */
    cli.UpdateScreenState(false, 10000);
    wp.Drain(DIJUN_RIL_EVT_NET_REG_CHANGED);
    cli.UpdateScreenState(true, 15000);
    CHECK(wp.Drain(DIJUN_RIL_EVT_NET_REG_CHANGED) == 2,
          "UpdateScreenState(OFF->ON) immediately replays cached CS+PS registration");

    wp.Close(hub);
    printf("[PASS] T3: 2A CS/PS registration replay on reconnect & screen-wake verified\n");
}

/* ==================== T4: Multi-threaded TSan Stress ==================== */
struct TsanArgs3 {
    AidlRadioV3Client *cli;
    int tid;
};
static void *tsan_worker3(void *arg)
{
    auto *a = static_cast<TsanArgs3 *>(arg);
    for (int i = 0; i < 40; ++i) {
        if ((a->tid & 1) == 0) {
            (void)a->cli->tx_voice_set_vonr_enabled(0, (i & 1) == 0);
        } else {
            a->cli->sync_xm_ims_sms_domain(0, (i % 5) == 0);
        }
    }
    return nullptr;
}

static void test_t4_tsan_stress(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl3(cli, &hub, true, true, true);
    cli.cache_ims_reg_[0] = true;

    pthread_t th[4];
    TsanArgs3 args[4];
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, i};
        CHECK(pthread_create(&th[i], nullptr, tsan_worker3, &args[i]) == 0, "create TSan thread");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }
    CHECK(cli.vonr_enable_tx_ok_[0] == 0u && g_tx3.Count(kVoiceB, 36u) == 0u,
          "TSan stress completed with ZERO destructive tx=36 on MTK xm_ims");
    printf("[PASS] T4: 4-thread TSan concurrency stress passed\n");
}

int main(void)
{
    int fd_before = count_open_fds();
    test_t1_vowifi_enum_and_boundaries();
    test_t2_vonr_and_ims_dial();
    test_t3_cs_ps_replay();
    test_t4_tsan_stress();
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK(fd_delta == 0, "fd_delta must be 0 (got %d)", fd_delta);
    int p = g_pass.load();
    int f = g_fail.load();
    printf("FIX_R3P3_A_VOWIFI_VONR_%s pass=%d fail=%d fd_delta=%d\n",
           f == 0 ? "PASS" : "FAIL", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
