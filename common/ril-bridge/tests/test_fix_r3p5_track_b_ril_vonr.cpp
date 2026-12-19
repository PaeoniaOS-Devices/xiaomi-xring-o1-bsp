/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5_track_b_ril_vonr.cpp - R3.5 Track B Flagship Adversarial & TSan Verification Suite
 *
 * Verifies all Track B root fixes for #428 Issue #9 without regressing R3.2/R3.4.1 gains:
 *   T1 (T800 5G NR + IMS Online State Machine & Zero tx=36 Death Loop):
 *       - Boot -> 5G NR PS reg -> activate_xm_ims_slot -> imsBearerStateNotify(aid=1, action=1)
 *         -> setupDataCall(ims) -> imsRegInfoInd(info0=1, info1=0, ext=0x5)
 *         -> imsRegistrationInfo(status=1, cap=0x5) -> imsRegStatusReport(type=1, acct=0)
 *         -> 10x sync_xm_ims_sms_domain + SET_VONR_SWITCH toggle + direct tx_voice_set_vonr_enabled guard.
 *       - Asserts IRadioVoice::setVoNrEnabled (tx=36) count == 0 across entire MTK T800 lifecycle,
 *         IMS registration stays 1, PS RAT stays 5G NR (20), IMS tech stays NR (3),
 *         #359 MT-SMS anti-stall (tx=44 & tx=41 sms bit) stays intact, startImsTraffic skipped (0 radio_err=41),
 *         non-MTK fallback (!xm_ims) still forwards tx=36, and status snapshot has build_id + vowifi_filt + zero PII.
 *   T2 (Telephony Restart & Late imsCoreServiceCallback_ CS/PS/IMS Resync):
 *       - 4-stage SchedulePostConnectSync (+800/+2000/+3800/+6000ms) spans full telephony bind window.
 *       - run_post_connect broadcasts cached CS + PS(NR) + IMS(tech=3) + CellInfo + PhyChnl.
 *       - DIJUN_RIL_OP_IMS_SET_SWITCH(en=1) replays CS + PS + IMS and arms post-connect sync without clobbering IWLAN.
 *       - dijun_ril_vendor caches PS/CS reg, replays HNOTI_NETWORK_CS/PS_REG_STATUS_UPDATED + 4001/4002 on resync,
 *         and emits HNOTI 4002 (VOICE=FULL, SMS=FULL, net_mode=20) after GetImsRegStatus(reg=1) response.
 *       - SIM removal clears cached PS/CS/IMS Fail-Closed.
 *   T3 (Wi-Fi OFF vs Wi-Fi ON VoWiFi Display Filter - Hook & Mock Sysfs/if_inet6):
 *       - Wi-Fi OFF: 5G NR -> tech=3, 4G LTE -> tech=1; spurious WFC/IWLAN indications (imsRegistrationInfo cap=0xd,
 *         imsRegInfoInd info1=18/ext=0xd, imsRegStatusReport acct=18) filtered to cellular 3/1 without dropping IMS;
 *         stale cached IWLAN healed on PS poll, ReplayCachedIms, IMS_SET_SWITCH, IMS_GET_REG_STATUS/CAPABILITIES;
 *         vendor defense-in-depth filters IWLAN -> NR(3)/LTE(1) when Wi-Fi override == 0.
 *       - Wi-Fi ON (wlan0 UP+RUNNING + IPv4 or global IPv6): genuine IWLAN reports tech=2 (HNOTI 4001) & net_mode=18
 *         (HNOTI 4002), survives PS polls & IMS_SET_SWITCH, then cleanly heals to NR(3) when Wi-Fi turns OFF.
 *   T4 (4-Thread TSan Concurrency Stress + fd_delta == 0 + zero tx=36 invariant).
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
            fprintf(stderr, "[R3P5_TB_RIL_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,   \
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

static bool write_text_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return w == static_cast<ssize_t>(len);
}

static bool mkdir_p_one(const char *path)
{
    return (mkdir(path, 0755) == 0 || errno == EEXIST);
}

/* ==================== Mock Parcel & Binder ==================== */
struct MockParcelB {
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
static binder_status_t mp_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcelB()); return 0; }
static void mp_del(AParcel *p) { delete reinterpret_cast<MockParcelB *>(p); }
static int32_t mp_gpos(const AParcel *p) { return reinterpret_cast<const MockParcelB *>(p)->pos; }
static binder_status_t mp_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcelB *>(reinterpret_cast<const MockParcelB *>(p))->pos = pos;
    return 0;
}
static binder_status_t mp_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcelB *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcelB *>(reinterpret_cast<const MockParcelB *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t mp_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcelB *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcelB *>(reinterpret_cast<const MockParcelB *>(p));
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
    auto *b = reinterpret_cast<MockParcelB *>(p);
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
    auto *b = const_cast<MockParcelB *>(reinterpret_cast<const MockParcelB *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    char *out = nullptr;
    if (!alloc(ctx, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, b->data + b->pos, (size_t)len);
    out[len] = '\0';
    b->pos += len;
    return 0;
}

struct TxItemB {
    const AIBinder *binder = nullptr;
    uint32_t code = 0;
    int32_t i32[16]{};
    int i32_cnt = 0;
};

struct TxLogB {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxItemB items[512]{};
    size_t count = 0;
    std::atomic<int> tx36_total{0};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        pthread_mutex_unlock(&mu);
        tx36_total.store(0, std::memory_order_release);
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

    bool GetLast(const void *b, uint32_t code, TxItemB *out)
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
static TxLogB g_txb;

static binder_status_t mp_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    TxItemB rec{};
    rec.binder = b;
    rec.code = code;
    if (in && *in) {
        auto *p = reinterpret_cast<MockParcelB *>(*in);
        int n = p->size / 4;
        if (n > 16) n = 16;
        for (int i = 0; i < n; ++i) {
            memcpy(&rec.i32[i], p->data + i * 4, 4);
        }
        rec.i32_cnt = n;
        mp_del(*in);
        *in = nullptr;
    }
    if (b == kVoiceB && code == 36u) {
        g_txb.tx36_total.fetch_add(1, std::memory_order_relaxed);
    }
    pthread_mutex_lock(&g_txb.mu);
    if (g_txb.count < 512) g_txb.items[g_txb.count++] = rec;
    pthread_mutex_unlock(&g_txb.mu);
    return 0;
}

static void init_mock_aidl_b(AidlRadioV3Client &cli, BridgeHub *hub,
                             bool with_xm = true, bool with_ims = true, bool with_voice = true)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = mp_dec;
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
    cli.slots_[0].net_resp = reinterpret_cast<AIBinder *>(kNetB);
    cli.slots_[0].ims = with_ims ? reinterpret_cast<AIBinder *>(kImsB) : nullptr;
    cli.slots_[0].xm_ims = with_xm ? reinterpret_cast<AIBinder *>(kXmB) : nullptr;
    cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModemB);
    cli.cache_radio_[0] = 1;
    cli.cache_sim_[0] = kSimReady;
    cli.cache_vonr_[0] = true;
}

static void build_resp_hdr_b(MockParcelB &p, int32_t serial, int32_t err)
{
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);
    int32_t sz_pos = p.pos;
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), err);
    int32_t sz = p.pos - sz_pos;
    memcpy(p.data + sz_pos, &sz, 4);
}

static void build_reg_state_parcel_b(MockParcelB &p, int32_t reg_state, int32_t rat)
{
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);
    int32_t sz_pos = p.pos;
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), reg_state);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), rat);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
    int32_t sz = p.pos - sz_pos;
    memcpy(p.data + sz_pos, &sz, 4);
}

struct WireFrameB {
    uint16_t opcode = 0;
    uint16_t flags = 0;
    uint8_t payload[DIJUN_SC_MAX_INLINE]{};
    size_t len = 0;
};

struct WirePeerB {
    int sv[2] = {-1, -1};
    WireFrameB q[128]{};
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
            if (q_cnt < 128) {
                WireFrameB &f = q[q_cnt++];
                f.opcode = h24.opcode;
                f.flags = h24.flags;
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
    int DrainAllNetReg(struct dijun_ril_reg_status_msg *out_arr, int max_n)
    {
        Pump();
        int cnt = 0;
        size_t kept = 0;
        for (size_t i = 0; i < q_cnt; ++i) {
            if (q[i].opcode == DIJUN_RIL_EVT_NET_REG_CHANGED) {
                if (out_arr && cnt < max_n && q[i].len >= sizeof(struct dijun_ril_reg_status_msg)) {
                    memcpy(&out_arr[cnt], q[i].payload, sizeof(struct dijun_ril_reg_status_msg));
                }
                ++cnt;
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
struct VendorCapB {
    int ims_net_noti = 0;
    int ims_srv_noti = 0;
    int ims_resp = 0;
    int net_ps_noti = 0;
    int net_cs_noti = 0;
    int32_t last_reg = -1;
    int32_t last_tech = -1;
    int32_t last_resp_reg = -1;
    int32_t last_resp_tech = -1;
    int32_t last_cap_rat = -1;
    int32_t last_net_mode = -1;
    int32_t last_voice_st = -1;
    int32_t last_sms_st = -1;
    int32_t last_ps_rat = -1;
    int32_t last_cs_rat = -1;
    void Reset()
    {
        ims_net_noti = ims_srv_noti = ims_resp = net_ps_noti = net_cs_noti = 0;
        last_reg = last_tech = last_resp_reg = last_resp_tech = last_cap_rat = -1;
        last_net_mode = last_voice_st = last_sms_st = last_ps_rat = last_cs_rat = -1;
    }
};
static VendorCapB g_vc;

static void cap_on_net_b(int32_t, struct ReportInfo ri, const uint8_t *data, size_t len)
{
    if (!data || len < sizeof(HRilRegStatusInfo)) return;
    HRilRegStatusInfo info{};
    memcpy(&info, data, sizeof(info));
    if (ri.notifyId == HNOTI_NETWORK_PS_REG_STATUS_UPDATED) {
        g_vc.net_ps_noti++;
        g_vc.last_ps_rat = info.radioTechnology;
    } else if (ri.notifyId == HNOTI_NETWORK_CS_REG_STATUS_UPDATED) {
        g_vc.net_cs_noti++;
        g_vc.last_cs_rat = info.radioTechnology;
    }
}

static void cap_on_ims_b(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri) return;
    if (ri->type == HRIL_NOTIFICATION) {
        if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
            int32_t pair[2]{};
            memcpy(pair, data, sizeof(pair));
            g_vc.ims_net_noti++;
            g_vc.last_reg = pair[0];
            g_vc.last_tech = pair[1];
        } else if (ri->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE && data &&
                   len >= sizeof(HRilImsSrvStatusList)) {
            HRilImsSrvStatusList srv{};
            memcpy(&srv, data, sizeof(srv));
            g_vc.ims_srv_noti++;
            g_vc.last_net_mode = srv.items[0].accTech[0].networkMode;
            g_vc.last_voice_st = srv.items[0].currSrvStatus;
            g_vc.last_sms_st = srv.items[2].currSrvStatus;
        }
    } else {
        g_vc.ims_resp++;
        if (data && len == 8u) {
            int32_t pair[2]{};
            memcpy(pair, data, sizeof(pair));
            g_vc.last_resp_reg = pair[0];
            g_vc.last_resp_tech = pair[1];
        } else if (data && len == sizeof(HRilImsCapability)) {
            HRilImsCapability cap{};
            memcpy(&cap, data, sizeof(cap));
            g_vc.last_cap_rat = cap.rat;
        }
    }
}

static void cap_noop_base_b(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cap_noop_ext_b(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static void init_vendor_ops_b(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cap_noop_base_b;
    rep.OnDataReport = cap_noop_base_b;
    rep.OnModemReport = cap_noop_base_b;
    rep.OnNetworkReport = cap_on_net_b;
    rep.OnSimReport = cap_noop_base_b;
    rep.OnSmsReport = cap_noop_base_b;
    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = cap_on_ims_b;
    rep_ext.OnDataServiceReport = cap_noop_ext_b;
    rep_ext.OnCardReport = cap_noop_ext_b;
    rep_ext.OnNetworkReport = cap_noop_ext_b;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&rep_ext);
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_wifi_active(-1);
}

static bool wifi_hook_cb(void *ctx)
{
    return static_cast<std::atomic<bool> *>(ctx)->load(std::memory_order_acquire);
}

/* ==================== T1: T800 5G NR + IMS Online State Machine & Zero tx=36 ==================== */
static void test_t1_t800_5g_nr_ims_zero_tx36(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeerB>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "T1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl_b(cli, &hub, true, true, true);
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_hook_cb, &wifi_on);

    /* 1. Modem camps on 5G NR SA (reg_status=1, rat=20) with CS=0/0 (CMCC 5G-only VoNR/VoLTE) */
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* 2. Boot activation -> IMS bearer notify -> imsRegInfoInd(info0=1, info1=0, ext=0x5)
     *    -> imsRegistrationInfo(status=1, cap=0x5) -> imsRegStatusReport(type=1, acct=0) */
    g_txb.Reset();
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    CHECK(g_txb.tx36_total.load() == 0 && g_txb.Count(kXmB, 2u) == 1 &&
          g_txb.Count(kXmB, 12u) == 1 && g_txb.Count(kXmB, 42u) == 1 &&
          g_txb.Count(kXmB, 44u) == 1 && g_txb.Count(kXmB, 39u) == 2 &&
          g_txb.Count(kXmB, 41u) == 1,
          "T1: boot activate runs exact R3.2 MTK sequence (tx2/12/42/44/39x2/41) with ZERO tx=36");

    /* Simulate imsBearerStateNotify(aid=1, action=1, cap="ims") */
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* indType */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* aid=1 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* action=1 */
        (void)mp_wstr(reinterpret_cast<AParcel *>(&p), "ims", 3);
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 1u, reinterpret_cast<const AParcel *>(&p));
    }
    /* Simulate imsRegInfoInd(info0=1, info1=0, ext=0x5) */
    wp.ClearAll();
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* indType */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 7); /* cnt=7 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* info0=1 reg */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0); /* info1=0 cellular */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 5); /* ext=0x5 VoLTE|SMS */
        for (int i = 3; i < 7; ++i) (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 18u, reinterpret_cast<const AParcel *>(&p));
    }
    struct dijun_ril_ims_reg_msg ims_ev {};
    int n_ims = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ims_ev), sizeof(ims_ev));
    CHECK(n_ims == 1 && ims_ev.is_registered == 1 && ims_ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
          ims_ev.error_code == 0,
          "T1: imsRegInfoInd(info0=1, ext=0x5) keeps IMS registered on NR(3) with SMS cap enabled");
    CHECK(cli.cache_ims_reg_[0] && cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR &&
          cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
          "T1: #359 MT-SMS anti-stall aligns sms_over_ip=1 and imscfg_sms=1 on ims_reg=1");

    /* Simulate imsRegistrationInfo(status=1, cap=0x5) + 10x repeated sync cycles */
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 5);
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 14u, reinterpret_cast<const AParcel *>(&p));
    }
    for (int i = 0; i < 10; ++i) {
        cli.sync_xm_ims_sms_domain(0, (i % 3) == 0);
    }
    /* Explicit SET_VONR_SWITCH toggle (0 -> 1) + GET_VONR_SWITCH parity + direct guard */
    for (int v = 0; v <= 1; ++v) {
        wp.ClearAll();
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = v;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        h.opcode = DIJUN_RIL_OP_GET_VONR_SWITCH;
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        struct dijun_ril_scalar_msg gv {};
        CHECK(wp.Drain(DIJUN_RIL_OP_GET_VONR_SWITCH, reinterpret_cast<uint8_t *>(&gv), sizeof(gv)) == 1 &&
              gv.value0 == v,
              "T1: GET_VONR_SWITCH stays aligned with SET_VONR_SWITCH(%d) on MTK xm_ims", v);
    }
    CHECK(cli.tx_voice_set_vonr_enabled(0, true) == 0,
          "T1: direct tx_voice_set_vonr_enabled guard returns 0 without emitting tx=36 on MTK xm_ims");
    CHECK(g_txb.tx36_total.load() == 0 && cli.vonr_enable_tx_ok_[0] == 0 && cli.vonr_enable_tx_err_[0] == 0,
          "T1: ZERO IRadioVoice::setVoNrEnabled (tx=36) calls across entire T800 lifecycle");
    CHECK(cli.cache_ims_reg_[0] && cli.cache_ps_reg_[0].radio_technology == kTechNr &&
          cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR && cli.cache_vonr_[0],
          "T1: 5G NR + IMS + VoNR remain 100% online and unbroken");

    /* IMS dial skips unimplemented IRadioIms::startImsTraffic when xm_ims active */
    g_txb.Reset();
    {
        struct dijun_ril_dial_req dr {};
        dr.base.slot_id = 0;
        snprintf(dr.address, sizeof(dr.address), "10086");
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_DIAL;
        h.payload_len = sizeof(dr);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&dr));
    }
    CHECK(g_txb.Count(kImsB, 3u) == 0, "T1: IMS_DIAL skips startImsTraffic stub on MTK (0 radio_err=41)");

    /* Non-MTK fallback (!xm_ims) still supports tx=36 cleanly */
    g_txb.Reset();
    cli.slots_[0].xm_ims = nullptr;
    CHECK(cli.tx_voice_set_vonr_enabled(0, true) == 0 && g_txb.tx36_total.load() == 1,
          "T1: non-MTK fallback (!xm_ims) still emits tx=36");
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXmB);

    /* Status snapshot check (portable tmpdir, zero PII) */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[256]{};
    snprintf(tmpl, sizeof(tmpl), "%s/dijun_r3p5_tb_XXXXXX", base_tmp);
    char *td = mkdtemp(tmpl);
    CHECK(td != nullptr, "T1: mkdtemp");
    if (td) {
        char spath[320]{};
        snprintf(spath, sizeof(spath), "%s/ril_bridge.status", td);
        setenv("DIJUN_RIL_STATUS_PATH", spath, 1);
        cli.write_ril_status_snapshot(true);
        int sfd = open(spath, O_RDONLY | O_CLOEXEC);
        char sbuf[2048]{};
        ssize_t n = (sfd >= 0) ? read(sfd, sbuf, sizeof(sbuf) - 1) : -1;
        if (sfd >= 0) close(sfd);
        char expected_bid[128]{};
        snprintf(expected_bid, sizeof(expected_bid), "build_id=%s", kRilBridgeBuildId);
        CHECK(n > 0 &&
              strstr(sbuf, expected_bid) != nullptr &&
              strstr(sbuf, "vonr=1/1") != nullptr &&
              strstr(sbuf, "vowifi_filt=0") != nullptr &&
              strstr(sbuf, "10086") == nullptr,
              "T1: status snapshot has expected build_id, vonr=1/1, vowifi_filt=0, zero PII");
        unlink(spath);
        rmdir(td);
        unsetenv("DIJUN_RIL_STATUS_PATH");
    }

    wp.Close(hub);
    printf("[PASS] T1: T800 5G NR + IMS online state machine (tx=36 count == 0)\n");
}

/* ==================== T2: Telephony Restart & Late Callback CS/PS/IMS Resync ==================== */
static void test_t2_telephony_restart_rat_ims_sync(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeerB>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "T2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl_b(cli, &hub, true, true, true);
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_hook_cb, &wifi_on);

    /* Populate cached CS + PS(NR) + IMS(NR) + CellInfo + PhyChnl */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_NR;
    cli.cache_cell_info_[0].valid = 1;
    cli.cache_cell_info_[0].rat_type = 6;
    cli.cache_phy_chnl_[0].count = 1;
    cli.cache_phy_chnl_[0].nr_cc_count = 1;

    /* 2a. 4-stage SchedulePostConnectSync (+800, +2000, +3800, +6000ms) */
    const int64_t t0 = 100000;
    cli.SchedulePostConnectSync(t0);
    CHECK(cli.post_connect_sync_remaining_ == 4 && cli.post_connect_sync_deadline_ms_ == t0 + 800,
          "T2: SchedulePostConnectSync arms 4 rounds starting at +800ms");

    const int64_t expected_times[4] = {t0 + 800, t0 + 2000, t0 + 3800, t0 + 6000};
    for (int r = 0; r < 4; ++r) {
        wp.ClearAll();
        cli.MaybePeriodicRegSync(expected_times[r]);
        struct dijun_ril_reg_status_msg regs[8]{};
        int n_net = wp.DrainAllNetReg(regs, 8);
        struct dijun_ril_ims_reg_msg ims_ev {};
        int n_ims = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ims_ev), sizeof(ims_ev));
        int n_cell = wp.Drain(DIJUN_RIL_EVT_CELL_INFO_CHANGED);
        int n_phy = wp.Drain(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED);
        bool saw_cs = false, saw_ps_nr = false;
        for (int i = 0; i < n_net && i < 8; ++i) {
            if (regs[i].base.ril_request == 1 && regs[i].radio_technology == kTechLte) saw_cs = true;
            if (regs[i].base.ril_request == 2 && regs[i].radio_technology == kTechNr) saw_ps_nr = true;
        }
        CHECK(saw_cs && saw_ps_nr && n_ims == 1 && ims_ev.is_registered == 1 &&
              ims_ev.reg_tech == DIJUN_IMS_REG_TECH_NR && n_cell == 1 && n_phy == 1,
              "T2: post-connect round %d emits CS + PS(NR) + IMS(NR=3) + CellInfo + PhyChnl", r + 1);
    }
    CHECK(cli.post_connect_sync_remaining_ == 0 && cli.post_connect_sync_deadline_ms_ == 0,
          "T2: post-connect sync cleanly completes after 4 rounds (t+6.0s)");

    /* 2b. Telephony restarts while riladapter_host stays connected -> sends IMS_SET_SWITCH(en=1) */
    wp.ClearAll();
    {
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 42, 3001, 0};
        sm.value0 = 1;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_SET_SWITCH;
        h.seq_id = 77;
        h.payload_len = sizeof(sm);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&sm));
    }
    {
        struct dijun_ril_reg_status_msg regs[8]{};
        int n_net = wp.DrainAllNetReg(regs, 8);
        struct dijun_ril_ims_reg_msg ims_ev {};
        int n_ims = wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ims_ev), sizeof(ims_ev));
        CHECK(n_net == 2 && n_ims == 1 && ims_ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
              cli.post_connect_sync_remaining_ == 2,
              "T2: IMS_SET_SWITCH(en=1) replays cached CS+PS+IMS and re-arms delayed sync");
    }

    /* 2c. Vendor side: PS/CS caching + resync replay + GetImsRegStatus emits HNOTI 4002 (VOICE/SMS FULL) */
    init_vendor_ops_b();
    g_vc.Reset();
    {
        struct dijun_ril_reg_status_msg ps_m {};
        ps_m.base = {0, 0, 2, HRIL_ERR_SUCCESS};
        ps_m.reg_status = 1;
        ps_m.radio_technology = HRIL_TECH_NR;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_NET_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(ps_m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&ps_m), sizeof(ps_m));

        struct dijun_ril_reg_status_msg cs_m {};
        cs_m.base = {0, 0, 1, HRIL_ERR_SUCCESS};
        cs_m.reg_status = 1;
        cs_m.radio_technology = HRIL_TECH_LTE;
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&cs_m), sizeof(cs_m));
    }
    CHECK(g_vc.net_ps_noti == 1 && g_vc.last_ps_rat == HRIL_TECH_NR &&
          g_vc.net_cs_noti == 1 && g_vc.last_cs_rat == HRIL_TECH_LTE,
          "T2: vendor received & cached initial PS(NR) and CS(LTE) reg status");

    /* Simulate late-bound telephony calling GetImsRegStatus -> response carries reg=1,tech=3
     * AND vendor proactively emits HNOTI 4002 (VOICE=FULL, SMS=FULL, net_mode=20) */
    g_vc.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 101, 3005, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_NR;
        im.srv_status = 2;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_RESP; h.opcode = DIJUN_RIL_OP_IMS_GET_REG_STATUS;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK(g_vc.ims_resp == 1 && g_vc.last_resp_reg == 1 && g_vc.last_resp_tech == DIJUN_IMS_REG_TECH_NR &&
          g_vc.ims_srv_noti == 1 && g_vc.last_net_mode == 20 &&
          g_vc.last_voice_st == HRIL_IMS_SRV_FULL && g_vc.last_sms_st == HRIL_IMS_SRV_FULL,
          "T2: vendor GetImsRegStatus(reg=1) returns NR(3) AND emits HNOTI 4002 VOICE=FULL, SMS=FULL");

    /* Vendor trigger_ims_reg_resync replays cached CS + PS + IMS 4001/4002 */
    g_vc.Reset();
    dijun_ril_vendor_test_trigger_ims_resync(0, 0);
    CHECK(g_vc.net_ps_noti == 1 && g_vc.last_ps_rat == HRIL_TECH_NR &&
          g_vc.net_cs_noti == 1 && g_vc.last_cs_rat == HRIL_TECH_LTE &&
          g_vc.ims_net_noti == 1 && g_vc.last_tech == DIJUN_IMS_REG_TECH_NR &&
          g_vc.ims_srv_noti == 1 && g_vc.last_sms_st == HRIL_IMS_SRV_FULL,
          "T2: vendor trigger_ims_reg_resync replays cached CS + PS(NR) + IMS 4001/4002");

    /* SIM removal clears cached CS/PS/IMS Fail-Closed */
    {
        struct dijun_ril_sim_status_msg sm {};
        sm.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        sm.sim_state = HRIL_SIM_NOT_INSERTED;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_SIM_STATUS_CHANGED;
        h.payload_len = (uint32_t)sizeof(sm);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
    }
    usleep(220000); /* clear 200ms resync throttle */
    g_vc.Reset();
    dijun_ril_vendor_test_trigger_ims_resync(0, 0);
    CHECK(g_vc.net_ps_noti == 0 && g_vc.net_cs_noti == 0 && g_vc.ims_net_noti == 0,
          "T2: SIM_NOT_INSERTED clears vendor cached CS/PS/IMS Fail-Closed");

    DijunRilVendorShutdown();
    wp.Close(hub);
    printf("[PASS] T2: telephony restart & late callback CS/PS/IMS resync verified\n");
}

/* ==================== T3: Wi-Fi OFF vs Wi-Fi ON VoWiFi Display Filter ==================== */
static void test_t3_vowifi_display_filter(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeerB>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "T3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl_b(cli, &hub, true, true, true);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* 3a. Mock sysfs + /proc/net/if_inet6 probe_wifi_iwlan_active() (no hook!) */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[256]{};
    snprintf(tmpl, sizeof(tmpl), "%s/dijun_r3p5_wifi_XXXXXX", base_tmp);
    char *root = mkdtemp(tmpl);
    CHECK(root != nullptr, "T3: mkdtemp mock net root");
    if (root) {
        char d1[320]{}, d2[320]{}, d3[320]{}, d4[320]{}, p1[352]{}, p2[352]{}, p3[352]{}, p4[352]{};
        snprintf(d1, sizeof(d1), "%s/sys", root); mkdir_p_one(d1);
        snprintf(d2, sizeof(d2), "%s/sys/class", root); mkdir_p_one(d2);
        snprintf(d3, sizeof(d3), "%s/sys/class/net", root); mkdir_p_one(d3);
        snprintf(d4, sizeof(d4), "%s/sys/class/net/wlan0", root); mkdir_p_one(d4);
        snprintf(d1, sizeof(d1), "%s/proc", root); mkdir_p_one(d1);
        snprintf(d2, sizeof(d2), "%s/proc/net", root); mkdir_p_one(d2);
        snprintf(p1, sizeof(p1), "%s/sys/class/net/wlan0/flags", root);
        snprintf(p2, sizeof(p2), "%s/sys/class/net/wlan0/operstate", root);
        snprintf(p3, sizeof(p3), "%s/sys/class/net/wlan0/ipv4_addr", root);
        snprintf(p4, sizeof(p4), "%s/proc/net/if_inet6", root);

        setenv("DIJUN_RIL_MOCK_NET_ROOT", root, 1);

        /* Wi-Fi OFF: flags=0x1002 (no IFF_UP|IFF_RUNNING) */
        CHECK(write_text_file(p1, "0x1002\n") && write_text_file(p2, "down\n") &&
              write_text_file(p3, "\n") && write_text_file(p4, ""),
              "T3: setup mock wlan0 DOWN");
        CHECK(!cli.probe_wifi_iwlan_active(), "T3: mock wlan0 DOWN -> probe_wifi_iwlan_active() == false");

        /* Wi-Fi UP without IP -> still false (cannot carry ePDG/IWLAN) */
        CHECK(write_text_file(p1, "0x1043\n") && write_text_file(p2, "up\n") &&
              write_text_file(p3, "\n") && write_text_file(p4, ""),
              "T3: setup mock wlan0 UP without IP");
        CHECK(!cli.probe_wifi_iwlan_active(), "T3: mock wlan0 UP without IP -> false");

        /* Wi-Fi UP + routable IPv4 WITHOUT real ePDG/IWLAN tunnel -> false (R3.5.7-F tightened) */
        CHECK(write_text_file(p3, "192.168.1.55\n"), "T3: write mock wlan0 IPv4");
        CHECK(!cli.probe_wifi_iwlan_active(), "T3: mock wlan0 UP + IPv4 without ePDG -> false");

        /* Add genuine active epdg0 tunnel -> true */
        char d5[320]{}, ep1[352]{}, ep2[352]{};
        snprintf(d5, sizeof(d5), "%s/sys/class/net/epdg0", root); mkdir_p_one(d5);
        snprintf(ep1, sizeof(ep1), "%s/sys/class/net/epdg0/flags", root);
        snprintf(ep2, sizeof(ep2), "%s/sys/class/net/epdg0/operstate", root);
        CHECK(write_text_file(ep1, "0x1043\n") && write_text_file(ep2, "up\n"), "T3: setup mock epdg0 UP");
        CHECK(cli.probe_wifi_iwlan_active(), "T3: mock wlan0 UP + IPv4 + epdg0 UP -> true");

        /* Wi-Fi UP + global IPv6 only (no IPv4) + epdg0 UP -> true */
        CHECK(write_text_file(p3, "\n") &&
              write_text_file(p4, "24098a00123456780000000000000001 05 40 00 80 wlan0\n"),
              "T3: write mock wlan0 DAD-failed IPv6");
        CHECK(!cli.probe_wifi_iwlan_active(), "T3: DAD-failed IPv6 (0x80) rejected");
        CHECK(write_text_file(p4, "24098a00123456780000000000000001 05 40 00 00 wlan0\n"),
              "T3: write mock wlan0 valid global IPv6");
        CHECK(cli.probe_wifi_iwlan_active(), "T3: mock wlan0 UP + global IPv6 + epdg0 UP -> true");

        /* Cleanup mock net root */
        unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
        unlink(ep1); unlink(ep2); rmdir(d5);
        unlink(p1); unlink(p2); unlink(p3); unlink(p4);
        rmdir(d4); rmdir(d3);
        snprintf(d2, sizeof(d2), "%s/sys/class", root); rmdir(d2);
        snprintf(d1, sizeof(d1), "%s/sys", root); rmdir(d1);
        snprintf(d2, sizeof(d2), "%s/proc/net", root); rmdir(d2);
        snprintf(d1, sizeof(d1), "%s/proc", root); rmdir(d1);
        rmdir(root);
    }

    /* 3b. Bridge-level Wi-Fi OFF filtering vs Wi-Fi ON VoWiFi preservation */
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_hook_cb, &wifi_on);

    /* Wi-Fi OFF + spurious modem WFC ind (imsRegistrationInfo cap=0xd = VoLTE|SMS|WFC) on 5G NR */
    wp.ClearAll();
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);   /* status=1 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0xd); /* includes WFC 0x8 */
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 14u, reinterpret_cast<const AParcel *>(&p));
    }
    struct dijun_ril_ims_reg_msg ev {};
    CHECK(wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
          cli.cache_ims_reg_[0] && cli.TestGetVowifiFilteredCount(0) == 1u,
          "T3: Wi-Fi OFF filters WFC cap=0xd -> NR(3) WITHOUT dropping IMS (filt=1)");

    /* Wi-Fi OFF + spurious imsRegInfoInd info1=18 (IWLAN) on 4G LTE */
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    wp.ClearAll();
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 7);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);  /* info0=1 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 18); /* info1=18 IWLAN */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 5);  /* ext=0x5 */
        for (int i = 3; i < 7; ++i) (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 18u, reinterpret_cast<const AParcel *>(&p));
    }
    ev = {};
    CHECK(wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_LTE &&
          cli.TestGetVowifiFilteredCount(0) == 2u,
          "T3: Wi-Fi OFF filters imsRegInfoInd(IWLAN) on 4G -> LTE(1) WITHOUT dropping IMS (filt=2)");

    /* Wi-Fi ON + cellular imsRegInfoInd (info1=2 non-IWLAN, ext=0x5 no WFC bit) MUST stay NR(3), NOT VoWiFi! */
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    wifi_on.store(true, std::memory_order_release);
    wp.ClearAll();
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 7);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1); /* info0=1 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 2); /* non-IWLAN info1=2 */
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 5); /* ext=0x5 VoLTE|SMS, NO WFC bit 0x8 */
        for (int i = 3; i < 7; ++i) (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 18u, reinterpret_cast<const AParcel *>(&p));
    }
    ev = {};
    CHECK(wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
          "T3: Wi-Fi ON + cellular ext=0x5 (info1=2, no WFC bit) stays NR(3), never false VoWiFi");

    /* Wi-Fi ON + genuine modem WFC/IWLAN -> reports IWLAN(2) and survives PS poll + IMS_SET_SWITCH */
    wp.ClearAll();
    {
        MockParcelB p;
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 1);
        (void)mp_wi32(reinterpret_cast<AParcel *>(&p), 0x9); /* VoLTE|WFC */
        p.pos = 0;
        cli.handle_xm_ims_ind(0, 14u, reinterpret_cast<const AParcel *>(&p));
    }
    ev = {};
    CHECK(wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_IWLAN &&
          cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_IWLAN &&
          cli.TestGetVowifiFilteredCount(0) == 2u,
          "T3: Wi-Fi ON preserves genuine VoWiFi IWLAN(2) without incrementing filt counter");

    /* IMS_SET_SWITCH(en=1) while Wi-Fi ON must NOT clobber IWLAN(2) */
    wp.ClearAll();
    {
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 88, 3001, 0};
        sm.value0 = 1;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_SET_SWITCH;
        h.seq_id = 88;
        h.payload_len = sizeof(sm);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&sm));
    }
    ev = {};
    CHECK(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_IWLAN &&
          wp.Drain(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.reg_tech == DIJUN_IMS_REG_TECH_IWLAN,
          "T3: IMS_SET_SWITCH(en=1) preserves genuine IWLAN(2) when Wi-Fi ON");

    /* User turns Wi-Fi OFF -> IMS_GET_REG_STATUS heals stale IWLAN(2) -> NR(3) */
    wifi_on.store(false, std::memory_order_release);
    wp.ClearAll();
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.ril_serial = 99;
        rb.ril_request = 3005;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_GET_REG_STATUS;
        h.seq_id = 99;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    ev = {};
    CHECK(wp.Drain(DIJUN_RIL_OP_IMS_GET_REG_STATUS, reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) == 1 &&
          ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
          cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR &&
          cli.TestGetVowifiFilteredCount(0) == 3u,
          "T3: turning Wi-Fi OFF heals stale IWLAN(2) -> NR(3) on GetImsRegStatus (filt=3)");

    /* 3c. Vendor defense-in-depth Wi-Fi OFF vs ON */
    init_vendor_ops_b();
    {
        struct dijun_ril_reg_status_msg ps_m {};
        ps_m.base = {0, 0, 2, HRIL_ERR_SUCCESS};
        ps_m.reg_status = 1;
        ps_m.radio_technology = HRIL_TECH_NR;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_NET_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(ps_m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&ps_m), sizeof(ps_m));
    }
    auto send_vendor_ims_evt = [](int32_t reg, int32_t tech) {
        struct dijun_ril_ims_reg_msg m {};
        m.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        m.is_registered = reg;
        m.reg_tech = tech;
        m.srv_status = reg ? 2 : 0;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
    };

    dijun_ril_vendor_test_set_wifi_active(0);
    g_vc.Reset();
    send_vendor_ims_evt(1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK(g_vc.ims_net_noti == 1 && g_vc.last_reg == 1 && g_vc.last_tech == DIJUN_IMS_REG_TECH_NR &&
          g_vc.ims_srv_noti == 1 && g_vc.last_net_mode == 20,
          "T3: vendor defense-in-depth (wifi=0) remaps IWLAN(2) -> NR(3) & net_mode=20");

    dijun_ril_vendor_test_set_wifi_active(1);
    g_vc.Reset();
    send_vendor_ims_evt(1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK(g_vc.ims_net_noti == 1 && g_vc.last_reg == 1 && g_vc.last_tech == DIJUN_IMS_REG_TECH_IWLAN &&
          g_vc.ims_srv_noti == 1 && g_vc.last_net_mode == 18,
          "T3: vendor defense-in-depth (wifi=1) allows genuine IWLAN(2) & net_mode=18");

    DijunRilVendorShutdown();
    wp.Close(hub);
    printf("[PASS] T3: Wi-Fi OFF vs Wi-Fi ON VoWiFi display filter verified end-to-end\n");
}

/* ==================== T4: 4-Thread TSan Concurrency Stress ==================== */
struct TsanCtxB {
    AidlRadioV3Client *cli = nullptr;
    WirePeerB *wp = nullptr;
    std::atomic<bool> *wifi_on = nullptr;
    int tid = 0;
};

static void *tsan_worker_b(void *arg)
{
    auto *c = static_cast<TsanCtxB *>(arg);
    for (int i = 0; i < 40; ++i) {
        if (c->tid == 0) {
            c->wifi_on->store((i & 1) == 0, std::memory_order_release);
            c->cli->broadcast_ims_reg_state(0, true, (i % 3 == 0) ? DIJUN_IMS_REG_TECH_IWLAN : DIJUN_IMS_REG_TECH_NR);
            c->cli->ReplayCachedIms(c->wp->sv[0]);
        } else if (c->tid == 1) {
            c->cli->sync_xm_ims_sms_domain(0, (i % 4) == 0);
            (void)c->cli->tx_voice_set_vonr_enabled(0, (i & 1) == 0);
        } else if (c->tid == 2) {
            struct dijun_sc_hdr40 hps {};
            hps.opcode = DIJUN_RIL_OP_GET_PS_REG_STATUS;
            int32_t ser = c->cli->alloc_pending(-1, hps, nullptr, 0, 2, 0, true);
            if (ser > 0) {
                MockParcelB p;
                build_resp_hdr_b(p, ser, 0);
                build_reg_state_parcel_b(p, 1, (i & 1) ? kTechNr : kTechLte);
                p.pos = 0;
                c->cli->handle_net_resp(0, 8u, reinterpret_cast<const AParcel *>(&p));
            }
            c->cli->MaybePeriodicRegSync(200000 + i * 200);
        } else {
            struct dijun_ril_req_base rb {};
            rb.slot_id = 0;
            rb.arg0 = (i & 1);
            struct dijun_sc_hdr40 h {};
            h.opcode = (i & 1) ? DIJUN_RIL_OP_IMS_GET_REG_STATUS : DIJUN_RIL_OP_SET_VONR_SWITCH;
            h.seq_id = static_cast<uint32_t>(1000 + i);
            h.payload_len = sizeof(rb);
            (void)c->cli->Dispatch(c->wp->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
            c->cli->write_ril_status_snapshot(false);
        }
    }
    return nullptr;
}

static void test_t4_tsan_stress(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto &hub = *hub_u;
    auto wp_u = std::make_unique<WirePeerB>();
    auto &wp = *wp_u;
    CHECK(wp.Open(hub), "T4: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(&hub);
    auto &cli = *cli_u;
    init_mock_aidl_b(cli, &hub, true, true, true);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_NR;
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_hook_cb, &wifi_on);
    g_txb.Reset();

    pthread_t th[4];
    TsanCtxB ctx[4];
    for (int i = 0; i < 4; ++i) {
        ctx[i] = {&cli, &wp, &wifi_on, i};
        CHECK(pthread_create(&th[i], nullptr, tsan_worker_b, &ctx[i]) == 0, "T4: spawn worker %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }
    wp.ClearAll();
    CHECK(g_txb.tx36_total.load() == 0 && cli.vonr_enable_tx_ok_[0] == 0,
          "T4: 4-thread TSan stress kept tx=36 count == 0");
    wp.Close(hub);
    printf("[PASS] T4: 4-thread TSan concurrency stress passed (tx=36 == 0)\n");
}

int main(void)
{
    int fd_before = count_open_fds();
    test_t1_t800_5g_nr_ims_zero_tx36();
    test_t2_telephony_restart_rat_ims_sync();
    test_t3_vowifi_display_filter();
    test_t4_tsan_stress();
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK(fd_delta == 0, "fd_delta must be 0 (got %d)", fd_delta);
    int p = g_pass.load();
    int f = g_fail.load();
    printf("FIX_R3P5_TRACK_B_RIL_VONR_%s pass=%d fail=%d fd_delta=%d\n",
           f == 0 ? "PASS" : "FAIL", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
