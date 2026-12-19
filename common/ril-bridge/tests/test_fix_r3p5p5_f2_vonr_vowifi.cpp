/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p5_f2_vonr_vowifi.cpp - Wave F2 Fix 3a Adversarial & TSan Verification Suite
 *
 * Verifies RIL VoNR-safety, passive VoWiFi heal & empty IMS call list suppression (updated for R3.5.6-B):
 *   T1 (Safe MTK T800 tx=39(isLast=0) clamp & R3.5.4 tx=41 ordering):
 *       - activate_xm_ims_slot: emits tx=39(feat=0,LTE,1,isLast=0) + tx=39(feat=6,NR,want,isLast=0)
 *         BEFORE authoritative tx=41(volte=1,...,sms,eims=1) with ZERO tx=36 and ZERO isLast=1.
 *       - sync_xm_ims_sms_domain(ims_reg=1): emits ONLY tx=44 + tx=41, ZERO tx=39/tx=36.
 *       - DIJUN_RIL_OP_SET_VONR_SWITCH(0/1): emits tx=39(feat=6,NR,val,isLast=0), ZERO tx=36/isLast=1.
 *       - tx_xm_set_ims_cfg_feature_value hard-clamps any non-zero isLast (1/-1) -> 0.
 *   T2 (Proactive Wi-Fi OFF IWLAN self-heal + Vendor sysfs wlan0 guard, ZERO Modem writes):
 *       - Bridge MaybePeriodicRegSync proactively heals cached IWLAN(2) -> NR(3)/LTE(1) as soon
 *         as Wi-Fi turns OFF (without waiting for baseband URC or 30s PS poll), while preserving
 *         genuine VoWiFi IWLAN(2) when Wi-Fi is ON.
 *       - Vendor vendor_sanitize_ims_tech() reads DIJUN_RIL_MOCK_NET_ROOT/sys/class/net/wlan0/{flags,operstate}:
 *         UP+RUNNING+"up" -> preserves IWLAN(2); DOWN / missing -> falls back to NR(3)/LTE(1).
 *   T3 (Idle-to-idle empty IMS call list suppression):
 *       - Active(1) -> Idle(0) hangup STILL delivers HNOTI_IMS_CALL_STATE_CHANGED (4005).
 *       - Repeated Idle(0) -> Idle(0) events are suppressed (prevents "[slot0] ims_control is null" spam).
 *       - Direct GetImsCallList request response (is_evt==0) is ALWAYS delivered even when empty.
 *   T4 (4-thread TSan concurrency stress + global fd_delta == 0).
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
void dijun_ril_vendor_test_nr_ca_reset(void);
void dijun_ril_vendor_test_inject_pending_op(const ReqDataInfo *req, uint16_t wire_opcode,
                                             uint32_t seq_id, int64_t created_ms);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_3A(cond, fmt, ...)                                                        \
    do {                                                                                \
        if (cond) {                                                                     \
            g_pass.fetch_add(1, std::memory_order_relaxed);                             \
        } else {                                                                        \
            fprintf(stderr, "[F2_3A_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,        \
                    ##__VA_ARGS__);                                                     \
            g_fail.fetch_add(1, std::memory_order_relaxed);                             \
        }                                                                               \
    } while (0)

static int count_open_fds_3a(void)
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

static void mkdir_p_3a(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static bool write_text_3a(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return w == static_cast<ssize_t>(len);
}

/* ==================== Mock Parcel & Binder ==================== */
struct MockParcel3A {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_3a_voice = 1, g_3a_data = 2, g_3a_net = 3, g_3a_ims = 4, g_3a_xm = 5, g_3a_modem = 6;
static void *const kVoice3A = &g_3a_voice;
static void *const kData3A  = &g_3a_data;
static void *const kNet3A   = &g_3a_net;
static void *const kIms3A   = &g_3a_ims;
static void *const kXm3A    = &g_3a_xm;
static void *const kModem3A = &g_3a_modem;

static void m3a_dec(AIBinder *) {}
static bool m3a_alive(const AIBinder *b) { return b != nullptr; }
static binder_status_t m3a_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcel3A()); return 0; }
static void m3a_del(AParcel *p) { delete reinterpret_cast<MockParcel3A *>(p); }
static int32_t m3a_gpos(const AParcel *p) { return reinterpret_cast<const MockParcel3A *>(p)->pos; }
static binder_status_t m3a_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcel3A *>(reinterpret_cast<const MockParcel3A *>(p))->pos = pos;
    return 0;
}
static binder_status_t m3a_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcel3A *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m3a_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcel3A *>(reinterpret_cast<const MockParcel3A *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t m3a_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcel3A *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m3a_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcel3A *>(reinterpret_cast<const MockParcel3A *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}
static binder_status_t m3a_wbool(AParcel *p, bool v) { return m3a_wi32(p, v ? 1 : 0); }
static binder_status_t m3a_rbool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (m3a_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (v != 0);
    return 0;
}
static binder_status_t m3a_wbyte(AParcel *p, int8_t v) { return m3a_wi32(p, (int32_t)v); }
static binder_status_t m3a_rbyte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (m3a_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (int8_t)v;
    return 0;
}
static binder_status_t m3a_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s) return m3a_wi32(p, -1);
    if (len < 0) len = (int32_t)strlen(s);
    if (m3a_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcel3A *>(p);
    if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->pos += len;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m3a_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (m3a_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *out = nullptr;
        alloc(ctx, -1, &out);
        return 0;
    }
    auto *b = const_cast<MockParcel3A *>(reinterpret_cast<const MockParcel3A *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    char *out = nullptr;
    if (!alloc(ctx, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, b->data + b->pos, (size_t)len);
    out[len] = '\0';
    b->pos += len;
    return 0;
}

struct TxRec3A {
    const AIBinder *binder = nullptr;
    uint32_t code = 0;
    int32_t i32[16]{};
    int i32_cnt = 0;
};

struct TxLog3A {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRec3A items[256]{};
    size_t count = 0;
    std::atomic<int> tx36_cnt{0};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        pthread_mutex_unlock(&mu);
        tx36_cnt.store(0, std::memory_order_release);
    }
    int LastIdx(const void *b, uint32_t code)
    {
        pthread_mutex_lock(&mu);
        int idx = -1;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == b && items[i].code == code) idx = (int)i;
        }
        pthread_mutex_unlock(&mu);
        return idx;
    }
    int FirstIdxAfter(const void *b, uint32_t code, int after_idx, TxRec3A *out = nullptr)
    {
        pthread_mutex_lock(&mu);
        int idx = -1;
        for (size_t i = (after_idx < 0) ? 0u : (size_t)(after_idx + 1); i < count; ++i) {
            if (items[i].binder == b && items[i].code == code) {
                idx = (int)i;
                if (out) *out = items[i];
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return idx;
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
};
static TxLog3A g_tx3a;
static std::atomic<int> g_fail_tx39_feat{-1}; /* -1=none, 0=fail VoLTE feat=0, 6=fail VoNR feat=6 */
static AidlRadioV3Client *g_on_tx41_flip_vonr_cli = nullptr;

static binder_status_t m3a_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    TxRec3A rec{};
    rec.binder = b;
    rec.code = code;
    if (in && *in) {
        auto *p = reinterpret_cast<MockParcel3A *>(*in);
        int n = p->size / 4;
        if (n > 16) n = 16;
        for (int i = 0; i < n; ++i) memcpy(&rec.i32[i], p->data + i * 4, 4);
        rec.i32_cnt = n;
        m3a_del(*in);
        *in = nullptr;
    }
    if (b == kVoice3A && code == 36u) g_tx3a.tx36_cnt.fetch_add(1, std::memory_order_relaxed);
    pthread_mutex_lock(&g_tx3a.mu);
    if (g_tx3a.count < 256) g_tx3a.items[g_tx3a.count++] = rec;
    pthread_mutex_unlock(&g_tx3a.mu);
    if (b == kXm3A && code == 41u && g_on_tx41_flip_vonr_cli != nullptr) {
        /* Simulate concurrent SET_VONR_SWITCH(0) arriving while tx=41 is in flight! */
        AidlRadioV3Client *c = g_on_tx41_flip_vonr_cli;
        g_on_tx41_flip_vonr_cli = nullptr;
        pthread_mutex_lock(&c->mu_);
        c->cache_vonr_[0] = false;
        pthread_mutex_unlock(&c->mu_);
    }
    int fail_f = g_fail_tx39_feat.load(std::memory_order_acquire);
    if (b == kXm3A && code == 39u && fail_f >= 0 && rec.i32_cnt >= 2 && rec.i32[1] == fail_f) {
        return -EIO;
    }
    return 0;
}

static void init_cli_3a(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = m3a_dec;
    cli.api_.decStrong = m3a_dec;
    cli.api_.isAlive = m3a_alive;
    cli.api_.prepareTx = m3a_prep;
    cli.api_.transact = m3a_tx;
    cli.api_.parcelDelete = m3a_del;
    cli.api_.getDataPos = m3a_gpos;
    cli.api_.setDataPos = m3a_spos;
    cli.api_.writeInt32 = m3a_wi32;
    cli.api_.readInt32 = m3a_ri32;
    cli.api_.writeInt64 = m3a_wi64;
    cli.api_.readInt64 = m3a_ri64;
    cli.api_.writeBool = m3a_wbool;
    cli.api_.readBool = m3a_rbool;
    cli.api_.writeByte = m3a_wbyte;
    cli.api_.readByte = m3a_rbyte;
    cli.api_.writeString = m3a_wstr;
    cli.api_.readString = m3a_rstr;
    cli.slots_[0].voice = reinterpret_cast<AIBinder *>(kVoice3A);
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(kData3A);
    cli.slots_[0].network = reinterpret_cast<AIBinder *>(kNet3A);
    cli.slots_[0].net_resp = reinterpret_cast<AIBinder *>(kNet3A);
    cli.slots_[0].ims = reinterpret_cast<AIBinder *>(kIms3A);
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXm3A);
    cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModem3A);
    cli.cache_radio_[0] = 1;
    cli.cache_sim_[0] = kSimReady;
    cli.cache_vonr_[0] = true;
}

struct WirePeer3A {
    int sv[2] = {-1, -1};
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) return false;
        hub.AddClient(sv[0]);
        return true;
    }
    int DrainIms(struct dijun_ril_ims_reg_msg *last_out)
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        int cnt = 0;
        for (;;) {
            ssize_t r = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
            if (r < (ssize_t)sizeof(struct dijun_sc_hdr24)) break;
            struct dijun_sc_hdr24 h24 {};
            memcpy(&h24, buf, sizeof(h24));
            size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                             ? sizeof(struct dijun_sc_hdr40)
                             : sizeof(struct dijun_sc_hdr24);
            if ((size_t)r < hsz) continue;
            if (h24.opcode == DIJUN_RIL_EVT_IMS_REG_CHANGED &&
                (size_t)r - hsz >= sizeof(struct dijun_ril_ims_reg_msg)) {
                ++cnt;
                if (last_out) memcpy(last_out, buf + hsz, sizeof(*last_out));
            }
        }
        return cnt;
    }
    void Clear() { (void)DrainIms(nullptr); }
    void Close(BridgeHub &hub)
    {
        if (sv[0] >= 0) { hub.RemoveClient(sv[0]); close(sv[0]); sv[0] = -1; }
        if (sv[1] >= 0) { close(sv[1]); sv[1] = -1; }
    }
};

static bool wifi_cb_3a(void *ctx)
{
    return static_cast<std::atomic<bool> *>(ctx)->load(std::memory_order_acquire);
}

/* ==================== T1: Safe MTK tx=39(isLast=0) & R3.5.4 tx=41 Ordering ==================== */
static void test_t1_mtk_vonr_feature6_and_ordering(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer3A>();
    CHECK_3A(wp_u->Open(*hub_u), "T1: open peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_3a(cli, hub_u.get());

    /* 1a. Boot activate (!ims_reg): tx=39(feat=0,LTE,1,0) + tx=39(feat=6,NR,1,0) BEFORE tx=41(sms=0) */
    g_tx3a.Reset();
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    int idx41 = g_tx3a.LastIdx(kXm3A, 41u);
    TxRec3A r39_lte{}, r39_nr{};
    int idx39_1 = g_tx3a.FirstIdxAfter(kXm3A, 39u, -1, &r39_lte);
    int idx39_2 = g_tx3a.FirstIdxAfter(kXm3A, 39u, idx39_1, &r39_nr);
    CHECK_3A(g_tx3a.tx36_cnt.load() == 0 && idx39_1 >= 0 && idx39_2 > idx39_1 && idx41 > idx39_2,
             "T1a: boot activate sends tx=39 x2 BEFORE authoritative tx=41 (ZERO tx=36)");
    /* tx=39 parcel layout: [0]=serial, [1]=feature_id, [2]=net, [3]=val, [4]=is_last, [5]=client_id */
    CHECK_3A(r39_lte.i32_cnt >= 5 && r39_lte.i32[1] == 0 && r39_lte.i32[2] == 13 &&
             r39_lte.i32[3] == 1 && r39_lte.i32[4] == 0,
             "T1a: first tx=39 writes VoLTE feat=0, net=13, val=1, isLast=0");
    CHECK_3A(r39_nr.i32_cnt >= 5 && r39_nr.i32[1] == 6 && r39_nr.i32[2] == 20 &&
             r39_nr.i32[3] == 1 && r39_nr.i32[4] == 0,
             "T1a: second tx=39 writes VoNR feat=6, net=20, val=1, isLast=0 (NEVER triggers triggerImsCfgCommand)");

    /* 1b. IMS registers -> sync_xm_ims_sms_domain sends ONLY tx=44 + tx=41(sms=1), ZERO tx=39! */
    g_tx3a.Reset();
    cli.cache_ims_reg_[0] = true;
    cli.sync_xm_ims_sms_domain(0, false);
    int s41 = g_tx3a.LastIdx(kXm3A, 41u);
    CHECK_3A(g_tx3a.tx36_cnt.load() == 0 && g_tx3a.Count(kXm3A, 44u) == 1 &&
             s41 >= 0 && g_tx3a.Count(kXm3A, 39u) == 0,
             "T1b: sync_xm_ims_sms_domain(ims_reg=1) emits ONLY tx=44 + tx=41(sms=1), ZERO tx=39/tx=36");

    /* 1c. Re-activate while ims_reg=1 keeps tx=39(..., isLast=0) BEFORE tx=41 (NEVER isLast=1) */
    g_tx3a.Reset();
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    int r41 = g_tx3a.LastIdx(kXm3A, 41u);
    TxRec3A r39a{}, r39b{};
    int r39_1 = g_tx3a.FirstIdxAfter(kXm3A, 39u, -1, &r39a);
    int r39_2 = g_tx3a.FirstIdxAfter(kXm3A, 39u, r39_1, &r39b);
    CHECK_3A(r39_1 >= 0 && r39_2 > r39_1 && r41 > r39_2 &&
             r39a.i32[4] == 0 && r39b.i32[1] == 6 && r39b.i32[4] == 0,
             "T1c: re-activate while ims_reg=1 keeps tx=39(isLast=0) before tx=41");

    /* 1d. SET_VONR_SWITCH(0 -> 1) sends exact feature_id=6, net=20, isLast=0, ZERO tx=36 */
    for (int v = 0; v <= 1; ++v) {
        g_tx3a.Reset();
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = v;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        TxRec3A sw{};
        int si = g_tx3a.FirstIdxAfter(kXm3A, 39u, -1, &sw);
        CHECK_3A(g_tx3a.tx36_cnt.load() == 0 && g_tx3a.Count(kXm3A, 39u) == 1 && si >= 0 &&
                 sw.i32[1] == 6 && sw.i32[2] == 20 && sw.i32[3] == v && sw.i32[4] == 0,
                 "T1d: SET_VONR_SWITCH(%d) emits tx=39(feat=6, net=20, val=%d, isLast=0), ZERO tx=36", v, v);
    }

    /* 1e. Direct clamp guard: even explicit isLast=1 / -1 is clamped to isLast=0 */
    g_tx3a.Reset();
    (void)cli.tx_xm_set_ims_cfg_feature_value(0, 6, 20, 1, 1);
    (void)cli.tx_xm_set_ims_cfg_feature_value(0, 0, 13, 1, -1);
    TxRec3A cl1{}, cl2{};
    int c1 = g_tx3a.FirstIdxAfter(kXm3A, 39u, -1, &cl1);
    int c2 = g_tx3a.FirstIdxAfter(kXm3A, 39u, c1, &cl2);
    CHECK_3A(c1 >= 0 && c2 > c1 && cl1.i32[4] == 0 && cl2.i32[4] == 0,
             "T1e: tx_xm_set_ims_cfg_feature_value hard-clamps isLast=1/-1 -> 0");

    /* 1f. Voice-only IMS carrier (ims_reg=1, sms_cfg=-1, ext_info=0x1 without SMS bit 0x4):
     * MUST emit ZERO Modem IPCs (reproducing #511 L483->L485 without triggering teardown!). */
    g_tx3a.Reset();
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.cache_xm_ext_info_[0] = 0x1; /* voice-only, no SMS-over-IP 0x4 */
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    cli.sync_xm_ims_sms_domain(0, false);
    CHECK_3A(g_tx3a.Count(kXm3A, 44u) == 0 && g_tx3a.Count(kXm3A, 41u) == 0 &&
             g_tx3a.Count(kXm3A, 39u) == 0 && g_tx3a.tx36_cnt.load() == 0,
             "T1f: voice-only IMS carrier (ext=0x1, #511 L483) emits ZERO Modem IPCs (0 tx=39 teardown)");
    cli.cache_xm_ext_info_[0] = 0;

    /* 1g. MaybePeriodicRegSync does NOT push periodic tx=39 */
    g_tx3a.Reset();
    cli.MaybePeriodicRegSync(300000);
    CHECK_3A(g_tx3a.Count(kXm3A, 39u) == 0 && g_tx3a.tx36_cnt.load() == 0,
             "T1g: MaybePeriodicRegSync emits ZERO tx=39/tx=36");

    wp_u->Close(*hub_u);
    printf("[PASS] T1: Safe MTK tx=39(isLast=0) clamp, R3.5.4 tx=41 ordering & zero #511 teardown verified\n");
}

/* ==================== Vendor Capture for T2 & T3 ==================== */
struct VendorCap3A {
    int ims_net_noti = 0;
    int ims_call_noti = 0;
    int ims_call_resp = 0;
    int32_t last_tech = -1;
    void Reset() { ims_net_noti = ims_call_noti = ims_call_resp = 0; last_tech = -1; }
};
static VendorCap3A g_vc3a;

static void cb_base_3a(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cb_ext_noop_3a(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}
static void cb_ims_3a(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri) return;
    if (ri->type == HRIL_NOTIFICATION) {
        if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
            int32_t pair[2]{};
            memcpy(pair, data, sizeof(pair));
            g_vc3a.ims_net_noti++;
            g_vc3a.last_tech = pair[1];
        } else if (ri->notifyId == HNOTI_IMS_CALL_STATE_CHANGED) {
            g_vc3a.ims_call_noti++;
        }
    } else if (ri->type == HRIL_RESPONSE) {
        g_vc3a.ims_call_resp++;
    }
}

static void init_vendor_3a(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cb_base_3a;
    rep.OnDataReport = cb_base_3a;
    rep.OnModemReport = cb_base_3a;
    rep.OnNetworkReport = cb_base_3a;
    rep.OnSimReport = cb_base_3a;
    rep.OnSmsReport = cb_base_3a;
    struct HRilReportExt ext {};
    ext.OnImsReport = cb_ims_3a;
    ext.OnDataServiceReport = cb_ext_noop_3a;
    ext.OnCardReport = cb_ext_noop_3a;
    ext.OnNetworkReport = cb_ext_noop_3a;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&ext);
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_wifi_active(-1);
}

/* ==================== T2: Proactive Wi-Fi OFF Heal + Vendor Sysfs Guard ==================== */
static void test_t2_proactive_iwlan_heal_and_vendor_sysfs(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer3A>();
    CHECK_3A(wp_u->Open(*hub_u), "T2: open peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_3a(cli, hub_u.get());
    std::atomic<bool> wifi_on{true};
    cli.TestSetWifiActiveProbeHook(wifi_cb_3a, &wifi_on);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_IWLAN;

    /* Wi-Fi ON: periodic sync MUST preserve genuine VoWiFi IWLAN(2) */
    wp_u->Clear();
    cli.MaybePeriodicRegSync(200000);
    struct dijun_ril_ims_reg_msg ev {};
    CHECK_3A(cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_IWLAN && wp_u->DrainIms(&ev) == 0,
             "T2a: Wi-Fi ON preserves genuine VoWiFi IWLAN(2)");

    /* User turns Wi-Fi OFF -> very next MaybePeriodicRegSync proactively heals IWLAN -> NR(3)
     * with ZERO Modem EIMSCFG/tx=39/tx=41/tx=44 writes! */
    wifi_on.store(false, std::memory_order_release);
    wp_u->Clear();
    g_tx3a.Reset();
    cli.MaybePeriodicRegSync(201000);
    int n_ev = wp_u->DrainIms(&ev);
    CHECK_3A(n_ev == 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
             cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR &&
             g_tx3a.Count(kXm3A, 39u) == 0 && g_tx3a.Count(kXm3A, 41u) == 0 &&
             g_tx3a.Count(kXm3A, 44u) == 0 && g_tx3a.tx36_cnt.load() == 0,
             "T2b: Wi-Fi OFF proactively healed stale IWLAN -> NR(3) with ZERO Modem writes");

    /* Vendor sysfs wlan0 guard using DIJUN_RIL_MOCK_NET_ROOT */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char root_dir[256];
    snprintf(root_dir, sizeof(root_dir), "%s/f2_3a_net_%ld", base_tmp, (long)getpid());
    char wlan_dir[320];
    snprintf(wlan_dir, sizeof(wlan_dir), "%s/sys/class/net/wlan0", root_dir);
    mkdir_p_3a(wlan_dir);
    char fpath[360], spath[360];
    snprintf(fpath, sizeof(fpath), "%s/flags", wlan_dir);
    snprintf(spath, sizeof(spath), "%s/operstate", wlan_dir);

    init_vendor_3a();
    /* Prime vendor PS RAT = NR */
    {
        struct dijun_ril_reg_status_msg ps {};
        ps.base = {0, 0, 2, HRIL_ERR_SUCCESS};
        ps.reg_status = 1;
        ps.radio_technology = HRIL_TECH_NR;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_NET_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(ps);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&ps), sizeof(ps));
    }
    setenv("DIJUN_RIL_MOCK_NET_ROOT", root_dir, 1);

    /* Case 1a (R3.5.7-F tightened): wlan0 UP alone WITHOUT real ePDG/IWLAN tunnel MUST block IWLAN -> NR(3) */
    write_text_3a(fpath, "0x1043\n");
    write_text_3a(spath, "up\n");
    g_vc3a.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_IWLAN;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK_3A(g_vc3a.ims_net_noti == 1 && g_vc3a.last_tech == DIJUN_IMS_REG_TECH_NR,
             "T2c-0: vendor sysfs wlan0 UP alone without ePDG blocks IWLAN -> NR(3)");

    /* Case 1b: wlan0 UP + real epdg0 UP+RUNNING+up preserves genuine VoWiFi IWLAN(2) */
    char epdg_dir[320], efpath[360], espath[360];
    snprintf(epdg_dir, sizeof(epdg_dir), "%s/sys/class/net/epdg0", root_dir);
    mkdir_p_3a(epdg_dir);
    snprintf(efpath, sizeof(efpath), "%s/flags", epdg_dir);
    snprintf(espath, sizeof(espath), "%s/operstate", epdg_dir);
    write_text_3a(efpath, "0x1043\n");
    write_text_3a(espath, "up\n");
    g_vc3a.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_IWLAN;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK_3A(g_vc3a.ims_net_noti == 1 && g_vc3a.last_tech == DIJUN_IMS_REG_TECH_IWLAN,
             "T2c: vendor sysfs wlan0 + epdg0 UP+RUNNING+up preserves genuine VoWiFi IWLAN(2)");

    /* Case 2: wlan0 DOWN -> vendor fails closed to cellular NR(3) even if stale epdg0 exists */
    write_text_3a(fpath, "0x1002\n");
    write_text_3a(spath, "down\n");
    unlink(efpath);
    unlink(espath);
    rmdir(epdg_dir);
    g_vc3a.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_IWLAN;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK_3A(g_vc3a.ims_net_noti == 1 && g_vc3a.last_tech == DIJUN_IMS_REG_TECH_NR,
             "T2d: vendor sysfs wlan0 DOWN clamps stale IWLAN(2) -> cellular NR(3)");

    /* Case 3: wlan0 interface removed -> vendor fails closed to cellular NR(3) */
    unlink(fpath);
    unlink(spath);
    g_vc3a.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_IWLAN;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK_3A(g_vc3a.ims_net_noti == 1 && g_vc3a.last_tech == DIJUN_IMS_REG_TECH_NR,
             "T2e: vendor missing wlan0 sysfs clamps stale IWLAN(2) -> cellular NR(3)");

    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    wp_u->Close(*hub_u);
    printf("[PASS] T2: Proactive Wi-Fi OFF heal & vendor wlan0 sysfs guard verified\n");
}

/* ==================== T3: Idle-to-Idle Empty IMS Call List Suppression ==================== */
static void test_t3_empty_ims_call_list_suppression(void)
{
    init_vendor_3a();
    g_vc3a.Reset();

    auto send_call_evt = [](uint32_t count) {
        struct dijun_ril_call_list_msg m {};
        m.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        m.count = count;
        if (count > 0) {
            m.items[0].index = 1;
            m.items[0].state = 0; /* ACTIVE */
            m.items[0].voice_domain = 1;
            m.items[0].call_type = 0;
            snprintf(m.items[0].number, sizeof(m.items[0].number), "10086");
        }
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED;
        h.payload_len = (uint32_t)sizeof(m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
    };

    /* Idle(0) -> Idle(0): suppressed (0 notifications -> zero "ims_control is null" spam) */
    send_call_evt(0);
    send_call_evt(0);
    CHECK_3A(g_vc3a.ims_call_noti == 0, "T3a: idle->idle empty IMS call list events suppressed");

    /* Idle(0) -> Active(1): delivered */
    send_call_evt(1);
    CHECK_3A(g_vc3a.ims_call_noti == 1, "T3b: active IMS call event delivered");

    /* Active(1) -> Idle(0) hangup transition: MUST be delivered! */
    send_call_evt(0);
    CHECK_3A(g_vc3a.ims_call_noti == 2, "T3c: active->idle hangup transition delivered");

    /* Subsequent Idle(0) -> Idle(0) post-hangup polling: suppressed! */
    send_call_evt(0);
    send_call_evt(0);
    CHECK_3A(g_vc3a.ims_call_noti == 2, "T3d: post-hangup redundant idle events suppressed");

    /* T3e (R2 P2-5): Direct GetImsCallList response (is_evt == 0) with empty count=0 MUST ALWAYS be delivered! */
    {
        constexpr int32_t kReqImsGetCallList = 3005;
        struct ReqDataInfo req {};
        req.serial = 4242;
        req.request = kReqImsGetCallList;
        req.slotId = 0;
        dijun_ril_vendor_test_inject_pending_op(&req, DIJUN_RIL_OP_IMS_GET_CALL_LIST, 777u, 1000);
        struct dijun_ril_call_list_msg m {};
        m.base = {0, 4242, kReqImsGetCallList, HRIL_ERR_SUCCESS};
        m.count = 0;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = 0u; /* direct response (is_evt == 0) */
        h.opcode = DIJUN_RIL_OP_IMS_GET_CALL_LIST;
        h.seq_id = 777u;
        h.payload_len = (uint32_t)sizeof(m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
    }
    CHECK_3A(g_vc3a.ims_call_resp == 1 && g_vc3a.ims_call_noti == 2,
             "T3e: direct GetImsCallList empty response (is_evt==0) always delivered (resp=%d)",
             g_vc3a.ims_call_resp);

    printf("[PASS] T3: Empty IMS call list idle-to-idle suppression & direct resp verified\n");
}

/* ==================== T4: 4-Thread TSan Concurrency Stress ==================== */
struct TsanArg3A {
    AidlRadioV3Client *cli = nullptr;
    std::atomic<bool> *wifi = nullptr;
    int id = 0;
};

static void *tsan_worker_3a(void *p)
{
    auto *a = static_cast<TsanArg3A *>(p);
    for (int i = 0; i < 60; ++i) {
        if (a->id == 0) {
            a->wifi->store((i & 1) == 0, std::memory_order_release);
            (void)a->cli->heal_stale_iwlan_if_wifi_down(0, "tsan");
        } else if (a->id == 1) {
            a->cli->sync_xm_ims_sms_domain(0, (i % 5) == 0);
        } else if (a->id == 2) {
            pthread_mutex_lock(&a->cli->mu_);
            a->cli->cache_ims_tech_[0] = ((i & 1) == 0) ? DIJUN_IMS_REG_TECH_IWLAN : DIJUN_IMS_REG_TECH_NR;
            pthread_mutex_unlock(&a->cli->mu_);
        } else {
            a->cli->MaybePeriodicRegSync(500000 + i * 1000);
        }
    }
    return nullptr;
}

static void test_t4_tsan_stress(void)
{
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer3A>();
    CHECK_3A(wp_u->Open(*hub_u), "T4: open peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_3a(cli, hub_u.get());
    std::atomic<bool> wifi{false};
    cli.TestSetWifiActiveProbeHook(wifi_cb_3a, &wifi);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_NR;
    g_tx3a.Reset();

    pthread_t th[4];
    TsanArg3A args[4];
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, &wifi, i};
        CHECK_3A(pthread_create(&th[i], nullptr, tsan_worker_3a, &args[i]) == 0, "T4: spawn %d", i);
    }
    for (int i = 0; i < 4; ++i) CHECK_3A(pthread_join(th[i], nullptr) == 0, "T4: join %d", i);
    CHECK_3A(g_tx3a.tx36_cnt.load() == 0, "T4: ZERO tx=36 under 4-thread TSan concurrency");
    wp_u->Close(*hub_u);
    printf("[PASS] T4: 4-thread TSan stress verified\n");
}

int main(void)
{
    int fd_before = count_open_fds_3a();
    test_t1_mtk_vonr_feature6_and_ordering();
    test_t2_proactive_iwlan_heal_and_vendor_sysfs();
    test_t3_empty_ims_call_list_suppression();
    test_t4_tsan_stress();
    DijunRilVendorShutdown();
    int fd_after = count_open_fds_3a();
    CHECK_3A(fd_before >= 0 && fd_after == fd_before,
             "global fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);
    printf("F2-3A SUMMARY: pass=%d fail=%d fd_before=%d fd_after=%d\n",
           g_pass.load(), g_fail.load(), fd_before, fd_after);
    return (g_fail.load() == 0) ? 0 : 1;
}
