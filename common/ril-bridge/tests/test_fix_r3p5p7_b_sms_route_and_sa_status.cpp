/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p7_b_sms_route_and_sa_status.cpp - R3.5.7-B (1c SMS TX regression on 5G SA)
 * Real Silicon Event-Stream Replay, Strict Route Alignment, CMS 331 Single Fallback &
 * 5G SA Framework SMS Readiness Adversarial Suite.
 *
 * Scenarios verified (GCC FORTIFY_SOURCE=3 + Clang ASan/UBSan/LSan + Clang TSan):
 *   T1: Strict route-to-modem alignment: when ims_reg=1 & xm_sms=0 (sms_over_ip=0),
 *       SEND_IMS_SMS(0x605), SEND_GSM_SMS(0x600), and queued drain_next_queued_sms MUST
 *       route to NAS/CS sendSms(tx=14, route=1) with ZERO IXmExtImsRadio::sendImsSmsEx(tx=5, route=4).
 *       Only xm_ims_sms_over_ip_sent_==1 && xm_imscfg_sms_sent_==1 may enter route=4.
 *   T2: Local pre-air reject radio_err=40 (MODEM_ERR), err_code=331 (CMS ERROR 331), mr==0:
 *       - Single controlled fallback IMS(route=4) -> NAS(route=1) succeeds with ZERO duplicate send.
 *       - Single controlled fallback NAS(route=1) -> IMS(route=4) when xm_sms==1 succeeds once.
 *       - Second 40/331 failure after fallback MUST NOT retry again or divert to AT+CMGS.
 *       - Anti-dup hard blocks: mr>0 (already on air), err_code=-1/0/332, NO_MEMORY(37),
 *         and route=1 fail when xm_sms==0 (never blindly bounce to disabled IMS route=4).
 *   T3: Exact R3.5.6 5G SA real-silicon replay (cs=0/0, ps=1/12, activate sms_over_ip=0 ->
 *       imsRegInfoInd ext=0x1 -> companion cap=0x1 -> SIP re-REGISTER ext=0x5 -> VoLTE call ->
 *       return to 5G SA -> 3rd SMS):
 *       - Breaks ext=0x1 chicken-and-egg self-lock with tx=44("1,1") + tx=41(sms=1) ONLY
 *         (ZERO tx=39, ZERO tx=36, ZERO triggerImsCfgCommand, ZERO cause=65535, nr_cc==1).
 *       - Companion cap=0x1 during 8s grace window does NOT roll back sms_over_ip=1.
 *       - Vendor reports HRIL_IMS_CALL_TYPE_SMS = FULL(1) while CS reg remains 0 (ZERO fabrication),
 *         so OHOS GsmSmsSender::SendSmsToRil() gate (isImsNetDomain_ || voiceState==IN_SERVICE)
 *         NEVER trips "SendSms not in service (result=3)".
 *       - 4G->5G SA handover via handle_net_resp auto-promotes SMS-over-IP when IMS already up.
 *       - Honest 8s probe timeout on genuine voice-only carrier reverts sms_over_ip=0 & NO_SMS_CAP.
 *       - Post-confirmed (ext=0x5 -> ext=0x1) carrier revoke is immediately respected.
 *   T4: Zero-regression guard for 5G NR SA data, IMS reg, VoLTE dial, tx=39 isLast=0 clamp,
 *       and cause=65535 == 0.
 *   T5: 4-thread TSan concurrency stress + global fd_delta == 0.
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
void dijun_ril_vendor_test_set_raw_sms_cfg(int32_t slot, int32_t val);
int32_t dijun_ril_vendor_test_get_raw_sms_cfg(int32_t slot);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_7B(cond, fmt, ...)                                                        \
    do {                                                                                \
        if (cond) {                                                                     \
            g_pass.fetch_add(1, std::memory_order_relaxed);                             \
        } else {                                                                        \
            fprintf(stderr, "[R3P5P7_B_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,     \
                    ##__VA_ARGS__);                                                     \
            g_fail.fetch_add(1, std::memory_order_relaxed);                             \
        }                                                                               \
    } while (0)

static int count_open_fds_7b(void)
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
struct MockParcel7B {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_7b_voice = 1, g_7b_ims_voice = 2, g_7b_data = 3, g_7b_net = 4;
static int g_7b_ims = 5, g_7b_xm = 6, g_7b_modem = 7, g_7b_msg = 8;
static void *const kVoice7B    = &g_7b_voice;
static void *const kImsVoice7B = &g_7b_ims_voice;
static void *const kData7B     = &g_7b_data;
static void *const kNet7B      = &g_7b_net;
static void *const kIms7B      = &g_7b_ims;
static void *const kXm7B       = &g_7b_xm;
static void *const kModem7B    = &g_7b_modem;
static void *const kMsg7B      = &g_7b_msg;

static void m7b_dec(AIBinder *) {}
static bool m7b_alive(const AIBinder *b) { return b != nullptr; }
static binder_status_t m7b_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcel7B()); return 0; }
static void m7b_del(AParcel *p) { delete reinterpret_cast<MockParcel7B *>(p); }
static int32_t m7b_gpos(const AParcel *p) { return reinterpret_cast<const MockParcel7B *>(p)->pos; }
static binder_status_t m7b_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcel7B *>(reinterpret_cast<const MockParcel7B *>(p))->pos = pos;
    return 0;
}
static binder_status_t m7b_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcel7B *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7b_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcel7B *>(reinterpret_cast<const MockParcel7B *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t m7b_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcel7B *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7b_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcel7B *>(reinterpret_cast<const MockParcel7B *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}
static binder_status_t m7b_wbool(AParcel *p, bool v) { return m7b_wi32(p, v ? 1 : 0); }
static binder_status_t m7b_rbool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (m7b_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (v != 0);
    return 0;
}
static binder_status_t m7b_wbyte(AParcel *p, int8_t v) { return m7b_wi32(p, (int32_t)v); }
static binder_status_t m7b_rbyte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (m7b_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (int8_t)v;
    return 0;
}
static binder_status_t m7b_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s) return m7b_wi32(p, -1);
    if (len < 0) len = (int32_t)strlen(s);
    if (m7b_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcel7B *>(p);
    if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->pos += len;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7b_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (m7b_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *out = nullptr;
        alloc(ctx, -1, &out);
        return 0;
    }
    auto *b = const_cast<MockParcel7B *>(reinterpret_cast<const MockParcel7B *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    char *out = nullptr;
    if (!alloc(ctx, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, b->data + b->pos, (size_t)len);
    out[len] = '\0';
    b->pos += len;
    return 0;
}

/* ==================== Binary-Faithful T800 Modem Recorder ==================== */
struct TxRec7B {
    const AIBinder *binder = nullptr;
    uint32_t code = 0;
    int32_t i32[16]{};
    int i32_cnt = 0;
    char str0[96]{};
    char str1[96]{};
};

struct MockModem7B {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRec7B log[1024]{};
    size_t log_cnt = 0;

    int mtk_dynamic_ims_switch = 1;
    int feature_resource_volte = 0;
    int feature_resource_vonr = 0;
    int prop_volte_enable = 1;
    int prop_vonr_enable = 1;
    int prop_volte_state = 1;
    int eimscfg_volte = 1;
    int eimscfg_sms = 0;
    int eimscfg_eims = 1;
    int nr_cc = 1;
    bool ims_pdn_poisoned = false;

    int tx36_hits = 0;
    int tx39_destructive_islast_hits = 0;
    int trigger_ims_cfg_cmd_hits = 0;
    int setup_ims_cause_65535_hits = 0;
    int ims_dial_hits = 0;
    int cs_dial_hits = 0;
    bool fail_tx44_once = false;
    bool fail_tx41_once = false;
    int tx5_while_modem_sms_off = 0;

    void ResetAll()
    {
        pthread_mutex_lock(&mu);
        log_cnt = 0;
        mtk_dynamic_ims_switch = 1;
        feature_resource_volte = 0;
        feature_resource_vonr = 0;
        prop_volte_enable = 1;
        prop_vonr_enable = 1;
        prop_volte_state = 1;
        eimscfg_volte = 1;
        eimscfg_sms = 0;
        eimscfg_eims = 1;
        nr_cc = 1;
        ims_pdn_poisoned = false;
        tx36_hits = 0;
        tx39_destructive_islast_hits = 0;
        trigger_ims_cfg_cmd_hits = 0;
        setup_ims_cause_65535_hits = 0;
        ims_dial_hits = 0;
        cs_dial_hits = 0;
        fail_tx44_once = false;
        fail_tx41_once = false;
        tx5_while_modem_sms_off = 0;
        pthread_mutex_unlock(&mu);
    }

    void ClearLog()
    {
        pthread_mutex_lock(&mu);
        log_cnt = 0;
        pthread_mutex_unlock(&mu);
    }

    size_t Count(const void *b, uint32_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < log_cnt; ++i) {
            if (log[i].binder == b && log[i].code == code) ++n;
        }
        pthread_mutex_unlock(&mu);
        return n;
    }

    bool Last(const void *b, uint32_t code, TxRec7B *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = 0; i < log_cnt; ++i) {
            if (log[i].binder == b && log[i].code == code) {
                if (out) *out = log[i];
                ok = true;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    void simulate_trigger_ims_cfg_command_locked()
    {
        trigger_ims_cfg_cmd_hits++;
        int eff_volte = mtk_dynamic_ims_switch ? feature_resource_volte : prop_volte_enable;
        int eff_vonr = mtk_dynamic_ims_switch ? feature_resource_vonr : prop_vonr_enable;
        prop_volte_enable = eff_volte;
        prop_vonr_enable = eff_vonr;
        eimscfg_volte = eff_volte | (eff_vonr << 1);
        prop_volte_state = prop_volte_enable ? 1 : 0;
        if (eimscfg_volte == 0 || prop_volte_state == 0) {
            nr_cc = 0;
            ims_pdn_poisoned = true;
        }
    }
};

static MockModem7B g_m7b;

static void parse_tx44_7b(MockParcel7B *p, char *s0, size_t c0, char *s1, size_t c1)
{
    int32_t saved = p->pos;
    p->pos = 0;
    int32_t serial = 0;
    if (m7b_ri32(reinterpret_cast<const AParcel *>(p), &serial) == 0) {
        auto read_one = [&](char *dst, size_t cap) {
            int32_t len = -1;
            if (m7b_ri32(reinterpret_cast<const AParcel *>(p), &len) == 0 && len >= 0 &&
                p->pos + len <= p->size) {
                size_t cp = ((size_t)len < cap - 1u) ? (size_t)len : (cap - 1u);
                if (cp > 0) memcpy(dst, p->data + p->pos, cp);
                dst[cp] = '\0';
                p->pos += len;
            }
        };
        read_one(s0, c0);
        read_one(s1, c1);
    }
    p->pos = saved;
}

static binder_status_t m7b_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    TxRec7B rec{};
    rec.binder = b;
    rec.code = code;
    if (in && *in) {
        auto *p = reinterpret_cast<MockParcel7B *>(*in);
        int n = p->size / 4;
        if (n > 16) n = 16;
        for (int i = 0; i < n; ++i) memcpy(&rec.i32[i], p->data + i * 4, 4);
        rec.i32_cnt = n;
        if (b == kXm7B && code == 44u) {
            parse_tx44_7b(p, rec.str0, sizeof(rec.str0), rec.str1, sizeof(rec.str1));
        }
        m7b_del(*in);
        *in = nullptr;
    }

    pthread_mutex_lock(&g_m7b.mu);
    if (g_m7b.log_cnt < 1024) {
        g_m7b.log[g_m7b.log_cnt++] = rec;
    }
    binder_status_t ret_st = 0;
    if (b == kVoice7B && code == 36u) {
        g_m7b.tx36_hits++;
        g_m7b.simulate_trigger_ims_cfg_command_locked();
    } else if (b == kXm7B && code == 39u && rec.i32_cnt >= 5) {
        int32_t feat = rec.i32[1];
        int32_t val = rec.i32[3];
        int32_t is_last = rec.i32[4];
        if (feat == 0) g_m7b.prop_volte_enable = val;
        if (feat == 6) g_m7b.prop_vonr_enable = val;
        if (is_last == 1 || is_last == -1) {
            g_m7b.tx39_destructive_islast_hits++;
            g_m7b.simulate_trigger_ims_cfg_command_locked();
        }
    } else if (b == kXm7B && code == 44u) {
        if (g_m7b.fail_tx44_once) {
            g_m7b.fail_tx44_once = false;
            ret_st = -EPIPE;
        }
    } else if (b == kXm7B && code == 41u && rec.i32_cnt >= 7) {
        if (g_m7b.fail_tx41_once) {
            g_m7b.fail_tx41_once = false;
            ret_st = -EPIPE;
        } else {
            g_m7b.eimscfg_volte = rec.i32[1] ? 1 : 0;
            g_m7b.eimscfg_sms = rec.i32[5] ? 1 : 0;
            g_m7b.eimscfg_eims = rec.i32[6] ? 1 : 0;
            g_m7b.prop_volte_enable = g_m7b.eimscfg_volte;
        }
    } else if (b == kXm7B && code == 5u) {
        if (g_m7b.eimscfg_sms == 0) {
            g_m7b.tx5_while_modem_sms_off++;
        }
    } else if (b == kData7B && code == 13u) {
        if (g_m7b.ims_pdn_poisoned || g_m7b.prop_volte_state == 0 || g_m7b.eimscfg_volte == 0) {
            g_m7b.setup_ims_cause_65535_hits++;
        }
    } else if (b == kImsVoice7B && code == 4u) {
        g_m7b.ims_dial_hits++;
    } else if (b == kVoice7B && code == 4u) {
        g_m7b.cs_dial_hits++;
    }
    pthread_mutex_unlock(&g_m7b.mu);
    return ret_st;
}

static void init_cli_7b(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = m7b_dec;
    cli.api_.decStrong = m7b_dec;
    cli.api_.isAlive = m7b_alive;
    cli.api_.prepareTx = m7b_prep;
    cli.api_.transact = m7b_tx;
    cli.api_.parcelDelete = m7b_del;
    cli.api_.getDataPos = m7b_gpos;
    cli.api_.setDataPos = m7b_spos;
    cli.api_.writeInt32 = m7b_wi32;
    cli.api_.readInt32 = m7b_ri32;
    cli.api_.writeInt64 = m7b_wi64;
    cli.api_.readInt64 = m7b_ri64;
    cli.api_.writeBool = m7b_wbool;
    cli.api_.readBool = m7b_rbool;
    cli.api_.writeByte = m7b_wbyte;
    cli.api_.readByte = m7b_rbyte;
    cli.api_.writeString = m7b_wstr;
    cli.api_.readString = m7b_rstr;
    cli.slots_[0].voice = reinterpret_cast<AIBinder *>(kVoice7B);
    cli.slots_[0].ims_voice = reinterpret_cast<AIBinder *>(kImsVoice7B);
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(kData7B);
    cli.slots_[0].network = reinterpret_cast<AIBinder *>(kNet7B);
    cli.slots_[0].net_resp = reinterpret_cast<AIBinder *>(kNet7B);
    cli.slots_[0].ims = reinterpret_cast<AIBinder *>(kIms7B);
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXm7B);
    cli.slots_[0].xm_ims_resp = reinterpret_cast<AIBinder *>(kXm7B);
    cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModem7B);
    cli.slots_[0].messaging = reinterpret_cast<AIBinder *>(kMsg7B);
    cli.slots_[0].msg_resp = reinterpret_cast<AIBinder *>(kMsg7B);
    cli.cache_radio_[0] = 1;
    cli.cache_sim_[0] = kSimReady;
    cli.cache_sim_[1] = kSimNotInserted;
    cli.cache_vonr_[0] = true;
    copy_str(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
}

struct WirePeer7B {
    int sv[2] = {-1, -1};
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) return false;
        int sz = 262144;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
        hub.AddClient(sv[0]);
        return true;
    }
    void Close(BridgeHub &hub)
    {
        if (sv[0] >= 0) { hub.RemoveClient(sv[0]); close(sv[0]); sv[0] = -1; }
        if (sv[1] >= 0) { close(sv[1]); sv[1] = -1; }
    }
    void Clear()
    {
        uint8_t tmp[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        while (recv(sv[1], tmp, sizeof(tmp), MSG_DONTWAIT) > 0) {}
    }
    bool PopOpcode(uint16_t want_op, struct dijun_sc_hdr40 *out_hdr, uint8_t *out_payload, size_t cap)
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        for (;;) {
            ssize_t r = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
            if (r < (ssize_t)sizeof(struct dijun_sc_hdr24)) return false;
            struct dijun_sc_hdr24 h24 {};
            memcpy(&h24, buf, sizeof(h24));
            size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                             ? sizeof(struct dijun_sc_hdr40)
                             : sizeof(struct dijun_sc_hdr24);
            if ((size_t)r < hsz) continue;
            if (h24.opcode != want_op) continue;
            struct dijun_sc_hdr40 h {};
            memcpy(&h, buf, hsz);
            if (out_hdr) *out_hdr = h;
            size_t plen = (size_t)r - hsz;
            if (out_payload && cap > 0) {
                size_t cp = plen < cap ? plen : cap;
                if (cp > 0) memcpy(out_payload, buf + hsz, cp);
            }
            return true;
        }
    }
    int DrainLastOpcode(uint16_t want_op, struct dijun_sc_hdr40 *out_hdr, uint8_t *out_payload, size_t cap)
    {
        int cnt = 0;
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        while (PopOpcode(want_op, &h, tmp, sizeof(tmp))) {
            ++cnt;
            if (out_hdr) *out_hdr = h;
            if (out_payload && cap > 0) {
                size_t cp = (h.payload_len < cap) ? h.payload_len : cap;
                if (cp > 0) memcpy(out_payload, tmp, cp);
            }
        }
        return cnt;
    }
};

/* ==================== Parcel Builders ==================== */
static void build_resp_info_7b(MockParcel7B &p, int32_t serial, int32_t radio_err)
{
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 1); /* non-null */
    int32_t start = p.pos;
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, 0); /* SOLICITED */
    (void)m7b_wi32(ap, serial);
    (void)m7b_wi32(ap, radio_err);
    int32_t end = p.pos;
    p.pos = start;
    (void)m7b_wi32(ap, end - start);
    p.pos = end;
}

static void build_sms_result_7b(MockParcel7B &p, int32_t mr, const char *ack_pdu, int32_t err_code)
{
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 1);
    int32_t start = p.pos;
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, mr);
    (void)m7b_wstr(ap, ack_pdu ? ack_pdu : "", -1);
    (void)m7b_wi32(ap, err_code);
    int32_t end = p.pos;
    p.pos = start;
    (void)m7b_wi32(ap, end - start);
    p.pos = end;
}

static void build_reg_state_parcel_7b(MockParcel7B &p, int32_t reg_state, int32_t android_rat)
{
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 1);
    int32_t start = p.pos;
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, reg_state);
    (void)m7b_wi32(ap, android_rat);
    (void)m7b_wi32(ap, 0); /* reason */
    (void)m7b_wi32(ap, 0); /* null CellIdentity */
    (void)m7b_wstr(ap, "46000", 5);
    (void)m7b_wi32(ap, 0); /* null AccessTechnologySpecificInfo */
    int32_t end = p.pos;
    p.pos = start;
    (void)m7b_wi32(ap, end - start);
    p.pos = end;
}

static void inject_ims_reg_info_ind_7b(AidlRadioV3Client &cli, int32_t info0, int32_t info1, int32_t ext)
{
    MockParcel7B p;
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, 7);
    (void)m7b_wi32(ap, info0);
    (void)m7b_wi32(ap, info1);
    (void)m7b_wi32(ap, ext);
    for (int i = 3; i < 7; ++i) (void)m7b_wi32(ap, 0);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 18u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_registration_info_7b(AidlRadioV3Client &cli, int32_t status, int32_t cap)
{
    MockParcel7B p;
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, status);
    (void)m7b_wi32(ap, cap);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 14u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_reg_status_report_7b(AidlRadioV3Client &cli, int32_t rtype, int32_t acct, int32_t exp, int32_t ecode)
{
    MockParcel7B p;
    AParcel *ap = reinterpret_cast<AParcel *>(&p);
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, 1);
    int32_t start = p.pos;
    (void)m7b_wi32(ap, 0);
    (void)m7b_wi32(ap, rtype);
    (void)m7b_wi32(ap, acct);
    (void)m7b_wi32(ap, exp);
    (void)m7b_wi32(ap, ecode);
    (void)m7b_wstr(ap, "sip:user@ims.example.invalid", -1);
    (void)m7b_wstr(ap, "", 0);
    int32_t end = p.pos;
    p.pos = start;
    (void)m7b_wi32(ap, end - start);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 17u, reinterpret_cast<const AParcel *>(&p));
}

static void dispatch_sms_7b(AidlRadioV3Client &cli, int client_fd, uint16_t op, uint32_t seq_id, int32_t ril_ser)
{
    struct dijun_ril_sms_req sr {};
    sr.base = {0, ril_ser, 2001, 0};
    sr.tech = 1; /* GSM */
    copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "");
    /* 3GPP PDU to public short code 10086 ("101" GSM 7-bit) */
    copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.opcode = op;
    hdr.seq_id = seq_id;
    hdr.payload_len = sizeof(sr);
    (void)cli.Dispatch(client_fd, hdr, reinterpret_cast<const uint8_t *>(&sr));
}

/* ==================== Vendor Capture (Models OHOS SmsNetworkPolicyManager + GsmSmsSender) ==================== */
struct VendorSmsCap7B {
    std::atomic<int> srv_updates{0};
    std::atomic<int> last_voice_srv{-1};
    std::atomic<int> last_sms_srv{-1};
    std::atomic<int> last_net_tech{-1};
    void Reset()
    {
        srv_updates.store(0);
        last_voice_srv.store(-1);
        last_sms_srv.store(-1);
        last_net_tech.store(-1);
    }
    /* Exact .115 libtel_sms_mms.z.so::GsmSmsSender::SendSmsToRil() service gate:
     *   if (!isImsNetDomain_ && voiceServiceState_ != REG_STATE_IN_SERVICE(1))
     *       -> SEND_SMS_FAILURE_SERVICE_UNAVAILABLE(3) "SendSms not in service" */
    bool OhosGsmSmsSenderInService(int32_t cs_reg_state) const
    {
        const bool is_ims_sms_reg = (last_sms_srv.load() == HRIL_IMS_SRV_FULL);
        return is_ims_sms_reg || (cs_reg_state == 1);
    }
    bool OhosWillPickImsSmsDomain(int32_t ims_sms_cfg) const
    {
        const bool is_ims_sms_reg = (last_sms_srv.load() == HRIL_IMS_SRV_FULL);
        return is_ims_sms_reg && (ims_sms_cfg != 0);
    }
};
static VendorSmsCap7B g_vc7b;

static void cb_base_7b(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cb_ext_noop_7b(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}
static void cb_ims_7b(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri || ri->type != HRIL_NOTIFICATION) return;
    if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
        int32_t pair[2]{};
        memcpy(pair, data, sizeof(pair));
        g_vc7b.last_net_tech.store(pair[1]);
    } else if (ri->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE && data && len >= sizeof(HRilImsSrvStatusList)) {
        HRilImsSrvStatusList srv{};
        memcpy(&srv, data, sizeof(srv));
        g_vc7b.srv_updates.fetch_add(1);
        for (int i = 0; i < srv.validServiceNum && i < 8; ++i) {
            if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_VOICE) {
                g_vc7b.last_voice_srv.store(srv.items[i].currSrvStatus);
            } else if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_SMS) {
                g_vc7b.last_sms_srv.store(srv.items[i].currSrvStatus);
            }
        }
    }
}

static void init_vendor_7b(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cb_base_7b;
    rep.OnDataReport = cb_base_7b;
    rep.OnModemReport = cb_base_7b;
    rep.OnNetworkReport = cb_base_7b;
    rep.OnSimReport = cb_base_7b;
    rep.OnSmsReport = cb_base_7b;
    struct HRilReportExt ext {};
    ext.OnImsReport = cb_ims_7b;
    ext.OnDataServiceReport = cb_ext_noop_7b;
    ext.OnCardReport = cb_ext_noop_7b;
    ext.OnNetworkReport = cb_ext_noop_7b;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&ext);
    g_vc7b.Reset();
}

static void fail_xm_sms_and_complete(AidlRadioV3Client &cli, int32_t serial, int32_t err, int32_t mr, int32_t ec)
{
    MockParcel7B p;
    build_resp_info_7b(p, serial, err);
    build_sms_result_7b(p, mr, "", ec);
    p.pos = 0;
    cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&p));
}

static void complete_msg_sms(AidlRadioV3Client &cli, int32_t serial, int32_t err, int32_t mr, int32_t ec)
{
    MockParcel7B p;
    build_resp_info_7b(p, serial, err);
    build_sms_result_7b(p, mr, "", ec);
    p.pos = 0;
    cli.handle_msg_resp(0, 14u, reinterpret_cast<const AParcel *>(&p));
}

/* ==================== T1: Strict Route Alignment (ims_reg=1 & xm_sms=0 MUST NOT enter IMS route=4) ==================== */
static void test_t1_strict_route_alignment_xm_sms_zero(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    g_m7b.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7B>();
    CHECK_7B(wp_u->Open(*hub_u), "T1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7b(cli, hub_u.get());

    /* Explicit xm_sms=0 while ims_reg=1 & sms_cfg=-1 (modem has sms_over_ip=0 pushed) */
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* T1a: DIJUN_RIL_OP_SEND_IMS_SMS with xm_sms=0 -> MUST divert to NAS sendSms(tx=14), ZERO tx=5! */
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 101, 5101);
    TxRec7B tx14{};
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 && g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14),
             "T1a: ims_reg=1 & xm_sms=0 SEND_IMS_SMS routes to NAS tx=14 (tx5=%zu tx14=%zu)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 14u));
    complete_msg_sms(cli, tx14.i32[0], 0, 11, 0);
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_sms_resp_msg smr {};
    CHECK_7B(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error == 0 && smr.msg_ref == 11,
             "T1a: NAS send completed cleanly (err=%d mr=%d)", smr.base.hril_error, smr.msg_ref);

    /* T1b: DIJUN_RIL_OP_SEND_GSM_SMS with cs=0/0, ims_reg=1, xm_sms=0 -> MUST stay on NAS tx=14, ZERO tx=5! */
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 102, 5102);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 && g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14),
             "T1b: ims_reg=1 & xm_sms=0 SEND_GSM_SMS stays on NAS tx=14 (tx5=%zu tx14=%zu)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 14u));
    complete_msg_sms(cli, tx14.i32[0], 0, 12, 0);
    wp_u->Clear();

    /* T1c: Queued SMS originally enqueued with route=4 when xm_sms==1, then xm_sms flips to 0 before dequeue:
     * drain_next_queued_sms MUST re-check xm_sms_ready and downgrade to NAS tx=14! */
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    g_m7b.ClearLog();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 103, 5103);
    TxRec7B tx5{};
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5),
             "T1c: first SMS with xm_sms==1 routes to IMS tx=5");
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 104, 5104); /* queued behind 103 */
    cli.xm_ims_sms_over_ip_sent_[0] = 0; /* modem drops sms_over_ip before dequeue */
    g_m7b.ClearLog();
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 13, 0); /* finish 103 -> triggers dequeue of 104 */
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 && g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14),
             "T1c: queued SMS re-checks xm_sms=0 on dequeue -> downgraded to NAS tx=14 (tx5=%zu tx14=%zu)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 14u));
    complete_msg_sms(cli, tx14.i32[0], 0, 14, 0);

    /* T1d: Half-aligned state (sms_over_ip=1 but imscfg_sms=0) MUST ALSO block route=4 */
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_m7b.ClearLog();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 105, 5105);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 && g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14),
             "T1d: half-aligned sms_ip=1/imscfg_sms=0 stays off route=4 (tx5=%zu tx14=%zu)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 14u));
    complete_msg_sms(cli, tx14.i32[0], 0, 15, 0);

    /* T1e (R2 P0-3): Queued route=4 SMS when xm_sms flips to 0 AND sh.messaging == nullptr MUST fail-closed (ZERO tx=5!) */
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    g_m7b.eimscfg_sms = 1;
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 106, 5106);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5), "T1e: inflight tx=5");
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 107, 5107); /* queued with route=4 */
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.slots_[0].messaging = nullptr;
    g_m7b.ClearLog();
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 16, 0);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 &&
             wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error != 0,
             "T1e: queued route=4 with xm_sms=0 & no messaging fails closed with ZERO tx=5");
    cli.slots_[0].messaging = reinterpret_cast<AIBinder *>(kMsg7B);

    /* T1e2 (R2 P0-3): Queued SEND_IMS_SMS diverted to NAS (pre_retried=true) preserves pre_retried on dequeue */
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 111, 5111); /* inflight on NAS route=1 */
    CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14), "T1e2: inflight diverted NAS tx=14");
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 112, 5112); /* queued with pre_retried=true */
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    g_m7b.ClearLog();
    complete_msg_sms(cli, tx14.i32[0], 0, 19, 0); /* dequeues 112 on route=1 with pre_retried=true */
    CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14), "T1e2: 112 dequeued on NAS tx=14");
    complete_msg_sms(cli, tx14.i32[0], 40, 0, 331); /* pre_retried=true MUST prevent bounce back to route=4 */
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0, "T1e2: preserved pre_retried=true prevents re-bounce to IMS tx=5");

    /* T1f (R2 P1-3): 5G SA multipart SMS (SEND_SMS_EXPECT_MORE + SEND_GSM_SMS) routes ALL segments straight to IMS route=4 */
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, 108, 5108);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Count(kMsg7B, 15u) == 0 && g_m7b.Last(kXm7B, 5u, &tx5),
             "T1f: 5G SA multipart SEND_SMS_EXPECT_MORE routes directly to IMS tx=5 (tx5=%zu tx15=%zu)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 15u));
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 109, 5109); /* queued final part */
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 17, 0);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 2 && g_m7b.Last(kXm7B, 5u, &tx5),
             "T1f: queued final multipart segment dequeued directly on IMS tx=5");
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 18, 0);

    /* T1g (R2 P1-1): Failed tx=44 / tx=41 MUST NOT leave sent_=1 exposed */
    cli.xm_ims_sms_over_ip_sent_[0] = -1;
    cli.xm_imscfg_sms_sent_[0] = -1;
    g_m7b.fail_tx44_once = true;
    cli.sync_xm_ims_sms_domain(0, false);
    CHECK_7B(cli.xm_ims_sms_over_ip_sent_[0] == -1 && !cli.xm_sms_over_ip_confirmed_sent_locked(0),
             "T1g: failed tx=44 keeps xm_ims_sms_over_ip_sent_==-1 (never optimistically committed)");

    wp_u->Close(*hub_u);
    printf("[PASS] T1: Strict route-to-modem alignment, fail-closed queue & 5G SA multipart verified\n");
}

/* ==================== T2: CMS ERROR 331 (radio_err=40, mr==0) Single Fallback & Anti-Dup ==================== */
static void test_t2_cms_331_single_fallback_and_antidup(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    g_m7b.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7B>();
    CHECK_7B(wp_u->Open(*hub_u), "T2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7b(cli, hub_u.get());

    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    static int at_cmgs_calls = 0;
    at_cmgs_calls = 0;
    cli.at_fallback_.send_sms = [](void *, int, const char *, const char *, bool, int32_t *mr, int32_t *ec) -> bool {
        at_cmgs_calls++;
        if (mr) *mr = 99;
        if (ec) *ec = 0;
        return true;
    };

    /* T2a: IMS route=4 fails with radio_err=40, mr=0, err_code=331 -> single fallback to NAS route=1 */
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 201, 5201);
    TxRec7B tx5{}, tx14{};
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5), "T2a: initial tx=5");
    fail_xm_sms_and_complete(cli, tx5.i32[0], 40 /* MODEM_ERR */, 0 /* mr==0 */, 331 /* CMS 331 */);
    CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14) && at_cmgs_calls == 0,
             "T2a: 40/331/mr==0 triggered SINGLE fallback to NAS tx=14 (tx14=%zu at=%d)",
             g_m7b.Count(kMsg7B, 14u), at_cmgs_calls);
    complete_msg_sms(cli, tx14.i32[0], 0, 21, 0);
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_sms_resp_msg smr {};
    CHECK_7B(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error == 0 && smr.msg_ref == 21,
             "T2a: single NAS fallback succeeded with err=0 mr=21");

    /* T2b: Second 40/331/mr==0 failure on fallback MUST NOT retry again or invoke AT+CMGS! */
    g_m7b.ClearLog();
    wp_u->Clear();
    at_cmgs_calls = 0;
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 202, 5202);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5), "T2b: 5G SA GSM SMS routed to tx=5");
    fail_xm_sms_and_complete(cli, tx5.i32[0], 40, 0, 331);
    CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14),
             "T2b: first 40/331 fell back once to tx=14");
    complete_msg_sms(cli, tx14.i32[0], 40, 0, 331);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Count(kMsg7B, 14u) == 1 && at_cmgs_calls == 0 &&
             wp_u->PopOpcode(DIJUN_RIL_OP_SEND_GSM_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error != 0,
             "T2b: 2nd 40/331 strictly stops with ZERO duplicate retry & ZERO AT+CMGS (tx5=%zu tx14=%zu at=%d)",
             g_m7b.Count(kXm7B, 5u), g_m7b.Count(kMsg7B, 14u), at_cmgs_calls);

    /* T2c: Reverse single fallback on 4G CS camped (cs=1): route=1 hits 40/331/mr==0 while xm_sms==1 -> single tx=5 */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    g_m7b.ClearLog();
    wp_u->Clear();
    at_cmgs_calls = 0;
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, 203, 5203);
    CHECK_7B(g_m7b.Count(kMsg7B, 15u) == 1 && g_m7b.Last(kMsg7B, 15u, &tx14),
             "T2c: 4G CS camped SEND_SMS_EXPECT_MORE starts on route=1 (tx=15)");
    complete_msg_sms(cli, tx14.i32[0], 40, 0, 331);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5) && at_cmgs_calls == 0,
             "T2c: route=1 40/331/mr==0 with xm_sms==1 fell back once to IMS tx=5");
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 22, 0);
    CHECK_7B(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error == 0 && smr.msg_ref == 22,
             "T2c: single IMS fallback succeeded with mr=22");
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);

    /* T2d: Anti-duplicate billing blocks: mr>0 with 40/331, generic 40/-1, 40/0, 40/332, 37/331 MUST ALL BLOCK */
    struct Block7B { int32_t err; int32_t mr; int32_t ec; const char *lbl; };
    const Block7B blocks[] = {
        {40, 5, 331, "cms331_mr_gt_0_on_air"},
        {40, 0, -1,  "generic_modem_err_minus1"},
        {40, 0, 0,   "generic_modem_err_0"},
        {40, 0, 332, "non_331_err_code_332"},
        {37, 0, 331, "no_memory_37"},
    };
    for (size_t i = 0; i < sizeof(blocks) / sizeof(blocks[0]); ++i) {
        g_m7b.ClearLog();
        wp_u->Clear();
        at_cmgs_calls = 0;
        dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 210u + (uint32_t)i, 5210 + (int32_t)i);
        CHECK_7B(g_m7b.Last(kXm7B, 5u, &tx5), "T2d(%s): routed to tx=5", blocks[i].lbl);
        fail_xm_sms_and_complete(cli, tx5.i32[0], blocks[i].err, blocks[i].mr, blocks[i].ec);
        CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 0 && at_cmgs_calls == 0 &&
                 wp_u->PopOpcode(DIJUN_RIL_OP_SEND_GSM_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
                 smr.base.hril_error != 0,
                 "T2d(%s): anti-dup STRICTLY BLOCKED (tx14=%zu at=%d)",
                 blocks[i].lbl, g_m7b.Count(kMsg7B, 14u), at_cmgs_calls);
    }

    /* T2e: route=1 hits 40/331/mr==0 while xm_sms==0 -> MUST NOT bounce to disabled IMS route=4 */
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    cli.at_fallback_.send_sms = nullptr;
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 230, 5230);
    CHECK_7B(g_m7b.Count(kMsg7B, 14u) == 1 && g_m7b.Last(kMsg7B, 14u, &tx14), "T2e: xm_sms=0 -> route=1");
    complete_msg_sms(cli, tx14.i32[0], 40, 0, 331);
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 0 &&
             wp_u->PopOpcode(DIJUN_RIL_OP_SEND_GSM_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error != 0,
             "T2e: xm_sms=0 blocks blind bounce from route=1 to disabled IMS route=4");

    wp_u->Close(*hub_u);
    printf("[PASS] T2: CMS 331 (radio_err=40, mr==0) single fallback & anti-dup guard verified\n");
}

/* ==================== T3: Exact R3.5.6 5G SA Replay, Framework SMS Readiness & Honest Timeout ==================== */
static void test_t3_5g_sa_deadlock_breaker_and_framework_readiness(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    init_vendor_7b();
    g_m7b.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7B>();
    CHECK_7B(wp_u->Open(*hub_u), "T3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7b(cli, hub_u.get());

    /* Step 1: Boot on 5G NR SA (cs=0/0, ps=1/12), ims_reg=0 -> activate pushes sms_over_ip=0, tx39(isLast=0), tx41(sms=0) */
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;
    cli.ensure_ims_pdn_and_reg(0);
    CHECK_7B(cli.xm_ims_sms_over_ip_sent_[0] == 0 && cli.xm_imscfg_sms_sent_[0] == 0 &&
             g_m7b.tx39_destructive_islast_hits == 0 && g_m7b.trigger_ims_cfg_cmd_hits == 0 &&
             g_m7b.setup_ims_cause_65535_hits == 0,
             "T3a: boot activate preserves MT-SMS anti-stall (sms_ip=0) & ZERO tx39(isLast!=0)");

    /* Step 2: Replay R3.5.6 L2343..L2346: T800 registers with ext=0x1 because pre-reg activate sent sms=0! */
    g_m7b.ClearLog();
    wp_u->Clear();
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    TxRec7B r44{}, r41{};
    CHECK_7B(g_m7b.Count(kXm7B, 44u) == 1 && g_m7b.Last(kXm7B, 44u, &r44) && strcmp(r44.str1, "1,1") == 0 &&
             g_m7b.Count(kXm7B, 41u) == 1 && g_m7b.Last(kXm7B, 41u, &r41) &&
             r41.i32[1] == 1 && r41.i32[5] == 1 && r41.i32[6] == 1 &&
             g_m7b.Count(kXm7B, 39u) == 0 && g_m7b.tx36_hits == 0 && g_m7b.trigger_ims_cfg_cmd_hits == 0,
             "T3a: 5G SA ext=0x1 breaks self-lock via tx44(1,1)+tx41(volte=1,sms=1) ONLY (ZERO tx39/tx36)");
    CHECK_7B(cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1 &&
             cli.xm_sms_probe_state_[0] == 1,
             "T3a: probe state advanced to 1 (pending SIP re-REGISTER) with xm_sms==1");

    /* Step 3: Companion URCs 2ms later (L2345 cap=0x1, L2346 type=1) MUST NOT roll back sms_over_ip=1! */
    g_m7b.ClearLog();
    inject_ims_registration_info_7b(cli, 1, 0x1);
    inject_ims_reg_status_report_7b(cli, 1, 0, 255, 0);
    CHECK_7B(g_m7b.Count(kXm7B, 44u) == 0 && g_m7b.Count(kXm7B, 41u) == 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
             "T3b: companion cap=0x1 within 8s grace window preserves sms_over_ip=1 with ZERO rollback IPC");

    /* Feed wire event into real dijun_ril_vendor.c -> verify OHOS GsmSmsSender sees SMS IN SERVICE! */
    struct dijun_sc_hdr40 eh {};
    struct dijun_ril_ims_reg_msg ev_rm {};
    CHECK_7B(wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                   reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) >= 1 &&
             ev_rm.is_registered == 1 && ev_rm.reg_tech == DIJUN_IMS_REG_TECH_NR &&
             (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) == 0,
             "T3b: bridge broadcast ims_reg=1 tech=NR(3) without NO_SMS_CAP (err=0x%x)", ev_rm.error_code);
    g_vc7b.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK_7B(g_vc7b.last_sms_srv.load() == HRIL_IMS_SRV_FULL &&
             g_vc7b.last_voice_srv.load() == HRIL_IMS_SRV_FULL &&
             cli.cache_cs_reg_[0].reg_status == 0 &&
             g_vc7b.OhosGsmSmsSenderInService(cli.cache_cs_reg_[0].reg_status) &&
             g_vc7b.OhosWillPickImsSmsDomain(1),
             "T3b: vendor reports HRIL_IMS_CALL_TYPE_SMS=FULL(1) while CS=0 (ZERO fabrication) -> OHOS InService=true");

    /* Step 4: Modem completes SIP re-REGISTER and sends ext=0x5 -> probe transitions to 2 (confirmed) */
    g_m7b.ClearLog();
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x5);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 2 && g_m7b.Count(kXm7B, 44u) == 0 && g_m7b.Count(kXm7B, 41u) == 0,
             "T3c: SIP re-REGISTER ext=0x5 confirms SMS-over-IP (probe=2) with ZERO redundant IPC");

    /* Step 5: VoLTE dial to 10086 -> verify IMS voice intact, then 3rd SMS on 5G SA (cs=0/0) succeeds via route=4 */
    {
        struct dijun_ril_dial_req dr {};
        dr.base = {0, 5301, 2001, 0};
        copy_str(dr.address, sizeof(dr.address), "10086");
        struct dijun_sc_hdr40 dh {};
        dh.magic = DIJUN_SC_MAGIC;
        dh.version = DIJUN_SC_VERSION;
        dh.opcode = DIJUN_RIL_OP_IMS_DIAL;
        dh.seq_id = 301;
        dh.payload_len = sizeof(dr);
        (void)cli.Dispatch(wp_u->sv[0], dh, reinterpret_cast<const uint8_t *>(&dr));
        CHECK_7B(g_m7b.ims_dial_hits == 1 && g_m7b.cs_dial_hits == 0,
                 "T3c: VoLTE dial routes cleanly to ims_voice tx=4 (ims=%d cs=%d)",
                 g_m7b.ims_dial_hits, g_m7b.cs_dial_hits);
    }
    g_m7b.ClearLog();
    wp_u->Clear();
    dispatch_sms_7b(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 302, 5302);
    TxRec7B tx5{};
    CHECK_7B(g_m7b.Count(kXm7B, 5u) == 1 && g_m7b.Last(kXm7B, 5u, &tx5),
             "T3c: 5G SA post-call SMS routes cleanly to IMS tx=5 (route=4)");
    fail_xm_sms_and_complete(cli, tx5.i32[0], 0, 31, 0);
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_sms_resp_msg smr {};
    CHECK_7B(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
             smr.base.hril_error == 0 && smr.msg_ref == 31,
             "T3c: 5G SA SMS succeeded with err=0 mr=31");

    /* Step 6: Post-confirmed carrier revoke (ext=0x5 -> ext=0x1) MUST immediately revert & set NO_SMS_CAP */
    g_m7b.ClearLog();
    wp_u->Clear();
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    CHECK_7B(g_m7b.Count(kXm7B, 44u) == 1 && g_m7b.Last(kXm7B, 44u, &r44) && strcmp(r44.str1, "0,1") == 0 &&
             g_m7b.Count(kXm7B, 41u) == 1 && g_m7b.Last(kXm7B, 41u, &r41) && r41.i32[5] == 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 0,
             "T3d: post-0x5 carrier revoke ext=0x1 reverts tx44(0,1)+tx41(sms=0)");
    CHECK_7B(wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                   reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) >= 1 &&
             (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0,
             "T3d: post-0x5 carrier revoke sets NO_SMS_CAP");

    /* Step 7: Honest 8s probe timeout on genuine voice-only 5G SA carrier (never sends ext&0x4) */
    inject_ims_reg_info_ind_7b(cli, 0, 0, 0); /* dereg clears probe state -> 0 */
    CHECK_7B(cli.xm_sms_probe_state_[0] == 0, "T3e: IMS dereg resets probe state to 0");
    g_m7b.ClearLog();
    wp_u->Clear();
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1); /* starts new probe=1 */
    CHECK_7B(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1,
             "T3e: fresh 5G SA reg starts probe=1");
    int64_t expire_now = cli.xm_sms_probe_ms_[0] + AidlRadioV3Client::kXmSmsProbeGraceMs + 50;
    g_m7b.ClearLog();
    wp_u->Clear();
    cli.MaybePeriodicRegSync(expire_now);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 3 && cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
             g_m7b.Count(kXm7B, 44u) == 1 && g_m7b.Last(kXm7B, 44u, &r44) && strcmp(r44.str1, "0,1") == 0 &&
             g_m7b.Count(kXm7B, 41u) == 1 && g_m7b.Last(kXm7B, 41u, &r41) && r41.i32[5] == 0 &&
             g_m7b.Count(kXm7B, 39u) == 0 && g_m7b.tx36_hits == 0,
             "T3e: >8s without ext&0x4 honestly reverts to voice-only (probe=3, xm_sms=0, ZERO tx39/tx36)");
    CHECK_7B(wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                   reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) >= 1 &&
             (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0,
             "T3e: expired probe broadcasts NO_SMS_CAP");
    g_vc7b.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK_7B(g_vc7b.last_sms_srv.load() == HRIL_IMS_SRV_INACTIVE &&
             g_vc7b.last_voice_srv.load() == HRIL_IMS_SRV_FULL,
             "T3e: vendor honestly drops SMS=INACTIVE while keeping VOICE=FULL");

    /* Step 8: 4G -> 5G SA handover after IMS already registered with ext=0x1 */
    inject_ims_reg_info_ind_7b(cli, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte); /* camped on 4G CS+PS */
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    g_m7b.ClearLog();
    wp_u->Clear();
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 0 && cli.xm_ims_sms_over_ip_sent_[0] == 0,
             "T3f: on 4G with CS camped, ext=0x1 does NOT trigger 5G SA probe");
    /* Now modem hands over to 5G SA: PS -> NR(20), CS -> NOT_REG(0) via handle_net_resp */
    g_m7b.ClearLog();
    wp_u->Clear();
    struct dijun_sc_hdr40 nh {};
    nh.opcode = DIJUN_RIL_OP_GET_PS_REG_STATUS;
    int32_t s_ps = cli.alloc_pending(-1, nh, nullptr, 0, 2, 0, true);
    int32_t s_cs = cli.alloc_pending(-1, nh, nullptr, 0, 1, 0, true);
    {
        MockParcel7B pps;
        build_resp_info_7b(pps, s_ps, 0);
        build_reg_state_parcel_7b(pps, 1, 20 /* ANDROID NR */);
        pps.pos = 0;
        cli.handle_net_resp(0, 8u, reinterpret_cast<const AParcel *>(&pps));
    }
    {
        MockParcel7B pcs;
        build_resp_info_7b(pcs, s_cs, 0);
        build_reg_state_parcel_7b(pcs, 0, 0 /* UNKNOWN */);
        pcs.pos = 0;
        cli.handle_net_resp(0, 15u, reinterpret_cast<const AParcel *>(&pcs));
    }
    CHECK_7B(cli.cache_ps_reg_[0].radio_technology == kTechNr && cli.cache_cs_reg_[0].reg_status == 0 &&
             cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1 &&
             g_m7b.Count(kXm7B, 44u) == 1 && g_m7b.Count(kXm7B, 41u) == 1 &&
             g_m7b.Count(kXm7B, 39u) == 0 && g_m7b.tx36_hits == 0,
             "T3f: 4G->5G SA handover via handle_net_resp auto-promotes SMS-over-IP with ZERO tx39/tx36");

    /* Step 9 (R2 P0-1): code=17 (imsRegStatusReport type=1) arrives BEFORE code=18 (ext=0x1) on 5G SA:
     * probe MUST STILL arm on code=18 no-op path and honestly revert after >8s without ext&0x4! */
    inject_ims_reg_info_ind_7b(cli, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_m7b.ClearLog();
    wp_u->Clear();
    inject_ims_reg_status_report_7b(cli, 1, 0, 255, 0); /* code=17 first: ext==0 -> pushes sms_over_ip=1 */
    CHECK_7B(cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_sms_probe_state_[0] == 0,
             "T3g: code=17 before code=18 pushes sms_over_ip=1 with ext==0");
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1); /* code=18 ext=0x1 arrives after sent==1 -> MUST arm probe=1! */
    CHECK_7B(cli.xm_sms_probe_state_[0] == 1 && cli.xm_sms_probe_ms_[0] > 0,
             "T3g: code=18(ext=0x1) after code=17 arms 8s probe (state=%u ms=%lld)",
             (unsigned)cli.xm_sms_probe_state_[0], (long long)cli.xm_sms_probe_ms_[0]);
    cli.MaybePeriodicRegSync(cli.xm_sms_probe_ms_[0] + AidlRadioV3Client::kXmSmsProbeGraceMs + 50);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 3 && cli.xm_ims_sms_over_ip_sent_[0] == 0,
             "T3g: code=17-first voice-only carrier honestly reverts after >8s (state=%u xm_sms=%d)",
             (unsigned)cli.xm_sms_probe_state_[0], (int)cli.xm_ims_sms_over_ip_sent_[0]);

    /* Step 10 (R2 P1-4): EPSFB 5G SA (ext=0x5, probe=2) -> 4G call (ext=0x1, xm_sms=0) -> return to 5G SA
     * MUST break secondary self-lock and re-promote sms_over_ip=1! */
    inject_ims_reg_info_ind_7b(cli, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x5); /* confirmed probe=2 */
    CHECK_7B(cli.xm_sms_probe_state_[0] == 2 && cli.xm_ims_sms_over_ip_sent_[0] == 1,
             "T3h: 5G SA confirmed ext=0x5 (probe=2)");
    /* EPSFB drops to 4G LTE CS+PS and modem temporarily reports ext=0x1 */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    CHECK_7B(cli.xm_ims_sms_over_ip_sent_[0] == 0, "T3h: 4G EPSFB ext=0x1 lowers sms_over_ip=0");
    /* Call ends -> return to 5G SA via handle_net_resp (PS=NR, CS=0) */
    g_m7b.ClearLog();
    {
        int32_t s_ps2 = cli.alloc_pending(-1, nh, nullptr, 0, 2, 0, true);
        MockParcel7B pps;
        build_resp_info_7b(pps, s_ps2, 0);
        build_reg_state_parcel_7b(pps, 1, 20 /* NR */);
        pps.pos = 0;
        cli.handle_net_resp(0, 8u, reinterpret_cast<const AParcel *>(&pps));
    }
    {
        int32_t s_cs2 = cli.alloc_pending(-1, nh, nullptr, 0, 1, 0, true);
        MockParcel7B pcs;
        build_resp_info_7b(pcs, s_cs2, 0);
        build_reg_state_parcel_7b(pcs, 0, 0 /* UNKNOWN */);
        pcs.pos = 0;
        cli.handle_net_resp(0, 15u, reinterpret_cast<const AParcel *>(&pcs));
    }
    CHECK_7B(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1 &&
             g_m7b.Count(kXm7B, 44u) == 1 && g_m7b.Count(kXm7B, 41u) == 1 && g_m7b.Count(kXm7B, 39u) == 0,
             "T3h: post-EPSFB 4G->5G SA return breaks secondary self-lock & restores sms_over_ip=1");

    /* Step 11 (R2 P0-2 + P1-2): Non-authoritative refresh NEVER resurrects deregistered IMS;
     * radio power OFF clears cache_xm_ext_info_; explicit SET_IMS_SMS_CONFIG clears probe without false denial */
    inject_ims_reg_info_ind_7b(cli, 0, 0, 0);
    g_m7b.ClearLog();
    wp_u->Clear();
    cli.broadcast_ims_reg_state(0, true, DIJUN_IMS_REG_TECH_NR, true, true /* require_still_registered */);
    CHECK_7B(!cli.cache_ims_reg_[0] && g_m7b.Count(kXm7B, 44u) == 0 && g_m7b.Count(kXm7B, 41u) == 0 &&
             wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                   reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) == 0,
             "T3i: non-authoritative refresh NEVER resurrects deregistered IMS or pushes sms_over_ip=1");
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 1, "T3i: armed probe=1 before radio OFF");
    cli.handle_slot_radio_power_transition(0, false);
    CHECK_7B(cli.cache_xm_ext_info_[0] == 0 && cli.xm_sms_probe_state_[0] == 0 && !cli.cache_ims_reg_[0],
             "T3i: radio power OFF clears cache_xm_ext_info_ and probe state");

    /* Step 12 (R2 P1-2): Explicit SET_IMS_SMS_CONFIG during active probe=1 clears probe cleanly without false denial */
    cli.cache_radio_[0] = 1;
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_7b(cli, 1, 0, 0x1);
    CHECK_7B(cli.xm_sms_probe_state_[0] == 1, "T3j: probe=1 before SET_IMS_SMS_CONFIG");
    {
        struct dijun_ril_req_base sreq {};
        sreq.slot_id = 0;
        sreq.arg0 = 1;
        struct dijun_sc_hdr40 sh {};
        sh.magic = DIJUN_SC_MAGIC;
        sh.version = DIJUN_SC_VERSION;
        sh.opcode = DIJUN_RIL_OP_SET_IMS_SMS_CONFIG;
        sh.seq_id = 399;
        sh.payload_len = sizeof(sreq);
        (void)cli.Dispatch(wp_u->sv[0], sh, reinterpret_cast<const uint8_t *>(&sreq));
    }
    cli.MaybePeriodicRegSync(monotonic_ms() + AidlRadioV3Client::kXmSmsProbeGraceMs + 1000);
    CHECK_7B(cli.cache_ims_sms_cfg_[0] == 1 && cli.xm_sms_probe_state_[0] == 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 1,
             "T3j: explicit SET_IMS_SMS_CONFIG(1) clears probe cleanly without false timeout denial");
    cli.cache_ims_sms_cfg_[0] = -1;

    /* Final T4 invariant check */
    CHECK_7B(g_m7b.tx39_destructive_islast_hits == 0 &&
             g_m7b.trigger_ims_cfg_cmd_hits == 0 &&
             g_m7b.tx36_hits == 0 &&
             g_m7b.setup_ims_cause_65535_hits == 0 &&
             g_m7b.prop_volte_state == 1 &&
             g_m7b.nr_cc == 1,
             "T4: 5G NR SA + VoLTE + tx=39(isLast=0) + ZERO cause=65535 invariants 100%% intact");

    wp_u->Close(*hub_u);
    printf("[PASS] T3+T4: 5G SA deadlock break, OHOS readiness, honest 8s timeout & zero regression verified\n");
}

/* ==================== T5: 4-Thread TSan Concurrency Stress ==================== */
struct Stress7B {
    AidlRadioV3Client *cli;
    int client_fd;
    int tid;
    std::atomic<bool> *stop;
};

static void *tsan_worker_7b(void *arg)
{
    auto *a = static_cast<Stress7B *>(arg);
    for (int i = 0; i < 40 && !a->stop->load(std::memory_order_acquire); ++i) {
        if ((a->tid & 3) == 0) {
            int32_t ext = (i % 3 == 0) ? 0x1 : ((i % 3 == 1) ? 0x5 : 0);
            inject_ims_reg_info_ind_7b(*a->cli, (ext != 0) ? 1 : 0, 0, ext);
        } else if ((a->tid & 3) == 1) {
            dispatch_sms_7b(*a->cli, a->client_fd,
                            (i & 1) ? DIJUN_RIL_OP_SEND_IMS_SMS : DIJUN_RIL_OP_SEND_GSM_SMS,
                            6000u + (uint32_t)i, 9000 + i);
            (void)AidlRadioV3Client::is_sms_unsubmitted_fallback_eligible(40, (i & 1) ? 0 : 3, 331, true);
        } else if ((a->tid & 3) == 2) {
            a->cli->MaybePeriodicRegSync(monotonic_ms() + 10000);
            a->cli->write_ril_status_snapshot(false);
        } else {
            struct dijun_ril_ims_reg_msg rm {};
            rm.base = {0, 0, 0, 0};
            rm.is_registered = (i & 1);
            rm.reg_tech = DIJUN_IMS_REG_TECH_NR;
            rm.srv_status = (i & 1) ? 2 : 0;
            rm.error_code = (i & 2) ? DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP : 0;
            struct dijun_sc_hdr40 h {};
            h.magic = DIJUN_SC_MAGIC;
            h.version = DIJUN_SC_VERSION;
            h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
            h.flags = DIJUN_SC_FLAG_EVT;
            h.payload_len = sizeof(rm);
            dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&rm), sizeof(rm));
        }
    }
    return nullptr;
}

static void test_t5_tsan_concurrency_stress(void)
{
    init_vendor_7b();
    g_m7b.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7B>();
    CHECK_7B(wp_u->Open(*hub_u), "T5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7b(cli, hub_u.get());
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    std::atomic<bool> stop{false};
    pthread_t th[4]{};
    Stress7B args[4]{};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, wp_u->sv[0], i, &stop};
        CHECK_7B(pthread_create(&th[i], nullptr, tsan_worker_7b, &args[i]) == 0,
                 "T5: spawn worker %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        (void)pthread_join(th[i], nullptr);
    }
    int illegal_reg_none_tech = 0;
    {
        struct dijun_sc_hdr40 eh {};
        struct dijun_ril_ims_reg_msg ev_rm {};
        while (wp_u->PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                               reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm))) {
            if (ev_rm.is_registered != 0 && ev_rm.reg_tech == DIJUN_IMS_REG_TECH_NONE) {
                illegal_reg_none_tech++;
            }
        }
    }
    wp_u->Clear();
    wp_u->Close(*hub_u);
    CHECK_7B(g_m7b.tx39_destructive_islast_hits == 0 && g_m7b.tx36_hits == 0 &&
             illegal_reg_none_tech == 0,
             "T5: 4-thread TSan stress kept ZERO destructive tx=39/tx=36 and ZERO illegal (reg=1,tech=NONE) (bad=%d)",
             illegal_reg_none_tech);
    printf("[PASS] T5: 4-thread TSan concurrency stress & wire invariants verified\n");
}

int main(void)
{
    unsetenv("DIJUN_RIL_STATUS_PATH");
    int fd_before = count_open_fds_7b();

    test_t1_strict_route_alignment_xm_sms_zero();
    test_t2_cms_331_single_fallback_and_antidup();
    test_t3_5g_sa_deadlock_breaker_and_framework_readiness();
    test_t5_tsan_concurrency_stress();

    DijunRilVendorShutdown();
    int fd_after = count_open_fds_7b();
    int fd_delta = fd_after - fd_before;
    CHECK_7B(fd_delta == 0, "Global FD hygiene: fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);

    printf("RESULT: PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
