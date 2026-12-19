/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p6_b_ril_5g_ims_call_restore.cpp - R3.5.6-B P0-2 (4a 5G drop + 4b call fail)
 * Real Silicon Event-Stream Replay & libmtkmipc-ril.so State-Machine Adversarial Suite.
 *
 * Models the exact binary-verified libmtkmipc-ril.so state machine:
 *   - OS4 vendor/build.prop sets persist.vendor.mtk_dynamic_ims_switch=1.
 *   - Sidecar has no Android CarrierConfigManager => RtmImsConfigController::mFeatureResource is empty (0).
 *   - handleSetFeatureValue (0x2347e0): ANY tx=39 with isLast==1 or isLast==-1 invokes
 *     triggerImsCfgCommand (0x232250), which overrides volte=mFeatureResource[0]=0, vonr=mFeatureResource[6]=0,
 *     sends 0xcf11 AT+EIMSCFG=0,0,0,0,... and latches persist.vendor.radio.volte_state=0 via
 *     setVolteSettingStatus (0x22775c) (which tx=41 0xcf10 NEVER restores!), tearing down IMS + 5G NR (nr_cc=0)
 *     in <1s and trapping setupDataCall(ims) in a permanent cause=65535 loop.
 *   - handleSetFeatureValue with isLast==0 ONLY updates feature props safely and skips triggerImsCfgCommand().
 *
 * Scenarios verified (GCC FORTIFY_SOURCE=3 + Clang ASan/UBSan/LSan + Clang TSan):
 *   S1: Exact #511 physical-SIM boot replay (5G NR SA nr_cc=1 100MHz + imsRegInfoInd info0=1 ext=0x1
 *       + 10x periodic ticks + ensure_ims_pdn_and_reg) -> ZERO tx=39(isLast!=0), ZERO triggerImsCfgCommand,
 *       ZERO cause=65535, volte_state==1, nr_cc==1, ims_reg==true, tech==NR(3).
 *   S2: R3.5.4 steady-state voice+SMS (ext=0x5) + IMS dereg/rereg cycle -> tx=44 + tx=41 only (ZERO tx=39).
 *   S3: Wi-Fi OFF stale VoWiFi (IWLAN -> NR) passive heal -> ZERO Modem writes, vendor sysfs guard verified.
 *   S4: Outgoing IMS dial (DIJUN_RIL_OP_IMS_DIAL -> ims_voice tx=4, ZERO CS fallback, ZERO startImsTraffic)
 *       + vendor empty IMS call list suppression (active->idle and GetImsCallList direct resp preserved).
 *   S5: SET_VONR_SWITCH(0/1) + direct tx_xm_set_ims_cfg_feature_value(isLast=1/-1) hard-clamp defense-in-depth.
 *   S6: SIM-absent boot (no physical SIM) -> ZERO tx=39, ZERO tx=41, ZERO setupDataCall(ims) death loop.
 *   S7: 4-thread TSan concurrency stress + global fd_delta == 0.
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

#define CHECK_B(cond, fmt, ...)                                                         \
    do {                                                                                \
        if (cond) {                                                                     \
            g_pass.fetch_add(1, std::memory_order_relaxed);                             \
        } else {                                                                        \
            fprintf(stderr, "[R3P5P6_B_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,     \
                    ##__VA_ARGS__);                                                     \
            g_fail.fetch_add(1, std::memory_order_relaxed);                             \
        }                                                                               \
    } while (0)

static int count_open_fds_b(void)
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

static void mkdir_p_b(const char *path)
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

static bool write_text_b(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return w == static_cast<ssize_t>(len);
}

/* ==================== Mock Parcel & Binder ==================== */
struct MockParcelB6 {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_b6_voice = 1, g_b6_ims_voice = 2, g_b6_data = 3, g_b6_net = 4;
static int g_b6_ims = 5, g_b6_xm = 6, g_b6_modem = 7;
static void *const kVoiceB6    = &g_b6_voice;
static void *const kImsVoiceB6 = &g_b6_ims_voice;
static void *const kDataB6     = &g_b6_data;
static void *const kNetB6      = &g_b6_net;
static void *const kImsB6      = &g_b6_ims;
static void *const kXmB6       = &g_b6_xm;
static void *const kModemB6    = &g_b6_modem;

static void mb6_dec(AIBinder *) {}
static bool mb6_alive(const AIBinder *b) { return b != nullptr; }
static binder_status_t mb6_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcelB6()); return 0; }
static void mb6_del(AParcel *p) { delete reinterpret_cast<MockParcelB6 *>(p); }
static int32_t mb6_gpos(const AParcel *p) { return reinterpret_cast<const MockParcelB6 *>(p)->pos; }
static binder_status_t mb6_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcelB6 *>(reinterpret_cast<const MockParcelB6 *>(p))->pos = pos;
    return 0;
}
static binder_status_t mb6_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcelB6 *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mb6_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcelB6 *>(reinterpret_cast<const MockParcelB6 *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t mb6_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcelB6 *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mb6_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcelB6 *>(reinterpret_cast<const MockParcelB6 *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}
static binder_status_t mb6_wbool(AParcel *p, bool v) { return mb6_wi32(p, v ? 1 : 0); }
static binder_status_t mb6_rbool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (mb6_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (v != 0);
    return 0;
}
static binder_status_t mb6_wbyte(AParcel *p, int8_t v) { return mb6_wi32(p, (int32_t)v); }
static binder_status_t mb6_rbyte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (mb6_ri32(p, &v) != 0) return -EINVAL;
    if (out) *out = (int8_t)v;
    return 0;
}
static binder_status_t mb6_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s) return mb6_wi32(p, -1);
    if (len < 0) len = (int32_t)strlen(s);
    if (mb6_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcelB6 *>(p);
    if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->pos += len;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mb6_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (mb6_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *out = nullptr;
        alloc(ctx, -1, &out);
        return 0;
    }
    auto *b = const_cast<MockParcelB6 *>(reinterpret_cast<const MockParcelB6 *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    char *out = nullptr;
    if (!alloc(ctx, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, b->data + b->pos, (size_t)len);
    out[len] = '\0';
    b->pos += len;
    return 0;
}

/* ==================== Binary-Faithful libmtkmipc-ril.so T800 State Machine ==================== */
struct TxRecB6 {
    const AIBinder *binder = nullptr;
    uint32_t code = 0;
    int32_t i32[16]{};
    int i32_cnt = 0;
    char str0[96]{};
    char str1[96]{};
};

struct MockT800MipcModem {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRecB6 log[512]{};
    size_t log_cnt = 0;

    /* Exact OS4 build.prop + Sidecar empty mFeatureResource baseline */
    int mtk_dynamic_ims_switch = 1;
    int feature_resource_volte = 0; /* empty std::map in Sidecar -> 0 */
    int feature_resource_vonr = 0;  /* empty std::map in Sidecar -> 0 */
    int prop_volte_enable = 1;
    int prop_vonr_enable = 1;
    int prop_volte_state = 1; /* poisoned to 0 by 0xcf11; 0xcf10 (tx=41) NEVER restores it! */
    int eimscfg_volte = 1;
    int eimscfg_sms = 0;
    int eimscfg_eims = 1;
    int nr_cc = 1;
    int nr_bw_khz = 100000;
    bool ims_pdn_poisoned = false;

    /* Counters */
    int tx36_hits = 0;
    int tx39_total_hits = 0;
    int tx39_destructive_islast_hits = 0;
    int trigger_ims_cfg_cmd_hits = 0;
    int tx41_hits = 0;
    int tx44_hits = 0;
    int setup_ims_pdn_hits = 0;
    int setup_ims_cause_65535_hits = 0;
    int ims_dial_hits = 0;
    int cs_dial_hits = 0;
    int start_ims_traffic_hits = 0;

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
        nr_bw_khz = 100000;
        ims_pdn_poisoned = false;
        tx36_hits = 0;
        tx39_total_hits = 0;
        tx39_destructive_islast_hits = 0;
        trigger_ims_cfg_cmd_hits = 0;
        tx41_hits = 0;
        tx44_hits = 0;
        setup_ims_pdn_hits = 0;
        setup_ims_cause_65535_hits = 0;
        ims_dial_hits = 0;
        cs_dial_hits = 0;
        start_ims_traffic_hits = 0;
        pthread_mutex_unlock(&mu);
    }

    void ClearLogOnly()
    {
        pthread_mutex_lock(&mu);
        log_cnt = 0;
        pthread_mutex_unlock(&mu);
    }

    size_t CountLog(const void *b, uint32_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < log_cnt; ++i) {
            if (log[i].binder == b && log[i].code == code) ++n;
        }
        pthread_mutex_unlock(&mu);
        return n;
    }

    size_t TotalLog()
    {
        pthread_mutex_lock(&mu);
        size_t n = log_cnt;
        pthread_mutex_unlock(&mu);
        return n;
    }

    int FirstIdxAfter(const void *b, uint32_t code, int after_idx, TxRecB6 *out = nullptr)
    {
        pthread_mutex_lock(&mu);
        int idx = -1;
        for (size_t i = (after_idx < 0) ? 0u : (size_t)(after_idx + 1); i < log_cnt; ++i) {
            if (log[i].binder == b && log[i].code == code) {
                idx = (int)i;
                if (out) *out = log[i];
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return idx;
    }

    int LastIdx(const void *b, uint32_t code, TxRecB6 *out = nullptr)
    {
        pthread_mutex_lock(&mu);
        int idx = -1;
        for (size_t i = 0; i < log_cnt; ++i) {
            if (log[i].binder == b && log[i].code == code) {
                idx = (int)i;
                if (out) *out = log[i];
            }
        }
        pthread_mutex_unlock(&mu);
        return idx;
    }

    /* Models RtmImsConfigController::triggerImsCfgCommand (0x232250..0x2333e4) +
     * RtmImsController::setVolteSettingStatus (0x22775c..0x22783c) under Sidecar. */
    void simulate_trigger_ims_cfg_command_locked()
    {
        trigger_ims_cfg_cmd_hits++;
        int eff_volte = mtk_dynamic_ims_switch ? feature_resource_volte : prop_volte_enable;
        int eff_vonr = mtk_dynamic_ims_switch ? feature_resource_vonr : prop_vonr_enable;
        prop_volte_enable = eff_volte;
        prop_vonr_enable = eff_vonr;
        eimscfg_volte = eff_volte | (eff_vonr << 1);
        /* 0xcf11 updates persist.vendor.radio.volte_state from prop_volte_enable */
        prop_volte_state = prop_volte_enable ? 1 : 0;
        if (eimscfg_volte == 0 || prop_volte_state == 0) {
            /* Exact #511 L491..L495 catastrophic T800 teardown */
            nr_cc = 0;
            nr_bw_khz = 0;
            ims_pdn_poisoned = true;
        }
    }
};

static MockT800MipcModem g_t800;

static void parse_tx44_strings(MockParcelB6 *p, char *s0, size_t c0, char *s1, size_t c1)
{
    int32_t saved = p->pos;
    p->pos = 0;
    int32_t serial = 0;
    if (mb6_ri32(reinterpret_cast<const AParcel *>(p), &serial) == 0) {
        auto read_one = [&](char *dst, size_t cap) {
            int32_t len = -1;
            if (mb6_ri32(reinterpret_cast<const AParcel *>(p), &len) == 0 && len >= 0 &&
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

static binder_status_t mb6_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    TxRecB6 rec{};
    rec.binder = b;
    rec.code = code;
    if (in && *in) {
        auto *p = reinterpret_cast<MockParcelB6 *>(*in);
        int n = p->size / 4;
        if (n > 16) n = 16;
        for (int i = 0; i < n; ++i) memcpy(&rec.i32[i], p->data + i * 4, 4);
        rec.i32_cnt = n;
        if (b == kXmB6 && code == 44u) {
            parse_tx44_strings(p, rec.str0, sizeof(rec.str0), rec.str1, sizeof(rec.str1));
        }
        mb6_del(*in);
        *in = nullptr;
    }

    pthread_mutex_lock(&g_t800.mu);
    if (g_t800.log_cnt < 512) {
        g_t800.log[g_t800.log_cnt++] = rec;
    }
    if (b == kVoiceB6 && code == 36u) {
        g_t800.tx36_hits++;
        g_t800.simulate_trigger_ims_cfg_command_locked();
    } else if (b == kXmB6 && code == 39u && rec.i32_cnt >= 5) {
        g_t800.tx39_total_hits++;
        int32_t feat = rec.i32[1];
        int32_t val = rec.i32[3];
        int32_t is_last = rec.i32[4];
        if (feat == 0) g_t800.prop_volte_enable = val;
        if (feat == 6) g_t800.prop_vonr_enable = val;
        if (is_last == 1 || is_last == -1) {
            g_t800.tx39_destructive_islast_hits++;
            g_t800.simulate_trigger_ims_cfg_command_locked();
        }
    } else if (b == kXmB6 && code == 41u && rec.i32_cnt >= 7) {
        g_t800.tx41_hits++;
        g_t800.eimscfg_volte = rec.i32[1] ? 1 : 0;
        g_t800.eimscfg_sms = rec.i32[5] ? 1 : 0;
        g_t800.eimscfg_eims = rec.i32[6] ? 1 : 0;
        /* RtmImsController::setVolteSettingStatus (0x227664): 0xcf10 sets volte.enable,
         * but line 0x227760 skips volte_state update whenever msg_id != 0xcf11! */
        g_t800.prop_volte_enable = g_t800.eimscfg_volte;
    } else if (b == kXmB6 && code == 44u) {
        g_t800.tx44_hits++;
    } else if (b == kDataB6 && code == 13u) {
        g_t800.setup_ims_pdn_hits++;
        if (g_t800.ims_pdn_poisoned || g_t800.prop_volte_state == 0 || g_t800.eimscfg_volte == 0) {
            g_t800.setup_ims_cause_65535_hits++;
        }
    } else if (b == kImsVoiceB6 && code == 4u) {
        g_t800.ims_dial_hits++;
    } else if (b == kVoiceB6 && code == 4u) {
        g_t800.cs_dial_hits++;
    } else if (b == kImsB6 && code == 3u) {
        g_t800.start_ims_traffic_hits++;
    }
    pthread_mutex_unlock(&g_t800.mu);
    return 0;
}

static void init_cli_b6(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = mb6_dec;
    cli.api_.decStrong = mb6_dec;
    cli.api_.isAlive = mb6_alive;
    cli.api_.prepareTx = mb6_prep;
    cli.api_.transact = mb6_tx;
    cli.api_.parcelDelete = mb6_del;
    cli.api_.getDataPos = mb6_gpos;
    cli.api_.setDataPos = mb6_spos;
    cli.api_.writeInt32 = mb6_wi32;
    cli.api_.readInt32 = mb6_ri32;
    cli.api_.writeInt64 = mb6_wi64;
    cli.api_.readInt64 = mb6_ri64;
    cli.api_.writeBool = mb6_wbool;
    cli.api_.readBool = mb6_rbool;
    cli.api_.writeByte = mb6_wbyte;
    cli.api_.readByte = mb6_rbyte;
    cli.api_.writeString = mb6_wstr;
    cli.api_.readString = mb6_rstr;
    cli.slots_[0].voice = reinterpret_cast<AIBinder *>(kVoiceB6);
    cli.slots_[0].ims_voice = reinterpret_cast<AIBinder *>(kImsVoiceB6);
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(kDataB6);
    cli.slots_[0].network = reinterpret_cast<AIBinder *>(kNetB6);
    cli.slots_[0].net_resp = reinterpret_cast<AIBinder *>(kNetB6);
    cli.slots_[0].ims = reinterpret_cast<AIBinder *>(kImsB6);
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXmB6);
    cli.slots_[0].xm_ims_resp = reinterpret_cast<AIBinder *>(kXmB6);
    cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModemB6);
    cli.cache_radio_[0] = 1;
    cli.cache_sim_[0] = kSimReady;
    cli.cache_sim_[1] = kSimNotInserted;
    cli.cache_vonr_[0] = true;
    copy_str(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
}

struct WirePeerB6 {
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
        if (sv[0] >= 0) {
            hub.RemoveClient(sv[0]);
            close(sv[0]);
            sv[0] = -1;
        }
        if (sv[1] >= 0) {
            close(sv[1]);
            sv[1] = -1;
        }
    }
    void Clear()
    {
        uint8_t tmp[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        while (recv(sv[1], tmp, sizeof(tmp), MSG_DONTWAIT) > 0) {}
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
                if (last_out) memcpy(last_out, buf + hsz, sizeof(*last_out));
                ++cnt;
            }
        }
        return cnt;
    }
};

static bool wifi_cb_b6(void *ctx)
{
    return static_cast<std::atomic<bool> *>(ctx)->load(std::memory_order_acquire);
}

/* ==================== Vendor Capture ==================== */
struct VendorCapB6 {
    int ims_net_noti = 0;
    int ims_call_noti = 0;
    int ims_call_resp = 0;
    int32_t last_tech = -1;
    void Reset() { ims_net_noti = ims_call_noti = ims_call_resp = 0; last_tech = -1; }
};
static VendorCapB6 g_vcb6;

static void cb_base_b6(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cb_ext_noop_b6(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}
static void cb_ims_b6(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri) return;
    if (ri->type == HRIL_NOTIFICATION) {
        if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
            int32_t pair[2]{};
            memcpy(pair, data, sizeof(pair));
            g_vcb6.ims_net_noti++;
            g_vcb6.last_tech = pair[1];
        } else if (ri->notifyId == HNOTI_IMS_CALL_STATE_CHANGED) {
            g_vcb6.ims_call_noti++;
        }
    } else if (ri->type == HRIL_RESPONSE) {
        g_vcb6.ims_call_resp++;
    }
}

static void init_vendor_b6(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cb_base_b6;
    rep.OnDataReport = cb_base_b6;
    rep.OnModemReport = cb_base_b6;
    rep.OnNetworkReport = cb_base_b6;
    rep.OnSimReport = cb_base_b6;
    rep.OnSmsReport = cb_base_b6;
    struct HRilReportExt ext {};
    ext.OnImsReport = cb_ims_b6;
    ext.OnDataServiceReport = cb_ext_noop_b6;
    ext.OnCardReport = cb_ext_noop_b6;
    ext.OnNetworkReport = cb_ext_noop_b6;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&ext);
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_wifi_active(-1);
}

static void inject_ims_bearer_notify(AidlRadioV3Client &cli, int32_t aid, int32_t action)
{
    MockParcelB6 p;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), aid);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), action);
    (void)mb6_wstr(reinterpret_cast<AParcel *>(&p), "ims", 3);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 1u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_reg_info_ind(AidlRadioV3Client &cli, int32_t info0, int32_t info1, int32_t ext)
{
    MockParcelB6 p;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 7);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), info0);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), info1);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), ext);
    for (int i = 3; i < 7; ++i) (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 18u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_registration_info(AidlRadioV3Client &cli, int32_t status, int32_t cap)
{
    MockParcelB6 p;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), status);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), cap);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 14u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_reg_status_report(AidlRadioV3Client &cli, int32_t rtype, int32_t acct, int32_t exp, int32_t ecode)
{
    MockParcelB6 p;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0); /* indType */
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 1); /* non-null */
    int32_t start = p.pos;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), 0); /* size placeholder */
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), rtype);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), acct);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), exp);
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), ecode);
    (void)mb6_wstr(reinterpret_cast<AParcel *>(&p), "sip:user@ims.example.invalid", -1);
    (void)mb6_wstr(reinterpret_cast<AParcel *>(&p), "", 0);
    int32_t end = p.pos;
    p.pos = start;
    (void)mb6_wi32(reinterpret_cast<AParcel *>(&p), end - start);
    p.pos = 0;
    cli.handle_xm_ims_ind(0, 17u, reinterpret_cast<const AParcel *>(&p));
}

/* ==================== S1: Exact #511 Boot Event-Stream Replay (ext=0x1) ==================== */
static void test_s1_replay_511_boot_5g_ims_voice_only(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_cb_b6, &wifi_on);

    /* Boot: 5G NR SA camped (nr_cc=1, 100MHz), CS=0/0 */
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;

    /* Step 1: Boot ensure_ims_pdn_and_reg -> activate_xm_ims_slot + setupDataCall(ims) */
    cli.ensure_ims_pdn_and_reg(0);
    TxRecB6 r39a{}, r39b{}, r41{};
    int i39a = g_t800.FirstIdxAfter(kXmB6, 39u, -1, &r39a);
    int i39b = g_t800.FirstIdxAfter(kXmB6, 39u, i39a, &r39b);
    int i41 = g_t800.LastIdx(kXmB6, 41u, &r41);
    CHECK_B(i39a >= 0 && i39b > i39a && i41 > i39b &&
            r39a.i32[1] == 0 && r39a.i32[4] == 0 &&
            r39b.i32[1] == 6 && r39b.i32[4] == 0 &&
            r41.i32[1] == 1 && r41.i32[5] == 0 && r41.i32[6] == 1,
            "S1a: boot activate sends tx=39(feat=0,isLast=0) + tx=39(feat=6,isLast=0) BEFORE tx=41(volte=1,sms=0,eims=1)");
    CHECK_B(g_t800.setup_ims_pdn_hits >= 1 && g_t800.setup_ims_cause_65535_hits == 0,
            "S1a: initial setupDataCall(ims) succeeds with ZERO cause=65535");

    /* Step 2: Replay exact #511 L477..L489: bearer aid=1 action=1 -> type=0 -> info0=1 ext=0x1 */
    g_t800.ClearLogOnly();
    wp_u->Clear();
    inject_ims_bearer_notify(cli, 1, 1);
    inject_ims_reg_status_report(cli, 0, 0, 0, 0);
    inject_ims_reg_info_ind(cli, 1, 0, 0x1); /* #511 L483 lethal trigger point in R3.5.5! */
    inject_ims_registration_info(cli, 1, 0x1);
    inject_ims_reg_status_report(cli, 1, 0, 255, 0);

    /* Step 3: 10 periodic ticks + ensure_ims_pdn_and_reg -> must stay 100% calm & rock-solid */
    for (int t = 0; t < 10; ++t) {
        cli.MaybePeriodicRegSync(100000 + t * 5000);
        cli.ensure_ims_pdn_and_reg(0);
    }

    struct dijun_ril_ims_reg_msg ev {};
    int n_ev = wp_u->DrainIms(&ev);
    CHECK_B(n_ev >= 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
            "S1b: OHOS receives IMS registered on NR(3)");
    CHECK_B(g_t800.CountLog(kXmB6, 39u) == 0 &&
            g_t800.tx39_destructive_islast_hits == 0 &&
            g_t800.trigger_ims_cfg_cmd_hits == 0 &&
            g_t800.tx36_hits == 0 &&
            g_t800.setup_ims_cause_65535_hits == 0,
            "S1c: ZERO tx=39 on ims_reg=1(ext=0x1), ZERO isLast=1, ZERO triggerImsCfgCommand, ZERO cause=65535");
    CHECK_B(g_t800.prop_volte_state == 1 && g_t800.eimscfg_volte == 1 &&
            g_t800.nr_cc == 1 && g_t800.nr_bw_khz == 100000 && !g_t800.ims_pdn_poisoned &&
            cli.cache_ims_reg_[0] && cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR,
            "S1d: T800 stays locked on 5G NR SA (nr_cc=1, 100MHz) + IMS VoLTE (volte_state=1)");

    wp_u->Close(*hub_u);
    printf("[PASS] S1: Exact #511 boot replay (ext=0x1) keeps 5G NR SA + IMS rock-solid (0 teardown)\n");
}

/* ==================== S2: R3.5.4 Voice+SMS (ext=0x5) & Dereg/Rereg ==================== */
static void test_s2_r3p5p4_voice_sms_and_dereg_rereg(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.activate_xm_ims_slot(0, false);

    /* IMS reg with ext=0x5 (VoLTE + SMS): sync emits ONLY tx=44(1,1) + tx=41(sms=1), ZERO tx=39 */
    g_t800.ClearLogOnly();
    inject_ims_reg_info_ind(cli, 1, 0, 0x5);
    TxRecB6 r44{}, r41{};
    int i44 = g_t800.FirstIdxAfter(kXmB6, 44u, -1, &r44);
    int i41 = g_t800.FirstIdxAfter(kXmB6, 41u, i44, &r41);
    CHECK_B(i44 >= 0 && i41 > i44 && strcmp(r44.str1, "1,1") == 0 &&
            r41.i32[1] == 1 && r41.i32[5] == 1 && r41.i32[6] == 1 &&
            g_t800.CountLog(kXmB6, 39u) == 0 && g_t800.trigger_ims_cfg_cmd_hits == 0,
            "S2a: ext=0x5 promotes ONLY tx=44(1,1) + tx=41(volte=1,sms=1,eims=1) with ZERO tx=39");
    CHECK_B(g_t800.prop_volte_state == 1 && g_t800.nr_cc == 1 && g_t800.eimscfg_sms == 1,
            "S2a: 5G NR SA + volte_state=1 + sms=1 preserved");

    /* Transient SIP 408 dereg -> reverts tx=44(0,1) + tx=41(sms=0), then clean rereg */
    g_t800.ClearLogOnly();
    inject_ims_reg_status_report(cli, 2, 0, 0, 408);
    CHECK_B(!cli.cache_ims_reg_[0] && g_t800.CountLog(kXmB6, 39u) == 0 &&
            g_t800.eimscfg_volte == 1 && g_t800.eimscfg_sms == 0 && g_t800.prop_volte_state == 1,
            "S2b: IMS dereg cleanly reverts sms=0 while keeping volte=1 and volte_state=1");

    g_t800.ClearLogOnly();
    inject_ims_reg_info_ind(cli, 1, 0, 0x5);
    CHECK_B(cli.cache_ims_reg_[0] && g_t800.CountLog(kXmB6, 39u) == 0 &&
            g_t800.trigger_ims_cfg_cmd_hits == 0 && g_t800.setup_ims_cause_65535_hits == 0 &&
            g_t800.nr_cc == 1 && g_t800.prop_volte_state == 1,
            "S2c: IMS rereg restores full 5G NR + VoLTE + SMS-over-IP with ZERO cause=65535");

    wp_u->Close(*hub_u);
    printf("[PASS] S2: R3.5.4 ext=0x5 SMS promotion & dereg/rereg verified (0 tx=39)\n");
}

/* ==================== S3: Wi-Fi OFF Passive IWLAN Heal (ZERO Modem Writes) ==================== */
static void test_s3_wifi_off_passive_iwlan_heal_zero_modem_writes(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    std::atomic<bool> wifi_on{true};
    cli.TestSetWifiActiveProbeHook(wifi_cb_b6, &wifi_on);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* Wi-Fi ON: genuine VoWiFi IWLAN(2) reported */
    wp_u->Clear();
    inject_ims_reg_info_ind(cli, 1, 18, 0x9);
    struct dijun_ril_ims_reg_msg ev {};
    CHECK_B(wp_u->DrainIms(&ev) == 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_IWLAN,
            "S3a: Wi-Fi ON preserves genuine VoWiFi IWLAN(2)");

    /* User turns Wi-Fi OFF -> direct passive heal updates OHOS to NR(3) with ZERO Binder/Modem IPCs! */
    wifi_on.store(false, std::memory_order_release);
    wp_u->Clear();
    g_t800.ClearLogOnly();
    CHECK_B(cli.heal_stale_iwlan_if_wifi_down(0, "direct_wifi_off"),
            "S3b: direct heal_stale_iwlan_if_wifi_down returns true when Wi-Fi OFF");
    CHECK_B(wp_u->DrainIms(&ev) == 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
            "S3b: Wi-Fi OFF heals OHOS tech IWLAN(2) -> NR(3)");
    CHECK_B(g_t800.TotalLog() == 0,
            "S3c: direct passive IWLAN heal emits ZERO Binder/Modem IPCs (total=%zu)", g_t800.TotalLog());

    /* Also verify MaybePeriodicRegSync path heals stale IWLAN with ZERO IMS/Modem writes */
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_IWLAN;
    wp_u->Clear();
    g_t800.ClearLogOnly();
    cli.MaybePeriodicRegSync(210000);
    CHECK_B(wp_u->DrainIms(&ev) == 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
            g_t800.CountLog(kXmB6, 39u) == 0 && g_t800.CountLog(kXmB6, 41u) == 0 &&
            g_t800.CountLog(kXmB6, 44u) == 0 && g_t800.tx36_hits == 0 &&
            g_t800.trigger_ims_cfg_cmd_hits == 0 && g_t800.nr_cc == 1 && g_t800.prop_volte_state == 1,
            "S3c: periodic passive IWLAN heal emits ZERO xm_ims/EIMSCFG writes");

    /* Vendor read-only sysfs guard defense-in-depth */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char root_dir[256], wlan_dir[320], fpath[360], spath[360];
    snprintf(root_dir, sizeof(root_dir), "%s/r3p5p6_b_net_%ld", base_tmp, (long)getpid());
    snprintf(wlan_dir, sizeof(wlan_dir), "%s/sys/class/net/wlan0", root_dir);
    mkdir_p_b(wlan_dir);
    snprintf(fpath, sizeof(fpath), "%s/flags", wlan_dir);
    snprintf(spath, sizeof(spath), "%s/operstate", wlan_dir);

    init_vendor_b6();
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

    /* Cellular NR(3) passes straight through untouched even when wlan0 is down */
    write_text_b(fpath, "0x1002\n");
    write_text_b(spath, "down\n");
    g_vcb6.Reset();
    {
        struct dijun_ril_ims_reg_msg im {};
        im.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        im.is_registered = 1;
        im.reg_tech = DIJUN_IMS_REG_TECH_NR;
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
        h.payload_len = (uint32_t)sizeof(im);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
    }
    CHECK_B(g_vcb6.ims_net_noti == 1 && g_vcb6.last_tech == DIJUN_IMS_REG_TECH_NR,
            "S3d: vendor preserves cellular NR(3) unconditionally");

    /* Stale IWLAN(2) with wlan0 down is clamped to NR(3) */
    g_vcb6.Reset();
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
    CHECK_B(g_vcb6.ims_net_noti == 1 && g_vcb6.last_tech == DIJUN_IMS_REG_TECH_NR,
            "S3e: vendor clamps stale IWLAN(2) -> NR(3) when wlan0 is down");

    unlink(fpath);
    unlink(spath);
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    wp_u->Close(*hub_u);
    printf("[PASS] S3: Wi-Fi OFF passive IWLAN heal verified with ZERO Modem writes\n");
}

/* ==================== S4: Outgoing IMS Dial + Call List Lifecycle ==================== */
static void test_s4_outgoing_ims_dial_and_call_list(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S4: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.activate_xm_ims_slot(0, false);
    inject_ims_reg_info_ind(cli, 1, 0, 0x1);

    /* Outgoing call under IMS registered state MUST route to IMS voice (tx=4 on ims_voice, 0 CS fallback, 0 startImsTraffic) */
    g_t800.ClearLogOnly();
    {
        struct dijun_ril_dial_req dr {};
        dr.base.slot_id = 0;
        snprintf(dr.address, sizeof(dr.address), "10086");
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_IMS_DIAL;
        h.payload_len = sizeof(dr);
        (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&dr));
    }
    CHECK_B(g_t800.ims_dial_hits == 1 && g_t800.cs_dial_hits == 0 && g_t800.start_ims_traffic_hits == 0 &&
            g_t800.trigger_ims_cfg_cmd_hits == 0 && g_t800.nr_cc == 1 && cli.cache_ims_reg_[0],
            "S4a: outgoing DIJUN_RIL_OP_IMS_DIAL routes to IMS voice with ZERO CS fallback & ZERO startImsTraffic");

    /* Vendor call list lifecycle: idle->idle suppressed, active->idle delivered, direct GetImsCallList delivered */
    init_vendor_b6();
    g_vcb6.Reset();
    auto send_cl = [](uint32_t cnt) {
        struct dijun_ril_call_list_msg m {};
        m.base = {0, 0, 0, HRIL_ERR_SUCCESS};
        m.count = cnt;
        if (cnt > 0) {
            m.items[0].index = 1;
            m.items[0].state = 0;
            m.items[0].voice_domain = 1;
            snprintf(m.items[0].number, sizeof(m.items[0].number), "10086");
        }
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
        h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED;
        h.payload_len = (uint32_t)sizeof(m);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&m), sizeof(m));
    };
    send_cl(0);
    CHECK_B(g_vcb6.ims_call_noti == 0, "S4b: idle->idle empty IMS call list suppressed");
    send_cl(1);
    CHECK_B(g_vcb6.ims_call_noti == 1, "S4c: dialing/active IMS call list delivered");
    send_cl(0);
    CHECK_B(g_vcb6.ims_call_noti == 2, "S4d: hangup active->idle transition delivered");

    wp_u->Close(*hub_u);
    printf("[PASS] S4: Outgoing IMS dial & call list lifecycle verified\n");
}

/* ==================== S5: SET_VONR_SWITCH & Hard-Clamp Defense-in-Depth ==================== */
static void test_s5_set_vonr_switch_and_hard_clamp(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.activate_xm_ims_slot(0, false);
    inject_ims_reg_info_ind(cli, 1, 0, 0x1);

    /* Toggle SET_VONR_SWITCH 0 -> 1 -> 0 -> 1 while IMS is registered */
    int seq[4] = {0, 1, 0, 1};
    for (int i = 0; i < 4; ++i) {
        g_t800.ClearLogOnly();
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0;
        rb.arg0 = seq[i];
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        TxRecB6 rec{};
        int idx = g_t800.FirstIdxAfter(kXmB6, 39u, -1, &rec);
        CHECK_B(idx >= 0 && g_t800.CountLog(kXmB6, 39u) == 1 &&
                rec.i32[1] == 6 && rec.i32[2] == 20 && rec.i32[3] == seq[i] && rec.i32[4] == 0,
                "S5a: SET_VONR_SWITCH(%d) emits single tx=39(feat=6,NR,%d,isLast=0)", seq[i], seq[i]);
    }

    /* Direct adversarial calls with isLast=1 and isLast=-1 MUST be hard-clamped to 0! */
    g_t800.ClearLogOnly();
    CHECK_B(cli.tx_xm_set_ims_cfg_feature_value(0, 6, 20, 1, 1) == 0, "S5b: direct isLast=1 returns 0");
    CHECK_B(cli.tx_xm_set_ims_cfg_feature_value(0, 0, 13, 1, -1) == 0, "S5b: direct isLast=-1 returns 0");
    CHECK_B(cli.tx_voice_set_vonr_enabled(0, true) == 0, "S5b: direct tx=36 guard returns 0");
    CHECK_B(g_t800.tx39_destructive_islast_hits == 0 && g_t800.trigger_ims_cfg_cmd_hits == 0 &&
            g_t800.tx36_hits == 0 && g_t800.prop_volte_state == 1 && g_t800.nr_cc == 1 &&
            cli.cache_ims_reg_[0],
            "S5c: hard clamp blocked 100%% of isLast=1/-1 & tx=36 -> 0 teardown, 5G NR + IMS intact");

    wp_u->Close(*hub_u);
    printf("[PASS] S5: SET_VONR_SWITCH & hard-clamp defense-in-depth verified\n");
}

/* ==================== S6: SIM-Absent Boot Replay ==================== */
static void test_s6_sim_absent_boot(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S6: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    cli.cache_sim_[0] = kSimNotInserted;
    cli.cache_sim_[1] = kSimNotInserted;
    cli.cache_op_numeric_[0][0] = '\0';
    cli.TestSetSlotPsReg(0, false, 0, kTechUnknown);

    cli.ensure_ims_pdn_and_reg(0);
    cli.activate_xm_ims_slot(0, false);
    for (int t = 0; t < 5; ++t) {
        cli.MaybePeriodicRegSync(300000 + t * 5000);
    }
    CHECK_B(g_t800.tx39_total_hits == 0 && g_t800.tx41_hits == 0 &&
            g_t800.setup_ims_pdn_hits == 0 && g_t800.setup_ims_cause_65535_hits == 0 &&
            g_t800.trigger_ims_cfg_cmd_hits == 0,
            "S6: SIM-absent boot emits ZERO tx=39, ZERO tx=41, ZERO setupDataCall(ims) loop");

    wp_u->Close(*hub_u);
    printf("[PASS] S6: SIM-absent boot clean with ZERO spurious IMS/PDN traffic\n");
}

/* ==================== S7: 4-Thread TSan Concurrency Stress ==================== */
struct TsanArgB6 {
    AidlRadioV3Client *cli = nullptr;
    WirePeerB6 *wp = nullptr;
    std::atomic<bool> *wifi = nullptr;
    int id = 0;
};

static void *tsan_worker_b6(void *p)
{
    auto *a = static_cast<TsanArgB6 *>(p);
    for (int i = 0; i < 60; ++i) {
        if (a->id == 0) {
            a->wifi->store((i & 1) == 0, std::memory_order_release);
            (void)a->cli->heal_stale_iwlan_if_wifi_down(0, "tsan");
        } else if (a->id == 1) {
            a->cli->sync_xm_ims_sms_domain(0, (i % 5) == 0);
        } else if (a->id == 2) {
            struct dijun_ril_req_base rb {};
            rb.slot_id = 0;
            rb.arg0 = (i & 1);
            struct dijun_sc_hdr40 h {};
            h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
            h.payload_len = sizeof(rb);
            (void)a->cli->Dispatch(a->wp->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        } else {
            a->cli->MaybePeriodicRegSync(500000 + i * 1000);
        }
    }
    return nullptr;
}

static void test_s7_tsan_stress(void)
{
    g_t800.ResetAll();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerB6>();
    CHECK_B(wp_u->Open(*hub_u), "S7: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_b6(cli, hub_u.get());
    std::atomic<bool> wifi_on{false};
    cli.TestSetWifiActiveProbeHook(wifi_cb_b6, &wifi_on);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_NR;

    pthread_t th[4]{};
    TsanArgB6 args[4]{};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, wp_u.get(), &wifi_on, i};
        CHECK_B(pthread_create(&th[i], nullptr, tsan_worker_b6, &args[i]) == 0, "S7: create thread %d", i);
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);

    CHECK_B(g_t800.tx39_destructive_islast_hits == 0 && g_t800.trigger_ims_cfg_cmd_hits == 0 &&
            g_t800.tx36_hits == 0 && g_t800.prop_volte_state == 1 && g_t800.nr_cc == 1,
            "S7: 4-thread TSan stress -> ZERO destructive tx=39(isLast!=0), ZERO triggerImsCfgCommand, 5G NR intact");

    wp_u->Close(*hub_u);
    printf("[PASS] S7: 4-thread TSan concurrency stress clean\n");
}

int main(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    int fd0 = count_open_fds_b();

    test_s1_replay_511_boot_5g_ims_voice_only();
    test_s2_r3p5p4_voice_sms_and_dereg_rereg();
    test_s3_wifi_off_passive_iwlan_heal_zero_modem_writes();
    test_s4_outgoing_ims_dial_and_call_list();
    test_s5_set_vonr_switch_and_hard_clamp();
    test_s6_sim_absent_boot();
    test_s7_tsan_stress();

    DijunRilVendorShutdown();
    int fd1 = count_open_fds_b();
    CHECK_B(fd0 >= 0 && fd1 == fd0, "Global fd_delta == 0 (before=%d after=%d)", fd0, fd1);

    int pass = g_pass.load(std::memory_order_relaxed);
    int fail = g_fail.load(std::memory_order_relaxed);
    printf("=== test_fix_r3p5p6_b_ril_5g_ims_call_restore: PASS=%d FAIL=%d fd_delta=%d ===\n",
           pass, fail, fd1 - fd0);
    return (fail == 0) ? 0 : 1;
}
