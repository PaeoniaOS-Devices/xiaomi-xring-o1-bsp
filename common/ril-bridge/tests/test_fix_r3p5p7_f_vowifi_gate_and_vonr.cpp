/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p7_f_vowifi_gate_and_vonr.cpp - R3.5.7-F (1b VoWiFi ePDG Gate,
 * CallUI imsDomain Parity & Safe VoNR AT+EIMSCFG=3 via IXmRadioM::sendRequestStrings)
 * Adversarial & TSan Verification Suite.
 *
 * Scenarios verified (GCC FORTIFY_SOURCE=3 + Clang ASan/UBSan/LSan + Clang TSan):
 *   T1: Dual-layer VoWiFi ePDG/IWLAN tunnel gate (vendor_sanitize_ims_tech & probe_wifi_iwlan_active):
 *       - wlan0 UP+IP alone (no epdgN / iwlanN / rmnet_ims_wifiN) MUST BLOCK IWLAN -> NR(3)/LTE(1).
 *       - epdg0 DOWN, carrier=0, operstate=down, operstate=unknown without carrier=1, decoy names -> BLOCKED.
 *       - Genuine epdg0 (operstate=up OR operstate=unknown+carrier=1), iwlan0, rmnet_ims_wifi0 -> ALLOWED.
 *       - wlan0 DOWN + stale epdg0 UP -> BLOCKED.
 *       - heal_stale_iwlan_if_wifi_down() passively heals IWLAN->NR when wlan0 UP lacks ePDG (0 Modem IPCs).
 *   T2: HMOS 207.0.0.115 CallUI.hap HRilImsCallInfo.imsDomain (+0x44) & VendorImsGetDomain parity:
 *       - LTE -> callDomain=2(PS), imsDomain=0(VOLTE), GetImsDomain=0 (NEVER 1=VOWIFI!).
 *       - NR  -> callDomain=2(PS), imsDomain=2(VONR),  GetImsDomain=2 (NEVER 1=VOWIFI!).
 *       - Spurious IWLAN with wlan0 UP only -> clamped to 2(VONR)/0(VOLTE), NEVER 1(VOWIFI).
 *       - Genuine IWLAN with wlan0 UP + epdg0 UP -> imsDomain=1(VOWIFI), GetImsDomain=1.
 *   T3: Safe VoNR commit state machine on Mock T800 MIPC Modem:
 *       - activate_xm_ims_slot: tx=44 -> tx=39(isLast=0)x2 -> tx=41(1,0,0,0,0,1) -> IXmRadioM tx=12("AT+EIMSCFG=3,0,0,0,0,1","").
 *       - ZERO tx=39(isLast!=0), ZERO tx=36, ZERO triggerImsCfgCommand, volte_state==1, nr_cc==1.
 *       - IXmRadioMResponse(code=7, err=0) promotes vonr_tx ok=1, vonr_at=1, Modem eimscfg_volte==3.
 *       - 5G SA SMS promote (sync_xm_ims_sms_domain): tx=44(1,1) -> tx=41(1,0,0,0,1,1) -> tx=12("AT+EIMSCFG=3,0,0,0,1,1").
 *       - SET_VONR_SWITCH(0 -> 1): 0 steps Modem 3->1 via tx=41; 1 re-elevates 1->3 via tx=12 (0 tx=36 / isLast!=0).
 *       - Circuit-breaker on code=7 radio_err!=0: latches vonr_at=-1, keeps tx=41 VoLTE baseline, stops retries.
 *       - Env kill-switch DIJUN_RIL_VONR_OEM_AT=0 suppresses tx=12 cleanly; SIM absent emits 0 IPCs.
 *   T4: operator_config.json 39-key invariant (ut_prefer_vowifi_when_vowifi_registered=false, 0 bloat).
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
void dijun_ril_vendor_test_nr_ca_reset(void);
void dijun_ril_vendor_test_set_wifi_active(int state);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK_7F(cond, fmt, ...)                                                        \
    do {                                                                                \
        if (cond) {                                                                     \
            g_pass.fetch_add(1, std::memory_order_relaxed);                             \
        } else {                                                                        \
            fprintf(stderr, "[R3P5P7_F_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,     \
                    ##__VA_ARGS__);                                                     \
            g_fail.fetch_add(1, std::memory_order_relaxed);                             \
        }                                                                               \
    } while (0)

static int count_open_fds_7f(void)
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

static void mkdir_p_7f(const char *path)
{
    char tmp[320]{};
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

static bool write_file_7f(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t len = strlen(txt);
    ssize_t w = (len > 0) ? write(fd, txt, len) : 0;
    close(fd);
    return w == (ssize_t)len;
}

static void rm_tree_7f(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) {
        (void)unlink(dir);
        return;
    }
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512]{};
        snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        struct stat st {};
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_7f(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(dir);
}

/* ==================== Mock Parcel & T800 MIPC Modem ==================== */
struct MockParcel7F {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

struct RefBinder7F {
    uint32_t magic = 0x52454637u;
    int kind = 0; /* 1..9 */
    bool is_heap = false;
    std::atomic<int> refs{1};
};

static RefBinder7F g_7f_voice{0x52454637u, 1, false, {1}};
static RefBinder7F g_7f_ims_voice{0x52454637u, 2, false, {1}};
static RefBinder7F g_7f_data{0x52454637u, 3, false, {1}};
static RefBinder7F g_7f_net{0x52454637u, 4, false, {1}};
static RefBinder7F g_7f_ims{0x52454637u, 5, false, {1}};
static RefBinder7F g_7f_xm{0x52454637u, 6, false, {1}};
static RefBinder7F g_7f_modem{0x52454637u, 7, false, {1}};
static RefBinder7F g_7f_msg{0x52454637u, 8, false, {1}};
static RefBinder7F g_7f_mradio{0x52454637u, 9, false, {1}};
static void *const kVoice7F    = &g_7f_voice;
static void *const kImsVoice7F = &g_7f_ims_voice;
static void *const kData7F     = &g_7f_data;
static void *const kNet7F      = &g_7f_net;
static void *const kIms7F      = &g_7f_ims;
static void *const kXm7F       = &g_7f_xm;
static void *const kModem7F    = &g_7f_modem;
static void *const kMsg7F      = &g_7f_msg;
static void *const kMradio7F   = &g_7f_mradio;

static void m7f_inc(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinder7F *>(b);
    rb->refs.fetch_add(1, std::memory_order_relaxed);
}
static void m7f_dec(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinder7F *>(b);
    if (rb->is_heap && rb->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        delete rb;
    }
}
static bool m7f_alive(const AIBinder *b)
{
    if (!b) return false;
    const auto *rb = reinterpret_cast<const RefBinder7F *>(b);
    return rb->magic == 0x52454637u && rb->refs.load(std::memory_order_acquire) > 0;
}
static binder_status_t m7f_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcel7F()); return 0; }
static void m7f_del(AParcel *p) { delete reinterpret_cast<MockParcel7F *>(p); }
static int32_t m7f_gpos(const AParcel *p) { return reinterpret_cast<const MockParcel7F *>(p)->pos; }
static binder_status_t m7f_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcel7F *>(reinterpret_cast<const MockParcel7F *>(p))->pos = pos;
    return 0;
}
static binder_status_t m7f_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcel7F *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7f_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcel7F *>(reinterpret_cast<const MockParcel7F *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t m7f_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcel7F *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7f_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcel7F *>(reinterpret_cast<const MockParcel7F *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}
static binder_status_t m7f_wbool(AParcel *p, bool v) { return m7f_wi32(p, v ? 1 : 0); }
static binder_status_t m7f_rbool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (m7f_ri32(p, &v) != 0) return -EINVAL;
    *out = (v != 0);
    return 0;
}
static binder_status_t m7f_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s || len < 0) return m7f_wi32(p, -1);
    if (m7f_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcel7F *>(p);
    if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->pos += len;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t m7f_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (m7f_ri32(p, &len) != 0) return -EINVAL;
    auto *b = const_cast<MockParcel7F *>(reinterpret_cast<const MockParcel7F *>(p));
    if (len < 0) return 0;
    if (b->pos + len > b->size) return -EINVAL;
    char *dst = nullptr;
    if (!alloc(ctx, len + 1, &dst) || !dst) return -ENOMEM;
    if (len > 0) memcpy(dst, b->data + b->pos, (size_t)len);
    dst[len] = '\0';
    b->pos += len;
    return 0;
}

struct TxRec7F {
    void *binder = nullptr;
    transaction_code_t code = 0;
    int32_t i32[8]{};
    int32_t i32_n = 0;
    char s0[96]{};
    char s1[96]{};
    int32_t str_arr_cnt = -1;
    int32_t client_id = -1;
};

struct MockT800Modem7F {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRec7F log[256]{};
    size_t n = 0;

    int mtk_dynamic_ims_switch = 1;
    int feature_resource_volte = 0;
    int feature_resource_vonr = 0;
    int prop_volte_enable = 1;
    int prop_vonr_enable = 1;
    int prop_volte_state = 1;
    int eimscfg_volte = 0; /* 0=off, 1=VoLTE, 3=VoLTE|VoNR */
    int eimscfg_sms = 0;
    int eimscfg_eims = 0;
    int nr_cc = 1;

    int tx39_destructive_islast_hits = 0;
    int tx36_hits = 0;
    int trigger_ims_cfg_cmd_hits = 0;
    int tx12_hits = 0;
    int tx41_hits = 0;
    int tx44_hits = 0;
    int32_t last_tx12_serial = 0;
    char last_tx12_cmd[96]{};
    bool fail_tx12_transport = false;
    bool fail_tx39_transport = false;
    bool fail_tx41_transport = false;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        mtk_dynamic_ims_switch = 1;
        feature_resource_volte = 0;
        feature_resource_vonr = 0;
        prop_volte_enable = 1;
        prop_vonr_enable = 1;
        prop_volte_state = 1;
        eimscfg_volte = 0;
        eimscfg_sms = 0;
        eimscfg_eims = 0;
        nr_cc = 1;
        tx39_destructive_islast_hits = 0;
        tx36_hits = 0;
        trigger_ims_cfg_cmd_hits = 0;
        tx12_hits = 0;
        tx41_hits = 0;
        tx44_hits = 0;
        last_tx12_serial = 0;
        last_tx12_cmd[0] = '\0';
        fail_tx12_transport = false;
        fail_tx39_transport = false;
        fail_tx41_transport = false;
        pthread_mutex_unlock(&mu);
    }

    void ClearLogOnly()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        pthread_mutex_unlock(&mu);
    }

    void SimTriggerImsCfgLocked()
    {
        trigger_ims_cfg_cmd_hits++;
        int eff_volte = mtk_dynamic_ims_switch ? feature_resource_volte : prop_volte_enable;
        int eff_vonr = mtk_dynamic_ims_switch ? feature_resource_vonr : prop_vonr_enable;
        prop_volte_enable = eff_volte;
        prop_vonr_enable = eff_vonr;
        eimscfg_volte = eff_volte | (eff_vonr << 1);
        eimscfg_eims = (eff_volte || eff_vonr) ? 1 : 0;
        prop_volte_state = eff_volte ? 1 : 0;
        if (!prop_volte_state) nr_cc = 0;
    }

    int FirstIdxAfter(void *binder, transaction_code_t code, int after_idx, TxRec7F *out = nullptr)
    {
        pthread_mutex_lock(&mu);
        int found = -1;
        for (size_t i = (after_idx < 0) ? 0u : (size_t)(after_idx + 1); i < n; ++i) {
            if (log[i].binder == binder && log[i].code == code) {
                found = (int)i;
                if (out) *out = log[i];
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return found;
    }

    int Count(void *binder, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        int c = 0;
        for (size_t i = 0; i < n; ++i) {
            if (log[i].binder == binder && log[i].code == code) c++;
        }
        pthread_mutex_unlock(&mu);
        return c;
    }

    int32_t GetLastTx12Serial()
    {
        pthread_mutex_lock(&mu);
        int32_t s = last_tx12_serial;
        pthread_mutex_unlock(&mu);
        return s;
    }
};

static MockT800Modem7F g_m7f;

static bool read_len_str_7f(const uint8_t *buf, int32_t sz, int32_t &off, char *out, size_t cap)
{
    if (off + 4 > sz) return false;
    int32_t len = -1;
    memcpy(&len, buf + off, 4);
    off += 4;
    if (len < 0) {
        if (cap > 0) out[0] = '\0';
        return true;
    }
    if (off + len > sz) return false;
    size_t cp = ((size_t)len < cap - 1u) ? (size_t)len : (cap - 1u);
    if (cp > 0) memcpy(out, buf + off, cp);
    out[cp] = '\0';
    off += len;
    return true;
}

static binder_status_t m7f_transact(AIBinder *b, transaction_code_t code, AParcel **in_p, AParcel **out_p, binder_flags_t)
{
    if (out_p) *out_p = nullptr;
    MockParcel7F *p = (in_p && *in_p) ? reinterpret_cast<MockParcel7F *>(*in_p) : nullptr;
    binder_status_t ret = 0;

    pthread_mutex_lock(&g_m7f.mu);
    TxRec7F rec{};
    rec.binder = b;
    rec.code = code;
    if (p) {
        int32_t n_i32 = p->size / 4;
        if (n_i32 > 8) n_i32 = 8;
        rec.i32_n = n_i32;
        for (int32_t i = 0; i < n_i32; ++i) memcpy(&rec.i32[i], p->data + i * 4, 4);
    }

    const auto *rb = reinterpret_cast<const RefBinder7F *>(b);
    const int bkind = (rb && rb->magic == 0x52454637u) ? rb->kind : 0;

    if (bkind == 6 && code == 39u && rec.i32_n >= 5) {
        if (g_m7f.fail_tx39_transport) {
            ret = -EPIPE;
        } else {
            int32_t feat = rec.i32[1];
            int32_t val = rec.i32[3];
            int32_t is_last = rec.i32[4];
            if (feat == 0) g_m7f.prop_volte_enable = val;
            if (feat == 6) g_m7f.prop_vonr_enable = val;
            if (is_last != 0) {
                g_m7f.tx39_destructive_islast_hits++;
                g_m7f.SimTriggerImsCfgLocked();
            }
        }
    } else if (bkind == 1 && code == 36u) {
        g_m7f.tx36_hits++;
        g_m7f.SimTriggerImsCfgLocked();
    } else if (bkind == 6 && code == 41u && rec.i32_n >= 7) {
        if (g_m7f.fail_tx41_transport) {
            ret = -EPIPE;
        } else {
            g_m7f.tx41_hits++;
            g_m7f.eimscfg_volte = rec.i32[1] & 1; /* librilfusion.so:0xa95f4 masks to 1-bit bool */
            g_m7f.eimscfg_sms = rec.i32[5] & 1;
            g_m7f.eimscfg_eims = rec.i32[6] & 1;
        }
    } else if (bkind == 6 && code == 44u && p) {
        g_m7f.tx44_hits++;
        int32_t off = 4;
        (void)read_len_str_7f(p->data, p->size, off, rec.s0, sizeof(rec.s0));
        (void)read_len_str_7f(p->data, p->size, off, rec.s1, sizeof(rec.s1));
    } else if (bkind == 9 && code == 12u && p) {
        /* IXmRadioM::sendRequestStrings(int32 serial, string[] data, int32 clientId) */
        int32_t off = 0;
        int32_t ser = 0, cnt = -1, cid = -1;
        if (p->size >= 8) {
            memcpy(&ser, p->data, 4);
            memcpy(&cnt, p->data + 4, 4);
            off = 8;
        }
        rec.str_arr_cnt = cnt;
        if (cnt >= 1) (void)read_len_str_7f(p->data, p->size, off, rec.s0, sizeof(rec.s0));
        if (cnt >= 2) (void)read_len_str_7f(p->data, p->size, off, rec.s1, sizeof(rec.s1));
        if (off + 4 <= p->size) memcpy(&cid, p->data + off, 4);
        rec.client_id = cid;
        if (g_m7f.fail_tx12_transport) {
            ret = -EPIPE;
        } else {
            g_m7f.tx12_hits++;
            g_m7f.last_tx12_serial = ser;
            snprintf(g_m7f.last_tx12_cmd, sizeof(g_m7f.last_tx12_cmd), "%s", rec.s0);
            int p0 = 0, p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0;
            if (cnt == 2 && rec.s1[0] == '\0' && cid == 0 &&
                sscanf(rec.s0, "AT+EIMSCFG=%d,%d,%d,%d,%d,%d", &p0, &p1, &p2, &p3, &p4, &p5) == 6) {
                g_m7f.eimscfg_volte = p0;
                g_m7f.eimscfg_sms = p4;
                g_m7f.eimscfg_eims = p5;
            }
        }
    }

    if (g_m7f.n < 256u) g_m7f.log[g_m7f.n++] = rec;
    pthread_mutex_unlock(&g_m7f.mu);

    if (in_p && *in_p) {
        m7f_del(*in_p);
        *in_p = nullptr;
    }
    return ret;
}

struct WirePeer7F {
    int sv[2] = {-1, -1};
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) return false;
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
        uint8_t tmp[512];
        while (recv(sv[1], tmp, sizeof(tmp), MSG_DONTWAIT) > 0) {}
    }
    int DrainIms(struct dijun_ril_ims_reg_msg *last)
    {
        int cnt = 0;
        uint8_t buf[512];
        for (;;) {
            struct dijun_sc_hdr40 h {};
            int rc = dijun_sc_recv(sv[1], &h, buf, sizeof(buf), nullptr, nullptr);
            if (rc != 0) break;
            if (h.opcode == DIJUN_RIL_EVT_IMS_REG_CHANGED &&
                h.payload_len >= sizeof(struct dijun_ril_ims_reg_msg)) {
                if (last) memcpy(last, buf, sizeof(*last));
                cnt++;
            }
        }
        return cnt;
    }
};

static void init_cli_7f(AidlRadioV3Client &cli, BridgeHub *hub, bool with_mradio)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = m7f_inc;
    cli.api_.decStrong = m7f_dec;
    cli.api_.isAlive = m7f_alive;
    cli.api_.prepareTx = m7f_prep;
    cli.api_.transact = m7f_transact;
    cli.api_.parcelDelete = m7f_del;
    cli.api_.getDataPos = m7f_gpos;
    cli.api_.setDataPos = m7f_spos;
    cli.api_.writeInt32 = m7f_wi32;
    cli.api_.readInt32 = m7f_ri32;
    cli.api_.writeInt64 = m7f_wi64;
    cli.api_.readInt64 = m7f_ri64;
    cli.api_.writeBool = m7f_wbool;
    cli.api_.readBool = m7f_rbool;
    cli.api_.writeString = m7f_wstr;
    cli.api_.readString = m7f_rstr;

    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(kModem7F);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(kNet7F);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(kData7F);
        cli.slots_[s].voice = reinterpret_cast<AIBinder *>(kVoice7F);
        cli.slots_[s].ims_voice = reinterpret_cast<AIBinder *>(kImsVoice7F);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(kMsg7F);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(kIms7F);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(kXm7F);
        cli.slots_[s].xm_mradio = with_mradio ? reinterpret_cast<AIBinder *>(kMradio7F) : nullptr;
        cli.slots_[s].modem_resp = reinterpret_cast<AIBinder *>(kModem7F);
        cli.slots_[s].net_resp = reinterpret_cast<AIBinder *>(kNet7F);
        cli.cache_sim_[s] = (s == 0) ? kSimReady : kSimNotInserted;
        cli.cache_radio_[s] = (s == 0) ? 1 : 0;
        cli.cache_vonr_[s] = true;
    }
}

static void inject_xm_ims_resp_7f(AidlRadioV3Client &cli, int slot, uint32_t code, int32_t serial,
                                  int32_t radio_err, int32_t resp_type = 0)
{
    MockParcel7F p;
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 1); /* non-null parcelable */
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 16);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), resp_type);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), radio_err);
    p.pos = 0;
    cli.handle_xm_ims_resp(slot, code, reinterpret_cast<const AParcel *>(&p));
}

static void inject_mradio_resp_7f(AidlRadioV3Client &cli, int slot, uint32_t code, int32_t serial,
                                  int32_t radio_err, int32_t resp_type = 0)
{
    MockParcel7F p;
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 1); /* non-null parcelable */
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 16);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), resp_type); /* 0=SOLICITED, 1=SOLICITED_ACK */
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), radio_err);
    p.pos = 0;
    cli.handle_xm_mradio_resp(slot, code, reinterpret_cast<const AParcel *>(&p));
}

static void inject_mradio_ind_7f(AidlRadioV3Client &cli, int slot, uint32_t code, int32_t ind_type = 1)
{
    MockParcel7F p;
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), ind_type);
    p.pos = 0;
    cli.handle_xm_mradio_ind(slot, code, reinterpret_cast<const AParcel *>(&p));
}

static void inject_ims_reg_ind_7f(AidlRadioV3Client &cli, int slot, int32_t info0, int32_t info1, int32_t ext)
{
    MockParcel7F p;
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 0);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 7);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), info0);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), info1);
    (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), ext);
    for (int i = 3; i < 7; ++i) (void)m7f_wi32(reinterpret_cast<AParcel *>(&p), 0);
    p.pos = 0;
    cli.handle_xm_ims_ind(slot, 18u, reinterpret_cast<const AParcel *>(&p));
}

/* ==================== Vendor Capture for T1 & T2 ==================== */
struct VendorCap7F {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int ims_net_noti = 0;
    int32_t last_tech = -1;
    int ims_call_resp = 0;
    int32_t last_call_domain = -1;
    int32_t last_ims_domain = -1;
    int32_t last_call_count = -1;
    int ims_scalar_resp = 0;
    int32_t last_scalar_val = -1;
    void Reset()
    {
        pthread_mutex_lock(&mu);
        ims_net_noti = 0;
        last_tech = -1;
        ims_call_resp = 0;
        last_call_domain = -1;
        last_ims_domain = -1;
        last_call_count = -1;
        ims_scalar_resp = 0;
        last_scalar_val = -1;
        pthread_mutex_unlock(&mu);
    }
};
static VendorCap7F g_vc7f;

static void cb_base_7f(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void cb_ext_noop_7f(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}
static void cb_ims_7f(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    if (!ri) return;
    pthread_mutex_lock(&g_vc7f.mu);
    if (ri->type == HRIL_NOTIFICATION) {
        if (ri->notifyId == HNOTI_IMS_NETWORK_STATE_CHANGED && data && len >= 8u) {
            int32_t pair[2]{};
            memcpy(pair, data, sizeof(pair));
            g_vc7f.ims_net_noti++;
            g_vc7f.last_tech = pair[1];
        }
    } else if (ri->type == HRIL_RESPONSE) {
        if (data && len == sizeof(int32_t)) {
            int32_t v = -1;
            memcpy(&v, data, sizeof(v));
            g_vc7f.ims_scalar_resp++;
            g_vc7f.last_scalar_val = v;
        } else if (data && len >= sizeof(const HRilImsCallInfo *)) {
            const HRilImsCallInfo *ci = nullptr;
            memcpy(&ci, data, sizeof(ci));
            g_vc7f.ims_call_resp++;
            g_vc7f.last_call_count = (int32_t)(len / sizeof(const HRilImsCallInfo *));
            if (ci) {
                g_vc7f.last_call_domain = ci->callDomain;
                g_vc7f.last_ims_domain = ci->imsDomain;
            }
        }
    }
    pthread_mutex_unlock(&g_vc7f.mu);
}

static const HRilImsReq *g_ims_ops_7f = nullptr;

static void init_vendor_7f(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = cb_base_7f;
    rep.OnDataReport = cb_base_7f;
    rep.OnModemReport = cb_base_7f;
    rep.OnNetworkReport = cb_base_7f;
    rep.OnSimReport = cb_base_7f;
    rep.OnSmsReport = cb_base_7f;
    struct HRilReportExt ext {};
    ext.OnImsReport = cb_ims_7f;
    ext.OnDataServiceReport = cb_ext_noop_7f;
    ext.OnCardReport = cb_ext_noop_7f;
    ext.OnNetworkReport = cb_ext_noop_7f;
    (void)RilInitOps(&rep);
    const HRilOpsExt *ops_ext = RilInitOpsExt(&ext);
    g_ims_ops_7f = ops_ext ? ops_ext->imsOps : nullptr;
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_wifi_active(-1);
}

static void vendor_push_ps_rat(int32_t slot, int32_t rat)
{
    struct dijun_ril_reg_status_msg ps {};
    ps.base = {slot, 0, 2, HRIL_ERR_SUCCESS};
    ps.reg_status = 1;
    ps.radio_technology = rat;
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_NET_REG_CHANGED;
    h.payload_len = (uint32_t)sizeof(ps);
    dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&ps), sizeof(ps));
}

static void vendor_push_ims_reg(int32_t slot, int32_t reg, int32_t tech)
{
    struct dijun_ril_ims_reg_msg im {};
    im.base = {slot, 0, 0, HRIL_ERR_SUCCESS};
    im.is_registered = reg;
    im.reg_tech = tech;
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC; h.version = 1; h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.flags = DIJUN_SC_FLAG_EVT; h.opcode = DIJUN_RIL_EVT_IMS_REG_CHANGED;
    h.payload_len = (uint32_t)sizeof(im);
    dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&im), sizeof(im));
}

/* ==================== T1: Dual-Layer VoWiFi ePDG Gate ==================== */
static void test_t1_vowifi_epdg_gate(void)
{
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char root[256]{};
    snprintf(root, sizeof(root), "%s/r3p5p7_f_net_%ld", base_tmp, (long)getpid());
    rm_tree_7f(root);

    char wlan_dir[320]{}, proc_dir[320]{};
    snprintf(wlan_dir, sizeof(wlan_dir), "%s/sys/class/net/wlan0", root);
    snprintf(proc_dir, sizeof(proc_dir), "%s/proc/net", root);
    mkdir_p_7f(wlan_dir);
    mkdir_p_7f(proc_dir);

    char wf[360]{}, ws[360]{}, wip[360]{}, p6[360]{};
    snprintf(wf, sizeof(wf), "%s/flags", wlan_dir);
    snprintf(ws, sizeof(ws), "%s/operstate", wlan_dir);
    snprintf(wip, sizeof(wip), "%s/ipv4_addr", wlan_dir);
    snprintf(p6, sizeof(p6), "%s/if_inet6", proc_dir);

    write_file_7f(wf, "0x1043\n");
    write_file_7f(ws, "up\n");
    write_file_7f(wip, "192.168.10.22\n");
    write_file_7f(p6, "");

    init_vendor_7f();
    vendor_push_ps_rat(0, HRIL_TECH_NR);
    setenv("DIJUN_RIL_MOCK_NET_ROOT", root, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7F>();
    CHECK_7F(wp_u->Open(*hub_u), "T1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7f(cli, hub_u.get(), true);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* T1a: wlan0 UP + IPv4 ALONE (no epdgN or iwlanN tunnel) MUST BLOCK IWLAN on BOTH bridge & vendor! */
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1a: bridge blocks IWLAN when only wlan0 is UP+IP");
    g_vc7f.Reset();
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.ims_net_noti == 1 && g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR,
             "T1a: vendor clamps IWLAN -> NR(3) when only wlan0 is UP (got %d)", g_vc7f.last_tech);

    /* On 4G LTE fallback -> LTE(1), NEVER IWLAN(2) */
    vendor_push_ps_rat(0, HRIL_TECH_LTE);
    g_vc7f.Reset();
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.ims_net_noti == 1 && g_vc7f.last_tech == DIJUN_IMS_REG_TECH_LTE,
             "T1a-lte: vendor clamps IWLAN -> LTE(1) on 4G when only wlan0 is UP (got %d)", g_vc7f.last_tech);
    vendor_push_ps_rat(0, HRIL_TECH_NR);

    /* T1b: Decoy interfaces (epdgx, iwlanx, rmnet_ims_wifix, rmnet_ims_wififake, wwan0, p2p0) UP MUST STILL BLOCK IWLAN */
    const char *decoys[6] = {"epdgx", "iwlanx", "rmnet_ims_wifix", "rmnet_ims_wififake", "wwan0", "p2p0"};
    for (int i = 0; i < 6; ++i) {
        char ddir[320]{}, df[360]{}, ds[360]{}, dc[360]{};
        snprintf(ddir, sizeof(ddir), "%s/sys/class/net/%s", root, decoys[i]);
        mkdir_p_7f(ddir);
        snprintf(df, sizeof(df), "%s/flags", ddir);
        snprintf(ds, sizeof(ds), "%s/operstate", ddir);
        snprintf(dc, sizeof(dc), "%s/carrier", ddir);
        write_file_7f(df, "0x1043\n");
        write_file_7f(ds, "up\n");
        write_file_7f(dc, "1\n");
    }
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1b: bridge rejects decoy netdevs (incl. rmnet_ims_wifix/wififake)");
    g_vc7f.Reset();
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1b: vendor rejects decoy netdevs -> NR(3)");

    /* T1c: epdg0 DOWN / carrier=0 / operstate=unknown without carrier=1 -> BLOCKED */
    char epdg_dir[320]{}, ef[360]{}, es[360]{}, ec[360]{};
    snprintf(epdg_dir, sizeof(epdg_dir), "%s/sys/class/net/epdg0", root);
    mkdir_p_7f(epdg_dir);
    snprintf(ef, sizeof(ef), "%s/flags", epdg_dir);
    snprintf(es, sizeof(es), "%s/operstate", epdg_dir);
    snprintf(ec, sizeof(ec), "%s/carrier", epdg_dir);

    write_file_7f(ef, "0x1002\n"); write_file_7f(es, "down\n"); write_file_7f(ec, "0\n");
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1c-1: epdg0 DOWN blocked on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1c-1: epdg0 DOWN blocked on vendor");

    write_file_7f(ef, "0x1043\n"); write_file_7f(es, "up\n"); write_file_7f(ec, "0\n");
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1c-2: epdg0 carrier=0 blocked on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1c-2: epdg0 carrier=0 blocked on vendor");

    unlink(ec);
    write_file_7f(ef, "0x1043\n"); write_file_7f(es, "unknown\n");
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1c-3: epdg0 operstate=unknown without carrier=1 blocked");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1c-3: vendor blocks operstate=unknown without carrier=1");

    /* T1d: Genuine epdg0 (operstate=unknown + carrier=1, typical Linux XFRM/TUN) -> ALLOWED */
    write_file_7f(ec, "1\n");
    CHECK_7F(cli.probe_wifi_iwlan_active(), "T1d: epdg0 operstate=unknown + carrier=1 allowed on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_IWLAN, "T1d: vendor allows epdg0 unknown+carrier=1 -> IWLAN(2)");

    /* T1e: Genuine epdg0 (operstate=up + carrier=1) -> ALLOWED, then wlan0 DOWN -> BLOCKED */
    write_file_7f(es, "up\n");
    CHECK_7F(cli.probe_wifi_iwlan_active(), "T1e: epdg0 operstate=up allowed on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_IWLAN, "T1e: vendor allows epdg0 up -> IWLAN(2)");

    write_file_7f(wf, "0x1002\n"); write_file_7f(ws, "down\n");
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1e-off: wlan0 DOWN blocks stale epdg0 on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1e-off: wlan0 DOWN blocks stale epdg0 on vendor");

    /* Restore wlan0 UP, remove epdg0, verify iwlan0 & rmnet_ims_wifi0 */
    write_file_7f(wf, "0x1043\n"); write_file_7f(ws, "up\n");
    rm_tree_7f(epdg_dir);

    const char *good_tuns[3] = {"iwlan0", "rmnet_ims_wifi", "rmnet_ims_wifi0"};
    for (int i = 0; i < 3; ++i) {
        char tdir[320]{}, tf[360]{}, ts[360]{};
        snprintf(tdir, sizeof(tdir), "%s/sys/class/net/%s", root, good_tuns[i]);
        mkdir_p_7f(tdir);
        snprintf(tf, sizeof(tf), "%s/flags", tdir);
        snprintf(ts, sizeof(ts), "%s/operstate", tdir);
        write_file_7f(tf, "0x1043\n");
        write_file_7f(ts, "up\n");
        CHECK_7F(cli.probe_wifi_iwlan_active(), "T1f: bridge allows %s UP", good_tuns[i]);
        g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
        CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_IWLAN, "T1f: vendor allows %s UP -> IWLAN(2)", good_tuns[i]);
        /* P2-3: wlan0 operstate="upfake" MUST block IWLAN even when real tunnel is UP */
        write_file_7f(ws, "upfake\n");
        CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1f-oper: bridge rejects wlan0 operstate=upfake");
        g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
        CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1f-oper: vendor rejects wlan0 operstate=upfake");
        write_file_7f(ws, "up\n");
        rm_tree_7f(tdir);
    }

    /* T1f-symlink: Real Linux /sys/class/net/<ifname> entries are symlinks (DT_LNK) to virtual netdevs.
     * Verify BOTH bridge & vendor accept symlinked epdg0 with regular flags/operstate/carrier files. */
    {
        char real_epdg[320]{}, rf[360]{}, rs[360]{}, rc_f[360]{};
        snprintf(real_epdg, sizeof(real_epdg), "%s/virtual_epdg0", root);
        mkdir_p_7f(real_epdg);
        snprintf(rf, sizeof(rf), "%s/flags", real_epdg);
        snprintf(rs, sizeof(rs), "%s/operstate", real_epdg);
        snprintf(rc_f, sizeof(rc_f), "%s/carrier", real_epdg);
        write_file_7f(rf, "0x1043\n");
        write_file_7f(rs, "unknown\n");
        write_file_7f(rc_f, "1\n");
        CHECK_7F(symlink(real_epdg, epdg_dir) == 0, "T1f-sym: create sysfs-style epdg0 symlink");
        CHECK_7F(cli.probe_wifi_iwlan_active(), "T1f-sym: bridge accepts symlinked epdg0 (unknown+carrier=1)");
        g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
        CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_IWLAN,
                 "T1f-sym: vendor accepts symlinked epdg0 -> IWLAN(2)");
        unlink(epdg_dir);
        rm_tree_7f(real_epdg);
    }

    /* T1g: Passive stale IWLAN self-heal when wlan0 UP lacks ePDG -> NR(3) with ZERO Modem IPCs */
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_tech_[0] = DIJUN_IMS_REG_TECH_IWLAN;
    wp_u->Clear();
    g_m7f.Reset();
    CHECK_7F(cli.heal_stale_iwlan_if_wifi_down(0, "t1g_no_epdg"),
             "T1g: heal_stale_iwlan_if_wifi_down heals stale IWLAN when only wlan0 is UP");
    struct dijun_ril_ims_reg_msg ev {};
    int drained = wp_u->DrainIms(&ev);
    CHECK_7F(drained == 1 && ev.is_registered == 1 && ev.reg_tech == DIJUN_IMS_REG_TECH_NR &&
             cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR &&
             g_m7f.n == 0u,
             "T1g: healed IWLAN -> NR(3) passively with ZERO Modem IPCs (drained=%d reg=%d tech=%d cache=%d m7f_n=%zu)",
             drained, ev.is_registered, ev.reg_tech, cli.cache_ims_tech_[0], g_m7f.n);

    /* T1h: Missing /sys/class/net -> fail closed */
    setenv("DIJUN_RIL_MOCK_NET_ROOT", "/nonexistent_dijun_r3p5p7_f_path", 1);
    CHECK_7F(!cli.probe_wifi_iwlan_active(), "T1h: missing sysfs root blocked on bridge");
    g_vc7f.Reset(); vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(g_vc7f.last_tech == DIJUN_IMS_REG_TECH_NR, "T1h: missing sysfs root blocked on vendor");

    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    rm_tree_7f(root);
    wp_u->Close(*hub_u);
    printf("[PASS] T1: Dual-layer VoWiFi ePDG/IWLAN tunnel gate verified\n");
}

/* ==================== T2: CallUI imsDomain & VendorImsGetDomain Parity ==================== */
static void test_t2_ims_domain_callui_parity(void)
{
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char root[256]{};
    snprintf(root, sizeof(root), "%s/r3p5p7_f_dom_%ld", base_tmp, (long)getpid());
    rm_tree_7f(root);

    char wlan_dir[320]{};
    snprintf(wlan_dir, sizeof(wlan_dir), "%s/sys/class/net/wlan0", root);
    mkdir_p_7f(wlan_dir);
    char wf[360]{}, ws[360]{};
    snprintf(wf, sizeof(wf), "%s/flags", wlan_dir);
    snprintf(ws, sizeof(ws), "%s/operstate", wlan_dir);
    write_file_7f(wf, "0x1043\n");
    write_file_7f(ws, "up\n");

    /* Helper: query VendorImsGetDomain and inspect returned scalar */
    auto query_get_ims_domain = [](int32_t slot) -> int32_t {
        g_vc7f.Reset();
        ReqDataInfo req{};
        req.serial = 9001;
        req.request = 3007; /* GetImsDomain */
        req.slotId = slot;
        g_ims_ops_7f->GetImsDomain(&req);
        return g_vc7f.last_scalar_val;
    };

    /* Verify BOTH VendorImsGetDomain() and full SOCK_SEQPACKET GetImsCallList HRilImsCallInfo* payload.
     * Use short sun_path (<108 B) unix socket node and unlink immediately on exit. */
    char sock_path[96]{};
    snprintf(sock_path, sizeof(sock_path), "/tmp/dijun_r3p5p7_f_t2_%ld.sock", (long)getpid());
    unlink(sock_path);
    int srv = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK_7F(srv >= 0, "T2: create mock ril seqpacket server");
    struct sockaddr_un sun {};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    CHECK_7F(bind(srv, reinterpret_cast<struct sockaddr *>(&sun), sizeof(sun)) == 0 && listen(srv, 4) == 0,
             "T2: bind/listen mock ril server");

    setenv("DIJUN_RIL_SOCKET", sock_path, 1);
    setenv("DIJUN_RIL_MOCK_NET_ROOT", root, 1);
    init_vendor_7f();
    CHECK_7F(g_ims_ops_7f != nullptr && g_ims_ops_7f->GetImsDomain != nullptr &&
             g_ims_ops_7f->GetCurrentImsCalls != nullptr,
             "T2: imsOps ready");

    /* Wait briefly for vendor reader thread to connect */
    int cli_fd = -1;
    for (int i = 0; i < 100 && cli_fd < 0; ++i) {
        cli_fd = accept4(srv, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cli_fd < 0) usleep(10000);
    }
    CHECK_7F(cli_fd >= 0, "T2: vendor connected to mock ril server");

    auto query_call_list_and_check = [&](int32_t slot, int32_t expected_domain, const char *tag) {
        g_vc7f.Reset();
        ReqDataInfo req{};
        req.serial = 7700 + expected_domain;
        req.request = 3015; /* GetCurrentImsCalls */
        req.slotId = slot;
        g_ims_ops_7f->GetCurrentImsCalls(&req);

        /* Receive request frame on mock server */
        struct dijun_sc_hdr40 rh {};
        uint8_t rbuf[512]{};
        int rrc = -EAGAIN;
        for (int i = 0; i < 100; ++i) {
            rrc = dijun_sc_recv(cli_fd, &rh, rbuf, sizeof(rbuf), nullptr, nullptr);
            if (rrc == 0) break;
            usleep(5000);
        }
        CHECK_7F(rrc == 0, "%s: mock server received GetCurrentImsCalls (rc=%d)", tag, rrc);
        if (rrc == 0) {
            struct dijun_ril_call_list_msg cl {};
            cl.base = {slot, req.serial, req.request, HRIL_ERR_SUCCESS};
            cl.count = 1;
            cl.items[0].index = 1;
            cl.items[0].state = 0; /* ACTIVE */
            cl.items[0].mode = 0;  /* VOICE */
            cl.items[0].voice_domain = 1;
            snprintf(cl.items[0].number, sizeof(cl.items[0].number), "10086");

            struct dijun_sc_hdr40 sh {};
            sh.subsys = DIJUN_SC_SUBSYS_RIL;
            sh.flags = DIJUN_SC_FLAG_RESP;
            sh.opcode = rh.opcode;
            sh.seq_id = rh.seq_id;
            sh.payload_len = (uint32_t)sizeof(cl);
            CHECK_7F(dijun_sc_send(cli_fd, &sh, &cl, nullptr, 0) == 0,
                     "%s: mock server sent call list resp", tag);

            for (int i = 0; i < 100; ++i) {
                pthread_mutex_lock(&g_vc7f.mu);
                int got = g_vc7f.ims_call_resp;
                pthread_mutex_unlock(&g_vc7f.mu);
                if (got > 0) break;
                usleep(5000);
            }
            pthread_mutex_lock(&g_vc7f.mu);
            int got_resp = g_vc7f.ims_call_resp;
            int32_t got_cd = g_vc7f.last_call_domain;
            int32_t got_id = g_vc7f.last_ims_domain;
            pthread_mutex_unlock(&g_vc7f.mu);
            CHECK_7F(got_resp == 1 && got_cd == HRIL_IMS_CALL_DOMAIN_PS && got_id == expected_domain,
                     "%s: callDomain=%d(exp 2) imsDomain=%d(exp %d)", tag, got_cd, got_id, expected_domain);
        }
    };

    /* T2a: 4G LTE VoLTE (wlan0 UP, NO ePDG) -> callDomain=2(PS), imsDomain=0(VOLTE), GetImsDomain=0 */
    vendor_push_ps_rat(0, HRIL_TECH_LTE);
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_LTE);
    CHECK_7F(query_get_ims_domain(0) == HRIL_IMS_DOMAIN_VOLTE,
             "T2a: LTE VoLTE GetImsDomain == 0 (HRIL_IMS_DOMAIN_VOLTE)");
    query_call_list_and_check(0, HRIL_IMS_DOMAIN_VOLTE, "T2a-LTE");

    /* T2b: 5G NR VoNR (wlan0 UP, NO ePDG) -> callDomain=2(PS), imsDomain=2(VONR), GetImsDomain=2 */
    vendor_push_ps_rat(0, HRIL_TECH_NR);
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_NR);
    CHECK_7F(query_get_ims_domain(0) == HRIL_IMS_DOMAIN_VONR,
             "T2b: 5G NR VoNR GetImsDomain == 2 (HRIL_IMS_DOMAIN_VONR)");
    query_call_list_and_check(0, HRIL_IMS_DOMAIN_VONR, "T2b-NR");

    /* T2c: Spurious IWLAN while ONLY wlan0 is UP (NO ePDG) -> MUST NOT report 1(VOWIFI)! */
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(query_get_ims_domain(0) == HRIL_IMS_DOMAIN_VONR,
             "T2c-NR: spurious IWLAN without ePDG on 5G -> GetImsDomain == 2(VONR), NEVER 1(VOWIFI)");
    query_call_list_and_check(0, HRIL_IMS_DOMAIN_VONR, "T2c-spurious-NR");

    vendor_push_ps_rat(0, HRIL_TECH_LTE);
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(query_get_ims_domain(0) == HRIL_IMS_DOMAIN_VOLTE,
             "T2c-LTE: spurious IWLAN without ePDG on 4G -> GetImsDomain == 0(VOLTE), NEVER 1(VOWIFI)");
    query_call_list_and_check(0, HRIL_IMS_DOMAIN_VOLTE, "T2c-spurious-LTE");

    /* T2d: Genuine VoWiFi (wlan0 UP + epdg0 UP) -> imsDomain=1(VOWIFI), GetImsDomain=1 */
    char epdg_dir[320]{}, ef[360]{}, es[360]{};
    snprintf(epdg_dir, sizeof(epdg_dir), "%s/sys/class/net/epdg0", root);
    mkdir_p_7f(epdg_dir);
    snprintf(ef, sizeof(ef), "%s/flags", epdg_dir);
    snprintf(es, sizeof(es), "%s/operstate", epdg_dir);
    write_file_7f(ef, "0x1043\n");
    write_file_7f(es, "up\n");
    vendor_push_ims_reg(0, 1, DIJUN_IMS_REG_TECH_IWLAN);
    CHECK_7F(query_get_ims_domain(0) == HRIL_IMS_DOMAIN_VOWIFI,
             "T2d: genuine epdg0 VoWiFi GetImsDomain == 1 (HRIL_IMS_DOMAIN_VOWIFI)");
    query_call_list_and_check(0, HRIL_IMS_DOMAIN_VOWIFI, "T2d-real-VoWiFi");

    if (cli_fd >= 0) close(cli_fd);
    if (srv >= 0) close(srv);
    DijunRilVendorShutdown();
    unlink(sock_path);
    unsetenv("DIJUN_RIL_SOCKET");
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    rm_tree_7f(root);
    printf("[PASS] T2: CallUI imsDomain (0=VoLTE, 1=VoWiFi[ePDG only], 2=VoNR) & VendorImsGetDomain verified\n");
}

/* ==================== T3: Safe VoNR AT+EIMSCFG=3 State Machine ==================== */
static void test_t3_vonr_mradio_at_state_machine(void)
{
    g_m7f.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7F>();
    CHECK_7F(wp_u->Open(*hub_u), "T3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7f(cli, hub_u.get(), true);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* T3a: Boot activate on 5G SA with IXmRadioM bound:
     * tx=44(0,1) -> tx=39(feat=0,LTE,1,isLast=0) -> tx=39(feat=6,NR,1,isLast=0) ->
     * tx=41(1,0,0,0,0,1) -> WAIT FOR code=35 (R4-A1 serial barrier: ZERO premature tx=12!) ->
     * IXmRadioM tx=12("AT+EIMSCFG=3,0,0,0,0,1","", clientId=0) */
    cli.activate_xm_ims_slot(0, false);

    TxRec7F r44{}, r39_0{}, r39_6{}, r41{}, r12{};
    int i44 = g_m7f.FirstIdxAfter(kXm7F, 44u, -1, &r44);
    int i39_0 = g_m7f.FirstIdxAfter(kXm7F, 39u, -1, &r39_0);
    int i39_6 = g_m7f.FirstIdxAfter(kXm7F, 39u, i39_0, &r39_6);
    int i41 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &r41);
    CHECK_7F(i41 >= 0 && g_m7f.Count(kMradio7F, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(r41.i32[0]),
             "T3a-barrier: tx=41 arms serial barrier with ZERO concurrent premature tx=12");
    inject_xm_ims_resp_7f(cli, 0, 35u, r41.i32[0], 0);
    int i12 = g_m7f.FirstIdxAfter(kMradio7F, 12u, -1, &r12);

    CHECK_7F(i44 >= 0 && i39_0 > i44 && i39_6 > i39_0 && i41 > i39_6 && i12 > i41,
             "T3a: exact ordering tx44(%d) < tx39_lte(%d) < tx39_nr(%d) < tx41(%d) < mradio_tx12(%d)",
             i44, i39_0, i39_6, i41, i12);
    CHECK_7F(r39_0.i32[1] == 0 && r39_0.i32[4] == 0 && r39_6.i32[1] == 6 && r39_6.i32[4] == 0,
             "T3a: both tx=39 strictly isLast=0");
    CHECK_7F(r12.str_arr_cnt == 2 && strcmp(r12.s0, "AT+EIMSCFG=3,0,0,0,0,1") == 0 &&
             r12.s1[0] == '\0' && r12.client_id == 0,
             "T3a: tx=12 payload exact (cnt=%d s0='%s' s1='%s' cid=%d)",
             r12.str_arr_cnt, r12.s0, r12.s1, r12.client_id);
    CHECK_7F(g_m7f.tx39_destructive_islast_hits == 0 && g_m7f.tx36_hits == 0 &&
             g_m7f.trigger_ims_cfg_cmd_hits == 0 && g_m7f.prop_volte_state == 1 &&
             g_m7f.nr_cc == 1 && g_m7f.eimscfg_volte == 3 && g_m7f.eimscfg_sms == 0 && g_m7f.eimscfg_eims == 1,
             "T3a: ZERO triggerImsCfgCommand/tx36/isLast!=0, volte_state=1, nr_cc=1, eimscfg=3,0,0,0,0,1");

    /* Async IXmRadioMResponse(code=7, radio_err=0) confirms VoNR AT */
    inject_mradio_resp_7f(cli, 0, 7u, g_m7f.last_tx12_serial, 0);
    CHECK_7F(cli.vonr_enable_tx_ok_[0] == 1u && cli.vonr_enable_tx_err_[0] == 0u &&
             cli.xm_vonr_at_acked_[0] && !cli.xm_vonr_at_circuit_open_[0],
             "T3a-ack: code=7 radio_err=0 confirms vonr_tx=1/0 & xm_vonr_at_acked=1");

    /* Verify status snapshot contains build_id and vonr_at=1 */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char st_path[256]{};
    snprintf(st_path, sizeof(st_path), "%s/r3p5p7_f_status_%ld.txt", base_tmp, (long)getpid());
    setenv("DIJUN_RIL_STATUS_PATH", st_path, 1);
    cli.write_ril_status_snapshot(true);
    char sbuf[4096]{};
    int sfd = open(st_path, O_RDONLY | O_CLOEXEC);
    ssize_t sr = (sfd >= 0) ? read(sfd, sbuf, sizeof(sbuf) - 1u) : -1;
    if (sfd >= 0) close(sfd);
    unlink(st_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");
    CHECK_7F(sr > 0 && strstr(sbuf, "build_id=fix-r4p8-r1-r2-gate-and-hotbind-20261213") != nullptr &&
             strstr(sbuf, "vonr=1/1 vonr_tx=1/0 vowifi_filt=0 vonr_at=1") != nullptr,
             "T3a-status: status snapshot reports build_id & vonr=1/1 vonr_tx=1/0 vowifi_filt=0 vonr_at=1");

    /* T3b: Pure 5G SA (CS uncamped + PS NR) SMS-over-IP promotion (ext=0x1)
     * re-asserts AT+EIMSCFG=3,0,0,0,1,1 strictly AFTER tx=41(sms=1) code=35! */
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    g_m7f.ClearLogOnly();
    inject_ims_reg_ind_7f(cli, 0, 1, 0, 0x1);
    TxRec7F p44{}, p41{}, p12{};
    int pi44 = g_m7f.FirstIdxAfter(kXm7F, 44u, -1, &p44);
    int pi41 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &p41);
    CHECK_7F(pi41 >= 0 && g_m7f.Count(kMradio7F, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight,
             "T3b-barrier: sync_xm_ims_sms_domain holds tx=12 until code=35");
    inject_xm_ims_resp_7f(cli, 0, 35u, p41.i32[0], 0);
    int pi12 = g_m7f.FirstIdxAfter(kMradio7F, 12u, -1, &p12);
    CHECK_7F(pi44 >= 0 && pi41 > pi44 && pi12 > pi41 &&
             strcmp(p44.s1, "1,1") == 0 && p41.i32[5] == 1 &&
             strcmp(p12.s0, "AT+EIMSCFG=3,0,0,0,1,1") == 0 &&
             g_m7f.Count(kXm7F, 39u) == 0 && g_m7f.tx36_hits == 0 &&
             g_m7f.trigger_ims_cfg_cmd_hits == 0 && g_m7f.eimscfg_volte == 3 && g_m7f.eimscfg_sms == 1,
             "T3b: 5G SA SMS promote preserves VoNR+SMS (AT+EIMSCFG=3,0,0,0,1,1) with ZERO tx39/tx36");
    inject_mradio_resp_7f(cli, 0, 7u, g_m7f.last_tx12_serial, 0);
    CHECK_7F(cli.vonr_enable_tx_ok_[0] == 2u, "T3b-ack: second AT+EIMSCFG=3 acked (ok=2)");

    /* T3c: SET_VONR_SWITCH(0 -> 1) cleanly steps down 3->1 via tx=41 (code=35 verified), then restores 1->3 via tx=12 */
    g_m7f.ClearLogOnly();
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0; rb.arg0 = 0;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    TxRec7F dn41{};
    int idn41 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &dn41);
    CHECK_7F(idn41 >= 0 && g_m7f.Count(kXm7F, 39u) == 1 && g_m7f.Count(kXm7F, 41u) == 1 &&
             g_m7f.Count(kMradio7F, 12u) == 0 && g_m7f.eimscfg_volte == 1 && g_m7f.eimscfg_sms == 1 &&
             !cli.xm_vonr_at_acked_[0] && g_m7f.tx39_destructive_islast_hits == 0 && g_m7f.tx36_hits == 0,
             "T3c-off: SET_VONR_SWITCH(0) steps Modem 3->1 via tx=41 (preserving sms=1), ZERO tx=36/isLast!=0");
    inject_xm_ims_resp_7f(cli, 0, 35u, dn41.i32[0], 0);
    CHECK_7F(g_m7f.Count(kMradio7F, 12u) == 0 && !cli.xm_tx41_barrier_[0].in_flight,
             "T3c-off-code35: step-down code=35 clears barrier without firing tx=12");

    g_m7f.ClearLogOnly();
    {
        struct dijun_ril_req_base rb {};
        rb.slot_id = 0; rb.arg0 = 1;
        struct dijun_sc_hdr40 h {};
        h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    }
    CHECK_7F(g_m7f.Count(kXm7F, 39u) == 1 && g_m7f.Count(kMradio7F, 12u) == 1 &&
             strcmp(g_m7f.last_tx12_cmd, "AT+EIMSCFG=3,0,0,0,1,1") == 0 &&
             g_m7f.eimscfg_volte == 3 && g_m7f.tx39_destructive_islast_hits == 0 && g_m7f.tx36_hits == 0,
             "T3c-on: SET_VONR_SWITCH(1) re-elevates Modem 1->3 via tx=12, ZERO tx=36/isLast!=0");

    /* T3d: Circuit-breaker negative test: baseband rejects code=7 with radio_err=2 (GENERIC_FAILURE) */
    inject_mradio_resp_7f(cli, 0, 7u, g_m7f.last_tx12_serial, 2);
    CHECK_7F(cli.vonr_enable_tx_err_[0] == 1u && !cli.xm_vonr_at_acked_[0] &&
             cli.xm_vonr_at_circuit_open_[0] && g_m7f.prop_volte_state == 1 && g_m7f.nr_cc == 1,
             "T3d: radio_err=2 trips circuit-breaker cleanly with volte_state=1 & nr_cc=1 untouched");

    /* Subsequent sync/toggle MUST NOT spam tx=12 while circuit-breaker is open (even after code=35) */
    g_m7f.ClearLogOnly();
    cli.sync_xm_ims_sms_domain(0, true);
    TxRec7F cb41{};
    int icb41 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &cb41);
    CHECK_7F(icb41 >= 0, "T3d-cb: tx=41 emitted");
    inject_xm_ims_resp_7f(cli, 0, 35u, cb41.i32[0], 0);
    CHECK_7F(g_m7f.Count(kXm7F, 41u) == 1 && g_m7f.Count(kMradio7F, 12u) == 0 &&
             g_m7f.eimscfg_volte == 1 && g_m7f.prop_volte_state == 1,
             "T3d-cb: open circuit-breaker suppresses further tx=12 & stays safely on tx=41 VoLTE baseline");

    /* T3e: Kill-switch DIJUN_RIL_VONR_OEM_AT=0 suppresses tx=12 cleanly (even after code=35) */
    cli.xm_vonr_at_circuit_open_[0] = false;
    setenv("DIJUN_RIL_VONR_OEM_AT", "0", 1);
    g_m7f.ClearLogOnly();
    cli.last_xm_activate_ms_[0] = 0;
    cli.activate_xm_ims_slot(0, false);
    TxRec7F ks41{};
    int iks41 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &ks41);
    CHECK_7F(iks41 >= 0, "T3e: tx=41 emitted under DIJUN_RIL_VONR_OEM_AT=0");
    inject_xm_ims_resp_7f(cli, 0, 35u, ks41.i32[0], 0);
    CHECK_7F(g_m7f.Count(kXm7F, 41u) == 1 && g_m7f.Count(kMradio7F, 12u) == 0 &&
             g_m7f.trigger_ims_cfg_cmd_hits == 0,
             "T3e: DIJUN_RIL_VONR_OEM_AT=0 cleanly disables tx=12 while keeping tx=41 baseline");
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    /* T3f: Transport failure on tx=12 increments err & clears pending serial without poisoning tx=41 */
    g_m7f.fail_tx12_transport = true;
    g_m7f.ClearLogOnly();
    binder_status_t trc = cli.tx_xm_mradio_send_eimscfg_vonr(0, true);
    CHECK_7F(trc != 0 && cli.xm_vonr_at_pending_serial_[0] == 0 && cli.vonr_enable_tx_err_[0] == 2u,
             "T3f: tx=12 transport failure clears pending serial & records err without crashing");
    g_m7f.fail_tx12_transport = false;

    /* T3g: SIM-absent slot 1 emits ZERO tx=12, ZERO tx=39, ZERO tx=41 */
    g_m7f.ClearLogOnly();
    cli.activate_xm_ims_slot(1, false);
    CHECK_7F(cli.tx_xm_mradio_send_eimscfg_vonr(1, false) == -ENODEV && g_m7f.n == 0u,
             "T3g: SIM-absent slot 1 emits ZERO IPCs");

    /* T3h: Direct adversarial clamp check (even isLast=1/-1 & tx=36 stay 100% blocked) */
    g_m7f.ClearLogOnly();
    CHECK_7F(cli.tx_xm_set_ims_cfg_feature_value(0, 6, 20, 1, 1) == 0 &&
             cli.tx_xm_set_ims_cfg_feature_value(0, 0, 13, 1, -1) == 0 &&
             cli.tx_voice_set_vonr_enabled(0, true) == 0 &&
             g_m7f.tx39_destructive_islast_hits == 0 && g_m7f.tx36_hits == 0 &&
             g_m7f.trigger_ims_cfg_cmd_hits == 0 && g_m7f.prop_volte_state == 1 && g_m7f.nr_cc == 1,
             "T3h: direct adversarial isLast=1/-1 & tx=36 remain 100%% hard-blocked");

    /* T3i (R2 P1-1 & P2-1): tx=41 downgrade MUST clear stale xm_vonr_at_acked_ immediately so
     * ril_bridge.status NEVER falsely reports vonr_at=1 when subsequent tx=12 is skipped or fails;
     * and code=7 ACK immediately refreshes DIJUN_RIL_STATUS_PATH. */
    {
        char st2[256]{};
        snprintf(st2, sizeof(st2), "%s/r3p5p7_f_status_p11_%ld.txt", base_tmp, (long)getpid());
        unlink(st2);
        setenv("DIJUN_RIL_STATUS_PATH", st2, 1);

        cli.xm_vonr_at_circuit_open_[0] = false;
        cli.cache_vonr_[0] = true;
        g_m7f.ClearLogOnly();
        CHECK_7F(cli.tx_xm_mradio_send_eimscfg_vonr(0, true) == 0, "T3i: re-arm tx=12");
        inject_mradio_resp_7f(cli, 0, 7u, g_m7f.GetLastTx12Serial(), 0);
        CHECK_7F(cli.xm_vonr_at_acked_[0], "T3i: code=7 acked sets xm_vonr_at_acked_=true");
        /* P2-1: code=7 handler itself flushed status snapshot without extra write call */
        char s2[4096]{};
        int fd2 = open(st2, O_RDONLY | O_CLOEXEC);
        ssize_t r2 = (fd2 >= 0) ? read(fd2, s2, sizeof(s2) - 1u) : -1;
        if (fd2 >= 0) close(fd2);
        CHECK_7F(r2 > 0 && strstr(s2, "vonr_at=1") != nullptr,
                 "T3i-p21: code=7 immediately flushed vonr_at=1 to status snapshot");

        /* Now trigger tx=41 via sync_xm_ims_sms_domain with tx=12 failing transport -> acked MUST drop to false! */
        g_m7f.fail_tx12_transport = true;
        g_m7f.ClearLogOnly();
        cli.sync_xm_ims_sms_domain(0, true);
        TxRec7F i3_41{};
        int ii3 = g_m7f.FirstIdxAfter(kXm7F, 41u, -1, &i3_41);
        CHECK_7F(ii3 >= 0, "T3i-p11: sync emitted tx=41");
        inject_xm_ims_resp_7f(cli, 0, 35u, i3_41.i32[0], 0);
        g_m7f.fail_tx12_transport = false;
        CHECK_7F(!cli.xm_vonr_at_acked_[0] && cli.xm_vonr_at_pending_serial_[0] == 0 &&
                 g_m7f.eimscfg_volte == 1,
                 "T3i-p11: tx=41 cleared stale xm_vonr_at_acked_ when follow-up tx=12 failed");
        cli.write_ril_status_snapshot(true);
        memset(s2, 0, sizeof(s2));
        fd2 = open(st2, O_RDONLY | O_CLOEXEC);
        r2 = (fd2 >= 0) ? read(fd2, s2, sizeof(s2) - 1u) : -1;
        if (fd2 >= 0) close(fd2);
        CHECK_7F(r2 > 0 && strstr(s2, "vonr_at=0") != nullptr,
                 "T3i-p11: status snapshot honestly reports vonr_at=0 after tx=41 downgrade");
        unlink(st2);
        unsetenv("DIJUN_RIL_STATUS_PATH");
    }

    /* T3j (R2 P1-4): SET_VONR_SWITCH(0) while tx=12 is in-flight & BOTH tx=39 and tx=41 fail ->
     * must persist xm_vonr_at_need_stepdown_, reject late code=7, and retry tx=41 step-down even if tx=39 still fails! */
    {
        cli.xm_vonr_at_circuit_open_[0] = false;
        cli.cache_vonr_[0] = true;
        g_m7f.ClearLogOnly();
        CHECK_7F(cli.tx_xm_mradio_send_eimscfg_vonr(0, true) == 0, "T3j: launch in-flight tx=12");
        int32_t inflight_ser = g_m7f.GetLastTx12Serial();
        CHECK_7F(!cli.xm_vonr_at_acked_[0] && cli.xm_vonr_at_pending_serial_[0] == inflight_ser &&
                 g_m7f.eimscfg_volte == 3,
                 "T3j: tx=12 in-flight (acked=0, pending=%d, modem=3)", inflight_ser);

        g_m7f.fail_tx39_transport = true;
        g_m7f.fail_tx41_transport = true;
        g_m7f.ClearLogOnly();
        {
            struct dijun_ril_req_base rb {};
            rb.slot_id = 0; rb.arg0 = 0;
            struct dijun_sc_hdr40 h {};
            h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
            h.payload_len = sizeof(rb);
            (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        }
        CHECK_7F(cli.xm_vonr_at_need_stepdown_[0] && cli.xm_vonr_at_pending_serial_[0] == 0 &&
                 g_m7f.eimscfg_volte == 3,
                 "T3j-fail: failed step-down latched xm_vonr_at_need_stepdown_=true & cleared pending_serial");

        /* Late code=7 ACK from canceled in-flight tx=12 MUST NOT flip acked back to true */
        inject_mradio_resp_7f(cli, 0, 7u, inflight_ser, 0);
        CHECK_7F(!cli.xm_vonr_at_acked_[0] && cli.xm_vonr_at_need_stepdown_[0],
                 "T3j-late: late code=7 ignored while VoNR disabled & need_stepdown remains latched");

        /* Retry SET_VONR_SWITCH(0) with tx=39 STILL failing but tx=41 recovered -> MUST step down 3->1! */
        g_m7f.fail_tx41_transport = false;
        g_m7f.ClearLogOnly();
        {
            struct dijun_ril_req_base rb {};
            rb.slot_id = 0; rb.arg0 = 0;
            struct dijun_sc_hdr40 h {};
            h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
            h.payload_len = sizeof(rb);
            (void)cli.Dispatch(wp_u->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        }
        g_m7f.fail_tx39_transport = false;
        CHECK_7F(g_m7f.Count(kXm7F, 41u) == 1 && g_m7f.eimscfg_volte == 1 &&
                 !cli.xm_vonr_at_need_stepdown_[0] && !cli.xm_vonr_at_acked_[0],
                 "T3j-retry: retry SET_VONR_SWITCH(0) stepped down 3->1 via tx=41 despite r39!=0");
    }

    wp_u->Close(*hub_u);
    printf("[PASS] T3: Safe VoNR IXmRadioM tx=12 AT+EIMSCFG=3 state machine & circuit-breaker verified\n");
}

/* ==================== T4: operator_config.json 39-Key Invariant ==================== */
static void test_t4_operator_config_invariant(void)
{
    const char *cfg_path = getenv("DIJUN_TEST_OPCFG_PATH");
    if (!cfg_path || !cfg_path[0]) {
        cfg_path = "bsp/ril-bridge/configs/operator_config.json";
    }
    int fd = open(cfg_path, O_RDONLY | O_CLOEXEC);
    CHECK_7F(fd >= 0, "T4: open operator_config.json (%s)", cfg_path);
    if (fd < 0) return;
    char buf[8192]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    CHECK_7F(n > 100, "T4: read operator_config.json bytes=%zd", n);

    /* Count top-level JSON keys ("  \"...\": ") */
    int keys = 0;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (strncmp(p, "  \"", 3) == 0 && strstr(p, "\": ") != nullptr &&
            (!nl || strstr(p, "\": ") < nl)) {
            keys++;
        }
        if (!nl) break;
        p = nl + 1;
    }
    CHECK_7F(keys == 39, "T4: operator_config.json preserves exact 39-key baseline (got %d)", keys);
    CHECK_7F(strstr(buf, "\"ut_prefer_vowifi_when_vowifi_registered\": false") != nullptr,
             "T4: ut_prefer_vowifi_when_vowifi_registered is false");
    CHECK_7F(strstr(buf, "\"volte_supported_bool\": true") != nullptr &&
             strstr(buf, "\"carrier_volte_sms_available_bool\": true") != nullptr &&
             strstr(buf, "\"ims_switch_on_by_default_bool\": true") != nullptr &&
             strstr(buf, "\"nr_mode_supported_list_int_array\"") != nullptr,
             "T4: VoLTE / SMS-over-IMS / 5G NR config keys 100%% preserved");
    CHECK_7F(strstr(buf, "\"vonr_supported_bool\"") == nullptr,
             "T4: zero unconsumed vonr_supported_bool bloat in operator_config.json");
    printf("[PASS] T4: operator_config.json 39-key invariant verified\n");
}

/* ==================== T5: 4-Thread TSan Concurrency Stress ==================== */
struct StressCtx7F {
    AidlRadioV3Client *cli = nullptr;
    WirePeer7F *wp = nullptr;
    int tid = 0;
};

static void *stress_worker_7f(void *arg)
{
    auto *ctx = static_cast<StressCtx7F *>(arg);
    for (int i = 0; i < 40; ++i) {
        if ((ctx->tid & 1) == 0) {
            (void)ctx->cli->probe_wifi_iwlan_active();
            (void)ctx->cli->tx_xm_mradio_send_eimscfg_vonr(0, (i & 1) != 0);
            struct dijun_ril_req_base rb {};
            rb.slot_id = 0;
            rb.arg0 = (i & 1);
            struct dijun_sc_hdr40 h {};
            h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
            h.payload_len = sizeof(rb);
            (void)ctx->cli->Dispatch(ctx->wp->sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
        } else {
            inject_mradio_resp_7f(*ctx->cli, 0, 7u, g_m7f.GetLastTx12Serial(), 0);
            vendor_push_ims_reg(0, 1, (i & 1) ? DIJUN_IMS_REG_TECH_NR : DIJUN_IMS_REG_TECH_IWLAN);
            if (g_ims_ops_7f && g_ims_ops_7f->GetImsDomain) {
                ReqDataInfo req{};
                req.serial = 8000 + i;
                req.request = 3007; /* GetImsDomain */
                req.slotId = 0;
                g_ims_ops_7f->GetImsDomain(&req);
            }
        }
    }
    return nullptr;
}

static void *mradio_lifecycle_worker_7f(void *arg)
{
    auto *ctx = static_cast<StressCtx7F *>(arg);
    auto &cli = *ctx->cli;
    for (int i = 0; i < 60; ++i) {
        if (ctx->tid == 0) {
            /* Simulate mtkfusionrild restart: release_slot(0) + rebind heap-allocated RefBinder7F xm_mradio/xm_ims */
            auto *new_xm = new RefBinder7F{0x52454637u, 6, true, {1}};
            auto *new_mr = new RefBinder7F{0x52454637u, 9, true, {1}};
            AIBinder *old_xm = nullptr;
            AIBinder *old_mr = nullptr;
            pthread_mutex_lock(&cli.mu_);
            old_xm = cli.slots_[0].xm_ims;
            old_mr = cli.slots_[0].xm_mradio;
            cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(new_xm);
            cli.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(new_mr);
            cli.cache_sim_[0] = kSimReady;
            cli.cache_vonr_[0] = true;
            pthread_mutex_unlock(&cli.mu_);
            if (old_xm) m7f_dec(old_xm);
            if (old_mr) m7f_dec(old_mr);
            if ((i % 7) == 0) {
                cli.release_slot(0);
            }
        } else if (ctx->tid == 1) {
            (void)cli.tx_xm_mradio_send_eimscfg_vonr(0, (i & 1) != 0);
        } else {
            inject_mradio_resp_7f(cli, 0, 7u, g_m7f.GetLastTx12Serial(), 0, 1 /* SOLICITED_ACK */);
            inject_mradio_ind_7f(cli, 0, 1u, 1 /* UNSOLICITED_ACK */);
        }
    }
    return nullptr;
}

static void test_t5_tsan_concurrency_stress(void)
{
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char root[256]{};
    snprintf(root, sizeof(root), "%s/r3p5p7_f_tsan_%ld", base_tmp, (long)getpid());
    rm_tree_7f(root);
    char wlan_dir[320]{};
    snprintf(wlan_dir, sizeof(wlan_dir), "%s/sys/class/net/wlan0", root);
    mkdir_p_7f(wlan_dir);
    char wf[360]{}, ws[360]{};
    snprintf(wf, sizeof(wf), "%s/flags", wlan_dir);
    snprintf(ws, sizeof(ws), "%s/operstate", wlan_dir);
    write_file_7f(wf, "0x1043\n");
    write_file_7f(ws, "up\n");

    g_m7f.Reset();
    init_vendor_7f();
    vendor_push_ps_rat(0, HRIL_TECH_NR);
    setenv("DIJUN_RIL_MOCK_NET_ROOT", root, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeer7F>();
    CHECK_7F(wp_u->Open(*hub_u), "T5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    init_cli_7f(cli, hub_u.get(), true);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.activate_xm_ims_slot(0, false);

    pthread_t th[4]{};
    StressCtx7F ctxs[4]{};
    for (int t = 0; t < 4; ++t) {
        ctxs[t].cli = &cli;
        ctxs[t].wp = wp_u.get();
        ctxs[t].tid = t;
        CHECK_7F(pthread_create(&th[t], nullptr, stress_worker_7f, &ctxs[t]) == 0, "T5: spawn thread %d", t);
    }
    for (int t = 0; t < 4; ++t) {
        pthread_join(th[t], nullptr);
    }
    CHECK_7F(g_m7f.tx39_destructive_islast_hits == 0 && g_m7f.tx36_hits == 0 &&
             g_m7f.trigger_ims_cfg_cmd_hits == 0 && g_m7f.prop_volte_state == 1 && g_m7f.nr_cc == 1,
             "T5: 4-thread stress maintained ZERO destructive tx39/tx36/triggerImsCfgCommand");

    /* T5b (R2 P1-2): 3-thread heap-refcounted xm_mradio/xm_ims release_slot + rebind + tx12 + resp/ind UAF/TSan stress */
    {
        auto cli2_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
        auto &cli2 = *cli2_u;
        init_cli_7f(cli2, hub_u.get(), false);
        cli2.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(new RefBinder7F{0x52454637u, 6, true, {1}});
        cli2.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(new RefBinder7F{0x52454637u, 9, true, {1}});
        pthread_t th2[3]{};
        StressCtx7F c2[3]{};
        for (int t = 0; t < 3; ++t) {
            c2[t].cli = &cli2;
            c2[t].wp = wp_u.get();
            c2[t].tid = t;
            CHECK_7F(pthread_create(&th2[t], nullptr, mradio_lifecycle_worker_7f, &c2[t]) == 0,
                     "T5b: spawn xm_mradio lifecycle thread %d", t);
        }
        for (int t = 0; t < 3; ++t) {
            pthread_join(th2[t], nullptr);
        }
        cli2.release_slot(0);
        CHECK_7F(cli2.slots_[0].xm_mradio == nullptr && cli2.slots_[0].xm_ims == nullptr,
                 "T5b: heap-refcounted xm_mradio/xm_ims lifecycle stress passed with 0 UAF / 0 leak / 0 race");
    }

    wp_u->Close(*hub_u);
    DijunRilVendorShutdown();
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    rm_tree_7f(root);
    printf("[PASS] T5: 4-thread TSan concurrency stress passed\n");
}

int main(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    int fd_before = count_open_fds_7f();

    test_t1_vowifi_epdg_gate();
    test_t2_ims_domain_callui_parity();
    test_t3_vonr_mradio_at_state_machine();
    test_t4_operator_config_invariant();
    test_t5_tsan_concurrency_stress();

    DijunRilVendorShutdown();
    int fd_after = count_open_fds_7f();
    int fd_delta = fd_after - fd_before;
    CHECK_7F(fd_delta == 0, "FD hygiene: fd_before=%d fd_after=%d fd_delta=%d", fd_before, fd_after, fd_delta);

    printf("RESULT: PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_before, fd_after, fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
