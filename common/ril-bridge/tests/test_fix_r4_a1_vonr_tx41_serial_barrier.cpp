// SPDX-License-Identifier: Apache-2.0
/*
 * Alpha R4 Wave R4-A1 (R4-11 5G VoNR tx=41 Serial Barrier & AT Readback Loop)
 * Host 3-Mode Adversarial & Anti-Regression Test Suite
 *
 * Verifies:
 *   S1: All 4 tx=41 (setImscfg) call sites strictly serialize behind code=35:
 *       (1) sync_xm_ims_sms_domain, (2) activate_xm_ims_slot,
 *       (3) maybe_check_nas_sms_auto clear imscfg_sms, (4) SET_VONR_SWITCH(0) step-down;
 *       plus SET_VONR_SWITCH(0) cancels in-flight & queued tx=12, rapid 0->1 waits for
 *       step-down code=35, and Sidecar persist.vendor.mtk.vonr.enable property sync.
 *   S2: Out-of-order / stale / mismatched code=35 serial rejection, back-to-back dual
 *       tx=41 ordering, code=35 radio_err!=0 suppression, transport-fail rollback to
 *       prior in-flight tx=41, and direct tx_xm_set_imscfg(..., &out_serial) contract.
 *   S3: 3000ms missed-code=35 timeout guard: exact boundary (2999ms hold vs 3000ms
 *       single-shot fallback), zero retry storms, late code=35 ignored after timeout,
 *       want_vonr=false / circuit-open / kill-switch suppress fallback, HasPendingRequests().
 *   S4: Post-tx=12 code=7 OK sequential readback AT+EIMSCFG? ("+EIMSCFG:") -> AT+CEVDP?
 *       ("+CEVDP:") -> single-shot AT+CEVDP=4 ("") when <4 & circuit closed; end-to-end
 *       verification of ril_bridge_diag.log & ril_bridge.status; readback error tolerance
 *       and generation cancellation on SET_VONR_SWITCH(0).
 *   S5: #513/#529/#537 ironclad invariants (0 tx=36, 0 tx=39 isLast!=0, 0 AT+EIMSCFG=0,0,0,0)
 *       + 4-thread heap-refcounted RefBinderA1 concurrency stress + fd_delta == 0.
 */

#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#define private public
#define main dijun_ril_bridge_unused_main_r4a1
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

static void check_a1(bool cond, const char *fmt, ...)
{
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_fail.fetch_add(1, std::memory_order_relaxed);
    fprintf(stderr, "[FAIL] ");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
}

#define CHECK_A1(cond, fmt, ...) check_a1((cond), fmt, ##__VA_ARGS__)

static int count_open_fds_a1(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static const char *test_tmpdir_a1(void)
{
    const char *t = getenv("DIJUN_TEST_TMPDIR");
    if (t && t[0]) return t;
    t = getenv("TMPDIR");
    if (t && t[0]) return t;
    return ".";
}

static bool read_file_all_a1(const char *path, char *buf, size_t cap)
{
    if (!buf || cap == 0) return false;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t off = 0;
    while (off + 1u < cap) {
        ssize_t r = read(fd, buf + off, cap - 1u - off);
        if (r <= 0) break;
        off += static_cast<size_t>(r);
    }
    close(fd);
    buf[off] = '\0';
    return off > 0;
}

/* ==================== Mock Parcel & Heap-Refcounted Binders ==================== */
struct MockParcelA1 {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

struct RefBinderA1 {
    uint32_t magic = 0x52454641u;
    int kind = 0; /* 1=voice, 6=xm_ims, 9=xm_mradio, 2=modem, 3=net, 4=data, 5=msg, 7=ims, 8=ims_voice */
    bool heap_owned = false;
    std::atomic<int> refs{1};
};

static RefBinderA1 g_voice_a1{0x52454641u, 1, false, {1}};
static RefBinderA1 g_modem_a1{0x52454641u, 2, false, {1}};
static RefBinderA1 g_net_a1{0x52454641u, 3, false, {1}};
static RefBinderA1 g_data_a1{0x52454641u, 4, false, {1}};
static RefBinderA1 g_msg_a1{0x52454641u, 5, false, {1}};
static RefBinderA1 g_xm_a1{0x52454641u, 6, false, {1}};
static RefBinderA1 g_ims_a1{0x52454641u, 7, false, {1}};
static RefBinderA1 g_ims_voice_a1{0x52454641u, 8, false, {1}};
static RefBinderA1 g_mradio_a1{0x52454641u, 9, false, {1}};

static void ma1_inc(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderA1 *>(b);
    if (rb->magic == 0x52454641u && rb->heap_owned) {
        rb->refs.fetch_add(1, std::memory_order_relaxed);
    }
}

static void ma1_dec(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderA1 *>(b);
    if (rb->magic == 0x52454641u && rb->heap_owned) {
        if (rb->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete rb;
        }
    }
}

static bool ma1_alive(const AIBinder *b)
{
    if (!b) return false;
    const auto *rb = reinterpret_cast<const RefBinderA1 *>(b);
    return rb->magic == 0x52454641u;
}

static binder_status_t ma1_prep(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcelA1());
    return 0;
}

static void ma1_del(AParcel *p)
{
    delete reinterpret_cast<MockParcelA1 *>(p);
}

static int32_t ma1_gpos(const AParcel *p)
{
    return reinterpret_cast<const MockParcelA1 *>(p)->pos;
}

static binder_status_t ma1_spos(const AParcel *p, int32_t pos)
{
    auto *mp = const_cast<MockParcelA1 *>(reinterpret_cast<const MockParcelA1 *>(p));
    if (pos < 0 || pos > mp->size) return -EINVAL;
    mp->pos = pos;
    return 0;
}

static binder_status_t ma1_wi32(AParcel *p, int32_t v)
{
    auto *mp = reinterpret_cast<MockParcelA1 *>(p);
    if (mp->pos + 4 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 4);
    mp->pos += 4;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t ma1_ri32(const AParcel *p, int32_t *v)
{
    auto *mp = const_cast<MockParcelA1 *>(reinterpret_cast<const MockParcelA1 *>(p));
    if (mp->pos + 4 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 4);
    mp->pos += 4;
    return 0;
}

static binder_status_t ma1_wi64(AParcel *p, int64_t v)
{
    auto *mp = reinterpret_cast<MockParcelA1 *>(p);
    if (mp->pos + 8 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 8);
    mp->pos += 8;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t ma1_ri64(const AParcel *p, int64_t *v)
{
    auto *mp = const_cast<MockParcelA1 *>(reinterpret_cast<const MockParcelA1 *>(p));
    if (mp->pos + 8 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 8);
    mp->pos += 8;
    return 0;
}

static binder_status_t ma1_wbool(AParcel *p, bool v) { return ma1_wi32(p, v ? 1 : 0); }
static binder_status_t ma1_rbool(const AParcel *p, bool *v)
{
    int32_t t = 0;
    binder_status_t rc = ma1_ri32(p, &t);
    if (rc == 0 && v) *v = (t != 0);
    return rc;
}

static binder_status_t ma1_wstr(AParcel *p, const char *s, int32_t len)
{
    auto *mp = reinterpret_cast<MockParcelA1 *>(p);
    if (!s || len < 0) return ma1_wi32(p, -1);
    binder_status_t rc = ma1_wi32(p, len);
    if (rc != 0) return rc;
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, s, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t ma1_rstr(const AParcel *p, void *data, ParcelStringAllocFn alloc_fn)
{
    auto *mp = const_cast<MockParcelA1 *>(reinterpret_cast<const MockParcelA1 *>(p));
    int32_t len = -1;
    binder_status_t rc = ma1_ri32(p, &len);
    if (rc != 0) return rc;
    if (len < 0) return 0;
    if (mp->pos + len > mp->size) return -ENODATA;
    char *out = nullptr;
    if (!alloc_fn(data, len + 1, &out) || !out) return -ENOMEM;
    if (len > 0) memcpy(out, mp->data + mp->pos, static_cast<size_t>(len));
    out[len] = '\0';
    mp->pos += len;
    return 0;
}

static bool read_len_str_a1(const uint8_t *buf, int32_t sz, int32_t &off, char *out, size_t cap)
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
    size_t cp = (static_cast<size_t>(len) < cap - 1u) ? static_cast<size_t>(len) : (cap - 1u);
    if (cp > 0) memcpy(out, buf + off, cp);
    out[cp] = '\0';
    off += len;
    return true;
}

/* ==================== Mock T800 Modem Recorder ==================== */
struct TxRecA1 {
    int bkind = 0;
    transaction_code_t code = 0;
    int32_t serial = 0;
    int32_t i32[8]{};
    int32_t i32_n = 0;
    int32_t str_arr_cnt = -1;
    char s0[96]{};
    char s1[96]{};
    int32_t client_id = -1;
};

struct MockModemA1 {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRecA1 log[512]{};
    size_t n = 0;

    int tx36_hits = 0;
    int tx39_bad_islast_hits = 0;
    int eimscfg_zero_hits = 0;
    int tx41_hits = 0;
    int tx12_hits = 0;
    int eimscfg_volte = 1;
    int eimscfg_sms = 0;
    int eimscfg_eims = 1;
    int cevdp = 3;
    int32_t last_tx41_serial = 0;
    int32_t last_tx12_serial = 0;
    bool fail_tx41 = false;
    bool fail_tx12 = false;
    bool fail_tx39 = false;

    /* Sidecar property hook tracking */
    char last_prop_key[96]{};
    char last_prop_val[64]{};
    int prop_set_calls = 0;
    int prop_vonr_val = -1;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        tx36_hits = 0;
        tx39_bad_islast_hits = 0;
        eimscfg_zero_hits = 0;
        tx41_hits = 0;
        tx12_hits = 0;
        eimscfg_volte = 1;
        eimscfg_sms = 0;
        eimscfg_eims = 1;
        cevdp = 3;
        last_tx41_serial = 0;
        last_tx12_serial = 0;
        fail_tx41 = false;
        fail_tx12 = false;
        fail_tx39 = false;
        last_prop_key[0] = '\0';
        last_prop_val[0] = '\0';
        prop_set_calls = 0;
        prop_vonr_val = -1;
        pthread_mutex_unlock(&mu);
    }

    void ClearLog()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        pthread_mutex_unlock(&mu);
    }

    int Count(int bkind, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        int c = 0;
        for (size_t i = 0; i < n; ++i) {
            if (log[i].bkind == bkind && log[i].code == code) c++;
        }
        pthread_mutex_unlock(&mu);
        return c;
    }

    int CountTx12Cmd(const char *prefix)
    {
        pthread_mutex_lock(&mu);
        int c = 0;
        size_t plen = strlen(prefix);
        for (size_t i = 0; i < n; ++i) {
            if (log[i].bkind == 9 && log[i].code == 12u &&
                strncmp(log[i].s0, prefix, plen) == 0) {
                c++;
            }
        }
        pthread_mutex_unlock(&mu);
        return c;
    }

    bool LastRec(int bkind, transaction_code_t code, TxRecA1 *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = n; i > 0; --i) {
            if (log[i - 1u].bkind == bkind && log[i - 1u].code == code) {
                if (out) *out = log[i - 1u];
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    bool LastTx12Matching(const char *cmd, TxRecA1 *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = n; i > 0; --i) {
            if (log[i - 1u].bkind == 9 && log[i - 1u].code == 12u &&
                strcmp(log[i - 1u].s0, cmd) == 0) {
                if (out) *out = log[i - 1u];
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    int32_t GetLastTx41Serial()
    {
        pthread_mutex_lock(&mu);
        int32_t s = last_tx41_serial;
        pthread_mutex_unlock(&mu);
        return s;
    }

    int32_t GetLastTx12Serial()
    {
        pthread_mutex_lock(&mu);
        int32_t s = last_tx12_serial;
        pthread_mutex_unlock(&mu);
        return s;
    }
};

static MockModemA1 g_ma1;

static int mock_prop_set_a1(const char *key, const char *val)
{
    pthread_mutex_lock(&g_ma1.mu);
    if (key) snprintf(g_ma1.last_prop_key, sizeof(g_ma1.last_prop_key), "%s", key);
    if (val) snprintf(g_ma1.last_prop_val, sizeof(g_ma1.last_prop_val), "%s", val);
    g_ma1.prop_set_calls++;
    if (key && strcmp(key, "persist.vendor.mtk.vonr.enable") == 0 && val) {
        g_ma1.prop_vonr_val = atoi(val);
    }
    pthread_mutex_unlock(&g_ma1.mu);
    return 0;
}

static binder_status_t ma1_transact(AIBinder *b, transaction_code_t code, AParcel **in_p,
                                    AParcel **out_p, binder_flags_t)
{
    if (out_p) *out_p = nullptr;
    MockParcelA1 *p = (in_p && *in_p) ? reinterpret_cast<MockParcelA1 *>(*in_p) : nullptr;
    const auto *rb = reinterpret_cast<const RefBinderA1 *>(b);
    const int bkind = (rb && rb->magic == 0x52454641u) ? rb->kind : 0;
    binder_status_t ret = 0;

    pthread_mutex_lock(&g_ma1.mu);
    TxRecA1 rec{};
    rec.bkind = bkind;
    rec.code = code;
    if (p) {
        int32_t ni = p->size / 4;
        if (ni > 8) ni = 8;
        rec.i32_n = ni;
        for (int32_t i = 0; i < ni; ++i) memcpy(&rec.i32[i], p->data + i * 4, 4);
        if (ni >= 1) rec.serial = rec.i32[0];
    }

    if (bkind == 1 && code == 36u) {
        g_ma1.tx36_hits++;
    } else if (bkind == 6 && code == 39u && rec.i32_n >= 5) {
        if (g_ma1.fail_tx39) {
            ret = -EPIPE;
        } else if (rec.i32[4] != 0) {
            g_ma1.tx39_bad_islast_hits++;
        }
    } else if (bkind == 6 && code == 41u && rec.i32_n >= 7) {
        if (g_ma1.fail_tx41) {
            ret = -EPIPE;
        } else {
            g_ma1.tx41_hits++;
            g_ma1.last_tx41_serial = rec.serial;
            g_ma1.eimscfg_volte = rec.i32[1] & 1;
            g_ma1.eimscfg_sms = rec.i32[5] & 1;
            g_ma1.eimscfg_eims = rec.i32[6] & 1;
            if (g_ma1.eimscfg_volte == 0) g_ma1.eimscfg_zero_hits++;
        }
    } else if (bkind == 9 && code == 12u && p) {
        int32_t off = 0, ser = 0, cnt = -1, cid = -1;
        if (p->size >= 8) {
            memcpy(&ser, p->data, 4);
            memcpy(&cnt, p->data + 4, 4);
            off = 8;
        }
        rec.serial = ser;
        rec.str_arr_cnt = cnt;
        if (cnt >= 1) (void)read_len_str_a1(p->data, p->size, off, rec.s0, sizeof(rec.s0));
        if (cnt >= 2) (void)read_len_str_a1(p->data, p->size, off, rec.s1, sizeof(rec.s1));
        if (off + 4 <= p->size) memcpy(&cid, p->data + off, 4);
        rec.client_id = cid;
        if (g_ma1.fail_tx12) {
            ret = -EPIPE;
        } else {
            g_ma1.tx12_hits++;
            g_ma1.last_tx12_serial = ser;
            if (strstr(rec.s0, "AT+EIMSCFG=0,0,0,0") != nullptr) {
                g_ma1.eimscfg_zero_hits++;
            }
            int p0 = 0, p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0;
            if (cnt == 2 && rec.s1[0] == '\0' && cid == 0 &&
                sscanf(rec.s0, "AT+EIMSCFG=%d,%d,%d,%d,%d,%d", &p0, &p1, &p2, &p3, &p4, &p5) == 6) {
                g_ma1.eimscfg_volte = p0;
                g_ma1.eimscfg_sms = p4;
                g_ma1.eimscfg_eims = p5;
            }
            int cv = -1;
            if (cnt == 2 && rec.s1[0] == '\0' && cid == 0 &&
                sscanf(rec.s0, "AT+CEVDP=%d", &cv) == 1) {
                g_ma1.cevdp = cv;
            }
        }
    }

    if (ret == 0 && g_ma1.n < 512u) {
        g_ma1.log[g_ma1.n++] = rec;
    }
    pthread_mutex_unlock(&g_ma1.mu);

    if (in_p && *in_p) {
        ma1_del(*in_p);
        *in_p = nullptr;
    }
    return ret;
}

struct WirePeerA1 {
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
    void DrainAll()
    {
        uint8_t buf[512];
        while (recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
    }
};

static void init_cli_a1(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.ok = true;
    cli.api_.incStrong = ma1_inc;
    cli.api_.decStrong = ma1_dec;
    cli.api_.isAlive = ma1_alive;
    cli.api_.prepareTx = ma1_prep;
    cli.api_.transact = ma1_transact;
    cli.api_.parcelDelete = ma1_del;
    cli.api_.getDataPos = ma1_gpos;
    cli.api_.setDataPos = ma1_spos;
    cli.api_.writeInt32 = ma1_wi32;
    cli.api_.readInt32 = ma1_ri32;
    cli.api_.writeInt64 = ma1_wi64;
    cli.api_.readInt64 = ma1_ri64;
    cli.api_.writeBool = ma1_wbool;
    cli.api_.readBool = ma1_rbool;
    cli.api_.writeString = ma1_wstr;
    cli.api_.readString = ma1_rstr;
    cli.sys_prop_set_hook_ = mock_prop_set_a1;

    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(&g_modem_a1);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(&g_net_a1);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(&g_data_a1);
        cli.slots_[s].voice = reinterpret_cast<AIBinder *>(&g_voice_a1);
        cli.slots_[s].ims_voice = reinterpret_cast<AIBinder *>(&g_ims_voice_a1);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(&g_msg_a1);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(&g_ims_a1);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(&g_xm_a1);
        cli.slots_[s].xm_mradio = reinterpret_cast<AIBinder *>(&g_mradio_a1);
        cli.slots_[s].modem_resp = reinterpret_cast<AIBinder *>(&g_modem_a1);
        cli.slots_[s].net_resp = reinterpret_cast<AIBinder *>(&g_net_a1);
        cli.cache_sim_[s] = (s == 0) ? kSimReady : kSimNotInserted;
        cli.cache_radio_[s] = (s == 0) ? 1 : 0;
        cli.cache_vonr_[s] = true;
    }
}

static void inject_code35_a1(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t radio_err,
                             int32_t resp_type = 0)
{
    MockParcelA1 p;
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), 1);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), 16);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), resp_type);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), radio_err);
    p.pos = 0;
    cli.handle_xm_ims_resp(slot, 35u, reinterpret_cast<const AParcel *>(&p));
}

static void inject_code7_a1(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t radio_err,
                            const char *const *lines = nullptr, int32_t line_cnt = -1,
                            int32_t resp_type = 0)
{
    MockParcelA1 p;
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), 1);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), 16);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), resp_type);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), serial);
    (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), radio_err);
    if (line_cnt >= 0) {
        (void)ma1_wi32(reinterpret_cast<AParcel *>(&p), line_cnt);
        for (int32_t i = 0; i < line_cnt; ++i) {
            const char *s = (lines && lines[i]) ? lines[i] : "";
            (void)ma1_wstr(reinterpret_cast<AParcel *>(&p), s, static_cast<int32_t>(strlen(s)));
        }
    }
    p.pos = 0;
    cli.handle_xm_mradio_resp(slot, 7u, reinterpret_cast<const AParcel *>(&p));
}

static void dispatch_vonr_switch_a1(AidlRadioV3Client &cli, WirePeerA1 &wp, int slot, bool en)
{
    struct dijun_ril_req_base rb {};
    rb.slot_id = slot;
    rb.arg0 = en ? 1 : 0;
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.opcode = DIJUN_RIL_OP_SET_VONR_SWITCH;
    h.payload_len = sizeof(rb);
    (void)cli.Dispatch(wp.sv[0], h, reinterpret_cast<const uint8_t *>(&rb));
    wp.DrainAll();
}

/* ==================== S1: All 4 tx=41 Call Sites + SET_VONR_SWITCH(0) Cancellation ==================== */
static void test_s1_all_four_tx41_sites_and_stepdown(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    /* Site #2: activate_xm_ims_slot (boot first-overwrite culprit) */
    cli.activate_xm_ims_slot(0, false);
    TxRecA1 r41{};
    CHECK_A1(g_ma1.LastRec(6, 41u, &r41) && r41.serial > 0, "S1-site2: activate emitted tx=41");
    CHECK_A1(g_ma1.Count(9, 12u) == 0,
             "S1-site2: ZERO concurrent tx=12 before code=35 (got %d)", g_ma1.Count(9, 12u));
    CHECK_A1(cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(r41.serial) &&
             cli.xm_tx41_barrier_[0].want_vonr && !cli.xm_tx41_barrier_[0].want_sms_ip,
             "S1-site2: barrier armed with exact tx=41 serial=%d", r41.serial);
    CHECK_A1(g_ma1.prop_vonr_val == 1 && cli.sidecar_vonr_prop_val_ == 1,
             "S1-prop: persist.vendor.mtk.vonr.enable=1 synced on activate");

    /* Exact code=35 releases barrier and dispatches tx=12 AFTER tx=41 */
    inject_code35_a1(cli, 0, r41.serial, 0);
    TxRecA1 r12{};
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && g_ma1.LastRec(9, 12u, &r12) &&
             strcmp(r12.s0, "AT+EIMSCFG=3,0,0,0,0,1") == 0 && r12.s1[0] == '\0' &&
             !cli.xm_tx41_barrier_[0].in_flight && cli.xm_tx41_barrier_[0].pending_tx41_serial == 0u,
             "S1-site2: code=35 dispatched tx=12 AT+EIMSCFG=3,0,0,0,0,1 after barrier cleared");
    inject_code7_a1(cli, 0, r12.serial, 0);
    CHECK_A1(cli.xm_vonr_at_acked_[0] && g_ma1.eimscfg_volte == 3,
             "S1-site2: code=7 acked VoNR=3");

    /* Site #1: sync_xm_ims_sms_domain (IMS reg SMS-over-IP promotion) */
    g_ma1.ClearLog();
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.sync_xm_ims_sms_domain(0, false);
    TxRecA1 s1_41{};
    CHECK_A1(g_ma1.LastRec(6, 41u, &s1_41) && g_ma1.Count(9, 12u) == 0 &&
             cli.xm_tx41_barrier_[0].in_flight && cli.xm_tx41_barrier_[0].want_sms_ip &&
             !cli.xm_vonr_at_acked_[0],
             "S1-site1: sync_xm_ims_sms_domain holds tx=12 until code=35 & clears stale acked");
    inject_code35_a1(cli, 0, s1_41.serial, 0);
    TxRecA1 s1_12{};
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && g_ma1.LastRec(9, 12u, &s1_12) &&
             strcmp(s1_12.s0, "AT+EIMSCFG=3,0,0,0,1,1") == 0 && g_ma1.eimscfg_volte == 3 &&
             g_ma1.eimscfg_sms == 1,
             "S1-site1: code=35 dispatched tx=12 AT+EIMSCFG=3,0,0,0,1,1");
    inject_code7_a1(cli, 0, s1_12.serial, 0);
    CHECK_A1(cli.xm_vonr_at_acked_[0], "S1-site1: acked after code=7");

    /* Site #3: maybe_check_nas_sms_auto clearing imscfg_sms (sms=1 -> sms=0) */
    setenv("DIJUN_RIL_NAS_SMS_MODE", "force", 1);
    cli.slots_[0].nas_sms_auto_applied = false;
    g_ma1.ClearLog();
    cli.maybe_check_nas_sms_auto(0, monotonic_ms());
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    TxRecA1 s3_41{};
    CHECK_A1(g_ma1.LastRec(6, 41u, &s3_41) && g_ma1.Count(9, 12u) == 0 &&
             cli.xm_tx41_barrier_[0].in_flight && !cli.xm_tx41_barrier_[0].want_sms_ip &&
             cli.xm_tx41_barrier_[0].want_vonr,
             "S1-site3: maybe_check_nas_sms_auto holds tx=12 until code=35");
    inject_code35_a1(cli, 0, s3_41.serial, 0);
    TxRecA1 s3_12{};
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && g_ma1.LastRec(9, 12u, &s3_12) &&
             strcmp(s3_12.s0, "AT+EIMSCFG=3,0,0,0,0,1") == 0 && g_ma1.eimscfg_volte == 3 &&
             g_ma1.eimscfg_sms == 0,
             "S1-site3: code=35 dispatched tx=12 AT+EIMSCFG=3,0,0,0,0,1");

    /* Site #4a: SET_VONR_SWITCH(0) while tx=12 is IN-FLIGHT cancels it, bumps gen, steps down via tx=41 */
    const uint32_t gen_before_off = cli.xm_tx41_barrier_[0].gen;
    const int32_t canceled_tx12_ser = s3_12.serial;
    g_ma1.ClearLog();
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    TxRecA1 s4_41{};
    CHECK_A1(g_ma1.LastRec(6, 41u, &s4_41) && g_ma1.Count(9, 12u) == 0 &&
             !cli.cache_vonr_[0] && !cli.xm_tx41_barrier_[0].want_vonr &&
             cli.xm_tx41_barrier_[0].gen > gen_before_off &&
             cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(s4_41.serial) &&
             cli.xm_vonr_at_pending_serial_[0] == 0 &&
             g_ma1.prop_vonr_val == 0 && g_ma1.eimscfg_volte == 1,
             "S1-site4a: SET_VONR_SWITCH(0) bumped gen, canceled in-flight tx=12, tracked step-down tx=41");

    /* Late code=7 for canceled tx=12 MUST be ignored & trigger ZERO readbacks */
    inject_code7_a1(cli, 0, canceled_tx12_ser, 0);
    CHECK_A1(!cli.xm_vonr_at_acked_[0] && g_ma1.Count(9, 12u) == 0,
             "S1-site4b: late code=7 for canceled tx=12 ignored with ZERO readback tx=12");

    /* Site #4d: Rapid 0->1 toggle while step-down tx=41 is STILL in-flight MUST wait for code=35! */
    dispatch_vonr_switch_a1(cli, *wp, 0, true);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].want_vonr && g_ma1.prop_vonr_val == 1,
             "S1-site4d: rapid 0->1 while step-down tx=41 in-flight defers tx=12 behind barrier");
    inject_code35_a1(cli, 0, s4_41.serial, 0);
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && g_ma1.eimscfg_volte == 3 && !cli.xm_tx41_barrier_[0].in_flight,
             "S1-site4d: step-down code=35 completion safely fires deferred tx=12");

    /* Site #4c: SET_VONR_SWITCH(0) while tx=41 barrier is queued (want_vonr=true) cancels queued tx=12 */
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    TxRecA1 q41{};
    CHECK_A1(g_ma1.LastRec(6, 41u, &q41) && cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].want_vonr && g_ma1.Count(9, 12u) == 0,
             "S1-site4c: armed queued tx=41 barrier");
    const uint32_t gen_queued = cli.xm_tx41_barrier_[0].gen;
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    CHECK_A1(!cli.xm_tx41_barrier_[0].want_vonr && cli.xm_tx41_barrier_[0].gen > gen_queued,
             "S1-site4c: SET_VONR_SWITCH(0) cleared want_vonr & bumped gen");
    inject_code35_a1(cli, 0, q41.serial, 0);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && !cli.xm_tx41_barrier_[0].in_flight,
             "S1-site4c: code=35 after SET_VONR_SWITCH(0) emits ZERO tx=12");

    wp->Close(*hub);
    printf("[PASS] S1: All 4 tx=41 serial barrier sites, cancellation, rapid 0->1 & sidecar prop verified\n");
}

/* ==================== S2: Out-of-Order / Stale Serial, Dual tx=41, Error & Rollback ==================== */
static void test_s2_stale_serial_dual_tx41_and_rollback(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());

    /* S2e: Direct tx_xm_set_imscfg out_serial contract (success & fail) */
    uint32_t out_s = 0u;
    CHECK_A1(cli.tx_xm_set_imscfg(0, true, false, false, false, false, true, &out_s) == 0 &&
             out_s == static_cast<uint32_t>(g_ma1.GetLastTx41Serial()) && out_s > 0u,
             "S2e: tx_xm_set_imscfg returns real allocated serial=%u", out_s);
    g_ma1.fail_tx41 = true;
    out_s = 999u;
    CHECK_A1(cli.tx_xm_set_imscfg(0, true, false, false, false, false, true, &out_s) != 0 && out_s == 0u,
             "S2e-fail: failed tx_xm_set_imscfg sets *out_serial=0");
    g_ma1.fail_tx41 = false;

    /* S2a: Stale / mismatched / zero / negative code=35 serials MUST be ignored */
    g_ma1.ClearLog();
    cli.activate_xm_ims_slot(0, false);
    const int32_t ser_a = g_ma1.GetLastTx41Serial();
    inject_code35_a1(cli, 0, ser_a - 1, 0);
    inject_code35_a1(cli, 0, ser_a + 1, 0);
    inject_code35_a1(cli, 0, 0, 0);
    inject_code35_a1(cli, 0, -5, 0);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(ser_a),
             "S2a: all mismatched/stale code=35 serials ignored without disturbing barrier");

    /* S2b: Back-to-back dual tx=41 (ser_a then ser_b): stale code=35(ser_a) MUST NOT fire tx=12 */
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.sync_xm_ims_sms_domain(0, true);
    const int32_t ser_b = g_ma1.GetLastTx41Serial();
    CHECK_A1(ser_b != ser_a && cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(ser_b),
             "S2b: second tx=41 superseded barrier ser_a=%d -> ser_b=%d", ser_a, ser_b);
    inject_code35_a1(cli, 0, ser_a, 0);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(ser_b),
             "S2b: out-of-order stale code=35(ser_a) ignored while waiting for ser_b");

    /* S2d: Third tx=41 transport failure rolls back to still-in-flight ser_b */
    g_ma1.fail_tx41 = true;
    uint32_t ser_c = 777u;
    CHECK_A1(cli.tx_xm_set_imscfg_with_barrier(0, false, true, &ser_c) != 0 && ser_c == 0u &&
             cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == static_cast<uint32_t>(ser_b) &&
             cli.xm_tx41_barrier_[0].want_sms_ip,
             "S2d: transport-failed tx=41 cleanly rolled back to in-flight ser_b");
    g_ma1.fail_tx41 = false;

    /* Now ser_b completes -> fires tx=12 with latest sms_ip=1 */
    inject_code35_a1(cli, 0, ser_b, 0);
    TxRecA1 r12{};
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && g_ma1.LastRec(9, 12u, &r12) &&
             strcmp(r12.s0, "AT+EIMSCFG=3,0,0,0,1,1") == 0,
             "S2b/d: matching code=35(ser_b) dispatched latest AT+EIMSCFG=3,0,0,0,1,1");

    /* S2c: code=35 with radio_err != 0 MUST NOT fire tx=12 and MUST clear cooldown */
    g_ma1.ClearLog();
    cli.last_xm_activate_ms_[0] = monotonic_ms();
    cli.sync_xm_ims_sms_domain(0, true);
    const int32_t ser_err = g_ma1.GetLastTx41Serial();
    inject_code35_a1(cli, 0, ser_err, 2 /* GENERIC_FAILURE */);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && !cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == 0u && cli.last_xm_activate_ms_[0] == 0,
             "S2c: code=35 radio_err!=0 clears barrier & cooldown with ZERO tx=12");

    /* S2f: Step-down tx=41 async code=35 radio_err!=0 MUST re-latch xm_vonr_at_need_stepdown_ for retry */
    cli.xm_vonr_at_acked_[0] = true;
    g_ma1.ClearLog();
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    const int32_t ser_dn_err = g_ma1.GetLastTx41Serial();
    CHECK_A1(cli.xm_tx41_barrier_[0].in_flight && cli.xm_tx41_barrier_[0].is_stepdown &&
             !cli.xm_vonr_at_need_stepdown_[0],
             "S2f: step-down tx=41 armed with is_stepdown=true");
    inject_code35_a1(cli, 0, ser_dn_err, 2 /* GENERIC_FAILURE */);
    CHECK_A1(!cli.xm_tx41_barrier_[0].in_flight && cli.xm_vonr_at_need_stepdown_[0] &&
             g_ma1.Count(9, 12u) == 0,
             "S2f: async code=35 radio_err!=0 on step-down re-latched xm_vonr_at_need_stepdown_=true");
    g_ma1.ClearLog();
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    const int32_t ser_dn_ok = g_ma1.GetLastTx41Serial();
    CHECK_A1(g_ma1.Count(6, 41u) == 1 && ser_dn_ok > 0, "S2f: retry SET_VONR_SWITCH(0) re-sent tx=41");
    inject_code35_a1(cli, 0, ser_dn_ok, 0);
    CHECK_A1(!cli.xm_tx41_barrier_[0].in_flight && !cli.xm_vonr_at_need_stepdown_[0] &&
             g_ma1.Count(9, 12u) == 0,
             "S2f: retry step-down code=35 OK cleared need_stepdown cleanly");

    wp->Close(*hub);
    printf("[PASS] S2: Stale/mismatched serials, dual tx=41, radio_err!=0 & rollback verified\n");
}

/* ==================== S3: 3000ms Missed-Callback Single-Shot Timeout Guard ==================== */
static void test_s3_timeout_single_shot_fallback(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());

    cli.activate_xm_ims_slot(0, false);
    const int32_t ser_t = g_ma1.GetLastTx41Serial();
    const int64_t armed = cli.xm_tx41_barrier_[0].armed_ms;
    const int64_t deadline = cli.xm_tx41_barrier_[0].deadline_ms;
    CHECK_A1(deadline == armed + 3000 && cli.HasPendingRequests(),
             "S3: deadline_ms == armed_ms + 3000 & HasPendingRequests()==true while in_flight");

    /* 2999ms: MUST NOT fire yet */
    cli.SweepXmTx41BarrierTimeouts(armed + 2999);
    CHECK_A1(g_ma1.Count(9, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight,
             "S3-2999ms: no premature fallback before 3000ms deadline");

    /* 3000ms: MUST clear barrier and fire EXACTLY ONCE */
    cli.SweepXmTx41BarrierTimeouts(armed + 3000);
    CHECK_A1(g_ma1.Count(9, 12u) == 1 && !cli.xm_tx41_barrier_[0].in_flight &&
             cli.xm_tx41_barrier_[0].pending_tx41_serial == 0u &&
             cli.xm_tx41_barrier_[0].timeout_fallback_used && !cli.HasPendingRequests(),
             "S3-3000ms: exact single-shot fallback fired & barrier cleared (HasPendingRequests==false)");

    /* Subsequent sweeps MUST NOT storm */
    cli.SweepXmTx41BarrierTimeouts(armed + 6000);
    cli.SweepXmTx41BarrierTimeouts(armed + 30000);
    CHECK_A1(g_ma1.Count(9, 12u) == 1, "S3-no-storm: repeated sweeps emit ZERO extra tx=12");

    /* Very late code=35 arriving AFTER timeout MUST be ignored */
    inject_code35_a1(cli, 0, ser_t, 0);
    CHECK_A1(g_ma1.Count(9, 12u) == 1, "S3-late-code35: late code=35 after timeout emits ZERO extra tx=12");

    /* Step-down barrier (want_vonr=false) timing out MUST emit ZERO tx=12 */
    g_ma1.ClearLog();
    cli.xm_vonr_at_acked_[0] = true;
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    const int64_t dn_deadline = cli.xm_tx41_barrier_[0].deadline_ms;
    CHECK_A1(cli.xm_tx41_barrier_[0].in_flight && !cli.xm_tx41_barrier_[0].want_vonr,
             "S3-stepdown: armed step-down barrier");
    cli.SweepXmTx41BarrierTimeouts(dn_deadline);
    CHECK_A1(!cli.xm_tx41_barrier_[0].in_flight && g_ma1.Count(9, 12u) == 0,
             "S3-stepdown-timeout: step-down timeout clears barrier with ZERO tx=12");

    /* Circuit-breaker open OR DIJUN_RIL_VONR_OEM_AT=0 timing out MUST emit ZERO tx=12 */
    cli.cache_vonr_[0] = true;
    cli.xm_vonr_at_circuit_open_[0] = true;
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    cli.SweepXmTx41BarrierTimeouts(cli.xm_tx41_barrier_[0].deadline_ms);
    CHECK_A1(!cli.xm_tx41_barrier_[0].in_flight && g_ma1.Count(9, 12u) == 0,
             "S3-cb-timeout: open circuit-breaker suppresses timeout fallback");

    cli.xm_vonr_at_circuit_open_[0] = false;
    setenv("DIJUN_RIL_VONR_OEM_AT", "0", 1);
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    cli.SweepXmTx41BarrierTimeouts(cli.xm_tx41_barrier_[0].deadline_ms);
    CHECK_A1(!cli.xm_tx41_barrier_[0].in_flight && g_ma1.Count(9, 12u) == 0,
             "S3-kill-timeout: DIJUN_RIL_VONR_OEM_AT=0 suppresses timeout fallback");
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    wp->Close(*hub);
    printf("[PASS] S3: 3000ms single-shot timeout guard & zero-storm invariants verified\n");
}

/* ==================== S4: AT+EIMSCFG? / AT+CEVDP? Readback Loop & <4 Elevation ==================== */
static void test_s4_at_readback_and_cevdp_elevation(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    const char *tmp = test_tmpdir_a1();
    char diag_path[256]{}, status_path[256]{};
    snprintf(diag_path, sizeof(diag_path), "%s/r4_a1_diag_%ld.log", tmp, static_cast<long>(getpid()));
    snprintf(status_path, sizeof(status_path), "%s/r4_a1_status_%ld.txt", tmp, static_cast<long>(getpid()));
    unlink(diag_path);
    unlink(status_path);
    setenv("DIJUN_RIL_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S4: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());

    /* S4a: AT+CEVDP? returns 4 -> readbacks logged & persisted, NO AT+CEVDP=4 sent */
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    TxRecA1 set3{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG=3,0,0,0,1,1", &set3),
             "S4a: AT+EIMSCFG=3,0,0,0,1,1 emitted");

    inject_code7_a1(cli, 0, set3.serial, 0);
    TxRecA1 q_eims{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG?", &q_eims) &&
             strcmp(q_eims.s1, "+EIMSCFG:") == 0 && q_eims.client_id == 0,
             "S4a: code=7 OK chained AT+EIMSCFG? with prefix '+EIMSCFG:'");

    const char *eims_resp[1] = {"+EIMSCFG: 3,0,0,0,1,1"};
    inject_code7_a1(cli, 0, q_eims.serial, 0, eims_resp, 1);
    TxRecA1 q_cevdp{};
    CHECK_A1(strcmp(cli.xm_vonr_readback_eimscfg_[0], "3,0,0,0,1,1") == 0 &&
             g_ma1.LastTx12Matching("AT+CEVDP?", &q_cevdp) &&
             strcmp(q_cevdp.s1, "+CEVDP:") == 0 && q_cevdp.client_id == 0,
             "S4a: AT+EIMSCFG? parsed '3,0,0,0,1,1' and chained AT+CEVDP? with prefix '+CEVDP:'");

    const char *cevdp4_resp[1] = {"+CEVDP: 4"};
    inject_code7_a1(cli, 0, q_cevdp.serial, 0, cevdp4_resp, 1);
    CHECK_A1(cli.xm_vonr_readback_cevdp_[0] == 4 && cli.xm_vonr_cevdp_set_state_[0] == 0 &&
             g_ma1.CountTx12Cmd("AT+CEVDP=4") == 0,
             "S4a: AT+CEVDP? == 4 stored & did NOT emit unnecessary AT+CEVDP=4");

    char st_buf[4096]{}, dg_buf[16384]{};
    CHECK_A1(read_file_all_a1(status_path, st_buf, sizeof(st_buf)) &&
             strstr(st_buf, "build_id=fix-r4p8-r1-r2-gate-and-hotbind-20261213") != nullptr &&
             strstr(st_buf, "vonr_at=1") != nullptr &&
             strstr(st_buf, "eimscfg_rb=3,0,0,0,1,1 cevdp_rb=4 cevdp_set=0 vonr_prop=1") != nullptr,
             "S4a-status: ril_bridge.status contains build_id, eimscfg_rb, cevdp_rb=4, vonr_prop=1");
    CHECK_A1(read_file_all_a1(diag_path, dg_buf, sizeof(dg_buf)) &&
             strstr(dg_buf, "readback AT+EIMSCFG? err=0 val=3,0,0,0,1,1") != nullptr &&
             strstr(dg_buf, "readback AT+CEVDP? err=0 vdp=4") != nullptr,
             "S4a-diag: ril_bridge_diag.log contains AT+EIMSCFG? & AT+CEVDP? readbacks");

    /* S4b: AT+CEVDP? returns 3 (<4) -> emits SINGLE-SHOT AT+CEVDP=4 ("") & records OK */
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    TxRecA1 set3_b{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG=3,0,0,0,1,1", &set3_b), "S4b: tx=12 emitted");
    inject_code7_a1(cli, 0, set3_b.serial, 0);
    TxRecA1 q_eims_b{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG?", &q_eims_b), "S4b: AT+EIMSCFG? emitted");
    inject_code7_a1(cli, 0, q_eims_b.serial, 0, eims_resp, 1);
    TxRecA1 q_cevdp_b{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+CEVDP?", &q_cevdp_b), "S4b: AT+CEVDP? emitted");
    const char *cevdp3_resp[1] = {"+CEVDP: 3"};
    inject_code7_a1(cli, 0, q_cevdp_b.serial, 0, cevdp3_resp, 1);
    TxRecA1 set_vdp4{};
    CHECK_A1(cli.xm_vonr_readback_cevdp_[0] == 3 &&
             g_ma1.CountTx12Cmd("AT+CEVDP=4") == 1 &&
             g_ma1.LastTx12Matching("AT+CEVDP=4", &set_vdp4) &&
             set_vdp4.s1[0] == '\0' && set_vdp4.client_id == 0 && g_ma1.cevdp == 4,
             "S4b: AT+CEVDP? == 3 (<4) emitted single-shot AT+CEVDP=4");
    inject_code7_a1(cli, 0, set_vdp4.serial, 0);
    CHECK_A1(cli.xm_vonr_cevdp_set_state_[0] == 1 && g_ma1.CountTx12Cmd("AT+CEVDP=4") == 1 &&
             g_ma1.CountTx12Cmd("AT+CEVDP?") == 1,
             "S4b: AT+CEVDP=4 OK sets cevdp_set=1 with ZERO infinite loop");
    CHECK_A1(read_file_all_a1(status_path, st_buf, sizeof(st_buf)) &&
             strstr(st_buf, "cevdp_rb=3 cevdp_set=1") != nullptr,
             "S4b-status: status snapshot shows cevdp_rb=3 cevdp_set=1");
    CHECK_A1(read_file_all_a1(diag_path, dg_buf, sizeof(dg_buf)) &&
             strstr(dg_buf, "AT+CEVDP=4 OK") != nullptr,
             "S4b-diag: diag log records AT+CEVDP=4 OK");

    /* S4c: AT+EIMSCFG? error does NOT trip VoNR circuit-breaker; garbage AT+CEVDP? does NOT emit AT+CEVDP=4 */
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    TxRecA1 set3_c{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG=3,0,0,0,1,1", &set3_c), "S4c: tx=12 emitted");
    inject_code7_a1(cli, 0, set3_c.serial, 0);
    TxRecA1 q_eims_c{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG?", &q_eims_c), "S4c: AT+EIMSCFG? emitted");
    inject_code7_a1(cli, 0, q_eims_c.serial, 2 /* query rejected */);
    TxRecA1 q_cevdp_c{};
    CHECK_A1(!cli.xm_vonr_at_circuit_open_[0] && cli.xm_vonr_at_acked_[0] &&
             strcmp(cli.xm_vonr_readback_eimscfg_[0], "err_2") == 0 &&
             g_ma1.LastTx12Matching("AT+CEVDP?", &q_cevdp_c),
             "S4c: readback error does NOT trip VoNR circuit-breaker and still queries AT+CEVDP?");
    const char *garbage_resp[1] = {"+CEVDP: invalid"};
    inject_code7_a1(cli, 0, q_cevdp_c.serial, 0, garbage_resp, 1);
    CHECK_A1(cli.xm_vonr_readback_cevdp_[0] == -1 && g_ma1.CountTx12Cmd("AT+CEVDP=4") == 0,
             "S4c: unparseable AT+CEVDP? sets -1 and NEVER emits AT+CEVDP=4");

    /* S4d: SET_VONR_SWITCH(0) mid-readback cancels remaining readback chain */
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, true);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    TxRecA1 set3_d{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG=3,0,0,0,1,1", &set3_d), "S4d: tx=12 emitted");
    inject_code7_a1(cli, 0, set3_d.serial, 0);
    TxRecA1 q_eims_d{};
    CHECK_A1(g_ma1.LastTx12Matching("AT+EIMSCFG?", &q_eims_d), "S4d: AT+EIMSCFG? in-flight");
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    inject_code7_a1(cli, 0, q_eims_d.serial, 0, eims_resp, 1);
    CHECK_A1(g_ma1.CountTx12Cmd("AT+CEVDP?") == 0 && g_ma1.CountTx12Cmd("AT+CEVDP=4") == 0,
             "S4d: SET_VONR_SWITCH(0) canceled in-flight readback chain cleanly");

    wp->Close(*hub);
    unlink(diag_path);
    unlink(status_path);
    unsetenv("DIJUN_RIL_DIAG_LOG");
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] S4: AT+EIMSCFG? / AT+CEVDP? readback loop, <4 elevation & diag/status logs verified\n");
}

/* ==================== S5: #513/#529/#537 Ironclad Invariants + 4-Thread RefBinder Stress ==================== */
struct StressCtxA1 {
    AidlRadioV3Client *cli = nullptr;
    WirePeerA1 *wp = nullptr;
    int tid = 0;
};

static void *stress_worker_a1(void *arg)
{
    auto *ctx = static_cast<StressCtxA1 *>(arg);
    auto &cli = *ctx->cli;
    const char *eims_l[1] = {"+EIMSCFG: 3,0,0,0,1,1"};
    const char *cevdp_l[1] = {"+CEVDP: 3"};
    for (int i = 0; i < 60; ++i) {
        if (ctx->tid == 0) {
            auto *nxm = new RefBinderA1{0x52454641u, 6, true, {1}};
            auto *nmr = new RefBinderA1{0x52454641u, 9, true, {1}};
            AIBinder *oxm = nullptr, *omr = nullptr;
            pthread_mutex_lock(&cli.mu_);
            oxm = cli.slots_[0].xm_ims;
            omr = cli.slots_[0].xm_mradio;
            cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(nxm);
            cli.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(nmr);
            cli.cache_sim_[0] = kSimReady;
            cli.cache_ims_reg_[0] = true;
            cli.cache_xm_ext_info_[0] = 0x5;
            pthread_mutex_unlock(&cli.mu_);
            if (oxm) ma1_dec(oxm);
            if (omr) ma1_dec(omr);
            if ((i % 9) == 0) {
                cli.release_slot(0);
            }
        } else if (ctx->tid == 1) {
            if ((i % 3) == 0) {
                pthread_mutex_lock(&cli.mu_);
                cli.last_xm_activate_ms_[0] = 0;
                pthread_mutex_unlock(&cli.mu_);
                cli.activate_xm_ims_slot(0, false);
            } else if ((i % 3) == 1) {
                cli.sync_xm_ims_sms_domain(0, true);
            } else {
                dispatch_vonr_switch_a1(cli, *ctx->wp, 0, (i & 1) != 0);
            }
        } else if (ctx->tid == 2) {
            int32_t s41 = g_ma1.GetLastTx41Serial();
            if (s41 > 0) {
                inject_code35_a1(cli, 0, s41, 0, (i & 1));
            }
            int32_t s12 = g_ma1.GetLastTx12Serial();
            if (s12 > 0) {
                if ((i % 3) == 0) {
                    inject_code7_a1(cli, 0, s12, 0, nullptr, -1, 1);
                } else if ((i % 3) == 1) {
                    inject_code7_a1(cli, 0, s12, 0, eims_l, 1, 0);
                } else {
                    inject_code7_a1(cli, 0, s12, 0, cevdp_l, 1, 0);
                }
            }
        } else {
            cli.SweepXmTx41BarrierTimeouts(monotonic_ms() + ((i % 4 == 0) ? 5000 : 0));
            (void)cli.tx_xm_ims_bearer_state_confirm(0, 1, 1, 0);
            if ((i % 5) == 0) {
                pthread_mutex_lock(&cli.mu_);
                cli.slots_[0].nas_sms_auto_applied = false;
                pthread_mutex_unlock(&cli.mu_);
                cli.maybe_check_nas_sms_auto(0, monotonic_ms());
            }
            cli.write_ril_status_snapshot(false);
        }
    }
    return nullptr;
}

static void test_s5_invariants_and_refbinder_stress(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");

    const char *tmp = test_tmpdir_a1();
    char st_path[256]{};
    snprintf(st_path, sizeof(st_path), "%s/r4_a1_stress_status_%ld.txt", tmp, static_cast<long>(getpid()));
    unlink(st_path);
    setenv("DIJUN_RIL_STATUS_PATH", st_path, 1);

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());

    /* Replace xm_ims & xm_mradio with heap-owned RefBinderA1 for ASan/LSan/TSan UAF verification */
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(new RefBinderA1{0x52454641u, 6, true, {1}});
    cli.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(new RefBinderA1{0x52454641u, 9, true, {1}});

    setenv("DIJUN_RIL_NAS_SMS_MODE", "force", 1);
    pthread_t th[4]{};
    StressCtxA1 ctx[4]{};
    for (int t = 0; t < 4; ++t) {
        ctx[t].cli = &cli;
        ctx[t].wp = wp.get();
        ctx[t].tid = t;
        CHECK_A1(pthread_create(&th[t], nullptr, stress_worker_a1, &ctx[t]) == 0,
                 "S5: spawn stress thread %d", t);
    }
    for (int t = 0; t < 4; ++t) {
        pthread_join(th[t], nullptr);
    }
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");

    cli.release_slot(0);
    CHECK_A1(cli.slots_[0].xm_ims == nullptr && cli.slots_[0].xm_mradio == nullptr &&
             !cli.xm_tx41_barrier_[0].in_flight && cli.xm_tx41_barrier_[0].pending_tx41_serial == 0u,
             "S5: release_slot cleaned heap RefBinderA1 & barrier with 0 UAF / 0 leak / 0 race");
    CHECK_A1(g_ma1.tx36_hits == 0 && g_ma1.tx39_bad_islast_hits == 0 && g_ma1.eimscfg_zero_hits == 0,
             "S5: ironclad #513/#529/#537 invariants held (tx36=%d bad_islast=%d eimscfg0=%d)",
             g_ma1.tx36_hits, g_ma1.tx39_bad_islast_hits, g_ma1.eimscfg_zero_hits);

    wp->Close(*hub);
    unlink(st_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] S5: Ironclad invariants & 4-thread RefBinderA1 concurrency stress verified\n");
}

/* ==================== S6: Adversarial Red-Team Anti-Regression Matrix ==================== */
static void test_s6_redteam_adversarial_edge_cases(void)
{
    g_ma1.Reset();
    unsetenv("DIJUN_RIL_VONR_OEM_AT");
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");

    const char *tmp = test_tmpdir_a1();
    char diag_path[256]{}, status_path[256]{};
    snprintf(diag_path, sizeof(diag_path), "%s/r4_a1_s6_diag_%ld.log", tmp, static_cast<long>(getpid()));
    snprintf(status_path, sizeof(status_path), "%s/r4_a1_s6_status_%ld.txt", tmp, static_cast<long>(getpid()));
    unlink(diag_path);
    unlink(status_path);
    setenv("DIJUN_RIL_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub = std::make_unique<BridgeHub>();
    auto wp = std::make_unique<WirePeerA1>();
    CHECK_A1(wp->Open(*hub), "S6: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub.get());
    auto &cli = *cli_u;
    init_cli_a1(cli, hub.get());

    /* S6a: Transport-failed tx=41 MUST restore bar.gen so legitimately in-flight tx=12 is NOT dropped */
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    const int32_t inflight_tx12 = g_ma1.GetLastTx12Serial();
    const uint32_t gen_before_fail = cli.xm_tx41_barrier_[0].gen;
    g_ma1.fail_tx41 = true;
    cli.sync_xm_ims_sms_domain(0, true);
    g_ma1.fail_tx41 = false;
    CHECK_A1(cli.xm_tx41_barrier_[0].gen == gen_before_fail && !cli.xm_tx41_barrier_[0].in_flight,
             "S6a: transport-failed tx=41 restored bar.gen=%u cleanly", gen_before_fail);
    inject_code7_a1(cli, 0, inflight_tx12, 0);
    CHECK_A1(cli.xm_vonr_at_acked_[0] && cli.vonr_enable_tx_ok_[0] == 1u &&
             g_ma1.CountTx12Cmd("AT+EIMSCFG?") == 1,
             "S6a: in-flight tx=12 still ACKed and chained AT+EIMSCFG? after failed tx=41");

    /* S6b: SET_VONR_SWITCH(1) while step-down tx=41(sms=1) in-flight MUST NOT clobber bar.want_sms_ip
     * even if a transient failed sync reset xm_imscfg_sms_sent_ to -1! */
    cli.reset_xm_vonr_barrier_locked(0, true);
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.last_xm_activate_ms_[0] = 0;
    g_ma1.ClearLog();
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    const int32_t dn_ser = g_ma1.GetLastTx41Serial();
    g_ma1.fail_tx41 = true;
    cli.sync_xm_ims_sms_domain(0, true); /* fails -> xm_imscfg_sms_sent_=-1, barrier keeps want_sms_ip=true */
    g_ma1.fail_tx41 = false;
    CHECK_A1(cli.xm_imscfg_sms_sent_[0] == -1 && cli.xm_tx41_barrier_[0].want_sms_ip,
             "S6b-pre: transient fail left sms_sent=-1 while barrier retained want_sms_ip=true");
    g_ma1.ClearLog();
    dispatch_vonr_switch_a1(cli, *wp, 0, true);
    CHECK_A1(cli.xm_tx41_barrier_[0].in_flight && cli.xm_tx41_barrier_[0].want_vonr &&
             cli.xm_tx41_barrier_[0].want_sms_ip && g_ma1.Count(9, 12u) == 0,
             "S6b: SET_VONR_SWITCH(1) preserved in-flight tx=41 want_sms_ip=true");
    inject_code35_a1(cli, 0, dn_ser, 0);
    TxRecA1 s6b_12{};
    CHECK_A1(g_ma1.LastRec(9, 12u, &s6b_12) && strcmp(s6b_12.s0, "AT+EIMSCFG=3,0,0,0,1,1") == 0,
             "S6b: code=35 preserved sms=1 in AT+EIMSCFG=3,0,0,0,1,1 (got '%s')", s6b_12.s0);

    /* S6c: Direct SET_VONR_SWITCH(1) bumps gen so a new AT+CEVDP?==3 cycle can still elevate AT+CEVDP=4 */
    cli.reset_xm_vonr_barrier_locked(0, true);
    cli.xm_imscfg_sms_sent_[0] = 1;
    cli.last_xm_activate_ms_[0] = 0;
    g_ma1.ClearLog();
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
    const char *eims_ok[1] = {"+EIMSCFG: 3,0,0,0,1,1"};
    const char *vdp3[1] = {"+CEVDP: 3"};
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, eims_ok, 1);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, vdp3, 1);
    CHECK_A1(g_ma1.CountTx12Cmd("AT+CEVDP=4") == 1, "S6c: first cycle sent AT+CEVDP=4");
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
    const uint32_t gen_c1 = cli.xm_tx41_barrier_[0].gen;
    dispatch_vonr_switch_a1(cli, *wp, 0, true);
    CHECK_A1(cli.xm_tx41_barrier_[0].gen > gen_c1, "S6c: direct SET_VONR_SWITCH(1) bumped gen");
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, eims_ok, 1);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, vdp3, 1);
    CHECK_A1(g_ma1.CountTx12Cmd("AT+CEVDP=4") == 2,
             "S6c: second direct SET_VONR_SWITCH(1) cycle elevated AT+CEVDP=4 cleanly");

    /* S6d: Step-down code=35 OK MUST clear stale eimscfg_rb so status never lies after VoNR OFF */
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    char st_buf[4096]{};
    CHECK_A1(cli.xm_vonr_readback_eimscfg_[0][0] == '\0' &&
             read_file_all_a1(status_path, st_buf, sizeof(st_buf)) &&
             strstr(st_buf, "eimscfg_rb=none") != nullptr,
             "S6d: step-down cleared stale eimscfg_rb to 'none' in status snapshot");

    /* S6e: Strict AT readback parser + >4 lines (up to 16) + CRLF log-injection hygiene */
    {
        char bad_vdp[3][128]{};
        copy_str(bad_vdp[0], 128, "+CEVDP: 3garbage");
        copy_str(bad_vdp[1], 128, "2.5");
        copy_str(bad_vdp[2], 128, "+CEVDP: 5");
        int32_t pv = -1;
        CHECK_A1(!AidlRadioV3Client::parse_cevdp_readback_lines(bad_vdp, 3, &pv) && pv == -1,
                 "S6e-vdp: parser rejected trailing garbage / float / out-of-range >4");

        char bad_eims[3][128]{};
        copy_str(bad_eims[0], 128, "AT+EIMSCFG?");
        copy_str(bad_eims[1], 128, "OK");
        copy_str(bad_eims[2], 128, "ERROR");
        char pe[48]{};
        CHECK_A1(!AidlRadioV3Client::parse_eimscfg_readback_lines(bad_eims, 3, pe, sizeof(pe)) && pe[0] == '\0',
                 "S6e-eims: parser rejected echo/'OK'/'ERROR' as EIMSCFG value");

        /* Multi-line >4 response with CRLF payload in line 6 */
        cli.reset_xm_vonr_barrier_locked(0, true);
        cli.cache_vonr_[0] = true;
        cli.last_xm_activate_ms_[0] = 0;
        g_ma1.ClearLog();
        cli.activate_xm_ims_slot(0, false);
        inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
        inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
        const char *many_lines[6] = {
            "", "INFO1", "INFO2", "INFO3", "INFO4",
            "+EIMSCFG: 3,0,0,0,1,1\r\nFAKE_INJECTED_LOG_LINE"
        };
        inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, many_lines, 6);
        char dg_buf[16384]{};
        CHECK_A1(strcmp(cli.xm_vonr_readback_eimscfg_[0], "3,0,0,0,1,1") == 0 &&
                 read_file_all_a1(diag_path, dg_buf, sizeof(dg_buf)) &&
                 strstr(dg_buf, "\nFAKE_INJECTED_LOG_LINE") == nullptr,
                 "S6e-multiline: line 6 parsed cleanly & CRLF injection sanitized out of diag log");
    }

    /* S6f: Dual-SIM persist.vendor.mtk.vonr.enable bitmask matches OS4 ImsConfigUtils (1<<slotId) */
    cli.cache_sim_[0] = kSimReady;
    cli.cache_sim_[1] = kSimReady;
    cli.cache_vonr_[0] = true;
    cli.cache_vonr_[1] = true;
    cli.last_xm_activate_ms_[1] = 0;
    cli.activate_xm_ims_slot(1, false);
    CHECK_A1(g_ma1.prop_vonr_val == 3 && cli.sidecar_vonr_prop_val_ == 3,
             "S6f-dual: dual-SIM both ON sets persist.vendor.mtk.vonr.enable=3 (got %d)", g_ma1.prop_vonr_val);
    dispatch_vonr_switch_a1(cli, *wp, 1, false);
    CHECK_A1(g_ma1.prop_vonr_val == 1 && cli.sidecar_vonr_prop_val_ == 1,
             "S6f-slot1-off: slot1 OFF preserves slot0 bit0 (prop=1, got %d)", g_ma1.prop_vonr_val);
    dispatch_vonr_switch_a1(cli, *wp, 1, true);
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    CHECK_A1(g_ma1.prop_vonr_val == 2 && cli.sidecar_vonr_prop_val_ == 2,
             "S6f-slot0-off: slot0 OFF preserves slot1 bit1 (prop=2, got %d)", g_ma1.prop_vonr_val);
    dispatch_vonr_switch_a1(cli, *wp, 1, false);
    CHECK_A1(g_ma1.prop_vonr_val == 0 && cli.sidecar_vonr_prop_val_ == 0,
             "S6f-both-off: both OFF sets prop=0 (got %d)", g_ma1.prop_vonr_val);
    cli.cache_sim_[1] = kSimNotInserted;
    cli.cache_vonr_[0] = true;

    /* S6g: code=35 radio_err!=0 resets xm_imscfg_sms_sent_=-1 so sync retries;
     * step-down timeout re-latches xm_vonr_at_need_stepdown_ for safe retry */
    cli.reset_xm_vonr_barrier_locked(0, true);
    cli.cache_ims_reg_[0] = false;
    cli.last_xm_activate_ms_[0] = 0;
    g_ma1.ClearLog();
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 1 /* RADIO_NOT_AVAILABLE */);
    CHECK_A1(cli.xm_imscfg_sms_sent_[0] == -1, "S6g-err35: code=35 error reset xm_imscfg_sms_sent_=-1");
    g_ma1.ClearLog();
    cli.sync_xm_ims_sms_domain(0, false);
    CHECK_A1(g_ma1.Count(6, 41u) == 1, "S6g-err35: subsequent sync_xm_ims_sms_domain(false) retried tx=41");
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);

    cli.xm_vonr_at_acked_[0] = true;
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    cli.SweepXmTx41BarrierTimeouts(cli.xm_tx41_barrier_[0].deadline_ms);
    CHECK_A1(cli.xm_vonr_at_need_stepdown_[0] && !cli.xm_tx41_barrier_[0].in_flight,
             "S6g-sd-to: step-down 3000ms timeout re-latched xm_vonr_at_need_stepdown_=true");
    g_ma1.ClearLog();
    dispatch_vonr_switch_a1(cli, *wp, 0, false);
    CHECK_A1(g_ma1.Count(6, 41u) == 1, "S6g-sd-to: retry SET_VONR_SWITCH(0) re-emitted tx=41");
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);

    /* S6h: AT+CEVDP=4 transport failure flushes cevdp_set=-1 to status snapshot immediately */
    cli.reset_xm_vonr_barrier_locked(0, true);
    cli.cache_vonr_[0] = true;
    cli.last_xm_activate_ms_[0] = 0;
    g_ma1.ClearLog();
    cli.activate_xm_ims_slot(0, false);
    inject_code35_a1(cli, 0, g_ma1.GetLastTx41Serial(), 0);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0);
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, eims_ok, 1);
    g_ma1.fail_tx12 = true;
    inject_code7_a1(cli, 0, g_ma1.GetLastTx12Serial(), 0, vdp3, 1);
    g_ma1.fail_tx12 = false;
    CHECK_A1(cli.xm_vonr_cevdp_set_state_[0] == -1 &&
             read_file_all_a1(status_path, st_buf, sizeof(st_buf)) &&
             strstr(st_buf, "cevdp_set=-1") != nullptr,
             "S6h: AT+CEVDP=4 transport failure immediately flushed cevdp_set=-1 to status");

    wp->Close(*hub);
    unlink(diag_path);
    unlink(status_path);
    unsetenv("DIJUN_RIL_DIAG_LOG");
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] S6: Red-team adversarial anti-regression matrix verified\n");
}

int main(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    int fd_before = count_open_fds_a1();

    test_s1_all_four_tx41_sites_and_stepdown();
    test_s2_stale_serial_dual_tx41_and_rollback();
    test_s3_timeout_single_shot_fallback();
    test_s4_at_readback_and_cevdp_elevation();
    test_s5_invariants_and_refbinder_stress();
    test_s6_redteam_adversarial_edge_cases();

    int fd_after = count_open_fds_a1();
    int fd_delta = fd_after - fd_before;
    CHECK_A1(fd_delta == 0, "FD hygiene: fd_before=%d fd_after=%d fd_delta=%d",
             fd_before, fd_after, fd_delta);

    printf("RESULT: PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_before, fd_after, fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
