// SPDX-License-Identifier: Apache-2.0
/*
 * R4P8-R1 R2: 5G SA SMS Snapshot Gate & Concurrency Hardening Adversarial Suite
 *
 * Verifies:
 *   G1: Full SmsDomainSnapshot truth table across cs=1/12, cs=5/12, cs=0/0, cs_valid=false,
 *       4G LTE (1/9), 4G LTE-CA (1/10), 5G NSA (cs=1/9, ps=1/12), 2G GSM (1/1), 3G WCDMA (1/3),
 *       +CIREGU/imsRegInfoInd masks (0x0/0x1/0x4/0x5/0x8/0x9/0xd), status snapshot flags
 *       (sa_no_cs / sms_gate), and sync_xm_ims_sms_domain() 2-pass convergence on mid-IPC flip.
 *   G2: Out-of-order indication handling & atomic deregistration across broadcast_ims_reg_state()
 *       (zero torn (ims_reg, xm_ext, probe) window on code=14/code=18) + activate_xm_ims_slot()
 *       post-IPC snapshot verification.
 *   G3: Fallback / RAT switch & queued SMS re-evaluation:
 *       - G3a: 5G SA (cs=1/12, probe=1, sms=1) -> 4G LTE (cs=1/9) withdraws sms=0 & NO_SMS_CAP=1
 *       - G3b: 5G SA (cs=1/12, probe=1, sms=1) -> 5G NSA (cs=1/9, ps=1/12) withdraws sms=0 & routes CS=1
 *       - G3c: Queued multi-part SEND_GSM_SMS downgrades route=4 -> route=1 on 5G SA -> 4G LTE fallback
 *       - G3d: Queued multi-part SEND_GSM_SMS promotes route=1 -> route=4 once ext=0x5 + xm_sms=1 ready
 *         (while pre_retried SEND_IMS_SMS preserves route=1 per T1e2)
 *   G4: maybe_check_nas_sms_auto() clock-skew safety & TOCTOU race interception via
 *       test_nas_sms_pre_dom_lock_hook_ (abort on concurrent IMS reg OR 4G CSFB fallback).
 *   G5: 6-thread TSan concurrency storm with continuous SmsDomainSnapshot invariant watchdog,
 *       heap-refcounted binders, and fd_delta == 0.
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
#define main dijun_ril_bridge_unused_main_r4p8_r1_r2
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

extern "C" {
#include "hril_dijun_abi.h"
extern void dijun_ril_vendor_test_dispatch_wire(
    const struct dijun_sc_hdr40 *hdr, const uint8_t *payload, size_t len);
extern void DijunRilVendorShutdown(void);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

static void check_r2(bool cond, const char *fmt, ...)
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

#define CHECK_R2(cond, fmt, ...) check_r2((cond), fmt, ##__VA_ARGS__)

static int count_open_fds_r2(void)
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

static const char *test_tmpdir_r2(void)
{
    const char *t = getenv("DIJUN_TEST_TMPDIR");
    if (t && t[0]) return t;
    t = getenv("TMPDIR");
    if (t && t[0]) return t;
    return ".";
}

static bool read_file_all_r2(const char *path, char *buf, size_t cap)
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

/* ==================== Vendor Capture ==================== */
static void vrep_noop_r2(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void vrep_ext_noop_r2(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static void init_vendor_r2(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS");
    struct HRilReport rep {};
    rep.OnCallReport = vrep_noop_r2;
    rep.OnDataReport = vrep_noop_r2;
    rep.OnModemReport = vrep_noop_r2;
    rep.OnNetworkReport = vrep_noop_r2;
    rep.OnSimReport = vrep_noop_r2;
    rep.OnSmsReport = vrep_noop_r2;
    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = vrep_ext_noop_r2;
    rep_ext.OnDataServiceReport = vrep_ext_noop_r2;
    rep_ext.OnCardReport = vrep_ext_noop_r2;
    rep_ext.OnNetworkReport = vrep_ext_noop_r2;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&rep_ext);
}

/* ==================== Mock Parcel & Heap-Refcounted Binders ==================== */
struct MockParcelR2 {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

struct RefBinderR2 {
    uint32_t magic = 0x5232424Eu;
    int kind = 0;
    bool heap_owned = false;
    std::atomic<int> refs{1};
};

static RefBinderR2 g_voice_r2{0x5232424Eu, 1, false, {1}};
static RefBinderR2 g_modem_r2{0x5232424Eu, 2, false, {1}};
static RefBinderR2 g_net_r2{0x5232424Eu, 3, false, {1}};
static RefBinderR2 g_data_r2{0x5232424Eu, 4, false, {1}};
static RefBinderR2 g_msg_r2{0x5232424Eu, 5, false, {1}};
static RefBinderR2 g_xm_r2{0x5232424Eu, 6, false, {1}};
static RefBinderR2 g_ims_r2{0x5232424Eu, 7, false, {1}};
static RefBinderR2 g_ims_voice_r2{0x5232424Eu, 8, false, {1}};
static RefBinderR2 g_mradio_r2{0x5232424Eu, 9, false, {1}};

static void mr2_inc(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderR2 *>(b);
    if (rb->magic == 0x5232424Eu && rb->heap_owned) {
        rb->refs.fetch_add(1, std::memory_order_relaxed);
    }
}

static void mr2_dec(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderR2 *>(b);
    if (rb->magic == 0x5232424Eu && rb->heap_owned) {
        if (rb->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete rb;
        }
    }
}

static bool mr2_alive(const AIBinder *b)
{
    if (!b) return false;
    const auto *rb = reinterpret_cast<const RefBinderR2 *>(b);
    return rb->magic == 0x5232424Eu;
}

static binder_status_t mr2_prep(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcelR2());
    return 0;
}

static void mr2_del(AParcel *p)
{
    delete reinterpret_cast<MockParcelR2 *>(p);
}

static int32_t mr2_gpos(const AParcel *p)
{
    return reinterpret_cast<const MockParcelR2 *>(p)->pos;
}

static binder_status_t mr2_spos(const AParcel *p, int32_t pos)
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    if (pos < 0 || pos > mp->size) return -EINVAL;
    mp->pos = pos;
    return 0;
}

static binder_status_t mr2_wi32(AParcel *p, int32_t v)
{
    auto *mp = reinterpret_cast<MockParcelR2 *>(p);
    if (mp->pos + 4 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 4);
    mp->pos += 4;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr2_ri32(const AParcel *p, int32_t *v)
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    if (mp->pos + 4 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 4);
    mp->pos += 4;
    return 0;
}

static binder_status_t mr2_wi64(AParcel *p, int64_t v)
{
    auto *mp = reinterpret_cast<MockParcelR2 *>(p);
    if (mp->pos + 8 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 8);
    mp->pos += 8;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr2_ri64(const AParcel *p, int64_t *v)
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    if (mp->pos + 8 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 8);
    mp->pos += 8;
    return 0;
}

static binder_status_t mr2_wbool(AParcel *p, bool v) { return mr2_wi32(p, v ? 1 : 0); }

static binder_status_t mr2_rbool(const AParcel *p, bool *v)
{
    int32_t t = 0;
    binder_status_t rc = mr2_ri32(p, &t);
    if (rc == 0 && v) *v = (t != 0);
    return rc;
}

static binder_status_t mr2_wbyte(AParcel *p, int8_t v)
{
    auto *mp = reinterpret_cast<MockParcelR2 *>(p);
    if (mp->pos + 1 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    mp->data[mp->pos++] = static_cast<uint8_t>(v);
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr2_rbyte(const AParcel *p, int8_t *v)
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    if (mp->pos + 1 > mp->size) return -ENODATA;
    *v = static_cast<int8_t>(mp->data[mp->pos++]);
    return 0;
}

static binder_status_t mr2_wstr(AParcel *p, const char *s, int32_t len)
{
    auto *mp = reinterpret_cast<MockParcelR2 *>(p);
    if (!s || len < 0) return mr2_wi32(p, -1);
    binder_status_t rc = mr2_wi32(p, len);
    if (rc != 0) return rc;
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, s, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr2_rstr(const AParcel *p, void *data, ParcelStringAllocFn alloc)
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    int32_t len = -1;
    if (mr2_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    if (mp->pos + len > mp->size) return -ENODATA;
    char *dst = nullptr;
    if (!alloc(data, len + 1, &dst) || !dst) return -ENOMEM;
    if (len > 0) memcpy(dst, mp->data + mp->pos, static_cast<size_t>(len));
    dst[len] = '\0';
    mp->pos += len;
    return 0;
}

static binder_status_t mr2_wbytes(AParcel *p, const int8_t *buf, int32_t len)
{
    auto *mp = reinterpret_cast<MockParcelR2 *>(p);
    if (!buf || len < 0) return mr2_wi32(p, -1);
    binder_status_t rc = mr2_wi32(p, len);
    if (rc != 0) return rc;
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, buf, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr2_rbytes(const AParcel *p, void *data,
                                  bool (*alloc)(void *, int32_t, int8_t **))
{
    auto *mp = const_cast<MockParcelR2 *>(reinterpret_cast<const MockParcelR2 *>(p));
    int32_t len = -1;
    if (mr2_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    if (mp->pos + len > mp->size) return -ENODATA;
    int8_t *dst = nullptr;
    if (!alloc(data, len, &dst) || (!dst && len > 0)) return -ENOMEM;
    if (len > 0) memcpy(dst, mp->data + mp->pos, static_cast<size_t>(len));
    mp->pos += len;
    return 0;
}

struct TxRecR2 {
    int kind = 0;
    transaction_code_t code = 0;
    int32_t serial = 0;
    int32_t i32[8]{};
    char s0[128]{};
    char s1[128]{};
};

struct MockStateR2 {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRecR2 recs[1024]{};
    size_t n = 0;
    int tx36_hits = 0;
    int tx39_bad_islast = 0;
    int bad_eimscfg_zero = 0;
    void (*on_tx_hook)(int kind, transaction_code_t code, const TxRecR2 &rec) = nullptr;

    void ResetAll()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        tx36_hits = 0;
        tx39_bad_islast = 0;
        bad_eimscfg_zero = 0;
        on_tx_hook = nullptr;
        pthread_mutex_unlock(&mu);
    }

    void ClearLog()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        pthread_mutex_unlock(&mu);
    }

    size_t Count(int kind, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        size_t c = 0;
        for (size_t i = 0; i < n; ++i) {
            if (recs[i].kind == kind && recs[i].code == code) c++;
        }
        pthread_mutex_unlock(&mu);
        return c;
    }

    bool Last(int kind, transaction_code_t code, TxRecR2 *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = n; i > 0; --i) {
            if (recs[i - 1].kind == kind && recs[i - 1].code == code) {
                if (out) *out = recs[i - 1];
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }
};

static MockStateR2 g_mr2;

static bool read_mp_str_r2(MockParcelR2 *mp, char *dst, size_t cap)
{
    dst[0] = '\0';
    int32_t len = -1;
    if (mp->pos + 4 > mp->size) return false;
    memcpy(&len, mp->data + mp->pos, 4);
    mp->pos += 4;
    if (len < 0) return true;
    if (mp->pos + len > mp->size) return false;
    size_t cpy = (static_cast<size_t>(len) < cap - 1u) ? static_cast<size_t>(len) : (cap - 1u);
    if (cpy > 0) memcpy(dst, mp->data + mp->pos, cpy);
    dst[cpy] = '\0';
    mp->pos += len;
    return true;
}

static binder_status_t mr2_tx(AIBinder *b, transaction_code_t code,
                              AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *rb = reinterpret_cast<RefBinderR2 *>(b);
    TxRecR2 rec{};
    rec.kind = rb ? rb->kind : 0;
    rec.code = code;

    if (in && *in) {
        auto *mp = reinterpret_cast<MockParcelR2 *>(*in);
        mp->pos = 0;
        if (rec.kind == 9 && code == 12u) {
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.serial, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            int32_t cnt = 0;
            if (mp->pos + 4 <= mp->size) {
                memcpy(&cnt, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            if (cnt >= 1) (void)read_mp_str_r2(mp, rec.s0, sizeof(rec.s0));
            if (cnt >= 2) (void)read_mp_str_r2(mp, rec.s1, sizeof(rec.s1));
        } else if (rec.kind == 6 && code == 44u) {
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.serial, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            (void)read_mp_str_r2(mp, rec.s0, sizeof(rec.s0));
            (void)read_mp_str_r2(mp, rec.s1, sizeof(rec.s1));
        } else {
            for (int k = 0; k < 8 && mp->pos + 4 <= mp->size; ++k) {
                memcpy(&rec.i32[k], mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            rec.serial = rec.i32[0];
        }
        mr2_del(*in);
        *in = nullptr;
    }

    void (*hook)(int, transaction_code_t, const TxRecR2 &) = nullptr;
    pthread_mutex_lock(&g_mr2.mu);
    if (rec.kind == 6 && code == 36u) g_mr2.tx36_hits++;
    if (rec.kind == 6 && code == 39u && rec.i32[4] != 0) g_mr2.tx39_bad_islast++;
    if (rec.kind == 9 && code == 12u && strstr(rec.s0, "AT+EIMSCFG=0,0,0,0") != nullptr) {
        g_mr2.bad_eimscfg_zero++;
    }
    if (g_mr2.n < 1024u) {
        g_mr2.recs[g_mr2.n++] = rec;
    }
    hook = g_mr2.on_tx_hook;
    pthread_mutex_unlock(&g_mr2.mu);
    if (hook) {
        hook(rec.kind, code, rec);
    }
    return 0;
}

struct WirePeerR2 {
    int sv[2] = {-1, -1};
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
            return false;
        }
        int sz = 262144;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
        hub.AddClient(sv[0]);
        return true;
    }
    void Clear()
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        while (recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
    }
    bool PopOpcode(uint32_t want_op, struct dijun_sc_hdr40 *out_h, uint8_t *out_p, size_t cap)
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        for (;;) {
            ssize_t r = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
            if (r < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) return false;
            struct dijun_sc_hdr24 h24 {};
            memcpy(&h24, buf, sizeof(h24));
            size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                             ? sizeof(struct dijun_sc_hdr40)
                             : sizeof(struct dijun_sc_hdr24);
            if (static_cast<size_t>(r) < hsz) continue;
            if (h24.opcode != want_op) continue;
            struct dijun_sc_hdr40 h {};
            memcpy(&h, buf, hsz);
            if (out_h) *out_h = h;
            size_t pl = static_cast<size_t>(r) - hsz;
            if (out_p && cap > 0) {
                size_t cpy = (pl < cap) ? pl : cap;
                if (cpy > 0) memcpy(out_p, buf + hsz, cpy);
            }
            return true;
        }
    }
    int DrainLastOpcode(uint32_t want_op, struct dijun_sc_hdr40 *out_h, uint8_t *out_p, size_t cap)
    {
        int cnt = 0;
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        while (PopOpcode(want_op, &h, tmp, sizeof(tmp))) {
            cnt++;
            if (out_h) *out_h = h;
            if (out_p && cap > 0) {
                size_t cpy = (h.payload_len < cap) ? h.payload_len : cap;
                if (cpy > 0) memcpy(out_p, tmp, cpy);
            }
        }
        return cnt;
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
};

static void setup_cli_r2(AidlRadioV3Client &cli)
{
    cli.api_.ok = true;
    cli.api_.incStrong = mr2_inc;
    cli.api_.decStrong = mr2_dec;
    cli.api_.isAlive = mr2_alive;
    cli.api_.prepareTx = mr2_prep;
    cli.api_.transact = mr2_tx;
    cli.api_.parcelDelete = mr2_del;
    cli.api_.getDataPos = mr2_gpos;
    cli.api_.setDataPos = mr2_spos;
    cli.api_.writeInt32 = mr2_wi32;
    cli.api_.readInt32 = mr2_ri32;
    cli.api_.writeInt64 = mr2_wi64;
    cli.api_.readInt64 = mr2_ri64;
    cli.api_.writeBool = mr2_wbool;
    cli.api_.readBool = mr2_rbool;
    cli.api_.writeByte = mr2_wbyte;
    cli.api_.readByte = mr2_rbyte;
    cli.api_.writeString = mr2_wstr;
    cli.api_.readString = mr2_rstr;
    cli.api_.writeByteArray = mr2_wbytes;
    cli.api_.readByteArray = mr2_rbytes;

    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].voice = reinterpret_cast<AIBinder *>(&g_voice_r2);
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(&g_modem_r2);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(&g_net_r2);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(&g_data_r2);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(&g_msg_r2);
        cli.slots_[s].msg_resp = reinterpret_cast<AIBinder *>(&g_msg_r2);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(&g_xm_r2);
        cli.slots_[s].xm_ims_resp = reinterpret_cast<AIBinder *>(&g_xm_r2);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(&g_ims_r2);
        cli.slots_[s].ims_voice = reinterpret_cast<AIBinder *>(&g_ims_voice_r2);
        cli.slots_[s].xm_mradio = reinterpret_cast<AIBinder *>(&g_mradio_r2);
    }
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.cache_vonr_[0] = true;
}

static void build_resp_info_r2(MockParcelR2 &mp, int32_t serial, int32_t err)
{
    int32_t start = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t body = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), serial);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), err);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
}

static void build_reg_state_parcel_r2(MockParcelR2 &mp, int32_t reg_state, int32_t rat_aidl)
{
    int32_t start = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t body = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), reg_state);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), rat_aidl);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mr2_wstr(reinterpret_cast<AParcel *>(&mp), "46000", 5);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
}

static void inject_ims_reg_info_ind_r2(AidlRadioV3Client &cli, int slot,
                                       int32_t reg, int32_t rat_type, int32_t ext)
{
    MockParcelR2 mp;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 3);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), reg);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), rat_type);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), ext);
    mp.pos = 0;
    cli.handle_xm_ims_ind(slot, 18u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_ims_registration_info_14_r2(AidlRadioV3Client &cli, int slot,
                                               int32_t status, int32_t cap)
{
    MockParcelR2 mp;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), status);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), cap);
    mp.pos = 0;
    cli.handle_xm_ims_ind(slot, 14u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_code35_r2(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t err)
{
    MockParcelR2 mp;
    build_resp_info_r2(mp, serial, err);
    mp.pos = 0;
    cli.handle_xm_ims_resp(slot, 35u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_code7_r2(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t err,
                            const char *const *lines = nullptr, int32_t nlines = 0)
{
    MockParcelR2 mp;
    build_resp_info_r2(mp, serial, err);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), nlines);
    for (int32_t i = 0; i < nlines; ++i) {
        const char *s = (lines && lines[i]) ? lines[i] : "";
        mr2_wstr(reinterpret_cast<AParcel *>(&mp), s, static_cast<int32_t>(strlen(s)));
    }
    mp.pos = 0;
    cli.handle_xm_mradio_resp(slot, 7u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_net_reg_resp_r2(AidlRadioV3Client &cli, int slot, bool is_ps,
                                   int32_t reg_state, int32_t rat_aidl)
{
    struct dijun_sc_hdr40 nh {};
    int32_t ser = cli.alloc_pending(-1, nh, nullptr, slot, is_ps ? 2 : 1, 0, true);
    MockParcelR2 mp;
    build_resp_info_r2(mp, ser, 0);
    build_reg_state_parcel_r2(mp, reg_state, rat_aidl);
    mp.pos = 0;
    cli.handle_net_resp(slot, is_ps ? 8u : 15u, reinterpret_cast<const AParcel *>(&mp));
}

static void dispatch_sms_r2(AidlRadioV3Client &cli, int client_fd, uint32_t opcode,
                            uint32_t seq_id, int32_t ril_ser, int32_t tech = 1)
{
    struct dijun_ril_sms_req sr {};
    sr.base = {0, ril_ser, 2001, 0};
    sr.tech = tech;
    copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "00");
    copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.opcode = opcode;
    h.seq_id = seq_id;
    h.payload_len = sizeof(sr);
    (void)cli.Dispatch(client_fd, h, reinterpret_cast<const uint8_t *>(&sr));
}

static void complete_sms_resp_r2(AidlRadioV3Client &cli, bool via_xm_ims,
                                 int32_t serial, int32_t radio_err, int32_t mr, int32_t err_code)
{
    MockParcelR2 mp;
    build_resp_info_r2(mp, serial, radio_err);
    int32_t start = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t body = mp.pos;
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), mr);
    mr2_wstr(reinterpret_cast<AParcel *>(&mp), "", 0);
    mr2_wi32(reinterpret_cast<AParcel *>(&mp), err_code);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
    mp.pos = 0;
    if (via_xm_ims) {
        cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&mp));
    } else {
        cli.handle_msg_resp(0, 14u, reinterpret_cast<const AParcel *>(&mp));
    }
}

/* ==================== G1: Full SmsDomainSnapshot Truth Table & Bounded Convergence ==================== */
static AidlRadioV3Client *g_conv_cli = nullptr;
static std::atomic<int> g_conv_flipped{0};

static void hook_flip_to_lte_on_first_tx41(int kind, transaction_code_t code, const TxRecR2 &)
{
    if (kind == 6 && code == 41u && g_conv_cli &&
        g_conv_flipped.exchange(1, std::memory_order_acq_rel) == 0) {
        /* Simulate modem dropping from 5G SA cs=1/12 -> 4G LTE cs=1/9 while sync_xm_ims_sms_domain
         * holds xm_sms_dom_mu_ and released mu_ for IPC! */
        pthread_mutex_lock(&g_conv_cli->mu_);
        g_conv_cli->cache_cs_reg_[0].reg_status = 1;
        g_conv_cli->cache_cs_reg_[0].radio_technology = kTechLte;
        g_conv_cli->cache_ps_reg_[0].reg_status = 1;
        g_conv_cli->cache_ps_reg_[0].radio_technology = kTechLte;
        pthread_mutex_unlock(&g_conv_cli->mu_);
    }
}

static void test_g1_snapshot_truth_table_and_convergence(void)
{
    init_vendor_r2();
    g_mr2.ResetAll();

    char status_path[256]{};
    snprintf(status_path, sizeof(status_path), "%s/r4p8_r1_r2_g1_status_%ld.txt",
             test_tmpdir_r2(), (long)getpid());
    unlink(status_path);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR2>();
    CHECK_R2(wp_u->Open(*hub_u), "G1: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r2(cli);

    CHECK_R2(strcmp(kRilBridgeBuildId, "fix-r4p8-r1-r2-gate-and-hotbind-20261213") == 0,
             "G1: build_id updated to R2");
    CHECK_R2(kXmExtBitVoice == 0x1 && kXmExtBitVideo == 0x2 &&
             kXmExtBitSmsOverIp == 0x4 && kXmExtBitWfcIwlan == 0x8,
             "G1: MTK +CIREGU bitmask constants exact");

    struct MatrixRow {
        const char *name;
        bool cs_v; int32_t cs_s; int32_t cs_t;
        bool ps_v; int32_t ps_s; int32_t ps_t;
        bool ims_reg; int32_t ext; uint8_t probe; int8_t xm_s; int8_t im_s;
        bool exp_5gsa; bool exp_no_leg_cs; bool exp_ext_sms; bool exp_ext_wfc;
        bool exp_en_sms; bool exp_denied; bool exp_gate;
    };
    const MatrixRow rows[] = {
        {"5GSA-cs1/12-probe0-0x1",   true,1,kTechNr,     true,1,kTechNr,     true,0x1,0,1,1, true, true, false,false,true, false,false},
        {"5GSA-cs5/12-ext0x5-ready", true,5,kTechNr,     true,5,kTechNr,     true,0x5,2,1,1, true, true, true, false,true, false,true},
        {"5GSA-cs1/12-WFC0x9-neg",   true,1,kTechNr,     true,1,kTechNr,     true,0x9,1,1,1, true, true, false,true, true, false,false},
        {"5GSA-cs1/12-WFC0x9-probe3",true,1,kTechNr,     true,1,kTechNr,     true,0x9,3,0,0, true, true, false,true, false,true, false},
        {"5GSA-cs1/12-comb0xd-ready",true,1,kTechNr,     true,1,kTechNr,     true,0xd,2,1,1, true, true, true, true, true, false,true},
        {"5GSA-cs0/0-ext0x1",        true,0,kTechUnknown,true,1,kTechNr,     true,0x1,0,1,1, true, true, false,false,true, false,false},
        {"5GSA-cs-invalid-false",    false,0,kTechUnknown,true,1,kTechNr,    true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"4G-LTE-cs1/9-0x1",         true,1,kTechLte,    true,1,kTechLte,    true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"4G-LTECA-cs1/10-0x1",      true,1,kTechLteCa,  true,1,kTechLteCa,  true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"5G-NSA-cs1/9-ps1/12-0x1",  true,1,kTechLte,    true,1,kTechNr,     true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"2G-GSM-cs1/1-0x1",         true,1,kTechGsm,    true,1,kTechGsm,    true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"3G-WCDMA-cs1/3-0x1",       true,1,kTechWcdma,  true,1,kTechWcdma,  true,0x1,0,0,0, false,false,false,false,false,true, false},
        {"IMS-dereg-ext0x5",         true,1,kTechNr,     true,1,kTechNr,     false,0x5,2,0,0,true, true, true, false,false,false,false},
    };

    for (const auto &r : rows) {
        pthread_mutex_lock(&cli.mu_);
        cli.cache_cs_valid_[0] = r.cs_v;
        cli.cache_cs_reg_[0].reg_status = r.cs_s;
        cli.cache_cs_reg_[0].radio_technology = r.cs_t;
        cli.cache_ps_valid_[0] = r.ps_v;
        cli.cache_ps_reg_[0].reg_status = r.ps_s;
        cli.cache_ps_reg_[0].radio_technology = r.ps_t;
        cli.cache_ims_reg_[0] = r.ims_reg;
        cli.cache_ims_sms_cfg_[0] = -1;
        cli.cache_xm_ext_info_[0] = r.ext;
        cli.xm_sms_probe_state_[0] = r.probe;
        cli.xm_sms_probe_ms_[0] = 0;
        cli.xm_ims_sms_over_ip_sent_[0] = r.xm_s;
        cli.xm_imscfg_sms_sent_[0] = r.im_s;
        const AidlRadioV3Client::SmsDomainSnapshot snap = cli.capture_sms_domain_snapshot_locked(0);
        pthread_mutex_unlock(&cli.mu_);

        CHECK_R2(snap.is_5g_sa_without_cs == r.exp_5gsa &&
                 snap.no_legacy_cs == r.exp_no_leg_cs &&
                 snap.ext_has_sms_over_ip == r.exp_ext_sms &&
                 snap.ext_has_wfc == r.exp_ext_wfc &&
                 snap.should_enable_ims_sms == r.exp_en_sms &&
                 snap.sms_cap_denied == r.exp_denied,
                 "G1[%s]: snapshot table mismatch (sa=%d no_cs=%d esms=%d ewfc=%d en=%d den=%d)",
                 r.name, snap.is_5g_sa_without_cs, snap.no_legacy_cs,
                 snap.ext_has_sms_over_ip, snap.ext_has_wfc,
                 snap.should_enable_ims_sms, snap.sms_cap_denied);

        cli.write_ril_status_snapshot(true);
        char sbuf[4096]{};
        char expect_tok[64]{};
        snprintf(expect_tok, sizeof(expect_tok), "sa_no_cs=%d sms_gate=%d",
                 r.exp_5gsa ? 1 : 0, r.exp_gate ? 1 : 0);
        CHECK_R2(read_file_all_r2(status_path, sbuf, sizeof(sbuf)) &&
                 strstr(sbuf, "build_id=fix-r4p8-r1-r2-gate-and-hotbind-20261213") != nullptr &&
                 strstr(sbuf, expect_tok) != nullptr,
                 "G1[%s]: status snapshot contains '%s'", r.name, expect_tok);
    }

    /* Bounded 2-pass convergence in sync_xm_ims_sms_domain() when RAT flips during unlocked IPC */
    g_mr2.ResetAll();
    g_conv_flipped.store(0, std::memory_order_release);
    g_conv_cli = &cli;
    pthread_mutex_lock(&cli.mu_);
    cli.cache_cs_valid_[0] = true;
    cli.cache_cs_reg_[0].reg_status = 1;
    cli.cache_cs_reg_[0].radio_technology = kTechNr;
    cli.cache_ps_valid_[0] = true;
    cli.cache_ps_reg_[0].reg_status = 1;
    cli.cache_ps_reg_[0].radio_technology = kTechNr;
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.cache_xm_ext_info_[0] = 0x1;
    cli.xm_sms_probe_state_[0] = 0;
    cli.xm_sms_probe_ms_[0] = 0;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    pthread_mutex_unlock(&cli.mu_);

    g_mr2.on_tx_hook = hook_flip_to_lte_on_first_tx41;
    cli.sync_xm_ims_sms_domain(0, false);
    g_mr2.on_tx_hook = nullptr;
    g_conv_cli = nullptr;

    TxRecR2 last44{};
    CHECK_R2(g_conv_flipped.load() == 1 &&
             g_mr2.Count(6, 44u) == 2 &&
             g_mr2.Last(6, 44u, &last44) && strcmp(last44.s1, "0,1") == 0 &&
             cli.xm_sms_probe_state_[0] == 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
             cli.xm_imscfg_sms_sent_[0] == 0,
             "G1-conv: mid-IPC 5G SA -> 4G LTE flip triggered pass-2 convergence to sms=0 & probe=0");

    wp_u->Close(*hub_u);
    unlink(status_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] G1: SmsDomainSnapshot truth table & 2-pass mid-IPC convergence verified\n");
}

/* ==================== G2: Out-of-order + Atomic Deregistration + Post-IPC Activate ==================== */
static void hook_dereg_during_activate_tx41(int kind, transaction_code_t code, const TxRecR2 &)
{
    if (kind == 6 && code == 41u && g_conv_cli &&
        g_conv_flipped.exchange(1, std::memory_order_acq_rel) == 0) {
        pthread_mutex_lock(&g_conv_cli->mu_);
        g_conv_cli->cache_ims_reg_[0] = false;
        g_conv_cli->cache_xm_ext_info_[0] = 0;
        pthread_mutex_unlock(&g_conv_cli->mu_);
    }
}

static void test_g2_out_of_order_and_atomic_dereg(void)
{
    init_vendor_r2();
    g_mr2.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR2>();
    CHECK_R2(wp_u->Open(*hub_u), "G2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r2(cli);

    /* Out-of-order: code=18(ext=0x9 WFC) arrives before PS/CS valid, then code=14(1, 0x1), then PS/CS */
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x9);
    CHECK_R2(cli.xm_sms_probe_state_[0] == 0 && cli.cache_xm_ext_info_[0] == 0x9,
             "G2: pre-PS/CS ext=0x9 does not falsely confirm probe=2");
    inject_ims_registration_info_14_r2(cli, 0, 1, 0x1);
    CHECK_R2(cli.xm_sms_probe_state_[0] == 0 && cli.cache_xm_ext_info_[0] == 0x1,
             "G2: code=14(cap=0x1) overwrites WFC bit atomically");

    /* Interleaved WFC 0x9 -> SMS 0x5 -> deregister info[0]=0 atomically clears all */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x9);
    CHECK_R2(cli.xm_sms_probe_state_[0] == 1,
             "G2: cs=1/12 + ps=1/12 with ext=0x9 arms probe=1 but NOT probe=2");
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x5);
    CHECK_R2(cli.xm_sms_probe_state_[0] == 2 && cli.cache_xm_ext_info_[0] == 0x5,
             "G2: ext=0x5 promotes probe=2");
    wp_u->Clear();
    inject_ims_reg_info_ind_r2(cli, 0, 0, 0, 0x5); /* deregister even if ext=0x5 passed */
    {
        pthread_mutex_lock(&cli.mu_);
        const bool clean = (!cli.cache_ims_reg_[0] && cli.cache_xm_ext_info_[0] == 0 &&
                            cli.xm_sms_probe_state_[0] == 0 && cli.xm_sms_probe_ms_[0] == 0);
        pthread_mutex_unlock(&cli.mu_);
        CHECK_R2(clean, "G2: atomic dereg in broadcast_ims_reg_state clears (ims_reg, xm_ext, probe)");
    }

    /* activate_xm_ims_slot() post-IPC snapshot check prevents arming probe=1 if IMS dropped mid-IPC */
    g_mr2.ResetAll();
    g_conv_flipped.store(0, std::memory_order_release);
    g_conv_cli = &cli;
    cli.last_xm_activate_ms_[0] = 0;
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x1;
    cli.xm_sms_probe_state_[0] = 0;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr2.on_tx_hook = hook_dereg_during_activate_tx41;
    cli.activate_xm_ims_slot(0, false);
    g_mr2.on_tx_hook = nullptr;
    g_conv_cli = nullptr;
    CHECK_R2(g_conv_flipped.load() == 1 && cli.xm_sms_probe_state_[0] == 0,
             "G2-activate: mid-IPC dereg stops activate_xm_ims_slot from arming stale probe=1");

    wp_u->Close(*hub_u);
    printf("[PASS] G2: out-of-order indications, atomic dereg & activate post-IPC check verified\n");
}

/* ==================== G3: Fallback Withdraw + Queued SMS Re-evaluation ==================== */
static void test_g3_fallback_withdraw_and_queue_reeval(void)
{
    init_vendor_r2();
    g_mr2.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR2>();
    CHECK_R2(wp_u->Open(*hub_u), "G3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r2(cli);

    /* G3a: 5G SA (cs=1/12, ext=0x1, probe=1, sms=1) falls back via handle_net_resp to 4G LTE cs=1/9 */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x1);
    CHECK_R2(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1,
             "G3a: armed 5G SA probe=1, sms=1");
    {
        TxRecR2 t41{};
        if (g_mr2.Last(6, 41u, &t41)) inject_code35_r2(cli, 0, t41.serial, 0);
    }

    g_mr2.ClearLog();
    wp_u->Clear();
    inject_net_reg_resp_r2(cli, 0, false /* CS */, 1, 14 /* LTE */);
    inject_net_reg_resp_r2(cli, 0, true /* PS */, 1, 14 /* LTE */);
    {
        TxRecR2 r44{};
        struct dijun_sc_hdr40 eh {};
        struct dijun_ril_ims_reg_msg ev {};
        bool got_ev = wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                            reinterpret_cast<uint8_t *>(&ev), sizeof(ev)) >= 1;
        CHECK_R2(cli.xm_sms_probe_state_[0] == 0 &&
                 g_mr2.Last(6, 44u, &r44) && strcmp(r44.s1, "0,1") == 0 &&
                 cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
                 cli.xm_imscfg_sms_sent_[0] == 0 &&
                 got_ev && (ev.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0,
                 "G3a: 5G SA -> 4G LTE fallback withdrew sms=0 & broadcast NO_SMS_CAP=1");
        TxRecR2 t41{};
        if (g_mr2.Last(6, 41u, &t41)) inject_code35_r2(cli, 0, t41.serial, 0);
    }

    /* G3b: 5G SA (cs=1/12, ps=1/12, ext=0x1, probe=1, sms=1) -> 5G NSA (cs=1/9, ps=1/12) */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x1);
    {
        TxRecR2 t41{};
        if (g_mr2.Last(6, 41u, &t41)) inject_code35_r2(cli, 0, t41.serial, 0);
    }
    CHECK_R2(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1,
             "G3b: re-armed 5G SA probe=1");
    g_mr2.ClearLog();
    wp_u->Clear();
    inject_net_reg_resp_r2(cli, 0, false /* CS */, 1, 14 /* LTE CS anchor -> 5G NSA */);
    {
        TxRecR2 r44{};
        CHECK_R2(!cli.is_5g_sa_without_cs_locked(0) &&
                 cli.xm_sms_probe_state_[0] == 0 &&
                 g_mr2.Last(6, 44u, &r44) && strcmp(r44.s1, "0,1") == 0 &&
                 cli.xm_ims_sms_over_ip_sent_[0] == 0,
                 "G3b: 5G SA -> 5G NSA (cs=1/9, ps=1/12) withdrew sms=0");
        TxRecR2 t41{};
        if (g_mr2.Last(6, 41u, &t41)) inject_code35_r2(cli, 0, t41.serial, 0);
        g_mr2.ClearLog();
        dispatch_sms_r2(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 501, 9301);
        TxRecR2 t14{};
        CHECK_R2(g_mr2.Count(5, 14u) == 1 && g_mr2.Count(6, 5u) == 0 && g_mr2.Last(5, 14u, &t14),
                 "G3b: 5G NSA SEND_GSM_SMS routes strictly to CS route=1 (tx=14), ZERO tx=5");
        complete_sms_resp_r2(cli, false, t14.serial, 0, 81, 0);
    }

    /* G3c: Queued multi-part SEND_GSM_SMS downgrades route=4 -> route=1 when RAT drops to 4G LTE mid-queue */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_ind_r2(cli, 0, 1, 0, 0x5);
    {
        TxRecR2 t41{};
        if (g_mr2.Last(6, 41u, &t41)) inject_code35_r2(cli, 0, t41.serial, 0);
    }
    g_mr2.ClearLog();
    wp_u->Clear();
    dispatch_sms_r2(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, 510, 9310);
    TxRecR2 seg1{};
    CHECK_R2(g_mr2.Count(6, 5u) == 1 && g_mr2.Last(6, 5u, &seg1), "G3c: part 1 sent on route=4");
    dispatch_sms_r2(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 511, 9311); /* queued with route=4 */
    /* Before part 1 finishes, hand off to 4G LTE CSFB */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    g_mr2.ClearLog();
    complete_sms_resp_r2(cli, true, seg1.serial, 0, 82, 0); /* dequeues part 2 */
    {
        TxRecR2 seg2_14{};
        CHECK_R2(g_mr2.Count(6, 5u) == 0 && g_mr2.Count(5, 14u) == 1 && g_mr2.Last(5, 14u, &seg2_14),
                 "G3c: queued SEND_GSM_SMS re-evaluated to CS route=1 (tx=14) after 4G handover");
        complete_sms_resp_r2(cli, false, seg2_14.serial, 0, 83, 0);
    }

    /* G3d: Queued multi-part SEND_GSM_SMS promotes route=1 -> route=4 once ext=0x5 + xm_sms=1 ready */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x1;
    cli.xm_sms_probe_state_[0] = 3; /* initially denied -> route=1 */
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr2.ClearLog();
    wp_u->Clear();
    dispatch_sms_r2(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, 520, 9320);
    TxRecR2 p1_15{};
    CHECK_R2(g_mr2.Count(5, 15u) == 1 && g_mr2.Last(5, 15u, &p1_15), "G3d: part 1 sent on route=1 (tx=15)");
    dispatch_sms_r2(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 521, 9321); /* queued as route=1 */
    /* Now carrier confirms ext=0x5 & modem pushes sms=1 while part 1 is in-flight */
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.xm_sms_probe_state_[0] = 2;
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;
    g_mr2.ClearLog();
    complete_sms_resp_r2(cli, false, p1_15.serial, 0, 84, 0);
    {
        TxRecR2 p2_5{};
        CHECK_R2(g_mr2.Count(6, 5u) == 1 && g_mr2.Count(5, 14u) == 0 && g_mr2.Last(6, 5u, &p2_5),
                 "G3d: queued SEND_GSM_SMS promoted cleanly to route=4 (tx=5) on ext=0x5 + xm_sms=1");
        complete_sms_resp_r2(cli, true, p2_5.serial, 0, 85, 0);
    }

    wp_u->Close(*hub_u);
    printf("[PASS] G3: 4G/5G-NSA fallback withdraw & queued route re-evaluation verified\n");
}

/* ==================== G4: maybe_check_nas_sms_auto() Clock Skew & TOCTOU Race ==================== */
static int g_race_mode = 0; /* 1=IMS reg completes, 2=4G LTE CSFB lands */

static void hook_nas_sms_race(AidlRadioV3Client *cli, int slot)
{
    if (!cli || slot != 0) return;
    if (g_race_mode == 1) {
        cli->cache_ims_reg_[0] = true;
        cli->cache_xm_ext_info_[0] = 0x5;
        cli->xm_sms_probe_state_[0] = 2;
        cli->xm_ims_sms_over_ip_sent_[0] = 1;
        cli->xm_imscfg_sms_sent_[0] = 1;
    } else if (g_race_mode == 2) {
        cli->TestSetSlotCsReg(0, true, 1, kTechLte);
        cli->TestSetSlotPsReg(0, true, 1, kTechLte);
    }
}

static void test_g4_nas_sms_auto_bounds_and_toctou(void)
{
    init_vendor_r2();
    g_mr2.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r2(cli);

    /* 1) Clock skew (now_ms < t0) MUST NOT falsely trigger */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.ims_try_start_ms_[0] = 50000;
    cli.slots_[0].nas_sms_auto_applied = false;
    g_mr2.ClearLog();
    cli.maybe_check_nas_sms_auto(0, 10000);
    CHECK_R2(!cli.slots_[0].nas_sms_auto_applied && g_mr2.Count(6, 44u) == 0,
             "G4a: clock skew now_ms < t0 does NOT falsely trigger NAS-SMS");

    /* 2) TOCTOU Race #1: IMS registers with ext=0x5 + xm_sms=1 in unlock(mu_) -> lock(xm_sms_dom_mu_) window */
    cli.ims_try_start_ms_[0] = 1000;
    cli.slots_[0].nas_sms_auto_applied = false;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr2.ClearLog();
    g_race_mode = 1;
    cli.test_nas_sms_pre_dom_lock_hook_ = hook_nas_sms_race;
    cli.maybe_check_nas_sms_auto(0, 20000);
    cli.test_nas_sms_pre_dom_lock_hook_ = nullptr;
    CHECK_R2(!cli.slots_[0].nas_sms_auto_applied &&
             g_mr2.Count(6, 44u) == 0 && g_mr2.Count(6, 41u) == 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
             "G4b: TOCTOU race #1 (IMS reg won) aborted stale NAS-SMS overwrite & preserved xm_sms=1");

    /* 3) TOCTOU Race #2: Handover to 4G LTE CSFB cs=1/9 in the same window */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.ims_try_start_ms_[0] = 1000;
    cli.slots_[0].nas_sms_auto_applied = false;
    g_mr2.ClearLog();
    g_race_mode = 2;
    cli.test_nas_sms_pre_dom_lock_hook_ = hook_nas_sms_race;
    cli.maybe_check_nas_sms_auto(0, 20000);
    cli.test_nas_sms_pre_dom_lock_hook_ = nullptr;
    CHECK_R2(!cli.slots_[0].nas_sms_auto_applied &&
             g_mr2.Count(6, 44u) == 0 && g_mr2.Count(6, 41u) == 0,
             "G4c: TOCTOU race #2 (4G CSFB won) aborted stale NAS-SMS overwrite cleanly");

    /* 4) Clean 5G SA cs=1/12 + !ims_reg >= 15s DOES trigger NAS-SMS */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.ims_try_start_ms_[0] = 1000;
    cli.slots_[0].nas_sms_auto_applied = false;
    g_mr2.ClearLog();
    cli.maybe_check_nas_sms_auto(0, 20000);
    CHECK_R2(cli.slots_[0].nas_sms_auto_applied && g_mr2.Count(6, 44u) == 1,
             "G4d: genuine 5G SA cs=1/12 + !ims_reg >= 15s engages NAS-SMS cleanly");

    printf("[PASS] G4: maybe_check_nas_sms_auto() clock skew & TOCTOU race guards verified\n");
}

/* ==================== G5: 6-Thread TSan Storm + Live Snapshot Invariant Watchdog ==================== */
struct StormCtxR2 {
    AidlRadioV3Client *cli;
    int client_fd;
    int tid;
    std::atomic<bool> *stop;
    std::atomic<int> *inv_violations;
};

static void *storm_worker_r2(void *arg)
{
    auto *ctx = static_cast<StormCtxR2 *>(arg);
    if (ctx->tid == 5) {
        while (!ctx->stop->load(std::memory_order_acquire)) {
            pthread_mutex_lock(&ctx->cli->mu_);
            const auto snap = ctx->cli->capture_sms_domain_snapshot_locked(0);
            if (!snap.ims_reg && (snap.xm_ext != 0 || snap.probe_state != 0)) {
                ctx->inv_violations->fetch_add(1, std::memory_order_relaxed);
            }
            if (snap.xm_ext == 0x9 && (snap.probe_state == 2 || snap.ext_has_sms_over_ip)) {
                ctx->inv_violations->fetch_add(1, std::memory_order_relaxed);
            }
            if (snap.cs_valid && snap.cs_camped_legacy && snap.is_5g_sa_without_cs) {
                ctx->inv_violations->fetch_add(1, std::memory_order_relaxed);
            }
            if (snap.xm_sms_ready != (snap.xm_sms_sent == 1 && snap.imscfg_sms_sent == 1)) {
                ctx->inv_violations->fetch_add(1, std::memory_order_relaxed);
            }
            pthread_mutex_unlock(&ctx->cli->mu_);
        }
        return nullptr;
    }

    for (int i = 0; i < 60; ++i) {
        if (ctx->tid == 0) {
            static const int32_t exts[4] = {0x0, 0x1, 0x9, 0x5};
            int32_t ext = exts[i & 3];
            if (i & 1) {
                inject_ims_reg_info_ind_r2(*ctx->cli, 0, (ext != 0) ? 1 : 0, 0, ext);
            } else {
                inject_ims_registration_info_14_r2(*ctx->cli, 0, (ext != 0) ? 1 : 0, ext);
            }
            TxRecR2 t41{};
            if (g_mr2.Last(6, 41u, &t41)) {
                inject_code35_r2(*ctx->cli, 0, t41.serial, (i % 9 == 0) ? 6 : 0);
            }
        } else if (ctx->tid == 1) {
            const int mode = i & 3;
            if (mode == 0) { /* 5G SA cs=1/12 */
                inject_net_reg_resp_r2(*ctx->cli, 0, true, 1, 20);
                inject_net_reg_resp_r2(*ctx->cli, 0, false, 1, 20);
            } else if (mode == 1) { /* 5G NSA cs=1/9, ps=1/12 */
                inject_net_reg_resp_r2(*ctx->cli, 0, true, 1, 20);
                inject_net_reg_resp_r2(*ctx->cli, 0, false, 1, 14);
            } else if (mode == 2) { /* 4G LTE */
                inject_net_reg_resp_r2(*ctx->cli, 0, true, 1, 14);
                inject_net_reg_resp_r2(*ctx->cli, 0, false, 1, 14);
            } else { /* 4G LTE-CA */
                inject_net_reg_resp_r2(*ctx->cli, 0, true, 1, 19);
                inject_net_reg_resp_r2(*ctx->cli, 0, false, 1, 19);
            }
        } else if (ctx->tid == 2) {
            dispatch_sms_r2(*ctx->cli, ctx->client_fd,
                            (i & 1) ? DIJUN_RIL_OP_SEND_GSM_SMS : DIJUN_RIL_OP_SEND_IMS_SMS,
                            6000u + (uint32_t)i, 9600 + i);
            TxRecR2 t5{}, t14{};
            if (g_mr2.Last(6, 5u, &t5)) {
                complete_sms_resp_r2(*ctx->cli, true, t5.serial, 0, 10 + (i & 63), 0);
            }
            if (g_mr2.Last(5, 14u, &t14)) {
                complete_sms_resp_r2(*ctx->cli, false, t14.serial, 0, 10 + (i & 63), 0);
            }
        } else if (ctx->tid == 3) {
            ctx->cli->maybe_check_nas_sms_auto(0, monotonic_ms() + 20000);
            ctx->cli->MaybePeriodicRegSync(monotonic_ms() + 10000);
            ctx->cli->write_ril_status_snapshot(false);
        } else {
            ctx->cli->activate_xm_ims_slot(0, false);
            ctx->cli->sync_xm_ims_sms_domain(0, false);
            TxRecR2 t12{};
            if (g_mr2.Last(9, 12u, &t12)) {
                const char *lns[1] = {"+EIMSCFG: 3,0,0,0,1,1"};
                inject_code7_r2(*ctx->cli, 0, t12.serial, 0, lns, 1);
            }
        }
    }
    return nullptr;
}

static void test_g5_tsan_6thread_storm(void)
{
    init_vendor_r2();
    g_mr2.ResetAll();

    char status_path[256]{};
    snprintf(status_path, sizeof(status_path), "%s/r4p8_r1_r2_g5_status_%ld.txt",
             test_tmpdir_r2(), (long)getpid());
    unlink(status_path);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR2>();
    CHECK_R2(wp_u->Open(*hub_u), "G5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r2(cli);

    auto *h_xm = new RefBinderR2{0x5232424Eu, 6, true, {1}};
    auto *h_mr = new RefBinderR2{0x5232424Eu, 9, true, {1}};
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(h_xm);
    cli.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(h_mr);
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    std::atomic<bool> stop{false};
    std::atomic<int> inv_violations{0};
    pthread_t th[6]{};
    StormCtxR2 args[6]{};
    for (int i = 0; i < 6; ++i) {
        args[i] = {&cli, wp_u->sv[0], i, &stop, &inv_violations};
        CHECK_R2(pthread_create(&th[i], nullptr, storm_worker_r2, &args[i]) == 0,
                 "G5: spawn storm thread %d", i);
    }
    for (int i = 0; i < 5; ++i) {
        (void)pthread_join(th[i], nullptr);
    }
    stop.store(true, std::memory_order_release);
    (void)pthread_join(th[5], nullptr);

    wp_u->Clear();
    wp_u->Close(*hub_u);
    cli.slots_[0].xm_ims = nullptr;
    cli.slots_[0].xm_mradio = nullptr;
    mr2_dec(reinterpret_cast<AIBinder *>(h_xm));
    mr2_dec(reinterpret_cast<AIBinder *>(h_mr));

    unlink(status_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");

    CHECK_R2(inv_violations.load() == 0 &&
             g_mr2.tx36_hits == 0 &&
             g_mr2.tx39_bad_islast == 0 &&
             g_mr2.bad_eimscfg_zero == 0,
             "G5: 6-thread TSan storm zero invariant violations (inv=%d tx36=%d tx39=%d eims0=%d)",
             inv_violations.load(), g_mr2.tx36_hits, g_mr2.tx39_bad_islast, g_mr2.bad_eimscfg_zero);
    printf("[PASS] G5: 6-thread TSan concurrency storm & invariant watchdog verified\n");
}

int main(void)
{
    unsetenv("DIJUN_RIL_STATUS_PATH");
    int fd_before = count_open_fds_r2();

    test_g1_snapshot_truth_table_and_convergence();
    test_g2_out_of_order_and_atomic_dereg();
    test_g3_fallback_withdraw_and_queue_reeval();
    test_g4_nas_sms_auto_bounds_and_toctou();
    test_g5_tsan_6thread_storm();

    DijunRilVendorShutdown();
    int fd_after = count_open_fds_r2();
    int fd_delta = fd_after - fd_before;
    CHECK_R2(fd_delta == 0, "Global FD hygiene: fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);

    printf("RESULT: PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
