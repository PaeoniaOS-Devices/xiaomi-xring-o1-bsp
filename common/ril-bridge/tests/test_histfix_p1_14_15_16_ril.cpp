// SPDX-License-Identifier: Apache-2.0
/*
 * HistFix-3-BSP Batch 3 Adversarial Suite: P1-14, P1-15, P1-16 (RIL Bridge & Vendor)
 *
 * Verifies:
 *   T1 (P1-14): SIM absent cleanup detaches queued SMS under lock, bumps slot_gen,
 *               delivers explicit terminal HRIL_ERR_RADIO_NOT_AVAILABLE responses
 *               outside lock in FIFO order, and blocks stale-generation dequeue/retry.
 *   T2 (P1-14): release_slot() detaches queued SMS under lock, bumps slot_gen, and
 *               delivers explicit terminal failure responses outside lock.
 *   T3 (P1-15): Immutable orig_family + unified snapshot routing on dequeue:
 *               - Queued SEND_CDMA_SMS promoted 4G -> 5G SA routes to IMS (route=4)
 *                 with use_cdma_ims=true and falls back strictly to CDMA (route=3, tx=12),
 *                 NEVER GSM (route=1, tx=14) or AT+CMGS.
 *               - Queued SEND_CDMA_SMS downgraded 5G SA -> 4G routes strictly to CDMA (route=3).
 *               - Queued SEND_SMS_EXPECT_MORE downgraded 5G SA -> 4G preserves route=2 (tx=15).
 *               - Queued SEND_IMS_SMS (CDMA tech=2) falls back strictly to CDMA (route=3).
 *               - Synchronous send failure on IMS-routed CDMA SMS falls back strictly to CDMA.
 *   T4 (P1-16): dijun_ril_vendor.c unlocked connect/send with monotonic deadline & cancel gen:
 *               - Blocked sendmsg does NOT hold g_lock (concurrent lock probe < 30ms).
 *               - Blocked sendmsg expires with -ETIMEDOUT in bounded time.
 *               - Cancel generation wakeup interrupts blocked sendmsg with -ECANCELED (< 150ms).
 *               - DijunRilVendorShutdown() interrupts blocked sendmsg cleanly with fd_delta == 0.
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
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#define private public
#define main dijun_ril_bridge_unused_main_histfix_b3
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

extern "C" {
#include "hril_dijun_abi.h"
extern void DijunRilVendorShutdown(void);
extern void dijun_ril_vendor_test_set_io_timeouts_ms(int connect_ms, int send_ms);
extern uint64_t dijun_ril_vendor_test_cancel_io(void);
extern int dijun_ril_vendor_test_try_probe_lock(void);
extern int dijun_ril_vendor_test_send_raw_req(uint16_t opcode, const void *payload, uint32_t payload_len);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

static void check_hf(bool cond, const char *fmt, ...)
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

#define CHECK_HF(cond, fmt, ...) check_hf((cond), fmt, ##__VA_ARGS__)

static int count_open_fds_hf(void)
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

static int64_t now_mono_ms_hf(void)
{
    struct timespec ts {};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

static const char *test_tmpdir_hf(void)
{
    const char *t = getenv("DIJUN_TEST_TMPDIR");
    if (t && t[0]) return t;
    t = getenv("TMPDIR");
    if (t && t[0]) return t;
    return ".";
}

/* ==================== Mock Binder Harness ==================== */
struct MockParcelHF {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

struct RefBinderHF {
    uint32_t magic = 0x48464233u;
    int kind = 0;
    std::atomic<int> refcnt{1};
};

static RefBinderHF g_voice_hf{0x48464233u, 1};
static RefBinderHF g_modem_hf{0x48464233u, 2};
static RefBinderHF g_net_hf{0x48464233u, 3};
static RefBinderHF g_data_hf{0x48464233u, 4};
static RefBinderHF g_msg_hf{0x48464233u, 5};
static RefBinderHF g_xm_hf{0x48464233u, 6};
static RefBinderHF g_ims_hf{0x48464233u, 7};
static RefBinderHF g_ims_voice_hf{0x48464233u, 8};
static RefBinderHF g_mradio_hf{0x48464233u, 9};

static std::atomic<int> g_uaf_tx_violations{0};

static void mhf_inc(AIBinder *b)
{
    if (b) {
        reinterpret_cast<RefBinderHF *>(b)->refcnt.fetch_add(1, std::memory_order_acq_rel);
    }
}
static void mhf_dec(AIBinder *b)
{
    if (b) {
        int prev = reinterpret_cast<RefBinderHF *>(b)->refcnt.fetch_sub(1, std::memory_order_acq_rel);
        if (prev <= 0) {
            g_uaf_tx_violations.fetch_add(1, std::memory_order_acq_rel);
        }
    }
}
static bool mhf_alive(const AIBinder *b)
{
    if (!b) return false;
    const auto *rb = reinterpret_cast<const RefBinderHF *>(b);
    return rb->magic == 0x48464233u && rb->refcnt.load(std::memory_order_acquire) > 0;
}
static binder_status_t mhf_prep(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcelHF());
    return 0;
}
static void mhf_del(AParcel *p) { delete reinterpret_cast<MockParcelHF *>(p); }
static int32_t mhf_gpos(const AParcel *p) { return reinterpret_cast<const MockParcelHF *>(p)->pos; }
static binder_status_t mhf_spos(const AParcel *p, int32_t pos)
{
    auto *mp = const_cast<MockParcelHF *>(reinterpret_cast<const MockParcelHF *>(p));
    if (pos < 0 || pos > mp->size) return -EINVAL;
    mp->pos = pos;
    return 0;
}
static binder_status_t mhf_wi32(AParcel *p, int32_t v)
{
    auto *mp = reinterpret_cast<MockParcelHF *>(p);
    if (mp->pos + 4 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 4);
    mp->pos += 4;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}
static binder_status_t mhf_ri32(const AParcel *p, int32_t *v)
{
    auto *mp = const_cast<MockParcelHF *>(reinterpret_cast<const MockParcelHF *>(p));
    if (mp->pos + 4 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 4);
    mp->pos += 4;
    return 0;
}
static binder_status_t mhf_wi64(AParcel *p, int64_t v)
{
    auto *mp = reinterpret_cast<MockParcelHF *>(p);
    if (mp->pos + 8 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 8);
    mp->pos += 8;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}
static binder_status_t mhf_ri64(const AParcel *p, int64_t *v)
{
    auto *mp = const_cast<MockParcelHF *>(reinterpret_cast<const MockParcelHF *>(p));
    if (mp->pos + 8 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 8);
    mp->pos += 8;
    return 0;
}
static binder_status_t mhf_wbool(AParcel *p, bool v) { return mhf_wi32(p, v ? 1 : 0); }
static binder_status_t mhf_rbool(const AParcel *p, bool *v)
{
    int32_t iv = 0;
    binder_status_t s = mhf_ri32(p, &iv);
    if (s == 0 && v) *v = (iv != 0);
    return s;
}
static binder_status_t mhf_wbyte(AParcel *p, int8_t v) { return mhf_wi32(p, static_cast<int32_t>(v)); }
static binder_status_t mhf_rbyte(const AParcel *p, int8_t *v)
{
    int32_t iv = 0;
    binder_status_t s = mhf_ri32(p, &iv);
    if (s == 0 && v) *v = static_cast<int8_t>(iv);
    return s;
}
static binder_status_t mhf_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s) return mhf_wi32(p, -1);
    if (len < 0) len = static_cast<int32_t>(strlen(s));
    if (mhf_wi32(p, len) != 0) return -ENOMEM;
    auto *mp = reinterpret_cast<MockParcelHF *>(p);
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, s, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}
static binder_status_t mhf_rstr(const AParcel *p, void *data, ParcelStringAllocFn alloc)
{
    int32_t len = -1;
    if (mhf_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    auto *mp = const_cast<MockParcelHF *>(reinterpret_cast<const MockParcelHF *>(p));
    if (mp->pos + len > mp->size) return -ENODATA;
    char *buf = nullptr;
    if (!alloc(data, len + 1, &buf) || !buf) return -ENOMEM;
    if (len > 0) memcpy(buf, mp->data + mp->pos, static_cast<size_t>(len));
    buf[len] = '\0';
    mp->pos += len;
    return 0;
}
static binder_status_t mhf_wbytes(AParcel *p, const int8_t *arr, int32_t len)
{
    if (!arr || len < 0) return mhf_wi32(p, -1);
    if (mhf_wi32(p, len) != 0) return -ENOMEM;
    auto *mp = reinterpret_cast<MockParcelHF *>(p);
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, arr, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}
static binder_status_t mhf_rbytes(const AParcel *p, void *data, bool (*alloc)(void *, int32_t, int8_t **))
{
    int32_t len = -1;
    if (mhf_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    auto *mp = const_cast<MockParcelHF *>(reinterpret_cast<const MockParcelHF *>(p));
    if (mp->pos + len > mp->size) return -ENODATA;
    int8_t *buf = nullptr;
    if (!alloc(data, len, &buf)) return -ENOMEM;
    if (len > 0 && buf) memcpy(buf, mp->data + mp->pos, static_cast<size_t>(len));
    mp->pos += len;
    return 0;
}

struct TxRecHF {
    int kind = 0;
    transaction_code_t code = 0;
    int32_t serial = 0;
    int32_t i32[8]{};
};

struct MockStateHF {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    TxRecHF recs[512]{};
    size_t n = 0;
    bool fail_xm_tx5 = false;
    bool barrier_arm = false;
    int barrier_kind = 0;
    transaction_code_t barrier_code = 0;
    bool barrier_entered = false;
    bool barrier_release = false;
    int32_t barrier_serial = 0;
    binder_status_t barrier_ret = 0;

    void Clear()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        fail_xm_tx5 = false;
        barrier_arm = false;
        barrier_kind = 0;
        barrier_code = 0;
        barrier_entered = false;
        barrier_release = false;
        barrier_serial = 0;
        barrier_ret = 0;
        pthread_mutex_unlock(&mu);
    }
    void ArmBarrier(int kind, transaction_code_t code, binder_status_t ret_st)
    {
        pthread_mutex_lock(&mu);
        barrier_arm = true;
        barrier_kind = kind;
        barrier_code = code;
        barrier_entered = false;
        barrier_release = false;
        barrier_serial = 0;
        barrier_ret = ret_st;
        pthread_mutex_unlock(&mu);
    }
    int32_t WaitBarrierEntered()
    {
        pthread_mutex_lock(&mu);
        while (!barrier_entered) {
            pthread_cond_wait(&cv, &mu);
        }
        int32_t ser = barrier_serial;
        pthread_mutex_unlock(&mu);
        return ser;
    }
    void ReleaseBarrier()
    {
        pthread_mutex_lock(&mu);
        barrier_release = true;
        pthread_cond_broadcast(&cv);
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
    bool Last(int kind, transaction_code_t code, TxRecHF *out)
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

static MockStateHF g_mhf;

static binder_status_t mhf_tx(AIBinder *b, transaction_code_t code,
                              AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *rb = reinterpret_cast<RefBinderHF *>(b);
    if (rb && rb->refcnt.load(std::memory_order_acquire) <= 0) {
        g_uaf_tx_violations.fetch_add(1, std::memory_order_acq_rel);
    }
    TxRecHF rec{};
    rec.kind = rb ? rb->kind : 0;
    rec.code = code;
    if (in && *in) {
        auto *mp = reinterpret_cast<MockParcelHF *>(*in);
        mp->pos = 0;
        for (int k = 0; k < 8 && mp->pos + 4 <= mp->size; ++k) {
            memcpy(&rec.i32[k], mp->data + mp->pos, 4);
            mp->pos += 4;
        }
        rec.serial = rec.i32[0];
        mhf_del(*in);
        *in = nullptr;
    }
    bool do_fail = false;
    bool use_barrier_ret = false;
    binder_status_t barrier_ret_val = 0;
    pthread_mutex_lock(&g_mhf.mu);
    if (g_mhf.n < 512u) g_mhf.recs[g_mhf.n++] = rec;
    if (rec.kind == 6 && code == 5u && g_mhf.fail_xm_tx5) {
        do_fail = true;
    }
    if (g_mhf.barrier_arm && rec.kind == g_mhf.barrier_kind && code == g_mhf.barrier_code) {
        g_mhf.barrier_arm = false;
        g_mhf.barrier_entered = true;
        g_mhf.barrier_serial = rec.serial;
        pthread_cond_broadcast(&g_mhf.cv);
        while (!g_mhf.barrier_release) {
            pthread_cond_wait(&g_mhf.cv, &g_mhf.mu);
        }
        use_barrier_ret = true;
        barrier_ret_val = g_mhf.barrier_ret;
    }
    pthread_mutex_unlock(&g_mhf.mu);
    if (use_barrier_ret) {
        if (rb && rb->refcnt.load(std::memory_order_acquire) <= 0) {
            g_uaf_tx_violations.fetch_add(1, std::memory_order_acq_rel);
        }
        return barrier_ret_val;
    }
    return do_fail ? -EPIPE : 0;
}

struct WirePeerHF {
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
    bool RecvNext(struct dijun_sc_hdr40 *out_h, uint8_t *out_p, size_t cap)
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
        ssize_t r = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
        if (r < static_cast<ssize_t>(sizeof(struct dijun_sc_hdr24))) return false;
        struct dijun_sc_hdr24 h24 {};
        memcpy(&h24, buf, sizeof(h24));
        size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                         ? sizeof(struct dijun_sc_hdr40)
                         : sizeof(struct dijun_sc_hdr24);
        if (static_cast<size_t>(r) < hsz) return false;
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

static void setup_cli_hf(AidlRadioV3Client &cli)
{
    cli.api_.ok = true;
    cli.api_.incStrong = mhf_inc;
    cli.api_.decStrong = mhf_dec;
    cli.api_.isAlive = mhf_alive;
    cli.api_.prepareTx = mhf_prep;
    cli.api_.transact = mhf_tx;
    cli.api_.parcelDelete = mhf_del;
    cli.api_.getDataPos = mhf_gpos;
    cli.api_.setDataPos = mhf_spos;
    cli.api_.writeInt32 = mhf_wi32;
    cli.api_.readInt32 = mhf_ri32;
    cli.api_.writeInt64 = mhf_wi64;
    cli.api_.readInt64 = mhf_ri64;
    cli.api_.writeBool = mhf_wbool;
    cli.api_.readBool = mhf_rbool;
    cli.api_.writeByte = mhf_wbyte;
    cli.api_.readByte = mhf_rbyte;
    cli.api_.writeString = mhf_wstr;
    cli.api_.readString = mhf_rstr;
    cli.api_.writeByteArray = mhf_wbytes;
    cli.api_.readByteArray = mhf_rbytes;

    g_voice_hf.refcnt.store(100, std::memory_order_release);
    g_modem_hf.refcnt.store(100, std::memory_order_release);
    g_net_hf.refcnt.store(100, std::memory_order_release);
    g_data_hf.refcnt.store(100, std::memory_order_release);
    g_msg_hf.refcnt.store(100, std::memory_order_release);
    g_xm_hf.refcnt.store(100, std::memory_order_release);
    g_ims_hf.refcnt.store(100, std::memory_order_release);
    g_ims_voice_hf.refcnt.store(100, std::memory_order_release);
    g_mradio_hf.refcnt.store(100, std::memory_order_release);

    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].voice = reinterpret_cast<AIBinder *>(&g_voice_hf);
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(&g_modem_hf);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(&g_net_hf);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(&g_data_hf);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(&g_msg_hf);
        cli.slots_[s].msg_resp = reinterpret_cast<AIBinder *>(&g_msg_hf);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(&g_xm_hf);
        cli.slots_[s].xm_ims_resp = reinterpret_cast<AIBinder *>(&g_xm_hf);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(&g_ims_hf);
        cli.slots_[s].ims_voice = reinterpret_cast<AIBinder *>(&g_ims_voice_hf);
        cli.slots_[s].xm_mradio = reinterpret_cast<AIBinder *>(&g_mradio_hf);
        cli.cache_sim_[s] = kSimReady;
        cli.cache_radio_[s] = 1;
        cli.cache_vonr_[s] = true;
    }
}

static void build_resp_info_hf(MockParcelHF &mp, int32_t serial, int32_t err)
{
    int32_t start = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t body = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), serial);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), err);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
}

static void complete_sms_resp_hf(AidlRadioV3Client &cli, bool via_xm_ims,
                                 int32_t serial, int32_t radio_err, int32_t mr, int32_t err_code)
{
    MockParcelHF mp{};
    build_resp_info_hf(mp, serial, radio_err);
    int32_t sms_start = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t body = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), mr);
    mhf_wstr(reinterpret_cast<AParcel *>(&mp), "", 0);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), err_code);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + sms_start + 4, &sz, 4);
    mp.pos = 0;
    if (via_xm_ims) {
        cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&mp));
    } else {
        cli.handle_msg_resp(0, 15u, reinterpret_cast<const AParcel *>(&mp));
    }
}

static void dispatch_sms_hf(AidlRadioV3Client &cli, int client_fd, int32_t slot,
                            uint16_t op, int32_t tech, int32_t expect_more,
                            int32_t ril_serial, uint32_t seq_id)
{
    struct dijun_ril_sms_req sr {};
    sr.base.slot_id = slot;
    sr.base.ril_serial = ril_serial;
    sr.base.ril_request = 2001;
    sr.tech = tech;
    sr.expect_more = expect_more;
    copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "00");
    copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = DIJUN_SC_SUBSYS_RIL;
    hdr.opcode = op;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_id;
    hdr.payload_len = sizeof(sr);
    (void)cli.Dispatch(client_fd, hdr, reinterpret_cast<const uint8_t *>(&sr));
}

static void dispatch_gsm_sms_hf(AidlRadioV3Client &cli, int client_fd, int32_t slot,
                                uint16_t op, int32_t ril_serial, uint32_t seq_id)
{
    dispatch_sms_hf(cli, client_fd, slot, op, 1,
                    (op == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE) ? 1 : 0, ril_serial, seq_id);
}

static void dispatch_cdma_sms_hf(AidlRadioV3Client &cli, int client_fd, int32_t slot,
                                 int32_t ril_serial, uint32_t seq_id)
{
    dispatch_sms_hf(cli, client_fd, slot, DIJUN_RIL_OP_SEND_CDMA_SMS, 2, 0, ril_serial, seq_id);
}

static void dispatch_ims_sms_hf(AidlRadioV3Client &cli, int client_fd, int32_t slot,
                                int32_t tech, int32_t ril_serial, uint32_t seq_id)
{
    dispatch_sms_hf(cli, client_fd, slot, DIJUN_RIL_OP_SEND_IMS_SMS, tech, 0, ril_serial, seq_id);
}

/* ==================== T1 & T2: P1-14 SIM Removal / release_slot Queue Terminal Failure ==================== */
static void test_p1_14_queue_cleanup(void)
{
    g_mhf.Clear();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wp_u->Open(*hub_u), "T1: WirePeer open");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);

    /* Slot 0 on 4G LTE CS */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    uint64_t gen0_before = cli.sms_tx_slot_gen_[0];

    /* Send 1 in-flight SMS + enqueue 3 queued SMS (GSM, CDMA, IMS) */
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 100, 7001);
    TxRecHF first_tx{};
    CHECK_HF(g_mhf.Count(5, 14u) == 1 && g_mhf.Last(5, 14u, &first_tx), "T1: first SMS sent in-flight");
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 101, 7002);
    dispatch_cdma_sms_hf(cli, wp_u->sv[0], 0, 102, 7003);
    dispatch_ims_sms_hf(cli, wp_u->sv[0], 0, 1, 103, 7004);
    CHECK_HF(cli.sms_tx_q_count_[0] == 3u, "T1: 3 SMS queued behind in-flight");

    wp_u->Clear();
    /* Trigger SIM absent cleanup on slot 0 */
    cli.handle_slot_sim_absent_cleanup(0);
    CHECK_HF(cli.sms_tx_q_count_[0] == 0u, "T1: SIM absent emptied sms_tx_queue");
    CHECK_HF(cli.sms_tx_slot_gen_[0] > gen0_before, "T1: SIM absent bumped sms_tx_slot_gen_[0]");

    /* Verify all 3 queued SMS got explicit terminal failure responses in FIFO order */
    const uint32_t exp_seqs[3] = {7002u, 7003u, 7004u};
    const uint16_t exp_ops[3] = {DIJUN_RIL_OP_SEND_GSM_SMS, DIJUN_RIL_OP_SEND_CDMA_SMS, DIJUN_RIL_OP_SEND_IMS_SMS};
    const int32_t exp_serials[3] = {101, 102, 103};
    int got_sms_fails = 0;
    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[sizeof(struct dijun_ril_sms_resp_msg)]{};
    while (wp_u->RecvNext(&rh, rbuf, sizeof(rbuf))) {
        if (rh.opcode == DIJUN_RIL_OP_SEND_GSM_SMS ||
            rh.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS ||
            rh.opcode == DIJUN_RIL_OP_SEND_IMS_SMS) {
            CHECK_HF(got_sms_fails < 3, "T1: received <= 3 queued SMS failure replies");
            if (got_sms_fails < 3) {
                struct dijun_ril_sms_resp_msg sm {};
                memcpy(&sm, rbuf, sizeof(sm));
                CHECK_HF(rh.seq_id == exp_seqs[got_sms_fails] &&
                         rh.opcode == exp_ops[got_sms_fails] &&
                         sm.base.slot_id == 0 &&
                         sm.base.ril_serial == exp_serials[got_sms_fails] &&
                         sm.base.hril_error == kHrilErrRadioNotAvailable,
                         "T1: queued SMS #%d explicit terminal fail (seq=%u op=0x%x err=%d)",
                         got_sms_fails, rh.seq_id, rh.opcode, sm.base.hril_error);
                got_sms_fails++;
            }
        }
    }
    CHECK_HF(got_sms_fails == 3, "T1: all 3 queued SMS received explicit terminal failure replies (got=%d)", got_sms_fails);

    /* Simulate new SIM inserted immediately, then stale reply arrives for pre-removal in-flight SMS */
    cli.cache_sim_[0] = kSimReady;
    g_mhf.Clear();
    complete_sms_resp_hf(cli, false, first_tx.serial, 41 /* INVALID_STATE: fallback-eligible if stale gen not blocked */, 0, 0);
    CHECK_HF(g_mhf.Count(5, 14u) == 0 && g_mhf.Count(6, 5u) == 0 && g_mhf.Count(5, 11u) == 0,
             "T1: stale-generation reply from removed SIM did NOT retry or leak onto new SIM");

    /* T2: release_slot(1) detaches queued SMS under lock and fails outside lock */
    g_mhf.Clear();
    wp_u->Clear();
    cli.TestSetSlotCsReg(1, true, 1, kTechLte);
    cli.TestSetSlotPsReg(1, true, 1, kTechLte);
    uint64_t gen1_before = cli.sms_tx_slot_gen_[1];
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 1, DIJUN_RIL_OP_SEND_GSM_SMS, 200, 7101);
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 1, DIJUN_RIL_OP_SEND_GSM_SMS, 201, 7102);
    dispatch_cdma_sms_hf(cli, wp_u->sv[0], 1, 202, 7103);
    CHECK_HF(cli.sms_tx_q_count_[1] == 2u, "T2: 2 SMS queued on slot 1");

    wp_u->Clear();
    cli.release_slot(1);
    CHECK_HF(cli.sms_tx_q_count_[1] == 0u, "T2: release_slot(1) emptied sms_tx_queue");
    CHECK_HF(cli.sms_tx_slot_gen_[1] > gen1_before, "T2: release_slot(1) bumped sms_tx_slot_gen_[1]");

    int rel_fails = 0;
    const uint32_t rel_seqs[2] = {7102u, 7103u};
    while (wp_u->RecvNext(&rh, rbuf, sizeof(rbuf))) {
        if (rh.opcode == DIJUN_RIL_OP_SEND_GSM_SMS || rh.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS) {
            struct dijun_ril_sms_resp_msg sm {};
            memcpy(&sm, rbuf, sizeof(sm));
            if (rel_fails < 2) {
                CHECK_HF(rh.seq_id == rel_seqs[rel_fails] &&
                         sm.base.slot_id == 1 &&
                         sm.base.hril_error == kHrilErrRadioNotAvailable,
                         "T2: release_slot queued SMS #%d explicit terminal fail (seq=%u err=%d)",
                         rel_fails, rh.seq_id, sm.base.hril_error);
                rel_fails++;
            }
        }
    }
    CHECK_HF(rel_fails == 2, "T2: release_slot(1) delivered 2 explicit terminal failures (got=%d)", rel_fails);

    wp_u->Close(*hub_u);
}

/* ==================== T3: P1-15 Immutable orig_family + Unified Snapshot Dequeue ==================== */
static void test_p1_15_orig_family_and_snapshot_dequeue(void)
{
    g_mhf.Clear();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wp_u->Open(*hub_u), "T3: WirePeer open");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);

    /* T3a: Enqueue SEND_CDMA_SMS under 4G CS -> promote to 5G SA IMS before dequeue ->
     *      dequeue MUST route via snapshot to route=4 with use_cdma_ims=true,
     *      and on IMS error MUST fall back strictly to CDMA route=3 (tx=12), NEVER GSM (tx=14)! */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    cli.cache_ims_reg_[0] = false;
    cli.cache_xm_ext_info_[0] = 0x0;
    cli.xm_sms_probe_state_[0] = 0;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;

    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 300, 8001);
    TxRecHF blocker{};
    CHECK_HF(g_mhf.Last(5, 14u, &blocker), "T3a: blocker GSM SMS in-flight");
    dispatch_cdma_sms_hf(cli, wp_u->sv[0], 0, 301, 8002);
    CHECK_HF(cli.sms_tx_q_count_[0] == 1u &&
             cli.sms_tx_queue_[0][cli.sms_tx_q_head_[0]].orig_family == AidlRadioV3Client::SmsOrigFamily::kCdma,
             "T3a: queued CDMA SMS preserved immutable orig_family=kCdma");

    /* Promote slot 0 to 5G SA + confirmed IMS SMS-over-IP before dequeue */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;
    cli.xm_sms_probe_state_[0] = 2;
    cli.xm_ims_sms_over_ip_sent_[0] = 1;
    cli.xm_imscfg_sms_sent_[0] = 1;

    g_mhf.Clear();
    complete_sms_resp_hf(cli, false, blocker.serial, 0, 10, 0);
    TxRecHF cdma_ims{};
    CHECK_HF(g_mhf.Count(6, 5u) == 1 && g_mhf.Count(5, 14u) == 0 && g_mhf.Count(5, 11u) == 0 &&
             g_mhf.Last(6, 5u, &cdma_ims),
             "T3a: queued CDMA SMS promoted via unified snapshot to IMS route=4 (tx=5)");
    /* Verify pending slot recorded sms_orig_family == kCdma and wire tech == 2 (CDMA over IMS) */
    bool pending_cdma_ok = false;
    for (size_t i = 0; i < AidlRadioV3Client::kMaxPending; ++i) {
        if (cli.pending_[i].used && cli.pending_[i].serial == cdma_ims.serial) {
            pending_cdma_ok = (cli.pending_[i].sms_orig_family == AidlRadioV3Client::SmsOrigFamily::kCdma &&
                               cli.pending_[i].sms_route_used == 4);
        }
    }
    CHECK_HF(pending_cdma_ok && cdma_ims.i32[3] == 1,
             "T3a: dequeued IMS-routed CDMA pending has sms_orig_family=kCdma & IMS wire tech=1(THREE_GPP2) (got=%d)",
             cdma_ims.i32[3]);

    /* Now fail IMS route=4 with radio_err=41 (INVALID_STATE) -> MUST fall back strictly to CDMA tx=11 (NEVER GSM tx=14) */
    g_mhf.Clear();
    complete_sms_resp_hf(cli, true, cdma_ims.serial, 41, 0, 0);
    TxRecHF cdma_fb{};
    CHECK_HF(g_mhf.Count(5, 11u) == 1 && g_mhf.Count(5, 14u) == 0 && g_mhf.Count(5, 15u) == 0 &&
             g_mhf.Last(5, 11u, &cdma_fb),
             "T3a: IMS failure on CDMA SMS fell back strictly to CDMA route=3 (tx=11), ZERO GSM tx=14");
    complete_sms_resp_hf(cli, false, cdma_fb.serial, 0, 11, 0);

    /* T3b: Enqueue SEND_CDMA_SMS on 5G SA IMS -> downgrade to 4G CS before dequeue ->
     *      MUST route strictly to CDMA route=3 (tx=11), NEVER GSM route=1 (tx=14)! */
    g_mhf.Clear();
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 310, 8010);
    TxRecHF b2{};
    CHECK_HF(g_mhf.Last(6, 5u, &b2), "T3b: blocker sent on 5G SA IMS");
    dispatch_cdma_sms_hf(cli, wp_u->sv[0], 0, 311, 8011);

    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    g_mhf.Clear();
    complete_sms_resp_hf(cli, true, b2.serial, 0, 12, 0);
    TxRecHF cdma_cs{};
    CHECK_HF(g_mhf.Count(5, 11u) == 1 && g_mhf.Count(5, 14u) == 0 && g_mhf.Count(6, 5u) == 0 &&
             g_mhf.Last(5, 11u, &cdma_cs),
             "T3b: queued CDMA SMS downgraded 5G SA -> 4G routed strictly to CDMA tx=11");
    complete_sms_resp_hf(cli, false, cdma_cs.serial, 0, 13, 0);

    /* T3c: Enqueue SEND_SMS_EXPECT_MORE on 5G SA IMS -> downgrade to 4G CS before dequeue ->
     *      MUST preserve kGsmExpectMore and route to tx=15, NOT tx=14! */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_mhf.Clear();
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 320, 8020);
    TxRecHF b3{};
    CHECK_HF(g_mhf.Last(6, 5u, &b3), "T3c: blocker on 5G SA IMS");
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, 321, 8021);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    g_mhf.Clear();
    complete_sms_resp_hf(cli, true, b3.serial, 0, 14, 0);
    TxRecHF em_cs{};
    CHECK_HF(g_mhf.Count(5, 15u) == 1 && g_mhf.Count(5, 14u) == 0 && g_mhf.Last(5, 15u, &em_cs),
             "T3c: queued SEND_SMS_EXPECT_MORE downgraded 5G SA -> 4G preserved tx=15");
    complete_sms_resp_hf(cli, false, em_cs.serial, 0, 15, 0);

    /* T3d: SEND_IMS_SMS (tech=2 CDMA) on 5G SA IMS -> fail IMS -> strictly falls back to CDMA tx=11 */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_mhf.Clear();
    dispatch_ims_sms_hf(cli, wp_u->sv[0], 0, 2 /* CDMA */, 330, 8030);
    TxRecHF ims_cdma{};
    CHECK_HF(g_mhf.Count(6, 5u) == 1 && g_mhf.Last(6, 5u, &ims_cdma), "T3d: SEND_IMS_SMS(CDMA) sent on tx=5");
    g_mhf.Clear();
    complete_sms_resp_hf(cli, true, ims_cdma.serial, 41, 0, 0);
    TxRecHF ims_cdma_fb{};
    CHECK_HF(g_mhf.Count(5, 11u) == 1 && g_mhf.Count(5, 14u) == 0 && g_mhf.Last(5, 11u, &ims_cdma_fb),
             "T3d: SEND_IMS_SMS(CDMA) fell back strictly to CDMA tx=11, ZERO GSM tx=14");
    complete_sms_resp_hf(cli, false, ims_cdma_fb.serial, 0, 16, 0);

    /* T3e: Synchronous xm_ims tx=5 failure on dequeued SEND_CDMA_SMS -> strictly falls back to CDMA tx=11 */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_mhf.Clear();
    dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 340, 8040);
    TxRecHF b4{};
    CHECK_HF(g_mhf.Last(6, 5u, &b4), "T3e: blocker on 5G SA IMS");
    dispatch_cdma_sms_hf(cli, wp_u->sv[0], 0, 341, 8041);
    g_mhf.Clear();
    pthread_mutex_lock(&g_mhf.mu);
    g_mhf.fail_xm_tx5 = true;
    pthread_mutex_unlock(&g_mhf.mu);
    complete_sms_resp_hf(cli, true, b4.serial, 0, 17, 0);
    TxRecHF sync_fb{};
    CHECK_HF(g_mhf.Count(6, 5u) == 1 && g_mhf.Count(5, 11u) == 1 && g_mhf.Count(5, 14u) == 0 &&
             g_mhf.Last(5, 11u, &sync_fb),
             "T3e: synchronous IMS failure on dequeued CDMA SMS fell back strictly to CDMA tx=11");
    complete_sms_resp_hf(cli, false, sync_fb.serial, 0, 18, 0);

    wp_u->Close(*hub_u);
}

/* ==================== T4: P1-16 Unlocked Connect/Send + Monotonic Deadline + Cancel Gen ==================== */
struct StalledPeerCtx {
    int listen_fd = -1;
    std::atomic<bool> stop{false};
    std::atomic<int> accepted_cnt{0};
    int accepted_fds[8]{-1, -1, -1, -1, -1, -1, -1, -1};
};

static void *stalled_peer_thread(void *arg)
{
    auto *ctx = static_cast<StalledPeerCtx *>(arg);
    while (!ctx->stop.load(std::memory_order_acquire)) {
        struct pollfd pfd {};
        pfd.fd = ctx->listen_fd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
            int cfd = accept4(ctx->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                int rcv = 4096;
                (void)setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
                int idx = ctx->accepted_cnt.fetch_add(1, std::memory_order_acq_rel);
                if (idx < 8) {
                    ctx->accepted_fds[idx] = cfd;
                } else {
                    close(cfd);
                }
            }
        }
    }
    for (int i = 0; i < 8; ++i) {
        if (ctx->accepted_fds[i] >= 0) {
            close(ctx->accepted_fds[i]);
            ctx->accepted_fds[i] = -1;
        }
    }
    return nullptr;
}

struct PumpSendArg {
    std::atomic<bool> in_blocking_send{false};
    std::atomic<int> last_rc{0};
    std::atomic<int64_t> block_elapsed_ms{0};
};

static void *pump_until_blocked_thread(void *arg)
{
    auto *pa = static_cast<PumpSendArg *>(arg);
    uint8_t big_payload[4096];
    memset(big_payload, 0xA5, sizeof(big_payload));
    for (int i = 0; i < 200; ++i) {
        int64_t t0 = now_mono_ms_hf();
        if (i >= 4) {
            pa->in_blocking_send.store(true, std::memory_order_release);
        }
        int rc = dijun_ril_vendor_test_send_raw_req(DIJUN_RIL_OP_GET_BACKEND_STATUS,
                                                    big_payload, sizeof(big_payload));
        int64_t dt = now_mono_ms_hf() - t0;
        if (rc < 0) {
            pa->last_rc.store(rc, std::memory_order_release);
            pa->block_elapsed_ms.store(dt, std::memory_order_release);
            return nullptr;
        }
    }
    pa->last_rc.store(0, std::memory_order_release);
    return nullptr;
}

static void test_p1_16_vendor_unlocked_io_and_cancel(void)
{
    DijunRilVendorShutdown();
    char sock_path[256]{};
    snprintf(sock_path, sizeof(sock_path), "%s/hf_p116_%d.v1", test_tmpdir_hf(), static_cast<int>(getpid()));
    unlink(sock_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK_HF(lfd >= 0, "T4: listen socket created");
    if (lfd < 0) return;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1u);
    CHECK_HF(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0 && listen(lfd, 8) == 0,
             "T4: bind/listen stalled peer");

    StalledPeerCtx peer;
    peer.listen_fd = lfd;
    pthread_t peer_th {};
    CHECK_HF(pthread_create(&peer_th, nullptr, stalled_peer_thread, &peer) == 0, "T4: peer thread started");

    setenv("DIJUN_RIL_SOCKET", sock_path, 1);
    unsetenv("DIJUN_RIL_AT_DEV");

    /* Re-arm vendor (clear stop flag without starting rx loop that would race reading) */
    struct HRilReport rep {};
    (void)RilInitOps(&rep);

    /* T4a: Blocked sendmsg does NOT hold g_lock and expires at monotonic deadline (-ETIMEDOUT) */
    dijun_ril_vendor_test_set_io_timeouts_ms(300, 260);
    PumpSendArg pa1;
    pthread_t sth1 {};
    CHECK_HF(pthread_create(&sth1, nullptr, pump_until_blocked_thread, &pa1) == 0, "T4a: sender thread started");

    /* Wait until sender is actively blocked inside sendmsg/poll */
    int active_seen = 0;
    int64_t probe_lat_ms = 9999;
    for (int w = 0; w < 80; ++w) {
        int64_t pt0 = now_mono_ms_hf();
        int ops = dijun_ril_vendor_test_try_probe_lock();
        int64_t pdt = now_mono_ms_hf() - pt0;
        if (ops > 0) {
            active_seen = ops;
            probe_lat_ms = pdt;
            break;
        }
        usleep(5000);
    }
    pthread_join(sth1, nullptr);
    CHECK_HF(active_seen >= 1, "T4a: observed g_active_io_ops >= 1 while g_lock was free");
    CHECK_HF(probe_lat_ms < 50, "T4a: g_lock probe latency=%lldms (<50ms) during blocked send",
             static_cast<long long>(probe_lat_ms));
    CHECK_HF(pa1.last_rc.load(std::memory_order_acquire) == -ETIMEDOUT,
             "T4a: blocked send returned -ETIMEDOUT (got=%d)", pa1.last_rc.load());
    CHECK_HF(pa1.block_elapsed_ms.load() >= 180 && pa1.block_elapsed_ms.load() <= 1500,
             "T4a: monotonic send deadline bounded (elapsed=%lldms)",
             static_cast<long long>(pa1.block_elapsed_ms.load()));

    /* T4b: Explicit cancel generation interrupts blocked send immediately with -ECANCELED */
    dijun_ril_vendor_test_set_io_timeouts_ms(300, 3000);
    PumpSendArg pa2;
    pthread_t sth2 {};
    CHECK_HF(pthread_create(&sth2, nullptr, pump_until_blocked_thread, &pa2) == 0, "T4b: sender thread started");
    for (int w = 0; w < 100; ++w) {
        if (dijun_ril_vendor_test_try_probe_lock() > 0 && pa2.in_blocking_send.load(std::memory_order_acquire)) {
            break;
        }
        usleep(5000);
    }
    int64_t ct0 = now_mono_ms_hf();
    uint64_t new_gen = dijun_ril_vendor_test_cancel_io();
    pthread_join(sth2, nullptr);
    int64_t cdt = now_mono_ms_hf() - ct0;
    CHECK_HF(new_gen >= 2ULL, "T4b: cancel generation incremented (%llu)", static_cast<unsigned long long>(new_gen));
    CHECK_HF(pa2.last_rc.load(std::memory_order_acquire) == -ECANCELED,
             "T4b: blocked send woken by cancel returned -ECANCELED (got=%d)", pa2.last_rc.load());
    CHECK_HF(cdt < 300, "T4b: cancel wakeup prompt (%lldms < 300ms vs 3000ms timeout)",
             static_cast<long long>(cdt));

    /* T4c: DijunRilVendorShutdown() interrupts blocked send and drains active I/O cleanly */
    PumpSendArg pa3;
    pthread_t sth3 {};
    CHECK_HF(pthread_create(&sth3, nullptr, pump_until_blocked_thread, &pa3) == 0, "T4c: sender thread started");
    for (int w = 0; w < 100; ++w) {
        if (dijun_ril_vendor_test_try_probe_lock() > 0 && pa3.in_blocking_send.load(std::memory_order_acquire)) {
            break;
        }
        usleep(5000);
    }
    int64_t st0 = now_mono_ms_hf();
    DijunRilVendorShutdown();
    pthread_join(sth3, nullptr);
    int64_t sdt = now_mono_ms_hf() - st0;
    int rc3 = pa3.last_rc.load(std::memory_order_acquire);
    CHECK_HF(rc3 == -ECANCELED || rc3 == -EPIPE || rc3 == -ECONNRESET,
             "T4c: shutdown woke blocked send cleanly (rc=%d)", rc3);
    CHECK_HF(sdt < 500, "T4c: DijunRilVendorShutdown completed promptly (%lldms)", static_cast<long long>(sdt));

    peer.stop.store(true, std::memory_order_release);
    pthread_join(peer_th, nullptr);
    close(lfd);
    unlink(sock_path);
}

/* ==================== T5: P1-14 Disconnect+FD-Reuse, Non-READY SIM Swap, Release Race, Timeout Gen ==================== */
static void send_card_status_resp_hf(AidlRadioV3Client &cli, int32_t slot, int32_t card_state,
                                     int32_t app_state, const char *iccid, const char *aid)
{
    struct dijun_sc_hdr40 hdr {};
    hdr.opcode = DIJUN_RIL_OP_GET_SIM_STATUS;
    hdr.seq_id = 9901;
    int32_t ser = cli.alloc_pending(-1, hdr, nullptr, slot, 1, 1, true);
    CHECK_HF(ser > 0, "T5: alloc internal CardStatus pending ok");

    MockParcelHF mp{};
    build_resp_info_hf(mp, ser, 0);
    /* CardStatus parcelable: non_null(1), size, card_state, pin_state, gsm_idx, cdma_idx, ims_idx,
     * apps[1] { non_null(1), size, app_type=2(USIM), app_state, perso=0, aid }, atr, iccid */
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 1);
    int32_t cs_sz_pos = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t cs_body = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), card_state);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), -1);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), -1);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* app_cnt = 1 */
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* app[0] non_null */
    int32_t app_sz_pos = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t app_body = mp.pos;
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 2); /* USIM */
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), app_state);
    mhf_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    mhf_wstr(reinterpret_cast<AParcel *>(&mp), aid, -1);
    int32_t app_sz = mp.pos - app_body + 4;
    memcpy(mp.data + app_sz_pos, &app_sz, 4);
    mhf_wstr(reinterpret_cast<AParcel *>(&mp), "3B9F", -1);
    mhf_wstr(reinterpret_cast<AParcel *>(&mp), iccid, -1);
    int32_t cs_sz = mp.pos - cs_body + 4;
    memcpy(mp.data + cs_sz_pos, &cs_sz, 4);

    mp.pos = 0;
    cli.handle_sim_resp(slot, 10u, reinterpret_cast<const AParcel *>(&mp));
}

struct ReleaseRaceCtxHF {
    AidlRadioV3Client *cli = nullptr;
    int client_fd = -1;
    std::atomic<bool> go{false};
};

static void *release_race_drain_fn(void *arg)
{
    auto *ctx = static_cast<ReleaseRaceCtxHF *>(arg);
    while (!ctx->go.load(std::memory_order_acquire)) {}
    for (int i = 0; i < 40; ++i) {
        dispatch_gsm_sms_hf(*ctx->cli, ctx->client_fd, 1, DIJUN_RIL_OP_SEND_GSM_SMS, 500 + i, 9500u + i);
        ctx->cli->drain_next_queued_sms(1);
    }
    return nullptr;
}

static void test_p1_14_r2_conn_gen_nonready_swap_release_timeout(void)
{
    /* T5a: Disconnect purges dead client's SMS queue + pending, advances other client's SMS,
     * and blocks misdelivery onto a new client that reuses the exact same numeric FD! */
    g_mhf.Clear();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wpA_u = std::make_unique<WirePeerHF>();
    auto wpB_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wpA_u->Open(*hub_u) && wpB_u->Open(*hub_u), "T5a: two WirePeers opened");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);

    const int fdA_num = wpA_u->sv[0];
    const uint64_t genA = hub_u->GetClientGen(fdA_num);
    CHECK_HF(genA > 0, "T5a: client A assigned non-zero conn_gen (%llu)",
             static_cast<unsigned long long>(genA));

    /* Client A sends 1 in-flight SMS + 2 queued SMS; Client B enqueues 1 SMS behind them */
    dispatch_gsm_sms_hf(cli, fdA_num, 0, DIJUN_RIL_OP_SEND_GSM_SMS, 401, 9001);
    TxRecHF txA{};
    CHECK_HF(g_mhf.Last(5, 14u, &txA), "T5a: client A SMS in-flight");
    dispatch_gsm_sms_hf(cli, fdA_num, 0, DIJUN_RIL_OP_SEND_GSM_SMS, 402, 9002);
    dispatch_gsm_sms_hf(cli, fdA_num, 0, DIJUN_RIL_OP_SEND_GSM_SMS, 403, 9003);
    dispatch_gsm_sms_hf(cli, wpB_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 404, 9004);
    CHECK_HF(cli.sms_tx_q_count_[0] == 3u, "T5a: 3 queued SMS (2 from A, 1 from B)");

    /* Disconnect A and immediately reuse exact numeric FD for a brand-new client A2 */
    g_mhf.Clear();
    hub_u->RemoveClient(fdA_num);
    cli.OnClientDisconnect(fdA_num, genA);
    CHECK_HF(cli.sms_tx_q_count_[0] == 0u, "T5a: disconnect purged A's 2 queued SMS and advanced B's SMS");
    TxRecHF txB{};
    CHECK_HF(g_mhf.Count(5, 14u) == 1 && g_mhf.Last(5, 14u, &txB),
             "T5a: Client B queued SMS immediately dequeued after Client A disconnect");

    /* Reuse exact numeric fdA_num for new client A2 */
    close(wpA_u->sv[0]);
    close(wpA_u->sv[1]);
    wpA_u->sv[0] = -1;
    wpA_u->sv[1] = -1;
    int sv2[2] = {-1, -1};
    CHECK_HF(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv2) == 0,
             "T5a: open replacement socketpair");
    int dup_rc = dup2(sv2[0], fdA_num);
    CHECK_HF(dup_rc == fdA_num, "T5a: dup2 reused exact numeric FD %d", fdA_num);
    if (sv2[0] != fdA_num) close(sv2[0]);
    wpA_u->sv[0] = fdA_num;
    wpA_u->sv[1] = sv2[1];
    CHECK_HF(hub_u->AddClient(fdA_num), "T5a: registered new client A2 on reused FD");
    const uint64_t genA2 = hub_u->GetClientGen(fdA_num);
    CHECK_HF(genA2 > genA, "T5a: reused FD received strictly newer conn_gen (%llu > %llu)",
             static_cast<unsigned long long>(genA2), static_cast<unsigned long long>(genA));

    /* Late response for A's in-flight SMS & direct SendResp with stale genA must NOT leak to A2 */
    complete_sms_resp_hf(cli, false, txA.serial, 0, 55, 0);
    struct dijun_ril_resp_base dummy_eb {0, 401, 2001, kHrilErrRadioNotAvailable};
    int stale_rc = hub_u->SendResp(fdA_num, 9001, DIJUN_RIL_OP_SEND_GSM_SMS, 0,
                                   &dummy_eb, sizeof(dummy_eb), genA);
    CHECK_HF(stale_rc == -ESTALE, "T5a: SendResp with stale conn_gen rejected with -ESTALE (got=%d)", stale_rc);
    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[sizeof(struct dijun_ril_sms_resp_msg)]{};
    CHECK_HF(!wpA_u->RecvNext(&rh, rbuf, sizeof(rbuf)),
             "T5a: new client A2 on reused FD received ZERO stale replies from A");

    /* Complete Client B's SMS and verify B gets its reply cleanly */
    complete_sms_resp_hf(cli, false, txB.serial, 0, 56, 0);
    CHECK_HF(wpB_u->RecvNext(&rh, rbuf, sizeof(rbuf)) && rh.seq_id == 9004u,
             "T5a: Client B received its own SMS completion reply cleanly");

    /* T5b: Non-READY (PIN locked) SIM hot-swap immediately bumps slot_gen & flushes old queue,
     * and does NOT swallow the swap event when PIN is later unlocked to READY. */
    wpB_u->Clear();
    send_card_status_resp_hf(cli, 0, 1, 5 /* READY */, "89860011111111111111", "A0000000871002");
    CHECK_HF(strcmp(cli.last_seen_iccid_[0], "89860011111111111111") == 0, "T5b: SIM1 ICCID recorded");
    int32_t rec_cnt0 = cli.sim_hotplug_recovery_count_[0];
    uint64_t slot_gen_sim1 = cli.GetSmsSlotGen(0);

    dispatch_gsm_sms_hf(cli, wpB_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 410, 9101);
    dispatch_gsm_sms_hf(cli, wpB_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 411, 9102);
    dispatch_gsm_sms_hf(cli, wpB_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 412, 9103);
    CHECK_HF(cli.sms_tx_q_count_[0] == 2u, "T5b: 2 SMS queued under SIM1");

    wpB_u->Clear();
    /* Hot-swap to SIM2 while locked in PIN state (app_state == 2 -> kSimPin) */
    send_card_status_resp_hf(cli, 0, 1, 2 /* PIN */, "89860022222222222222", "A0000000871002");
    CHECK_HF(cli.GetSmsSlotGen(0) > slot_gen_sim1,
             "T5b: PIN-locked SIM2 swap immediately bumped sms_tx_slot_gen");
    CHECK_HF(cli.sms_tx_q_count_[0] == 0u,
             "T5b: PIN-locked SIM2 swap immediately purged old SIM1 SMS queue");
    CHECK_HF(cli.cache_sim_[0] == kSimPin && cli.sim_swap_pending_ready_[0],
             "T5b: SIM2 recorded as kSimPin with sim_swap_pending_ready=true");
    int pin_swap_fails = 0;
    while (wpB_u->RecvNext(&rh, rbuf, sizeof(rbuf))) {
        if (rh.opcode == DIJUN_RIL_OP_SEND_GSM_SMS) {
            struct dijun_ril_sms_resp_msg sm {};
            memcpy(&sm, rbuf, sizeof(sm));
            if (sm.base.hril_error == kHrilErrRadioNotAvailable) pin_swap_fails++;
        }
    }
    CHECK_HF(pin_swap_fails == 2, "T5b: 2 old SIM1 queued SMS failed explicitly on PIN swap (got=%d)",
             pin_swap_fails);

    /* Now unlock SIM2 PIN -> READY: pending swap must trigger recovery count increment! */
    send_card_status_resp_hf(cli, 0, 1, 5 /* READY */, "89860022222222222222", "A0000000871002");
    CHECK_HF(cli.cache_sim_[0] == kSimReady && !cli.sim_swap_pending_ready_[0] &&
             cli.sim_hotplug_recovery_count_[0] == rec_cnt0 + 1,
             "T5b: SIM2 unlock to READY completed deferred hotplug recovery (cnt=%d -> %d)",
             rec_cnt0, cli.sim_hotplug_recovery_count_[0]);

    /* T5c: Concurrent release_slot(1) vs dequeue/send with refcounted Binder lifetime check */
    g_uaf_tx_violations.store(0, std::memory_order_release);
    RefBinderHF dyn_msg{0x48464233u, 5};
    RefBinderHF dyn_xm{0x48464233u, 6};
    dyn_msg.refcnt.store(1, std::memory_order_release);
    dyn_xm.refcnt.store(1, std::memory_order_release);
    cli.slots_[1].messaging = reinterpret_cast<AIBinder *>(&dyn_msg);
    cli.slots_[1].msg_resp = nullptr;
    cli.slots_[1].xm_ims = reinterpret_cast<AIBinder *>(&dyn_xm);
    cli.slots_[1].xm_ims_resp = nullptr;
    cli.TestSetSlotCsReg(1, true, 1, kTechLte);
    cli.TestSetSlotPsReg(1, true, 1, kTechLte);

    ReleaseRaceCtxHF rctx{&cli, wpB_u->sv[0], false};
    pthread_t rth {};
    CHECK_HF(pthread_create(&rth, nullptr, release_race_drain_fn, &rctx) == 0,
             "T5c: release race worker started");
    rctx.go.store(true, std::memory_order_release);
    usleep(500);
    cli.release_slot(1);
    pthread_join(rth, nullptr);
    CHECK_HF(g_uaf_tx_violations.load(std::memory_order_acquire) == 0 &&
             dyn_msg.refcnt.load(std::memory_order_acquire) == 0 &&
             dyn_xm.refcnt.load(std::memory_order_acquire) == 0,
             "T5c: release_slot vs concurrent SMS send had 0 UAF violations and balanced Binder refcount (uaf=%d msg=%d xm=%d)",
             g_uaf_tx_violations.load(), dyn_msg.refcnt.load(), dyn_xm.refcnt.load());

    /* T5d: ExpiredRequest & SweepTimeouts preserve sms_slot_gen, client_conn_gen, sms_submitted,
     * and enforce single terminal state (late async reply after timeout produces 0 duplicate replies). */
    {
        /* Flush any earlier test pending slots before T5d */
        AidlRadioV3Client::ExpiredRequest stale_exp[8]{};
        size_t n_stale = cli.SweepTimeouts(monotonic_ms() + 120000LL, stale_exp, 8);
        bool saw_sim1_stale = false;
        for (size_t i = 0; i < n_stale; ++i) {
            if (stale_exp[i].slot == 0 && stale_exp[i].sms_slot_gen == slot_gen_sim1) {
                saw_sim1_stale = true;
            }
        }
        CHECK_HF(saw_sim1_stale, "T5d: SweepTimeouts preserved old SIM1 sms_slot_gen on pre-swap in-flight SMS");
    }
    g_mhf.Clear();
    wpB_u->Clear();
    const uint64_t genB = hub_u->GetClientGen(wpB_u->sv[0]);
    const uint64_t slot0_gen = cli.GetSmsSlotGen(0);
    dispatch_gsm_sms_hf(cli, wpB_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, 450, 9201);
    TxRecHF tx_to{};
    CHECK_HF(g_mhf.Last(5, 14u, &tx_to), "T5d: GSM SMS submitted to AIDL");
    AidlRadioV3Client::ExpiredRequest exp[8]{};
    size_t n_exp = cli.SweepTimeouts(monotonic_ms() + 120000LL, exp, 8);
    CHECK_HF(n_exp == 1u &&
             exp[0].client_fd == wpB_u->sv[0] &&
             exp[0].client_conn_gen == genB &&
             exp[0].sms_slot_gen == slot0_gen &&
             exp[0].sms_orig_family == AidlRadioV3Client::SmsOrigFamily::kGsm &&
             exp[0].sms_submitted,
             "T5d: ExpiredRequest carried conn_gen=%llu slot_gen=%llu fam=%u submitted=%d",
             static_cast<unsigned long long>(exp[0].client_conn_gen),
             static_cast<unsigned long long>(exp[0].sms_slot_gen),
             static_cast<unsigned>(exp[0].sms_orig_family),
             exp[0].sms_submitted ? 1 : 0);

    /* Late async AIDL reply after SweepTimeouts must be ignored (single terminal state) */
    wpB_u->Clear();
    complete_sms_resp_hf(cli, false, tx_to.serial, 0, 77, 0);
    CHECK_HF(!wpB_u->RecvNext(&rh, rbuf, sizeof(rbuf)),
             "T5d: late async reply after timeout produced 0 duplicate responses");

    wpA_u->Close(*hub_u);
    wpB_u->Close(*hub_u);
}

/* ==================== T6: P1-15 Outer Bridge 3-Entry Negative Tests (CDMA/IMS/Submitted -> 0 AT+CMGS) ==================== */
struct MockAtModemCtx {
    int peer_fd = -1;
    std::atomic<bool> stop{false};
    std::atomic<int> cmgs_count{0};
};

static void *mock_at_modem_thread(void *arg)
{
    auto *ctx = static_cast<MockAtModemCtx *>(arg);
    char acc[1024]{};
    size_t alen = 0;
    while (!ctx->stop.load(std::memory_order_acquire)) {
        struct pollfd pfd {ctx->peer_fd, POLLIN, 0};
        if (poll(&pfd, 1, 20) <= 0) continue;
        if (!(pfd.revents & POLLIN)) continue;
        char buf[256];
        ssize_t r = read(ctx->peer_fd, buf, sizeof(buf));
        if (r <= 0) break;
        for (ssize_t i = 0; i < r; ++i) {
            char c = buf[i];
            if (c == 0x1a) {
                const char *ok = "\r\n+CMGS: 99\r\nOK\r\n";
                (void)write(ctx->peer_fd, ok, strlen(ok));
                alen = 0;
                continue;
            }
            if (alen + 1 < sizeof(acc)) acc[alen++] = c;
            if (c == '\r' || c == '\n') {
                acc[alen] = '\0';
                if (strstr(acc, "AT+CMGS=")) {
                    ctx->cmgs_count.fetch_add(1, std::memory_order_acq_rel);
                    const char *pr = "\r\n> ";
                    (void)write(ctx->peer_fd, pr, strlen(pr));
                } else if (strstr(acc, "AT")) {
                    const char *ok = "\r\nOK\r\n";
                    (void)write(ctx->peer_fd, ok, strlen(ok));
                }
                alen = 0;
            }
        }
    }
    return nullptr;
}

static void test_p1_15_outer_bridge_three_entries_no_cdma_or_dup_cmgs(void)
{
    g_mhf.Clear();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wp_u->Open(*hub_u), "T6: WirePeer open");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);

    /* Create a live, responsive AtChannelEngine backed by socketpair mock AT modem */
    int at_sv[2] = {-1, -1};
    CHECK_HF(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, at_sv) == 0,
             "T6: AT mock socketpair created");
    MockAtModemCtx at_peer{};
    at_peer.peer_fd = at_sv[1];
    pthread_t at_peer_th {};
    CHECK_HF(pthread_create(&at_peer_th, nullptr, mock_at_modem_thread, &at_peer) == 0,
             "T6: mock AT modem thread started");

    auto at_u = std::make_unique<AtChannelEngine>(hub_u.get());
    auto &at = *at_u;
    int wake_p[2] = {-1, -1};
    CHECK_HF(pipe2(wake_p, O_NONBLOCK | O_CLOEXEC) == 0, "T6: AT wake pipe created");
    pthread_mutex_lock(&at.io_mu_);
    at.at_fd_ = at_sv[0];
    at.wake_fds_[0] = wake_p[0];
    at.wake_fds_[1] = wake_p[1];
    at.alive_ = true;
    at.stop_reader_ = false;
    at.unresponsive_until_ms_ = 0;
    at.dev_path_[0] = '\0'; /* empty dev_path -> CheckDeviceFresh() returns alive_ */
    pthread_mutex_unlock(&at.io_mu_);
    CHECK_HF(pthread_create(&at.reader_th_, nullptr, AtChannelEngine::reader_entry, &at) == 0,
             "T6: AtChannelEngine reader started");
    at.reader_started_ = true;

    auto mock_u = std::make_unique<MockSimEngine>(hub_u.get(), false);
    BridgeConfig cfg{};
    cfg.no_aidl = false;
    cfg.mock_mode = false;
    cfg.mock_absent = false;
    int64_t now = monotonic_ms();
    CHECK_HF(at.IsReady() && at.IsResponsive(now), "T6: AtChannelEngine is live & responsive");

    auto make_sms_pkt = [](uint16_t op, int32_t tech, int32_t rser, uint32_t seq,
                           struct dijun_sc_hdr40 *out_h, struct dijun_ril_sms_req *out_sr) {
        memset(out_h, 0, sizeof(*out_h));
        memset(out_sr, 0, sizeof(*out_sr));
        out_sr->base.slot_id = 0;
        out_sr->base.ril_serial = rser;
        out_sr->base.ril_request = 2001;
        out_sr->tech = tech;
        copy_str(out_sr->smsc_pdu, sizeof(out_sr->smsc_pdu), "00");
        copy_str(out_sr->pdu, sizeof(out_sr->pdu), "00010005810180F600000331D80C");
        out_h->magic = DIJUN_SC_MAGIC;
        out_h->version = DIJUN_SC_VERSION;
        out_h->subsys = DIJUN_SC_SUBSYS_RIL;
        out_h->opcode = op;
        out_h->flags = DIJUN_SC_FLAG_REQ;
        out_h->seq_id = seq;
        out_h->payload_len = sizeof(*out_sr);
    };

    /* Entry 1: Outer dispatch_bridge_client_request when AIDL sync send fails (messaging=nullptr)
     * MUST NOT fall back to AT+CMGS for SEND_CDMA_SMS or SEND_IMS_SMS! */
    cli.slots_[0].messaging = nullptr;
    cli.slots_[0].xm_ims = nullptr;
    wp_u->Clear();
    struct dijun_sc_hdr40 hdr {};
    struct dijun_ril_sms_req sr {};
    make_sms_pkt(DIJUN_RIL_OP_SEND_CDMA_SMS, 2, 601, 9601, &hdr, &sr);
    dispatch_bridge_client_request(cfg, *hub_u, cli, at, *mock_u, wp_u->sv[0],
                                   hdr, reinterpret_cast<const uint8_t *>(&sr), now);
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_sms_resp_msg sm {};
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             rh.seq_id == 9601u && sm.base.hril_error != kHrilErrSuccess,
             "T6-E1a: SEND_CDMA_SMS sync AIDL fail returned terminal error (err=%d)", sm.base.hril_error);
    CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
             "T6-E1a: SEND_CDMA_SMS sync AIDL fail invoked 0 AT+CMGS (got=%d)", at_peer.cmgs_count.load());

    /* Also verify modem-dead sync path in Dispatch() sets out_should_fallback=false for SEND_CDMA_SMS */
    AIBinder *saved_modem = cli.slots_[0].modem;
    cli.slots_[0].modem = nullptr;
    bool fb_flag = true;
    (void)cli.Dispatch(wp_u->sv[0], hdr, reinterpret_cast<const uint8_t *>(&sr), &fb_flag);
    CHECK_HF(!fb_flag && at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
             "T6-E1b: SEND_CDMA_SMS with dead modem blocked out_should_fallback (fb=%d cmgs=%d)",
             fb_flag ? 1 : 0, at_peer.cmgs_count.load());
    cli.slots_[0].modem = saved_modem;
    cli.slots_[0].messaging = reinterpret_cast<AIBinder *>(&g_msg_hf);
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(&g_xm_hf);
    wp_u->Clear();

    /* Entry 2: SweepTimeouts() -> handle_bridge_expired_request():
     *   - Expired SEND_CDMA_SMS MUST NOT fall back to AT+CMGS!
     *   - Expired ALREADY-SUBMITTED SEND_GSM_SMS MUST NOT duplicate via AT+CMGS! */
    make_sms_pkt(DIJUN_RIL_OP_SEND_CDMA_SMS, 2, 602, 9602, &hdr, &sr);
    dispatch_bridge_client_request(cfg, *hub_u, cli, at, *mock_u, wp_u->sv[0],
                                   hdr, reinterpret_cast<const uint8_t *>(&sr), now);
    AidlRadioV3Client::ExpiredRequest exp_cdma[4]{};
    size_t n_cdma = cli.SweepTimeouts(now + 120000LL, exp_cdma, 4);
    CHECK_HF(n_cdma == 1u, "T6-E2a: SEND_CDMA_SMS expired in SweepTimeouts");
    if (n_cdma == 1u) {
        handle_bridge_expired_request(cfg, *hub_u, cli, at, exp_cdma[0], now + 120000LL);
    }
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             rh.seq_id == 9602u && sm.base.hril_error == kHrilErrRadioNotAvailable,
             "T6-E2a: expired SEND_CDMA_SMS returned explicit error (err=%d)", sm.base.hril_error);
    CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
             "T6-E2a: expired SEND_CDMA_SMS invoked 0 AT+CMGS (got=%d)", at_peer.cmgs_count.load());

    make_sms_pkt(DIJUN_RIL_OP_SEND_GSM_SMS, 1, 603, 9603, &hdr, &sr);
    dispatch_bridge_client_request(cfg, *hub_u, cli, at, *mock_u, wp_u->sv[0],
                                   hdr, reinterpret_cast<const uint8_t *>(&sr), now);
    AidlRadioV3Client::ExpiredRequest exp_gsm[4]{};
    size_t n_gsm = cli.SweepTimeouts(now + 240000LL, exp_gsm, 4);
    CHECK_HF(n_gsm == 1u && exp_gsm[0].sms_submitted,
             "T6-E2b: submitted SEND_GSM_SMS expired with sms_submitted=true");
    if (n_gsm == 1u) {
        handle_bridge_expired_request(cfg, *hub_u, cli, at, exp_gsm[0], now + 240000LL);
    }
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             rh.seq_id == 9603u && sm.base.hril_error == kHrilErrRadioNotAvailable,
             "T6-E2b: expired submitted SEND_GSM_SMS returned terminal error without dup AT+CMGS");
    CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
             "T6-E2b: expired submitted SEND_GSM_SMS invoked 0 AT+CMGS (got=%d)", at_peer.cmgs_count.load());

    /* Entry 3: AIDL unavailable (no_aidl=true / kAtDirect candidate):
     *   - select_bridge_route() MUST return kUnavailable for SEND_CDMA_SMS and SEND_IMS_SMS
     *   - dispatch_bridge_client_request() and direct at.Dispatch() MUST invoke 0 AT+CMGS
     *   - Ordinary SEND_GSM_SMS under kAtDirect still succeeds over AT+CMGS (positive control) */
    BridgeConfig no_aidl_cfg = cfg;
    no_aidl_cfg.no_aidl = true;
    CHECK_HF(select_bridge_route(no_aidl_cfg, cli, at, DIJUN_RIL_OP_SEND_CDMA_SMS, now) ==
                 BridgeRouteDecision::kUnavailable,
             "T6-E3a: select_bridge_route(no_aidl, SEND_CDMA_SMS) == kUnavailable (NOT kAtDirect)");
    CHECK_HF(select_bridge_route(no_aidl_cfg, cli, at, DIJUN_RIL_OP_SEND_IMS_SMS, now) ==
                 BridgeRouteDecision::kUnavailable,
             "T6-E3b: select_bridge_route(no_aidl, SEND_IMS_SMS) == kUnavailable (NOT kAtDirect)");
    CHECK_HF(select_bridge_route(no_aidl_cfg, cli, at, DIJUN_RIL_OP_SEND_GSM_SMS, now) ==
                 BridgeRouteDecision::kAtDirect,
             "T6-E3c: select_bridge_route(no_aidl, SEND_GSM_SMS) == kAtDirect");

    wp_u->Clear();
    make_sms_pkt(DIJUN_RIL_OP_SEND_CDMA_SMS, 2, 604, 9604, &hdr, &sr);
    dispatch_bridge_client_request(no_aidl_cfg, *hub_u, cli, at, *mock_u, wp_u->sv[0],
                                   hdr, reinterpret_cast<const uint8_t *>(&sr), now);
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             rh.seq_id == 9604u && sm.base.hril_error == kHrilErrRadioNotAvailable,
             "T6-E3d: no_aidl SEND_CDMA_SMS rejected cleanly");
    (void)at.Dispatch(wp_u->sv[0], hdr, reinterpret_cast<const uint8_t *>(&sr));
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             sm.base.hril_error == kHrilErrRadioNotAvailable,
             "T6-E3e: direct AtChannelEngine::Dispatch(SEND_CDMA_SMS) rejected defensively");
    CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
             "T6-E3: ALL CDMA/IMS/submitted negative paths produced 0 AT+CMGS (got=%d)",
             at_peer.cmgs_count.load());

    /* Positive control: GSM SMS over kAtDirect reaches AT+CMGS once and succeeds with msg_ref=99 */
    make_sms_pkt(DIJUN_RIL_OP_SEND_GSM_SMS, 1, 605, 9605, &hdr, &sr);
    dispatch_bridge_client_request(no_aidl_cfg, *hub_u, cli, at, *mock_u, wp_u->sv[0],
                                   hdr, reinterpret_cast<const uint8_t *>(&sr), now);
    CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
             rh.seq_id == 9605u && sm.base.hril_error == kHrilErrSuccess && sm.msg_ref == 99 &&
             at_peer.cmgs_count.load(std::memory_order_acquire) == 1,
             "T6-E3f: positive control GSM SMS via kAtDirect sent 1 AT+CMGS (err=%d mr=%d cmgs=%d)",
             sm.base.hril_error, sm.msg_ref, at_peer.cmgs_count.load());

    at.Close();
    at_peer.stop.store(true, std::memory_order_release);
    pthread_join(at_peer_th, nullptr);
    close(at_sv[1]);
    wp_u->Close(*hub_u);
}

/* ==================== T7: B1 (P1-15) Controlled Barrier Concurrent In-Flight SMS Submit vs SweepTimeouts ==================== */
struct DrainBarrierThreadArg {
    AidlRadioV3Client *cli = nullptr;
    int32_t blocker_serial = 0;
    int32_t msg_ref = 10;
};

static void *complete_blocker_to_trigger_drain_fn(void *arg)
{
    auto *a = static_cast<DrainBarrierThreadArg *>(arg);
    complete_sms_resp_hf(*a->cli, false, a->blocker_serial, 0, a->msg_ref, 0);
    return nullptr;
}

static void test_b1_p1_15_inflight_submit_barrier_no_dup_cmgs(void)
{
    g_mhf.Clear();
    g_uaf_tx_violations.store(0, std::memory_order_release);
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wp_u->Open(*hub_u), "T7: WirePeer open");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);

    /* Live responsive mock AT modem to prove AT+CMGS would fire if fallback were NOT blocked */
    int at_sv[2] = {-1, -1};
    CHECK_HF(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, at_sv) == 0,
             "T7: AT mock socketpair created");
    MockAtModemCtx at_peer{};
    at_peer.peer_fd = at_sv[1];
    pthread_t at_peer_th {};
    CHECK_HF(pthread_create(&at_peer_th, nullptr, mock_at_modem_thread, &at_peer) == 0,
             "T7: mock AT modem thread started");

    auto at_u = std::make_unique<AtChannelEngine>(hub_u.get());
    auto &at = *at_u;
    int wake_p[2] = {-1, -1};
    CHECK_HF(pipe2(wake_p, O_NONBLOCK | O_CLOEXEC) == 0, "T7: AT wake pipe created");
    pthread_mutex_lock(&at.io_mu_);
    at.at_fd_ = at_sv[0];
    at.wake_fds_[0] = wake_p[0];
    at.wake_fds_[1] = wake_p[1];
    at.alive_ = true;
    at.stop_reader_ = false;
    at.unresponsive_until_ms_ = 0;
    at.dev_path_[0] = '\0';
    pthread_mutex_unlock(&at.io_mu_);
    CHECK_HF(pthread_create(&at.reader_th_, nullptr, AtChannelEngine::reader_entry, &at) == 0,
             "T7: AtChannelEngine reader started");
    at.reader_started_ = true;

    BridgeConfig cfg{};
    cfg.no_aidl = false;
    cfg.mock_mode = false;
    cfg.mock_absent = false;
    CHECK_HF(at.IsReady() && at.IsResponsive(monotonic_ms()), "T7: AtChannelEngine live & responsive");

    auto run_barrier_case = [&](const char *tag, binder_status_t late_return,
                                int32_t blocker_rser, uint32_t blocker_seq,
                                int32_t queued_rser, uint32_t queued_seq) {
        g_mhf.Clear();
        wp_u->Clear();
        at_peer.cmgs_count.store(0, std::memory_order_release);

        /* Step 1: Send blocker GSM SMS so queued GSM SMS enters sms_tx_queue_[0] */
        dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, blocker_rser, blocker_seq);
        TxRecHF blocker_tx{};
        CHECK_HF(g_mhf.Count(5, 14u) == 1 && g_mhf.Last(5, 14u, &blocker_tx),
                 "%s: blocker SMS sent in-flight", tag);
        dispatch_gsm_sms_hf(cli, wp_u->sv[0], 0, DIJUN_RIL_OP_SEND_GSM_SMS, queued_rser, queued_seq);
        CHECK_HF(cli.sms_tx_q_count_[0] == 1u, "%s: target SMS queued behind blocker", tag);

        /* Step 2: Arm barrier on next IRadioMessaging::sendSms (kind=5, code=14) */
        g_mhf.ArmBarrier(5, 14u, late_return);
        DrainBarrierThreadArg barg{&cli, blocker_tx.serial, 21};
        pthread_t bth {};
        CHECK_HF(pthread_create(&bth, nullptr, complete_blocker_to_trigger_drain_fn, &barg) == 0,
                 "%s: drain sender thread spawned", tag);

        /* Step 3: Wait until Binder TX thread is blocked inside send_aidl_sms_tx (submit in-flight) */
        const int32_t inflight_ser = g_mhf.WaitBarrierEntered();
        CHECK_HF(inflight_ser > 0, "%s: queued SMS entered Binder TX barrier (ser=%d)", tag, inflight_ser);

        /* Drain blocker's completion reply before verifying target SMS terminal response */
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sm {};
        bool got_blocker_resp = false;
        for (int tries = 0; tries < 50 && !got_blocker_resp; ++tries) {
            if (wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm))) {
                if (rh.seq_id == blocker_seq) got_blocker_resp = true;
            } else {
                usleep(1000);
            }
        }
        CHECK_HF(got_blocker_resp, "%s: blocker SMS received its own completion reply", tag);

        /* Step 4: Concurrently sweep timeouts and execute outer timeout handler while TX is blocked */
        int64_t future = monotonic_ms() + 120000LL;
        AidlRadioV3Client::ExpiredRequest exp[AidlRadioV3Client::kMaxPending]{};
        size_t n_exp = cli.SweepTimeouts(future, exp, AidlRadioV3Client::kMaxPending);
        CHECK_HF(n_exp == 1u &&
                 exp[0].req_hdr.seq_id == queued_seq &&
                 exp[0].sms_submit_state == AidlRadioV3Client::SmsSubmitState::kInFlight &&
                 !exp[0].sms_submitted,
                 "%s: SweepTimeouts captured in-flight SMS with state=kInFlight (n=%zu st=%u sub=%d)",
                 tag, n_exp, n_exp ? static_cast<unsigned>(exp[0].sms_submit_state) : 99u,
                 (n_exp && exp[0].sms_submitted) ? 1 : 0);
        if (n_exp == 1u) {
            handle_bridge_expired_request(cfg, *hub_u, cli, at, exp[0], future);
        }

        CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
                 "%s: outer timeout handler invoked 0 AT+CMGS for kInFlight SMS (cmgs=%d)",
                 tag, at_peer.cmgs_count.load());
        CHECK_HF(wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
                 rh.seq_id == queued_seq &&
                 sm.base.ril_serial == queued_rser &&
                 sm.base.hril_error == kHrilErrRadioNotAvailable,
                 "%s: timed-out in-flight SMS got single terminal failure (seq=%u err=%d)",
                 tag, rh.seq_id, sm.base.hril_error);

        /* Step 5: Release Binder barrier; verify late return is safely ignored (0 dup reply, 0 CMGS, 0 UAF) */
        g_mhf.ReleaseBarrier();
        pthread_join(bth, nullptr);

        CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 0,
                 "%s: post-barrier late return triggered 0 AT+CMGS (cmgs=%d)",
                 tag, at_peer.cmgs_count.load());
        CHECK_HF(!wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)),
                 "%s: post-barrier late return produced 0 duplicate client replies", tag);

        /* Also inject a late async modem response for the expired serial -> must be ignored */
        complete_sms_resp_hf(cli, false, inflight_ser, 0, 88, 0);
        CHECK_HF(!wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)),
                 "%s: late async modem reply after timeout produced 0 duplicate replies", tag);
        CHECK_HF(g_uaf_tx_violations.load(std::memory_order_acquire) == 0,
                 "%s: zero Binder UAF violations (got=%d)", tag, g_uaf_tx_violations.load());
    };

    /* T7a: Late Binder return = 0 (success after timeout) */
    run_barrier_case("T7a-late-ok", 0, 701, 9701u, 702, 9702u);
    /* T7b: Late Binder return = -EPIPE (sync failure after timeout -> must NOT emit 2nd fail reply) */
    run_barrier_case("T7b-late-epipe", -EPIPE, 703, 9703u, 704, 9704u);

    /* T7c: Explicit control - Dispatch() sync Binder unknown outcome (-ETIMEDOUT) blocks out_should_fallback */
    {
        g_mhf.Clear();
        wp_u->Clear();
        at_peer.cmgs_count.store(0, std::memory_order_release);
        g_mhf.ArmBarrier(5, 14u, -ETIMEDOUT);
        g_mhf.ReleaseBarrier();
        struct dijun_ril_sms_req sr {};
        sr.base.slot_id = 0;
        sr.base.ril_serial = 705;
        sr.base.ril_request = 2001;
        sr.tech = 1;
        copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "00");
        copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.version = DIJUN_SC_VERSION;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = DIJUN_RIL_OP_SEND_GSM_SMS;
        hdr.flags = DIJUN_SC_FLAG_REQ;
        hdr.seq_id = 9705u;
        hdr.payload_len = sizeof(sr);
        bool should_fb = true;
        (void)cli.Dispatch(wp_u->sv[0], hdr, reinterpret_cast<const uint8_t *>(&sr), &should_fb);
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sm {};
        CHECK_HF(!should_fb && at_peer.cmgs_count.load(std::memory_order_acquire) == 0 &&
                 wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
                 rh.seq_id == 9705u && sm.base.hril_error == kHrilErrCmdSendFailure,
                 "T7c: Dispatch sync unknown outcome (-ETIMEDOUT) blocked AT fallback (fb=%d err=%d)",
                 should_fb ? 1 : 0, sm.base.hril_error);
    }

    /* T7d: Positive control - confirmed kUnsubmitted GSM SMS timeout still falls back to AT+CMGS once */
    {
        wp_u->Clear();
        at_peer.cmgs_count.store(0, std::memory_order_release);
        AidlRadioV3Client::ExpiredRequest er {};
        er.client_fd = wp_u->sv[0];
        er.client_conn_gen = hub_u->GetClientGen(wp_u->sv[0]);
        er.slot = 0;
        er.ril_request = 2001;
        er.ril_serial = 706;
        er.sms_slot_gen = cli.GetSmsSlotGen(0);
        er.sms_orig_family = AidlRadioV3Client::SmsOrigFamily::kGsm;
        er.sms_route_used = 1;
        er.sms_retried = false;
        er.sms_submitted = false;
        er.sms_submit_state = AidlRadioV3Client::SmsSubmitState::kUnsubmitted;
        struct dijun_ril_sms_req sr {};
        sr.base.slot_id = 0;
        sr.base.ril_serial = 706;
        sr.base.ril_request = 2001;
        sr.tech = 1;
        copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "00");
        copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
        er.req_hdr.magic = DIJUN_SC_MAGIC;
        er.req_hdr.version = DIJUN_SC_VERSION;
        er.req_hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        er.req_hdr.opcode = DIJUN_RIL_OP_SEND_GSM_SMS;
        er.req_hdr.flags = DIJUN_SC_FLAG_REQ;
        er.req_hdr.seq_id = 9706u;
        er.req_hdr.payload_len = sizeof(sr);
        memcpy(er.payload, &sr, sizeof(sr));
        er.payload_len = sizeof(sr);

        handle_bridge_expired_request(cfg, *hub_u, cli, at, er, monotonic_ms());
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sm {};
        CHECK_HF(at_peer.cmgs_count.load(std::memory_order_acquire) == 1 &&
                 wp_u->RecvNext(&rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
                 rh.seq_id == 9706u && sm.base.hril_error == kHrilErrSuccess && sm.msg_ref == 99,
                 "T7d: positive control confirmed kUnsubmitted GSM SMS fell back to AT+CMGS once (cmgs=%d err=%d mr=%d)",
                 at_peer.cmgs_count.load(), sm.base.hril_error, sm.msg_ref);
    }

    at.Close();
    at_peer.stop.store(true, std::memory_order_release);
    pthread_join(at_peer_th, nullptr);
    close(at_sv[1]);
    wp_u->Close(*hub_u);
}

/* ==================== T8: B2 (P1-14) Batch Timeout Sweep Without Dropping Terminal States ==================== */
static void test_b2_p1_14_batch_timeout_sweep_no_drop(void)
{
    g_mhf.Clear();
    auto hub_u = std::make_unique<BridgeHub>();
    auto wp1_u = std::make_unique<WirePeerHF>();
    auto wp2_u = std::make_unique<WirePeerHF>();
    CHECK_HF(wp1_u->Open(*hub_u) && wp2_u->Open(*hub_u), "T8: two WirePeers opened");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_hf(cli);
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    cli.TestSetSlotCsReg(1, true, 1, kTechLte);
    cli.TestSetSlotPsReg(1, true, 1, kTechLte);

    /* Create non-ready AtChannelEngine (no device) so outer timeout handler emits terminal errors cleanly */
    auto at_u = std::make_unique<AtChannelEngine>(hub_u.get());
    auto &at = *at_u;
    BridgeConfig cfg{};
    cfg.no_aidl = false;
    cfg.mock_mode = false;
    cfg.mock_absent = false;

    const uint64_t gen1 = hub_u->GetClientGen(wp1_u->sv[0]);
    const uint64_t gen2 = hub_u->GetClientGen(wp2_u->sv[0]);
    const uint64_t slot0_gen = cli.GetSmsSlotGen(0);
    const uint64_t slot1_gen = cli.GetSmsSlotGen(1);

    auto inject_pending_req = [&](int cfd, uint64_t cgen, int32_t slot, uint16_t op,
                                  int32_t rser, uint32_t seq_id, bool is_sms,
                                  uint64_t sgen, AidlRadioV3Client::SmsOrigFamily fam,
                                  AidlRadioV3Client::SmsSubmitState sst) -> int32_t {
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.version = DIJUN_SC_VERSION;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = op;
        hdr.flags = DIJUN_SC_FLAG_REQ;
        hdr.seq_id = seq_id;
        int32_t ser = -1;
        if (is_sms) {
            struct dijun_ril_sms_req sr {};
            sr.base.slot_id = slot;
            sr.base.ril_serial = rser;
            sr.base.ril_request = 2001;
            sr.tech = (fam == AidlRadioV3Client::SmsOrigFamily::kCdma) ? 2 : 1;
            copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "00");
            copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
            hdr.payload_len = sizeof(sr);
            ser = cli.alloc_pending(cfd, hdr, reinterpret_cast<const uint8_t *>(&sr),
                                    slot, sr.base.ril_request, rser, false, cgen);
            if (ser > 0) {
                cli.set_pending_sms_meta(ser, 1, false, fam, sgen, sst);
            }
        } else {
            struct dijun_ril_req_base rb {};
            rb.slot_id = slot;
            rb.ril_serial = rser;
            rb.ril_request = 1001;
            hdr.payload_len = sizeof(rb);
            ser = cli.alloc_pending(cfd, hdr, reinterpret_cast<const uint8_t *>(&rb),
                                    slot, rb.ril_request, rser, false, cgen);
        }
        return ser;
    };

    /* T8a: max_out = 8 with 12 simultaneously expired requests where #9, #10, #12 (1-based) are SMS! */
    wp1_u->Clear();
    wp2_u->Clear();
    struct ExpectRec {
        uint32_t seq;
        int cfd;
        uint64_t cgen;
        int32_t slot;
        bool is_sms;
        uint64_t sgen;
        AidlRadioV3Client::SmsOrigFamily fam;
        AidlRadioV3Client::SmsSubmitState sst;
    };
    ExpectRec recs12[12]{};
    for (int k = 0; k < 12; ++k) {
        const bool is_sms = (k == 8 || k == 9 || k == 11); /* 1-based #9, #10, #12 */
        const bool use_wp2 = (k == 9 || k == 10 || k == 11);
        const int cfd = use_wp2 ? wp2_u->sv[0] : wp1_u->sv[0];
        const uint64_t cgen = use_wp2 ? gen2 : gen1;
        const int32_t slot = (k == 9) ? 1 : 0;
        const uint64_t sgen = is_sms ? ((slot == 1) ? slot1_gen : slot0_gen) : 0ULL;
        const uint16_t op = !is_sms ? DIJUN_RIL_OP_SET_RADIO_STATE
                                    : (k == 11 ? DIJUN_RIL_OP_SEND_CDMA_SMS : DIJUN_RIL_OP_SEND_GSM_SMS);
        const auto fam = !is_sms ? AidlRadioV3Client::SmsOrigFamily::kUnknown
                                 : (k == 11 ? AidlRadioV3Client::SmsOrigFamily::kCdma
                                            : AidlRadioV3Client::SmsOrigFamily::kGsm);
        const auto sst = !is_sms ? AidlRadioV3Client::SmsSubmitState::kUnsubmitted
                                 : (k == 8 ? AidlRadioV3Client::SmsSubmitState::kInFlight
                                           : AidlRadioV3Client::SmsSubmitState::kSubmitted);
        const uint32_t seq = 9800u + static_cast<uint32_t>(k);
        int32_t ser = inject_pending_req(cfd, cgen, slot, op, 800 + k, seq, is_sms, sgen, fam, sst);
        CHECK_HF(ser > 0, "T8a: injected expired pending #%d (seq=%u is_sms=%d)", k + 1, seq, is_sms ? 1 : 0);
        recs12[k] = {seq, cfd, cgen, slot, is_sms, sgen, fam, sst};
    }

    int64_t future = monotonic_ms() + 180000LL;
    AidlRadioV3Client::ExpiredRequest batch1[8]{};
    size_t n1 = cli.SweepTimeouts(future, batch1, 8);
    CHECK_HF(n1 == 8u, "T8a: pass 1 with max_out=8 returned exactly 8 entries (got=%zu)", n1);

    /* Verify remaining 4 entries are STILL preserved with used=true in pending_[] */
    size_t rem_used = 0;
    for (size_t i = 0; i < AidlRadioV3Client::kMaxPending; ++i) {
        if (cli.pending_[i].used) rem_used++;
    }
    CHECK_HF(rem_used == 4u, "T8a: pass 1 retained remaining 4 expired entries in pending_[] (got=%zu)", rem_used);

    AidlRadioV3Client::ExpiredRequest batch2[8]{};
    size_t n2 = cli.SweepTimeouts(future, batch2, 8);
    CHECK_HF(n2 == 4u, "T8a: pass 2 delivered exact remaining 4 entries (got=%zu)", n2);

    AidlRadioV3Client::ExpiredRequest batch3[8]{};
    size_t n3 = cli.SweepTimeouts(future, batch3, 8);
    CHECK_HF(n3 == 0u, "T8a: pass 3 returned 0 (zero residual entries, got=%zu)", n3);

    /* Verify exact dual-generation + state preservation across all 12 delivered entries,
     * and deliver all 12 through handle_bridge_expired_request() to prove 1 terminal reply each! */
    int seen_exp[12]{};
    auto verify_and_deliver = [&](const AidlRadioV3Client::ExpiredRequest *arr, size_t cnt, const char *p_tag) {
        for (size_t i = 0; i < cnt; ++i) {
            const auto &er = arr[i];
            int idx = static_cast<int>(er.req_hdr.seq_id) - 9800;
            CHECK_HF(idx >= 0 && idx < 12, "%s: valid seq_id=%u", p_tag, er.req_hdr.seq_id);
            if (idx >= 0 && idx < 12) {
                seen_exp[idx]++;
                CHECK_HF(er.client_fd == recs12[idx].cfd &&
                         er.client_conn_gen == recs12[idx].cgen &&
                         er.slot == recs12[idx].slot &&
                         er.sms_slot_gen == recs12[idx].sgen &&
                         er.sms_orig_family == recs12[idx].fam &&
                         er.sms_submit_state == recs12[idx].sst,
                         "%s: entry #%d dual-gen & submit_state intact (cgen=%llu sgen=%llu st=%u)",
                         p_tag, idx + 1,
                         static_cast<unsigned long long>(er.client_conn_gen),
                         static_cast<unsigned long long>(er.sms_slot_gen),
                         static_cast<unsigned>(er.sms_submit_state));
            }
            handle_bridge_expired_request(cfg, *hub_u, cli, at, er, future);
        }
    };
    verify_and_deliver(batch1, n1, "T8a-p1");
    verify_and_deliver(batch2, n2, "T8a-p2");

    int exact_once_exp = 0;
    for (int k = 0; k < 12; ++k) {
        if (seen_exp[k] == 1) exact_once_exp++;
    }
    CHECK_HF(exact_once_exp == 12, "T8a: all 12 requests swept strictly once (got=%d/12)", exact_once_exp);

    /* Verify clients received strictly 1 terminal response for each of the 12 requests (0 lost, 0 dup) */
    int seen_reply[12]{};
    auto drain_peer_replies = [&](WirePeerHF &wp) {
        struct dijun_sc_hdr40 rh {};
        uint8_t rbuf[sizeof(struct dijun_ril_sms_resp_msg)]{};
        while (wp.RecvNext(&rh, rbuf, sizeof(rbuf))) {
            int idx = static_cast<int>(rh.seq_id) - 9800;
            if (idx >= 0 && idx < 12) {
                seen_reply[idx]++;
                struct dijun_ril_resp_base eb {};
                memcpy(&eb, rbuf, sizeof(eb));
                CHECK_HF(eb.hril_error == kHrilErrRadioNotAvailable,
                         "T8a: reply #%d terminal error=RADIO_NOT_AVAILABLE (got=%d)", idx + 1, eb.hril_error);
            }
        }
    };
    drain_peer_replies(*wp1_u);
    drain_peer_replies(*wp2_u);
    int exact_once_rep = 0;
    for (int k = 0; k < 12; ++k) {
        if (seen_reply[k] == 1) exact_once_rep++;
    }
    CHECK_HF(exact_once_rep == 12,
             "T8a: all 12 requests (incl. #9/#10/#12 SMS) received strictly 1 terminal reply (got=%d/12)",
             exact_once_rep);

    /* T8b: Main-loop capacity (kMaxPending = 64) delivers 12 mixed degrading + 2 non-degrading in ONE pass */
    wp1_u->Clear();
    wp2_u->Clear();
    for (int k = 0; k < 12; ++k) {
        const bool is_sms = (k % 3 == 0);
        const uint32_t seq = 9900u + static_cast<uint32_t>(k);
        const int cfd = (k % 2 == 0) ? wp1_u->sv[0] : wp2_u->sv[0];
        const uint64_t cgen = (k % 2 == 0) ? gen1 : gen2;
        const int32_t slot = k % 2;
        int32_t ser = inject_pending_req(
            cfd, cgen, slot,
            is_sms ? DIJUN_RIL_OP_SEND_GSM_SMS : DIJUN_RIL_OP_SET_RADIO_STATE,
            900 + k, seq, is_sms,
            is_sms ? ((slot == 1) ? slot1_gen : slot0_gen) : 0ULL,
            is_sms ? AidlRadioV3Client::SmsOrigFamily::kGsm : AidlRadioV3Client::SmsOrigFamily::kUnknown,
            is_sms ? AidlRadioV3Client::SmsSubmitState::kSubmitted : AidlRadioV3Client::SmsSubmitState::kUnsubmitted);
        CHECK_HF(ser > 0, "T8b: injected degrading req #%d", k + 1);
    }
    /* Plus 2 non-degrading query ops (handled internally by SweepTimeouts non_deg[]) */
    for (int q = 0; q < 2; ++q) {
        int32_t ser = inject_pending_req(
            wp1_u->sv[0], gen1, 0, DIJUN_RIL_OP_GET_SIGNAL_STRENGTH,
            950 + q, 9920u + static_cast<uint32_t>(q), false, 0ULL,
            AidlRadioV3Client::SmsOrigFamily::kUnknown, AidlRadioV3Client::SmsSubmitState::kUnsubmitted);
        CHECK_HF(ser > 0, "T8b: injected non-degrading query #%d", q + 1);
    }

    int64_t future2 = monotonic_ms() + 180000LL;
    AidlRadioV3Client::ExpiredRequest exp64[AidlRadioV3Client::kMaxPending]{};
    size_t n_single = cli.SweepTimeouts(future2, exp64, AidlRadioV3Client::kMaxPending);
    CHECK_HF(n_single == 12u, "T8b: single pass with kMaxPending=64 delivered all 12 degrading entries (got=%zu)", n_single);
    for (size_t i = 0; i < n_single; ++i) {
        handle_bridge_expired_request(cfg, *hub_u, cli, at, exp64[i], future2);
    }
    AidlRadioV3Client::ExpiredRequest exp_rem[8]{};
    CHECK_HF(cli.SweepTimeouts(future2, exp_rem, 8) == 0u,
             "T8b: zero residual expired entries after single kMaxPending pass");

    int seen_b[14]{};
    auto drain_b = [&](WirePeerHF &wp) {
        struct dijun_sc_hdr40 rh {};
        uint8_t rbuf[sizeof(struct dijun_ril_sms_resp_msg)]{};
        while (wp.RecvNext(&rh, rbuf, sizeof(rbuf))) {
            if (rh.seq_id >= 9900u && rh.seq_id < 9912u) {
                seen_b[rh.seq_id - 9900u]++;
            } else if (rh.seq_id == 9920u || rh.seq_id == 9921u) {
                seen_b[12 + (rh.seq_id - 9920u)]++;
            }
        }
    };
    drain_b(*wp1_u);
    drain_b(*wp2_u);
    int b_ok = 0;
    for (int i = 0; i < 14; ++i) {
        if (seen_b[i] == 1) b_ok++;
    }
    CHECK_HF(b_ok == 14, "T8b: all 14 mixed requests (12 degrading + 2 non-degrading) got strictly 1 reply in 1 pass (got=%d/14)", b_ok);

    wp1_u->Close(*hub_u);
    wp2_u->Close(*hub_u);
}

int main(void)
{
    int fds0 = count_open_fds_hf();
    test_p1_14_queue_cleanup();
    test_p1_15_orig_family_and_snapshot_dequeue();
    test_p1_16_vendor_unlocked_io_and_cancel();
    test_p1_14_r2_conn_gen_nonready_swap_release_timeout();
    test_p1_15_outer_bridge_three_entries_no_cdma_or_dup_cmgs();
    test_b1_p1_15_inflight_submit_barrier_no_dup_cmgs();
    test_b2_p1_14_batch_timeout_sweep_no_drop();
    DijunRilVendorShutdown();
    int fds1 = count_open_fds_hf();
    int fd_delta = (fds0 >= 0 && fds1 >= 0) ? (fds1 - fds0) : 0;
    CHECK_HF(fd_delta == 0, "fd_delta == 0 (before=%d after=%d)", fds0, fds1);

    int p = g_pass.load();
    int f = g_fail.load();
    printf("TEST_HISTFIX_P1_14_15_16_RIL=%s pass=%d fail=%d fd_delta=%d\n",
           f == 0 ? "PASS" : "FAIL", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
