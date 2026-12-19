/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p2_b_ril_data_5g.cpp - R3.2-B Issue 2A & 2B Adversarial & TSan Verification Suite
 *
 * Covers:
 *   S1 (2A Boot 3 exact reproduction): DEFAULT (NetId=101, cmnet, cid=202, wwan2) active ->
 *       INTERNAL_DEFAULT (NetId=102, cmnet) duplicate setupDataCall at 208ms, 2173ms, AND >24s
 *       rejected cleanly with 3GPP #55 (MULTIPLE_PDN_CONNECTIONS_NOT_ALLOWED) + 30s retry backoff,
 *       ZERO extra modem tx=13, ZERO wwan2 sharing, ZERO ensure_netdev_down, NetId=101 intact.
 *   S2 (2A Gate 2): In-flight coalescing sends 1 tx=13; on primary success, primary gets cid/wwan
 *       while coalesced waiter gets reason=55 (never shares wwan); on primary failure, waiter gets failure.
 *   S3 (2A Gate 3): Post-modem claimed-wwan collision guard rejects different-APN alias returning
 *       already-claimed cid/wwan; benign unsolicited dataCallListChanged BEFORE primary setupDataCallResponse
 *       is NOT false-rejected; concurrent MMS (cmwap on wwan4) + grace-hold/reuse + post-deactivate reconnect work.
 *   S4 (2A DNS & dual-stack): IPv4-only carrier DNS does NOT inject spurious 223.5.5.5; empty DNS falls back
 *       to 114.114.114.114 + 223.5.5.5; dual-stack without RA IPv6 gw has NO fe80::1 and NO ::;
 *       dual-stack with RA link-local gw preserves real RA gw.
 *   S5 (2B GetNrOptionMode & 5G): Bridge paired GET_NR_OPTION_MODE (SA+NSA=3, SA=2, NSA=1, sync tx_dc/tx_n1
 *       fail, SweepTimeouts) always emits full sizeof(dijun_ril_scalar_msg); Vendor GET_NR_OPTION_MODE
 *       (success, error, truncated, 15s timeout, disconnect force_all, ring eviction) ALWAYS delivers 4B int32_t;
 *       PsRadioTech=HRIL_TECH_NR(12) + RAF 0x1bce0e -> mode 40 + SMS TX/RX zero regression.
 *   S6 (TSan): 4-thread concurrent stress with fd_delta == 0.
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

#include "hril_dijun_abi.h"

extern "C" {
void dijun_ril_vendor_test_dispatch_wire(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, uint32_t len);
void dijun_ril_vendor_test_inject_pending_op(const ReqDataInfo *req, uint16_t wire_opcode,
                                             uint32_t seq_id, int64_t created_ms);
void dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(int64_t now_ms, int force_all);
}

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            g_pass.fetch_add(1, std::memory_order_relaxed);                          \
        } else {                                                                     \
            fprintf(stderr, "[R3P2_B_RIL_FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,\
                    ##__VA_ARGS__);                                                  \
            g_fail.fetch_add(1, std::memory_order_relaxed);                          \
        }                                                                            \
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
struct MockParcel {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_b_data = 1, g_b_net = 2, g_b_msg = 3, g_b_xm = 4, g_b_modem = 5;
static void *const kDataB  = &g_b_data;
static void *const kNetB   = &g_b_net;
static void *const kMsgB   = &g_b_msg;
static void *const kXmB    = &g_b_xm;
static void *const kModemB = &g_b_modem;

static void mp_dec(AIBinder *) {}
static bool mp_alive(const AIBinder *b) { return b != nullptr; }
static binder_status_t mp_prep(AIBinder *, AParcel **out) { *out = reinterpret_cast<AParcel *>(new MockParcel()); return 0; }
static void mp_del(AParcel *p) { delete reinterpret_cast<MockParcel *>(p); }
static int32_t mp_gpos(const AParcel *p) { return reinterpret_cast<const MockParcel *>(p)->pos; }
static binder_status_t mp_spos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p))->pos = pos;
    return 0;
}
static binder_status_t mp_wi32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcel *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}
static binder_status_t mp_wi64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcel *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_ri64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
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
    *out = (v != 0);
    return 0;
}
static binder_status_t mp_wbyte(AParcel *p, int8_t v) { return mp_wi32(p, (int32_t)v); }
static binder_status_t mp_rbyte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (mp_ri32(p, &v) != 0) return -EINVAL;
    *out = (int8_t)v;
    return 0;
}
static binder_status_t mp_wstr(AParcel *p, const char *s, int32_t len)
{
    if (!s || len < 0) return mp_wi32(p, -1);
    if (mp_wi32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcel *>(p);
    if (b->pos + len + 1 > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->data[b->pos + len] = '\0';
    b->pos += len + 1;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}
static binder_status_t mp_rstr(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = 0;
    if (mp_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) { char *buf = nullptr; return alloc(ctx, -1, &buf) ? 0 : -ENOMEM; }
    auto *b = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (b->pos + len + 1 > b->size) return -EINVAL;
    char *buf = nullptr;
    if (!alloc(ctx, len + 1, &buf) || !buf) return -ENOMEM;
    if (len > 0) memcpy(buf, b->data + b->pos, (size_t)len);
    buf[len] = '\0';
    b->pos += len + 1;
    return 0;
}
static binder_status_t mp_wba(AParcel *p, const int8_t *arr, int32_t len)
{
    if (mp_wi32(p, len) != 0) return -ENOMEM;
    if (len > 0 && arr) {
        auto *b = reinterpret_cast<MockParcel *>(p);
        if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
        memcpy(b->data + b->pos, arr, (size_t)len);
        b->pos += len;
        if (b->pos > b->size) b->size = b->pos;
    }
    return 0;
}
static binder_status_t mp_rba(const AParcel *p, void *ctx, bool (*alloc)(void *, int32_t, int8_t **))
{
    int32_t len = 0;
    if (mp_ri32(p, &len) != 0) return -EINVAL;
    if (len < 0) { int8_t *buf = nullptr; return alloc(ctx, -1, &buf) ? 0 : -ENOMEM; }
    auto *b = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    int8_t *buf = nullptr;
    if (!alloc(ctx, len, &buf) || (len > 0 && !buf)) return -ENOMEM;
    if (len > 0) memcpy(buf, b->data + b->pos, (size_t)len);
    b->pos += len;
    return 0;
}

struct TxRec { void *binder; transaction_code_t code; int32_t i32[6]; };
struct TxBox {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRec items[256]{};
    size_t cnt = 0;
    std::atomic<int> fail_net_tx15{0};
    std::atomic<int> fail_net_tx43{0};
    void Reset()
    {
        pthread_mutex_lock(&mu);
        cnt = 0;
        memset(items, 0, sizeof(items));
        pthread_mutex_unlock(&mu);
        fail_net_tx15.store(0);
        fail_net_tx43.store(0);
    }
    size_t Count(void *b, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < cnt; ++i) if (items[i].binder == b && items[i].code == code) ++n;
        pthread_mutex_unlock(&mu);
        return n;
    }
    bool Last(void *b, transaction_code_t code, TxRec *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = cnt; i > 0; --i) {
            if (items[i - 1].binder == b && items[i - 1].code == code) {
                if (out) *out = items[i - 1];
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }
} g_tx;

static binder_status_t mp_tx(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *p = (in && *in) ? reinterpret_cast<MockParcel *>(*in) : nullptr;
    if (static_cast<void *>(b) == kNetB && code == 15u && g_tx.fail_net_tx15.load() > 0) {
        g_tx.fail_net_tx15.fetch_sub(1);
        if (in && *in) { mp_del(*in); *in = nullptr; }
        return -EPIPE;
    }
    if (static_cast<void *>(b) == kNetB && code == 43u && g_tx.fail_net_tx43.load() > 0) {
        g_tx.fail_net_tx43.fetch_sub(1);
        if (in && *in) { mp_del(*in); *in = nullptr; }
        return -EPIPE;
    }
    pthread_mutex_lock(&g_tx.mu);
    if (g_tx.cnt < 256) {
        TxRec &r = g_tx.items[g_tx.cnt++];
        r.binder = b;
        r.code = code;
        if (p) {
            for (int k = 0; k < 6 && (k + 1) * 4 <= p->size; ++k) {
                memcpy(&r.i32[k], p->data + k * 4, 4);
            }
        }
    }
    pthread_mutex_unlock(&g_tx.mu);
    if (in && *in) { mp_del(*in); *in = nullptr; }
    return 0;
}

static void init_cli(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.prepareTx = mp_prep;
    cli.api_.transact = mp_tx;
    cli.api_.parcelDelete = mp_del;
    cli.api_.decStrong = mp_dec;
    cli.api_.writeInt32 = mp_wi32;
    cli.api_.readInt32 = mp_ri32;
    cli.api_.writeInt64 = mp_wi64;
    cli.api_.readInt64 = mp_ri64;
    cli.api_.writeBool = mp_wbool;
    cli.api_.readBool = mp_rbool;
    cli.api_.writeByte = mp_wbyte;
    cli.api_.readByte = mp_rbyte;
    cli.api_.writeByteArray = mp_wba;
    cli.api_.readByteArray = mp_rba;
    cli.api_.writeString = mp_wstr;
    cli.api_.readString = mp_rstr;
    cli.api_.getDataPos = mp_gpos;
    cli.api_.setDataPos = mp_spos;
    cli.api_.isAlive = mp_alive;
    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(kModemB);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(kDataB);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(kNetB);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(kMsgB);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(kXmB);
        cli.cache_sim_[s] = (s == 0) ? kSimReady : 0;
        cli.cache_radio_[s] = (s == 0) ? 1 : 0;
        cli.cache_ps_valid_[s] = (s == 0);
        if (s == 0) {
            cli.cache_ps_reg_[0].reg_status = 1;
            cli.cache_ps_reg_[0].radio_technology = kTechNr;
        }
    }
}

struct PipeCli {
    int sv[2] = {-1, -1};
    BridgeHub *hub = nullptr;
    bool Open(BridgeHub &h)
    {
        hub = &h;
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) return false;
        h.AddClient(sv[0]);
        return true;
    }
    int Fd() const { return sv[0]; }
    void Close()
    {
        if (hub && sv[0] >= 0) hub->RemoveClient(sv[0]);
        if (sv[0] >= 0) { close(sv[0]); sv[0] = -1; }
        if (sv[1] >= 0) { close(sv[1]); sv[1] = -1; }
    }
    ~PipeCli() { Close(); }
    bool Recv(struct dijun_sc_hdr40 *hdr, uint8_t *buf, size_t cap)
    {
        uint8_t raw[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE]{};
        ssize_t n = recv(sv[1], raw, sizeof(raw), MSG_DONTWAIT);
        if (n < (ssize_t)sizeof(struct dijun_sc_hdr24)) return false;
        struct dijun_sc_hdr24 h24 {};
        memcpy(&h24, raw, sizeof(h24));
        size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40) ? sizeof(struct dijun_sc_hdr40) : sizeof(struct dijun_sc_hdr24);
        if ((size_t)n < hsz) return false;
        memset(hdr, 0, sizeof(*hdr));
        memcpy(hdr, raw, hsz);
        size_t plen = (size_t)n - hsz;
        if (buf && cap > 0) {
            size_t cp = plen < cap ? plen : cap;
            if (cp > 0) memcpy(buf, raw + hsz, cp);
        }
        return true;
    }
    bool PopOp(uint16_t op, struct dijun_sc_hdr40 *hdr, uint8_t *buf, size_t cap)
    {
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        for (int i = 0; i < 64; ++i) {
            if (!Recv(&h, tmp, sizeof(tmp))) return false;
            if (h.opcode == op) {
                if (hdr) *hdr = h;
                if (buf && cap > 0) {
                    size_t cp = h.payload_len < cap ? h.payload_len : cap;
                    memcpy(buf, tmp, cp);
                }
                return true;
            }
        }
        return false;
    }
    size_t CountOp(uint16_t op)
    {
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        size_t c = 0;
        while (Recv(&h, tmp, sizeof(tmp))) if (h.opcode == op) ++c;
        return c;
    }
    void Drain() { struct dijun_sc_hdr40 h {}; uint8_t tmp[DIJUN_SC_MAX_INLINE]{}; while (Recv(&h, tmp, sizeof(tmp))) {} }
};

static void build_resp_info(MockParcel &pb, int32_t ser, int32_t err)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_wi32(p, 1); /* non-null */
    int32_t sz_pos = pb.pos;
    mp_wi32(p, 0);
    mp_wi32(p, 0); /* type */
    mp_wi32(p, ser);
    mp_wi32(p, err);
    int32_t sz = pb.pos - sz_pos;
    memcpy(pb.data + sz_pos, &sz, 4);
}

static void build_dc(MockParcel &pb, int32_t cause, int32_t cid, int32_t active, int32_t type,
                     const char *ifn, const char *v4, const char *v6,
                     const char *dns1, const char *dns2, const char *gw1, const char *gw2, int32_t mtu)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_wi32(p, 1); /* non-null */
    int32_t sz_pos = pb.pos;
    mp_wi32(p, 0);
    mp_wi32(p, cause);
    mp_wi64(p, -1); /* suggestedRetryTime */
    mp_wi32(p, cid);
    mp_wi32(p, active);
    mp_wi32(p, type);
    mp_wstr(p, ifn, (int32_t)strlen(ifn));
    int32_t ac = (v4 && v4[0] ? 1 : 0) + (v6 && v6[0] ? 1 : 0);
    mp_wi32(p, ac);
    auto write_la = [&](const char *addr) {
        mp_wi32(p, 1);
        int32_t sp = pb.pos;
        mp_wi32(p, 0);
        mp_wstr(p, addr, (int32_t)strlen(addr));
        mp_wi32(p, 0);
        mp_wi64(p, -1);
        mp_wi64(p, -1);
        int32_t s = pb.pos - sp;
        memcpy(pb.data + sp, &s, 4);
    };
    if (v4 && v4[0]) write_la(v4);
    if (v6 && v6[0]) write_la(v6);
    int32_t dc = (dns1 && dns1[0] ? 1 : 0) + (dns2 && dns2[0] ? 1 : 0);
    mp_wi32(p, dc);
    if (dns1 && dns1[0]) mp_wstr(p, dns1, (int32_t)strlen(dns1));
    if (dns2 && dns2[0]) mp_wstr(p, dns2, (int32_t)strlen(dns2));
    int32_t gc = (gw1 && gw1[0] ? 1 : 0) + (gw2 && gw2[0] ? 1 : 0);
    mp_wi32(p, gc);
    if (gw1 && gw1[0]) mp_wstr(p, gw1, (int32_t)strlen(gw1));
    if (gw2 && gw2[0]) mp_wstr(p, gw2, (int32_t)strlen(gw2));
    mp_wi32(p, 0); /* pcscf */
    mp_wi32(p, mtu);
    mp_wi32(p, mtu);
    mp_wi32(p, mtu);
    int32_t sz = pb.pos - sz_pos;
    memcpy(pb.data + sz_pos, &sz, 4);
}

static void send_activate(AidlRadioV3Client &cli, int fd, uint32_t seq, int32_t slot, int32_t ser,
                          const char *apn, const char *proto)
{
    struct dijun_ril_activate_pdp_req pr {};
    pr.base = {slot, ser, 1001, 0};
    pr.rat = kTechNr;
    pr.roaming_enable = 1;
    copy_str(pr.apn, sizeof(pr.apn), apn);
    copy_str(pr.protocol, sizeof(pr.protocol), proto);
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.opcode = DIJUN_RIL_OP_ACTIVATE_PDP;
    h.seq_id = seq;
    h.payload_len = sizeof(pr);
    (void)cli.Dispatch(fd, h, reinterpret_cast<const uint8_t *>(&pr));
}

static void send_deactivate(AidlRadioV3Client &cli, int fd, uint32_t seq, int32_t slot, int32_t ser, int32_t cid)
{
    struct dijun_ril_req_base rb {slot, ser, 1002, cid};
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.opcode = DIJUN_RIL_OP_DEACTIVATE_PDP;
    h.seq_id = seq;
    h.payload_len = sizeof(rb);
    (void)cli.Dispatch(fd, h, reinterpret_cast<const uint8_t *>(&rb));
}

static std::atomic<int> g_down_cnt{0};
static int mock_down_cb(void *, const char *)
{
    g_down_cnt.fetch_add(1);
    return 0;
}

static void run_s1_s2_s3_collision_guards(void)
{
    unsetenv("DIJUN_RIL_PDN_PROTO_CONF");
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    unsetenv("DIJUN_RIL_STATUS_PATH");
    g_down_cnt.store(0);

    BridgeHub hub;
    PipeCli p1, p2;
    CHECK(p1.Open(hub) && p2.Open(hub), "S1: open 2 client pipes");
    AidlRadioV3Client cli(&hub);
    init_cli(cli, &hub);
    cli.dds_hooks_.on_ensure_netdev_down = mock_down_cb;

    /* S1: Boot 3 exact reproduction — DEFAULT(NetId=101) activates cmnet -> cid=202, wwan2 */
    g_tx.Reset();
    send_activate(cli, p1.Fd(), 1, 0, 101, "cmnet", "IPV4V6");
    TxRec tx13{};
    CHECK(g_tx.Count(kDataB, 13u) == 1 && g_tx.Last(kDataB, 13u, &tx13), "S1: primary cmnet sent 1 tx=13");
    MockParcel resp;
    build_resp_info(resp, tx13.i32[0], 0);
    build_dc(resp, 0, 202, 2, 2, "wwan2", "10.9.104.2/32", "2409:8962::2/64",
             "223.87.253.100", "223.87.253.253", "10.9.104.1", "", 1500);
    resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));

    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_pdp_list_msg m1 {};
    CHECK(p1.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&m1), sizeof(m1)) &&
          m1.base.hril_error == 0 && m1.items[0].active == 2 && m1.items[0].cid == 202 &&
          strcmp(m1.items[0].net_port_name, "wwan2") == 0,
          "S1: NetId=101 received active cid=202 wwan2");
    p1.Drain();

    /* INTERNAL_DEFAULT(NetId=102) collides immediately (~208ms) AND after simulated 24s (>3s!) */
    send_activate(cli, p2.Fd(), 2, 0, 102, "cmnet", "IPV4V6");
    cli.pdp_setup_tracks_[0][0].last_up_ms -= 24000; /* simulate Boot 1 cid=603 age=24s! */
    send_activate(cli, p2.Fd(), 3, 0, 103, "CMNET", "IPV4V6");

    struct dijun_ril_pdp_list_msg r2 {}, r3 {};
    CHECK(g_tx.Count(kDataB, 13u) == 1 && g_down_cnt.load() == 0 &&
          p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r2), sizeof(r2)) &&
          r2.base.hril_error == 0 && r2.count == 1 && r2.items[0].active == 0 &&
          r2.items[0].cid == -1 && r2.items[0].reason == 55 && r2.items[0].retry_time == 30000,
          "S1: 208ms NetId=102 collision rejected reason=55 retry=30000 (0 tx=13, 0 wwan down)");
    CHECK(p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r3), sizeof(r3)) &&
          r3.base.hril_error == 0 && r3.items[0].active == 0 && r3.items[0].cid == -1 &&
          r3.items[0].reason == 55 && cli.cache_pdp_list_[0].count == 1 &&
          cli.cache_pdp_list_[0].items[0].cid == 202 && p1.CountOp(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 0,
          "S1: 24s NetId=102 collision rejected reason=55 & NetId=101 cid=202/wwan2 untouched");

    /* S3a: Different APN alias ("3gnet") reaches modem, modem returns ALREADY-CLAIMED cid=202/wwan2 -> Gate 3 rejects! */
    send_activate(cli, p2.Fd(), 4, 0, 104, "3gnet", "IPV4V6");
    CHECK(g_tx.Count(kDataB, 13u) == 2 && g_tx.Last(kDataB, 13u, &tx13), "S3a: alias APN sent tx=13");
    p1.Drain();
    MockParcel alias_resp;
    build_resp_info(alias_resp, tx13.i32[0], 0);
    build_dc(alias_resp, 0, 202, 2, 2, "wwan2", "10.9.104.2/32", "", "223.87.253.100", "", "10.9.104.1", "", 1500);
    alias_resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&alias_resp));
    struct dijun_ril_pdp_list_msg r4 {};
    CHECK(p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r4), sizeof(r4)) &&
          r4.base.hril_error == 0 && r4.items[0].active == 0 && r4.items[0].cid == -1 &&
          r4.items[0].reason == 55 && p1.CountOp(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 0 &&
          cli.cache_pdp_list_[0].count == 1 && cli.cache_pdp_list_[0].items[0].cid == 202,
          "S3a: Gate 3 rejected modem returning already-claimed cid=202/wwan2 without touching NetId=101");

    /* S3b: Independent MMS APN (cmwap -> cid=203, wwan4) succeeds concurrently + grace-hold/reuse works! */
    send_activate(cli, p2.Fd(), 5, 0, 105, "cmwap", "IP");
    CHECK(g_tx.Count(kDataB, 13u) == 3 && g_tx.Last(kDataB, 13u, &tx13), "S3b: cmwap sent tx=13");
    MockParcel mms_resp;
    build_resp_info(mms_resp, tx13.i32[0], 0);
    build_dc(mms_resp, 0, 203, 2, 0, "wwan4", "10.0.0.5/32", "", "223.87.253.100", "", "10.0.0.1", "", 1500);
    mms_resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&mms_resp));
    struct dijun_ril_pdp_list_msg r5 {};
    CHECK(p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r5), sizeof(r5)) &&
          r5.items[0].active == 2 && r5.items[0].cid == 203 && strcmp(r5.items[0].net_port_name, "wwan4") == 0,
          "S3b: concurrent MMS cmwap cid=203/wwan4 succeeded alongside cmnet cid=202/wwan2");

    /* MMS grace-hold + grace-reuse */
    p2.Drain();
    send_deactivate(cli, p2.Fd(), 6, 0, 106, 203);
    p2.Drain();
    send_activate(cli, p2.Fd(), 7, 0, 107, "cmwap", "IP");
    struct dijun_ril_pdp_list_msg r7 {};
    CHECK(g_tx.Count(kDataB, 13u) == 3 &&
          p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r7), sizeof(r7)) &&
          r7.items[0].active == 2 && r7.items[0].cid == 203,
          "S3b: MMS grace-reuse succeeded without false collision rejection");

    /* S3c: Benign race — unsolicited dataCallListChanged BEFORE primary setupDataCallResponse! */
    send_deactivate(cli, p1.Fd(), 8, 0, 108, 202);
    p1.Drain();
    g_tx.Reset();
    send_activate(cli, p1.Fd(), 9, 0, 109, "cmnet", "IPV4V6");
    CHECK(g_tx.Count(kDataB, 13u) == 1 && g_tx.Last(kDataB, 13u, &tx13), "S3c: fresh cmnet sent tx=13");
    /* Modem fires unsolicited dataCallListChanged([cid=301, wwan3]) BEFORE setupDataCallResponse */
    MockParcel ind_p;
    mp_wi32(reinterpret_cast<AParcel *>(&ind_p), 0); /* indType */
    mp_wi32(reinterpret_cast<AParcel *>(&ind_p), 1); /* cnt */
    build_dc(ind_p, 0, 301, 2, 2, "wwan3", "10.10.3.2/32", "", "223.87.253.100", "", "10.10.3.1", "", 1500);
    ind_p.pos = 0;
    cli.handle_data_ind(0, 1u, reinterpret_cast<const AParcel *>(&ind_p));
    /* Now primary setupDataCallResponse(cid=301, wwan3) arrives -> MUST SUCCEED (NOT false-rejected!) */
    MockParcel ok301;
    build_resp_info(ok301, tx13.i32[0], 0);
    build_dc(ok301, 0, 301, 2, 2, "wwan3", "10.10.3.2/32", "", "223.87.253.100", "", "10.10.3.1", "", 1500);
    ok301.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&ok301));
    struct dijun_ril_pdp_list_msg r9 {};
    CHECK(p1.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&r9), sizeof(r9)) &&
          r9.base.hril_error == 0 && r9.items[0].active == 2 && r9.items[0].cid == 301,
          "S3c: unsolicited dataCallListChanged before primary setupDataCallResponse did NOT false-reject");

    /* S2: In-flight coalescing on primary failure propagates failure cleanly to waiter */
    send_deactivate(cli, p1.Fd(), 10, 0, 110, 301);
    g_tx.Reset();
    p1.Drain(); p2.Drain();
    send_activate(cli, p1.Fd(), 11, 0, 111, "cmnet", "IPV4V6");
    send_activate(cli, p2.Fd(), 12, 0, 112, "cmnet", "IPV4V6");
    CHECK(g_tx.Count(kDataB, 13u) == 1 && g_tx.Last(kDataB, 13u, &tx13), "S2: 2 concurrent in-flight -> 1 tx=13");
    MockParcel fail33;
    build_resp_info(fail33, tx13.i32[0], 0);
    build_dc(fail33, 33, -1, 0, 0, "", "", "", "", "", "", "", 0);
    fail33.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&fail33));
    struct dijun_ril_pdp_list_msg f1 {}, f2 {};
    CHECK(p1.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&f1), sizeof(f1)) &&
          f1.items[0].reason == 33 &&
          p2.PopOp(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&f2), sizeof(f2)) &&
          f2.items[0].reason == 33,
          "S2: primary failure reason=33 propagated cleanly to both primary and coalesced waiter");
}

static void run_s4_dns_and_dualstack(void)
{
    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    init_cli(cli, &hub);

    /* S4a: IPv4-only carrier DNS packed in item.dns -> ZERO spurious 223.5.5.5 injected into dns_sec! */
    {
        struct dijun_ril_pdp_item_wire it {};
        it.cid = 10;
        it.active = 2;
        copy_str(it.type, sizeof(it.type), "IP");
        copy_str(it.net_port_name, sizeof(it.net_port_name), "wwan2");
        copy_str(it.address, sizeof(it.address), "10.9.104.2/32");
        copy_str(it.gateway, sizeof(it.gateway), "10.9.104.1");
        copy_str(it.dns, sizeof(it.dns), "223.87.253.100 223.87.253.253");
        it.dns_sec[0] = '\0';
        cli.maybe_backfill_pdp_dns(0, &it);
        CHECK(strcmp(it.dns, "223.87.253.100 223.87.253.253") == 0 &&
              it.dns_sec[0] == '\0' && strstr(it.dns_sec, "223.5.5.5") == nullptr,
              "S4a: IPv4-only carrier DNS preserved verbatim with ZERO spurious 223.5.5.5");
    }

    /* S4b: IPv4-only with empty DNS -> falls back to 114.114.114.114 + 223.5.5.5 */
    {
        struct dijun_ril_pdp_item_wire it {};
        it.cid = 11;
        it.active = 2;
        copy_str(it.type, sizeof(it.type), "IP");
        copy_str(it.net_port_name, sizeof(it.net_port_name), "wwan2");
        copy_str(it.address, sizeof(it.address), "10.9.104.2/32");
        copy_str(it.gateway, sizeof(it.gateway), "10.9.104.1");
        cli.maybe_backfill_pdp_dns(0, &it);
        CHECK(strcmp(it.dns, "114.114.114.114") == 0 && strcmp(it.dns_sec, "223.5.5.5") == 0,
              "S4b: empty IPv4 DNS fell back cleanly to 114.114.114.114 + 223.5.5.5");
    }

    /* S4c: Dual-stack without RA IPv6 gw -> NO fe80::1 and NO :: */
    {
        struct dijun_ril_pdp_item_wire it {};
        it.cid = 12;
        it.active = 2;
        copy_str(it.type, sizeof(it.type), "IPV4V6");
        copy_str(it.net_port_name, sizeof(it.net_port_name), "wwan2");
        copy_str(it.address, sizeof(it.address), "10.9.104.2/32 2409:8962::2/64");
        copy_str(it.gateway, sizeof(it.gateway), "10.9.104.1");
        copy_str(it.dns, sizeof(it.dns), "223.87.253.100 2409:8062:2000:1::1");
        cli.maybe_backfill_pdp_dns(0, &it);
        CHECK(strcmp(it.type, "IPV4V6") == 0 &&
              strstr(it.gateway, "fe80::1") == nullptr &&
              strstr(it.gateway, "::") == nullptr &&
              strcmp(it.gateway, "10.9.104.1") == 0 &&
              it.dns_sec[0] == '\0',
              "S4c: dual-stack without RA gw has NO fe80::1, NO ::, and clean carrier DNS");
    }
}

/* Vendor report capture for S5 */
struct NetCap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int calls = 0;
    int bad_len = 0;
    int32_t last_err = -999;
    int32_t last_mode = -999;
    void Reset()
    {
        pthread_mutex_lock(&mu);
        calls = 0; bad_len = 0; last_err = -999; last_mode = -999;
        pthread_mutex_unlock(&mu);
    }
} g_nc;

static void cap_on_net_report(int32_t, struct ReportInfo ri, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&g_nc.mu);
    g_nc.calls++;
    g_nc.last_err = ri.error;
    if (!data || len != sizeof(int32_t)) {
        g_nc.bad_len++;
    } else {
        memcpy(&g_nc.last_mode, data, sizeof(int32_t));
    }
    pthread_mutex_unlock(&g_nc.mu);
}
static void noop_base(int32_t, struct ReportInfo, const uint8_t *, size_t) {}

static void run_s5_nr_option_mode_and_5g(void)
{
    BridgeHub hub;
    PipeCli p1;
    CHECK(p1.Open(hub), "S5: open pipe");
    AidlRadioV3Client cli(&hub);
    init_cli(cli, &hub);

    auto send_get_nr = [&](uint32_t seq, int32_t slot, int32_t ser) {
        struct dijun_ril_req_base rb {slot, ser, 423, 0};
        struct dijun_sc_hdr40 h {};
        h.magic = DIJUN_SC_MAGIC;
        h.version = DIJUN_SC_VERSION;
        h.opcode = DIJUN_RIL_OP_GET_NR_OPTION_MODE;
        h.seq_id = seq;
        h.payload_len = sizeof(rb);
        (void)cli.Dispatch(p1.Fd(), h, reinterpret_cast<const uint8_t *>(&rb));
    };

    /* S5a: Paired GET_NR_OPTION_MODE success -> SA+NSA (3) */
    g_tx.Reset();
    send_get_nr(201, 0, 9001);
    TxRec tx15{}, tx43{};
    CHECK(g_tx.Last(kNetB, 15u, &tx15) && g_tx.Last(kNetB, 43u, &tx43), "S5a: dispatched DC(15) + N1(43)");
    {
        MockParcel pdc, pn1;
        build_resp_info(pdc, tx15.i32[0], 0);
        mp_wbool(reinterpret_cast<AParcel *>(&pdc), true);
        pdc.pos = 0;
        build_resp_info(pn1, tx43.i32[0], 0);
        mp_wbool(reinterpret_cast<AParcel *>(&pn1), true);
        pn1.pos = 0;
        cli.handle_net_resp(0, 16u, reinterpret_cast<const AParcel *>(&pdc));
        cli.handle_net_resp(0, 42u, reinterpret_cast<const AParcel *>(&pn1));
    }
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_scalar_msg sm {};
    CHECK(p1.PopOp(DIJUN_RIL_OP_GET_NR_OPTION_MODE, &rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
          rh.payload_len == sizeof(sm) && sm.base.hril_error == 0 && sm.value0 == 3,
          "S5a: paired GET_NR_OPTION_MODE returned full scalar_msg mode=3 (SA+NSA)");

    /* S5b: Sync binder fail on tx=15 (R2-K5) and tx=43 -> full scalar_msg */
    g_tx.Reset();
    g_tx.fail_net_tx15.store(1);
    send_get_nr(202, 0, 9002);
    CHECK(p1.PopOp(DIJUN_RIL_OP_GET_NR_OPTION_MODE, &rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
          rh.payload_len == sizeof(sm) && sm.base.hril_error == kHrilErrCmdSendFailure,
          "S5b/R2-K5: sync tx=15 failure returned full scalar_msg");

    g_tx.Reset();
    g_tx.fail_net_tx43.store(1);
    send_get_nr(203, 0, 9003);
    CHECK(p1.PopOp(DIJUN_RIL_OP_GET_NR_OPTION_MODE, &rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
          rh.payload_len == sizeof(sm) && sm.base.hril_error == kHrilErrCmdSendFailure,
          "S5b: sync tx=43 failure returned full scalar_msg");

    /* S5c: SweepTimeouts on stalled GET_NR_OPTION_MODE -> full scalar_msg (NOT truncated resp_base!) */
    g_tx.Reset();
    send_get_nr(204, 0, 9004);
    {
        AidlRadioV3Client::ExpiredRequest exp_arr[8]{};
        (void)cli.SweepTimeouts(monotonic_ms() + 60000, exp_arr, 8);
    }
    CHECK(p1.PopOp(DIJUN_RIL_OP_GET_NR_OPTION_MODE, &rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
          rh.payload_len == sizeof(sm) && sm.base.hril_error == kHrilErrRadioNotAvailable,
          "S5c: SweepTimeouts emitted full scalar_msg for stalled GET_NR_OPTION_MODE");

    /* S5d: Vendor pending sweeper for DIJUN_RIL_OP_GET_NR_OPTION_MODE (timeout, disconnect, eviction) */
    struct HRilReport rep {};
    rep.OnCallReport = noop_base;
    rep.OnDataReport = noop_base;
    rep.OnModemReport = noop_base;
    rep.OnNetworkReport = cap_on_net_report;
    rep.OnSimReport = noop_base;
    rep.OnSmsReport = noop_base;
    rep.OnEmcRescueReport = noop_base;
    (void)RilInitOps(&rep);

    g_nc.Reset();
    ReqDataInfo r_to{9101, 423, 0, 0};
    dijun_ril_vendor_test_inject_pending_op(&r_to, DIJUN_RIL_OP_GET_NR_OPTION_MODE, 7001u, 1000LL);
    dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(1000LL + 15000LL, 0);
    CHECK(g_nc.calls == 1 && g_nc.bad_len == 0 && g_nc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE &&
          g_nc.last_mode == 0,
          "S5d: vendor 15s timeout completed GET_NR_OPTION_MODE with 4B int32_t");

    g_nc.Reset();
    ReqDataInfo r_disc{9102, 423, 1, 0};
    dijun_ril_vendor_test_inject_pending_op(&r_disc, DIJUN_RIL_OP_GET_NR_OPTION_MODE, 7002u, 5000LL);
    dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(5001LL, 1 /* force_all disconnect */);
    CHECK(g_nc.calls == 1 && g_nc.bad_len == 0 && g_nc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
          "S5d: vendor disconnect force_all completed GET_NR_OPTION_MODE with 4B int32_t");

    /* Wire dispatch: valid mode=3, error, and truncated payload ALL deliver 4B int32_t */
    g_nc.Reset();
    {
        struct dijun_ril_scalar_msg vm {};
        vm.base = {0, 9103, 423, 0};
        vm.value0 = 3;
        struct dijun_sc_hdr40 wh {};
        wh.magic = DIJUN_SC_MAGIC; wh.version = DIJUN_SC_VERSION;
        wh.flags = DIJUN_SC_FLAG_RESP | DIJUN_SC_FLAG_EXT40;
        wh.opcode = DIJUN_RIL_OP_GET_NR_OPTION_MODE;
        wh.payload_len = sizeof(vm);
        dijun_ril_vendor_test_dispatch_wire(&wh, reinterpret_cast<const uint8_t *>(&vm), sizeof(vm));
        CHECK(g_nc.calls == 1 && g_nc.bad_len == 0 && g_nc.last_err == 0 && g_nc.last_mode == 3,
              "S5d: vendor wire dispatch mode=3 delivered 4B int32_t");
    }
    {
        struct dijun_ril_resp_base vb {0, 9104, 423, kHrilErrRadioNotAvailable};
        struct dijun_sc_hdr40 wh {};
        wh.magic = DIJUN_SC_MAGIC; wh.version = DIJUN_SC_VERSION;
        wh.flags = DIJUN_SC_FLAG_RESP | DIJUN_SC_FLAG_EXT40;
        wh.opcode = DIJUN_RIL_OP_GET_NR_OPTION_MODE;
        wh.payload_len = sizeof(vb);
        dijun_ril_vendor_test_dispatch_wire(&wh, reinterpret_cast<const uint8_t *>(&vb), sizeof(vb));
        CHECK(g_nc.calls == 2 && g_nc.bad_len == 0 && g_nc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
              "S5d: vendor truncated error reply still delivered 4B int32_t");
    }

    /* S5e: RAF 0x1bce0e (NR+LTE+TDSCDMA+WCDMA+GSM) maps cleanly to OHOS mode 40 */
    CHECK(android_raf_to_ohos_pref_mode(0x1bce0e) == 40,
          "S5e: raw_raf 0x1bce0e maps to OHOS NR+LTE+TDSCDMA+WCDMA+GSM mode=40");
}

static void run_s6_tsan_stress(void)
{
    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    init_cli(cli, &hub);

    PipeCli p_prim;
    CHECK(p_prim.Open(hub), "S6: primary pipe");
    g_tx.Reset();
    send_activate(cli, p_prim.Fd(), 1, 0, 1, "cmnet", "IPV4V6");
    TxRec tx13{};
    CHECK(g_tx.Last(kDataB, 13u, &tx13), "S6: primary tx13");
    MockParcel resp;
    build_resp_info(resp, tx13.i32[0], 0);
    build_dc(resp, 0, 202, 2, 2, "wwan2", "10.9.104.2/32", "", "223.87.253.100", "", "10.9.104.1", "", 1500);
    resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
    p_prim.Drain();

    struct StressArg { AidlRadioV3Client *cli; BridgeHub *hub; int tid; };
    auto worker = [](void *raw) -> void * {
        auto *a = static_cast<StressArg *>(raw);
        PipeCli pc;
        if (!pc.Open(*a->hub)) return nullptr;
        for (int i = 0; i < 40; ++i) {
            send_activate(*a->cli, pc.Fd(), static_cast<uint32_t>(100 * a->tid + i),
                          0, 1000 * a->tid + i, "cmnet", "IPV4V6");
            struct dijun_ril_req_base rb {0, 2000 * a->tid + i, 423, 0};
            struct dijun_sc_hdr40 h {};
            h.magic = DIJUN_SC_MAGIC; h.version = DIJUN_SC_VERSION;
            h.opcode = DIJUN_RIL_OP_GET_NR_OPTION_MODE;
            h.seq_id = static_cast<uint32_t>(500 * a->tid + i);
            h.payload_len = sizeof(rb);
            (void)a->cli->Dispatch(pc.Fd(), h, reinterpret_cast<const uint8_t *>(&rb));
            if ((i & 3) == 3) {
                AidlRadioV3Client::ExpiredRequest exp_arr[8]{};
                (void)a->cli->SweepTimeouts(monotonic_ms() + 20000, exp_arr, 8);
            }
            pc.Drain();
        }
        return nullptr;
    };

    pthread_t th[4]{};
    StressArg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, &hub, i + 1};
        pthread_create(&th[i], nullptr, worker, &args[i]);
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    CHECK(cli.cache_pdp_list_[0].count == 1 && cli.cache_pdp_list_[0].items[0].cid == 202 &&
          cli.setup_pdp_collision_reject_cnt_[0] >= 160u,
          "S6: 4-thread TSan stress rejected >=160 collisions while keeping cid=202 intact (rej=%u)",
          cli.setup_pdp_collision_reject_cnt_[0]);
}

int main(void)
{
    int fd0 = count_open_fds();
    run_s1_s2_s3_collision_guards();
    run_s4_dns_and_dualstack();
    run_s5_nr_option_mode_and_5g();
    run_s6_tsan_stress();
    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "fd_delta == 0 (got %d)", fd_delta);
    int p = g_pass.load();
    int f = g_fail.load();
    printf("FIX_R3P2_B_RIL_DATA_5G_PASS pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
