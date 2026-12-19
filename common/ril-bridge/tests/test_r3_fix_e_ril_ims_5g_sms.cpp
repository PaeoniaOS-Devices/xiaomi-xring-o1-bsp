/* SPDX-License-Identifier: Apache-2.0
 * R3 Fix E Comprehensive 5-Mode Host Adversarial Verification Suite
 * (`test_r3_fix_e_ril_ims_5g_sms.cpp`)
 *
 * Covers:
 *   Suite 1 (1b): HRilImsReq.ImsSetNewCallSwitch ([68] +0x220, reqId=3071 -> CommonResponse),
 *                 VendorImsGetSmsConfig non-NULL 4-byte int32_t on all paths,
 *                 VendorImsGetImpu no-SIM Fail-Closed (zero fabricated numbers).
 *   Suite 2 (1a): emit_phy_chnl_list_report empty unsolicited HNOTI 1407 suppression
 *                 (eliminates 70x ProcessChannelConfigInfo data error) while keeping
 *                 g_phy_chnl_cache + telephony.dijun.nr_ca hysteresis + solicited non-hang.
 *   Suite 3 (1a): No-SIM Fail-Closed, CMCC 46000 5G PDP, dataCallListChanged dedup,
 *                 setInitialAttachApn bitmap 0x0115 & mid-session skip guard,
 *                 stale wwan* teardown on SIM_ABSENT / radio off with dual-SIM peer guard.
 *   Suite 4 (1b): Deferred imsBearerStateConfirm ordering after setupDataCall(ims),
 *                 RFXSender_4 in-flight coalescing, superseded aid fail-confirm,
 *                 no premature fabricated ims_reg=true, failure & 12s/20s timeout recovery.
 *   Suite 5 (1c): AT+EIMSCFG (tx=41) sms bit synced with sms_over_ip (tx=44) across
 *                 activate/promote/dereg/nas-auto, 4-segment instant MT-SMS FIFO,
 *                 and auto RP-ACK on all 4 g_sms_dedup duplicate drop channels.
 *   Suite 6 (F0): Atomic strictly PII-free ril_bridge.status snapshot (canary scan),
 *                 4-thread TSan concurrency stress, and fd_delta == 0.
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
#include <sys/stat.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

#include "hril_dijun_abi.h"

static_assert(sizeof(HRilImsReq) == 608, "HRilImsReq size must remain 608 bytes");
static_assert(offsetof(HRilImsReq, ImsSetNewCallSwitch) == 0x220,
              "HRilImsReq.ImsSetNewCallSwitch must be at +0x220");

extern "C" {
typedef int (*DijunSetParamFn)(const char *key, const char *value);
void dijun_ril_vendor_test_dispatch_wire(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, uint32_t len);
void dijun_ril_vendor_test_set_nr_ca_hooks(DijunSetParamFn set_fn, int64_t (*clock_ms_fn)(void));
void dijun_ril_vendor_test_nr_ca_tick(void);
void dijun_ril_vendor_test_nr_ca_reset(void);
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            ++g_fail;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            ++n;
        }
    }
    closedir(d);
    return n;
}

/* ==================== Mock Parcel & Binder Recorder ==================== */
struct MockParcelBuf {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static int g_fake_xm_ims_obj = 1;
static int g_fake_data_obj = 2;
static int g_fake_msg_obj = 3;
static int g_fake_ims_obj = 4;
static int g_fake_modem_obj = 5;
static void *const kXmImsBinder = &g_fake_xm_ims_obj;
static void *const kDataBinder = &g_fake_data_obj;
static void *const kMsgBinder = &g_fake_msg_obj;
static void *const kImsBinder = &g_fake_ims_obj;
static void *const kModemBinder = &g_fake_modem_obj;
static void mp_dec_strong(AIBinder *) {}

static binder_status_t mp_write_i32(AParcel *p, int32_t v)
{
    auto *b = reinterpret_cast<MockParcelBuf *>(p);
    if (!b || b->pos + 4 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 4);
    b->pos += 4;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}

static binder_status_t mp_read_i32(const AParcel *p, int32_t *out)
{
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (!b || !out || b->pos + 4 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 4);
    b->pos += 4;
    return 0;
}

static binder_status_t mp_write_i64(AParcel *p, int64_t v)
{
    auto *b = reinterpret_cast<MockParcelBuf *>(p);
    if (!b || b->pos + 8 > (int32_t)sizeof(b->data)) return -ENOMEM;
    memcpy(b->data + b->pos, &v, 8);
    b->pos += 8;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}

static binder_status_t mp_read_i64(const AParcel *p, int64_t *out)
{
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (!b || !out || b->pos + 8 > b->size) return -EINVAL;
    memcpy(out, b->data + b->pos, 8);
    b->pos += 8;
    return 0;
}

static binder_status_t mp_write_bool(AParcel *p, bool v)
{
    return mp_write_i32(p, v ? 1 : 0);
}

static binder_status_t mp_read_bool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (mp_read_i32(p, &v) != 0) return -EINVAL;
    *out = (v != 0);
    return 0;
}

static binder_status_t mp_write_byte(AParcel *p, int8_t v)
{
    return mp_write_i32(p, (int32_t)v);
}

static binder_status_t mp_read_byte(const AParcel *p, int8_t *out)
{
    int32_t v = 0;
    if (mp_read_i32(p, &v) != 0) return -EINVAL;
    *out = (int8_t)v;
    return 0;
}

static binder_status_t mp_write_str(AParcel *p, const char *s, int32_t len)
{
    if (!s || len < 0) return mp_write_i32(p, -1);
    if (mp_write_i32(p, len) != 0) return -ENOMEM;
    auto *b = reinterpret_cast<MockParcelBuf *>(p);
    if (b->pos + len + 1 > (int32_t)sizeof(b->data)) return -ENOMEM;
    if (len > 0) memcpy(b->data + b->pos, s, (size_t)len);
    b->data[b->pos + len] = '\0';
    b->pos += len + 1;
    if (b->pos > b->size) b->size = b->pos;
    return 0;
}

static binder_status_t mp_read_str(const AParcel *p, void *ctx, ParcelStringAllocFn alloc)
{
    int32_t len = 0;
    if (mp_read_i32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *buf = nullptr;
        return alloc(ctx, -1, &buf) ? 0 : -ENOMEM;
    }
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (b->pos + len + 1 > b->size) return -EINVAL;
    char *buf = nullptr;
    if (!alloc(ctx, len + 1, &buf) || !buf) return -ENOMEM;
    if (len > 0) memcpy(buf, b->data + b->pos, (size_t)len);
    buf[len] = '\0';
    b->pos += len + 1;
    return 0;
}

static binder_status_t mp_read_byte_arr(const AParcel *p, void *ctx, bool (*alloc)(void *, int32_t, int8_t **))
{
    int32_t len = 0;
    if (mp_read_i32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        int8_t *buf = nullptr;
        return alloc(ctx, -1, &buf) ? 0 : -ENOMEM;
    }
    auto *b = const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p));
    if (b->pos + len > b->size) return -EINVAL;
    int8_t *buf = nullptr;
    if (!alloc(ctx, len, &buf) || (len > 0 && !buf)) return -ENOMEM;
    if (len > 0) memcpy(buf, b->data + b->pos, (size_t)len);
    b->pos += len;
    return 0;
}

static void mp_write_byte_arr(MockParcelBuf &pb, const uint8_t *bytes, int32_t len)
{
    mp_write_i32(reinterpret_cast<AParcel *>(&pb), len);
    if (len > 0 && pb.pos + len <= (int32_t)sizeof(pb.data)) {
        memcpy(pb.data + pb.pos, bytes, (size_t)len);
        pb.pos += len;
        if (pb.pos > pb.size) pb.size = pb.pos;
    }
}

static int32_t mp_get_pos(const AParcel *p)
{
    return reinterpret_cast<const MockParcelBuf *>(p)->pos;
}

static binder_status_t mp_set_pos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p))->pos = pos;
    return 0;
}

static void mp_del(AParcel *p)
{
    delete reinterpret_cast<MockParcelBuf *>(p);
}

static binder_status_t mp_prepare(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcelBuf());
    return 0;
}

static bool mp_is_alive(const AIBinder *b) { return b != nullptr; }

struct RecTx {
    void *binder = nullptr;
    transaction_code_t code = 0;
    int32_t raw_i32[10]{};
    int32_t raw_size = 0;
    uint8_t raw_bytes[512]{};
    char str0[128]{};
    char str1[128]{};
};

struct TxLog {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static constexpr size_t kCap = 128;
    RecTx items[kCap]{};
    size_t count = 0;
    std::atomic<int> fail_data_tx13{0};
    std::atomic<int> fail_xm_tx41{0};
    std::atomic<int> fail_xm_tx44{0};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        memset(items, 0, sizeof(items));
        pthread_mutex_unlock(&mu);
        fail_data_tx13.store(0, std::memory_order_release);
        fail_xm_tx41.store(0, std::memory_order_release);
        fail_xm_tx44.store(0, std::memory_order_release);
    }

    size_t Count(void *binder, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == binder && items[i].code == code) ++n;
        }
        pthread_mutex_unlock(&mu);
        return n;
    }
};

static TxLog g_tx;

static binder_status_t mp_transact(AIBinder *binder, transaction_code_t code,
                                   AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *b = (in && *in) ? reinterpret_cast<MockParcelBuf *>(*in) : nullptr;
    if (static_cast<void *>(binder) == kDataBinder && code == 13u &&
        g_tx.fail_data_tx13.load(std::memory_order_acquire) != 0) {
        if (in && *in) {
            mp_del(*in);
            *in = nullptr;
        }
        return -EIO;
    }
    if (static_cast<void *>(binder) == kXmImsBinder && code == 41u &&
        g_tx.fail_xm_tx41.load(std::memory_order_acquire) > 0) {
        g_tx.fail_xm_tx41.fetch_sub(1, std::memory_order_acq_rel);
        if (in && *in) {
            mp_del(*in);
            *in = nullptr;
        }
        return -EPIPE;
    }
    if (static_cast<void *>(binder) == kXmImsBinder && code == 44u &&
        g_tx.fail_xm_tx44.load(std::memory_order_acquire) > 0) {
        g_tx.fail_xm_tx44.fetch_sub(1, std::memory_order_acq_rel);
        if (in && *in) {
            mp_del(*in);
            *in = nullptr;
        }
        return -EPIPE;
    }
    pthread_mutex_lock(&g_tx.mu);
    if (g_tx.count < TxLog::kCap) {
        RecTx &r = g_tx.items[g_tx.count++];
        r.binder = binder;
        r.code = code;
        if (b && b->size > 0) {
            int32_t cp = b->size < (int32_t)sizeof(r.raw_bytes) ? b->size : (int32_t)sizeof(r.raw_bytes);
            memcpy(r.raw_bytes, b->data, (size_t)cp);
            r.raw_size = cp;
            for (int k = 0; k < 10 && (k + 1) * 4 <= b->size; ++k) {
                memcpy(&r.raw_i32[k], b->data + k * 4, 4);
            }
            if (static_cast<void *>(binder) == kXmImsBinder && code == 44u) {
                int32_t saved = b->pos;
                b->pos = 4;
                int32_t kl = 0;
                if (mp_read_i32(reinterpret_cast<AParcel *>(b), &kl) == 0 && kl >= 0 && kl < 127 &&
                    b->pos + kl + 1 <= b->size) {
                    memcpy(r.str0, b->data + b->pos, (size_t)kl);
                    r.str0[kl] = '\0';
                    b->pos += kl + 1;
                }
                int32_t vl = 0;
                if (mp_read_i32(reinterpret_cast<AParcel *>(b), &vl) == 0 && vl >= 0 && vl < 127 &&
                    b->pos + vl + 1 <= b->size) {
                    memcpy(r.str1, b->data + b->pos, (size_t)vl);
                    r.str1[vl] = '\0';
                }
                b->pos = saved;
            }
        }
    }
    pthread_mutex_unlock(&g_tx.mu);
    if (in && *in) {
        mp_del(*in);
        *in = nullptr;
    }
    return 0;
}

static void init_mock_cli(AidlRadioV3Client &cli, BridgeHub *hub)
{
    cli.hub_ = hub;
    cli.api_.prepareTx = mp_prepare;
    cli.api_.transact = mp_transact;
    cli.api_.parcelDelete = mp_del;
    cli.api_.writeInt32 = mp_write_i32;
    cli.api_.readInt32 = mp_read_i32;
    cli.api_.writeInt64 = mp_write_i64;
    cli.api_.readInt64 = mp_read_i64;
    cli.api_.writeBool = mp_write_bool;
    cli.api_.readBool = mp_read_bool;
    cli.api_.writeByte = mp_write_byte;
    cli.api_.readByte = mp_read_byte;
    cli.api_.writeString = mp_write_str;
    cli.api_.readString = mp_read_str;
    cli.api_.readByteArray = mp_read_byte_arr;
    cli.api_.getDataPos = mp_get_pos;
    cli.api_.setDataPos = mp_set_pos;
    cli.api_.isAlive = mp_is_alive;
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(kXmImsBinder);
    cli.slots_[0].data = reinterpret_cast<AIBinder *>(kDataBinder);
    cli.slots_[0].messaging = reinterpret_cast<AIBinder *>(kMsgBinder);
}

static void build_radio_resp_info(MockParcelBuf &pb, int32_t serial, int32_t error)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 1);  /* non-null */
    mp_write_i32(p, 16); /* size */
    mp_write_i32(p, 0);  /* SOLICITED */
    mp_write_i32(p, serial);
    mp_write_i32(p, error);
}

static void build_setup_dc_result(MockParcelBuf &pb, int32_t cause, int32_t cid, int32_t active,
                                  int32_t pdp_type, const char *ifname,
                                  const char *addr1, const char *addr2,
                                  const char *dns1, const char *gw1,
                                  const char *pcscf1, int32_t mtu4)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 1); /* non-null SetupDataCallResult */
    int32_t pstart = mp_get_pos(p);
    mp_write_i32(p, 0);
    mp_write_i32(p, cause);
    mp_write_i64(p, -1);
    mp_write_i32(p, cid);
    mp_write_i32(p, active);
    mp_write_i32(p, pdp_type);
    mp_write_str(p, ifname, (int32_t)strlen(ifname));

    int32_t acnt = (addr1 && addr1[0] ? 1 : 0) + (addr2 && addr2[0] ? 1 : 0);
    mp_write_i32(p, acnt);
    const char *addrs[2] = {addr1, addr2};
    for (int i = 0; i < 2; ++i) {
        if (!addrs[i] || !addrs[i][0]) continue;
        mp_write_i32(p, 1);
        int32_t ls = mp_get_pos(p);
        mp_write_i32(p, 0);
        mp_write_str(p, addrs[i], (int32_t)strlen(addrs[i]));
        int32_t le = mp_get_pos(p);
        mp_set_pos(p, ls);
        mp_write_i32(p, le - ls);
        mp_set_pos(p, le);
    }

    if (dns1 && dns1[0]) {
        mp_write_i32(p, 1);
        mp_write_str(p, dns1, (int32_t)strlen(dns1));
    } else {
        mp_write_i32(p, 0);
    }
    if (gw1 && gw1[0]) {
        mp_write_i32(p, 1);
        mp_write_str(p, gw1, (int32_t)strlen(gw1));
    } else {
        mp_write_i32(p, 0);
    }
    if (pcscf1 && pcscf1[0]) {
        mp_write_i32(p, 1);
        mp_write_str(p, pcscf1, (int32_t)strlen(pcscf1));
    } else {
        mp_write_i32(p, 0);
    }
    mp_write_i32(p, mtu4);
    mp_write_i32(p, mtu4);
    int32_t pend = mp_get_pos(p);
    mp_set_pos(p, pstart);
    mp_write_i32(p, pend - pstart);
    mp_set_pos(p, pend);
}

/* ==================== Socketpair Helper to Observe Hub Broadcasts ==================== */
struct EvtPipe {
    int sv[2] = {-1, -1};
    bool Open(BridgeHub &hub)
    {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
            return false;
        }
        pthread_mutex_lock(&hub.mu_);
        hub.clients_[0] = sv[0];
        pthread_mutex_unlock(&hub.mu_);
        return true;
    }
    void Close(BridgeHub &hub)
    {
        if (sv[0] >= 0) {
            hub.CloseClient(sv[0]);
        }
        if (sv[1] >= 0) {
            close(sv[1]);
            sv[1] = -1;
        }
    }
    int DrainCount(uint16_t want_opcode, uint8_t *last_payload = nullptr, size_t cap = 0, uint32_t *last_len = nullptr)
    {
        int hits = 0;
        uint8_t frame[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE]{};
        for (;;) {
            ssize_t r = recv(sv[1], frame, sizeof(frame), MSG_DONTWAIT);
            if (r < (ssize_t)sizeof(struct dijun_sc_hdr24)) break;
            struct dijun_sc_hdr24 h24 {};
            memcpy(&h24, frame, sizeof(h24));
            size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                             ? sizeof(struct dijun_sc_hdr40)
                             : sizeof(struct dijun_sc_hdr24);
            if ((size_t)r < hsz) break;
            size_t plen = (size_t)r - hsz;
            if (h24.opcode == want_opcode) {
                ++hits;
                if (last_payload && cap > 0 && plen > 0) {
                    size_t cp = (plen < cap) ? plen : cap;
                    memcpy(last_payload, frame + hsz, cp);
                }
                if (last_len) *last_len = h24.payload_len;
            }
        }
        return hits;
    }
};

/* ==================== Vendor Capture ==================== */
struct VCap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int ims_calls = 0;
    int net_noti_1407 = 0;
    int net_resp_calls = 0;
    int32_t last_slot = -1;
    int32_t last_err = -999;
    int32_t last_req_id = -1;
    int32_t last_item_num = -1;
    bool last_non_null = false;
    size_t last_len = 0;
    int32_t last_i32 = -1;
    char nr_ca_val[32]{};
    std::atomic<int64_t> fake_ms{100000};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        ims_calls = net_noti_1407 = net_resp_calls = 0;
        last_slot = -1;
        last_err = -999;
        last_req_id = -1;
        last_item_num = -1;
        last_non_null = false;
        last_len = 0;
        last_i32 = -1;
        nr_ca_val[0] = '\0';
        pthread_mutex_unlock(&mu);
        fake_ms.store(100000, std::memory_order_release);
    }
};

static VCap g_vc;

static void v_on_ims(int32_t slot, const struct ReportInfo *ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_vc.mu);
    ++g_vc.ims_calls;
    g_vc.last_slot = slot;
    g_vc.last_err = ri ? ri->error : -999;
    g_vc.last_req_id = (ri && ri->requestInfo) ? ri->requestInfo->request : -1;
    g_vc.last_non_null = (resp != nullptr);
    g_vc.last_len = len;
    if (resp && len == sizeof(int32_t)) {
        memcpy(&g_vc.last_i32, resp, sizeof(int32_t));
    }
    pthread_mutex_unlock(&g_vc.mu);
}

static void v_on_net(int32_t slot, struct ReportInfo ri, const uint8_t *resp, size_t len)
{
    pthread_mutex_lock(&g_vc.mu);
    g_vc.last_slot = slot;
    g_vc.last_err = ri.error;
    g_vc.last_non_null = (resp != nullptr);
    g_vc.last_len = len;
    if (ri.type == HRIL_NOTIFICATION && ri.notifyId == HNOTI_NETWORK_PHY_CHNL_CFG_UPDATED) {
        ++g_vc.net_noti_1407;
    } else if (ri.type == HRIL_RESPONSE) {
        ++g_vc.net_resp_calls;
    }
    if (resp && len == sizeof(HRilChannelConfigInfoList)) {
        HRilChannelConfigInfoList lst{};
        memcpy(&lst, resp, sizeof(lst));
        g_vc.last_item_num = lst.itemNum;
    }
    pthread_mutex_unlock(&g_vc.mu);
}

static void v_on_noop_std(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void v_on_timer(HRilCallbackFun, uint8_t *, const struct timeval *) {}
static void v_on_noop_ext(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static int v_mock_set_param(const char *key, const char *val)
{
    if (key && strcmp(key, "telephony.dijun.nr_ca") == 0 && val) {
        pthread_mutex_lock(&g_vc.mu);
        snprintf(g_vc.nr_ca_val, sizeof(g_vc.nr_ca_val), "%s", val);
        pthread_mutex_unlock(&g_vc.mu);
    }
    return 0;
}

static int64_t v_mock_clock(void)
{
    return g_vc.fake_ms.load(std::memory_order_acquire);
}

static ReqDataInfo make_req(int32_t serial, int32_t request, int32_t slot)
{
    ReqDataInfo r{};
    r.serial = serial;
    r.request = request;
    r.slotId = slot;
    return r;
}

static struct dijun_sc_hdr40 make_wire_hdr(uint16_t op, uint32_t len, uint32_t seq, bool is_evt)
{
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = 1;
    h.subsys = DIJUN_SC_SUBSYS_RIL;
    h.opcode = op;
    h.flags = is_evt ? DIJUN_SC_FLAG_EVT : DIJUN_SC_FLAG_RESP;
    h.seq_id = seq;
    h.payload_len = len;
    return h;
}

/* ==================== Suite 1: Vendor ImsSetNewCallSwitch + GetSmsConfig + GetImpu ==================== */
static void run_suite1_vendor_ims_abi(void)
{
    setenv("DIJUN_RIL_SOCKET", "/nonexistent/r3_fix_e_missing.sock", 1);
    unsetenv("DIJUN_RIL_AT_DEV");
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);

    struct HRilReport rep {};
    rep.OnCallReport = v_on_noop_std;
    rep.OnDataReport = v_on_noop_std;
    rep.OnModemReport = v_on_noop_std;
    rep.OnNetworkReport = v_on_net;
    rep.OnSimReport = v_on_noop_std;
    rep.OnSmsReport = v_on_noop_std;
    rep.OnEmcRescueReport = v_on_noop_std;
    rep.OnTimerCallback = v_on_timer;

    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = v_on_ims;
    rep_ext.OnDataServiceReport = v_on_noop_ext;
    rep_ext.OnCardReport = v_on_noop_ext;
    rep_ext.OnNetworkReport = v_on_noop_ext;

    (void)RilInitOps(&rep);
    const HRilOpsExt *ext = RilInitOpsExt(&rep_ext);
    CHECK(ext != nullptr && ext->imsOps != nullptr, "RilInitOpsExt returns non-NULL imsOps");
    CHECK(ext->imsOps->ImsSetNewCallSwitch != nullptr,
          "HRilImsReq[68] +0x220 ImsSetNewCallSwitch must be wired");

    /* NULL req safety */
    g_vc.Reset();
    ext->imsOps->ImsSetNewCallSwitch(nullptr, 1);
    CHECK(g_vc.ims_calls == 0, "NULL req is safe no-op");

    /* Valid slot 0/1 with reqId=3071 (0xbff) */
    ReqDataInfo r0 = make_req(101, 3071, 0);
    ext->imsOps->ImsSetNewCallSwitch(&r0, 1);
    CHECK(g_vc.ims_calls == 1 && g_vc.last_slot == 0 && g_vc.last_err == HRIL_ERR_SUCCESS &&
          g_vc.last_req_id == 3071 && !g_vc.last_non_null && g_vc.last_len == 0,
          "ImsSetNewCallSwitch(slot0, 1) -> CommonResponse(OK, NULL, 0)");

    ReqDataInfo r1 = make_req(102, 3071, 1);
    ext->imsOps->ImsSetNewCallSwitch(&r1, 0);
    CHECK(g_vc.ims_calls == 2 && g_vc.last_slot == 1 && g_vc.last_err == HRIL_ERR_SUCCESS,
          "ImsSetNewCallSwitch(slot1, 0) -> OK");

    /* Invalid slots */
    g_vc.Reset();
    ReqDataInfo rbad1 = make_req(103, 3071, -1);
    ext->imsOps->ImsSetNewCallSwitch(&rbad1, 1);
    CHECK(g_vc.ims_calls == 0, "slot -1 rejected safely");

    ReqDataInfo rbad2 = make_req(104, 3071, 2);
    ext->imsOps->ImsSetNewCallSwitch(&rbad2, 1);
    CHECK(g_vc.ims_calls == 1 && g_vc.last_err == HRIL_ERR_INVALID_PARAMETER,
          "slot 2 returns HRIL_ERR_INVALID_PARAMETER");

    /* IMS disabled Fail-Closed */
    setenv("DIJUN_RIL_IMS_ENABLE", "0", 1);
    const HRilOpsExt *ext_dis = RilInitOpsExt(&rep_ext);
    CHECK(ext_dis != nullptr && ext_dis->imsOps == nullptr,
          "IMS disabled exposes imsOps=NULL");
    g_vc.Reset();
    ext->imsOps->ImsSetNewCallSwitch(&r0, 1);
    CHECK(g_vc.ims_calls == 1 && g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
          "ImsSetNewCallSwitch Fail-Closed when IMS disabled");

    /* Restore IMS enabled & test VendorImsGetSmsConfig always sends 4B int32_t */
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    (void)RilInitOpsExt(&rep_ext);
    g_vc.Reset();
    ReqDataInfo rsms = make_req(201, 3016, 0);
    ext->imsOps->GetImsSmsConfig(&rsms);
    CHECK(g_vc.ims_calls == 1 && g_vc.last_non_null && g_vc.last_len == sizeof(int32_t) &&
          g_vc.last_i32 == 1, "GetImsSmsConfig socket-down tri-state(-1) returns 4B int32_t=1");

    /* Explicit SetImsSmsConfig(0) switches socket-down GetImsSmsConfig to 0 */
    g_vc.Reset();
    ext->imsOps->SetImsSmsConfig(&rsms, 0);
    g_vc.Reset();
    ext->imsOps->GetImsSmsConfig(&rsms);
    CHECK(g_vc.ims_calls == 1 && g_vc.last_non_null && g_vc.last_len == sizeof(int32_t) &&
          g_vc.last_i32 == 0, "GetImsSmsConfig after explicit opt-out returns 4B int32_t=0");

    g_vc.Reset();
    struct dijun_ril_resp_base err_b {0, 202, 3016, HRIL_ERR_RADIO_NOT_AVAILABLE};
    auto hw_err = make_wire_hdr(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, sizeof(err_b), 0, false);
    dijun_ril_vendor_test_dispatch_wire(&hw_err, reinterpret_cast<const uint8_t *>(&err_b), sizeof(err_b));
    CHECK(g_vc.ims_calls == 1 && g_vc.last_non_null && g_vc.last_len == sizeof(int32_t) &&
          g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
          "GetImsSmsConfig wire-error still returns non-NULL 4B payload");

    /* VendorImsGetImpu with empty wire payload -> Fail-Closed (no fabricated number) */
    g_vc.Reset();
    struct dijun_ril_string_msg empty_impu {};
    empty_impu.base = {0, 203, 3018, HRIL_ERR_SUCCESS};
    auto hw_impu = make_wire_hdr(DIJUN_RIL_OP_IMS_GET_IMPU, sizeof(empty_impu), 0, false);
    dijun_ril_vendor_test_dispatch_wire(&hw_impu, reinterpret_cast<const uint8_t *>(&empty_impu), sizeof(empty_impu));
    CHECK(g_vc.ims_calls == 1 && g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE && !g_vc.last_non_null,
          "GetImsImpu empty string Fail-Closed");

    printf("[PASS] Suite 1: Vendor ImsSetNewCallSwitch (+0x220) + GetSmsConfig 4B + GetImpu Fail-Closed\n");
}

/* ==================== Suite 2: Empty Unsolicited PHY_CHNL Suppression ==================== */
static void run_suite2_phy_chnl_suppression(void)
{
    g_vc.Reset();
    dijun_ril_vendor_test_nr_ca_reset();
    dijun_ril_vendor_test_set_nr_ca_hooks(v_mock_set_param, v_mock_clock);

    /* Camp PS on NR first */
    struct dijun_ril_reg_status_msg ps {};
    ps.base = {0, 0, 2, HRIL_ERR_SUCCESS};
    ps.reg_status = 1;
    ps.radio_technology = HRIL_TECH_NR;
    ps.is_nr_available = 1;
    auto hps = make_wire_hdr(DIJUN_RIL_EVT_NET_REG_CHANGED, sizeof(ps), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&hps, reinterpret_cast<const uint8_t *>(&ps), sizeof(ps));

    /* Active 2CC 200MHz NR unsolicited -> MUST emit HNOTI 1407 and publish nr_ca=1,0 */
    struct dijun_ril_phy_chnl_list_msg pm {};
    pm.base = {0, 0, 0, HRIL_ERR_SUCCESS};
    pm.count = 2;
    pm.nr_cc_count = 2;
    pm.total_nr_dl_bw_khz = 200000;
    pm.items[0].cell_conn_status = 1;
    pm.items[0].rat_type = HRIL_TECH_NR;
    pm.items[0].dl_bw_khz = 100000;
    pm.items[1].cell_conn_status = 2;
    pm.items[1].rat_type = HRIL_TECH_NR;
    pm.items[1].dl_bw_khz = 100000;
    auto hp = make_wire_hdr(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, sizeof(pm), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&hp, reinterpret_cast<const uint8_t *>(&pm), sizeof(pm));
    CHECK(g_vc.net_noti_1407 == 1 && g_vc.last_item_num == 2,
          "non-empty unsol phy_chnl emits HNOTI 1407 (cnt=%d items=%d)",
          g_vc.net_noti_1407, g_vc.last_item_num);
    CHECK(strcmp(g_vc.nr_ca_val, "1,0") == 0, "nr_ca activated to 1,0 (got '%s')", g_vc.nr_ca_val);

    /* 70x empty RRC_IDLE unsolicited updates -> ZERO HNOTI 1407 spam! */
    struct dijun_ril_phy_chnl_list_msg empty_pm {};
    empty_pm.base = {0, 0, 0, HRIL_ERR_SUCCESS};
    empty_pm.count = 0;
    for (int i = 0; i < 70; ++i) {
        dijun_ril_vendor_test_dispatch_wire(&hp, reinterpret_cast<const uint8_t *>(&empty_pm), sizeof(empty_pm));
    }
    CHECK(g_vc.net_noti_1407 == 1,
          "70x empty unsol phy_chnl suppressed (got total %d)", g_vc.net_noti_1407);

    /* Negative malformed count -> clamped to 0, suppressed */
    empty_pm.count = -7;
    dijun_ril_vendor_test_dispatch_wire(&hp, reinterpret_cast<const uint8_t *>(&empty_pm), sizeof(empty_pm));
    CHECK(g_vc.net_noti_1407 == 1, "negative unsol phy_chnl count clamped and suppressed");

    /* Hysteresis expires after 12s -> nr_ca drops cleanly to 0,0 */
    g_vc.fake_ms.fetch_add(13000, std::memory_order_acq_rel);
    dijun_ril_vendor_test_nr_ca_tick();
    CHECK(strcmp(g_vc.nr_ca_val, "0,0") == 0, "nr_ca hysteresis cleared to 0,0 (got '%s')", g_vc.nr_ca_val);

    /* Solicited GetPhysicalChannelConfig with count=0 -> MUST still answer so IPC never hangs! */
    auto hsol = make_wire_hdr(DIJUN_RIL_OP_GET_PHY_CHNL_CFG, sizeof(empty_pm), 55, false);
    empty_pm.count = 0;
    dijun_ril_vendor_test_dispatch_wire(&hsol, reinterpret_cast<const uint8_t *>(&empty_pm), sizeof(empty_pm));
    CHECK(g_vc.net_resp_calls == 1 && g_vc.last_item_num == 0 && g_vc.last_non_null,
          "solicited empty GetPhysicalChannelConfig still sends response");

    /* Overflow count -> clamped safely to DIJUN_RIL_MAX_PHY_CHNL_ITEMS */
    pm.count = 99;
    dijun_ril_vendor_test_dispatch_wire(&hp, reinterpret_cast<const uint8_t *>(&pm), sizeof(pm));
    CHECK(g_vc.net_noti_1407 == 2 && g_vc.last_item_num == DIJUN_RIL_MAX_PHY_CHNL_ITEMS,
          "overflow phy_chnl clamped to %d (got %d)", DIJUN_RIL_MAX_PHY_CHNL_ITEMS, g_vc.last_item_num);

    dijun_ril_vendor_test_set_nr_ca_hooks(nullptr, nullptr);
    printf("[PASS] Suite 2: Empty unsol PHY_CHNL suppressed (70->0), solicited & NR-CA preserved\n");
}

/* ==================== Suite 3: 5G PDP Dedup, IA Guard, Stale wwan* Teardown ==================== */
struct DownRec {
    char ifaces[8][IFNAMSIZ]{};
    size_t count = 0;
    bool Contains(const char *s) const
    {
        for (size_t i = 0; i < count; ++i) {
            if (strcmp(ifaces[i], s) == 0) return true;
        }
        return false;
    }
};

static int mock_netdev_down_cb(void *ctx, const char *ifname)
{
    auto *dr = static_cast<DownRec *>(ctx);
    if (dr && dr->count < 8 && ifname) {
        snprintf(dr->ifaces[dr->count++], IFNAMSIZ, "%s", ifname);
    }
    return 0;
}

static int mock_clat_cb(void *ctx, int, const char *, const char *, bool start)
{
    auto *stop_cnt = static_cast<int *>(ctx);
    if (!start && stop_cnt) (*stop_cnt)++;
    return 0;
}

static void run_suite3_pdp_dedup_ia_and_teardown(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_STATUS_PATH");

    /* ensure_netdev_down input validation */
    CHECK(ensure_netdev_down(nullptr) == -EINVAL, "netdev_down rejects nullptr");
    CHECK(ensure_netdev_down("") == -EINVAL, "netdev_down rejects empty");
    CHECK(ensure_netdev_down("wlan0") == -EINVAL, "netdev_down rejects wlan0");
    CHECK(ensure_netdev_down("../wwan0") == -EINVAL, "netdev_down rejects traversal");
    CHECK(ensure_netdev_down("wwan0123456789abcdef") == -EINVAL, "netdev_down rejects >=IFNAMSIZ");

    BridgeHub hub;
    EvtPipe ep;
    CHECK(ep.Open(hub), "socketpair open");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);

    /* Parse setInitialAttachApn bitmap == 0x0115 (no VSIM 0x1000, no MMS 0x0002) */
    g_tx.Reset();
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
    CHECK(cli.maybe_push_data_profile_for_plmn(0, false), "initial PLMN push succeeds");
    CHECK(g_tx.Count(kDataBinder, 9u) == 1 && g_tx.Count(kDataBinder, 11u) == 1,
          "initial push sends both tx=9 and tx=11");
    CHECK(cli.ia_apn_pushed_[0] == 1 && cli.ia_apn_skipped_active_[0] == 0,
          "ia_apn_pushed_ incremented");
    {
        /* Locate tx=11 parcel and decode apn string + apn_bitmap */
        const RecTx *ia = nullptr;
        for (size_t i = 0; i < g_tx.count; ++i) {
            if (g_tx.items[i].binder == kDataBinder && g_tx.items[i].code == 11u) ia = &g_tx.items[i];
        }
        CHECK(ia != nullptr, "tx=11 recorded");
        if (ia) {
            MockParcelBuf pb;
            memcpy(pb.data, ia->raw_bytes, (size_t)ia->raw_size);
            pb.size = ia->raw_size;
            pb.pos = 0;
            AParcel *p = reinterpret_cast<AParcel *>(&pb);
            int32_t ser = 0, nn = 0, psz = 0, pid = 0, proto = 0, rproto = 0, auth = 0;
            int32_t t3gpp = 0, mct = 0, mc = 0, wt = 0, en = 0, bmp = 0;
            char apn[32]{}, usr[32]{}, pwd[32]{};
            mp_read_i32(p, &ser);
            mp_read_i32(p, &nn);
            mp_read_i32(p, &psz);
            mp_read_i32(p, &pid);
            int32_t al = 0; mp_read_i32(p, &al);
            if (al > 0 && al < 31) { memcpy(apn, pb.data + pb.pos, (size_t)al); pb.pos += al + 1; }
            mp_read_i32(p, &proto);
            mp_read_i32(p, &rproto);
            mp_read_i32(p, &auth);
            int32_t ul = 0; mp_read_i32(p, &ul);
            if (ul >= 0) { memcpy(usr, pb.data + pb.pos, (size_t)(ul < 31 ? ul : 0)); pb.pos += ul + 1; }
            int32_t pl = 0; mp_read_i32(p, &pl);
            if (pl >= 0) { memcpy(pwd, pb.data + pb.pos, (size_t)(pl < 31 ? pl : 0)); pb.pos += pl + 1; }
            mp_read_i32(p, &t3gpp);
            mp_read_i32(p, &mct);
            mp_read_i32(p, &mc);
            mp_read_i32(p, &wt);
            mp_read_i32(p, &en);
            mp_read_i32(p, &bmp);
            (void)usr; (void)pwd;
            CHECK(strcmp(apn, "cmnet") == 0 && bmp == 0x0115,
                  "IA APN is cmnet with bmp=0x0115 (got apn=%s bmp=0x%x)", apn, bmp);
        }
    }

    /* dataCallListChanged dedup: 1st emits, next 5 identical suppressed, SLAAC v6 update emits */
    auto send_dc_ind = [&](const char *addr1, const char *addr2) {
        MockParcelBuf pb;
        AParcel *p = reinterpret_cast<AParcel *>(&pb);
        mp_write_i32(p, 0); /* indType = unsol */
        mp_write_i32(p, 1); /* cnt = 1 */
        build_setup_dc_result(pb, 0, 101, 2, 2, "wwan1",
                              addr1, addr2, "114.114.114.114", "198.51.100.1", "", 1500);
        pb.pos = 0;
        cli.handle_data_ind(0, 1u, reinterpret_cast<const AParcel *>(&pb));
    };

    ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED);
    send_dc_ind("198.51.100.10/32", nullptr);
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 1, "first PDP ind emitted");
    for (int i = 0; i < 5; ++i) {
        send_dc_ind("198.51.100.10/32", nullptr);
    }
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 0 && cli.pdp_dup_suppressed_[0] == 5,
          "5 identical PDP inds dedup suppressed (sup=%u)", cli.pdp_dup_suppressed_[0]);
    send_dc_ind("198.51.100.10/32", "2001:db8::10/64");
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 1, "SLAAC IPv6 addition forwarded");

    /* Mid-session maybe_push_data_profile_for_plmn with active default PDN skips tx=11 unless force */
    g_tx.Reset();
    cli.slots_[0].data_profiles_pushed = false;
    snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46002");
    CHECK(cli.maybe_push_data_profile_for_plmn(0, false), "mid-session push succeeds");
    CHECK(g_tx.Count(kDataBinder, 9u) == 1 && g_tx.Count(kDataBinder, 11u) == 0 &&
          cli.ia_apn_skipped_active_[0] == 1,
          "mid-session skips setInitialAttachApn while active default PDN exists");
    g_tx.Reset();
    CHECK(cli.maybe_push_data_profile_for_plmn(0, true), "forced push succeeds");
    CHECK(g_tx.Count(kDataBinder, 11u) == 1, "forced push still emits tx=11");

    /* SIM_ABSENT teardown: brings down wwan1 + wwan2, preserves peer slot1 wwan3, clears pending IMS & SMS q */
    DownRec dr{};
    int clat_stops = 0;
    cli.dds_hooks_.ctx = &dr;
    cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;
    cli.clat_spawn_hook_ = mock_clat_cb;
    cli.clat_spawn_ctx_ = &clat_stops;
    cli.clat_pid_[0] = -1;
    snprintf(cli.clat_ifname_[0], IFNAMSIZ, "wwan1");
    cli.cache_pdp_list_[0].count = 3;
    snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan1");
    cli.cache_pdp_list_[0].items[0].active = 2;
    snprintf(cli.cache_pdp_list_[0].items[1].net_port_name, IFNAMSIZ, "wwan2");
    cli.cache_pdp_list_[0].items[1].active = 2;
    snprintf(cli.cache_pdp_list_[0].items[2].net_port_name, IFNAMSIZ, "wwan3");
    cli.cache_pdp_list_[0].items[2].active = 2;
    cli.cache_pdp_list_[1].count = 1;
    snprintf(cli.cache_pdp_list_[1].items[0].net_port_name, IFNAMSIZ, "wwan3");
    cli.cache_pdp_list_[1].items[0].active = 2;
    cli.pending_ims_bearer_[0] = {true, 55, 1, 1000};
    cli.internal_ims_pdn_serial_[0] = 77;
    cli.xm_imscfg_sms_sent_[0] = 1;
    cli.push_rx_sms_ack_route_locked(0, false, true, 1234);

    cli.handle_slot_sim_absent_cleanup(0);
    CHECK(dr.count == 2 && dr.Contains("wwan1") && dr.Contains("wwan2") && !dr.Contains("wwan3"),
          "SIM_ABSENT tore down wwan1+wwan2 while guarding peer wwan3 (cnt=%zu)", dr.count);
    CHECK(!cli.pending_ims_bearer_[0].pending && cli.internal_ims_pdn_serial_[0] == 0 &&
          cli.xm_imscfg_sms_sent_[0] == -1 && cli.xm_ims_sms_over_ip_sent_[0] == -1 &&
          cli.rx_sms_ack_q_count_[0] == 0 &&
          cli.cache_pdp_list_[0].count == 0 && cli.wwan_down_cnt_[0] == 2,
          "SIM_ABSENT cleared pending IMS, SMS ACK FIFO, PDP list and reset tri-state SMS flags");

    CHECK(clat_stops == 1 && cli.clat_ifname_[0][0] == '\0',
          "SIM_ABSENT stopped mock clatd without calling host kill() (stops=%d)", clat_stops);

    /* Radio power OFF teardown also brings down wwan* & stops clatd */
    DownRec dr2{};
    cli.dds_hooks_.ctx = &dr2;
    cli.clat_pid_[0] = -1;
    snprintf(cli.clat_ifname_[0], IFNAMSIZ, "wwan4");
    cli.cache_pdp_list_[0].count = 1;
    snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan4");
    cli.cache_pdp_list_[0].items[0].active = 2;
    cli.pending_ims_bearer_[0] = {true, 56, 1, 2000};
    cli.handle_slot_radio_power_transition(0, false);
    CHECK(dr2.count == 1 && dr2.Contains("wwan4") && clat_stops == 2 &&
          !cli.pending_ims_bearer_[0].pending,
          "radio off tore down wwan4, stopped mock clatd, and cleared pending IMS bearer");

    ep.Close(hub);
    printf("[PASS] Suite 3: 5G PDP dedup, IA 0x0115/mid-session guard, wwan* teardown + peer guard\n");
}

/* ==================== Suite 4: Deferred imsBearerStateConfirm Ordering ==================== */
static void send_bearer_notify(AidlRadioV3Client &cli, int slot, int32_t aid, int32_t action, const char *cap)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0); /* unsol */
    mp_write_i32(p, aid);
    mp_write_i32(p, action);
    mp_write_str(p, cap, (int32_t)strlen(cap));
    pb.pos = 0;
    cli.handle_xm_ims_ind(slot, 1u, reinterpret_cast<const AParcel *>(&pb));
}

static void send_ims_reg_report(AidlRadioV3Client &cli, int slot, int32_t rtype, int32_t ecode, const char *uri)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0); /* unsol */
    mp_write_i32(p, 1); /* non-null */
    int32_t ps = mp_get_pos(p);
    mp_write_i32(p, 0);
    mp_write_i32(p, rtype);
    mp_write_i32(p, 0);
    mp_write_i32(p, 3600);
    mp_write_i32(p, ecode);
    mp_write_str(p, uri, (int32_t)strlen(uri));
    mp_write_str(p, "", 0);
    int32_t pe = mp_get_pos(p);
    mp_set_pos(p, ps);
    mp_write_i32(p, pe - ps);
    mp_set_pos(p, pe);
    pb.pos = 0;
    cli.handle_xm_ims_ind(slot, 17u, reinterpret_cast<const AParcel *>(&pb));
}

static void run_suite4_deferred_ims_bearer_confirm(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_STATUS_PATH");

    BridgeHub hub;
    EvtPipe ep;
    CHECK(ep.Open(hub), "socketpair open");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.cache_ps_valid_[0] = true;
    cli.cache_ps_reg_[0].reg_status = 1;
    cli.cache_ps_reg_[0].radio_technology = kTechNr;
    snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
    cli.slots_[0].data_profiles_pushed = true;
    snprintf(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");

    /* 4a. imsBearerStateNotify(aid=7, act=1) -> tx=13 sent, tx=1 DEFERRED, ims_reg stays false */
    g_tx.Reset();
    send_bearer_notify(cli, 0, 7, 1, "ims");
    CHECK(g_tx.Count(kDataBinder, 13u) == 1, "setupDataCall(ims) sent once");
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 0, "imsBearerStateConfirm DEFERRED until PDN active");
    CHECK(!cli.cache_ims_reg_[0] && !cli.cache_ims_pdn_up_[0] &&
          cli.pending_ims_bearer_[0].pending && cli.pending_ims_bearer_[0].aid == 7,
          "no premature ims_reg=true before SIP reg");

    /* 4b. Duplicate aid=7 while in-flight -> coalesced (zero extra tx=13 / tx=1) */
    send_bearer_notify(cli, 0, 7, 1, "ims");
    CHECK(g_tx.Count(kDataBinder, 13u) == 1 && g_tx.Count(kXmImsBinder, 1u) == 0,
          "duplicate bearer notify coalesced (RFXSender_4 safe)");

    /* 4c. Superseded aid=8 while in-flight -> fails old aid=7 with status=1, still 1 tx=13 */
    send_bearer_notify(cli, 0, 8, 1, "ims");
    CHECK(g_tx.Count(kDataBinder, 13u) == 1 && g_tx.Count(kXmImsBinder, 1u) == 1,
          "superseded aid=7 closed without duplicate tx=13");
    {
        const RecTx *c = nullptr;
        for (size_t i = 0; i < g_tx.count; ++i) {
            if (g_tx.items[i].binder == kXmImsBinder && g_tx.items[i].code == 1u) c = &g_tx.items[i];
        }
        CHECK(c && c->raw_i32[1] == 7 && c->raw_i32[2] == 1 && c->raw_i32[3] == 1 && c->raw_i32[4] == 1,
              "superseded confirm is (aid=7, act=1, status=1, clientId=1)");
    }

    /* 4d. setupDataCall(ims) succeeds (active=2, cid=202, wwan2) -> NOW sends confirm(aid=8, status=0)! */
    g_tx.Reset();
    {
        MockParcelBuf resp;
        build_radio_resp_info(resp, cli.internal_ims_pdn_serial_[0], 0);
        build_setup_dc_result(resp, 0, 202, 2, 2, "wwan2",
                              "2001:db8:ims::2/64", nullptr, nullptr, "fe80::1",
                              "2001:db8:ims::1", 1440);
        resp.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
    }
    CHECK(cli.cache_ims_pdn_up_[0] && !cli.pending_ims_bearer_[0].pending &&
          cli.internal_ims_pdn_serial_[0] == 0, "ims PDN marked up & pending cleared");
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[0].raw_i32[1] == 8 && g_tx.items[0].raw_i32[2] == 1 &&
          g_tx.items[0].raw_i32[3] == 0 && g_tx.items[0].raw_i32[4] == 1,
          "deferred confirm(aid=8, act=1, status=0, clientId=1) emitted after PDN active");
    CHECK(!cli.cache_ims_reg_[0], "ims_reg waits for genuine modem SIP registration ind");

    /* 4e. Genuine modem imsRegStatusReport(type=1) sets cache_ims_reg_=true and broadcasts */
    ep.DrainCount(DIJUN_RIL_EVT_IMS_REG_CHANGED);
    send_ims_reg_report(cli, 0, 1, 0, "sip:user@ims.mnc000.mcc460.3gppnetwork.org");
    struct dijun_ril_ims_reg_msg reg_ev {};
    CHECK(cli.cache_ims_reg_[0] &&
          ep.DrainCount(DIJUN_RIL_EVT_IMS_REG_CHANGED, reinterpret_cast<uint8_t *>(&reg_ev), sizeof(reg_ev)) == 1 &&
          reg_ev.is_registered == 1 && reg_ev.reg_tech == DIJUN_IMS_REG_TECH_NR,
          "genuine SIP reg report turns cache_ims_reg_=true and broadcasts tech=3 (OHOS NR, never IWLAN=2)");

    /* 4f. Already-UP bearer notify confirms immediately without new tx=13 */
    g_tx.Reset();
    send_bearer_notify(cli, 0, 9, 1, "ims");
    CHECK(g_tx.Count(kDataBinder, 13u) == 0 && g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[0].raw_i32[3] == 0,
          "already-up ims PDN confirms immediately with status=0");

    /* 4g. Deactivation (action=0) clears ims_pdn_up, evicts stale cid=202, tears down wwan2 & confirms 0 */
    DownRec dr_ims{};
    cli.dds_hooks_.ctx = &dr_ims;
    cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;
    g_tx.Reset();
    send_bearer_notify(cli, 0, 9, 0, "ims");
    CHECK(!cli.cache_ims_pdn_up_[0] && cli.cache_pdp_list_[0].count == 0 &&
          dr_ims.count == 1 && dr_ims.Contains("wwan2") &&
          g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[0].raw_i32[2] == 0 && g_tx.items[0].raw_i32[3] == 0,
          "action=0 evicts IMS PDN, tears down wwan2, and confirms status=0");
    cli.dds_hooks_.on_ensure_netdev_down = nullptr;
    cli.dds_hooks_.ctx = nullptr;

    /* 4h. setupDataCall(ims) failure -> deferred confirm(status=1) Fail-Closed */
    g_tx.Reset();
    send_bearer_notify(cli, 0, 10, 1, "ims");
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 0, "pending before failure resp");
    {
        MockParcelBuf resp;
        build_radio_resp_info(resp, cli.internal_ims_pdn_serial_[0], 6);
        resp.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
    }
    CHECK(!cli.cache_ims_pdn_up_[0] && g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[1].raw_i32[1] == 10 && g_tx.items[1].raw_i32[3] == 1,
          "failed setupDataCall(ims) emits confirm(aid=10, status=1)");

    /* 4i. Immediate tx=13 send failure -> immediate Fail-Closed confirm(status=1) */
    g_tx.Reset();
    g_tx.fail_data_tx13.store(1, std::memory_order_release);
    send_bearer_notify(cli, 0, 11, 1, "ims");
    CHECK(!cli.pending_ims_bearer_[0].pending && g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[0].raw_i32[1] == 11 && g_tx.items[0].raw_i32[3] == 1,
          "tx=13 send failure immediately sends confirm(status=1)");

    /* 4j. 12s bearer confirm timeout & 20s stale serial sweep */
    g_tx.Reset();
    send_bearer_notify(cli, 0, 12, 1, "ims");
    int64_t t0 = cli.pending_ims_bearer_[0].armed_ms;
    cli.sweep_pending_ims_bearer_timeouts_at(t0 + 11999);
    CHECK(cli.pending_ims_bearer_[0].pending && g_tx.Count(kXmImsBinder, 1u) == 0,
          "no timeout before 12000ms");
    cli.sweep_pending_ims_bearer_timeouts_at(t0 + 12000);
    CHECK(!cli.pending_ims_bearer_[0].pending && g_tx.Count(kXmImsBinder, 1u) == 1 &&
          g_tx.items[1].raw_i32[1] == 12 && g_tx.items[1].raw_i32[3] == 1 &&
          cli.internal_ims_pdn_serial_[0] != 0,
          "12000ms timeout flushes confirm(aid=12, status=1)");
    cli.sweep_pending_ims_bearer_timeouts_at(t0 + 20000);
    CHECK(cli.internal_ims_pdn_serial_[0] == 0, "20000ms sweep clears stale internal_ims_pdn_serial");

    /* 4k. Missing data binder -> immediate Fail-Closed confirm(status=1) */
    g_tx.Reset();
    cli.slots_[0].data = nullptr;
    send_bearer_notify(cli, 0, 13, 1, "ims");
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 1 && g_tx.items[0].raw_i32[3] == 1,
          "null data binder Fail-Closed confirm(status=1)");

    ep.Close(hub);
    printf("[PASS] Suite 4: Deferred imsBearerStateConfirm ordering, coalescing & timeouts\n");
}

/* ==================== Suite 5: SMS AT+EIMSCFG Alignment + 4-Seg + Dup Auto RP-ACK ==================== */
static void send_gsm_sms_ind(AidlRadioV3Client &cli, bool via_xm, const uint8_t *pdu, int32_t len)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0); /* unsol */
    mp_write_byte_arr(pb, pdu, len);
    pb.pos = 0;
    if (via_xm) {
        cli.handle_xm_ims_ind(0, 6u, reinterpret_cast<const AParcel *>(&pb));
    } else {
        cli.handle_msg_ind(0, 4u, reinterpret_cast<const AParcel *>(&pb));
    }
}

static void send_cdma_sms_ind(AidlRadioV3Client &cli, bool via_xm, int32_t teleservice, uint8_t tag_byte)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0); /* unsol */
    mp_write_i32(p, 1); /* non-null CdmaSmsMessage */
    int32_t ps = mp_get_pos(p);
    mp_write_i32(p, 0);
    mp_write_i32(p, teleservice);
    mp_write_bool(p, false);
    mp_write_i32(p, 0);
    mp_write_i32(p, 0); /* null address */
    mp_write_i32(p, 0); /* null subaddress */
    uint8_t bearer[4] = {0x00, 0x03, 0x10, tag_byte};
    mp_write_byte_arr(pb, bearer, 4);
    int32_t pe = mp_get_pos(p);
    mp_set_pos(p, ps);
    mp_write_i32(p, pe - ps);
    mp_set_pos(p, pe);
    pb.pos = 0;
    if (via_xm) {
        cli.handle_xm_ims_ind(0, 4u, reinterpret_cast<const AParcel *>(&pb));
    } else {
        cli.handle_msg_ind(0, 1u, reinterpret_cast<const AParcel *>(&pb));
    }
}

static void run_suite5_sms_imscfg_and_dup_ack(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_FALLBACK");
    unsetenv("DIJUN_RIL_STATUS_PATH");

    BridgeHub hub;
    EvtPipe ep;
    CHECK(ep.Open(hub), "socketpair open");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;

    /* 5a. activate_xm_ims_slot sends tx=44 (0,1) AND tx=41 (sms=0, NOT hardcoded 1!) */
    g_tx.Reset();
    cli.activate_xm_ims_slot(0, false);
    const RecTx *t44 = nullptr, *t41 = nullptr;
    for (size_t i = 0; i < g_tx.count; ++i) {
        if (g_tx.items[i].binder == kXmImsBinder && g_tx.items[i].code == 44u) t44 = &g_tx.items[i];
        if (g_tx.items[i].binder == kXmImsBinder && g_tx.items[i].code == 41u) t41 = &g_tx.items[i];
    }
    CHECK(t44 && strcmp(t44->str0, "sms_over_ip,sms_over_sgs") == 0 && strcmp(t44->str1, "0,1") == 0,
          "activate sends tx=44 sms_over_ip=0,sms_over_sgs=1");
    /* tx=41 layout: [0]=serial, [1]=volte, [2]=vilte, [3]=vowifi, [4]=viwifi, [5]=sms, [6]=eims, [7]=clientId */
    CHECK(t41 && t41->raw_i32[1] == 1 && t41->raw_i32[5] == 0 && t41->raw_i32[6] == 1 && t41->raw_i32[7] == 1,
          "activate sends tx=41 setImscfg with sms=0 (got volte=%d sms=%d eims=%d cid=%d)",
          t41 ? t41->raw_i32[1] : -1, t41 ? t41->raw_i32[5] : -1,
          t41 ? t41->raw_i32[6] : -1, t41 ? t41->raw_i32[7] : -1);

    /* 5b. IMS reg with explicit sms_cfg=0 keeps both tx=44 and tx=41 untouched */
    g_tx.Reset();
    cli.cache_ims_sms_cfg_[0] = 0;
    send_ims_reg_report(cli, 0, 1, 0, "sip:u@ims.mnc000.mcc460.3gppnetwork.org");
    CHECK(g_tx.count == 0 && cli.xm_imscfg_sms_sent_[0] == 0,
          "ims_reg=1 with explicit sms_cfg=0 keeps sms=0 (tx=%zu)", g_tx.count);

    /* 5c. Default tri-state (-1) or explicit sms_cfg=1 promotes BOTH tx=44(1,1) AND tx=41(sms=1)
     * with ZERO destructive tx=39 (restored proven R3.5.4 contract in R3.5.6-B). */
    g_tx.Reset();
    cli.cache_ims_sms_cfg_[0] = -1;
    cli.sync_xm_ims_sms_domain(0, false);
    CHECK(g_tx.count == 2 && g_tx.items[0].code == 44u && strcmp(g_tx.items[0].str1, "1,1") == 0 &&
          g_tx.items[1].code == 41u && g_tx.items[1].raw_i32[5] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
          "tri-state(-1) promote emits tx=44(1,1) AND tx=41(sms=1) with ZERO tx=39");

    /* 5d. IMS deregistration (err=408) reverts BOTH tx=44(0,1) AND tx=41(sms=0) */
    g_tx.Reset();
    send_ims_reg_report(cli, 0, 2, 408, "");
    CHECK(g_tx.count == 2 && g_tx.items[0].code == 44u && strcmp(g_tx.items[0].str1, "0,1") == 0 &&
          g_tx.items[1].code == 41u && g_tx.items[1].raw_i32[5] == 0 &&
          cli.xm_imscfg_sms_sent_[0] == 0 && cli.last_ims_reg_err_[0] == 408,
          "dereg reverts BOTH tx=44(0,1) AND tx=41(sms=0) and stores err=408");

    /* 5e. maybe_check_nas_sms_auto resets sms_over_ip=0 + tx=41(sms=0) */
    g_tx.Reset();
    cli.xm_imscfg_sms_sent_[0] = 1;
    cli.ims_try_start_ms_[0] = 1000;
    cli.cache_cs_valid_[0] = false;
    cli.slots_[0].nas_sms_auto_applied = false;
    cli.maybe_check_nas_sms_auto(0, 20000);
    CHECK(g_tx.Count(kXmImsBinder, 44u) == 1 && g_tx.Count(kXmImsBinder, 41u) == 1 &&
          strcmp(g_tx.items[0].str1, "0,1,1") == 0 && g_tx.items[1].raw_i32[5] == 0,
          "nas_sms_auto forces sms_over_ip=0 and clears tx=41 sms=0");

    /* 5f. 4-segment concatenated 10086 MT-SMS instant delivery + dup auto RP-ACK on all 4 paths */
    ep.DrainCount(DIJUN_RIL_EVT_NEW_SMS);
    g_tx.Reset();
    const bool routes[4] = {false, false, true, true};
    for (int seg = 0; seg < 4; ++seg) {
        uint8_t pdu[12] = {0x00, 0x44, 0x05, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x08, 0x26, 0x12, (uint8_t)(0xA1 + seg)};
        send_gsm_sms_ind(cli, routes[seg], pdu, sizeof(pdu));
    }
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_SMS) == 4 && cli.rx_sms_ack_q_count_[0] == 4,
          "4 distinct MT-SMS segments delivered immediately");
    CHECK(cli.sms_rx_gsm_[0] == 2 && cli.sms_rx_xm_[0] == 2, "rx counters match 2 GSM + 2 XM-IMS");

    /* Duplicate of seg 0 on IRadioMessaging -> dropped from OHOS, auto RP-ACK tx=3 (ok=1, cause=0) */
    g_tx.Reset();
    uint8_t dup_gsm[12] = {0x00, 0x44, 0x05, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x08, 0x26, 0x12, 0xA1};
    send_gsm_sms_ind(cli, false, dup_gsm, sizeof(dup_gsm));
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_SMS) == 0 && cli.rx_sms_ack_q_count_[0] == 4,
          "dup GSM newSms dropped without pushing ACK FIFO");
    CHECK(g_tx.count == 1 && g_tx.items[0].binder == kMsgBinder && g_tx.items[0].code == 3u &&
          g_tx.items[0].raw_i32[1] == 1 && g_tx.items[0].raw_i32[2] == 0,
          "dup GSM newSms auto-sent IRadioMessaging tx=3(ok=1, cause=0)");

    /* Duplicate of seg 2 on IXmExtImsRadio -> auto RP-ACK tx=4 (ok=1, cause=0, clientId=1) */
    g_tx.Reset();
    uint8_t dup_xm[12] = {0x00, 0x44, 0x05, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x08, 0x26, 0x12, 0xA3};
    send_gsm_sms_ind(cli, true, dup_xm, sizeof(dup_xm));
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_SMS) == 0 && cli.rx_sms_ack_q_count_[0] == 4,
          "dup XM newSmsEx dropped without pushing ACK FIFO");
    CHECK(g_tx.count == 1 && g_tx.items[0].binder == kXmImsBinder && g_tx.items[0].code == 4u &&
          g_tx.items[0].raw_i32[1] == 1 && g_tx.items[0].raw_i32[2] == 0 && g_tx.items[0].raw_i32[3] == 1,
          "dup XM newSmsEx auto-sent IXmExtImsRadio tx=4(ok=1, cause=0, cid=1)");

    /* Duplicate CDMA SMS on both IRadioMessaging (tx=2) and IXmExtImsRadio (tx=3) */
    ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS);
    send_cdma_sms_ind(cli, false, 4098, 0x55);
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS) == 1, "first CDMA SMS delivered");
    g_tx.Reset();
    send_cdma_sms_ind(cli, false, 4098, 0x55);
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS) == 0 &&
          g_tx.count == 1 && g_tx.items[0].binder == kMsgBinder && g_tx.items[0].code == 2u,
          "dup CDMA SMS on msg auto-ACKed via tx=2");
    g_tx.Reset();
    send_cdma_sms_ind(cli, true, 4098, 0x55);
    CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS) == 0 &&
          g_tx.count == 1 && g_tx.items[0].binder == kXmImsBinder && g_tx.items[0].code == 3u,
          "dup CDMA SMS on xm_ims auto-ACKed via tx=3");
    CHECK(cli.sms_dup_auto_ack_[0] == 4 && cli.sms_ack_ok_[0] == 4 && cli.sms_ack_err_[0] == 0,
          "all 4 dup auto-ACK counters matched");

    ep.Close(hub);
    printf("[PASS] Suite 5: AT+EIMSCFG sms bit alignment + 4-seg MT-SMS + 4-channel dup auto RP-ACK\n");
}

/* ==================== Suite 6: PII-Free Status Snapshot + TSan Concurrency ==================== */
struct StressArg {
    AidlRadioV3Client *cli;
    const HRilOpsExt *ext;
    int tid;
};

static void *tsan_worker(void *arg)
{
    auto *a = static_cast<StressArg *>(arg);
    for (int i = 0; i < 80; ++i) {
        if ((i % 4) == 0) {
            a->cli->write_ril_status_snapshot((i % 16) == 0);
        } else if ((i % 4) == 1) {
            a->cli->sweep_pending_ims_bearer_timeouts_at(monotonic_ms());
        } else if ((i % 4) == 2) {
            pthread_mutex_lock(&a->cli->mu_);
            a->cli->cache_ims_sms_cfg_[a->tid & 1] = (i >> 2) & 1;
            pthread_mutex_unlock(&a->cli->mu_);
            a->cli->sync_xm_ims_sms_domain(a->tid & 1, false);
        } else {
            ReqDataInfo req = make_req(500 + a->tid * 100 + i, 3071, a->tid & 1);
            a->ext->imsOps->ImsSetNewCallSwitch(&req, i & 1);
        }
    }
    return nullptr;
}

static bool make_portable_tmpdir(char *out, size_t cap, const char *prefix)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".build_tmp";
    (void)mkdir(base, 0755);
    int n = snprintf(out, cap, "%s/%s_XXXXXX", base, prefix);
    if (n <= 0 || static_cast<size_t>(n) >= cap) return false;
    if (mkdtemp(out) != nullptr) return true;
    n = snprintf(out, cap, "./%s_%d", prefix, static_cast<int>(getpid()));
    if (n <= 0 || static_cast<size_t>(n) >= cap) return false;
    return mkdir(out, 0755) == 0 || errno == EEXIST;
}

static void run_suite6_status_pii_and_tsan(void)
{
    char tmp_dir[256]{};
    CHECK(make_portable_tmpdir(tmp_dir, sizeof(tmp_dir), "r3_fix_e_st"), "create portable tmpdir");
    char st_path[320]{};
    snprintf(st_path, sizeof(st_path), "%s/ril_bridge.status", tmp_dir);
    setenv("DIJUN_RIL_STATUS_PATH", st_path, 1);

    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);

    /* Plant synthetic PII canaries (NONE real!) — NONE may appear in ril_bridge.status */
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
    snprintf(cli.cache_imsi_[0], sizeof(cli.cache_imsi_[0]), "460009988776655");
    snprintf(cli.cache_iccid_[0], sizeof(cli.cache_iccid_[0]), "89860099887766554433");
    snprintf(cli.cache_imei_[0], sizeof(cli.cache_imei_[0]), "869999012345678");
    snprintf(cli.cache_ims_net_impu_[0], sizeof(cli.cache_ims_net_impu_[0]), "sip:+8613900001234@ims.example");
    cli.cache_cell_info_[0].valid = 1;
    cli.cache_cell_info_[0].mcc = 460;
    cli.cache_cell_info_[0].mnc = 0;
    cli.cache_cell_info_[0].tac = 54321;
    cli.cache_cell_info_[0].cell_id = 987654321;
    cli.cache_pdp_list_[0].count = 1;
    auto &it = cli.cache_pdp_list_[0].items[0];
    it.cid = 101;
    it.active = 2;
    it.mtu = 1500;
    snprintf(it.net_port_name, sizeof(it.net_port_name), "wwan1");
    snprintf(it.type, sizeof(it.type), "IPV4V6");
    snprintf(it.address, sizeof(it.address), "198.51.100.77/32 2001:db8:cafe::1/64");
    snprintf(it.gateway, sizeof(it.gateway), "198.51.100.1 fe80::1");
    snprintf(it.dns, sizeof(it.dns), "198.51.100.53");
    snprintf(it.pcscf_prim, sizeof(it.pcscf_prim), "2001:db8:cafe::99");

    cli.write_ril_status_snapshot(true);

    FILE *fp = fopen(st_path, "r");
    CHECK(fp != nullptr, "status file created at %s", st_path);
    char content[4096]{};
    if (fp) {
        size_t rn = fread(content, 1, sizeof(content) - 1, fp);
        content[rn] = '\0';
        fclose(fp);
    }
    char expected_bid[128]{};
    snprintf(expected_bid, sizeof(expected_bid), "build_id=%s", kRilBridgeBuildId);
    CHECK(strstr(content, expected_bid) != nullptr,
          "status contains build_id (%s)", expected_bid);
    CHECK(strstr(content, "plmn=46000") != nullptr, "status contains non-PII PLMN 46000");
    CHECK(strstr(content, "slot0_pdp0=cid:101,act:2,if:wwan1,type:IPV4V6,mtu:1500,v4:1,v6:1,gw:1,dns:1,pcscf:1") != nullptr,
          "status contains redacted PDP booleans");
    const char *canaries[] = {
        "460009988776655", "89860099887766554433", "869999012345678",
        "13900001234", "ims.example", "198.51.100", "2001:db8", "fe80::1",
        "987654321", "54321",
    };
    for (const char *c : canaries) {
        CHECK(strstr(content, c) == nullptr, "status leaked PII canary '%s'", c);
    }

    /* 4-thread TSan concurrency stress */
    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = v_on_ims;
    rep_ext.OnDataServiceReport = v_on_noop_ext;
    rep_ext.OnCardReport = v_on_noop_ext;
    rep_ext.OnNetworkReport = v_on_noop_ext;
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    const HRilOpsExt *ext = RilInitOpsExt(&rep_ext);
    cli.cache_ims_reg_[0] = true;
    cli.cache_ims_reg_[1] = true;
    cli.slots_[1].xm_ims = reinterpret_cast<AIBinder *>(kXmImsBinder);

    pthread_t th[4];
    StressArg args[4] = {{&cli, ext, 0}, {&cli, ext, 1}, {&cli, ext, 2}, {&cli, ext, 3}};
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&th[i], nullptr, tsan_worker, &args[i]) == 0, "create worker %d", i);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], nullptr);
    }

    /* Verify zero stray .tmp files left behind */
    int stray_tmp = 0;
    DIR *dd = opendir(tmp_dir);
    if (dd) {
        struct dirent *de = nullptr;
        while ((de = readdir(dd)) != nullptr) {
            if (strstr(de->d_name, ".tmp.") != nullptr) ++stray_tmp;
        }
        closedir(dd);
    }
    CHECK(stray_tmp == 0, "zero stray .tmp files (got %d)", stray_tmp);

    (void)unlink(st_path);
    (void)rmdir(tmp_dir);
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] Suite 6: PII-free atomic status snapshot (0/10 canary leaks) + 4-thread TSan stress\n");
}

/* ==================== Suite 7: Adversarial Hardening Regressions ==================== */
struct MockUpState {
    int calls = 0;
    int rc = 0;
    char last_if[IFNAMSIZ]{};
};

static int mock_netdev_up_cb(void *ctx, const char *ifname)
{
    auto *st = static_cast<MockUpState *>(ctx);
    if (st) {
        st->calls++;
        snprintf(st->last_if, sizeof(st->last_if), "%s", ifname ? ifname : "");
        return st->rc;
    }
    return 0;
}

struct StatusReaderArg {
    const char *path;
    std::atomic<int> stop{0};
    std::atomic<int> reads{0};
    std::atomic<int> zeros{0};
    std::atomic<int> corrupt{0};
};

static void *status_writer_worker(void *arg)
{
    auto *cli = static_cast<AidlRadioV3Client *>(arg);
    for (int i = 0; i < 200; ++i) {
        cli->write_ril_status_snapshot(true);
    }
    return nullptr;
}

static void *status_reader_worker(void *arg)
{
    auto *ra = static_cast<StatusReaderArg *>(arg);
    while (ra->stop.load(std::memory_order_acquire) == 0) {
        int fd = open(ra->path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[4096]{};
            ssize_t n = read(fd, buf, sizeof(buf) - 1u);
            close(fd);
            ra->reads.fetch_add(1, std::memory_order_relaxed);
            if (n == 0) {
                ra->zeros.fetch_add(1, std::memory_order_relaxed);
            } else if (n < 100 || !strstr(buf, "build_id=") || !strstr(buf, "slot1_sim=")) {
                ra->corrupt.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    return nullptr;
}

struct DiagRotArg {
    const char *path;
    int tid;
};

static void *diag_rot_worker(void *arg)
{
    auto *da = static_cast<DiagRotArg *>(arg);
    char line[256]{};
    for (int i = 0; i < 600; ++i) {
        int n = snprintf(line, sizeof(line),
                         "[dijun_ril_bridge] I: [ROT-T%d] seq=%04d payload=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                         da->tid, i);
        if (n > 0) {
            (void)dijun_ril_diag_write_file(da->path, line, static_cast<size_t>(n), true);
        }
    }
    return nullptr;
}

static void run_suite7_adversarial_hardening(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_FALLBACK");
    unsetenv("DIJUN_RIL_STATUS_PATH");
    unsetenv("DIJUN_RIL_DIAG_LOG");

    /* 7a. send_data_profile default_apn bitmap == 0x0015 (no VSIM 0x1000, no MMS 0x0002) */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady;
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        g_tx.Reset();
        CHECK(cli.send_data_profile(0) == 0 && g_tx.Count(kDataBinder, 9u) == 1,
              "7a: send_data_profile emits tx=9");
        MockParcelBuf pb;
        memcpy(pb.data, g_tx.items[0].raw_bytes, (size_t)g_tx.items[0].raw_size);
        pb.size = g_tx.items[0].raw_size;
        pb.pos = 0;
        AParcel *p = reinterpret_cast<AParcel *>(&pb);
        int32_t ser = 0, arr_cnt = 0, nn = 0, psz = 0, pid = 0, proto = 0, rproto = 0, auth = 0;
        int32_t t3gpp = 0, mct = 0, mc = 0, wt = 0, en = 0, bmp = 0, al = 0, ul = 0, pl = 0;
        mp_read_i32(p, &ser); mp_read_i32(p, &arr_cnt);
        mp_read_i32(p, &nn); mp_read_i32(p, &psz); mp_read_i32(p, &pid);
        mp_read_i32(p, &al); if (al >= 0) pb.pos += al + 1;
        mp_read_i32(p, &proto); mp_read_i32(p, &rproto); mp_read_i32(p, &auth);
        mp_read_i32(p, &ul); if (ul >= 0) pb.pos += ul + 1;
        mp_read_i32(p, &pl); if (pl >= 0) pb.pos += pl + 1;
        mp_read_i32(p, &t3gpp); mp_read_i32(p, &mct); mp_read_i32(p, &mc);
        mp_read_i32(p, &wt); mp_read_i32(p, &en); mp_read_i32(p, &bmp);
        CHECK(arr_cnt == 3 && pid == 0 && bmp == 0x0015,
              "7a: default profile bmp=0x0015 (got cnt=%d pid=%d bmp=0x%x)", arr_cnt, pid, bmp);
    }

    /* 7b. pdp_lists_semantically_equal covers pdu_session_id, retry_time & reordering */
    {
        struct dijun_ril_pdp_list_msg a{}, b{};
        a.count = b.count = 1;
        a.items[0].cid = b.items[0].cid = 101;
        a.items[0].active = b.items[0].active = 2;
        a.items[0].pdu_session_id = 1; b.items[0].pdu_session_id = 5;
        CHECK(!pdp_lists_semantically_equal(a, b), "7b: detects 5G SA pdu_session_id change");
        b.items[0].pdu_session_id = 1;
        a.items[0].retry_time = -1; b.items[0].retry_time = 3000;
        CHECK(!pdp_lists_semantically_equal(a, b), "7b: detects retry_time change");

        struct dijun_ril_pdp_list_msg c{}, d{};
        c.count = d.count = 2;
        c.items[0].cid = 101; c.items[0].active = 2; c.items[0].pdu_session_id = 1;
        c.items[1].cid = 202; c.items[1].active = 2; c.items[1].pdu_session_id = 2;
        d.items[0] = c.items[1];
        d.items[1] = c.items[0];
        CHECK(pdp_lists_semantically_equal(c, d), "7b: deduplicates reordered identical PDP list");
    }

    /* 7c. ensure_netdev_up failure (-ENODEV hook, bad iface eth99, already-up re-verify) -> cfm(1) */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady; cli.cache_radio_[0] = 1;
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        cli.slots_[0].data_profiles_pushed = true;
        snprintf(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");

        MockUpState ust{0, -ENODEV, {}};
        cli.dds_hooks_.ctx = &ust;
        cli.dds_hooks_.on_ensure_netdev_up = mock_netdev_up_cb;
        g_tx.Reset();
        send_bearer_notify(cli, 0, 20, 1, "ims");
        MockParcelBuf resp;
        build_radio_resp_info(resp, cli.internal_ims_pdn_serial_[0], 0);
        build_setup_dc_result(resp, 0, 202, 2, 2, "wwan2",
                              "2001:db8:ims::2/64", nullptr, nullptr, "fe80::1",
                              "2001:db8:ims::1", 1440);
        resp.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
        CHECK(ust.calls == 1 && !cli.cache_ims_pdn_up_[0] &&
              g_tx.Count(kXmImsBinder, 1u) == 1 && g_tx.items[1].raw_i32[3] == 1,
              "7c: on_ensure_netdev_up=-ENODEV yields Fail-Closed cfm(1)");

        /* Invalid iface without hook -> ensure_netdev_up("eth99") == -EINVAL -> cfm(1) */
        cli.dds_hooks_.on_ensure_netdev_up = nullptr;
        g_tx.Reset();
        send_bearer_notify(cli, 0, 21, 1, "ims");
        MockParcelBuf resp2;
        build_radio_resp_info(resp2, cli.internal_ims_pdn_serial_[0], 0);
        build_setup_dc_result(resp2, 0, 203, 2, 2, "eth99",
                              "2001:db8:ims::3/64", nullptr, nullptr, "fe80::1",
                              "2001:db8:ims::1", 1440);
        resp2.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp2));
        CHECK(!cli.cache_ims_pdn_up_[0] &&
              g_tx.Count(kXmImsBinder, 1u) == 1 && g_tx.items[1].raw_i32[3] == 1,
              "7c: invalid iface eth99 yields Fail-Closed cfm(1)");

        /* already-up path re-verifies bring_up_netdev */
        cli.cache_ims_pdn_up_[0] = true;
        cli.cache_pdp_list_[0].count = 1;
        cli.cache_pdp_list_[0].items[0].cid = 202;
        cli.cache_pdp_list_[0].items[0].active = 2;
        snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan2");
        snprintf(cli.cache_pdp_list_[0].items[0].pcscf_prim, 64, "2001:db8:ims::1");
        ust = {0, -ENODEV, {}};
        cli.dds_hooks_.on_ensure_netdev_up = mock_netdev_up_cb;
        g_tx.Reset();
        send_bearer_notify(cli, 0, 22, 1, "ims");
        CHECK(ust.calls == 1 && !cli.cache_ims_pdn_up_[0] &&
              g_tx.Count(kXmImsBinder, 1u) == 1 && g_tx.items[0].raw_i32[3] == 1,
              "7c: already-up re-verify failure yields cfm(1) and clears cache_ims_pdn_up_");
    }

    /* 7d. action=0 with different aid fail-confirms pending action=1 & preserves non-IMS PDN */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady; cli.cache_radio_[0] = 1;
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        cli.slots_[0].data_profiles_pushed = true;
        snprintf(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");
        cli.cache_pdp_list_[0].count = 1;
        cli.cache_pdp_list_[0].items[0].cid = 101;
        cli.cache_pdp_list_[0].items[0].active = 2;
        snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan1");
        g_tx.Reset();
        send_bearer_notify(cli, 0, 30, 1, "ims");
        g_tx.Reset();
        send_bearer_notify(cli, 0, 31, 0, "ims");
        CHECK(g_tx.Count(kXmImsBinder, 1u) == 2 &&
              g_tx.items[0].raw_i32[1] == 30 && g_tx.items[0].raw_i32[3] == 1 &&
              g_tx.items[1].raw_i32[1] == 31 && g_tx.items[1].raw_i32[3] == 0 &&
              cli.cache_pdp_list_[0].count == 1 && cli.cache_pdp_list_[0].items[0].cid == 101,
              "7d: action=0(aid=31) fail-confirms superseded aid=30 and keeps non-IMS cid=101");
    }

    /* 7e. dataCallListChanged dropping IMS PDN clears cache_ims_pdn_up_ & tears down wwan2 */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady; cli.cache_radio_[0] = 1;
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        cli.slots_[0].data_profiles_pushed = true;
        snprintf(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");
        DownRec dr{};
        cli.dds_hooks_.ctx = &dr;
        cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;
        send_bearer_notify(cli, 0, 40, 1, "ims");
        MockParcelBuf resp;
        build_radio_resp_info(resp, cli.internal_ims_pdn_serial_[0], 0);
        build_setup_dc_result(resp, 0, 202, 2, 2, "wwan2",
                              "2001:db8:ims::2/64", nullptr, nullptr, "fe80::1",
                              "2001:db8:ims::1", 1440);
        resp.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
        MockParcelBuf ind;
        AParcel *p = reinterpret_cast<AParcel *>(&ind);
        mp_write_i32(p, 0); mp_write_i32(p, 1);
        build_setup_dc_result(ind, 0, 101, 2, 2, "wwan1",
                              "198.51.100.10/32", nullptr, nullptr, "198.51.100.1", "", 1500);
        ind.pos = 0;
        cli.handle_data_ind(0, 1u, reinterpret_cast<const AParcel *>(&ind));
        /* R3.1-D: transient drop clears cache_ims_pdn_up_ immediately, defers ensure_netdev_down <12s,
         * and tears down wwan2 once >=12s grace expires. */
        CHECK(!cli.cache_ims_pdn_up_[0] && dr.count == 0,
              "7e: transient drop clears cache_ims_pdn_up_ and defers ensure_netdev_down <12s (dr=%zu)",
              dr.count);
        int64_t armed_t = cli.deferred_netdev_down_[0][0].armed_ms;
        cli.sweep_deferred_netdev_down_at(armed_t + 12000);
        CHECK(dr.count == 1 && dr.Contains("wwan2"),
              "7e: deferred sweep >=12s brings down wwan2 (dr=%zu)", dr.count);
    }

    /* 7f. 12s timeout + 13s coalesced aid orphaned at 20s sweep + late retired S1 tagged ims */
    {
        BridgeHub hub;
        EvtPipe ep;
        CHECK(ep.Open(hub), "7f: ep open");
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady; cli.cache_radio_[0] = 1;
        snprintf(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
        cli.slots_[0].data_profiles_pushed = true;
        snprintf(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");
        g_tx.Reset();
        send_bearer_notify(cli, 0, 50, 1, "ims");
        int32_t s1 = cli.internal_ims_pdn_serial_[0];
        int64_t t0 = cli.internal_ims_pdn_since_ms_[0];
        cli.sweep_pending_ims_bearer_timeouts_at(t0 + 12000);
        send_bearer_notify(cli, 0, 51, 1, "ims");
        cli.pending_ims_bearer_[0].armed_ms = t0 + 13000;
        g_tx.Reset();
        cli.sweep_pending_ims_bearer_timeouts_at(t0 + 20000);
        CHECK(!cli.pending_ims_bearer_[0].pending && cli.internal_ims_pdn_serial_[0] == 0 &&
              g_tx.Count(kXmImsBinder, 1u) == 1 &&
              g_tx.items[0].raw_i32[1] == 51 && g_tx.items[0].raw_i32[3] == 1,
              "7f: 20s sweep retires s1 and fail-confirms orphaned aid=51");
        ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED);
        MockParcelBuf resp;
        build_radio_resp_info(resp, s1, 0);
        build_setup_dc_result(resp, 0, 205, 2, 2, "wwan2",
                              "2001:db8:ims::5/64", nullptr, nullptr, "fe80::1", "", 1440);
        resp.pos = 0;
        cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));
        CHECK(!cli.has_active_non_ims_pdp_locked(0) && cli.cache_ims_pdn_up_[0] &&
              ep.DrainCount(DIJUN_RIL_EVT_DATA_CALL_CHANGED) == 0,
              "7f: late retired S1 tagged ims (not leaked as non-IMS PDN)");
        ep.Close(hub);
    }

    /* 7g. imsBearerInit(code=2) resets stale bearer state, evicts IMS PDN, resets SMS flags */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady;
        cli.cache_ims_pdn_up_[0] = true;
        cli.pending_ims_bearer_[0] = {true, 77, 1, 1000, 99};
        cli.internal_ims_pdn_serial_[0] = 99;
        cli.cache_pdp_list_[0].count = 1;
        cli.cache_pdp_list_[0].items[0].cid = 202;
        cli.cache_pdp_list_[0].items[0].active = 2;
        snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan2");
        snprintf(cli.cache_pdp_list_[0].items[0].pcscf_prim, 64, "2001:db8::1");
        DownRec dr{};
        cli.dds_hooks_.ctx = &dr;
        cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;
        g_tx.Reset();
        MockParcelBuf ind;
        mp_write_i32(reinterpret_cast<AParcel *>(&ind), 0);
        ind.pos = 0;
        cli.handle_xm_ims_ind(0, 2u, reinterpret_cast<const AParcel *>(&ind));
        CHECK(!cli.pending_ims_bearer_[0].pending && !cli.cache_ims_pdn_up_[0] &&
              cli.internal_ims_pdn_serial_[0] == 0 && cli.cache_pdp_list_[0].count == 0 &&
              dr.count == 1 && dr.Contains("wwan2") && g_tx.Count(kXmImsBinder, 41u) == 1,
              "7g: imsBearerInit clears stale IMS state, downs wwan2, and re-arms tx=41");
    }

    /* 7h. release_slot(0) tears down stale wwan*, stops clatd & resets IMS/SMS state */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.api_.ok = true;
        cli.api_.decStrong = mp_dec_strong;
        DownRec dr{};
        int clat_stops = 0;
        cli.dds_hooks_.ctx = &dr;
        cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;
        cli.clat_spawn_hook_ = mock_clat_cb;
        cli.clat_spawn_ctx_ = &clat_stops;
        cli.clat_pid_[0] = -1;
        snprintf(cli.clat_ifname_[0], IFNAMSIZ, "wwan5");
        cli.cache_pdp_list_[0].count = 1;
        cli.cache_pdp_list_[0].items[0].active = 2;
        snprintf(cli.cache_pdp_list_[0].items[0].net_port_name, IFNAMSIZ, "wwan5");
        cli.pending_ims_bearer_[0] = {true, 88, 1, 500, 12};
        cli.internal_ims_pdn_serial_[0] = 12;
        cli.internal_ims_pdn_since_ms_[0] = 500;
        cli.retire_ims_pdn_serial_locked(0, 11);
        cli.xm_imscfg_sms_sent_[0] = 1;
        cli.xm_ims_sms_over_ip_sent_[0] = 1;
        cli.last_ims_reg_err_[0] = 503;
        cli.release_slot(0);
        CHECK(dr.count == 1 && dr.Contains("wwan5") && clat_stops == 1 &&
              !cli.pending_ims_bearer_[0].pending && cli.internal_ims_pdn_since_ms_[0] == 0 &&
              !cli.consume_retired_ims_pdn_serial_locked(0, 11) &&
              cli.xm_imscfg_sms_sent_[0] == -1 && cli.xm_ims_sms_over_ip_sent_[0] == -1 &&
              cli.last_ims_reg_err_[0] == 0,
              "7h: release_slot cleans wwan5, clatd, pending/retired IMS, tri-state SMS & err");
        cli.api_.ok = false;
    }

    /* 7i. IRadioIms updateImsRegistrationInfo never fabricates ims_reg=true when xm_ims present or en=0 */
    {
        BridgeHub hub;
        EvtPipe ep;
        CHECK(ep.Open(hub), "7i: ep open");
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.slots_[0].ims = reinterpret_cast<AIBinder *>(kImsBinder);
        cli.slots_[0].modem = reinterpret_cast<AIBinder *>(kModemBinder);
        cli.cache_sim_[0] = kSimReady;
        g_tx.Reset();
        cli.ensure_ims_pdn_and_reg(0);
        CHECK(g_tx.Count(kImsBinder, 2u) == 0 && g_tx.Count(kImsBinder, 4u) == 0 &&
              cli.internal_ims_reg_serial_[0] == 0,
              "7i: ensure_ims_pdn_and_reg skips IRadioIms tx when xm_ims present");

        cli.internal_ims_reg_serial_[0] = 333;
        MockParcelBuf ir;
        build_radio_resp_info(ir, 333, 0);
        ir.pos = 0;
        cli.handle_ims_resp(0, 2u, reinterpret_cast<const AParcel *>(&ir));
        CHECK(!cli.cache_ims_reg_[0],
              "7i: internal IRadioIms resp(err=0) does NOT fabricate ims_reg=true when xm_ims present");

        /* SET_SWITCH(en=false) fail-confirms pending bearer & reverts tx=44/tx=41 */
        cli.cache_ims_reg_[0] = true;
        cli.cache_ims_sms_cfg_[0] = 1;
        cli.xm_ims_sms_over_ip_sent_[0] = 1;
        cli.xm_imscfg_sms_sent_[0] = 1;
        cli.pending_ims_bearer_[0] = {true, 61, 1, 1000, 77};
        g_tx.Reset();
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 10, 3001, 0};
        sm.value0 = 0;
        struct dijun_sc_hdr40 hdr {};
        hdr.opcode = DIJUN_RIL_OP_IMS_SET_SWITCH;
        hdr.seq_id = 1;
        hdr.payload_len = sizeof(sm);
        bool fb = false;
        (void)cli.Dispatch(ep.sv[0], hdr, reinterpret_cast<const uint8_t *>(&sm), &fb);
        CHECK(!cli.cache_ims_reg_[0] && !cli.pending_ims_bearer_[0].pending &&
              g_tx.Count(kXmImsBinder, 1u) == 1 && g_tx.items[0].raw_i32[1] == 61 &&
              g_tx.items[0].raw_i32[3] == 1 &&
              g_tx.Count(kXmImsBinder, 44u) == 1 && g_tx.Count(kXmImsBinder, 41u) == 1,
              "7i: IMS_SET_SWITCH(en=0) fail-confirms pending aid=61 and reverts SMS domain");

        /* Non-xm_ims pending SET_SWITCH(en=false) response must NOT broadcast ims_reg=true */
        cli.slots_[0].xm_ims = nullptr;
        cli.cache_ims_reg_[0] = false;
        int32_t sw_ser = cli.alloc_pending(ep.sv[0], hdr, reinterpret_cast<const uint8_t *>(&sm),
                                           0, 3001, 11, false);
        MockParcelBuf ir2;
        build_radio_resp_info(ir2, sw_ser, 0);
        ir2.pos = 0;
        cli.handle_ims_resp(0, 2u, reinterpret_cast<const AParcel *>(&ir2));
        CHECK(!cli.cache_ims_reg_[0],
              "7i: pending IRadioIms resp for en=false does NOT fabricate ims_reg=true");
        ep.Close(hub);
    }

    /* 7j. Transient tx=41/tx=44 -EPIPE rollback + cold maybe_check_nas_sms_auto sends tx=41 */
    {
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.cache_sim_[0] = kSimReady; cli.cache_ims_reg_[0] = true; cli.cache_ims_sms_cfg_[0] = 1;
        g_tx.Reset();
        g_tx.fail_xm_tx41.store(1, std::memory_order_release);
        cli.sync_xm_ims_sms_domain(0, false);
        CHECK(cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == -1,
              "7j: tx=41 -EPIPE rolls back only xm_imscfg_sms_sent_ to -1");
        g_tx.Reset();
        cli.sync_xm_ims_sms_domain(0, false);
        CHECK(g_tx.Count(kXmImsBinder, 44u) == 0 && g_tx.Count(kXmImsBinder, 41u) == 1 &&
              cli.xm_imscfg_sms_sent_[0] == 1,
              "7j: subsequent sync retries only failed tx=41");

        BridgeHub hub2;
        AidlRadioV3Client cli2(&hub2);
        init_mock_cli(cli2, &hub2);
        cli2.ims_try_start_ms_[0] = 1000; cli2.cache_cs_valid_[0] = false;
        g_tx.Reset();
        cli2.maybe_check_nas_sms_auto(0, 20000);
        CHECK(g_tx.Count(kXmImsBinder, 44u) == 1 && g_tx.Count(kXmImsBinder, 41u) == 1 &&
              cli2.xm_imscfg_sms_sent_[0] == 0,
              "7j: cold maybe_check_nas_sms_auto sends both tx=44 and tx=41(sms=0)");
    }

    /* 7k. Dual-SIM SmsDedupRing slot isolation */
    {
        BridgeHub hub;
        EvtPipe ep;
        CHECK(ep.Open(hub), "7k: ep open");
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.slots_[1].messaging = reinterpret_cast<AIBinder *>(kMsgBinder);
        uint8_t pdu[12] = {0x00, 0x44, 0x05, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x08, 0x26, 0x12, 0xD7};
        auto send_on = [&](int sl) {
            MockParcelBuf pb;
            mp_write_i32(reinterpret_cast<AParcel *>(&pb), 0);
            mp_write_byte_arr(pb, pdu, sizeof(pdu));
            pb.pos = 0;
            cli.handle_msg_ind(sl, 4u, reinterpret_cast<const AParcel *>(&pb));
        };
        send_on(0);
        send_on(1);
        g_tx.Reset();
        send_on(1);
        CHECK(cli.sms_rx_gsm_[0] == 1 && cli.sms_rx_gsm_[1] == 1 &&
              cli.sms_dup_auto_ack_[1] == 1 && g_tx.Count(kMsgBinder, 3u) == 1,
              "7k: identical PDU delivered independently on slot0 & slot1; repeat on slot1 dup-ACKed");
        ep.Close(hub);
    }

    /* 7l. read_nullable_parcelable_begin null-advance preserves CDMA SMS bearer_data */
    {
        BridgeHub hub;
        EvtPipe ep;
        CHECK(ep.Open(hub), "7l: ep open");
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS);
        send_cdma_sms_ind(cli, false, 4098, 0x71);
        send_cdma_sms_ind(cli, false, 4098, 0x72);
        CHECK(ep.DrainCount(DIJUN_RIL_EVT_NEW_CDMA_SMS) == 2 && cli.sms_rx_gsm_[0] == 2,
              "7l: distinct CDMA SMS bearer bytes (0x71 vs 0x72) with null addr/subaddr NOT collapsed");
        ep.Close(hub);
    }

    /* 7m. Concurrent 4-writer + 1-reader write_ril_status_snapshot atomicity (0 zero/corrupt reads) */
    {
        char td[256]{};
        CHECK(make_portable_tmpdir(td, sizeof(td), "r3_fix_e_race"), "7m: tmpdir");
        char sp[320]{};
        snprintf(sp, sizeof(sp), "%s/ril_bridge.status", td);
        setenv("DIJUN_RIL_STATUS_PATH", sp, 1);
        BridgeHub hub;
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        cli.write_ril_status_snapshot(true);
        StatusReaderArg ra{};
        ra.path = sp;
        pthread_t rt{}, wt[4]{};
        CHECK(pthread_create(&rt, nullptr, status_reader_worker, &ra) == 0, "7m: start reader");
        for (int k = 0; k < 4; ++k) {
            CHECK(pthread_create(&wt[k], nullptr, status_writer_worker, &cli) == 0, "7m: start writer");
        }
        for (int k = 0; k < 4; ++k) pthread_join(wt[k], nullptr);
        ra.stop.store(1, std::memory_order_release);
        pthread_join(rt, nullptr);
        CHECK(ra.zeros.load() == 0 && ra.corrupt.load() == 0,
              "7m: concurrent status snapshot atomic (reads=%d zero=%d corrupt=%d)",
              ra.reads.load(), ra.zeros.load(), ra.corrupt.load());
        (void)unlink(sp);
        (void)rmdir(td);
        unsetenv("DIJUN_RIL_STATUS_PATH");
    }

    /* 7n. dijun_ril_diag_write_file concurrent 256KiB rotation + non-truncating mirror + O_NOFOLLOW */
    {
        char td[256]{};
        CHECK(make_portable_tmpdir(td, sizeof(td), "r3_fix_e_diag"), "7n: tmpdir");
        char rot_p[320]{}, mir_p[320]{}, sym_p[320]{}, tgt_p[320]{};
        snprintf(rot_p, sizeof(rot_p), "%s/ril_bridge_diag.log", td);
        snprintf(mir_p, sizeof(mir_p), "%s/sidecar_diag.log", td);
        snprintf(tgt_p, sizeof(tgt_p), "%s/real_target.txt", td);
        snprintf(sym_p, sizeof(sym_p), "%s/symlink_diag.log", td);

        pthread_t dt[4]{};
        DiagRotArg dargs[4] = {{rot_p, 0}, {rot_p, 1}, {rot_p, 2}, {rot_p, 3}};
        for (int k = 0; k < 4; ++k) {
            CHECK(pthread_create(&dt[k], nullptr, diag_rot_worker, &dargs[k]) == 0, "7n: start diag w");
        }
        for (int k = 0; k < 4; ++k) pthread_join(dt[k], nullptr);
        struct stat st{};
        CHECK(stat(rot_p, &st) == 0 && st.st_size > 0 && st.st_size <= (256 * 1024 + 4096),
              "7n: rotating diag log bounded <=256KiB (size=%lld)", (long long)st.st_size);
        FILE *rf = fopen(rot_p, "r");
        char first_line[128]{};
        if (rf) { (void)fgets(first_line, sizeof(first_line), rf); fclose(rf); }
        CHECK(strstr(first_line, "[LOG-ROTATE] wrapped at 256KiB") != nullptr,
              "7n: rotated file begins cleanly with LOG-ROTATE marker");

        /* Mirror (allow_rotate=false) stops at 256KiB without wiping boot header */
        int mfd = open(mir_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(mfd >= 0, "7n: create mirror file");
        if (mfd >= 0) {
            const char *hdr_s = "[sidecar_init] BOOT_HEADER_KEEP\n";
            (void)dijun_ril_write_all_fd(mfd, hdr_s, strlen(hdr_s));
            (void)ftruncate(mfd, 256 * 1024);
            close(mfd);
        }
        const char *extra = "[dijun_ril_bridge] I: drop-me\n";
        CHECK(!dijun_ril_diag_write_file(mir_p, extra, strlen(extra), false),
              "7n: non-truncating mirror skips once >=256KiB");
        FILE *mf = fopen(mir_p, "r");
        char mhdr[64]{};
        if (mf) { (void)fgets(mhdr, sizeof(mhdr), mf); fclose(mf); }
        CHECK(strstr(mhdr, "BOOT_HEADER_KEEP") != nullptr,
              "7n: shared sidecar_diag.log boot header preserved intact");

        /* Symlink rejected via O_NOFOLLOW */
        CHECK(symlink(tgt_p, sym_p) == 0, "7n: create symlink");
        CHECK(!dijun_ril_diag_write_file(sym_p, extra, strlen(extra), true),
              "7n: O_NOFOLLOW rejects symlink diag target");
        CHECK(stat(tgt_p, &st) != 0, "7n: symlink target file not created");

        (void)unlink(rot_p); (void)unlink(mir_p); (void)unlink(sym_p); (void)unlink(tgt_p);
        (void)rmdir(td);
    }

    printf("[PASS] Suite 7: Adversarial hardening regressions (7a..7n)\n");
}

int main(void)
{
    int fd_before = count_open_fds();
    run_suite1_vendor_ims_abi();
    run_suite2_phy_chnl_suppression();
    run_suite3_pdp_dedup_ia_and_teardown();
    run_suite4_deferred_ims_bearer_confirm();
    run_suite5_sms_imscfg_and_dup_ack();
    run_suite6_status_pii_and_tsan();
    run_suite7_adversarial_hardening();
    DijunRilVendorShutdown();
    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after, "fd leak check: before=%d after=%d", fd_before, fd_after);

    printf("SUMMARY: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
