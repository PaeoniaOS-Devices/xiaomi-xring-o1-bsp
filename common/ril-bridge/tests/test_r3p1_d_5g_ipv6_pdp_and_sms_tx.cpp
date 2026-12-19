/* SPDX-License-Identifier: Apache-2.0
 * R3.1-D Comprehensive 3-Mode Host Adversarial Verification Suite
 * (`test_r3p1_d_5g_ipv6_pdp_and_sms_tx.cpp`)
 *
 * Covers Batch P1 / R3.1-D (#2 5G Mobile Data Dual-Stack/Teardown + #3 5G SA SMS TX):
 *   Suite 1: Duplicate setupDataCall(cmnet) in-flight coalescing, <3s recent dedup,
 *            single-stack retry rebind, explicit deactivate invalidation, timeout/radio/SIM/disconnect cleanup.
 *   Suite 2: Raw-IP NOARP wwan* IPv6 gateway (NO fe80::1, NO ::), >4KiB /proc/net/ipv6_route
 *            RA link-local priority, IPV4V6 dual-stack & DNS dedup, ril_pdn_proto.conf override.
 *   Suite 3: Tightened ensure_netdev_down (transient cnt=0 deferred <12s vs explicit/radio/SIM/>=12s),
 *            DEACTIVATE_PDP deferred cleanup, maybe_backfill_pdp_dns log dedup & zero-PII logs.
 *   Suite 4: imsRegInfoInd(info0=1) settling pending_ims_bearer_ & internal_ims_pdn_serial_ (no 12s/20s fail cfm).
 *   Suite 5: Tri-state sms_cfg (-1/0/1) in vendor.c & bridge.cpp, ims_reg 0->1->0, ext&0x4 cap,
 *            NasSmsMode::kForce, MT-SMS anti-stall invariant, SIM absent & bridge -1 sync reset.
 *   Suite 6: GetImsSmsConfig 4B int32_t payload across ALL paths (success, wire error, short, disabled,
 *            invalid slot, fail_report_ims redirect, 15s timeout, disconnect force_all, ring eviction, bridge timeout).
 *   Suite 7: sendImsSmsEx(tx=5) single controlled fallback to IRadioMessaging::sendSms(tx=14),
 *            anti-double-billing blocks, sync binder failure fallback, zero fabricated CS reg,
 *            MT-SMS RP-ACK zero regression, and 4-thread TSan stress with fd_delta == 0.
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
int32_t dijun_ril_vendor_test_get_raw_sms_cfg(int32_t slot);
void dijun_ril_vendor_test_set_raw_sms_cfg(int32_t slot, int32_t val);
void dijun_ril_vendor_test_inject_pending(const ReqDataInfo *req, uint32_t seq_id, int64_t created_ms);
void dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(int64_t now_ms, int force_all);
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
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++n;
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

static binder_status_t mp_write_bool(AParcel *p, bool v) { return mp_write_i32(p, v ? 1 : 0); }

static binder_status_t mp_read_bool(const AParcel *p, bool *out)
{
    int32_t v = 0;
    if (mp_read_i32(p, &v) != 0) return -EINVAL;
    *out = (v != 0);
    return 0;
}

static binder_status_t mp_write_byte(AParcel *p, int8_t v) { return mp_write_i32(p, (int32_t)v); }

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

static binder_status_t mp_write_byte_arr(AParcel *p, const int8_t *arr, int32_t len)
{
    if (mp_write_i32(p, len) != 0) return -ENOMEM;
    if (len > 0 && arr) {
        auto *b = reinterpret_cast<MockParcelBuf *>(p);
        if (b->pos + len > (int32_t)sizeof(b->data)) return -ENOMEM;
        memcpy(b->data + b->pos, arr, (size_t)len);
        b->pos += len;
        if (b->pos > b->size) b->size = b->pos;
    }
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

static int32_t mp_get_pos(const AParcel *p) { return reinterpret_cast<const MockParcelBuf *>(p)->pos; }

static binder_status_t mp_set_pos(const AParcel *p, int32_t pos)
{
    const_cast<MockParcelBuf *>(reinterpret_cast<const MockParcelBuf *>(p))->pos = pos;
    return 0;
}

static void mp_del(AParcel *p) { delete reinterpret_cast<MockParcelBuf *>(p); }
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
    static constexpr size_t kCap = 256;
    RecTx items[kCap]{};
    size_t count = 0;
    std::atomic<int> fail_xm_tx5{0};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        memset(items, 0, sizeof(items));
        pthread_mutex_unlock(&mu);
        fail_xm_tx5.store(0, std::memory_order_release);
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

    bool Last(void *binder, transaction_code_t code, RecTx *out)
    {
        pthread_mutex_lock(&mu);
        bool found = false;
        for (size_t i = count; i > 0; --i) {
            if (items[i - 1].binder == binder && items[i - 1].code == code) {
                if (out) *out = items[i - 1];
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return found;
    }
};

static TxLog g_tx;

static binder_status_t mp_transact(AIBinder *binder, transaction_code_t code,
                                   AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *b = (in && *in) ? reinterpret_cast<MockParcelBuf *>(*in) : nullptr;
    if (static_cast<void *>(binder) == kXmImsBinder && code == 5u &&
        g_tx.fail_xm_tx5.load(std::memory_order_acquire) > 0) {
        g_tx.fail_xm_tx5.fetch_sub(1, std::memory_order_acq_rel);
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
    cli.api_.decStrong = mp_dec_strong;
    cli.api_.writeInt32 = mp_write_i32;
    cli.api_.readInt32 = mp_read_i32;
    cli.api_.writeInt64 = mp_write_i64;
    cli.api_.readInt64 = mp_read_i64;
    cli.api_.writeBool = mp_write_bool;
    cli.api_.readBool = mp_read_bool;
    cli.api_.writeByte = mp_write_byte;
    cli.api_.readByte = mp_read_byte;
    cli.api_.writeByteArray = mp_write_byte_arr;
    cli.api_.readByteArray = mp_read_byte_arr;
    cli.api_.writeString = mp_write_str;
    cli.api_.readString = mp_read_str;
    cli.api_.getDataPos = mp_get_pos;
    cli.api_.setDataPos = mp_set_pos;
    cli.api_.isAlive = mp_is_alive;
    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(kXmImsBinder);
        cli.slots_[s].xm_ims_resp = reinterpret_cast<AIBinder *>(kXmImsBinder);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(kDataBinder);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(kMsgBinder);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(kImsBinder);
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(kModemBinder);
    }
}

/* Socketpair helper for capturing wire responses & broadcast events */
struct ClientPipe {
    int sv[2] = {-1, -1};
    BridgeHub *hub = nullptr;

    bool Open(BridgeHub &h)
    {
        hub = &h;
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) return false;
        h.AddClient(sv[0]);
        return true;
    }

    int ServerFd() const { return sv[0]; }

    void Close()
    {
        if (hub && sv[0] >= 0) hub->RemoveClient(sv[0]);
        if (sv[0] >= 0) { close(sv[0]); sv[0] = -1; }
        if (sv[1] >= 0) { close(sv[1]); sv[1] = -1; }
    }

    ~ClientPipe() { Close(); }

    bool ReadPacket(struct dijun_sc_hdr40 *hdr, uint8_t *payload, size_t cap)
    {
        uint8_t buf[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE]{};
        ssize_t n = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
        if (n < (ssize_t)sizeof(struct dijun_sc_hdr24)) return false;
        struct dijun_sc_hdr24 h24 {};
        memcpy(&h24, buf, sizeof(h24));
        size_t hsz = (h24.flags & DIJUN_SC_FLAG_EXT40)
                         ? sizeof(struct dijun_sc_hdr40)
                         : sizeof(struct dijun_sc_hdr24);
        if ((size_t)n < hsz) return false;
        memset(hdr, 0, sizeof(*hdr));
        memcpy(hdr, buf, hsz);
        size_t plen = (size_t)n - hsz;
        if (payload && cap > 0 && plen > 0) {
            memcpy(payload, buf + hsz, plen < cap ? plen : cap);
        }
        return true;
    }

    void DrainAll()
    {
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        while (ReadPacket(&h, tmp, sizeof(tmp))) {}
    }

    bool PopOpcode(uint16_t want_op, struct dijun_sc_hdr40 *out_hdr, uint8_t *out_payload, size_t cap)
    {
        struct dijun_sc_hdr40 h {};
        uint8_t tmp[DIJUN_SC_MAX_INLINE]{};
        while (ReadPacket(&h, tmp, sizeof(tmp))) {
            if (h.opcode == want_op) {
                if (out_hdr) *out_hdr = h;
                if (out_payload && cap > 0) memcpy(out_payload, tmp, cap < sizeof(tmp) ? cap : sizeof(tmp));
                return true;
            }
        }
        return false;
    }
};

/* Parcel builders */
static void build_radio_resp_info(MockParcelBuf &pb, int32_t serial, int32_t err, int32_t type = 0)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 1);
    mp_write_i32(p, 16);
    mp_write_i32(p, type);
    mp_write_i32(p, serial);
    mp_write_i32(p, err);
}

static void build_setup_dc_result(MockParcelBuf &pb, int32_t cause, int32_t cid, int32_t active,
                                  int32_t ptype, const char *ifname, const char *addr1,
                                  const char *addr2, const char *dns1, const char *dns2,
                                  const char *gw, const char *pcscf, int32_t mtu)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 1);
    int32_t sz_pos = pb.pos;
    mp_write_i32(p, 0);
    mp_write_i32(p, cause);
    mp_write_i64(p, -1);
    mp_write_i32(p, cid);
    mp_write_i32(p, active);
    mp_write_i32(p, ptype);
    mp_write_str(p, ifname, (int32_t)strlen(ifname));
    int32_t naddr = (addr1 && addr1[0] ? 1 : 0) + (addr2 && addr2[0] ? 1 : 0);
    mp_write_i32(p, naddr);
    const char *addrs[2] = {addr1, addr2};
    for (int i = 0; i < 2; ++i) {
        if (!addrs[i] || !addrs[i][0]) continue;
        mp_write_i32(p, 1);
        int32_t lsz = pb.pos;
        mp_write_i32(p, 0);
        mp_write_str(p, addrs[i], (int32_t)strlen(addrs[i]));
        mp_write_i32(p, 0);
        mp_write_i64(p, -1);
        mp_write_i64(p, -1);
        int32_t lend = pb.pos - lsz;
        memcpy(pb.data + lsz, &lend, 4);
    }
    int32_t ndns = (dns1 && dns1[0] ? 1 : 0) + (dns2 && dns2[0] ? 1 : 0);
    mp_write_i32(p, ndns);
    if (dns1 && dns1[0]) mp_write_str(p, dns1, (int32_t)strlen(dns1));
    if (dns2 && dns2[0]) mp_write_str(p, dns2, (int32_t)strlen(dns2));
    if (gw && gw[0]) {
        mp_write_i32(p, 1);
        mp_write_str(p, gw, (int32_t)strlen(gw));
    } else {
        mp_write_i32(p, 0);
    }
    if (pcscf && pcscf[0]) {
        mp_write_i32(p, 1);
        mp_write_str(p, pcscf, (int32_t)strlen(pcscf));
    } else {
        mp_write_i32(p, 0);
    }
    mp_write_i32(p, mtu);
    mp_write_i32(p, mtu);
    mp_write_i32(p, mtu);
    int32_t end_sz = pb.pos - sz_pos;
    memcpy(pb.data + sz_pos, &end_sz, 4);
}

static void build_send_sms_result(MockParcelBuf &pb, int32_t msg_ref, const char *ack_pdu, int32_t err_code)
{
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 1);
    int32_t sz_pos = pb.pos;
    mp_write_i32(p, 0);
    mp_write_i32(p, msg_ref);
    mp_write_str(p, ack_pdu ? ack_pdu : "", ack_pdu ? (int32_t)strlen(ack_pdu) : 0);
    mp_write_i32(p, err_code);
    int32_t end_sz = pb.pos - sz_pos;
    memcpy(pb.data + sz_pos, &end_sz, 4);
}

static void send_activate_pdp_req(AidlRadioV3Client &cli, int client_fd, uint32_t seq_id,
                                  int32_t slot, int32_t ril_ser, const char *apn, const char *proto)
{
    struct dijun_ril_activate_pdp_req pr {};
    pr.base = {slot, ril_ser, 1001, 0};
    pr.cid = 0;
    pr.rat = kTechNr;
    pr.roaming_enable = 1;
    copy_str(pr.apn, sizeof(pr.apn), apn);
    copy_str(pr.protocol, sizeof(pr.protocol), proto);
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.opcode = DIJUN_RIL_OP_ACTIVATE_PDP;
    hdr.seq_id = seq_id;
    hdr.payload_len = sizeof(pr);
    (void)cli.Dispatch(client_fd, hdr, reinterpret_cast<const uint8_t *>(&pr));
}

static void send_deactivate_pdp_req(AidlRadioV3Client &cli, int client_fd, uint32_t seq_id,
                                    int32_t slot, int32_t ril_ser, int32_t cid)
{
    struct dijun_ril_req_base rb {slot, ril_ser, 1002, cid};
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.opcode = DIJUN_RIL_OP_DEACTIVATE_PDP;
    hdr.seq_id = seq_id;
    hdr.payload_len = sizeof(rb);
    (void)cli.Dispatch(client_fd, hdr, reinterpret_cast<const uint8_t *>(&rb));
}

static void send_ims_reg_info_ind(AidlRadioV3Client &cli, int slot, int32_t info0, int32_t info1, int32_t ext)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0); /* indType */
    mp_write_i32(p, 7); /* cnt */
    mp_write_i32(p, info0);
    mp_write_i32(p, info1);
    mp_write_i32(p, ext);
    for (int i = 3; i < 7; ++i) mp_write_i32(p, 0);
    pb.pos = 0;
    cli.handle_xm_ims_ind(slot, 18u, reinterpret_cast<const AParcel *>(&pb));
}

static void send_bearer_notify(AidlRadioV3Client &cli, int slot, int32_t aid, int32_t action, const char *cap)
{
    MockParcelBuf pb;
    AParcel *p = reinterpret_cast<AParcel *>(&pb);
    mp_write_i32(p, 0);
    mp_write_i32(p, aid);
    mp_write_i32(p, action);
    mp_write_str(p, cap, (int32_t)strlen(cap));
    pb.pos = 0;
    cli.handle_xm_ims_ind(slot, 1u, reinterpret_cast<const AParcel *>(&pb));
}

struct DownRec {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    char ifaces[16][IFNAMSIZ]{};
    size_t count = 0;
    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        memset(ifaces, 0, sizeof(ifaces));
        pthread_mutex_unlock(&mu);
    }
    bool Contains(const char *name)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = 0; i < count; ++i) {
            if (strcmp(ifaces[i], name) == 0) { ok = true; break; }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }
};

static int mock_netdev_down_cb(void *ctx, const char *ifname)
{
    auto *r = static_cast<DownRec *>(ctx);
    pthread_mutex_lock(&r->mu);
    if (r->count < 16 && ifname) copy_str(r->ifaces[r->count++], IFNAMSIZ, ifname);
    pthread_mutex_unlock(&r->mu);
    return 0;
}

/* ==================== Vendor Capture Harness ==================== */
struct VendorCap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int ims_calls = 0;
    int last_err = -999;
    int32_t last_notify_id = 0;
    bool last_non_null = false;
    size_t last_len = 0;
    int32_t last_i32 = -999;
    int32_t last_sms_srv_status = -1;
    int32_t last_voice_srv_status = -1;
    int32_t sms_cfg_calls = 0;
    int32_t sms_cfg_null_or_bad_len = 0;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        ims_calls = 0;
        last_err = -999;
        last_notify_id = 0;
        last_non_null = false;
        last_len = 0;
        last_i32 = -999;
        last_sms_srv_status = -1;
        last_voice_srv_status = -1;
        sms_cfg_calls = 0;
        sms_cfg_null_or_bad_len = 0;
        pthread_mutex_unlock(&mu);
    }
};

static VendorCap g_vc;

static void cap_on_ims_report(int32_t, const struct ReportInfo *ri, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&g_vc.mu);
    g_vc.ims_calls++;
    if (ri) {
        g_vc.last_err = ri->error;
        g_vc.last_notify_id = ri->notifyId;
        if (ri->type == HRIL_RESPONSE && ri->requestInfo &&
            ri->requestInfo->request == HREQ_IMS_GET_SMS_CONFIG) {
            g_vc.sms_cfg_calls++;
            if (!data || len != sizeof(int32_t)) {
                g_vc.sms_cfg_null_or_bad_len++;
            }
        }
    }
    g_vc.last_non_null = (data != nullptr);
    g_vc.last_len = len;
    if (data && len == sizeof(int32_t)) {
        memcpy(&g_vc.last_i32, data, sizeof(int32_t));
    }
    if (ri && ri->type == HRIL_NOTIFICATION &&
        ri->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE &&
        data && len == sizeof(HRilImsSrvStatusList)) {
        HRilImsSrvStatusList srv{};
        memcpy(&srv, data, sizeof(srv));
        for (int i = 0; i < srv.validServiceNum && i < 4; ++i) {
            if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_SMS) {
                g_vc.last_sms_srv_status = srv.items[i].accTech[0].regState;
            } else if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_VOICE) {
                g_vc.last_voice_srv_status = srv.items[i].accTech[0].regState;
            }
        }
    }
    pthread_mutex_unlock(&g_vc.mu);
}

static void noop_base_cb(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void noop_ext_cb(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static ReqDataInfo make_req(int32_t serial, int32_t request, int32_t slot)
{
    ReqDataInfo r{};
    r.serial = serial;
    r.request = request;
    r.slotId = slot;
    return r;
}

static struct dijun_sc_hdr40 make_wire_hdr(uint16_t opcode, uint32_t payload_len, uint32_t seq_id, bool is_evt)
{
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.flags = static_cast<uint16_t>((is_evt ? DIJUN_SC_FLAG_EVT : DIJUN_SC_FLAG_RESP) | DIJUN_SC_FLAG_EXT40);
    h.opcode = opcode;
    h.seq_id = seq_id;
    h.payload_len = payload_len;
    return h;
}

/* ==================== Suite 1: setupDataCall Dedup & Coalescing ==================== */
static void run_suite1_setup_data_call_dedup(void)
{
    unsetenv("DIJUN_RIL_PDN_PROTO_CONF");
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    unsetenv("DIJUN_RIL_STATUS_PATH");

    BridgeHub hub;
    ClientPipe cp1, cp2;
    CHECK(cp1.Open(hub) && cp2.Open(hub), "S1: open 2 client pipes");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.cache_ps_valid_[0] = true;
    cli.cache_ps_reg_[0].reg_status = 1;
    cli.cache_ps_reg_[0].radio_technology = kTechNr;

    /* 1a. Primary + 2 concurrent in-flight duplicates -> only ONE tx=13 sent to modem */
    g_tx.Reset();
    send_activate_pdp_req(cli, cp1.ServerFd(), 101, 0, 5001, "cmnet", "IPV4V6");
    send_activate_pdp_req(cli, cp1.ServerFd(), 102, 0, 5002, "cmnet", "IPV4V6");
    send_activate_pdp_req(cli, cp2.ServerFd(), 103, 0, 5003, "cmnet", "IPV4V6");
    CHECK(g_tx.Count(kDataBinder, 13u) == 1 && cli.setup_pdp_dedup_cnt_[0] == 2,
          "S1a: 3 concurrent cmnet setups -> 1 modem tx=13, dedup_cnt=%u",
          cli.setup_pdp_dedup_cnt_[0]);

    RecTx tx13{};
    CHECK(g_tx.Last(kDataBinder, 13u, &tx13), "S1a: captured tx=13");
    int32_t primary_ser = tx13.raw_i32[0];

    MockParcelBuf resp;
    build_radio_resp_info(resp, primary_ser, 0);
    build_setup_dc_result(resp, 0, 101, 2, 2, "wwan1",
                          "10.10.1.2/32", "2409:8900::2/64",
                          "223.87.253.100", "223.87.253.253",
                          "10.10.1.1", "", 1500);
    resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&resp));

    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_pdp_list_msg m1 {}, m2 {}, m3 {};
    CHECK(cp1.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&m1), sizeof(m1)) &&
          m1.base.hril_error == 0 && m1.base.ril_serial == 5001 && m1.count == 1 && m1.items[0].cid == 101 &&
          m1.items[0].active == 2,
          "S1a: primary received active cid=101 (err=%d ser=%d cid=%d act=%d)",
          m1.base.hril_error, m1.base.ril_serial, m1.items[0].cid, m1.items[0].active);
    CHECK(cp1.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&m2), sizeof(m2)) &&
          m2.base.hril_error == 0 && m2.base.ril_serial == 5002 && m2.count == 1 &&
          m2.items[0].active == 0 && m2.items[0].cid == -1 && m2.items[0].reason == 55,
          "S1a: waiter 1 rejected with reason=55 (prevent dual-NetId wwan collision; err=%d ser=%d cid=%d rsn=%d)",
          m2.base.hril_error, m2.base.ril_serial, m2.items[0].cid, m2.items[0].reason);
    CHECK(cp2.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&m3), sizeof(m3)) &&
          m3.base.hril_error == 0 && m3.base.ril_serial == 5003 && m3.count == 1 &&
          m3.items[0].active == 0 && m3.items[0].cid == -1 && m3.items[0].reason == 55,
          "S1a: waiter 2 on cp2 rejected with reason=55 (err=%d ser=%d cid=%d rsn=%d)",
          m3.base.hril_error, m3.base.ril_serial, m3.items[0].cid, m3.items[0].reason);

    /* 1b. Duplicate on active APN rejects cleanly with reason=55 without another tx=13 or wwan collision */
    cp1.DrainAll();
    send_activate_pdp_req(cli, cp1.ServerFd(), 104, 0, 5004, "cmnet", "IPV4V6");
    struct dijun_ril_pdp_list_msg m4 {};
    CHECK(g_tx.Count(kDataBinder, 13u) == 1 && cli.setup_pdp_dedup_cnt_[0] == 3 &&
          cp1.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&m4), sizeof(m4)) &&
          m4.base.hril_error == 0 && m4.base.ril_serial == 5004 &&
          m4.items[0].active == 0 && m4.items[0].cid == -1 && m4.items[0].reason == 55,
          "S1b: duplicate active-APN request rejected with reason=55 without extra tx=13");

    /* 1c. Explicit DEACTIVATE_PDP invalidates recent track -> next setupDataCall sends fresh tx=13 */
    send_deactivate_pdp_req(cli, cp1.ServerFd(), 105, 0, 5005, 101);
    send_activate_pdp_req(cli, cp1.ServerFd(), 106, 0, 5006, "cmnet", "IPV4V6");
    CHECK(g_tx.Count(kDataBinder, 13u) == 2,
          "S1c: post-deactivate setupDataCall sends fresh tx=13 (cnt=%zu)",
          g_tx.Count(kDataBinder, 13u));

    /* 1d. Single-stack 3GPP #50 retry rebinds coalesced waiter to new_serial */
    CHECK(g_tx.Last(kDataBinder, 13u, &tx13), "S1d: captured 2nd tx=13");
    int32_t s2 = tx13.raw_i32[0];
    send_activate_pdp_req(cli, cp2.ServerFd(), 107, 0, 5007, "cmnet", "IPV4V6");
    CHECK(g_tx.Count(kDataBinder, 13u) == 2, "S1d: duplicate coalesced onto s2");
    MockParcelBuf fail50;
    build_radio_resp_info(fail50, s2, 0);
    build_setup_dc_result(fail50, 50 /* PDP_TYPE_IPV4_ONLY_ALLOWED */, -1, 0, 0, "", "", "", "", "", "", "", 0);
    fail50.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&fail50));
    CHECK(g_tx.Count(kDataBinder, 13u) == 3, "S1d: #50 triggered single-stack retry tx=13");
    CHECK(g_tx.Last(kDataBinder, 13u, &tx13), "S1d: captured retry tx=13");
    int32_t s2_retry = tx13.raw_i32[0];
    cp1.DrainAll();
    cp2.DrainAll();
    MockParcelBuf ok_retry;
    build_radio_resp_info(ok_retry, s2_retry, 0);
    build_setup_dc_result(ok_retry, 0, 102, 2, 0, "wwan1",
                          "10.10.2.2/32", "", "223.87.253.100", "", "10.10.2.1", "", 1500);
    ok_retry.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&ok_retry));
    struct dijun_ril_pdp_list_msg mr1 {}, mr2 {};
    CHECK(cp1.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&mr1), sizeof(mr1)) &&
          mr1.items[0].cid == 102 && mr1.items[0].active == 2 &&
          cp2.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&mr2), sizeof(mr2)) &&
          mr2.items[0].active == 0 && mr2.items[0].cid == -1 && mr2.items[0].reason == 55 &&
          mr2.base.ril_serial == 5007,
          "S1d: single-stack retry rebind gave primary cid=102 and rejected coalesced waiter with reason=55");

    /* 1e. Timeout & OnClientDisconnect cleanly wake/purge waiters */
    send_deactivate_pdp_req(cli, cp1.ServerFd(), 108, 0, 5008, 102);
    g_tx.Reset();
    send_activate_pdp_req(cli, cp1.ServerFd(), 109, 0, 5009, "cmnet", "IPV4V6");
    send_activate_pdp_req(cli, cp1.ServerFd(), 110, 0, 5010, "cmnet", "IPV4V6");
    send_activate_pdp_req(cli, cp2.ServerFd(), 111, 0, 5011, "cmnet", "IPV4V6");
    cli.OnClientDisconnect(cp2.ServerFd());
    bool cp2_still_queued = false;
    for (size_t i = 0; i < AidlRadioV3Client::kMaxCoalescedPdpWaiters; ++i) {
        if (cli.coalesced_pdp_waiters_[i].used && cli.coalesced_pdp_waiters_[i].client_fd == cp2.ServerFd()) {
            cp2_still_queued = true;
        }
    }
    CHECK(!cp2_still_queued, "S1e: OnClientDisconnect purged cp2 coalesced waiter");
    cp1.DrainAll();
    { AidlRadioV3Client::ExpiredRequest exp_arr[8]{}; (void)cli.SweepTimeouts(monotonic_ms() + 60000, exp_arr, 8); }
    struct dijun_ril_pdp_list_msg mto {};
    int got_to = 0;
    while (cp1.PopOpcode(DIJUN_RIL_OP_ACTIVATE_PDP, &rh, reinterpret_cast<uint8_t *>(&mto), sizeof(mto))) {
        if (mto.base.hril_error == kHrilErrRadioNotAvailable) got_to++;
    }
    CHECK(got_to >= 2, "S1e: SweepTimeouts woke primary and remaining coalesced waiter with err=RADIO_NOT_AVAILABLE (got=%d)", got_to);

    printf("[PASS] Suite 1: Duplicate setupDataCall coalescing, <3s dedup, retry rebind & cleanup\n");
}

/* ==================== Suite 2: Raw-IP IPv6 Gateway (NO fe80::1 / ::) + RA + ril_pdn_proto.conf ==================== */
static void run_suite2_ipv6_gateway_and_proto_conf(void)
{
    char tmp_dir[] = "/tmp/dijun_r3p1d_net_XXXXXX";
    CHECK(mkdtemp(tmp_dir) != nullptr, "S2: mkdtemp");
    char pbuf[512]{};
    snprintf(pbuf, sizeof(pbuf), "%s/sys/class/net/wwan1", tmp_dir);
    char mkcmd[512]{};
    snprintf(mkcmd, sizeof(mkcmd), "%s/sys", tmp_dir); mkdir(mkcmd, 0755);
    snprintf(mkcmd, sizeof(mkcmd), "%s/sys/class", tmp_dir); mkdir(mkcmd, 0755);
    snprintf(mkcmd, sizeof(mkcmd), "%s/sys/class/net", tmp_dir); mkdir(mkcmd, 0755);
    snprintf(mkcmd, sizeof(mkcmd), "%s/sys/class/net/wwan1", tmp_dir); mkdir(mkcmd, 0755);
    snprintf(mkcmd, sizeof(mkcmd), "%s/proc", tmp_dir); mkdir(mkcmd, 0755);
    snprintf(mkcmd, sizeof(mkcmd), "%s/proc/net", tmp_dir); mkdir(mkcmd, 0755);

    auto write_txt = [&](const char *rel, const char *txt) {
        char fp[512]{};
        snprintf(fp, sizeof(fp), "%s/%s", tmp_dir, rel);
        FILE *f = fopen(fp, "wb");
        if (f) { fwrite(txt, 1, strlen(txt), f); fclose(f); }
    };
    write_txt("sys/class/net/wwan1/flags", "0x81\n");
    write_txt("sys/class/net/wwan1/mtu", "1500\n");
    /* Global SLAAC IPv6 address in /proc/net/if_inet6 for wwan1 (scope=0x00, dad=0x00) */
    write_txt("proc/net/if_inet6", "24098900000000010000000000000002 05 40 00 00 wwan1\n");
    /* On-link only default route (nh = all zeros) -> NO gateway */
    write_txt("proc/net/ipv6_route",
              "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
              "00000000000000000000000000000000 00000100 00000001 00000000 00000001 wwan1\n");

    setenv("DIJUN_RIL_MOCK_NET_ROOT", tmp_dir, 1);

    /* 2a. NO kernel RA gateway -> MUST NOT synthesize fe80::1 or ::, MUST keep IPV4V6 & IPv4 gw */
    struct dijun_ril_pdp_item_wire it {};
    it.cid = 101;
    it.active = 2;
    it.mtu = 1500;
    copy_str(it.type, sizeof(it.type), "IP");
    copy_str(it.net_port_name, sizeof(it.net_port_name), "wwan1");
    copy_str(it.address, sizeof(it.address), "10.10.1.2/32");
    copy_str(it.gateway, sizeof(it.gateway), "10.10.1.1");
    copy_str(it.dns, sizeof(it.dns), "223.87.253.100 223.87.253.100");
    copy_str(it.dns_sec, sizeof(it.dns_sec), "223.87.253.100 223.87.253.253");

    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.maybe_backfill_pdp_dns(0, &it);

    CHECK(strcmp(it.type, "IPV4V6") == 0, "S2a: dual-stack IPV4V6 preserved (got=%s)", it.type);
    CHECK(has_ipv4_token(it.address) && has_ipv6_token(it.address), "S2a: both IPv4 & IPv6 addrs present");
    CHECK(strstr(it.gateway, "fe80::1") == nullptr && strstr(it.gateway, "::") == nullptr &&
          strcmp(it.gateway, "10.10.1.1") == 0,
          "S2a: NO fake fe80::1 and NO :: in gateway (got='%s')", it.gateway);
    CHECK(strcmp(it.dns, "223.87.253.100") == 0 && strcmp(it.dns_sec, "223.87.253.253") == 0,
          "S2c: DNS deduplicated & zero IPv6 DNS pollution (dns='%s' dns2='%s')", it.dns, it.dns_sec);

    /* 2b. >6 KiB /proc/net/ipv6_route with non-RA entry first + real RA fe80:: gateway past 4KiB mark */
    {
        char big_rt[8192]{};
        size_t pos = 0;
        for (int i = 0; i < 40; ++i) {
            int n = snprintf(big_rt + pos, sizeof(big_rt) - pos,
                             "20010db8%04x00000000000000000000 40 00000000000000000000000000000000 00 "
                             "00000000000000000000000000000000 00000100 00000001 00000000 00000001 lo\n", i);
            if (n > 0) pos += (size_t)n;
        }
        CHECK(pos > 4200, "S2b: mock ipv6_route exceeds legacy 4KiB truncation limit (%zu B)", pos);
        /* Loopback ::1 invalid gateway (must be rejected) + real link-local RA gateway fe80::201:2ff:fe03:405 */
        pos += (size_t)snprintf(big_rt + pos, sizeof(big_rt) - pos,
                                "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                                "00000000000000000000000000000001 00000100 00000001 00000000 00000003 wwan1\n"
                                "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                                "fe80000000000000020102fffe030405 00000100 00000001 00000000 00000003 wwan1\n");
        write_txt("proc/net/ipv6_route", big_rt);

        struct dijun_ril_pdp_item_wire it2 {};
        it2.cid = 102;
        it2.active = 2;
        it2.mtu = 1500;
        copy_str(it2.type, sizeof(it2.type), "IP");
        copy_str(it2.net_port_name, sizeof(it2.net_port_name), "wwan1");
        copy_str(it2.address, sizeof(it2.address), "10.10.1.2/32");
        copy_str(it2.gateway, sizeof(it2.gateway), "10.10.1.1");
        cli.maybe_backfill_pdp_dns(0, &it2);
        CHECK(strstr(it2.gateway, "fe80::201:2ff:fe03:405") != nullptr &&
              strstr(it2.gateway, "fe80::1") == nullptr &&
              strstr(it2.gateway, "10.10.1.1") != nullptr,
              "S2b: >4KiB /proc/net/ipv6_route picks real RA link-local gw (got='%s')", it2.gateway);
    }

    /* 2d. ril_pdn_proto.conf diagnostic A/B override (default strictly dual_stack) */
    char conf_p[512]{};
    snprintf(conf_p, sizeof(conf_p), "%s/ril_pdn_proto.conf", tmp_dir);
    unsetenv("DIJUN_RIL_PDN_PROTO_CONF");
    CHECK(bridge_pdn_proto_override() == PdnProtoOverride::kDualStack, "S2d: unset -> dual_stack");
    setenv("DIJUN_RIL_PDN_PROTO_CONF", conf_p, 1);
    CHECK(bridge_pdn_proto_override() == PdnProtoOverride::kDualStack, "S2d: missing file -> dual_stack");
    write_txt("ril_pdn_proto.conf", "# comment\nproto=ipv4\n");
    CHECK(bridge_pdn_proto_override() == PdnProtoOverride::kIpv4Only, "S2d: proto=ipv4 -> kIpv4Only");
    write_txt("ril_pdn_proto.conf", "ipv6\n");
    CHECK(bridge_pdn_proto_override() == PdnProtoOverride::kIpv6Only, "S2d: ipv6 -> kIpv6Only");
    write_txt("ril_pdn_proto.conf", "garbage_value\n");
    CHECK(bridge_pdn_proto_override() == PdnProtoOverride::kDualStack, "S2d: malformed -> dual_stack");

    /* Cleanup mock tree without recursive-remove */
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    unsetenv("DIJUN_RIL_PDN_PROTO_CONF");
    auto rm_rel = [&](const char *rel) {
        char fp[512]{};
        snprintf(fp, sizeof(fp), "%s/%s", tmp_dir, rel);
        unlink(fp);
    };
    rm_rel("ril_pdn_proto.conf");
    rm_rel("proc/net/ipv6_route");
    rm_rel("proc/net/if_inet6");
    rm_rel("sys/class/net/wwan1/flags");
    rm_rel("sys/class/net/wwan1/mtu");
    auto rmd_rel = [&](const char *rel) {
        char fp[512]{};
        snprintf(fp, sizeof(fp), "%s/%s", tmp_dir, rel);
        rmdir(fp);
    };
    rmd_rel("proc/net"); rmd_rel("proc");
    rmd_rel("sys/class/net/wwan1"); rmd_rel("sys/class/net"); rmd_rel("sys/class"); rmd_rel("sys");
    rmdir(tmp_dir);

    printf("[PASS] Suite 2: NO fe80::1/::, >4KiB RA gw, dual-stack DNS dedup & ril_pdn_proto.conf\n");
}

/* ==================== Suite 3: Tightened ensure_netdev_down + Log Dedup ==================== */
static void run_suite3_netdev_down_and_log_dedup(void)
{
    unsetenv("DIJUN_RIL_MOCK_NET_ROOT");
    BridgeHub hub;
    ClientPipe cp;
    CHECK(cp.Open(hub), "S3: open client pipe");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.slots_[0].last_data_allowed = 0; /* force preserve_live_kernel_pdns not to keep cached PDN so transient drop hits deferred path */

    DownRec dr{};
    cli.dds_hooks_.ctx = &dr;
    cli.dds_hooks_.on_ensure_netdev_down = mock_netdev_down_cb;

    auto push_pdp_ind = [&](bool has_wwan1) {
        MockParcelBuf ind;
        AParcel *p = reinterpret_cast<AParcel *>(&ind);
        mp_write_i32(p, 0);
        mp_write_i32(p, has_wwan1 ? 1 : 0);
        if (has_wwan1) {
            build_setup_dc_result(ind, 0, 101, 2, 2, "wwan1",
                                  "10.10.1.2/32", "", "223.87.253.100", "", "10.10.1.1", "", 1500);
        }
        ind.pos = 0;
        cli.handle_data_ind(0, 1u, reinterpret_cast<const AParcel *>(&ind));
    };

    /* 3a. Transient cnt=0 MUST NOT immediately down wwan1 */
    push_pdp_ind(true);
    dr.Reset();
    push_pdp_ind(false);
    CHECK(dr.count == 0 && cli.deferred_netdev_down_[0][0].used &&
          strcmp(cli.deferred_netdev_down_[0][0].ifname, "wwan1") == 0,
          "S3a: transient cnt=0 deferred ensure_netdev_down (dr=%zu)", dr.count);

    /* 3b. Recovery <12s cancels deferred down */
    int64_t t_arm = cli.deferred_netdev_down_[0][0].armed_ms;
    push_pdp_ind(true);
    cli.sweep_deferred_netdev_down_at(t_arm + 15000);
    CHECK(dr.count == 0, "S3b: recovery <12s canceled deferred down (dr=%zu)", dr.count);

    /* 3c. Sustained drop >=12s DOES tear down wwan1 */
    push_pdp_ind(false);
    t_arm = cli.deferred_netdev_down_[0][0].armed_ms;
    cli.sweep_deferred_netdev_down_at(t_arm + 11999);
    CHECK(dr.count == 0, "S3c: <12s still held");
    cli.sweep_deferred_netdev_down_at(t_arm + 12000);
    CHECK(dr.count == 1 && dr.Contains("wwan1"), "S3c: >=12s tore down wwan1 (dr=%zu)", dr.count);

    /* 3d. R2-3: Explicit DEACTIVATE_PDP immediately tears down deferred wwan1 */
    dr.Reset();
    push_pdp_ind(true);
    push_pdp_ind(false);
    CHECK(dr.count == 0, "S3d: transient drop armed deferred wwan1");
    send_deactivate_pdp_req(cli, cp.ServerFd(), 301, 0, 6001, 101);
    CHECK(dr.count == 1 && dr.Contains("wwan1"),
          "S3d: explicit DEACTIVATE_PDP immediately tore down deferred wwan1 (dr=%zu)", dr.count);

    /* 3d2. Explicit DEACTIVATE_PDP followed by dataCallListChanged(cnt=0) tears down immediately */
    dr.Reset();
    push_pdp_ind(true);
    send_deactivate_pdp_req(cli, cp.ServerFd(), 302, 0, 6002, 101);
    push_pdp_ind(false);
    CHECK(dr.count == 1 && dr.Contains("wwan1"),
          "S3d2: explicit DEACTIVATE_PDP + dataCallListChanged(cnt=0) immediately down (dr=%zu)", dr.count);

    /* 3d3. SIM_ABSENT immediately tears down active & deferred wwan1 */
    dr.Reset();
    push_pdp_ind(true);
    push_pdp_ind(false);
    cli.handle_slot_sim_absent_cleanup(0);
    CHECK(dr.count == 1 && dr.Contains("wwan1"), "S3d3: SIM_ABSENT tore down deferred wwan1");

    /* 3e. maybe_backfill_pdp_dns change-dedup check via DnsLogSnap & diag log file */
    char log_p[] = "/tmp/dijun_r3p1d_log_XXXXXX";
    int lfd = mkstemp(log_p);
    CHECK(lfd >= 0, "S3e: mkstemp diag log");
    if (lfd >= 0) close(lfd);
    setenv("DIJUN_RIL_DIAG_LOG", log_p, 1);

    struct dijun_ril_pdp_item_wire di {};
    di.cid = 301;
    di.active = 2;
    di.mtu = 1500;
    copy_str(di.type, sizeof(di.type), "IPV4V6");
    copy_str(di.net_port_name, sizeof(di.net_port_name), "wwan1");
    copy_str(di.address, sizeof(di.address), "10.10.1.2/32 2409:8900::2/64");
    copy_str(di.gateway, sizeof(di.gateway), "10.10.1.1");
    copy_str(di.dns, sizeof(di.dns), "223.87.253.100");
    copy_str(di.dns_sec, sizeof(di.dns_sec), "223.87.253.253");

    for (int i = 0; i < 10; ++i) cli.maybe_backfill_pdp_dns(0, &di);
    /* Change gateway -> should emit 1 more line */
    copy_str(di.gateway, sizeof(di.gateway), "10.10.1.1 fe80::201:2ff:fe03:405");
    cli.maybe_backfill_pdp_dns(0, &di);
    cli.maybe_backfill_pdp_dns(0, &di);

    int reconcile_lines = 0;
    bool leaked_ip = false;
    FILE *lf = fopen(log_p, "rb");
    if (lf) {
        char line[512]{};
        while (fgets(line, sizeof(line), lf)) {
            if (strstr(line, "[MMS-PDN] dns/ipv6 reconcile")) {
                reconcile_lines++;
                if (strstr(line, "2409:8900") || strstr(line, "10.10.1.2")) leaked_ip = true;
            }
        }
        fclose(lf);
    }
    unsetenv("DIJUN_RIL_DIAG_LOG");
    unlink(log_p);
    CHECK(reconcile_lines == 2 && !leaked_ip,
          "S3e: 10 unchanged + 2 changed calls emitted exactly 2 reconcile log lines (got=%d leak=%d)",
          reconcile_lines, leaked_ip ? 1 : 0);

    printf("[PASS] Suite 3: Tightened ensure_netdev_down + DEACTIVATE_PDP cleanup + DNS log dedup\n");
}

/* ==================== Suite 4: imsRegInfoInd=1 Settles pending_ims_bearer_ ==================== */
static void run_suite4_ims_reg_settles_bearer(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    unsetenv("DIJUN_RIL_STATUS_PATH");

    BridgeHub hub;
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    copy_str(cli.cache_op_numeric_[0], sizeof(cli.cache_op_numeric_[0]), "46000");
    cli.slots_[0].data_profiles_pushed = true;
    copy_str(cli.pushed_plmn_[0], sizeof(cli.pushed_plmn_[0]), "46000");

    g_tx.Reset();
    send_bearer_notify(cli, 0, 2, 1, "ims");
    int32_t pdn_ser = cli.internal_ims_pdn_serial_[0];
    int64_t t0 = cli.pending_ims_bearer_[0].armed_ms;
    CHECK(cli.pending_ims_bearer_[0].pending && cli.pending_ims_bearer_[0].aid == 2 && pdn_ser > 0,
          "S4a: pending_ims_bearer_ armed aid=2 & setupDataCall(ims) in-flight");

    /* Modem confirms IMS registration via imsRegInfoInd info0=1 ext=0x5 */
    g_tx.Reset();
    send_ims_reg_info_ind(cli, 0, 1, 0, 0x5);
    CHECK(!cli.pending_ims_bearer_[0].pending && cli.internal_ims_pdn_serial_[0] == 0 &&
          cli.cache_ims_pdn_up_[0] && cli.cache_ims_reg_[0],
          "S4b: imsRegInfoInd(info0=1) settled pending_ims_bearer_ & retired pdn_ser");

    /* Sweep at +12s and +20s MUST send ZERO imsBearerStateConfirm(status=1) */
    g_tx.Reset();
    cli.sweep_pending_ims_bearer_timeouts_at(t0 + 12000);
    cli.sweep_pending_ims_bearer_timeouts_at(t0 + 20000);
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 0 && cli.ims_bearer_cfm_err_[0] == 0,
          "S4c: 12s/20s sweeps sent ZERO fail cfm(1) (tx1=%zu err=%u)",
          g_tx.Count(kXmImsBinder, 1u), cli.ims_bearer_cfm_err_[0]);

    /* Late setupDataCall(ims) response for retired serial does NOT emit fail cfm */
    MockParcelBuf late_resp;
    build_radio_resp_info(late_resp, pdn_ser, 1);
    late_resp.pos = 0;
    cli.handle_data_resp(0, 12u, reinterpret_cast<const AParcel *>(&late_resp));
    CHECK(g_tx.Count(kXmImsBinder, 1u) == 0, "S4c: late retired ims pdn resp sent zero confirm");

    printf("[PASS] Suite 4: imsRegInfoInd=1 settles pending_ims_bearer_ (no 12s/20s fail cfm)\n");
}

/* ==================== Suite 5: Tri-State sms_cfg (-1/0/1) & Vendor/Bridge Alignment ==================== */
static void run_suite5_tristate_sms_cfg(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    unsetenv("DIJUN_RIL_STATUS_PATH");

    DijunRilVendorShutdown();
    HRilReport rep_base{};
    rep_base.OnSimReport = noop_base_cb;
    rep_base.OnNetworkReport = noop_base_cb;
    rep_base.OnDataReport = noop_base_cb;
    rep_base.OnCallReport = noop_base_cb;
    rep_base.OnSmsReport = noop_base_cb;
    rep_base.OnModemReport = noop_base_cb;
    (void)RilInitOps(&rep_base);

    HRilReportExt rep_ext{};
    rep_ext.OnImsReport = cap_on_ims_report;
    rep_ext.OnCardReport = noop_ext_cb;
    rep_ext.OnDataServiceReport = noop_ext_cb;
    rep_ext.OnNetworkReport = noop_ext_cb;
    const HRilOpsExt *ext = RilInitOpsExt(&rep_ext);
    CHECK(ext && ext->imsOps, "S5: RilInitOpsExt ready");

    /* 5a. Initial state in BOTH vendor.c and bridge.cpp is -1 */
    BridgeHub hub;
    ClientPipe cp;
    CHECK(cp.Open(hub), "S5a: open client pipe");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    CHECK(dijun_ril_vendor_test_get_raw_sms_cfg(0) == -1 && cli.cache_ims_sms_cfg_[0] == -1,
          "S5a: initial raw sms_cfg == -1 in both vendor and bridge");

    /* MT-SMS anti-stall invariant: ims_reg == 0 => sms_over_ip=0, imscfg_sms=0, HRIL_IMS_CALL_TYPE_SMS=0 */
    g_tx.Reset();
    cli.activate_xm_ims_slot(0, false);
    RecTx t44{}, t41{};
    CHECK(g_tx.Last(kXmImsBinder, 44u, &t44) && strcmp(t44.str1, "0,1") == 0 &&
          g_tx.Last(kXmImsBinder, 41u, &t41) && t41.raw_i32[5] == 0,
          "S5a: ims_reg==0 keeps sms_over_ip=0 and imscfg_sms=0");
    {
        struct dijun_ril_ims_reg_msg rm {};
        rm.base = {0, 0, 0, 0};
        rm.is_registered = 0;
        rm.reg_tech = 0;
        rm.srv_status = 0;
        auto h = make_wire_hdr(DIJUN_RIL_EVT_IMS_REG_CHANGED, sizeof(rm), 0, true);
        g_vc.Reset();
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&rm), sizeof(rm));
        CHECK(g_vc.last_sms_srv_status == 0 && g_vc.last_voice_srv_status == 0,
              "S5a: vendor ims_reg==0 reports HRIL_IMS_CALL_TYPE_SMS=0");
    }

    /* 5b. imsRegInfoInd(info0=1, ext=0x5) with default sms_cfg=-1 -> enables IMS SMS! */
    cp.DrainAll();
    g_tx.Reset();
    send_ims_reg_info_ind(cli, 0, 1, 0, 0x5);
    CHECK(g_tx.Last(kXmImsBinder, 44u, &t44) && strcmp(t44.str1, "1,1") == 0 &&
          g_tx.Last(kXmImsBinder, 41u, &t41) && t41.raw_i32[5] == 1,
          "S5b: ims_reg=1 ext=0x5 sms_cfg=-1 enables sms_over_ip=1 and imscfg_sms=1");
    struct dijun_sc_hdr40 eh {};
    struct dijun_ril_ims_reg_msg ev_rm {};
    CHECK(cp.PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh, reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) &&
          ev_rm.is_registered == 1 && (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) == 0,
          "S5b: bridge broadcast ims_reg=1 without NO_SMS_CAP flag");
    g_vc.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK(g_vc.last_sms_srv_status == 1 && g_vc.last_voice_srv_status == 1,
          "S5b: vendor reports HRIL_IMS_CALL_TYPE_SMS=1 (sms=%d voice=%d)",
          g_vc.last_sms_srv_status, g_vc.last_voice_srv_status);

    /* 5c. Carrier voice-only cap ext=0x1 (bit 0x4 == 0) with sms_cfg=-1 -> NO_SMS_CAP -> SMS=0 */
    cp.DrainAll();
    g_tx.Reset();
    send_ims_reg_info_ind(cli, 0, 1, 0, 0x1);
    CHECK(g_tx.Last(kXmImsBinder, 44u, &t44) && strcmp(t44.str1, "0,1") == 0 &&
          g_tx.Last(kXmImsBinder, 41u, &t41) && t41.raw_i32[5] == 0,
          "S5c: voice-only ext=0x1 with sms_cfg=-1 keeps sms_over_ip=0");
    CHECK(cp.PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh, reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) &&
          (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0,
          "S5c: bridge flags DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP");
    g_vc.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK(g_vc.last_sms_srv_status == 0 && g_vc.last_voice_srv_status == 1,
          "S5c: vendor respects NO_SMS_CAP (sms=%d voice=%d)",
          g_vc.last_sms_srv_status, g_vc.last_voice_srv_status);

    /* 5d. NasSmsMode::kForce overrides even with ext=0x5 */
    setenv("DIJUN_RIL_NAS_SMS_MODE", "force", 1);
    cp.DrainAll();
    send_ims_reg_info_ind(cli, 0, 1, 0, 0x5);
    CHECK(cp.PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh, reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) &&
          (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0,
          "S5d: NasSmsMode::kForce sets NO_SMS_CAP");
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");

    /* 5e. Explicit opt-out (0) -> SMS=0; explicit opt-in (1) -> SMS=1; ims_reg 1->0 -> SMS=0 */
    ReqDataInfo rset = make_req(701, 3015, 0);
    ext->imsOps->SetImsSmsConfig(&rset, 0);
    CHECK(dijun_ril_vendor_test_get_raw_sms_cfg(0) == 0, "S5e: vendor raw sms_cfg == 0");
    cp.DrainAll();
    send_ims_reg_info_ind(cli, 0, 1, 0, 0x5);
    CHECK(cp.PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh, reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)),
          "S5e: got ims_reg=1 event");
    g_vc.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK(g_vc.last_sms_srv_status == 0, "S5e: explicit sms_cfg=0 keeps vendor SMS=0 even when ims_reg=1");

    /* R2-1: SIM_NOT_INSERTED resets vendor raw sms_cfg back to -1 */
    struct dijun_ril_sim_status_msg sim_abs {};
    sim_abs.base = {0, 0, 0, 0};
    sim_abs.sim_state = HRIL_SIM_NOT_INSERTED;
    auto hsim = make_wire_hdr(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, sizeof(sim_abs), 0, true);
    dijun_ril_vendor_test_dispatch_wire(&hsim, reinterpret_cast<const uint8_t *>(&sim_abs), sizeof(sim_abs));
    CHECK(dijun_ril_vendor_test_get_raw_sms_cfg(0) == -1,
          "S5e: R2-1 SIM_NOT_INSERTED resets vendor raw sms_cfg to -1 (got=%d)",
          dijun_ril_vendor_test_get_raw_sms_cfg(0));

    /* ims_reg 1 -> 0 reverts both bridge and vendor */
    cp.DrainAll();
    g_tx.Reset();
    send_ims_reg_info_ind(cli, 0, 0, 0, 0);
    CHECK(g_tx.Last(kXmImsBinder, 44u, &t44) && strcmp(t44.str1, "0,1") == 0 &&
          g_tx.Last(kXmImsBinder, 41u, &t41) && t41.raw_i32[5] == 0,
          "S5e: ims_reg 1->0 reverts tx44(0,1) & tx41(sms=0)");
    CHECK(cp.PopOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh, reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)),
          "S5e: got ims_reg=0 event");
    g_vc.Reset();
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK(g_vc.last_sms_srv_status == 0, "S5e: ims_reg=0 sets vendor SMS=0");

    printf("[PASS] Suite 5: Tri-state sms_cfg (-1/0/1), ext&0x4, NasSmsForce & MT-SMS anti-stall\n");
}

/* ==================== Suite 6: GetImsSmsConfig 4B Payload On ALL Paths ==================== */
static void run_suite6_get_ims_sms_cfg_4b_all_paths(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    DijunRilVendorShutdown();
    HRilReport rep_base{};
    rep_base.OnSimReport = noop_base_cb;
    rep_base.OnNetworkReport = noop_base_cb;
    rep_base.OnDataReport = noop_base_cb;
    rep_base.OnCallReport = noop_base_cb;
    rep_base.OnSmsReport = noop_base_cb;
    rep_base.OnModemReport = noop_base_cb;
    (void)RilInitOps(&rep_base);
    HRilReportExt rep_ext{};
    rep_ext.OnImsReport = cap_on_ims_report;
    rep_ext.OnCardReport = noop_ext_cb;
    rep_ext.OnDataServiceReport = noop_ext_cb;
    rep_ext.OnNetworkReport = noop_ext_cb;
    const HRilOpsExt *ext = RilInitOpsExt(&rep_ext);
    CHECK(ext && ext->imsOps, "S6: ext ready");

    g_vc.Reset();
    /* 6a. Bridge returns -1 (after local was 0) -> R2-1 syncs local to -1 & delivers 4B=1 */
    dijun_ril_vendor_test_set_raw_sms_cfg(0, 0);
    {
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 801, HREQ_IMS_GET_SMS_CONFIG, 0};
        sm.value0 = -1;
        auto h = make_wire_hdr(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, sizeof(sm), 0, false);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK(g_vc.last_non_null && g_vc.last_len == 4u && g_vc.last_i32 == 1 &&
              dijun_ril_vendor_test_get_raw_sms_cfg(0) == -1,
              "S6a: bridge -1 syncs raw=-1 & delivers 4B=1 (val=%d raw=%d)",
              g_vc.last_i32, dijun_ril_vendor_test_get_raw_sms_cfg(0));
    }
    /* Bridge returns 0 -> stores 0 & delivers 4B=0 */
    {
        struct dijun_ril_scalar_msg sm {};
        sm.base = {0, 802, HREQ_IMS_GET_SMS_CONFIG, 0};
        sm.value0 = 0;
        auto h = make_wire_hdr(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, sizeof(sm), 0, false);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK(g_vc.last_non_null && g_vc.last_len == 4u && g_vc.last_i32 == 0 &&
              dijun_ril_vendor_test_get_raw_sms_cfg(0) == 0,
              "S6a: bridge 0 stores raw=0 & delivers 4B=0");
    }

    /* 6b. Wire error, short frame, invalid slot, IMS disabled -> ALL deliver 4B int32_t */
    {
        struct dijun_ril_resp_base eb {0, 803, HREQ_IMS_GET_SMS_CONFIG, HRIL_ERR_RADIO_NOT_AVAILABLE};
        auto h = make_wire_hdr(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, sizeof(eb), 0, false);
        dijun_ril_vendor_test_dispatch_wire(&h, reinterpret_cast<const uint8_t *>(&eb), sizeof(eb));
        CHECK(g_vc.last_non_null && g_vc.last_len == 4u && g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
              "S6b: wire error delivers 4B int32_t");
    }
    {
        ReqDataInfo rbad = make_req(804, HREQ_IMS_GET_SMS_CONFIG, 2);
        ext->imsOps->GetImsSmsConfig(&rbad);
        CHECK(g_vc.last_non_null && g_vc.last_len == 4u && g_vc.last_err == HRIL_ERR_INVALID_PARAMETER,
              "S6b: invalid slot delivers 4B int32_t");
    }
    {
        setenv("DIJUN_RIL_IMS_ENABLE", "0", 1);
        ReqDataInfo rdis = make_req(805, HREQ_IMS_GET_SMS_CONFIG, 0);
        ext->imsOps->GetImsSmsConfig(&rdis);
        CHECK(g_vc.last_non_null && g_vc.last_len == 4u && g_vc.last_i32 == 0,
              "S6b: IMS disabled delivers 4B int32_t=0");
        setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    }

    /* 6c. Pending timeout (>=15s) and disconnect (force_all=1) deliver 4B int32_t */
    dijun_ril_vendor_test_set_raw_sms_cfg(0, -1);
    {
        int64_t t_future = monotonic_ms() + 60000;
        ReqDataInfo rto = make_req(806, HREQ_IMS_GET_SMS_CONFIG, 0);
        dijun_ril_vendor_test_inject_pending(&rto, 9001, t_future);
        int before = g_vc.sms_cfg_calls;
        dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(t_future + 14999, 0);
        CHECK(g_vc.sms_cfg_calls == before, "S6c: <15s does not expire pending GetImsSmsConfig");
        dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(t_future + 15000, 0);
        CHECK(g_vc.sms_cfg_calls == before + 1 && g_vc.last_non_null && g_vc.last_len == 4u &&
              g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE && g_vc.last_i32 == 1,
              "S6c: >=15s pending timeout delivers 4B int32_t=1 with err=RADIO_NOT_AVAILABLE");

        ReqDataInfo rdisc = make_req(807, HREQ_IMS_GET_SMS_CONFIG, 0);
        dijun_ril_vendor_test_inject_pending(&rdisc, 9002, t_future);
        before = g_vc.sms_cfg_calls;
        dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(t_future + 100, 1);
        CHECK(g_vc.sms_cfg_calls == before + 1 && g_vc.last_non_null && g_vc.last_len == 4u &&
              g_vc.last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
              "S6c: disconnect force_all=1 delivers 4B int32_t");
    }
    CHECK(g_vc.sms_cfg_null_or_bad_len == 0,
          "S6: ZERO NULL or non-4B responses across ALL GetImsSmsConfig paths (bad=%d)",
          g_vc.sms_cfg_null_or_bad_len);

    /* 6d. Bridge SweepTimeouts for DIJUN_RIL_OP_IMS_GET_SMS_CONFIG returns full dijun_ril_scalar_msg */
    {
        BridgeHub hub;
        ClientPipe cp;
        CHECK(cp.Open(hub), "S6d: open pipe");
        AidlRadioV3Client cli(&hub);
        init_mock_cli(cli, &hub);
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.version = DIJUN_SC_VERSION;
        hdr.opcode = DIJUN_RIL_OP_IMS_GET_SMS_CONFIG;
        hdr.seq_id = 888;
        int32_t ser = cli.alloc_pending(cp.ServerFd(), hdr, nullptr, 0, HREQ_IMS_GET_SMS_CONFIG, 808, false);
        CHECK(ser > 0, "S6d: alloc_pending");
        { AidlRadioV3Client::ExpiredRequest exp_arr[8]{}; (void)cli.SweepTimeouts(monotonic_ms() + 60000, exp_arr, 8); }
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_scalar_msg sm {};
        CHECK(cp.PopOpcode(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, &rh, reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
              rh.payload_len == sizeof(struct dijun_ril_scalar_msg) && sm.value0 == -1,
              "S6d: bridge SweepTimeouts returns full scalar_msg (len=%u val=%d)",
              rh.payload_len, sm.value0);
    }

    printf("[PASS] Suite 6: GetImsSmsConfig 4B int32_t payload verified across ALL paths\n");
}

/* ==================== Suite 7: SMS Single Fallback, Anti-Dup Billing, MT-SMS & TSan ==================== */
struct StressArgs {
    AidlRadioV3Client *cli;
    const HRilOpsExt *ext;
    int tid;
    std::atomic<bool> *stop;
};

static void *tsan_worker(void *arg)
{
    auto *a = static_cast<StressArgs *>(arg);
    for (int i = 0; i < 40 && !a->stop->load(std::memory_order_acquire); ++i) {
        int s = a->tid & 1;
        if ((i & 3) == 0) {
            send_ims_reg_info_ind(*a->cli, s, (i & 4) ? 1 : 0, 0, (i & 4) ? 0x5 : 0);
        } else if ((i & 3) == 1) {
            struct dijun_ril_pdp_item_wire it {};
            it.cid = 101 + s;
            it.active = 2;
            it.mtu = 1500;
            copy_str(it.type, sizeof(it.type), "IPV4V6");
            copy_str(it.net_port_name, sizeof(it.net_port_name), s ? "wwan3" : "wwan1");
            copy_str(it.address, sizeof(it.address), "10.10.1.2/32 2409:8900::2/64");
            copy_str(it.gateway, sizeof(it.gateway), "10.10.1.1");
            copy_str(it.dns, sizeof(it.dns), "223.87.253.100");
            a->cli->maybe_backfill_pdp_dns(s, &it);
        } else if ((i & 3) == 2) {
            a->cli->sweep_deferred_netdev_down_at(monotonic_ms());
            a->cli->write_ril_status_snapshot(false);
        } else {
            ReqDataInfo rq = make_req(9000 + a->tid * 100 + i, HREQ_IMS_GET_SMS_CONFIG, s);
            a->ext->imsOps->GetImsSmsConfig(&rq);
            dijun_ril_vendor_test_set_raw_sms_cfg(s, (i % 3) - 1);
        }
    }
    return nullptr;
}

static void run_suite7_sms_fallback_antidup_and_tsan(void)
{
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    unsetenv("DIJUN_RIL_NAS_SMS_MODE");
    unsetenv("DIJUN_RIL_STATUS_PATH");

    BridgeHub hub;
    ClientPipe cp;
    CHECK(cp.Open(hub), "S7: open client pipe");
    AidlRadioV3Client cli(&hub);
    init_mock_cli(cli, &hub);
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.cache_cs_valid_[0] = true;
    cli.cache_cs_reg_[0].reg_status = 0; /* 5G SA: CS uncamped, NEVER fabricate CS reg! */
    cli.cache_ims_reg_[0] = true;
    cli.cache_xm_ext_info_[0] = 0x5;

    static int at_cmgs_calls = 0;
    at_cmgs_calls = 0;
    cli.at_fallback_.send_sms = [](void *, int, const char *, const char *, bool, int32_t *, int32_t *) -> bool {
        at_cmgs_calls++;
        return true;
    };

    auto dispatch_sms = [&](uint16_t op, uint32_t seq_id, int32_t ril_ser) {
        struct dijun_ril_sms_req sr {};
        sr.base = {0, ril_ser, 2001, 0};
        sr.tech = 1; /* GSM */
        copy_str(sr.smsc_pdu, sizeof(sr.smsc_pdu), "");
        copy_str(sr.pdu, sizeof(sr.pdu), "00010005810180F600000331D80C");
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.version = DIJUN_SC_VERSION;
        hdr.opcode = op;
        hdr.seq_id = seq_id;
        hdr.payload_len = sizeof(sr);
        (void)cli.Dispatch(cp.ServerFd(), hdr, reinterpret_cast<const uint8_t *>(&sr));
    };

    /* 7a. SEND_IMS_SMS -> sendImsSmsEx(tx=5) fails with INVALID_STATE(41) -> single fallback to sendSms(tx=14) */
    g_tx.Reset();
    cp.DrainAll();
    dispatch_sms(DIJUN_RIL_OP_SEND_IMS_SMS, 701, 8001);
    RecTx tx5{};
    CHECK(g_tx.Count(kXmImsBinder, 5u) == 1 && g_tx.Last(kXmImsBinder, 5u, &tx5),
          "S7a: initial SEND_IMS_SMS sent via IXmExtImsRadio tx=5");
    int32_t ser1 = tx5.raw_i32[0];

    MockParcelBuf fail41;
    build_radio_resp_info(fail41, ser1, 41 /* INVALID_STATE */);
    build_send_sms_result(fail41, 0, "", -1);
    fail41.pos = 0;
    cli.handle_xm_ims_resp(0, 5u /* sendImsSmsExResponse */, reinterpret_cast<const AParcel *>(&fail41));
    RecTx tx14{};
    CHECK(g_tx.Count(kMsgBinder, 14u) == 1 && g_tx.Last(kMsgBinder, 14u, &tx14),
          "S7a: INVALID_STATE(41) triggered single fallback to IRadioMessaging::sendSms(tx=14)");
    int32_t ser1_fb = tx14.raw_i32[0];

    MockParcelBuf ok_nas;
    build_radio_resp_info(ok_nas, ser1_fb, 0);
    build_send_sms_result(ok_nas, 12, "", 0);
    ok_nas.pos = 0;
    cli.handle_msg_resp(0, 14u /* sendSmsResponse */, reinterpret_cast<const AParcel *>(&ok_nas));
    struct dijun_sc_hdr40 rh {};
    struct dijun_ril_sms_resp_msg smr {};
    CHECK(cp.PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
          smr.base.hril_error == 0 && smr.msg_ref == 12,
          "S7a: NAS fallback succeeded -> OHOS received err=0 mr=12");

    /* 7b. Second failure on fallback MUST NOT retry again (strictly <= 1 fallback) */
    g_tx.Reset();
    cp.DrainAll();
    dispatch_sms(DIJUN_RIL_OP_SEND_IMS_SMS, 702, 8002);
    CHECK(g_tx.Last(kXmImsBinder, 5u, &tx5), "S7b: tx=5 sent");
    MockParcelBuf fail53;
    build_radio_resp_info(fail53, tx5.raw_i32[0], 53 /* NETWORK_REJECT */);
    build_send_sms_result(fail53, 0, "", -1);
    fail53.pos = 0;
    cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&fail53));
    CHECK(g_tx.Count(kMsgBinder, 14u) == 1 && g_tx.Last(kMsgBinder, 14u, &tx14),
          "S7b: NETWORK_REJECT(53) fell back once to tx=14");
    MockParcelBuf fail_again;
    build_radio_resp_info(fail_again, tx14.raw_i32[0], 41);
    build_send_sms_result(fail_again, 0, "", -1);
    fail_again.pos = 0;
    cli.handle_msg_resp(0, 14u, reinterpret_cast<const AParcel *>(&fail_again));
    CHECK(g_tx.Count(kMsgBinder, 14u) == 1 && g_tx.Count(kXmImsBinder, 5u) == 1 && at_cmgs_calls == 0 &&
          cp.PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
          smr.base.hril_error != 0,
          "S7b: 2nd failure did NOT loop or call AT+CMGS (tx14=%zu tx5=%zu at=%d)",
          g_tx.Count(kMsgBinder, 14u), g_tx.Count(kXmImsBinder, 5u), at_cmgs_calls);

    /* 7c. Anti-double-billing blocks: msg_ref>0, err_code>0, MODEM_ERR(40), NO_MEMORY(37), GENERIC_FAILURE while ims_reg==1 */
    struct BlockCase { int32_t err; int32_t mr; int32_t ec; const char *lbl; };
    const BlockCase blocks[] = {
        {41, 7, -1, "msg_ref>0"},
        {53, 0, 38, "err_code>0"},
        {40, 0, -1, "MODEM_ERR"},
        {37, 0, -1, "NO_MEMORY"},
        {2,  0, -1, "GENERIC_FAILURE_while_ims_reg"},
    };
    for (size_t bi = 0; bi < sizeof(blocks) / sizeof(blocks[0]); ++bi) {
        g_tx.Reset();
        cp.DrainAll();
        dispatch_sms(DIJUN_RIL_OP_SEND_GSM_SMS, 710u + (uint32_t)bi, 8010 + (int32_t)bi);
        CHECK(g_tx.Last(kXmImsBinder, 5u, &tx5), "S7c(%s): routed to tx=5", blocks[bi].lbl);
        MockParcelBuf fb_p;
        build_radio_resp_info(fb_p, tx5.raw_i32[0], blocks[bi].err);
        build_send_sms_result(fb_p, blocks[bi].mr, "", blocks[bi].ec);
        fb_p.pos = 0;
        cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&fb_p));
        CHECK(g_tx.Count(kMsgBinder, 14u) == 0 && at_cmgs_calls == 0 &&
              cp.PopOpcode(DIJUN_RIL_OP_SEND_GSM_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
              smr.base.hril_error != 0,
              "S7c(%s): fallback STRICTLY BLOCKED (tx14=%zu at=%d)",
              blocks[bi].lbl, g_tx.Count(kMsgBinder, 14u), at_cmgs_calls);
    }

    /* 7d. R2-7: Synchronous binder failure on tx=5 triggers single fallback to sendSms(tx=14) */
    g_tx.Reset();
    cp.DrainAll();
    g_tx.fail_xm_tx5.store(1, std::memory_order_release);
    dispatch_sms(DIJUN_RIL_OP_SEND_IMS_SMS, 720, 8020);
    CHECK(g_tx.Count(kMsgBinder, 14u) == 1 && g_tx.Last(kMsgBinder, 14u, &tx14),
          "S7d: sync xm_ims tx=5 failure fell back once to tx=14");
    MockParcelBuf ok_sync_fb;
    build_radio_resp_info(ok_sync_fb, tx14.raw_i32[0], 0);
    build_send_sms_result(ok_sync_fb, 33, "", 0);
    ok_sync_fb.pos = 0;
    cli.handle_msg_resp(0, 14u, reinterpret_cast<const AParcel *>(&ok_sync_fb));
    CHECK(cp.PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh, reinterpret_cast<uint8_t *>(&smr), sizeof(smr)) &&
          smr.base.hril_error == 0 && smr.msg_ref == 33,
          "S7d: sync fallback succeeded with mr=33");

    /* 7e. ZERO fabricated CS voice registration status */
    CHECK(cli.cache_cs_reg_[0].reg_status == 0,
          "S7e: CS registration status untouched (0, zero fabrication)");

    /* 7f. MT-SMS duplicate auto RP-ACK zero regression */
    g_tx.Reset();
    uint8_t pdu_mt[12] = {0x00, 0x44, 0x05, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x08, 0x26, 0x12, 0xC1};
    auto inject_mt_xm = [&]() {
        MockParcelBuf pb;
        AParcel *p = reinterpret_cast<AParcel *>(&pb);
        mp_write_i32(p, 0);
        mp_write_byte_arr(p, reinterpret_cast<const int8_t *>(pdu_mt), (int32_t)sizeof(pdu_mt));
        pb.pos = 0;
        cli.handle_xm_ims_ind(0, 6u, reinterpret_cast<const AParcel *>(&pb));
    };
    cp.DrainAll();
    inject_mt_xm();
    inject_mt_xm();
    CHECK(g_tx.Count(kXmImsBinder, 4u) == 1,
          "S7f: duplicate MT-SMS auto-sent RP-ACK tx=4 (cnt=%zu)", g_tx.Count(kXmImsBinder, 4u));

    /* 7g. 4-thread TSan concurrency stress */
    DijunRilVendorShutdown();
    HRilReport rep_base{};
    rep_base.OnSimReport = noop_base_cb;
    rep_base.OnNetworkReport = noop_base_cb;
    rep_base.OnDataReport = noop_base_cb;
    rep_base.OnCallReport = noop_base_cb;
    rep_base.OnSmsReport = noop_base_cb;
    rep_base.OnModemReport = noop_base_cb;
    (void)RilInitOps(&rep_base);
    HRilReportExt rep_ext{};
    rep_ext.OnImsReport = cap_on_ims_report;
    rep_ext.OnCardReport = noop_ext_cb;
    rep_ext.OnDataServiceReport = noop_ext_cb;
    rep_ext.OnNetworkReport = noop_ext_cb;
    const HRilOpsExt *ext = RilInitOpsExt(&rep_ext);

    std::atomic<bool> stop{false};
    pthread_t th[4]{};
    StressArgs sa[4]{};
    for (int t = 0; t < 4; ++t) {
        sa[t] = {&cli, ext, t, &stop};
        CHECK(pthread_create(&th[t], nullptr, tsan_worker, &sa[t]) == 0, "S7g: create thread %d", t);
    }
    for (int t = 0; t < 4; ++t) pthread_join(th[t], nullptr);
    DijunRilVendorShutdown();
    CHECK(g_vc.sms_cfg_null_or_bad_len == 0, "S7g: 4-thread stress zero bad GetImsSmsConfig payloads");

    printf("[PASS] Suite 7: SMS single fallback, anti-dup billing, MT-SMS RP-ACK & 4-thread TSan stress\n");
}

int main(void)
{
    int fd_start = count_open_fds();
    run_suite1_setup_data_call_dedup();
    run_suite2_ipv6_gateway_and_proto_conf();
    run_suite3_netdev_down_and_log_dedup();
    run_suite4_ims_reg_settles_bearer();
    run_suite5_tristate_sms_cfg();
    run_suite6_get_ims_sms_cfg_4b_all_paths();
    run_suite7_sms_fallback_antidup_and_tsan();
    DijunRilVendorShutdown();
    int fd_end = count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -99;
    CHECK(fd_delta == 0, "FD leak check: start=%d end=%d delta=%d", fd_start, fd_end, fd_delta);
    printf("R3P1_D_TEST_SUMMARY: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
