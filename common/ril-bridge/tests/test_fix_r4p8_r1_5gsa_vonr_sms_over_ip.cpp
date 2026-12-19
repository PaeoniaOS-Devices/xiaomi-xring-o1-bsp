// SPDX-License-Identifier: Apache-2.0
/*
 * R4P8-TRACK-R1: 5G SA VoNR (cs=1/12, ps=1/12, ims_reg=1, vonr=1/1) SMS-over-IP Fix
 * Host 5-Mode Adversarial & Anti-Regression Test Suite
 *
 * Verifies:
 *   R1: Exact #612 live replay (cs=1/12 + ps=1/12 + ims_reg=1 + vonr=1/1 + ext=0x1)
 *       auto-activates sms_probe -> tx=44("1,1") + tx=41(sms=1) -> code=35 ->
 *       tx=12("AT+EIMSCFG=3,0,0,0,1,1") -> AT+EIMSCFG? -> AT+CEVDP? -> AT+CEVDP=4 ->
 *       ext=0x5 (MTK bit2=0x4 SMS-over-IP; bit3=0x8 is WFC/IWLAN, NOT SMS!) ->
 *       probe=2, vonr=1/1 & vonr_at=1 intact, vendor HRIL_IMS_CALL_TYPE_SMS=FULL,
 *       ImsGetSmsConfig=1; plus roaming cs=5/12, late handle_net_resp cs=1/12,
 *       cs=0/0->cs=1/12 active-probe retention, code=17-before-code=18 under cs=1/12,
 *       and overlapping activate() gen=1 barrier safety.
 *   R2: Carrier rejects sms=1 under cs=1/12 -> honest 8s probe=3 fail-safe revert
 *       tx=44("0,1") + tx=41(sms=0) -> code=35 -> tx=12("AT+EIMSCFG=3,0,0,0,0,1")
 *       preserving VoNR vonr=1/1 & vonr_at=1 with ZERO retry storm; plus code=35
 *       radio_err!=0 fail-safe, post-confirmed ext=0x5->0x1 revoke, and EPSFB
 *       5G SA(cs=1/12) -> 4G(cs=1/9) -> 5G SA(cs=1/12) recovery.
 *   R3: Complete SMS TX & MT RX paths under cs=1/12: GetImsSmsConfig + SEND_IMS_SMS
 *       (0x605) -> route=4; SEND_GSM_SMS (0x600) / SEND_SMS_EXPECT_MORE (0x601) /
 *       SEND_CDMA_SMS on cs=1/12 + xm_sms=1 -> direct route=4; route=1 -> route=4
 *       single fallback on 40/331/mr=0 & route=4 -> route=1 single fallback;
 *       probe=3/xm_sms=0 stays on route=1; MT SMS over IMS (newSmsEx code=6 +
 *       RP-ACK -> IXmExtImsRadio tx=4) & MT SMS over NAS (newSms code=4 +
 *       RP-ACK -> IRadioMessaging tx=3) + dedup + vendor HNOTI_SMS_NEW_SMS.
 *   R4: 4G LTE (cs=1/9, ps=1/9), 4G LTE-CA (cs=1/10, ps=1/10), 5G NSA with LTE CS
 *       anchor (cs=1/9, ps=1/12), and 2G/3G CS (cs=1/1, cs=1/3) ZERO false trigger
 *       of sms_probe, SEND_GSM_SMS stays on route=1, maybe_check_nas_sms_auto zero
 *       false trigger on 4G CSFB while working on cs=1/12 + !ims_reg >= 15s.
 *   R5: #513/#529/#537/R4-A1 ironclad invariants (0 tx=36, 0 tx=39 isLast!=0,
 *       0 AT+EIMSCFG=0,0,0,0, 0 illegal reg=1/tech=NONE) + 4-thread TSan concurrency
 *       stress with heap-refcounted binders + fd_delta == 0.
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
#define main dijun_ril_bridge_unused_main_r4p8_r1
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

static void check_r1(bool cond, const char *fmt, ...)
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

#define CHECK_R1(cond, fmt, ...) check_r1((cond), fmt, ##__VA_ARGS__)

static int count_open_fds_r1(void)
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

static const char *test_tmpdir_r1(void)
{
    const char *t = getenv("DIJUN_TEST_TMPDIR");
    if (t && t[0]) return t;
    t = getenv("TMPDIR");
    if (t && t[0]) return t;
    return ".";
}

static bool read_file_all_r1(const char *path, char *buf, size_t cap)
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

/* ==================== Vendor HRilReport Capture ==================== */
struct VendorCapR1 {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int ims_srv_cnt = 0;
    int last_sms_srv_status = -1;
    int last_voice_srv_status = -1;
    int last_ims_sms_cfg = -99;
    int ims_sms_cfg_cnt = 0;
    int mt_sms_noti_cnt = 0;
    char last_mt_sms_pdu[256]{};

    void Reset()
    {
        pthread_mutex_lock(&mu);
        ims_srv_cnt = 0;
        last_sms_srv_status = -1;
        last_voice_srv_status = -1;
        last_ims_sms_cfg = -99;
        ims_sms_cfg_cnt = 0;
        mt_sms_noti_cnt = 0;
        last_mt_sms_pdu[0] = '\0';
        pthread_mutex_unlock(&mu);
    }
};

static VendorCapR1 g_vcap;

static void vrep_sms_r1(int32_t, struct ReportInfo info, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&g_vcap.mu);
    if (info.type == HRIL_NOTIFICATION && info.notifyId == HNOTI_SMS_NEW_SMS) {
        g_vcap.mt_sms_noti_cnt++;
        if (data && len >= sizeof(HRilSmsResponse)) {
            const auto *sr = reinterpret_cast<const HRilSmsResponse *>(data);
            if (sr->pdu) {
                snprintf(g_vcap.last_mt_sms_pdu, sizeof(g_vcap.last_mt_sms_pdu), "%s", sr->pdu);
            }
        }
    }
    pthread_mutex_unlock(&g_vcap.mu);
}

static void vrep_noop_r1(int32_t, struct ReportInfo, const uint8_t *, size_t) {}
static void vrep_ext_noop_r1(int32_t, const struct ReportInfo *, const uint8_t *, size_t) {}

static void vrep_ims_r1(int32_t, const struct ReportInfo *info, const uint8_t *data, size_t len)
{
    if (!info) return;
    pthread_mutex_lock(&g_vcap.mu);
    if (info->type == HRIL_NOTIFICATION && info->notifyId == HNOTI_IMS_SRV_STATUS_UPDATE &&
        data && len >= sizeof(HRilImsSrvStatusList)) {
        HRilImsSrvStatusList srv{};
        memcpy(&srv, data, sizeof(srv));
        g_vcap.ims_srv_cnt++;
        for (int i = 0; i < srv.validServiceNum && i < 8; ++i) {
            if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_VOICE) {
                g_vcap.last_voice_srv_status = srv.items[i].currSrvStatus;
            } else if (srv.items[i].callType == HRIL_IMS_CALL_TYPE_SMS) {
                g_vcap.last_sms_srv_status = srv.items[i].currSrvStatus;
            }
        }
    } else if (info->type == HRIL_RESPONSE && info->requestInfo &&
               info->requestInfo->request == HREQ_IMS_GET_SMS_CONFIG &&
               data && len == sizeof(int32_t)) {
        int32_t cfg = -1;
        memcpy(&cfg, data, sizeof(cfg));
        g_vcap.last_ims_sms_cfg = cfg;
        g_vcap.ims_sms_cfg_cnt++;
    }
    pthread_mutex_unlock(&g_vcap.mu);
}

static void init_vendor_r1(void)
{
    DijunRilVendorShutdown();
    setenv("DIJUN_RIL_IMS_ENABLE", "1", 1);
    struct HRilReport rep {};
    rep.OnCallReport = vrep_noop_r1;
    rep.OnDataReport = vrep_noop_r1;
    rep.OnModemReport = vrep_noop_r1;
    rep.OnNetworkReport = vrep_noop_r1;
    rep.OnSimReport = vrep_noop_r1;
    rep.OnSmsReport = vrep_sms_r1;
    struct HRilReportExt rep_ext {};
    rep_ext.OnImsReport = vrep_ims_r1;
    rep_ext.OnDataServiceReport = vrep_ext_noop_r1;
    rep_ext.OnCardReport = vrep_ext_noop_r1;
    rep_ext.OnNetworkReport = vrep_ext_noop_r1;
    (void)RilInitOps(&rep);
    (void)RilInitOpsExt(&rep_ext);
    g_vcap.Reset();
}

/* ==================== Mock Parcel & Heap-Refcounted Binders ==================== */
struct MockParcelR1 {
    uint8_t data[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

struct RefBinderR1 {
    uint32_t magic = 0x5231424Eu;
    int kind = 0; /* 1=voice, 2=modem, 3=net, 4=data, 5=msg, 6=xm_ims, 7=ims, 8=ims_voice, 9=xm_mradio */
    bool heap_owned = false;
    std::atomic<int> refs{1};
};

static RefBinderR1 g_voice_r1{0x5231424Eu, 1, false, {1}};
static RefBinderR1 g_modem_r1{0x5231424Eu, 2, false, {1}};
static RefBinderR1 g_net_r1{0x5231424Eu, 3, false, {1}};
static RefBinderR1 g_data_r1{0x5231424Eu, 4, false, {1}};
static RefBinderR1 g_msg_r1{0x5231424Eu, 5, false, {1}};
static RefBinderR1 g_xm_r1{0x5231424Eu, 6, false, {1}};
static RefBinderR1 g_ims_r1{0x5231424Eu, 7, false, {1}};
static RefBinderR1 g_ims_voice_r1{0x5231424Eu, 8, false, {1}};
static RefBinderR1 g_mradio_r1{0x5231424Eu, 9, false, {1}};

static void mr1_inc(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderR1 *>(b);
    if (rb->magic == 0x5231424Eu && rb->heap_owned) {
        rb->refs.fetch_add(1, std::memory_order_relaxed);
    }
}

static void mr1_dec(AIBinder *b)
{
    if (!b) return;
    auto *rb = reinterpret_cast<RefBinderR1 *>(b);
    if (rb->magic == 0x5231424Eu && rb->heap_owned) {
        if (rb->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            delete rb;
        }
    }
}

static bool mr1_alive(const AIBinder *b)
{
    if (!b) return false;
    const auto *rb = reinterpret_cast<const RefBinderR1 *>(b);
    return rb->magic == 0x5231424Eu;
}

static binder_status_t mr1_prep(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcelR1());
    return 0;
}

static void mr1_del(AParcel *p)
{
    delete reinterpret_cast<MockParcelR1 *>(p);
}

static int32_t mr1_gpos(const AParcel *p)
{
    return reinterpret_cast<const MockParcelR1 *>(p)->pos;
}

static binder_status_t mr1_spos(const AParcel *p, int32_t pos)
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    if (pos < 0 || pos > mp->size) return -EINVAL;
    mp->pos = pos;
    return 0;
}

static binder_status_t mr1_wi32(AParcel *p, int32_t v)
{
    auto *mp = reinterpret_cast<MockParcelR1 *>(p);
    if (mp->pos + 4 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 4);
    mp->pos += 4;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr1_ri32(const AParcel *p, int32_t *v)
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    if (mp->pos + 4 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 4);
    mp->pos += 4;
    return 0;
}

static binder_status_t mr1_wi64(AParcel *p, int64_t v)
{
    auto *mp = reinterpret_cast<MockParcelR1 *>(p);
    if (mp->pos + 8 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    memcpy(mp->data + mp->pos, &v, 8);
    mp->pos += 8;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr1_ri64(const AParcel *p, int64_t *v)
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    if (mp->pos + 8 > mp->size) return -ENODATA;
    memcpy(v, mp->data + mp->pos, 8);
    mp->pos += 8;
    return 0;
}

static binder_status_t mr1_wbool(AParcel *p, bool v) { return mr1_wi32(p, v ? 1 : 0); }

static binder_status_t mr1_rbool(const AParcel *p, bool *v)
{
    int32_t t = 0;
    binder_status_t rc = mr1_ri32(p, &t);
    if (rc == 0 && v) *v = (t != 0);
    return rc;
}

static binder_status_t mr1_wbyte(AParcel *p, int8_t v)
{
    auto *mp = reinterpret_cast<MockParcelR1 *>(p);
    if (mp->pos + 1 > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    mp->data[mp->pos++] = static_cast<uint8_t>(v);
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr1_rbyte(const AParcel *p, int8_t *v)
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    if (mp->pos + 1 > mp->size) return -ENODATA;
    *v = static_cast<int8_t>(mp->data[mp->pos++]);
    return 0;
}

static binder_status_t mr1_wstr(AParcel *p, const char *s, int32_t len)
{
    auto *mp = reinterpret_cast<MockParcelR1 *>(p);
    if (!s || len < 0) return mr1_wi32(p, -1);
    binder_status_t rc = mr1_wi32(p, len);
    if (rc != 0) return rc;
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, s, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr1_rstr(const AParcel *p, void *data, ParcelStringAllocFn alloc)
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    int32_t len = -1;
    if (mr1_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    if (mp->pos + len > mp->size) return -ENODATA;
    char *dst = nullptr;
    if (!alloc(data, len + 1, &dst) || !dst) return -ENOMEM;
    if (len > 0) memcpy(dst, mp->data + mp->pos, static_cast<size_t>(len));
    dst[len] = '\0';
    mp->pos += len;
    return 0;
}

static binder_status_t mr1_wbytes(AParcel *p, const int8_t *buf, int32_t len)
{
    auto *mp = reinterpret_cast<MockParcelR1 *>(p);
    if (!buf || len < 0) return mr1_wi32(p, -1);
    binder_status_t rc = mr1_wi32(p, len);
    if (rc != 0) return rc;
    if (mp->pos + len > static_cast<int32_t>(sizeof(mp->data))) return -ENOMEM;
    if (len > 0) memcpy(mp->data + mp->pos, buf, static_cast<size_t>(len));
    mp->pos += len;
    if (mp->pos > mp->size) mp->size = mp->pos;
    return 0;
}

static binder_status_t mr1_rbytes(const AParcel *p, void *data,
                                  bool (*alloc)(void *, int32_t, int8_t **))
{
    auto *mp = const_cast<MockParcelR1 *>(reinterpret_cast<const MockParcelR1 *>(p));
    int32_t len = -1;
    if (mr1_ri32(p, &len) != 0) return -ENODATA;
    if (len < 0) return 0;
    if (mp->pos + len > mp->size) return -ENODATA;
    int8_t *dst = nullptr;
    if (!alloc(data, len, &dst) || (!dst && len > 0)) return -ENOMEM;
    if (len > 0) memcpy(dst, mp->data + mp->pos, static_cast<size_t>(len));
    mp->pos += len;
    return 0;
}

/* ==================== Mock Transaction Recorder ==================== */
struct TxRecR1 {
    int kind = 0;
    transaction_code_t code = 0;
    int32_t serial = 0;
    int32_t i32[8]{};
    char s0[128]{};
    char s1[128]{};
    int32_t client_id = -1;
};

struct MockStateR1 {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRecR1 recs[512]{};
    size_t n = 0;
    int tx36_hits = 0;
    int tx39_bad_islast = 0;
    int bad_eimscfg_zero = 0;

    void ResetAll()
    {
        pthread_mutex_lock(&mu);
        n = 0;
        tx36_hits = 0;
        tx39_bad_islast = 0;
        bad_eimscfg_zero = 0;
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

    bool Last(int kind, transaction_code_t code, TxRecR1 *out)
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

    bool LastTx12Matching(const char *cmd, TxRecR1 *out)
    {
        pthread_mutex_lock(&mu);
        bool ok = false;
        for (size_t i = n; i > 0; --i) {
            if (recs[i - 1].kind == 9 && recs[i - 1].code == 12u &&
                strcmp(recs[i - 1].s0, cmd) == 0) {
                if (out) *out = recs[i - 1];
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return ok;
    }

    size_t CountTx12Cmd(const char *cmd)
    {
        pthread_mutex_lock(&mu);
        size_t c = 0;
        for (size_t i = 0; i < n; ++i) {
            if (recs[i].kind == 9 && recs[i].code == 12u &&
                strcmp(recs[i].s0, cmd) == 0) {
                c++;
            }
        }
        pthread_mutex_unlock(&mu);
        return c;
    }
};

static MockStateR1 g_mr1;

static bool read_mp_str_r1(MockParcelR1 *mp, char *dst, size_t cap)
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

static binder_status_t mr1_tx(AIBinder *b, transaction_code_t code,
                              AParcel **in, AParcel **out, binder_flags_t)
{
    if (out) *out = nullptr;
    auto *rb = reinterpret_cast<RefBinderR1 *>(b);
    TxRecR1 rec{};
    rec.kind = rb ? rb->kind : 0;
    rec.code = code;

    if (in && *in) {
        auto *mp = reinterpret_cast<MockParcelR1 *>(*in);
        mp->pos = 0;
        if (rec.kind == 9 && code == 12u) { /* IXmRadioM::sendRequestStrings(serial, String[], clientId) */
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.serial, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            int32_t cnt = 0;
            if (mp->pos + 4 <= mp->size) {
                memcpy(&cnt, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            if (cnt >= 1) (void)read_mp_str_r1(mp, rec.s0, sizeof(rec.s0));
            if (cnt >= 2) (void)read_mp_str_r1(mp, rec.s1, sizeof(rec.s1));
            for (int32_t k = 2; k < cnt; ++k) {
                char disc[64]{};
                (void)read_mp_str_r1(mp, disc, sizeof(disc));
            }
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.client_id, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
        } else if (rec.kind == 6 && code == 44u) { /* setModemImsCfg(serial, keys, vals, type) */
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.serial, mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            (void)read_mp_str_r1(mp, rec.s0, sizeof(rec.s0));
            (void)read_mp_str_r1(mp, rec.s1, sizeof(rec.s1));
            if (mp->pos + 4 <= mp->size) {
                memcpy(&rec.i32[0], mp->data + mp->pos, 4);
            }
        } else {
            for (int k = 0; k < 8 && mp->pos + 4 <= mp->size; ++k) {
                memcpy(&rec.i32[k], mp->data + mp->pos, 4);
                mp->pos += 4;
            }
            rec.serial = rec.i32[0];
        }
        mr1_del(*in);
        *in = nullptr;
    }

    pthread_mutex_lock(&g_mr1.mu);
    if (rec.kind == 6 && code == 36u) g_mr1.tx36_hits++;
    if (rec.kind == 6 && code == 39u && rec.i32[4] != 0) g_mr1.tx39_bad_islast++;
    if (rec.kind == 9 && code == 12u && strstr(rec.s0, "AT+EIMSCFG=0,0,0,0") != nullptr) {
        g_mr1.bad_eimscfg_zero++;
    }
    if (g_mr1.n < 512u) {
        g_mr1.recs[g_mr1.n++] = rec;
    }
    pthread_mutex_unlock(&g_mr1.mu);
    return 0;
}

/* ==================== Wire Peer Helper ==================== */
struct WirePeerR1 {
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

/* ==================== Client Setup & Parcel Builders ==================== */
static void setup_cli_r1(AidlRadioV3Client &cli, bool with_mradio = true)
{
    cli.api_.ok = true;
    cli.api_.incStrong = mr1_inc;
    cli.api_.decStrong = mr1_dec;
    cli.api_.isAlive = mr1_alive;
    cli.api_.prepareTx = mr1_prep;
    cli.api_.transact = mr1_tx;
    cli.api_.parcelDelete = mr1_del;
    cli.api_.getDataPos = mr1_gpos;
    cli.api_.setDataPos = mr1_spos;
    cli.api_.writeInt32 = mr1_wi32;
    cli.api_.readInt32 = mr1_ri32;
    cli.api_.writeInt64 = mr1_wi64;
    cli.api_.readInt64 = mr1_ri64;
    cli.api_.writeBool = mr1_wbool;
    cli.api_.readBool = mr1_rbool;
    cli.api_.writeByte = mr1_wbyte;
    cli.api_.readByte = mr1_rbyte;
    cli.api_.writeString = mr1_wstr;
    cli.api_.readString = mr1_rstr;
    cli.api_.writeByteArray = mr1_wbytes;
    cli.api_.readByteArray = mr1_rbytes;

    for (int s = 0; s < 2; ++s) {
        cli.slots_[s].voice = reinterpret_cast<AIBinder *>(&g_voice_r1);
        cli.slots_[s].modem = reinterpret_cast<AIBinder *>(&g_modem_r1);
        cli.slots_[s].network = reinterpret_cast<AIBinder *>(&g_net_r1);
        cli.slots_[s].data = reinterpret_cast<AIBinder *>(&g_data_r1);
        cli.slots_[s].messaging = reinterpret_cast<AIBinder *>(&g_msg_r1);
        cli.slots_[s].msg_resp = reinterpret_cast<AIBinder *>(&g_msg_r1);
        cli.slots_[s].xm_ims = reinterpret_cast<AIBinder *>(&g_xm_r1);
        cli.slots_[s].xm_ims_resp = reinterpret_cast<AIBinder *>(&g_xm_r1);
        cli.slots_[s].ims = reinterpret_cast<AIBinder *>(&g_ims_r1);
        cli.slots_[s].ims_voice = reinterpret_cast<AIBinder *>(&g_ims_voice_r1);
        cli.slots_[s].xm_mradio = with_mradio ? reinterpret_cast<AIBinder *>(&g_mradio_r1) : nullptr;
    }
    cli.cache_sim_[0] = kSimReady;
    cli.cache_radio_[0] = 1;
    cli.cache_vonr_[0] = true;
}

static void build_resp_info_r1(MockParcelR1 &mp, int32_t serial, int32_t err)
{
    int32_t start = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* non-null */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* size placeholder */
    int32_t body = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* SOLICITED */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), serial);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), err);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
}

static void build_reg_state_parcel_r1(MockParcelR1 &mp, int32_t reg_state, int32_t rat_aidl)
{
    int32_t start = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* non-null */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* size placeholder */
    int32_t body = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), reg_state);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), rat_aidl);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* reason */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* null CellIdentity */
    mr1_wstr(reinterpret_cast<AParcel *>(&mp), "46000", 5);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* null AccessTechnologySpecificInfo */
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
}

static void inject_ims_reg_info_r1(AidlRadioV3Client &cli, int slot,
                                   int32_t reg, int32_t rat_type, int32_t ext)
{
    MockParcelR1 mp;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* indType */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 3); /* cnt */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), reg);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), rat_type);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), ext);
    mp.pos = 0;
    cli.handle_xm_ims_ind(slot, 18u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_ims_reg_status_report_r1(AidlRadioV3Client &cli, int slot, int32_t rtype, int32_t acct)
{
    MockParcelR1 mp;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* indType */
    int32_t start = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* non-null */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* size */
    int32_t body = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), rtype);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), acct);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 600);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
    mp.pos = 0;
    cli.handle_xm_ims_ind(slot, 17u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_code35_r1(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t err)
{
    MockParcelR1 mp;
    build_resp_info_r1(mp, serial, err);
    mp.pos = 0;
    cli.handle_xm_ims_resp(slot, 35u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_code7_r1(AidlRadioV3Client &cli, int slot, int32_t serial, int32_t err,
                            const char *const *lines = nullptr, int32_t nlines = 0)
{
    MockParcelR1 mp;
    build_resp_info_r1(mp, serial, err);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), nlines);
    for (int32_t i = 0; i < nlines; ++i) {
        const char *s = (lines && lines[i]) ? lines[i] : "";
        mr1_wstr(reinterpret_cast<AParcel *>(&mp), s, static_cast<int32_t>(strlen(s)));
    }
    mp.pos = 0;
    cli.handle_xm_mradio_resp(slot, 7u, reinterpret_cast<const AParcel *>(&mp));
}

static void inject_net_reg_resp_r1(AidlRadioV3Client &cli, int slot, bool is_ps,
                                   int32_t reg_state, int32_t rat_aidl)
{
    struct dijun_sc_hdr40 nh {};
    int32_t ser = cli.alloc_pending(-1, nh, nullptr, slot, is_ps ? 2 : 1, 0, true);
    MockParcelR1 mp;
    build_resp_info_r1(mp, ser, 0);
    build_reg_state_parcel_r1(mp, reg_state, rat_aidl);
    mp.pos = 0;
    cli.handle_net_resp(slot, is_ps ? 8u : 15u, reinterpret_cast<const AParcel *>(&mp));
}

static void dispatch_sms_r1(AidlRadioV3Client &cli, int client_fd, uint32_t opcode,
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

static void complete_sms_resp_r1(AidlRadioV3Client &cli, bool via_xm_ims,
                                 int32_t serial, int32_t radio_err, int32_t mr, int32_t err_code)
{
    MockParcelR1 mp;
    build_resp_info_r1(mp, serial, radio_err);
    int32_t start = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 1); /* non-null SendSmsResult */
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* size */
    int32_t body = mp.pos;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), mr);
    mr1_wstr(reinterpret_cast<AParcel *>(&mp), "", 0);
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), err_code);
    int32_t sz = mp.pos - body + 4;
    memcpy(mp.data + start + 4, &sz, 4);
    mp.pos = 0;
    if (via_xm_ims) {
        cli.handle_xm_ims_resp(0, 5u, reinterpret_cast<const AParcel *>(&mp));
    } else {
        cli.handle_msg_resp(0, 14u, reinterpret_cast<const AParcel *>(&mp));
    }
}

static void inject_mt_sms_r1(AidlRadioV3Client &cli, int slot, bool via_xm_ims,
                             const uint8_t *pdu, size_t pdu_len)
{
    MockParcelR1 mp;
    mr1_wi32(reinterpret_cast<AParcel *>(&mp), 0); /* indType */
    mr1_wbytes(reinterpret_cast<AParcel *>(&mp),
               reinterpret_cast<const int8_t *>(pdu), static_cast<int32_t>(pdu_len));
    mp.pos = 0;
    if (via_xm_ims) {
        cli.handle_xm_ims_ind(slot, 6u, reinterpret_cast<const AParcel *>(&mp));
    } else {
        cli.handle_msg_ind(slot, 4u, reinterpret_cast<const AParcel *>(&mp));
    }
}

static void dispatch_sms_ack_r1(AidlRadioV3Client &cli, int client_fd, uint32_t seq_id)
{
    struct dijun_ril_sms_ack_req ack {};
    ack.base = {0, 7701, 2008, 0};
    ack.success = 1;
    ack.cause = 0;
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.opcode = DIJUN_RIL_OP_SEND_SMS_ACK;
    h.seq_id = seq_id;
    h.payload_len = sizeof(ack);
    (void)cli.Dispatch(client_fd, h, reinterpret_cast<const uint8_t *>(&ack));
}

static void finish_vonr_barrier_chain_r1(AidlRadioV3Client &cli, int slot,
                                         const char *expect_eimscfg_set,
                                         const char *readback_eimscfg,
                                         const char *readback_cevdp,
                                         bool expect_cevdp_set4,
                                         const char *tag)
{
    TxRecR1 tx41{};
    CHECK_R1(g_mr1.Last(6, 41u, &tx41), "%s: tx=41 emitted", tag);
    CHECK_R1(cli.xm_tx41_barrier_[slot].in_flight &&
             cli.xm_tx41_barrier_[slot].pending_tx41_serial == static_cast<uint32_t>(tx41.serial) &&
             g_mr1.CountTx12Cmd(expect_eimscfg_set) == 0,
             "%s: R4-A1 barrier holds tx=12 strictly until code=35", tag);
    inject_code35_r1(cli, slot, tx41.serial, 0);

    TxRecR1 tx12_set{};
    CHECK_R1(g_mr1.LastTx12Matching(expect_eimscfg_set, &tx12_set),
             "%s: code=35 dispatched tx=12 '%s'", tag, expect_eimscfg_set);
    inject_code7_r1(cli, slot, tx12_set.serial, 0);

    TxRecR1 q_eims{};
    CHECK_R1(g_mr1.LastTx12Matching("AT+EIMSCFG?", &q_eims),
             "%s: chained AT+EIMSCFG? after code=7 OK", tag);
    const char *eims_lines[1] = {readback_eimscfg};
    inject_code7_r1(cli, slot, q_eims.serial, 0, eims_lines, 1);

    TxRecR1 q_cevdp{};
    CHECK_R1(g_mr1.LastTx12Matching("AT+CEVDP?", &q_cevdp),
             "%s: chained AT+CEVDP? after AT+EIMSCFG?", tag);
    const char *cevdp_lines[1] = {readback_cevdp};
    inject_code7_r1(cli, slot, q_cevdp.serial, 0, cevdp_lines, 1);

    if (expect_cevdp_set4) {
        TxRecR1 set4{};
        CHECK_R1(g_mr1.LastTx12Matching("AT+CEVDP=4", &set4),
                 "%s: AT+CEVDP=4 emitted on cevdp<4", tag);
        inject_code7_r1(cli, slot, set4.serial, 0);
        CHECK_R1(cli.xm_vonr_cevdp_set_state_[slot] == 1,
                 "%s: cevdp_set_state==1 after AT+CEVDP=4 OK", tag);
    }
    CHECK_R1(cli.xm_vonr_at_acked_[slot] && cli.cache_vonr_[slot],
             "%s: VoNR intact (vonr=1/1, vonr_at=1)", tag);
}

/* ==================== R1: Exact #612 Live Replay & 5G SA cs=1/12 Probe ==================== */
static void test_r1_5gsa_vonr_cs1_12_auto_probe_and_preserve_vonr(void)
{
    init_vendor_r1();
    g_mr1.ResetAll();

    char status_path[256]{};
    snprintf(status_path, sizeof(status_path), "%s/r4p8_r1_status_%ld.txt",
             test_tmpdir_r1(), (long)getpid());
    unlink(status_path);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR1>();
    CHECK_R1(wp_u->Open(*hub_u), "R1a: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r1(cli, true);

    CHECK_R1(kTechNr == 12 && kTechLte == 9 && kTechLteCa == 10,
             "R1a: radio tech constants verified (kTechNr=12, kTechLte=9, kTechLteCa=10)");

    /* Step 1: Pre-reg activate_xm_ims_slot (ims_reg=0 -> sms=0, VoNR=3) exactly like #612 boot */
    cli.activate_xm_ims_slot(0, false);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,0,1",
                                 "+EIMSCFG: 3,0,0,0,0,1", "+CEVDP: 3", true, "R1a-boot");
    CHECK_R1(cli.xm_ims_sms_over_ip_sent_[0] == 0 && cli.xm_imscfg_sms_sent_[0] == 0,
             "R1a-boot: pre-reg activate pushed sms_over_ip=0, imscfg_sms=0");

    /* Step 2: Modem camps on 5G SA VoNR: cs=1/12 (HOME, kTechNr=12) + ps=1/12 (HOME, kTechNr=12) */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    CHECK_R1(cli.is_5g_sa_without_cs_locked(0),
             "R1a: is_5g_sa_without_cs_locked(cs=1/12, ps=1/12) == true");

    /* Step 3: Exact #612 trigger: imsRegInfoInd(reg=1, ext=0x1) */
    g_mr1.ClearLog();
    wp_u->Clear();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    TxRecR1 tx44{};
    CHECK_R1(g_mr1.Last(6, 44u, &tx44) &&
             strcmp(tx44.s0, "sms_over_ip,sms_over_sgs") == 0 &&
             strcmp(tx44.s1, "1,1") == 0,
             "R1a: cs=1/12 + ext=0x1 auto-emitted tx=44 sms_over_ip=1,1");
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1 && cli.xm_sms_probe_ms_[0] > 0 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
             "R1a: sms_probe=1 armed & xm_sms_ready=true");

    /* Step 4: Barrier serializes tx=41(sms=1) -> code=35 -> AT+EIMSCFG=3,0,0,0,1,1 -> AT+CEVDP=4 */
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 3", true, "R1a-probe");

    /* Step 5: Verify bitmask discipline: ext=0x9 (0x1 | 0x8 WFC) MUST NOT falsely confirm SMS! */
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x9);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1,
             "R1f: ext=0x9 (0x1|0x8 WFC without bit2=0x4) does NOT falsely set probe=2 (probe=%u)",
             (unsigned)cli.xm_sms_probe_state_[0]);

    /* Step 6: T800 SIP re-REGISTER succeeds -> ext=0x5 (0x1 Voice | 0x4 SMS-over-IP) */
    wp_u->Clear();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x5);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 2 && cli.xm_sms_probe_ms_[0] == 0 &&
             cli.cache_ims_reg_[0] && cli.cache_ims_tech_[0] == DIJUN_IMS_REG_TECH_NR &&
             cli.cache_vonr_[0] && cli.xm_vonr_at_acked_[0] &&
             !cli.ims_reg_sms_cap_denied_locked(0),
             "R1a: ext=0x5 confirmed probe=2, ims_reg=1, ims_tech=NR(3), vonr=1/1, vonr_at=1, sms_cap_denied=0");

    /* Step 7: Feed IMS_REG_CHANGED event into dijun_ril_vendor.c & check HRIL_IMS_CALL_TYPE_SMS=FULL */
    struct dijun_sc_hdr40 eh {};
    struct dijun_ril_ims_reg_msg ev_rm {};
    CHECK_R1(wp_u->DrainLastOpcode(DIJUN_RIL_EVT_IMS_REG_CHANGED, &eh,
                                   reinterpret_cast<uint8_t *>(&ev_rm), sizeof(ev_rm)) >= 1 &&
             ev_rm.is_registered == 1 && ev_rm.reg_tech == DIJUN_IMS_REG_TECH_NR &&
             (ev_rm.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) == 0,
             "R1a-wire: EVT_IMS_REG_CHANGED carries reg=1, tech=3, NO_SMS_CAP=0");
    dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&ev_rm), sizeof(ev_rm));
    CHECK_R1(g_vcap.ims_srv_cnt >= 1 && g_vcap.last_voice_srv_status == 2 &&
             g_vcap.last_sms_srv_status == 2,
             "R1a-vendor: HNOTI 4002 reports VOICE=FULL(2) AND SMS=FULL(2) (voice=%d sms=%d)",
             g_vcap.last_voice_srv_status, g_vcap.last_sms_srv_status);

    /* Check status snapshot fields */
    cli.write_ril_status_snapshot(true);
    char sbuf[4096]{};
    CHECK_R1(read_file_all_r1(status_path, sbuf, sizeof(sbuf)) &&
             strstr(sbuf, "build_id=fix-r4p8-r1-r2-gate-and-hotbind-20261213") != nullptr &&
             strstr(sbuf, "cs=1/12 ps=1/12") != nullptr &&
             strstr(sbuf, "ims_reg=1 ims_tech=3") != nullptr &&
             strstr(sbuf, "vonr=1/1") != nullptr &&
             strstr(sbuf, "vonr_at=1") != nullptr &&
             strstr(sbuf, "sms_ip=1 xm_sms=1 sms_probe=2 xm_ext=0x5") != nullptr,
             "R1a-status: snapshot verifies build_id, cs=1/12, ps=1/12, vonr=1/1, vonr_at=1, sms_probe=2, xm_ext=0x5");

    /* R1b: Roaming 5G SA VoNR (cs=5/12, ps=5/12) */
    cli.TestSetSlotCsReg(0, true, 5, kTechNr);
    cli.TestSetSlotPsReg(0, true, 5, kTechNr);
    CHECK_R1(cli.is_5g_sa_without_cs_locked(0),
             "R1b: roaming 5G SA VoNR cs=5/12 + ps=5/12 treated as no_legacy_cs");

    /* R1c: Out-of-order boot (imsRegInfoInd(1, ext=0x1) arrives BEFORE ps=1/12 & cs=1/12) */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0); /* dereg */
    cli.cache_cs_valid_[0] = false;
    cli.cache_ps_valid_[0] = false;
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 0 && cli.xm_ims_sms_over_ip_sent_[0] == 0,
             "R1c: before PS/CS reg arrive, ext=0x1 waits cleanly");
    inject_net_reg_resp_r1(cli, 0, true /* PS */, 1, 20 /* AIDL NR -> kTechNr=12 */);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 0,
             "R1c: PS=1/12 without CS valid yet waits cleanly");
    inject_net_reg_resp_r1(cli, 0, false /* CS */, 1, 20 /* AIDL NR -> kTechNr=12 */);
    CHECK_R1(cli.is_5g_sa_without_cs_locked(0) && cli.xm_sms_probe_state_[0] == 1 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_imscfg_sms_sent_[0] == 1,
             "R1c: late handle_net_resp(CS=1/12) auto-triggers sms_probe=1 & tx=44/tx=41");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R1c-late-cs");

    /* R1d: Active probe=1 survives cs=0/0 -> cs=1/12 update AND code=17 before code=18 under cs=1/12 */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 0, kTechUnknown);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1, "R1d: probe=1 armed on cs=0/0");
    inject_net_reg_resp_r1(cli, 0, false /* CS */, 1, 20 /* cs=1/12 */);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1 && cli.is_5g_sa_without_cs_locked(0),
             "R1d: cs=0/0 -> cs=1/12 update preserves active probe=1 without aborting");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R1d-keep");

    /* code=17 before code=18(ext=0x1) under cs=1/12 */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr1.ClearLog();
    inject_ims_reg_status_report_r1(cli, 0, 1, 0);
    CHECK_R1(cli.xm_ims_sms_over_ip_sent_[0] == 1 && cli.xm_sms_probe_state_[0] == 0,
             "R1d-17: code=17 pushed sms_over_ip=1");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R1d-17");
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1 &&
             g_mr1.Count(6, 44u) == 0 && g_mr1.Count(6, 41u) == 0,
             "R1d-17: code=18(ext=0x1) under cs=1/12 arms probe=1 WITHOUT tearing down sms=1");

    /* R1e: Overlapping activate() tx=41(sms=0) gen=N in-flight when sms_probe fires gen=N+1 */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.last_xm_activate_ms_[0] = 0;
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_mr1.ClearLog();
    cli.activate_xm_ims_slot(0, false); /* tx=41(sms=0) in-flight, do NOT send code=35 yet! */
    TxRecR1 tx41_old{};
    CHECK_R1(g_mr1.Last(6, 41u, &tx41_old) && cli.xm_tx41_barrier_[0].in_flight,
             "R1e: activate tx=41(sms=0) in-flight");
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1); /* sms_probe fires tx=41(sms=1) -> newer gen */
    TxRecR1 tx41_new{};
    CHECK_R1(g_mr1.Last(6, 41u, &tx41_new) && tx41_new.serial != tx41_old.serial,
             "R1e: sms_probe issued newer tx=41(sms=1) serial");
    inject_code35_r1(cli, 0, tx41_old.serial, 0); /* stale code=35 MUST be ignored! */
    CHECK_R1(g_mr1.Count(9, 12u) == 0 && cli.xm_tx41_barrier_[0].in_flight,
             "R1e: stale activate code=35 ignored without premature tx=12");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R1e-overlap");

    wp_u->Close(*hub_u);
    unlink(status_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");
    printf("[PASS] R1: 5G SA VoNR cs=1/12 auto sms_probe, ext=0x5 confirmation & VoNR preservation verified\n");
}

/* ==================== R2: Carrier Rejection Fail-Safe & EPSFB Recovery ==================== */
static void test_r2_carrier_reject_failsafe_and_epsfb_recovery(void)
{
    init_vendor_r1();
    g_mr1.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR1>();
    CHECK_R1(wp_u->Open(*hub_u), "R2: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r1(cli, true);

    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;

    /* R2a: Carrier genuinely rejects sms=1 (ext=0x1 persists >8000ms) -> honest revert keeping VoNR */
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R2a-probe");
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1 && cli.xm_sms_probe_ms_[0] > 0, "R2a: probe=1 armed");

    g_mr1.ClearLog();
    wp_u->Clear();
    const int64_t now_r2a = monotonic_ms();
    cli.xm_sms_probe_ms_[0] = now_r2a - AidlRadioV3Client::kXmSmsProbeGraceMs - 50;
    cli.MaybePeriodicRegSync(now_r2a);
    TxRecR1 rev44{};
    CHECK_R1(cli.xm_sms_probe_state_[0] == 3 &&
             cli.xm_ims_sms_over_ip_sent_[0] == 0 && cli.xm_imscfg_sms_sent_[0] == 0 &&
             g_mr1.Last(6, 44u, &rev44) && strcmp(rev44.s1, "0,1") == 0,
             "R2a: >8s timeout reverted honestly to probe=3, sms_over_ip=0");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,0,1",
                                 "+EIMSCFG: 3,0,0,0,0,1", "+CEVDP: 4", false, "R2a-revert-vonr");
    CHECK_R1(cli.cache_ims_reg_[0] && cli.cache_vonr_[0] && cli.xm_vonr_at_acked_[0] &&
             cli.ims_reg_sms_cap_denied_locked(0),
             "R2a: revert kept ims_reg=1 & vonr=1/1 & vonr_at=1 while reporting sms_cap_denied=1");

    /* Zero retry storm on repeated sync / ext=0x1 */
    g_mr1.ClearLog();
    cli.MaybePeriodicRegSync(now_r2a + 5000);
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    cli.MaybePeriodicRegSync(now_r2a + 15000);
    CHECK_R1(g_mr1.Count(6, 44u) == 0 && g_mr1.Count(6, 41u) == 0 && g_mr1.Count(9, 12u) == 0 &&
             cli.xm_sms_probe_state_[0] == 3,
             "R2a: ZERO retry storm after probe=3 denial");

    /* R2b: Modem rejects tx=41(sms=1) asynchronously (code=35 radio_err=6) -> safe 8s revert restores VoNR */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    TxRecR1 fail41{};
    CHECK_R1(g_mr1.Last(6, 41u, &fail41) && cli.xm_sms_probe_state_[0] == 1, "R2b: tx=41(sms=1) sent");
    inject_code35_r1(cli, 0, fail41.serial, 6 /* REQUEST_NOT_SUPPORTED */);
    CHECK_R1(cli.xm_imscfg_sms_sent_[0] == -1 && !cli.xm_sms_over_ip_confirmed_sent_locked(0) &&
             g_mr1.Count(9, 12u) == 0,
             "R2b: code=35 err=6 marked xm_imscfg_sms=-1 and suppressed unsafe tx=12");
    g_mr1.ClearLog();
    const int64_t now_r2b = monotonic_ms();
    cli.xm_sms_probe_ms_[0] = now_r2b - AidlRadioV3Client::kXmSmsProbeGraceMs - 100;
    cli.MaybePeriodicRegSync(now_r2b);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 3 && cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
             cli.xm_imscfg_sms_sent_[0] == 0,
             "R2b: timeout cleanly reverted tx=44(0,1) + tx=41(sms=0)");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,0,1",
                                 "+EIMSCFG: 3,0,0,0,0,1", "+CEVDP: 4", false, "R2b-restore-vonr");

    /* R2c: Post-confirmed ext=0x5 -> ext=0x1 carrier revoke on cs=1/12 respects revoke & keeps VoNR */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.xm_ims_sms_over_ip_sent_[0] = 0;
    cli.xm_imscfg_sms_sent_[0] = 0;
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x5);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R2c-conf");
    CHECK_R1(cli.xm_sms_probe_state_[0] == 2, "R2c: probe=2 confirmed");
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1); /* carrier revokes bit 0x4 in-place */
    CHECK_R1(cli.xm_sms_probe_state_[0] == 2 && cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
             cli.xm_imscfg_sms_sent_[0] == 0,
             "R2c: post-0x5 revoke respected without re-probe loop");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,0,1",
                                 "+EIMSCFG: 3,0,0,0,0,1", "+CEVDP: 4", false, "R2c-revoke-vonr");

    /* R2d: EPSFB 5G SA(cs=1/12, ext=0x5) -> 4G(cs=1/9, ext=0x1) -> 5G SA(cs=1/12) re-probes! */
    inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x5);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R2d-5g");
    /* Drop to 4G LTE CSFB */
    cli.TestSetSlotCsReg(0, true, 1, kTechLte);
    cli.TestSetSlotPsReg(0, true, 1, kTechLte);
    g_mr1.ClearLog();
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,0,1",
                                 "+EIMSCFG: 3,0,0,0,0,1", "+CEVDP: 4", false, "R2d-4g");
    /* Return to 5G SA VoNR (cs=1/12, ps=1/12) via handle_net_resp */
    g_mr1.ClearLog();
    inject_net_reg_resp_r1(cli, 0, true /* PS */, 1, 20 /* NR */);
    inject_net_reg_resp_r1(cli, 0, false /* CS */, 1, 20 /* NR cs=1/12 */);
    CHECK_R1(cli.xm_sms_probe_state_[0] == 1 && cli.xm_ims_sms_over_ip_sent_[0] == 1 &&
             cli.xm_imscfg_sms_sent_[0] == 1,
             "R2d: EPSFB 4G -> 5G SA(cs=1/12) return breaks secondary lock & re-probes sms=1");
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R2d-return");

    wp_u->Close(*hub_u);
    printf("[PASS] R2: carrier reject fail-safe, zero retry storm, VoNR preservation & EPSFB recovery verified\n");
}

/* ==================== R3: Complete SMS TX & MT RX Paths on cs=1/12 ==================== */
static void test_r3_sms_tx_and_mt_rx_on_cs1_12(void)
{
    init_vendor_r1();
    g_mr1.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR1>();
    CHECK_R1(wp_u->Open(*hub_u), "R3: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r1(cli, true);

    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    inject_ims_reg_info_r1(cli, 0, 1, 0, 0x5);
    finish_vonr_barrier_chain_r1(cli, 0, "AT+EIMSCFG=3,0,0,0,1,1",
                                 "+EIMSCFG: 3,0,0,0,1,1", "+CEVDP: 4", false, "R3-init");

    /* R3a-cfg: DIJUN_RIL_OP_IMS_GET_SMS_CONFIG -> bridge returns -1 -> vendor delivers 4-byte cfg==1 */
    wp_u->Clear();
    {
        struct dijun_ril_req_base gb {};
        gb.slot_id = 0;
        gb.ril_serial = 8801;
        gb.ril_request = HREQ_IMS_GET_SMS_CONFIG;
        struct dijun_sc_hdr40 gh {};
        gh.magic = DIJUN_SC_MAGIC;
        gh.version = DIJUN_SC_VERSION;
        gh.opcode = DIJUN_RIL_OP_IMS_GET_SMS_CONFIG;
        gh.seq_id = 301;
        gh.payload_len = sizeof(gb);
        (void)cli.Dispatch(wp_u->sv[0], gh, reinterpret_cast<const uint8_t *>(&gb));
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_scalar_msg sm {};
        CHECK_R1(wp_u->PopOpcode(DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, &rh,
                                 reinterpret_cast<uint8_t *>(&sm), sizeof(sm)) &&
                 sm.base.hril_error == 0 && sm.value0 == -1,
                 "R3a-cfg: GetImsSmsConfig returns tri-state -1 cleanly");
        dijun_ril_vendor_test_dispatch_wire(&rh, reinterpret_cast<const uint8_t *>(&sm), sizeof(sm));
        CHECK_R1(g_vcap.ims_sms_cfg_cnt >= 1 && g_vcap.last_ims_sms_cfg == 1,
                 "R3a-cfg: vendor delivers 4-byte ImsGetSmsConfig == 1 (got %d)", g_vcap.last_ims_sms_cfg);
    }

    /* R3a: SEND_IMS_SMS (0x605) on cs=1/12 + xm_sms=1 -> route=4 (IXmExtImsRadio tx=5) */
    g_mr1.ClearLog();
    wp_u->Clear();
    dispatch_sms_r1(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 302, 8802);
    TxRecR1 tx5{};
    CHECK_R1(g_mr1.Count(6, 5u) == 1 && g_mr1.Count(5, 14u) == 0 && g_mr1.Last(6, 5u, &tx5),
             "R3a: SEND_IMS_SMS on cs=1/12 routes straight to route=4 (tx=5)");
    complete_sms_resp_r1(cli, true, tx5.serial, 0, 41, 0);
    {
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sr {};
        CHECK_R1(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_IMS_SMS, &rh,
                                 reinterpret_cast<uint8_t *>(&sr), sizeof(sr)) &&
                 sr.base.hril_error == 0 && sr.msg_ref == 41,
                 "R3a: SEND_IMS_SMS completed with err=0, mr=41");
    }

    /* R3b: SEND_GSM_SMS (0x600), SEND_SMS_EXPECT_MORE (0x601), SEND_CDMA_SMS on cs=1/12 + xm_sms=1 -> direct route=4! */
    for (int k = 0; k < 3; ++k) {
        const uint32_t op = (k == 0) ? DIJUN_RIL_OP_SEND_GSM_SMS
                                     : ((k == 1) ? DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE
                                                 : DIJUN_RIL_OP_SEND_CDMA_SMS);
        g_mr1.ClearLog();
        wp_u->Clear();
        dispatch_sms_r1(cli, wp_u->sv[0], op, 310u + (uint32_t)k, 8810 + k, (k == 2) ? 2 : 1);
        TxRecR1 tx5_b{};
        CHECK_R1(g_mr1.Count(6, 5u) == 1 && g_mr1.Count(5, 14u) == 0 &&
                 g_mr1.Count(5, 15u) == 0 && g_mr1.Count(5, 11u) == 0 &&
                 g_mr1.Last(6, 5u, &tx5_b),
                 "R3b[%d]: op=0x%x on cs=1/12 + xm_sms=1 routes DIRECTLY to route=4 (tx=5)", k, op);
        complete_sms_resp_r1(cli, true, tx5_b.serial, 0, 50 + k, 0);
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sr {};
        CHECK_R1(wp_u->PopOpcode(op, &rh, reinterpret_cast<uint8_t *>(&sr), sizeof(sr)) &&
                 sr.base.hril_error == 0 && sr.msg_ref == 50 + k,
                 "R3b[%d]: op=0x%x completed via route=4 with mr=%d", k, op, 50 + k);
    }

    /* R3c-1: route=1 -> route=4 fallback on 40/331/mr=0 when xm_sms_ready=true */
    {
        g_mr1.ClearLog();
        wp_u->Clear();
        /* Simulate an in-flight route=1 SEND_GSM_SMS (e.g. queued before cs=1/12) that fails with 40/331/mr=0 */
        struct dijun_ril_sms_req sr_fb {};
        sr_fb.base = {0, 8820, 2001, 0};
        sr_fb.tech = 1;
        copy_str(sr_fb.smsc_pdu, sizeof(sr_fb.smsc_pdu), "00");
        copy_str(sr_fb.pdu, sizeof(sr_fb.pdu), "00010005810180F600000331D80C");
        struct dijun_sc_hdr40 h_fb {};
        h_fb.magic = DIJUN_SC_MAGIC;
        h_fb.version = DIJUN_SC_VERSION;
        h_fb.opcode = DIJUN_RIL_OP_SEND_GSM_SMS;
        h_fb.seq_id = 320;
        h_fb.payload_len = sizeof(sr_fb);
        int32_t ser_r1 = cli.alloc_pending(wp_u->sv[0], h_fb,
                                           reinterpret_cast<const uint8_t *>(&sr_fb),
                                           0, sr_fb.base.ril_request, sr_fb.base.ril_serial, false);
        cli.set_pending_sms_meta(ser_r1, 1 /* route=1 */, false);
        cli.sms_tx_inflight_serial_[0] = ser_r1;
        complete_sms_resp_r1(cli, false, ser_r1, 40 /* SMS_SEND_FAIL_RETRY */, 0, 331);
        TxRecR1 fb_tx5{};
        CHECK_R1(g_mr1.Count(6, 5u) == 1 && g_mr1.Last(6, 5u, &fb_tx5),
                 "R3c-1: route=1 failure (40/331/mr=0) under cs=1/12 fell back cleanly to route=4 (tx=5)");
        complete_sms_resp_r1(cli, true, fb_tx5.serial, 0, 61, 0);
        struct dijun_sc_hdr40 rh {};
        struct dijun_ril_sms_resp_msg sr {};
        CHECK_R1(wp_u->PopOpcode(DIJUN_RIL_OP_SEND_GSM_SMS, &rh,
                                 reinterpret_cast<uint8_t *>(&sr), sizeof(sr)) &&
                 sr.base.hril_error == 0 && sr.msg_ref == 61,
                 "R3c-1: route=1 -> route=4 fallback succeeded with mr=61");
    }

    /* R3c-2: route=4 -> route=1 single fallback on 40/331/mr=0 (never loops back!) */
    {
        g_mr1.ClearLog();
        wp_u->Clear();
        dispatch_sms_r1(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_IMS_SMS, 321, 8821);
        TxRecR1 tx5_c{};
        CHECK_R1(g_mr1.Last(6, 5u, &tx5_c), "R3c-2: starts on route=4");
        complete_sms_resp_r1(cli, true, tx5_c.serial, 40, 0, 331);
        TxRecR1 fb_tx14{};
        CHECK_R1(g_mr1.Count(5, 14u) == 1 && g_mr1.Last(5, 14u, &fb_tx14),
                 "R3c-2: route=4 40/331/mr=0 fell back once to route=1 (tx=14)");
        complete_sms_resp_r1(cli, false, fb_tx14.serial, 40, 0, 331);
        CHECK_R1(g_mr1.Count(6, 5u) == 1 && g_mr1.Count(5, 14u) == 1,
                 "R3c-2: second failure stops cleanly (zero retry loop)");
        wp_u->Clear();
    }

    /* R3c-3: Denied carrier (probe=3, xm_sms=0) on cs=1/12 -> SEND_GSM_SMS stays on route=1, zero bounce to disabled route=4 */
    {
        cli.xm_sms_probe_state_[0] = 3;
        cli.cache_xm_ext_info_[0] = 0x1;
        cli.xm_ims_sms_over_ip_sent_[0] = 0;
        cli.xm_imscfg_sms_sent_[0] = 0;
        g_mr1.ClearLog();
        wp_u->Clear();
        dispatch_sms_r1(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 322, 8822);
        TxRecR1 tx14_d{};
        CHECK_R1(g_mr1.Count(6, 5u) == 0 && g_mr1.Count(5, 14u) == 1 && g_mr1.Last(5, 14u, &tx14_d),
                 "R3c-3: denied carrier (xm_sms=0) keeps SEND_GSM_SMS on route=1, ZERO tx=5");
        complete_sms_resp_r1(cli, false, tx14_d.serial, 40, 0, 331);
        CHECK_R1(g_mr1.Count(6, 5u) == 0,
                 "R3c-3: route=1 fail with xm_sms=0 does NOT bounce into disabled route=4");
        wp_u->Clear();
        /* Restore confirmed IMS SMS state for MT RX checks */
        cli.xm_sms_probe_state_[0] = 2;
        cli.cache_xm_ext_info_[0] = 0x5;
        cli.xm_ims_sms_over_ip_sent_[0] = 1;
        cli.xm_imscfg_sms_sent_[0] = 1;
    }

    /* R3d: MT SMS RX on cs=1/12 — BOTH IMS (newSmsEx code=6) AND NAS (newSms code=4) + RP-ACK + Dedup */
    {
        const uint8_t pdu_ims[] = {0x07, 0x91, 0x68, 0x31, 0x08, 0x20, 0x00, 0x05, 0xF0, 0x04,
                                   0x0B, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x00, 0x62, 0x21, 0x11,
                                   0x21, 0x00, 0x00, 0x23, 0x03, 0xC8, 0x32, 0x1D};
        const uint8_t pdu_nas[] = {0x07, 0x91, 0x68, 0x31, 0x08, 0x20, 0x00, 0x05, 0xF0, 0x04,
                                   0x0B, 0x81, 0x01, 0x80, 0xF6, 0x00, 0x00, 0x62, 0x21, 0x11,
                                   0x21, 0x00, 0x01, 0x23, 0x03, 0xD4, 0x32, 0x1D};
        g_mr1.ClearLog();
        wp_u->Clear();
        g_vcap.Reset();
        const uint32_t rx_xm0 = cli.sms_rx_xm_[0];
        const uint32_t rx_gsm0 = cli.sms_rx_gsm_[0];

        /* 1) MT SMS over IMS (newSmsEx code=6) */
        inject_mt_sms_r1(cli, 0, true, pdu_ims, sizeof(pdu_ims));
        struct dijun_sc_hdr40 eh {};
        struct dijun_ril_unsol_sms_msg us {};
        CHECK_R1(cli.sms_rx_xm_[0] == rx_xm0 + 1 &&
                 wp_u->PopOpcode(DIJUN_RIL_EVT_NEW_SMS, &eh,
                                 reinterpret_cast<uint8_t *>(&us), sizeof(us)) &&
                 us.sms_type == 0 && us.text[0] != '\0',
                 "R3d-ims: MT SMS over IMS delivered unobstructed on cs=1/12 (sms_rx_xm=%u)",
                 cli.sms_rx_xm_[0]);
        dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&us), sizeof(us));
        CHECK_R1(g_vcap.mt_sms_noti_cnt == 1 && strcmp(g_vcap.last_mt_sms_pdu, us.text) == 0,
                 "R3d-ims: vendor delivered HNOTI_SMS_NEW_SMS with matching PDU");
        dispatch_sms_ack_r1(cli, wp_u->sv[0], 330);
        CHECK_R1(g_mr1.Count(6, 4u) == 1 && g_mr1.Count(5, 3u) == 0,
                 "R3d-ims: RP-ACK routed back to IXmExtImsRadio tx=4");

        /* Duplicate IMS MT SMS -> dropped by dedup & auto RP-ACKed via IXmExtImsRadio tx=4 */
        wp_u->Clear();
        inject_mt_sms_r1(cli, 0, true, pdu_ims, sizeof(pdu_ims));
        CHECK_R1(cli.sms_rx_xm_[0] == rx_xm0 + 1 &&
                 !wp_u->PopOpcode(DIJUN_RIL_EVT_NEW_SMS, &eh,
                                  reinterpret_cast<uint8_t *>(&us), sizeof(us)) &&
                 g_mr1.Count(6, 4u) == 2,
                 "R3d-dedup: duplicate IMS MT SMS dropped & auto RP-ACKed without double delivery");

        /* 2) MT SMS over NAS (newSms code=4) */
        g_mr1.ClearLog();
        wp_u->Clear();
        inject_mt_sms_r1(cli, 0, false, pdu_nas, sizeof(pdu_nas));
        CHECK_R1(cli.sms_rx_gsm_[0] == rx_gsm0 + 1 &&
                 wp_u->PopOpcode(DIJUN_RIL_EVT_NEW_SMS, &eh,
                                 reinterpret_cast<uint8_t *>(&us), sizeof(us)) &&
                 us.sms_type == 0 && us.text[0] != '\0',
                 "R3d-nas: MT SMS over NAS delivered unobstructed on cs=1/12 (sms_rx_gsm=%u)",
                 cli.sms_rx_gsm_[0]);
        dijun_ril_vendor_test_dispatch_wire(&eh, reinterpret_cast<const uint8_t *>(&us), sizeof(us));
        CHECK_R1(g_vcap.mt_sms_noti_cnt == 2,
                 "R3d-nas: vendor delivered second HNOTI_SMS_NEW_SMS");
        dispatch_sms_ack_r1(cli, wp_u->sv[0], 331);
        CHECK_R1(g_mr1.Count(5, 3u) == 1 && g_mr1.Count(6, 4u) == 0,
                 "R3d-nas: RP-ACK routed back to IRadioMessaging tx=3");
    }

    wp_u->Close(*hub_u);
    printf("[PASS] R3: SMS TX (route=4 direct + single fallbacks) & MT RX (IMS+NAS+dedup+ACK) on cs=1/12 verified\n");
}

/* ==================== R4: 4G LTE / LTE-CA / 5G NSA / 2G-3G CS Zero False Trigger ==================== */
static void test_r4_legacy_4g_nsa_cs_zero_false_trigger(void)
{
    init_vendor_r1();
    g_mr1.ResetAll();

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR1>();
    CHECK_R1(wp_u->Open(*hub_u), "R4: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r1(cli, true);

    struct LegacyCase {
        const char *name;
        int32_t cs_reg;
        int32_t cs_tech;
        int32_t ps_reg;
        int32_t ps_tech;
        bool expect_nas_auto;
        bool expect_gsm_sms_route1_when_xmsms1;
    };
    const LegacyCase cases[] = {
        {"4G-LTE-CSFB",    1, kTechLte,     1, kTechLte,     false, true},
        {"4G-LTE-CA-CSFB", 1, kTechLteCa,   1, kTechLteCa,   false, true},
        {"5G-NSA-LTE-CS",  1, kTechLte,     1, kTechNr,      false, true},
        {"2G-GSM-CS",      1, kTechGsm,     1, kTechGsm,     false, true},
        {"3G-WCDMA-CS",    1, kTechWcdma,   1, kTechWcdma,   false, true},
        {"4G-LTE-DATAONLY",0, kTechUnknown, 1, kTechLte,     true,  false},
    };

    for (const auto &tc : cases) {
        inject_ims_reg_info_r1(cli, 0, 0, 0, 0);
        cli.TestSetSlotCsReg(0, true, tc.cs_reg, tc.cs_tech);
        cli.TestSetSlotPsReg(0, true, tc.ps_reg, tc.ps_tech);
        cli.xm_ims_sms_over_ip_sent_[0] = 0;
        cli.xm_imscfg_sms_sent_[0] = 0;
        cli.xm_sms_probe_state_[0] = 0;
        cli.slots_[0].nas_sms_auto_applied = false;
        g_mr1.ClearLog();

        /* 1) is_5g_sa_without_cs_locked MUST be false for ALL non-5G-SA-no-CS cases */
        CHECK_R1(!cli.is_5g_sa_without_cs_locked(0),
                 "R4[%s]: is_5g_sa_without_cs_locked == false", tc.name);

        /* 2) imsRegInfoInd(1, ext=0x1) MUST NOT trigger 5G SA sms_probe */
        inject_ims_reg_info_r1(cli, 0, 1, 0, 0x1);
        CHECK_R1(cli.xm_sms_probe_state_[0] == 0 && cli.xm_ims_sms_over_ip_sent_[0] == 0 &&
                 g_mr1.Count(6, 44u) == 0 && g_mr1.Count(6, 41u) == 0,
                 "R4[%s]: ext=0x1 ZERO false trigger of sms_probe", tc.name);

        /* 3) SEND_GSM_SMS route when ext=0x5 & xm_sms=1 */
        cli.cache_xm_ext_info_[0] = 0x5;
        cli.xm_ims_sms_over_ip_sent_[0] = 1;
        cli.xm_imscfg_sms_sent_[0] = 1;
        g_mr1.ClearLog();
        wp_u->Clear();
        dispatch_sms_r1(cli, wp_u->sv[0], DIJUN_RIL_OP_SEND_GSM_SMS, 401, 9101);
        if (tc.expect_gsm_sms_route1_when_xmsms1) {
            TxRecR1 t14{};
            CHECK_R1(g_mr1.Count(5, 14u) == 1 && g_mr1.Count(6, 5u) == 0 && g_mr1.Last(5, 14u, &t14),
                     "R4[%s]: SEND_GSM_SMS stays on CSFB route=1 (tx=14)", tc.name);
            complete_sms_resp_r1(cli, false, t14.serial, 0, 71, 0);
        } else {
            TxRecR1 t5{};
            CHECK_R1(g_mr1.Count(6, 5u) == 1 && g_mr1.Count(5, 14u) == 0 && g_mr1.Last(6, 5u, &t5),
                     "R4[%s]: LTE data-only (cs=0/0) with ext=0x5 uses route=4 (tx=5)", tc.name);
            complete_sms_resp_r1(cli, true, t5.serial, 0, 72, 0);
        }
        wp_u->Clear();

        /* 4) maybe_check_nas_sms_auto when !ims_reg >= 15s */
        cli.cache_ims_reg_[0] = false;
        cli.ims_try_start_ms_[0] = 1000;
        cli.slots_[0].nas_sms_auto_applied = false;
        cli.maybe_check_nas_sms_auto(0, 20000);
        CHECK_R1(cli.slots_[0].nas_sms_auto_applied == tc.expect_nas_auto,
                 "R4[%s]: maybe_check_nas_sms_auto == %d (got %d)",
                 tc.name, tc.expect_nas_auto ? 1 : 0, cli.slots_[0].nas_sms_auto_applied ? 1 : 0);
    }

    /* 5) Verify maybe_check_nas_sms_auto DOES engage on 5G SA cs=1/12 when !ims_reg >= 15s */
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);
    cli.cache_ims_reg_[0] = false;
    cli.ims_try_start_ms_[0] = 1000;
    cli.slots_[0].nas_sms_auto_applied = false;
    g_mr1.ClearLog();
    cli.maybe_check_nas_sms_auto(0, 20000);
    CHECK_R1(cli.slots_[0].nas_sms_auto_applied,
             "R4-nr-nas: cs=1/12 + !ims_reg >= 15s engages NAS-SMS auto fallback");

    wp_u->Close(*hub_u);
    printf("[PASS] R4: 4G LTE/LTE-CA/5G NSA/2G-3G CS zero false trigger & cs=1/12 NAS-SMS auto verified\n");
}

/* ==================== R5: Ironclad Invariants + 4-Thread TSan Concurrency Stress ==================== */
struct StressR1 {
    AidlRadioV3Client *cli;
    int client_fd;
    int tid;
    std::atomic<bool> *stop;
};

static void *tsan_worker_r1(void *arg)
{
    auto *a = static_cast<StressR1 *>(arg);
    for (int i = 0; i < 40 && !a->stop->load(std::memory_order_acquire); ++i) {
        if ((a->tid & 3) == 0) {
            int32_t ext = (i % 3 == 0) ? 0x1 : ((i % 3 == 1) ? 0x5 : 0);
            inject_ims_reg_info_r1(*a->cli, 0, (ext != 0) ? 1 : 0, 0, ext);
            TxRecR1 t41{};
            if (g_mr1.Last(6, 41u, &t41)) {
                inject_code35_r1(*a->cli, 0, t41.serial, (i % 7 == 0) ? 6 : 0);
            }
        } else if ((a->tid & 3) == 1) {
            inject_net_reg_resp_r1(*a->cli, 0, false /* CS */, 1, (i & 1) ? 20 /* NR */ : 14 /* LTE */);
            inject_net_reg_resp_r1(*a->cli, 0, true /* PS */, 1, 20 /* NR */);
        } else if ((a->tid & 3) == 2) {
            dispatch_sms_r1(*a->cli, a->client_fd,
                            (i & 1) ? DIJUN_RIL_OP_SEND_GSM_SMS : DIJUN_RIL_OP_SEND_IMS_SMS,
                            7000u + (uint32_t)i, 9500 + i);
            uint8_t pdu[12] = {0x07, 0x91, 0x68, 0x31, 0x08, 0x20, 0x00, 0x05, 0xF0, 0x04,
                               static_cast<uint8_t>(i & 0x7f), static_cast<uint8_t>((i * 3) & 0x7f)};
            inject_mt_sms_r1(*a->cli, 0, (i & 1) != 0, pdu, sizeof(pdu));
            dispatch_sms_ack_r1(*a->cli, a->client_fd, 8000u + (uint32_t)i);
        } else {
            a->cli->MaybePeriodicRegSync(monotonic_ms() + 10000);
            a->cli->write_ril_status_snapshot(false);
            TxRecR1 t12{};
            if (g_mr1.Last(9, 12u, &t12)) {
                const char *lns[1] = {"+EIMSCFG: 3,0,0,0,1,1"};
                inject_code7_r1(*a->cli, 0, t12.serial, 0, lns, 1);
            }
        }
    }
    return nullptr;
}

static void test_r5_invariants_and_tsan_stress(void)
{
    init_vendor_r1();
    g_mr1.ResetAll();

    char status_path[256]{};
    snprintf(status_path, sizeof(status_path), "%s/r4p8_r1_tsan_status_%ld.txt",
             test_tmpdir_r1(), (long)getpid());
    unlink(status_path);
    setenv("DIJUN_RIL_STATUS_PATH", status_path, 1);

    auto hub_u = std::make_unique<BridgeHub>();
    auto wp_u = std::make_unique<WirePeerR1>();
    CHECK_R1(wp_u->Open(*hub_u), "R5: open wire peer");
    auto cli_u = std::make_unique<AidlRadioV3Client>(hub_u.get());
    auto &cli = *cli_u;
    setup_cli_r1(cli, true);

    /* Heap-refcounted binders for ASan/LSan/TSan lifetime verification */
    auto *h_xm = new RefBinderR1{0x5231424Eu, 6, true, {1}};
    auto *h_mr = new RefBinderR1{0x5231424Eu, 9, true, {1}};
    cli.slots_[0].xm_ims = reinterpret_cast<AIBinder *>(h_xm);
    cli.slots_[0].xm_mradio = reinterpret_cast<AIBinder *>(h_mr);
    cli.TestSetSlotCsReg(0, true, 1, kTechNr);
    cli.TestSetSlotPsReg(0, true, 1, kTechNr);

    std::atomic<bool> stop{false};
    pthread_t th[4]{};
    StressR1 args[4]{};
    for (int i = 0; i < 4; ++i) {
        args[i] = {&cli, wp_u->sv[0], i, &stop};
        CHECK_R1(pthread_create(&th[i], nullptr, tsan_worker_r1, &args[i]) == 0,
                 "R5: spawn tsan worker %d", i);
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

    cli.slots_[0].xm_ims = nullptr;
    cli.slots_[0].xm_mradio = nullptr;
    mr1_dec(reinterpret_cast<AIBinder *>(h_xm));
    mr1_dec(reinterpret_cast<AIBinder *>(h_mr));

    unlink(status_path);
    unsetenv("DIJUN_RIL_STATUS_PATH");

    CHECK_R1(g_mr1.tx36_hits == 0 && g_mr1.tx39_bad_islast == 0 &&
             g_mr1.bad_eimscfg_zero == 0 && illegal_reg_none_tech == 0,
             "R5: ironclad invariants held (tx36=%d tx39_bad=%d eimscfg0=%d illegal_tech=%d)",
             g_mr1.tx36_hits, g_mr1.tx39_bad_islast, g_mr1.bad_eimscfg_zero, illegal_reg_none_tech);
    printf("[PASS] R5: #513/#529/#537/R4-A1 invariants & 4-thread TSan concurrency stress verified\n");
}

int main(void)
{
    unsetenv("DIJUN_RIL_STATUS_PATH");
    int fd_before = count_open_fds_r1();

    test_r1_5gsa_vonr_cs1_12_auto_probe_and_preserve_vonr();
    test_r2_carrier_reject_failsafe_and_epsfb_recovery();
    test_r3_sms_tx_and_mt_rx_on_cs1_12();
    test_r4_legacy_4g_nsa_cs_zero_false_trigger();
    test_r5_invariants_and_tsan_stress();

    DijunRilVendorShutdown();
    int fd_after = count_open_fds_r1();
    int fd_delta = fd_after - fd_before;
    CHECK_R1(fd_delta == 0, "Global FD hygiene: fd_delta == 0 (before=%d after=%d)", fd_before, fd_after);

    printf("RESULT: PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0) ? 0 : 1;
}
