/* SPDX-License-Identifier: Apache-2.0
 * Wave S4-P2-3-RIL Host Verification Suite (`test_wave_s4_p2_3_ril.cpp`)
 *
 * Covers:
 *   1. Exact 33-entry OHOS core_service bijection preserved (0x1bce0e->40, 0x0bce0e->20,
 *      0x038e0e->16, 0x19ce0e->34, 0x09ce0e->5, 0x018e0e->6, 0x010006->1, 0x1bfffe->41).
 *   2. normalize_t800_ohos_pref_mode_readback() folding (40->34, 20->5, 16->6) while
 *      leaving GSM(1), CDMA/global modes (41,36,22,11), and errors untouched.
 *   3. Bidirectional 4-tier CallSetting switch round-trip (34=5G/4G/3G/2G, 5=4G/3G/2G,
 *      6=3G/2G, 1=2G only) across AidlRadioV3Client (with T800 mtk_adjust_raf readback)
 *      and live POSIX PTY AtChannelEngine, plus MockSimEngine initial default=34.
 *   4. slot0 / slot1 [NR-OPT] GET graceful degradation on single-leg RADIO_NOT_AVAILABLE
 *      (radio_err=1 / hril_err=10) without cache poisoning, plus strict fail-closed
 *      behavior on dual RADIO_NOT_AVAILABLE, GENERIC_FAILURE, SIM_ABSENT, truncated parcel,
 *      reverse response order, and SET_NR_OPTION_MODE partial failure rollback.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define private public
#define main dijun_ril_bridge_unused_main
#include "dijun_ril_bridge.cpp"
#undef main
#undef private

extern "C" {
struct MockTxRecord {
    char service[128];
    uint32_t tx;
    int32_t non_null_out;
    uint32_t flags;
    size_t in_size;
    uint8_t in_bytes[512];
};

void mock_binder_reset(void);
void mock_binder_register_service(const char *fq);
size_t mock_binder_tx_count(void);
const struct MockTxRecord *mock_binder_tx_at(size_t idx);
AParcel *mock_parcel_from_tx(size_t idx);
AParcel *mock_parcel_new(void);
void mock_parcel_free(AParcel *p);
void mock_parcel_rewind(AParcel *p);
int32_t AParcel_getDataPosition(const AParcel *p);
binder_status_t AParcel_setDataPosition(const AParcel *p, int32_t pos);
binder_status_t AParcel_writeInt32(AParcel *p, int32_t v);
binder_status_t AParcel_readInt32(const AParcel *p, int32_t *v);
binder_status_t AParcel_writeBool(AParcel *p, bool v);
binder_status_t AParcel_readBool(const AParcel *p, bool *v);
binder_status_t mock_binder_deliver_tx(AIBinder *target, transaction_code_t code, const AParcel *in);
}

#define CHK(cond, fmt, ...)                                                              \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

static bool recv_wire(int fd, struct dijun_sc_hdr40 *hdr, uint8_t *buf, size_t cap)
{
    struct pollfd pfd {fd, POLLIN, 0};
    if (poll(&pfd, 1, 1000) <= 0) return false;
    int fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) fds[i] = -1;
    int rc = dijun_sc_recv(fd, hdr, buf, cap, fds, nullptr);
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        if (fds[i] >= 0) close(fds[i]);
    }
    return rc == 0;
}

static struct dijun_sc_hdr40 make_hdr(uint16_t op, uint32_t plen, uint32_t seq)
{
    struct dijun_sc_hdr40 h {};
    h.magic = DIJUN_SC_MAGIC;
    h.version = DIJUN_SC_VERSION;
    h.flags = DIJUN_SC_FLAG_EXT40;
    h.opcode = op;
    h.seq_id = seq;
    h.payload_len = plen;
    return h;
}

struct PtyModem {
    int master_fd = -1;
    char slave_path[128]{};
    pthread_t th{};
    bool started = false;
    bool stop = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t cur_erat_mode = 22;
    int32_t cur_prefer_act = 128;
    int cmd_count = 0;
    char last_cmd[128]{};

    static void *thread_fn(void *arg)
    {
        auto *self = static_cast<PtyModem *>(arg);
        char acc[512]{};
        size_t alen = 0;
        while (true) {
            pthread_mutex_lock(&self->mu);
            bool done = self->stop;
            pthread_mutex_unlock(&self->mu);
            if (done) break;
            struct pollfd pfd {self->master_fd, POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            char ch[128]{};
            ssize_t n = read(self->master_fd, ch, sizeof(ch));
            if (n <= 0) continue;
            for (ssize_t i = 0; i < n; ++i) {
                if (ch[i] == '\r' || ch[i] == '\n') {
                    if (alen == 0) continue;
                    acc[alen] = '\0';
                    char reply[160]{};
                    pthread_mutex_lock(&self->mu);
                    copy_str(self->last_cmd, sizeof(self->last_cmd), acc);
                    self->cmd_count++;
                    int32_t em = 0, pa = 0;
                    if (strcmp(acc, "AT+ERAT?") == 0) {
                        snprintf(reply, sizeof(reply), "+ERAT: 6,2,%d,%d\r\nOK\r\n",
                                 self->cur_erat_mode, self->cur_prefer_act);
                    } else if (sscanf(acc, "AT+ERAT=%d,%d", &em, &pa) == 2) {
                        self->cur_erat_mode = em;
                        self->cur_prefer_act = pa;
                        copy_str(reply, sizeof(reply), "OK\r\n");
                    } else {
                        copy_str(reply, sizeof(reply), "OK\r\n");
                    }
                    pthread_mutex_unlock(&self->mu);
                    (void)dijun_ril_write_all_fd(self->master_fd, reply, strlen(reply));
                    alen = 0;
                } else if (alen + 1 < sizeof(acc)) {
                    acc[alen++] = ch[i];
                }
            }
        }
        return nullptr;
    }

    bool Start()
    {
        master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (master_fd < 0) return false;
        if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) return false;
        if (ptsname_r(master_fd, slave_path, sizeof(slave_path)) != 0) return false;
        if (pthread_create(&th, nullptr, thread_fn, this) != 0) return false;
        started = true;
        return true;
    }

    void Stop()
    {
        if (started) {
            pthread_mutex_lock(&mu);
            stop = true;
            pthread_mutex_unlock(&mu);
            pthread_join(th, nullptr);
            started = false;
        }
        if (master_fd >= 0) {
            close(master_fd);
            master_fd = -1;
        }
    }
};

static int test_raw_bijection_and_normalizer()
{
    /* Raw 33-entry OHOS core_service bijection MUST stay untouched */
    CHK(android_raf_to_ohos_pref_mode(0x1bce0e) == 40, "raw 0x1bce0e != 40");
    CHK(android_raf_to_ohos_pref_mode(0x19ce0e) == 34, "raw 0x19ce0e != 34");
    CHK(android_raf_to_ohos_pref_mode(0x0bce0e) == 20, "raw 0x0bce0e != 20");
    CHK(android_raf_to_ohos_pref_mode(0x09ce0e) == 5,  "raw 0x09ce0e != 5");
    CHK(android_raf_to_ohos_pref_mode(0x038e0e) == 16, "raw 0x038e0e != 16");
    CHK(android_raf_to_ohos_pref_mode(0x018e0e) == 6,  "raw 0x018e0e != 6");
    CHK(android_raf_to_ohos_pref_mode(0x010006) == 1,  "raw 0x010006 != 1");
    CHK(android_raf_to_ohos_pref_mode(0x1bfffe) == 41, "raw 0x1bfffe != 41");

    /* Readback normalizer maps ONLY MTK TDSCDMA-collapsed modes back to CallSetting 4 tiers */
    CHK(normalize_t800_ohos_pref_mode_readback(40) == 34, "40 -> 34");
    CHK(normalize_t800_ohos_pref_mode_readback(20) == 5,  "20 -> 5");
    CHK(normalize_t800_ohos_pref_mode_readback(16) == 6,  "16 -> 6");
    CHK(normalize_t800_ohos_pref_mode_readback(34) == 34, "34 -> 34");
    CHK(normalize_t800_ohos_pref_mode_readback(5)  == 5,  "5 -> 5");
    CHK(normalize_t800_ohos_pref_mode_readback(6)  == 6,  "6 -> 6");
    CHK(normalize_t800_ohos_pref_mode_readback(1)  == 1,  "1 -> 1");
    CHK(normalize_t800_ohos_pref_mode_readback(41) == 41, "41 preserved");
    CHK(normalize_t800_ohos_pref_mode_readback(36) == 36, "36 preserved");
    CHK(normalize_t800_ohos_pref_mode_readback(22) == 22, "22 preserved");
    CHK(normalize_t800_ohos_pref_mode_readback(11) == 11, "11 preserved");
    CHK(normalize_t800_ohos_pref_mode_readback(-1) == -1, "-1 preserved");

    /* MockSimEngine default is canonical 34 */
    MockSimEngine::SlotState st{};
    CHK(st.pref_net == 34, "MockSimEngine default pref_net=%d want 34", st.pref_net);
    return 0;
}

static void register_services()
{
    const char *ifaces[] = {
        "android.hardware.radio.modem.IRadioModem/slot1",
        "android.hardware.radio.modem.IRadioModem/slot2",
        "android.hardware.radio.sim.IRadioSim/slot1",
        "android.hardware.radio.sim.IRadioSim/slot2",
        "android.hardware.radio.network.IRadioNetwork/slot1",
        "android.hardware.radio.network.IRadioNetwork/slot2",
        "android.hardware.radio.data.IRadioData/slot1",
        "android.hardware.radio.data.IRadioData/slot2",
        "android.hardware.radio.voice.IRadioVoice/slot1",
        "android.hardware.radio.voice.IRadioVoice/slot2",
        "android.hardware.radio.messaging.IRadioMessaging/slot1",
        "android.hardware.radio.messaging.IRadioMessaging/slot2",
    };
    for (const char *n : ifaces) {
        mock_binder_register_service(n);
    }
}

static void write_ri(AParcel *p, int32_t serial, int32_t err)
{
    (void)AParcel_writeInt32(p, 1);
    int32_t st = AParcel_getDataPosition(p);
    (void)AParcel_writeInt32(p, 0);
    (void)AParcel_writeInt32(p, 0); /* SOLICITED */
    (void)AParcel_writeInt32(p, serial);
    (void)AParcel_writeInt32(p, err);
    int32_t end = AParcel_getDataPosition(p);
    (void)AParcel_setDataPosition(p, st);
    (void)AParcel_writeInt32(p, end - st);
    (void)AParcel_setDataPosition(p, end);
}

static int32_t read_tx_i32(size_t idx, int32_t *out_ser, int32_t *out_arg)
{
    AParcel *p = mock_parcel_from_tx(idx);
    if (!p) return -1;
    int32_t rc = AParcel_readInt32(p, out_ser);
    if (rc == 0 && out_arg) rc = AParcel_readInt32(p, out_arg);
    mock_parcel_free(p);
    return rc;
}

static int test_aidl_4tier_roundtrip_and_nrot_degrade()
{
    mock_binder_reset();
    register_services();
    int sv[2] = {-1, -1};
    CHK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");

    BridgeHub hub;
    AidlRadioV3Client aidl(&hub);
    CHK(aidl.TryProbe(), "TryProbe");

    auto deliver_void = [&](int slot, transaction_code_t code, int32_t ser, int32_t err) {
        AParcel *p = mock_parcel_new();
        write_ri(p, ser, err);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };
    auto deliver_bool = [&](int slot, transaction_code_t code, int32_t ser, int32_t err, bool val, bool trunc = false) {
        AParcel *p = mock_parcel_new();
        write_ri(p, ser, err);
        if (!trunc) (void)AParcel_writeBool(p, val);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };
    auto deliver_i32 = [&](int slot, transaction_code_t code, int32_t ser, int32_t err, int32_t val) {
        AParcel *p = mock_parcel_new();
        write_ri(p, ser, err);
        (void)AParcel_writeInt32(p, val);
        mock_parcel_rewind(p);
        binder_status_t st = mock_binder_deliver_tx(aidl.slots_[slot].net_resp, code, p);
        mock_parcel_free(p);
        return st == 0;
    };

    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};
    uint32_t seq = 100;

    /* 1. Bidirectional 4-tier CallSetting switch round-trip (with T800 mtk_adjust_raf) */
    const struct { int32_t mode; int32_t send_raf; int32_t modem_read_raf; } tiers[] = {
        {34, 0x19ce0e, 0x1bce0e}, /* 5G/4G/3G/2G */
        {5,  0x09ce0e, 0x0bce0e}, /* 4G/3G/2G    */
        {6,  0x018e0e, 0x038e0e}, /* 3G/2G       */
        {1,  0x010006, 0x010006}, /* 2G only     */
        {34, 0x19ce0e, 0x1bce0e}, /* back to 5G  */
    };
    for (const auto &t : tiers) {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base sreq {0, static_cast<int32_t>(seq), 411, t.mode};
        auto shdr = make_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(sreq), seq++);
        CHK(aidl.Dispatch(sv[0], shdr, reinterpret_cast<const uint8_t *>(&sreq)) == 0, "set %d", t.mode);
        int32_t ser = 0, got_raf = 0;
        CHK(mock_binder_tx_count() == t0 + 1 && mock_binder_tx_at(t0)->tx == 17u, "tx=17");
        CHK(read_tx_i32(t0, &ser, &got_raf) == 0 && got_raf == t.send_raf,
            "mode=%d sent raf=0x%x want 0x%x", t.mode, got_raf, t.send_raf);
        CHK(deliver_void(0, 17u, ser, 0), "deliver code=17");
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "recv set");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        CHK(rb.hril_error == 0, "set err=%d", rb.hril_error);

        int32_t adj_raf = mtk_adjust_raf(got_raf);
        CHK(adj_raf == t.modem_read_raf, "mtk_adjust_raf mismatch 0x%x != 0x%x", adj_raf, t.modem_read_raf);

        t0 = mock_binder_tx_count();
        struct dijun_ril_req_base greq {0, static_cast<int32_t>(seq), 410, 0};
        auto ghdr = make_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(greq), seq++);
        CHK(aidl.Dispatch(sv[0], ghdr, reinterpret_cast<const uint8_t *>(&greq)) == 0, "get %d", t.mode);
        CHK(mock_binder_tx_at(t0)->tx == 1u && read_tx_i32(t0, &ser, nullptr) == 0, "tx=1");
        CHK(deliver_i32(0, 2u, ser, 0, adj_raf), "deliver code=2");
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        CHK(sm.base.hril_error == 0 && sm.value0 == t.mode,
            "roundtrip mode=%d got=%d err=%d", t.mode, sm.value0, sm.base.hril_error);
    }

    /* 2. slot0 normal SA+NSA (dc=1, n1=1 -> mode=3, err=0, cache valid) */
    auto run_get_nr = [&](int slot, int32_t dc_rerr, bool dc_val, bool dc_trunc,
                          int32_t n1_rerr, bool n1_val, bool n1_trunc, bool rev,
                          int32_t *out_err, int32_t *out_mode) -> int {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base req {slot, static_cast<int32_t>(seq), 431, 0};
        auto hdr = make_hdr(DIJUN_RIL_OP_GET_NR_OPTION_MODE, sizeof(req), seq++);
        CHK(aidl.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req)) == 0, "dispatch get nr");
        CHK(mock_binder_tx_count() == t0 + 2, "expected tx=15 & tx=43");
        int32_t dc_ser = 0, n1_ser = 0;
        CHK(read_tx_i32(t0, &dc_ser, nullptr) == 0 && read_tx_i32(t0 + 1, &n1_ser, nullptr) == 0, "serials");
        if (rev) {
            CHK(deliver_bool(slot, 42u, n1_ser, n1_rerr, n1_val, n1_trunc), "deliver 42");
            CHK(deliver_bool(slot, 16u, dc_ser, dc_rerr, dc_val, dc_trunc), "deliver 16");
        } else {
            CHK(deliver_bool(slot, 16u, dc_ser, dc_rerr, dc_val, dc_trunc), "deliver 16");
            CHK(deliver_bool(slot, 42u, n1_ser, n1_rerr, n1_val, n1_trunc), "deliver 42");
        }
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "recv get nr");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        CHK(rh.payload_len == sizeof(sm), "payload_len mismatch");
        *out_err = sm.base.hril_error;
        *out_mode = sm.value0;
        return 0;
    };

    int32_t err = -1, mode = -1;
    CHK(run_get_nr(0, 0, true, false, 0, true, false, false, &err, &mode) == 0, "slot0 normal");
    CHK(err == 0 && mode == 3 && aidl.cache_nr_option_valid_[0] && aidl.cache_nr_option_mode_[0] == 3,
        "slot0 normal mismatch err=%d mode=%d", err, mode);

    /* 3. slot1 live repro: dc_err=10 (radio_err=1), n1_err=0, n1=1 -> degraded out_mode=2, err=0, NO cache poison */
    aidl.cache_nr_option_valid_[1] = false;
    aidl.cache_dc_enabled_[1] = true;
    uint32_t gen1_before = aidl.nr_opt_cache_gen_[1];
    CHK(run_get_nr(1, 1, false, false, 0, true, false, false, &err, &mode) == 0, "slot1 dc=10 n1=1");
    CHK(err == 0 && mode == 2 && !aidl.cache_nr_option_valid_[1] &&
        aidl.cache_dc_enabled_[1] == true && aidl.nr_opt_cache_gen_[1] == gen1_before,
        "slot1 degrade mismatch err=%d mode=%d valid=%d", err, mode, aidl.cache_nr_option_valid_[1]);

    /* Reverse order (42u before 16u) & n1=0 */
    CHK(run_get_nr(1, 1, false, false, 0, false, false, true, &err, &mode) == 0, "slot1 dc=10 n1=0 rev");
    CHK(err == 0 && mode == 0 && !aidl.cache_nr_option_valid_[1], "slot1 n1=0 mismatch err=%d mode=%d", err, mode);

    /* Reverse leg: dc=1 ok, n1_err=10 -> out_mode=1 (NSA_ONLY), err=0, NO cache poison */
    CHK(run_get_nr(1, 0, true, false, 1, false, false, false, &err, &mode) == 0, "slot1 dc=1 n1=10");
    CHK(err == 0 && mode == 1 && !aidl.cache_nr_option_valid_[1], "slot1 n1=10 mismatch err=%d mode=%d", err, mode);

    /* slot0 transient dc_err=10 with valid prior cache: reports live n1 without clobbering cache_dc_enabled_[0] */
    uint32_t gen0_before = aidl.nr_opt_cache_gen_[0];
    CHK(run_get_nr(0, 1, false, false, 0, true, false, false, &err, &mode) == 0, "slot0 transient dc=10");
    CHK(err == 0 && mode == 2 && aidl.cache_nr_option_valid_[0] &&
        aidl.cache_dc_enabled_[0] == true && aidl.nr_opt_cache_gen_[0] == gen0_before,
        "slot0 transient dc=10 corrupted cache err=%d mode=%d", err, mode);

    /* slot1 recovery once DC becomes available again -> out_mode=3, err=0, cache valid */
    CHK(run_get_nr(1, 0, true, false, 0, true, false, true, &err, &mode) == 0, "slot1 recover");
    CHK(err == 0 && mode == 3 && aidl.cache_nr_option_valid_[1] && aidl.cache_nr_option_mode_[1] == 3,
        "slot1 recover mismatch err=%d mode=%d", err, mode);

    /* 4. Strict fail-closed negatives */
    CHK(run_get_nr(1, 1, false, false, 1, false, false, false, &err, &mode) == 0, "dual rnav");
    CHK(err == kHrilErrRadioNotAvailable && mode == 0, "dual rnav must fail err=10 got err=%d mode=%d", err, mode);

    CHK(run_get_nr(1, 2, false, false, 0, true, false, false, &err, &mode) == 0, "dc generic fail");
    CHK(err == kHrilErrGenericFailure && mode == 0, "dc generic fail got err=%d mode=%d", err, mode);

    CHK(run_get_nr(1, 11, false, false, 0, true, false, false, &err, &mode) == 0, "dc sim absent");
    CHK(err == kHrilErrInvalidResponse && mode == 0, "dc sim absent got err=%d mode=%d", err, mode);

    CHK(run_get_nr(1, 1, false, false, 0, true, true, false, &err, &mode) == 0, "n1 truncated");
    CHK(err == kHrilErrRadioNotAvailable && mode == 0,
        "n1 truncated must stay fail-closed (dc_err=10 wins over n1_err=6) got err=%d mode=%d", err, mode);

    /* 5. SET_NR_OPTION_MODE must NEVER degrade single-leg RADIO_NOT_AVAILABLE; must rollback N1 */
    {
        size_t t0 = mock_binder_tx_count();
        struct dijun_ril_req_base sreq {1, static_cast<int32_t>(seq), 430, 1 /* NSA_ONLY: dc=1, n1=false */};
        auto shdr = make_hdr(DIJUN_RIL_OP_SET_NR_OPTION_MODE, sizeof(sreq), seq++);
        CHK(aidl.Dispatch(sv[0], shdr, reinterpret_cast<const uint8_t *>(&sreq)) == 0, "dispatch set nr");
        int32_t dc_ser = 0, n1_ser = 0;
        CHK(read_tx_i32(t0, &dc_ser, nullptr) == 0 && read_tx_i32(t0 + 1, &n1_ser, nullptr) == 0, "set serials");
        size_t before_rb = mock_binder_tx_count();
        CHK(deliver_void(1, 43u, n1_ser, 0), "n1 ok");
        CHK(deliver_void(1, 27u, dc_ser, 1 /* RADIO_NOT_AVAILABLE */), "dc rnav");
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "recv set nr");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        CHK(rb.hril_error == kHrilErrRadioNotAvailable, "SET must fail err=10 got %d", rb.hril_error);
        CHK(aidl.cache_nr_option_mode_[1] == 3, "SET mutated cache");
        CHK(mock_binder_tx_count() == before_rb + 1 && mock_binder_tx_at(before_rb)->tx == 44u,
            "SET missing N1 rollback tx=44");
    }

    close(sv[0]);
    close(sv[1]);
    return 0;
}

static int test_at_pty_4tier_roundtrip()
{
    PtyModem modem;
    CHK(modem.Start(), "PtyModem::Start");
    int sv[2] = {-1, -1};
    CHK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    BridgeHub hub;
    AtChannelEngine at(&hub);
    at.SetSkipImsAtInit(true);
    CHK(at.pref_net_[0] == 34 && at.pref_net_[1] == 34, "AT initial pref_net != 34");
    CHK(at.TryOpen(modem.slave_path), "AT TryOpen");

    struct dijun_sc_hdr40 rh {};
    uint8_t rbuf[DIJUN_SC_MAX_INLINE]{};
    uint32_t seq = 500;
    const struct { int32_t mode; int32_t erat; int32_t act; } tiers[] = {
        {34, 22, 128},
        {5,  6,  4},
        {6,  2,  0},
        {1,  0,  0},
        {34, 22, 128},
    };
    for (const auto &t : tiers) {
        struct dijun_ril_req_base sreq {0, static_cast<int32_t>(seq), 411, t.mode};
        auto shdr = make_hdr(DIJUN_RIL_OP_SET_PREFERRED_NETWORK, sizeof(sreq), seq++);
        CHK(at.Dispatch(sv[0], shdr, reinterpret_cast<const uint8_t *>(&sreq)) == 0, "AT set %d", t.mode);
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "AT recv set");
        struct dijun_ril_resp_base rb {};
        memcpy(&rb, rbuf, sizeof(rb));
        CHK(rb.hril_error == 0, "AT set %d err=%d", t.mode, rb.hril_error);
        int32_t got_erat = -1, got_act = -1;
        pthread_mutex_lock(&modem.mu);
        got_erat = modem.cur_erat_mode;
        got_act = modem.cur_prefer_act;
        pthread_mutex_unlock(&modem.mu);
        CHK(got_erat == t.erat && got_act == t.act,
            "AT set %d got (%d,%d) want (%d,%d)", t.mode, got_erat, got_act, t.erat, t.act);

        struct dijun_ril_req_base greq {0, static_cast<int32_t>(seq), 410, 0};
        auto ghdr = make_hdr(DIJUN_RIL_OP_GET_PREFERRED_NETWORK, sizeof(greq), seq++);
        CHK(at.Dispatch(sv[0], ghdr, reinterpret_cast<const uint8_t *>(&greq)) == 0, "AT get %d", t.mode);
        CHK(recv_wire(sv[1], &rh, rbuf, sizeof(rbuf)), "AT recv get");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, rbuf, sizeof(sm));
        CHK(sm.base.hril_error == 0 && sm.value0 == t.mode && at.pref_net_[0] == t.mode,
            "AT roundtrip %d got=%d err=%d", t.mode, sm.value0, sm.base.hril_error);
    }

    at.Close();
    close(sv[0]);
    close(sv[1]);
    modem.Stop();
    return 0;
}

int main()
{
    int rc = 0;
    if ((rc = test_raw_bijection_and_normalizer()) != 0) return rc;
    printf("[PASS] 1. raw 33-entry bijection & normalize_t800_ohos_pref_mode_readback\n");
    if ((rc = test_aidl_4tier_roundtrip_and_nrot_degrade()) != 0) return rc;
    printf("[PASS] 2. AIDL V3 4-tier roundtrip + slot0/slot1 [NR-OPT] GET dc_err=10 degradation\n");
    if ((rc = test_at_pty_4tier_roundtrip()) != 0) return rc;
    printf("[PASS] 3. AT PTY 4-tier roundtrip (34/5/6/1)\n");
    printf("ALL WAVE S4-P2-3-RIL HOST TESTS PASSED\n");
    return 0;
}
