// SPDX-License-Identifier: Apache-2.0
// #10B Deep-Sleep RIL Userspace Host Unit Tests (O2 / ASan+UBSan+LSan / TSan, fd_delta == 0)
// Covers:
//   1. perf_daemon.status parser hardening (O_NOFOLLOW, O_NONBLOCK FIFO, .. traversal, raw 0/1, key=value)
//   2. Charging screen-off fallback SetIndicationFilter(0x06) after debounce + 60s zero 5s/30s storm
//   3. PLUG_CHANGE SetDeviceState(0,0) while screen stays off -> re-arms debounce -> re-applies 0x06
//   4. Screen-on instant restore 0x1f + zero-latency cell/signal/phy_chnl/reg refresh
//   5. Incoming SMS & Voice Call (callStateChanged/callRing) penetration during screen-off 0x06
//   6. Slot 1 empty SIM 3.003s radioStateChanged(0) + SetRadioState(1,0) dedup & Airplane Mode OFF check
//   7. dijun_ril_vendor.c unsolicited HNOTI_MODEM_RADIO_STATE_UPDATED dedup over real UDS
//   8. Multi-threaded TSan concurrency stress + fd_delta == 0

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#include "../src/ril/dijun_ril_bridge.cpp"

extern "C" {
#include "../src/ril/hril_dijun_abi.h"
const HRilOps *RilInitOps(const struct HRilReport *report);
void DijunRilVendorShutdown(void);
void dijun_ril_vendor_test_nr_ca_reset(void);
}

namespace {

static std::atomic<int> g_checks{0};

#define CHECK(cond, fmt, ...)                                                      \
    do {                                                                           \
        g_checks.fetch_add(1, std::memory_order_relaxed);                          \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,         \
                    ##__VA_ARGS__);                                                \
            abort();                                                               \
        }                                                                          \
    } while (0)

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

static void rm_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name);
        struct stat st {};
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void write_file_atomic(const char *path, const char *content)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "open %s failed errno=%d", tmp, errno);
    size_t len = strlen(content);
    if (len > 0) {
        ssize_t nw = write(fd, content, len);
        CHECK(nw == static_cast<ssize_t>(len), "write %s short", tmp);
    }
    close(fd);
    CHECK(rename(tmp, path) == 0, "rename %s -> %s failed", tmp, path);
}

/* ==================== Mock AIDL Parcel & Binder Recorder ==================== */

struct MockParcel {
    uint8_t buf[2048]{};
    int32_t size = 0;
    int32_t pos = 0;
};

static binder_status_t mp_write_i32(AParcel *p, int32_t v)
{
    auto *m = reinterpret_cast<MockParcel *>(p);
    if (!m || m->pos + 4 > static_cast<int32_t>(sizeof(m->buf))) return -ENOMEM;
    memcpy(m->buf + m->pos, &v, 4);
    m->pos += 4;
    if (m->pos > m->size) m->size = m->pos;
    return 0;
}

static binder_status_t mp_read_i32(const AParcel *p, int32_t *v)
{
    auto *m = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (!m || !v || m->pos + 4 > m->size) return -EINVAL;
    memcpy(v, m->buf + m->pos, 4);
    m->pos += 4;
    return 0;
}

static binder_status_t mp_write_bool(AParcel *p, bool v)
{
    return mp_write_i32(p, v ? 1 : 0);
}

static binder_status_t mp_read_bool(const AParcel *p, bool *v)
{
    int32_t x = 0;
    binder_status_t rc = mp_read_i32(p, &x);
    if (rc == 0 && v) *v = (x != 0);
    return rc;
}

static binder_status_t mp_read_byte_array(const AParcel *p, void *arr_data,
                                          bool (*alloc)(void *, int32_t, int8_t **))
{
    auto *m = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    int32_t len = 0;
    if (mp_read_i32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        int8_t *out = nullptr;
        (void)alloc(arr_data, -1, &out);
        return 0;
    }
    if (m->pos + len > m->size) return -EINVAL;
    int8_t *out = nullptr;
    if (!alloc(arr_data, len, &out)) return -ENOMEM;
    if (len > 0 && out) {
        memcpy(out, m->buf + m->pos, static_cast<size_t>(len));
        m->pos += len;
    }
    return 0;
}

static int32_t mp_get_pos(const AParcel *p)
{
    auto *m = reinterpret_cast<const MockParcel *>(p);
    return m ? m->pos : 0;
}

static binder_status_t mp_set_pos(const AParcel *p, int32_t pos)
{
    auto *m = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (!m || pos < 0 || pos > m->size) return -EINVAL;
    m->pos = pos;
    return 0;
}

static void mp_delete(AParcel *p)
{
    delete reinterpret_cast<MockParcel *>(p);
}

static binder_status_t mp_write_str(AParcel *p, const char *s)
{
    int32_t len = s ? static_cast<int32_t>(strlen(s)) : -1;
    if (mp_write_i32(p, len) != 0) return -ENOMEM;
    if (len > 0) {
        auto *m = reinterpret_cast<MockParcel *>(p);
        if (!m || m->pos + len > static_cast<int32_t>(sizeof(m->buf))) return -ENOMEM;
        memcpy(m->buf + m->pos, s, static_cast<size_t>(len));
        m->pos += len;
        if (m->pos > m->size) m->size = m->pos;
    }
    return 0;
}

static binder_status_t mp_read_string(const AParcel *p, void *str_data, ParcelStringAllocFn alloc)
{
    int32_t len = 0;
    if (mp_read_i32(p, &len) != 0) return -EINVAL;
    if (len < 0) {
        char *out_buf = nullptr;
        (void)alloc(str_data, -1, &out_buf);
        return 0;
    }
    auto *m = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (!m || m->pos + len > m->size) return -EINVAL;
    char *out_buf = nullptr;
    if (!alloc(str_data, len + 1, &out_buf) || !out_buf) return -ENOMEM;
    if (len > 0) {
        memcpy(out_buf, m->buf + m->pos, static_cast<size_t>(len));
        m->pos += len;
    }
    out_buf[len] = '\0';
    return 0;
}

static binder_status_t mp_prepare_tx(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcel());
    return 0;
}

struct RecordedAidlTx {
    const void *binder = nullptr;
    transaction_code_t code = 0;
    int32_t arg0 = 0;
    int32_t arg1 = 0;
    int32_t arg2 = 0;
};

struct AidlRecorder {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    RecordedAidlTx items[256]{};
    size_t count = 0;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        pthread_mutex_unlock(&mu);
    }

    size_t CountCode(const void *binder, transaction_code_t code)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < count; ++i) {
            if ((binder == nullptr || items[i].binder == binder) && items[i].code == code) {
                n++;
            }
        }
        pthread_mutex_unlock(&mu);
        return n;
    }

    int32_t LastFilterMask(const void *net_binder)
    {
        pthread_mutex_lock(&mu);
        int32_t mask = -1;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == net_binder && items[i].code == 22u) {
                mask = items[i].arg1;
            }
        }
        pthread_mutex_unlock(&mu);
        return mask;
    }
};

static AidlRecorder g_tx_rec;
static std::atomic<int> g_fail_next_tx22_count{0};

static int g_mock_net0 = 3, g_mock_net1 = 4;
static int g_mock_net_resp0 = 5, g_mock_net_resp1 = 6;

static binder_status_t mp_transact(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, uint32_t)
{
    if (out) *out = nullptr;
    auto *m = (in && *in) ? reinterpret_cast<MockParcel *>(*in) : nullptr;
    bool inject_fail = false;
    if (code == 22u) {
        int cur = g_fail_next_tx22_count.load(std::memory_order_relaxed);
        while (cur > 0) {
            if (g_fail_next_tx22_count.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel)) {
                inject_fail = true;
                break;
            }
        }
    }
    pthread_mutex_lock(&g_tx_rec.mu);
    if (g_tx_rec.count < 256) {
        RecordedAidlTx &r = g_tx_rec.items[g_tx_rec.count++];
        r.binder = b;
        r.code = code;
        if (m) {
            int32_t saved = m->pos;
            m->pos = 0;
            if (m->size >= 4) (void)mp_read_i32(reinterpret_cast<AParcel *>(m), &r.arg0);
            if (m->size >= 8) (void)mp_read_i32(reinterpret_cast<AParcel *>(m), &r.arg1);
            if (m->size >= 12) (void)mp_read_i32(reinterpret_cast<AParcel *>(m), &r.arg2);
            m->pos = saved;
        }
    }
    pthread_mutex_unlock(&g_tx_rec.mu);
    if (in && *in) {
        mp_delete(*in);
        *in = nullptr;
    }
    return inject_fail ? -EPIPE : 0;
}

static bool mp_is_alive(const AIBinder *b) { return b != nullptr; }
static void mp_ref_noop(AIBinder *) {}

static BinderNdkApi make_mock_binder_api()
{
    BinderNdkApi api{};
    api.ok = true;
    api.isAlive = mp_is_alive;
    api.incStrong = mp_ref_noop;
    api.decStrong = mp_ref_noop;
    api.prepareTx = mp_prepare_tx;
    api.transact = mp_transact;
    api.parcelDelete = mp_delete;
    api.writeInt32 = mp_write_i32;
    api.readInt32 = mp_read_i32;
    api.writeBool = mp_write_bool;
    api.readBool = mp_read_bool;
    api.readString = mp_read_string;
    api.readByteArray = mp_read_byte_array;
    api.getDataPos = mp_get_pos;
    api.setDataPos = mp_set_pos;
    return api;
}

struct CapturedMsg {
    struct dijun_sc_hdr40 hdr {};
    uint8_t payload[DIJUN_SC_MAX_INLINE]{};
};

static size_t drain_client_msgs(int peer_fd, CapturedMsg *out, size_t max_msgs)
{
    size_t n = 0;
    while (n < max_msgs) {
        struct pollfd pfd {peer_fd, POLLIN, 0};
        if (poll(&pfd, 1, 5) <= 0 || !(pfd.revents & POLLIN)) break;
        int fds[DIJUN_SC_MAX_FDS];
        for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) fds[k] = -1;
        int rc = dijun_sc_recv(peer_fd, &out[n].hdr, out[n].payload, sizeof(out[n].payload), fds, nullptr);
        for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) {
            if (fds[k] >= 0) close(fds[k]);
        }
        if (rc != 0) break;
        n++;
    }
    return n;
}

static size_t count_opcode(const CapturedMsg *msgs, size_t n, uint16_t op)
{
    size_t c = 0;
    for (size_t i = 0; i < n; ++i) {
        if (msgs[i].hdr.opcode == op) c++;
    }
    return c;
}

static void build_signal_strength_parcel(MockParcel &p, int32_t nr_rsrp, int32_t nr_sinr)
{
    auto *ap = reinterpret_cast<AParcel *>(&p);
    (void)mp_write_i32(ap, 1); /* ind_type = ACK_EXP */
    (void)mp_write_i32(ap, 1); /* SignalStrength non-null */
    int32_t root_pos = p.pos;
    (void)mp_write_i32(ap, 0); /* root size placeholder */
    /* gsm, cdma, evdo, lte, tdscdma, wcdma -> 6 null sub-parcelables */
    for (int i = 0; i < 6; ++i) (void)mp_write_i32(ap, 0);
    /* nr sub-parcelable non-null */
    (void)mp_write_i32(ap, 1);
    int32_t nr_pos = p.pos;
    (void)mp_write_i32(ap, 0);
    (void)mp_write_i32(ap, nr_rsrp); /* ssRsrp (positive dBm magnitude, e.g. 83 -> -83 dBm) */
    (void)mp_write_i32(ap, 11);      /* ssRsrq */
    (void)mp_write_i32(ap, nr_sinr); /* ssSinr */
    int32_t nr_end = p.pos;
    p.pos = nr_pos;
    (void)mp_write_i32(ap, nr_end - nr_pos);
    p.pos = nr_end;
    int32_t root_end = p.pos;
    p.pos = root_pos;
    (void)mp_write_i32(ap, root_end - root_pos);
    p.pos = 0;
}

static void build_phy_chnl_parcel(MockParcel &p, int32_t bw_khz, int32_t rat_nr)
{
    auto *ap = reinterpret_cast<AParcel *>(&p);
    (void)mp_write_i32(ap, 1); /* ind_type = ACK_EXP */
    (void)mp_write_i32(ap, 1); /* 1 entry */
    (void)mp_write_i32(ap, 1); /* entry non-null */
    int32_t epos = p.pos;
    (void)mp_write_i32(ap, 0);
    (void)mp_write_i32(ap, 1);       /* status = PRIMARY_SERVING */
    (void)mp_write_i32(ap, rat_nr);  /* network = 20 (NR) */
    (void)mp_write_i32(ap, 632628);  /* dlChannelNumber */
    (void)mp_write_i32(ap, 632628);  /* ulChannelNumber */
    (void)mp_write_i32(ap, bw_khz);  /* cellBandwidthDownlinkKhz */
    (void)mp_write_i32(ap, 40000);   /* cellBandwidthUplinkKhz */
    (void)mp_write_i32(ap, 0);       /* contextIds count */
    (void)mp_write_i32(ap, 123);     /* physicalCellId */
    (void)mp_write_i32(ap, 2);       /* band tag = ngranBand (2) */
    (void)mp_write_i32(ap, 78);      /* n78 */
    int32_t eend = p.pos;
    p.pos = epos;
    (void)mp_write_i32(ap, eend - epos);
    p.pos = 0;
}

static void build_new_sms_parcel(MockParcel &p)
{
    auto *ap = reinterpret_cast<AParcel *>(&p);
    (void)mp_write_i32(ap, 1); /* ind_type = ACK_EXP */
    /* Minimal valid GSM-DELIVER PDU bytes */
    static const uint8_t kPdu[] = {0x00, 0x04, 0x0B, 0x91, 0x68, 0x31, 0x08, 0x20, 0x00, 0x05, 0xF0, 0x00, 0x00};
    (void)mp_write_i32(ap, static_cast<int32_t>(sizeof(kPdu)));
    memcpy(p.buf + p.pos, kPdu, sizeof(kPdu));
    p.pos += static_cast<int32_t>(sizeof(kPdu));
    if (p.pos > p.size) p.size = p.pos;
    p.pos = 0;
}

/* ==================== Test 1: perf_daemon.status Parser Hardening ==================== */
static void test_screen_status_parser(const char *tmp_dir)
{
    char p_kv[256], p_raw[256], p_link[256], p_fifo[256], p_bad[256], p_miss[256];
    snprintf(p_kv, sizeof(p_kv), "%s/perf_daemon.status", tmp_dir);
    snprintf(p_raw, sizeof(p_raw), "%s/raw_screen", tmp_dir);
    snprintf(p_link, sizeof(p_link), "%s/link_status", tmp_dir);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo_status", tmp_dir);
    snprintf(p_bad, sizeof(p_bad), "%s/bad_status", tmp_dir);
    snprintf(p_miss, sizeof(p_miss), "%s/does_not_exist", tmp_dir);

    int v = -1;
    CHECK(!AidlRadioV3Client::read_screen_on_from_status_file(p_miss, &v), "missing file rejected");

    write_file_atomic(p_kv, "mode=standby\nscreen_on=0\nthermal=normal\n");
    CHECK(AidlRadioV3Client::read_screen_on_from_status_file(p_kv, &v) && v == 0,
          "key=value screen_on=0 parsed");

    write_file_atomic(p_kv, "  screen_on=1 \r\nmode=active\n");
    CHECK(AidlRadioV3Client::read_screen_on_from_status_file(p_kv, &v) && v == 1,
          "key=value screen_on=1 with whitespace/CRLF parsed");

    write_file_atomic(p_raw, "0\n");
    CHECK(AidlRadioV3Client::read_screen_on_from_status_file(p_raw, &v) && v == 0,
          "raw '0' parsed");

    write_file_atomic(p_raw, "1\n");
    CHECK(AidlRadioV3Client::read_screen_on_from_status_file(p_raw, &v) && v == 1,
          "raw '1' parsed");

    CHECK(symlink(p_kv, p_link) == 0, "symlink created");
    CHECK(!AidlRadioV3Client::read_screen_on_from_status_file(p_link, &v),
          "symlink rejected via O_NOFOLLOW");

    CHECK(mkfifo(p_fifo, 0600) == 0, "mkfifo created");
    CHECK(!AidlRadioV3Client::read_screen_on_from_status_file(p_fifo, &v),
          "FIFO rejected via O_NONBLOCK + !S_ISREG without blocking");

    write_file_atomic(p_bad, "screen_on=2\nfoo=bar\n");
    CHECK(!AidlRadioV3Client::read_screen_on_from_status_file(p_bad, &v),
          "malformed value screen_on=2 rejected");

    CHECK(AidlRadioV3Client::has_dotdot_component("/data/../etc/passwd"), "traversal .. rejected");
    CHECK(AidlRadioV3Client::has_dotdot_component("../foo"), "leading .. rejected");
    CHECK(AidlRadioV3Client::has_dotdot_component("/data/.."), "trailing .. rejected");
    CHECK(!AidlRadioV3Client::has_dotdot_component("/data/vendor/dijun/perf_daemon.status"),
          "normal absolute path allowed");
    CHECK(!AidlRadioV3Client::has_dotdot_component("/data/vendor/dijun/a..b.status"),
          "non-traversal double dot in filename allowed");

    printf("[PASS] T1 perf_daemon.status parser hardening\n");
}

/* ==================== Test 2..5: Charging Screen-Off 0x06, 60s Silence, Wake, Call/SMS ==================== */
static void test_charging_screen_off_and_penetration(const char *tmp_dir)
{
    char status_path[256];
    snprintf(status_path, sizeof(status_path), "%s/scr_state.status", tmp_dir);
    write_file_atomic(status_path, "screen_on=1\n");

    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");

    BridgeHub hub;
    CHECK(hub.AddClient(sv[0]), "AddClient");
    AidlRadioV3Client cli(&hub);
    cli.TestInstallMockBinderApi(make_mock_binder_api());

    struct dijun_ril_cell_info_msg cell0 {};
    cell0.valid = 1;
    cell0.rat_type = 6; /* NR */
    cell0.mcc = 460;
    cell0.mnc = 1;
    cell0.pci = 123;
    cell0.cell_id = 0x123456;
    cell0.rsrp = -83;
    cell0.rsrq_or_sinr = 20;
    cli.TestSeedSlotReadyAndCell(0, cell0);
    g_tx_rec.Reset();
    cli.TestBindMockNetResp(0, reinterpret_cast<AIBinder *>(&g_mock_net0),
                            reinterpret_cast<AIBinder *>(&g_mock_net_resp0));
    cli.TestSetScreenStatusPath(status_path);
    cli.TestSetScreenDebounceMs(2000);

    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "initial filter is 0x1f");
    CHECK(g_tx_rec.LastFilterMask(&g_mock_net0) == 0x1f, "tx22 sent 0x1f");

    /* Establish screen_on=1 at t=1000 */
    cli.TestPollScreenStatus(1000);
    CHECK(!cli.IsScreenOffIdle(), "screen_on=1 is not idle");

    /* #106 scenario: Charging screen-off -> perf_daemon.status flips to screen_on=0,
     * upper telephony sends ZERO SetDeviceState! */
    g_tx_rec.Reset();
    write_file_atomic(status_path, "screen_on=0\n");
    cli.TestPollScreenStatus(2000);
    CHECK(cli.IsScreenOffIdle(), "screen_on=0 marks idle immediately");
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "before 2000ms debounce, filter remains 0x1f");

    cli.TestPollScreenStatus(3500);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "at +1500ms (<2000ms), filter still 0x1f");
    CHECK(!cli.IsScreenOffPowerSaveSteady(), "before 0x06 applied, not yet power-save steady");

    /* Review Bug 2 regression: transient binder failure (-EPIPE) during 0x06 fallback MUST NOT
     * latch last_ind_filter_=0x06 or fallback_power_save_applied_=true; next poll MUST retry! */
    g_fail_next_tx22_count.store(1, std::memory_order_release);
    cli.TestPollScreenStatus(4050);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f,
          "failed setIndicationFilter(0x06) MUST NOT poison last_ind_filter_ to 0x06");
    CHECK(!cli.IsScreenOffPowerSaveSteady(),
          "failed 0x06 fallback MUST NOT report power-save steady");

    cli.TestPollScreenStatus(4100);
    CHECK(cli.TestGetLastIndFilter(0) == 0x06,
          "at +2100ms (>=2000ms), bridge retries and forces fallback setIndicationFilter(0x06)");
    CHECK(g_tx_rec.LastFilterMask(&g_mock_net0) == 0x06, "AIDL tx22 delivered 0x06");
    CHECK(cli.IsScreenOffPowerSaveSteady(), "after 0x06 applied with screen_off, power-save steady is true");

    /* Drain any prior messages */
    auto *msgs = new CapturedMsg[64]{};
    (void)drain_client_msgs(sv[1], msgs, 64);

    /* Simulate 60 FULL SECONDS of screen-off idle (t=4500..64500 every 500ms) */
    g_tx_rec.Reset();
    for (int64_t t = 4500; t <= 64500; t += 500) {
        cli.TestPollScreenStatus(t);
        cli.MaybePeriodicRegSync(t);
    }
    size_t n_idle = drain_client_msgs(sv[1], msgs, 64);
    CHECK(count_opcode(msgs, n_idle, DIJUN_RIL_EVT_CELL_INFO_CHANGED) == 0,
          "60s screen-off emits ZERO 5s CELL_INFO_CHANGED keepalives (got %zu)", n_idle);
    CHECK(g_tx_rec.CountCode(&g_mock_net0, 14u) == 0 && g_tx_rec.CountCode(&g_mock_net0, 7u) == 0,
          "60s screen-off emits ZERO 30s camped CS/PS reg polls");
    CHECK(g_tx_rec.CountCode(&g_mock_net0, 22u) == 0,
          "60s steady screen-off does not spam duplicate setIndicationFilter");

    /* Stray T800 SIGNAL_STRENGTH & PHY_CHNL indications during screen-off 0x06:
     * MUST be cached internally, mark wake_refresh_pending_, emit ZERO events (no RunningLock -2!) */
    {
        MockParcel sp;
        build_signal_strength_parcel(sp, 91, 15);
        cli.TestDeliverNetInd(0, 6u, reinterpret_cast<const AParcel *>(&sp));

        MockParcel pp;
        build_phy_chnl_parcel(pp, 100000, 20);
        cli.TestDeliverNetInd(0, 5u, reinterpret_cast<const AParcel *>(&pp));

        size_t n_stray = drain_client_msgs(sv[1], msgs, 64);
        CHECK(n_stray == 0, "stray signal/phy_chnl suppressed during screen-off 0x06 (got %zu)", n_stray);
        CHECK(cli.TestGetWakeRefreshPending(0), "wake_refresh_pending_[0] latched");
        CHECK(cli.TestGetSlotPhyChnl(0).total_nr_dl_bw_khz == 100000, "phy_chnl still cached for wake");
    }

    /* PLUG_CHANGE attack while screen stays off: upper layer sends SetDeviceState(0, 0) */
    {
        g_tx_rec.Reset();
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = DIJUN_RIL_OP_SET_DEVICE_STATE;
        hdr.seq_id = 55;
        struct dijun_ril_device_state_req dsr {};
        dsr.base.slot_id = 0;
        dsr.base.ril_serial = 55;
        dsr.device_state_type = 0;
        dsr.device_state_on = 0; /* upper layer resets to 0x1f on PLUG_CHANGE */
        hdr.payload_len = sizeof(dsr);
        bool fb = false;
        (void)cli.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&dsr), &fb);
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "PLUG_CHANGE SetDeviceState(0,0) applied 0x1f");

        /* Screen is still OFF: before 2000ms stays 0x1f, after 2000ms re-applies 0x06! */
        cli.TestPollScreenStatus(65500);
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "PLUG_CHANGE re-armed debounce (t+1000ms)");
        cli.TestPollScreenStatus(66600);
        CHECK(cli.TestGetLastIndFilter(0) == 0x06,
              "PLUG_CHANGE while screen still off -> fallback re-applies 0x06 after 2000ms!");
    }

    /* Incoming SMS during screen-off 0x06 MUST penetrate with ZERO delay or suppression! */
    {
        (void)drain_client_msgs(sv[1], msgs, 64);
        MockParcel smsp;
        build_new_sms_parcel(smsp);
        cli.TestDeliverMsgInd(0, 4u, reinterpret_cast<const AParcel *>(&smsp));
        size_t n_sms = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_sms, DIJUN_RIL_EVT_NEW_SMS) == 1,
              "incoming SMS penetrates screen-off 0x06 immediately (got %zu)", n_sms);
    }

    /* Incoming Voice Call during screen-off 0x06 MUST penetrate & restore 0x1f immediately! */
    {
        g_tx_rec.Reset();
        (void)drain_client_msgs(sv[1], msgs, 64);
        MockParcel vp1;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&vp1), 1);
        vp1.pos = 0;
        cli.TestDeliverVoiceInd(0, 2u, reinterpret_cast<const AParcel *>(&vp1), false); /* callStateChanged */

        MockParcel vp2;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&vp2), 1);
        vp2.pos = 0;
        cli.TestDeliverVoiceInd(0, 1u, reinterpret_cast<const AParcel *>(&vp2), false); /* callRing */

        size_t n_call = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_call, DIJUN_RIL_EVT_CALL_STATE_CHANGED) >= 1,
              "incoming callStateChanged penetrates screen-off 0x06");
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f,
              "incoming callRing immediately restores filter 0x1f");
        CHECK(!cli.IsScreenOffIdle(), "active voice call disables screen-off idle");

        /* Proximity screen-off during active call MUST NOT drop filter back to 0x06 */
        cli.TestPollScreenStatus(75000);
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "active call keeps 0x1f even with screen_on=0");
        CHECK(!cli.IsScreenOffPowerSaveSteady(), "active CS call disables power-save steady");

        /* Review Bug 1 regression: REAL production CS call end clears cache_cs_call_active_ via
         * getCurrentCallsResponse(cnt=0) (NO artificial TestSetCsCallActive cheat!). */
        int32_t gcs = cli.TestAllocPending(sv[0], DIJUN_RIL_OP_GET_CALL_LIST, 0, false);
        CHECK(gcs > 0, "TestAllocPending succeeded");
        MockParcel gcr;
        auto *gp = reinterpret_cast<AParcel *>(&gcr);
        (void)mp_write_i32(gp, 1);   /* RadioRespInfo non-null */
        (void)mp_write_i32(gp, 16);  /* size = 16 */
        (void)mp_write_i32(gp, 0);   /* type = SOLICITED */
        (void)mp_write_i32(gp, gcs); /* serial */
        (void)mp_write_i32(gp, 0);   /* error = NONE */
        (void)mp_write_i32(gp, 0);   /* call list count = 0 */
        gcr.pos = 0;
        cli.TestDeliverVoiceResp(0, 13u, reinterpret_cast<const AParcel *>(&gcr), false);
        (void)drain_client_msgs(sv[1], msgs, 64);

        cli.TestPollScreenStatus(76000);
        CHECK(cli.IsScreenOffIdle(), "getCurrentCallsResponse(cnt=0) cleared cache_cs_call_active_");
        CHECK(cli.TestGetLastIndFilter(0) == 0x06,
              "after real CS call ends with screen still off, filter returns to 0x06");
    }

    /* VoLTE/IMS +EAIC & +ECPI incoming call during screen-off 0x06 MUST penetrate & restore 0x1f!
     * Also verify Bug 1 race: accompanying callRing (both from_ims=false and from_ims=true) during
     * VoLTE MUST NOT leak cache_cs_call_active_=true after +ECPI(133) disconnect! */
    {
        g_tx_rec.Reset();
        (void)drain_client_msgs(sv[1], msgs, 64);
        /* First race case: CS callRing arrives slightly BEFORE VoLTE +EAIC(mode=20) */
        MockParcel vr_pre;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&vr_pre), 1);
        vr_pre.pos = 0;
        cli.TestDeliverVoiceInd(0, 1u, reinterpret_cast<const AParcel *>(&vr_pre), false);

        MockParcel eaic;
        auto *ep = reinterpret_cast<AParcel *>(&eaic);
        (void)mp_write_i32(ep, 1); /* ind_type = ACK_EXP */
        (void)mp_write_i32(ep, 1); /* nullable parcelable present */
        int32_t sz_pos = eaic.size;
        (void)mp_write_i32(ep, 0); /* size placeholder */
        (void)mp_write_str(ep, "1");          /* call_id */
        (void)mp_write_str(ep, "13800138000");/* number */
        (void)mp_write_str(ep, "129");        /* type */
        (void)mp_write_str(ep, "20");         /* mode=20 VoLTE */
        (void)mp_write_str(ep, "1");          /* seq_no */
        int32_t psz = eaic.size - sz_pos;
        memcpy(eaic.buf + sz_pos, &psz, sizeof(psz));
        eaic.pos = 0;
        cli.TestDeliverXmVoiceInd(0, 8u, reinterpret_cast<const AParcel *>(&eaic));

        /* Second race case: duplicate callRing (from_ims=true and from_ims=false) while IMS call tracked */
        MockParcel vr_ims;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&vr_ims), 1);
        vr_ims.pos = 0;
        cli.TestDeliverVoiceInd(0, 1u, reinterpret_cast<const AParcel *>(&vr_ims), true);
        MockParcel vr_cs2;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&vr_cs2), 1);
        vr_cs2.pos = 0;
        cli.TestDeliverVoiceInd(0, 1u, reinterpret_cast<const AParcel *>(&vr_cs2), false);

        size_t n_ims = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_ims, DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED) >= 1,
              "VoLTE +EAIC emits IMS_CALL_STATE_CHANGED during screen-off 0x06");
        CHECK(count_opcode(msgs, n_ims, DIJUN_RIL_EVT_IMS_RING) >= 1,
              "VoLTE +EAIC emits IMS_RING during screen-off 0x06");
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f,
              "VoLTE +EAIC immediately restores filter 0x1f");
        CHECK(!cli.IsScreenOffIdle(), "active VoLTE call disables screen-off idle");

        /* +ECPI msg_type=133 (disconnect) while screen stays off -> clears both IMS & raced CS flag -> 0x06 */
        MockParcel ecpi;
        auto *cp = reinterpret_cast<AParcel *>(&ecpi);
        (void)mp_write_i32(cp, 1);   /* ind_type = ACK_EXP */
        (void)mp_write_i32(cp, 10);  /* vec_len */
        (void)mp_write_str(cp, "1"); /* call_id */
        (void)mp_write_str(cp, "133"); /* msg_type = DISCONNECTED */
        (void)mp_write_str(cp, "0");
        (void)mp_write_str(cp, "0");
        (void)mp_write_str(cp, "1");
        (void)mp_write_str(cp, "20");
        (void)mp_write_str(cp, "");
        (void)mp_write_str(cp, "129");
        (void)mp_write_str(cp, "");
        (void)mp_write_str(cp, "16");
        ecpi.pos = 0;
        cli.TestDeliverXmImsInd(0, 29u, reinterpret_cast<const AParcel *>(&ecpi));
        cli.TestPollScreenStatus(78500);
        CHECK(cli.IsScreenOffIdle(),
              "after VoLTE +ECPI(133) even with raced callRing, screen-off idle restored without leak");
        CHECK(cli.TestGetLastIndFilter(0) == 0x06,
              "after VoLTE +ECPI disconnect with screen still off, filter returns to 0x06");
    }

    /* Screen wake (0 -> 1): verify Bug 2 retry on transient wake restore failure, then immediate
     * 0x1f restore + cached cell/signal/phy flush + 1 reg poll! */
    {
        g_tx_rec.Reset();
        (void)drain_client_msgs(sv[1], msgs, 64);
        g_fail_next_tx22_count.store(1, std::memory_order_release);
        write_file_atomic(status_path, "screen_on=1\n");
        cli.TestPollScreenStatus(80000);
        CHECK(!cli.IsScreenOffIdle(), "screen_on=1 leaves idle");
        CHECK(cli.TestGetLastIndFilter(0) == 0x06,
              "failed wake restore tx22 MUST keep last_ind_filter_=0x06 for automatic retry");
        /* Next poll retries restoring 0x1f automatically! */
        cli.TestPollScreenStatus(80500);
        CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "screen wake retry immediately restores 0x1f");
        CHECK(g_tx_rec.LastFilterMask(&g_mock_net0) == 0x1f, "AIDL tx22 restored 0x1f on wake");
        CHECK(g_tx_rec.CountCode(&g_mock_net0, 14u) == 1 && g_tx_rec.CountCode(&g_mock_net0, 7u) == 1,
              "screen wake triggers 1 immediate CS+PS reg refresh");
        size_t n_wake = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_wake, DIJUN_RIL_EVT_CELL_INFO_CHANGED) == 1,
              "screen wake emits fresh CELL_INFO_CHANGED");
        CHECK(count_opcode(msgs, n_wake, DIJUN_RIL_EVT_SIGNAL_CHANGED) == 1,
              "screen wake flushes suppressed SIGNAL_CHANGED");
        CHECK(count_opcode(msgs, n_wake, DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED) == 1,
              "screen wake flushes suppressed PHY_CHNL_CFG_CHANGED");
    }

    delete[] msgs;
    hub.CloseClient(sv[0]);
    close(sv[1]);
    printf("[PASS] T2..T5 charging screen-off 0x06, 60s zero storm, PLUG_CHANGE, SMS/call penetration, instant wake\n");
}

/* ==================== Test 6: Empty Slot 1 Dedup & Airplane Mode OFF ==================== */
static void test_slot1_dedup_and_airplane_mode()
{
    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");

    BridgeHub hub;
    CHECK(hub.AddClient(sv[0]), "AddClient");
    AidlRadioV3Client cli(&hub);
    cli.TestInstallMockBinderApi(make_mock_binder_api());

    struct dijun_ril_cell_info_msg cell0 {};
    cell0.valid = 1;
    cell0.rat_type = 6;
    cli.TestSeedSlotReadyAndCell(0, cell0);
    /* Seed slot 1 empty SIM + radio OFF, plus distinct mock modem binders */
    cli.TestSetSlotSimAbsentAndRadioOff(1);
    cli.TestBindMockNetResp(0, reinterpret_cast<AIBinder *>(&g_mock_net0),
                            reinterpret_cast<AIBinder *>(&g_mock_net_resp0));
    /* Install mock modem binders via TestSeedSlotReadyAndCell(0) + direct slot1 modem */
    cli.TestBindMockNetResp(1, reinterpret_cast<AIBinder *>(&g_mock_net1),
                            reinterpret_cast<AIBinder *>(&g_mock_net_resp1));
    /* Also ensure slot 1 has a modem binder by using Dispatch path; TestSeedSlotReadyAndCell set slot 0.
     * Seed slot 1 modem via a quick call then restore slot 1 absent state. */
    struct dijun_ril_cell_info_msg empty_cell {};
    cli.TestSeedSlotReadyAndCell(1, empty_cell);
    cli.TestSetSlotSimAbsentAndRadioOff(1);

    auto *msgs = new CapturedMsg[64]{};
    (void)drain_client_msgs(sv[1], msgs, 64);

    /* 6a. First radioStateChanged(0) on slot 1 broadcasts ONCE; next 20 identical are suppressed! */
    g_tx_rec.Reset();
    for (int i = 0; i < 21; ++i) {
        MockParcel mp;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), 1); /* ind_type = ACK_EXP */
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), 0); /* RadioState::OFF */
        mp.pos = 0;
        cli.TestDeliverModemInd(1, 4u, reinterpret_cast<const AParcel *>(&mp));
    }
    size_t n1 = drain_client_msgs(sv[1], msgs, 64);
    CHECK(count_opcode(msgs, n1, DIJUN_RIL_EVT_RADIO_STATE_CHANGED) == 1,
          "21 identical slot1 radioStateChanged(0) produce EXACTLY 1 event (got %zu)", n1);
    CHECK(g_tx_rec.CountCode(nullptr, 13u) == 21,
          "all 21 AIDL modem indications still received ACK tx=13");

    /* 6b. Redundant SetRadioState(slot=1, fun=0) on empty OFF slot short-circuits cleanly! */
    g_tx_rec.Reset();
    {
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = DIJUN_RIL_OP_SET_RADIO_STATE;
        hdr.seq_id = 77;
        struct dijun_ril_set_radio_req sr {};
        sr.base.slot_id = 1;
        sr.base.ril_serial = 77;
        sr.fun = 0;
        hdr.payload_len = sizeof(sr);
        bool fb = false;
        (void)cli.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&sr), &fb);
    }
    CHECK(g_tx_rec.CountCode(nullptr, 16u) == 0,
          "redundant SetRadioState(slot1,0) sends ZERO MIPC setRadioPower(tx=16)");
    size_t n_sr = drain_client_msgs(sv[1], msgs, 64);
    CHECK(n_sr == 1 && msgs[0].hdr.opcode == DIJUN_RIL_OP_SET_RADIO_STATE,
          "short-circuited SetRadioState(slot1,0) replies immediately with zero extra events (got %zu)", n_sr);
    struct dijun_ril_resp_base rb {};
    memcpy(&rb, msgs[0].payload, sizeof(rb));
    CHECK(rb.hril_error == 0 && rb.slot_id == 1, "short-circuit response is HRIL_ERR_SUCCESS");

    /* 6c. Explicit GetRadioState(slot=1) returns exact 0 (never spoofs 1!) */
    {
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = DIJUN_RIL_OP_GET_RADIO_STATE;
        hdr.seq_id = 78;
        struct dijun_ril_req_base req {};
        req.slot_id = 1;
        req.ril_serial = 78;
        hdr.payload_len = sizeof(req);
        bool fb = false;
        (void)cli.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&req), &fb);
        size_t n_gr = drain_client_msgs(sv[1], msgs, 64);
        CHECK(n_gr == 1 && msgs[0].hdr.opcode == DIJUN_RIL_OP_GET_RADIO_STATE, "GetRadioState replied");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, msgs[0].payload, sizeof(sm));
        CHECK(sm.base.hril_error == 0 && sm.value0 == 0, "empty slot 1 GetRadioState == 0");
    }

    /* 6d. Dual-SIM hot-plug on slot 1: radioStateChanged(10=ON) transitions cleanly! */
    {
        MockParcel mp;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), 1);
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), 10); /* RadioState::ON */
        mp.pos = 0;
        cli.TestDeliverModemInd(1, 4u, reinterpret_cast<const AParcel *>(&mp));
        size_t n_hp = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_hp, DIJUN_RIL_EVT_RADIO_STATE_CHANGED) == 1,
              "slot 1 hot-plug radio ON event delivered");
        struct dijun_ril_scalar_msg sm {};
        memcpy(&sm, msgs[0].payload, sizeof(sm));
        CHECK(sm.value0 == 1, "slot 1 radio ON mapped == 1");
    }

    /* 6e. Airplane Mode OFF on active Slot 0: SetRadioState(0,0) followed by radioStateChanged(0)
     * MUST STILL broadcast the real transition 1 -> 0 ONCE, then suppress duplicates! */
    {
        cli.BroadcastCachedRadioState(0); /* establishes last_notified_radio_[0] = 1 */
        (void)drain_client_msgs(sv[1], msgs, 64);

        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = DIJUN_RIL_OP_SET_RADIO_STATE;
        hdr.seq_id = 79;
        struct dijun_ril_set_radio_req sr {};
        sr.base.slot_id = 0;
        sr.base.ril_serial = 79;
        sr.fun = 0;
        hdr.payload_len = sizeof(sr);
        bool fb = false;
        (void)cli.Dispatch(sv[0], hdr, reinterpret_cast<const uint8_t *>(&sr), &fb);
        (void)drain_client_msgs(sv[1], msgs, 64);

        MockParcel mp1;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp1), 1);
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp1), 0);
        mp1.pos = 0;
        cli.TestDeliverModemInd(0, 4u, reinterpret_cast<const AParcel *>(&mp1));

        MockParcel mp2;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp2), 1);
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp2), 0);
        mp2.pos = 0;
        cli.TestDeliverModemInd(0, 4u, reinterpret_cast<const AParcel *>(&mp2));

        size_t n_ap = drain_client_msgs(sv[1], msgs, 64);
        CHECK(count_opcode(msgs, n_ap, DIJUN_RIL_EVT_RADIO_STATE_CHANGED) == 1,
              "Airplane Mode OFF on slot 0 broadcasts 1->0 ONCE and drops duplicate (got %zu)", n_ap);
    }

    delete[] msgs;
    hub.CloseClient(sv[0]);
    close(sv[1]);
    printf("[PASS] T6 empty Slot 1 dedup, hot-plug ON, and Airplane Mode OFF state machine\n");
}

/* ==================== Test 7: dijun_ril_vendor.c RadioState Noti Dedup over Real UDS ==================== */

static std::atomic<int> g_vendor_noti_radio_cnt{0};
static std::atomic<int> g_vendor_resp_radio_cnt{0};
static std::atomic<int> g_vendor_last_radio_val{-1};

static void vendor_on_modem_report(int32_t /*slotId*/, struct ReportInfo reportInfo,
                                   const uint8_t *response, size_t responseLen)
{
    if (reportInfo.type == HRIL_NOTIFICATION && reportInfo.notifyId == HNOTI_MODEM_RADIO_STATE_UPDATED) {
        if (response && responseLen >= sizeof(int32_t)) {
            int32_t st = -1;
            memcpy(&st, response, sizeof(st));
            g_vendor_last_radio_val.store(st);
        }
        g_vendor_noti_radio_cnt.fetch_add(1);
    } else if (reportInfo.type == HRIL_RESPONSE) {
        g_vendor_resp_radio_cnt.fetch_add(1);
    }
}

static void vendor_noop_report(int32_t, struct ReportInfo, const uint8_t *, size_t) {}

struct VendorServerCtx {
    int listen_fd = -1;
    std::atomic<int> stop{0};
    std::atomic<int> ready{0};
    std::atomic<int> send_phase{0};
};

static void *vendor_mock_bridge_thread(void *arg)
{
    auto *ctx = static_cast<VendorServerCtx *>(arg);
    int cfd = -1;
    for (int i = 0; i < 200 && !ctx->stop.load(); ++i) {
        struct pollfd pfd {ctx->listen_fd, POLLIN, 0};
        if (poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN)) {
            cfd = accept4(ctx->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            break;
        }
    }
    if (cfd < 0) return nullptr;
    ctx->ready.store(1);

    /* Wait for client hello or requests, and emit unsolicited events when signaled */
    uint8_t payload[DIJUN_SC_MAX_INLINE];
    int last_phase = 0;
    while (!ctx->stop.load()) {
        int ph = ctx->send_phase.load();
        if (ph > last_phase) {
            last_phase = ph;
            auto emit_radio = [&](int32_t slot, int32_t val) {
                struct dijun_ril_scalar_msg ev {};
                ev.base = {slot, 0, 0, 0};
                ev.value0 = val;
                struct dijun_sc_hdr40 h {};
                h.magic = DIJUN_SC_MAGIC;
                h.version = DIJUN_SC_VERSION;
                h.subsys = DIJUN_SC_SUBSYS_RIL;
                h.opcode = DIJUN_RIL_EVT_RADIO_STATE_CHANGED;
                h.flags = DIJUN_SC_FLAG_EVT;
                h.payload_len = sizeof(ev);
                (void)dijun_sc_send(cfd, &h, &ev, nullptr, 0);
            };
            if (ph == 1) {
                /* 5 identical OFF notifications on slot 1 -> vendor must forward ONLY 1 */
                for (int k = 0; k < 5; ++k) emit_radio(1, 0);
            } else if (ph == 2) {
                /* Transition 0 -> 1 -> 1 -> 0 -> 0 -> vendor must forward 1, then 0 (2 more) */
                emit_radio(1, 1);
                emit_radio(1, 1);
                emit_radio(1, 0);
                emit_radio(1, 0);
            }
        }
        struct pollfd pfd {cfd, POLLIN, 0};
        if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
            struct dijun_sc_hdr40 hdr {};
            int fds[DIJUN_SC_MAX_FDS];
            for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) fds[k] = -1;
            int rc = dijun_sc_recv(cfd, &hdr, payload, sizeof(payload), fds, nullptr);
            for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) {
                if (fds[k] >= 0) close(fds[k]);
            }
            if (rc != 0) break;
            struct dijun_ril_req_base rb {};
            if (hdr.payload_len >= sizeof(rb)) memcpy(&rb, payload, sizeof(rb));
            struct dijun_ril_scalar_msg resp {};
            resp.base = {rb.slot_id, rb.ril_serial, rb.ril_request, 0};
            resp.value0 = 0;
            struct dijun_sc_hdr40 rh {};
            rh.magic = DIJUN_SC_MAGIC;
            rh.version = DIJUN_SC_VERSION;
            rh.subsys = DIJUN_SC_SUBSYS_RIL;
            rh.opcode = hdr.opcode;
            rh.seq_id = hdr.seq_id;
            rh.payload_len = sizeof(resp);
            (void)dijun_sc_send(cfd, &rh, &resp, nullptr, 0);
        }
    }
    close(cfd);
    return nullptr;
}

static void test_vendor_unsol_radio_dedup(const char *tmp_dir)
{
    char sock_path[104];
    snprintf(sock_path, sizeof(sock_path), "%s/v_ril.sock", tmp_dir);
    (void)unlink(sock_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0, "listen sock");
    struct sockaddr_un sun {};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    CHECK(bind(lfd, reinterpret_cast<struct sockaddr *>(&sun), sizeof(sun)) == 0, "bind %s", sock_path);
    CHECK(listen(lfd, 4) == 0, "listen");

    VendorServerCtx sctx{};
    sctx.listen_fd = lfd;
    pthread_t th{};
    CHECK(pthread_create(&th, nullptr, vendor_mock_bridge_thread, &sctx) == 0, "server thread");

    setenv("DIJUN_RIL_SOCKET", sock_path, 1);
    g_vendor_noti_radio_cnt.store(0);
    g_vendor_resp_radio_cnt.store(0);
    g_vendor_last_radio_val.store(-1);

    struct HRilReport rep {};
    rep.OnCallReport = vendor_noop_report;
    rep.OnDataReport = vendor_noop_report;
    rep.OnModemReport = vendor_on_modem_report;
    rep.OnNetworkReport = vendor_noop_report;
    rep.OnSimReport = vendor_noop_report;
    rep.OnSmsReport = vendor_noop_report;
    rep.OnTimerCallback = nullptr;

    const HRilOps *ops = RilInitOps(&rep);
    CHECK(ops != nullptr && ops->modemOps != nullptr, "RilInitOps succeeded");

    /* Issue an explicit GetRadioState to establish connection & verify responses are NEVER deduped */
    ReqDataInfo rdi1{};
    rdi1.slotId = 1;
    rdi1.request = 502; /* HREQ_MODEM_GET_RADIO_STATE */
    rdi1.serial = 101;
    ops->modemOps->GetRadioState(&rdi1);

    for (int i = 0; i < 100 && (!sctx.ready.load() || g_vendor_resp_radio_cnt.load() < 1); ++i) {
        usleep(10000);
    }
    CHECK(sctx.ready.load() && g_vendor_resp_radio_cnt.load() == 1, "first GetRadioState response received");

    /* Second explicit GetRadioState with identical value 0 MUST still reply! */
    ReqDataInfo rdi2 = rdi1;
    rdi2.serial = 102;
    ops->modemOps->GetRadioState(&rdi2);
    for (int i = 0; i < 100 && g_vendor_resp_radio_cnt.load() < 2; ++i) usleep(10000);
    CHECK(g_vendor_resp_radio_cnt.load() == 2, "second explicit GetRadioState never suppressed");

    /* Phase 1: 5 identical unsolicited OFF events -> EXACTLY 1 HNOTI_MODEM_RADIO_STATE_UPDATED */
    sctx.send_phase.store(1);
    usleep(120000);
    CHECK(g_vendor_noti_radio_cnt.load() == 1 && g_vendor_last_radio_val.load() == 0,
          "vendor deduped 5 identical OFF notifications to 1 (got %d)", g_vendor_noti_radio_cnt.load());

    /* Phase 2: 1, 1, 0, 0 -> EXACTLY 2 more notifications (total 3), final value 0 */
    sctx.send_phase.store(2);
    usleep(120000);
    CHECK(g_vendor_noti_radio_cnt.load() == 3 && g_vendor_last_radio_val.load() == 0,
          "vendor delivered real transitions 0->1->0 and dropped dups (got %d)",
          g_vendor_noti_radio_cnt.load());

    sctx.stop.store(1);
    DijunRilVendorShutdown();
    pthread_join(th, nullptr);
    close(lfd);
    (void)unlink(sock_path);
    unsetenv("DIJUN_RIL_SOCKET");
    printf("[PASS] T7 dijun_ril_vendor.c unsolicited HNOTI_MODEM_RADIO_STATE_UPDATED dedup\n");
}

/* ==================== Test 8: Multi-Threaded TSan Concurrency Stress ==================== */
struct TsanCtx {
    AidlRadioV3Client *cli = nullptr;
    const char *status_path = nullptr;
    std::atomic<int> stop{0};
};

static void *tsan_screen_worker(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 80 && !ctx->stop.load(); ++i) {
        write_file_atomic(ctx->status_path, (i & 1) ? "screen_on=1\n" : "screen_on=0\n");
        ctx->cli->TestPollScreenStatus(100000 + static_cast<int64_t>(i) * 2500);
    }
    return nullptr;
}

static void *tsan_sync_worker(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 120 && !ctx->stop.load(); ++i) {
        ctx->cli->MaybePeriodicRegSync(100000 + static_cast<int64_t>(i) * 1000);
        (void)ctx->cli->IsScreenOffIdle();
    }
    return nullptr;
}

static void *tsan_ind_worker(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 80 && !ctx->stop.load(); ++i) {
        MockParcel sp;
        build_signal_strength_parcel(sp, 80 + (i % 15), 18);
        ctx->cli->TestDeliverNetInd(0, 6u, reinterpret_cast<const AParcel *>(&sp));

        MockParcel mp;
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), 0);
        (void)mp_write_i32(reinterpret_cast<AParcel *>(&mp), (i % 7 == 0) ? 10 : 0);
        mp.pos = 0;
        ctx->cli->TestDeliverModemInd(1, 4u, reinterpret_cast<const AParcel *>(&mp));
    }
    return nullptr;
}

static void test_tsan_concurrency(const char *tmp_dir)
{
    char spath[256];
    snprintf(spath, sizeof(spath), "%s/tsan_scr.status", tmp_dir);
    write_file_atomic(spath, "screen_on=1\n");

    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    /* Non-blocking drain peer so BroadcastEvent never blocks */
    int fl = fcntl(sv[1], F_GETFL, 0);
    (void)fcntl(sv[1], F_SETFL, fl | O_NONBLOCK);
    fl = fcntl(sv[0], F_GETFL, 0);
    (void)fcntl(sv[0], F_SETFL, fl | O_NONBLOCK);

    BridgeHub hub;
    CHECK(hub.AddClient(sv[0]), "AddClient");
    AidlRadioV3Client cli(&hub);
    cli.TestInstallMockBinderApi(make_mock_binder_api());
    struct dijun_ril_cell_info_msg cell0 {};
    cell0.valid = 1;
    cell0.rat_type = 6;
    cli.TestSeedSlotReadyAndCell(0, cell0);
    cli.TestSetSlotSimAbsentAndRadioOff(1);
    cli.TestBindMockNetResp(0, reinterpret_cast<AIBinder *>(&g_mock_net0),
                            reinterpret_cast<AIBinder *>(&g_mock_net_resp0));
    cli.TestSetScreenStatusPath(spath);
    cli.TestSetScreenDebounceMs(500);

    TsanCtx ctx{&cli, spath, {0}};
    pthread_t t1{}, t2{}, t3{};
    CHECK(pthread_create(&t1, nullptr, tsan_screen_worker, &ctx) == 0, "t1");
    CHECK(pthread_create(&t2, nullptr, tsan_sync_worker, &ctx) == 0, "t2");
    CHECK(pthread_create(&t3, nullptr, tsan_ind_worker, &ctx) == 0, "t3");

    /* Concurrently drain client socket */
    CapturedMsg tmp_m{};
    for (int i = 0; i < 60; ++i) {
        (void)drain_client_msgs(sv[1], &tmp_m, 1);
        usleep(2000);
    }

    pthread_join(t1, nullptr);
    pthread_join(t2, nullptr);
    pthread_join(t3, nullptr);
    (void)drain_client_msgs(sv[1], &tmp_m, 1);
    hub.CloseClient(sv[0]);
    close(sv[1]);
    printf("[PASS] T8 multi-threaded TSan concurrency stress\n");
}

} // namespace

int main()
{
    int fds_before = count_open_fds();
    const char *base_tmp = getenv("MOD10B_TEST_TMP");
    char tmp_dir[160];
    if (base_tmp && base_tmp[0]) {
        snprintf(tmp_dir, sizeof(tmp_dir), "%s/m10b_ril_%d", base_tmp, static_cast<int>(getpid()));
    } else {
        snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/m10b_ril_%d", static_cast<int>(getpid()));
    }
    (void)mkdir(tmp_dir, 0700);

    test_screen_status_parser(tmp_dir);
    test_charging_screen_off_and_penetration(tmp_dir);
    test_slot1_dedup_and_airplane_mode();
    test_vendor_unsol_radio_dedup(tmp_dir);
    test_tsan_concurrency(tmp_dir);

    rm_tree_safe(tmp_dir);
    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0, "fd leak detected: before=%d after=%d delta=%d", fds_before, fds_after, fd_delta);
    printf("TEST_MOD10B_RIL_DEEPSLEEP=PASS checks=%d fd_delta=%d\n", g_checks.load(), fd_delta);
    return 0;
}
