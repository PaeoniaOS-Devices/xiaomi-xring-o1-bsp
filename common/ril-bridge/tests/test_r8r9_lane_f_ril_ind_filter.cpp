// SPDX-License-Identifier: Apache-2.0
// R8-r9 Lane F2 Host Regression Tests: SetNotificationFilter 0x10 (PHY_CHNL) retention,
// screen-off/power-save preservation, wake-up restoration (including tx22 -EPIPE retry),
// active/incoming call restoration, dual-SIM isolation, and TSan concurrency stress.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_RIL_BRIDGE_NO_MAIN 1
#define private public
#include "../src/ril/dijun_ril_bridge.cpp"
#undef private

namespace {

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define CHECK(cond, fmt, ...)                                                      \
    do {                                                                           \
        if (cond) {                                                                \
            g_pass.fetch_add(1, std::memory_order_relaxed);                        \
        } else {                                                                   \
            g_fail.fetch_add(1, std::memory_order_relaxed);                        \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,         \
                    ##__VA_ARGS__);                                                \
        }                                                                          \
    } while (0)

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n - 1;
}

struct MockParcel {
    uint8_t buf[512]{};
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

static binder_status_t mp_write_bool(AParcel *p, bool v) { return mp_write_i32(p, v ? 1 : 0); }
static binder_status_t mp_read_bool(const AParcel *p, bool *v)
{
    int32_t x = 0;
    binder_status_t rc = mp_read_i32(p, &x);
    if (rc == 0 && v) *v = (x != 0);
    return rc;
}
static int32_t mp_get_pos(const AParcel *p) { return p ? reinterpret_cast<const MockParcel *>(p)->pos : 0; }
static binder_status_t mp_set_pos(const AParcel *p, int32_t pos)
{
    auto *m = const_cast<MockParcel *>(reinterpret_cast<const MockParcel *>(p));
    if (!m || pos < 0 || pos > m->size) return -EINVAL;
    m->pos = pos;
    return 0;
}
static void mp_delete(AParcel *p) { delete reinterpret_cast<MockParcel *>(p); }
static binder_status_t mp_prepare_tx(AIBinder *, AParcel **out)
{
    *out = reinterpret_cast<AParcel *>(new MockParcel());
    return 0;
}
static bool mp_is_alive(const AIBinder *b) { return b != nullptr; }
static void mp_ref_noop(AIBinder *) {}

struct TxRec {
    const void *binder = nullptr;
    transaction_code_t code = 0;
    int32_t serial = 0;
    int32_t arg1 = 0;
    bool failed = false;
};

struct Recorder {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    TxRec items[4096]{};
    size_t count = 0;

    void Reset()
    {
        pthread_mutex_lock(&mu);
        count = 0;
        pthread_mutex_unlock(&mu);
    }

    int32_t LastOkFilter(const void *net_b)
    {
        pthread_mutex_lock(&mu);
        int32_t v = -1;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == net_b && items[i].code == 22u && !items[i].failed) {
                v = items[i].arg1;
            }
        }
        pthread_mutex_unlock(&mu);
        return v;
    }

    size_t CountTx22(const void *net_b)
    {
        pthread_mutex_lock(&mu);
        size_t n = 0;
        for (size_t i = 0; i < count; ++i) {
            if (items[i].binder == net_b && items[i].code == 22u) n++;
        }
        pthread_mutex_unlock(&mu);
        return n;
    }
};

static Recorder g_rec;
static std::atomic<int> g_fail_tx22{0};
static int g_net0 = 11, g_net1 = 12, g_resp0 = 13, g_resp1 = 14;
using Tx22HookFn = void (*)(const void *, int32_t);
static std::atomic<Tx22HookFn> g_tx22_hook{nullptr};
static AidlRadioV3Client *g_hook_cli = nullptr;

static void hook_wake_on_0x00(const void *net_b, int32_t a1)
{
    if (net_b == &g_net0 && a1 == 0x00 && g_hook_cli) {
        g_tx22_hook.store(nullptr, std::memory_order_release);
        g_hook_cli->UpdateScreenState(true, 31000);
    }
}

static void hook_wake_on_0x06(const void *net_b, int32_t a1)
{
    if (net_b == &g_net0 && a1 == 0x06 && g_hook_cli) {
        g_tx22_hook.store(nullptr, std::memory_order_release);
        g_hook_cli->UpdateScreenState(true, 43000);
    }
}

static binder_status_t mp_transact(AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out, uint32_t)
{
    if (out) *out = nullptr;
    auto *m = (in && *in) ? reinterpret_cast<MockParcel *>(*in) : nullptr;
    bool fail = false;
    if (code == 22u) {
        int cur = g_fail_tx22.load(std::memory_order_relaxed);
        while (cur > 0) {
            if (g_fail_tx22.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel)) {
                fail = true;
                break;
            }
        }
    }
    int32_t ser = 0, a1 = 0;
    if (m) {
        int32_t saved = m->pos;
        m->pos = 0;
        (void)mp_read_i32(reinterpret_cast<const AParcel *>(m), &ser);
        (void)mp_read_i32(reinterpret_cast<const AParcel *>(m), &a1);
        m->pos = saved;
    }
    pthread_mutex_lock(&g_rec.mu);
    if (g_rec.count < 4096) {
        g_rec.items[g_rec.count++] = {b, code, ser, a1, fail};
    }
    pthread_mutex_unlock(&g_rec.mu);
    if (in && *in) {
        mp_delete(*in);
        *in = nullptr;
    }
    if (code == 22u && !fail) {
        Tx22HookFn hk = g_tx22_hook.load(std::memory_order_acquire);
        if (hk) hk(b, a1);
    }
    return fail ? -EPIPE : 0;
}

static BinderNdkApi make_api()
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
    api.getDataPos = mp_get_pos;
    api.setDataPos = mp_set_pos;
    return api;
}

static void send_notif_filter(AidlRadioV3Client &cli, int fd, int32_t slot, int32_t arg0, uint32_t seq)
{
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.subsys = DIJUN_SC_SUBSYS_RIL;
    hdr.opcode = DIJUN_RIL_OP_SET_NOTIFICATION_FILTER;
    hdr.seq_id = seq;
    struct dijun_ril_req_base req {};
    req.slot_id = slot;
    req.ril_serial = static_cast<int32_t>(seq);
    req.arg0 = arg0;
    hdr.payload_len = sizeof(req);
    bool fb = false;
    (void)cli.Dispatch(fd, hdr, reinterpret_cast<const uint8_t *>(&req), &fb);
}

static void send_dev_state(AidlRadioV3Client &cli, int fd, int32_t slot, int32_t on, uint32_t seq)
{
    struct dijun_sc_hdr40 hdr {};
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.subsys = DIJUN_SC_SUBSYS_RIL;
    hdr.opcode = DIJUN_RIL_OP_SET_DEVICE_STATE;
    hdr.seq_id = seq;
    struct dijun_ril_device_state_req req {};
    req.base.slot_id = slot;
    req.base.ril_serial = static_cast<int32_t>(seq);
    req.device_state_type = 0;
    req.device_state_on = on;
    hdr.payload_len = sizeof(req);
    bool fb = false;
    (void)cli.Dispatch(fd, hdr, reinterpret_cast<const uint8_t *>(&req), &fb);
}

struct StressCtx {
    AidlRadioV3Client *cli = nullptr;
    int fd = -1;
};

static void *worker_filter(void *arg)
{
    auto *ctx = reinterpret_cast<StressCtx *>(arg);
    const int32_t vals[4] = {0x00, 0x07, 0x06, 0x1f};
    for (int i = 0; i < 120; ++i) {
        send_notif_filter(*ctx->cli, ctx->fd, 0, vals[i & 3], static_cast<uint32_t>(1000 + i));
    }
    return nullptr;
}

static void *worker_screen(void *arg)
{
    auto *ctx = reinterpret_cast<StressCtx *>(arg);
    for (int i = 0; i < 120; ++i) {
        ctx->cli->UpdateScreenState((i & 1) == 0, 200000 + i * 500);
    }
    return nullptr;
}

static void drain_nonblock(int fd)
{
    uint8_t buf[512];
    while (recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {}
}

} // namespace

int main()
{
    int fd_before = count_open_fds();
    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) == 0, "socketpair");

    BridgeHub hub;
    CHECK(hub.AddClient(sv[0]), "AddClient");
    AidlRadioV3Client cli(&hub);
    cli.TestInstallMockBinderApi(make_api());

    struct dijun_ril_cell_info_msg cell {};
    cell.valid = 1;
    cell.rat_type = 6;
    cli.TestSeedSlotReadyAndCell(0, cell);
    cli.TestSeedSlotReadyAndCell(1, cell);
    cli.TestBindMockNetResp(0, reinterpret_cast<AIBinder *>(&g_net0), reinterpret_cast<AIBinder *>(&g_resp0));
    cli.TestBindMockNetResp(1, reinterpret_cast<AIBinder *>(&g_net1), reinterpret_cast<AIBinder *>(&g_resp1));
    cli.TestSetScreenDebounceMs(2000);
    cli.UpdateScreenState(true, 1000);
    drain_nonblock(sv[1]);

    // 1. Screen-on active: MUST retain 0x10 (PHY_CHNL), clamp to 0x3f, map <0 -> 0x1f
    const int32_t pairs[][2] = {
        {0x07, 0x17}, {0x00, 0x10}, {0x06, 0x16}, {0x0f, 0x1f},
        {-1, 0x1f}, {0x7f, 0x3f}, {0x27, 0x37},
    };
    uint32_t seq = 10;
    for (const auto &p : pairs) {
        g_rec.Reset();
        send_notif_filter(cli, sv[0], 0, p[0], seq++);
        CHECK(cli.TestGetLastIndFilter(0) == p[1], "active req=0x%x exp=0x%x got=0x%x",
              p[0], p[1], cli.TestGetLastIndFilter(0));
        CHECK(g_rec.LastOkFilter(&g_net0) == p[1], "active tx22 req=0x%x exp=0x%x got=0x%x",
              p[0], p[1], g_rec.LastOkFilter(&g_net0));
    }

    // 2. Failed tx22 (-EPIPE) MUST NOT poison last_ind_filter_
    send_notif_filter(cli, sv[0], 0, 0x1f, seq++);
    g_fail_tx22.store(1, std::memory_order_release);
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "failed tx22 kept 0x1f, got=0x%x", cli.TestGetLastIndFilter(0));
    drain_nonblock(sv[1]);

    // 3. Screen-off within debounce: allows dropping 0x10; wake before debounce restores flt|0x10
    cli.UpdateScreenState(false, 5000);
    g_rec.Reset();
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x07, "screen-off debounce allows 0x07, got=0x%x", cli.TestGetLastIndFilter(0));
    CHECK(g_rec.LastOkFilter(&g_net0) == 0x07, "tx22 sent 0x07");

    // 4. Wake restore tx22 fails once -> retries on next UpdateScreenState(true)
    g_fail_tx22.store(1, std::memory_order_release);
    cli.UpdateScreenState(true, 5500);
    CHECK(cli.TestGetLastIndFilter(0) == 0x07, "failed wake kept 0x07 for retry, got=0x%x", cli.TestGetLastIndFilter(0));
    g_rec.Reset();
    cli.UpdateScreenState(true, 5600);
    CHECK(cli.TestGetLastIndFilter(0) == 0x17, "wake retry restored 0x17, got=0x%x", cli.TestGetLastIndFilter(0));
    CHECK(g_rec.LastOkFilter(&g_net0) == 0x17, "tx22 restored 0x17");
    drain_nonblock(sv[1]);

    // 5. Screen-off after debounce (0x06) + explicit 0x03 -> wake restores full 0x1f (had_ps=true)
    cli.UpdateScreenState(false, 10000);
    cli.UpdateScreenState(false, 12500);
    CHECK(cli.TestGetLastIndFilter(0) == 0x06, "debounce fell back to 0x06, got=0x%x", cli.TestGetLastIndFilter(0));
    send_notif_filter(cli, sv[0], 0, 0x03, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x03, "screen-off ps allows 0x03, got=0x%x", cli.TestGetLastIndFilter(0));
    g_rec.Reset();
    cli.UpdateScreenState(true, 13000);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "wake from ps restored 0x1f, got=0x%x", cli.TestGetLastIndFilter(0));
    drain_nonblock(sv[1]);

    // 6. Explicit upper-layer power-save (SetDeviceState(0,1)) while screen ON honors dropped 0x10
    send_dev_state(cli, sv[0], 0, 1, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x06, "SetDeviceState(0,1) -> 0x06");
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x07, "explicit ps allows 0x07 while screen on, got=0x%x", cli.TestGetLastIndFilter(0));
    g_rec.Reset();
    cli.UpdateScreenState(true, 14000);
    CHECK(g_rec.CountTx22(&g_net0) == 0, "screen-on poll does not override explicit ps");
    send_dev_state(cli, sv[0], 0, 0, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "SetDeviceState(0,0) restores 0x1f");
    drain_nonblock(sv[1]);

    // 7. Dual-SIM isolation: slot 1 in explicit ps does not relax slot 0
    send_dev_state(cli, sv[0], 1, 1, seq++);
    send_notif_filter(cli, sv[0], 1, 0x07, seq++);
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(1) == 0x07, "slot1 ps stays 0x07");
    CHECK(cli.TestGetLastIndFilter(0) == 0x17, "slot0 active forces 0x17");
    send_dev_state(cli, sv[0], 1, 0, seq++);
    drain_nonblock(sv[1]);

    // 8. Incoming/active call restores non-0x06 filter missing 0x10 & keeps 0x10 while screen off
    cli.UpdateScreenState(false, 20000);
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x07, "screen-off 0x07 before call");
    cli.ensure_active_ind_filter_for_call(0, true);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "call restores 0x1f from 0x07, got=0x%x", cli.TestGetLastIndFilter(0));
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x17, "active call during screen-off forces 0x17, got=0x%x", cli.TestGetLastIndFilter(0));
    pthread_mutex_lock(&cli.mu_);
    cli.cache_cs_call_active_[0] = false;
    pthread_mutex_unlock(&cli.mu_);
    cli.UpdateScreenState(true, 21000);
    drain_nonblock(sv[1]);

    // 8b. F2-A race: screen-off SetNotificationFilter(0x00) racing with UpdateScreenState(true)
    // MUST restore full 0x1f (never downgrade to bare 0x10 stripping SIGNAL|NET|DORM|LCE).
    g_hook_cli = &cli;
    cli.UpdateScreenState(false, 25000);
    cli.UpdateScreenState(false, 28000);
    CHECK(cli.TestGetLastIndFilter(0) == 0x06, "pre-F2A debounce -> 0x06");
    g_rec.Reset();
    g_tx22_hook.store(hook_wake_on_0x00, std::memory_order_release);
    send_notif_filter(cli, sv[0], 0, 0x00, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "F2A race restored 0x1f, got=0x%x", cli.TestGetLastIndFilter(0));
    CHECK(g_rec.LastOkFilter(&g_net0) == 0x1f, "F2A tx22 restored 0x1f, got=0x%x", g_rec.LastOkFilter(&g_net0));
    drain_nonblock(sv[1]);

    // 8c. F2-B race: screen-off fallback 0x06 racing with UpdateScreenState(true)
    // MUST NOT leak fallback_power_save_applied_=true into screen-on state or drop 0x10 on next 0x07.
    cli.UpdateScreenState(false, 39000);
    g_rec.Reset();
    g_tx22_hook.store(hook_wake_on_0x06, std::memory_order_release);
    cli.UpdateScreenState(false, 42000);
    CHECK(!cli.fallback_power_save_applied_[0], "F2B race did not leak fallback_power_save_applied_");
    CHECK(cli.TestGetLastIndFilter(0) == 0x1f, "F2B race undid 0x06 -> 0x1f, got=0x%x", cli.TestGetLastIndFilter(0));
    send_notif_filter(cli, sv[0], 0, 0x07, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x17, "F2B post-race 0x07 retains 0x10 -> 0x17, got=0x%x",
          cli.TestGetLastIndFilter(0));
    g_hook_cli = nullptr;
    drain_nonblock(sv[1]);

    // 8d. F2-C: SIM-absent cleanup (last_ind_filter_=0, valid=false) MUST NOT send bare 0x10 on screen-on poll,
    // while an explicit screen-off SetNotificationFilter(0x00) (valid=true) MUST still restore 0x10 on wake.
    cli.UpdateScreenState(true, 45000);
    cli.handle_slot_sim_absent_cleanup(1);
    g_rec.Reset();
    cli.UpdateScreenState(true, 46000);
    CHECK(g_rec.CountTx22(&g_net1) == 0, "F2C SIM-absent slot skipped bare 0x10, cnt=%zu", g_rec.CountTx22(&g_net1));
    cli.TestSeedSlotReadyAndCell(1, cell);
    cli.TestBindMockNetResp(1, reinterpret_cast<AIBinder *>(&g_net1), reinterpret_cast<AIBinder *>(&g_resp1));
    cli.UpdateScreenState(false, 50000);
    send_notif_filter(cli, sv[0], 0, 0x00, seq++);
    CHECK(cli.TestGetLastIndFilter(0) == 0x00, "explicit screen-off 0x00 accepted");
    cli.UpdateScreenState(true, 50500);
    CHECK(cli.TestGetLastIndFilter(0) == 0x10, "explicit screen-off 0x00 restores 0x10 on wake, got=0x%x",
          cli.TestGetLastIndFilter(0));
    drain_nonblock(sv[1]);

    // 9. TSan concurrency stress
    StressCtx sctx{&cli, sv[0]};
    pthread_t tf{}, ts{};
    CHECK(pthread_create(&tf, nullptr, worker_filter, &sctx) == 0, "pthread_create filter");
    CHECK(pthread_create(&ts, nullptr, worker_screen, &sctx) == 0, "pthread_create screen");
    pthread_join(tf, nullptr);
    pthread_join(ts, nullptr);
    cli.UpdateScreenState(true, 400000);
    CHECK((cli.TestGetLastIndFilter(0) & 0x10) != 0,
          "post-stress screen-on filter has 0x10, got=0x%x", cli.TestGetLastIndFilter(0));

    hub.CloseClient(sv[0]);
    close(sv[1]);
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd leak: before=%d after=%d", fd_before, fd_after);

    printf("TEST_R8R9_LANE_F_RIL_IND_FILTER=%s PASS=%d FAIL=%d fd_delta=%d\n",
           g_fail.load() == 0 ? "PASS" : "FAIL", g_pass.load(), g_fail.load(), fd_delta);
    return g_fail.load() == 0 ? 0 : 1;
}
