/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_19_ese_shutdown.c - Adversarial test for P1-19:
 *   dijun_ese_bridge registers all active client threads, stops accepting on
 *   shutdown, wakes connected clients via shutdown(SHUT_RDWR), waits until all
 *   client threads finish ese_reap_client_channels() and exit, and ONLY THEN
 *   releases hw_svc / dlclose / destroys mutexes.
 */
#define _GNU_SOURCE
#define DIJUN_ESE_BRIDGE_EMBED 1

#include "../dijun_ese_bridge.c"

#include <dirent.h>
#include <stdatomic.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

/* Mock libbinder_ndk vtable that detects ANY call after AIBinder_decStrong teardown! */
struct AIBinder { int dummy; };
struct AParcel {
    uint32_t tx_code;
    int step;
};

static struct AIBinder g_fake_svc = { 1 };
static atomic_int g_svc_released = 0;
static atomic_int g_uaf_detected = 0;
static atomic_int g_close_chan_calls = 0;
static atomic_int g_next_logical_ch = 1;

static struct AIBinder *mock_check_svc(const char *inst)
{
    (void)inst;
    if (atomic_load(&g_svc_released)) atomic_fetch_add(&g_uaf_detected, 1);
    return &g_fake_svc;
}

static void mock_dec_strong(struct AIBinder *b)
{
    (void)b;
    atomic_store(&g_svc_released, 1);
}

static bool mock_is_alive(const struct AIBinder *b)
{
    if (atomic_load(&g_svc_released)) atomic_fetch_add(&g_uaf_detected, 1);
    return b == &g_fake_svc;
}

static binder_status_t mock_prep_tx(struct AIBinder *b, struct AParcel **in)
{
    (void)b;
    if (atomic_load(&g_svc_released)) atomic_fetch_add(&g_uaf_detected, 1);
    *in = (struct AParcel *)calloc(1u, sizeof(struct AParcel));
    return *in ? 0 : -1;
}

static void mock_parcel_del(struct AParcel *p)
{
    free(p);
}

static binder_status_t mock_write_byte(struct AParcel *p, int8_t v)
{
    (void)p; (void)v;
    return 0;
}

static binder_status_t mock_write_barr(struct AParcel *p, const int8_t *arr, int32_t len)
{
    (void)p; (void)arr; (void)len;
    return 0;
}

static binder_status_t mock_transact(struct AIBinder *b, uint32_t code,
                                     struct AParcel **in, struct AParcel **out, uint32_t flags)
{
    (void)b; (void)flags;
    if (atomic_load(&g_svc_released)) atomic_fetch_add(&g_uaf_detected, 1);
    if (in && *in) {
        free(*in);
        *in = NULL;
    }
    if (code == ESE_TX_CLOSE_CHANNEL) {
        usleep(3000); /* Slow channel close to expose premature teardown if unjoined */
        atomic_fetch_add(&g_close_chan_calls, 1);
    }
    struct AParcel *rep = (struct AParcel *)calloc(1u, sizeof(struct AParcel));
    if (!rep) return -1;
    rep->tx_code = code;
    rep->step = 0;
    *out = rep;
    return 0;
}

static binder_status_t mock_read_i32(const struct AParcel *p, int32_t *v)
{
    struct AParcel *mp = (struct AParcel *)(uintptr_t)p;
    int step = mp ? mp->step++ : 0;
    if (mp && mp->tx_code == ESE_TX_OPEN_LOGICAL_CHAN) {
        if (step == 0) *v = 0;      /* ex */
        else if (step == 1) *v = 1; /* has_parcel */
        else *v = 16;               /* psize */
        return 0;
    }
    *v = 0;
    return 0;
}

static binder_status_t mock_read_bool(const struct AParcel *p, bool *v)
{
    (void)p;
    *v = true;
    return 0;
}

static binder_status_t mock_read_byte(const struct AParcel *p, int8_t *v)
{
    (void)p;
    int ch = atomic_fetch_add(&g_next_logical_ch, 1);
    *v = (int8_t)((ch % 4) + 1);
    return 0;
}

static binder_status_t mock_read_barr(const struct AParcel *p, void *data, fn_alloc_byte_arr alloc)
{
    (void)p;
    int8_t *dst = NULL;
    if (alloc(data, 4, &dst) != 0 || !dst) return -1;
    dst[0] = (int8_t)0x90; dst[1] = 0x00; dst[2] = 0x01; dst[3] = 0x02;
    return 0;
}

static int send_ese_req(int fd, uint16_t type, uint8_t p2, const void *pl, uint32_t plen,
                        struct dijun_ese_hdr *out_rh)
{
    struct dijun_ese_hdr h;
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_ESE_MAGIC;
    h.type = type;
    h.p2_or_chan = p2;
    h.seq = 1u;
    h.payload_len = plen;
    if (write_full(fd, &h, sizeof(h)) != 0) return -1;
    if (plen > 0u && write_full(fd, pl, plen) != 0) return -1;
    if (read_full(fd, out_rh, sizeof(*out_rh)) != 0) return -1;
    if (out_rh->payload_len > 0u) {
        uint8_t sink[DIJUN_ESE_MAX_PAYLOAD];
        if (out_rh->payload_len > sizeof(sink) || read_full(fd, sink, out_rh->payload_len) != 0) return -1;
    }
    return 0;
}

int main(void)
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/tmp";
    char log_path[256];
    snprintf(log_path, sizeof(log_path), "%s/p1_19_ese_diag_%d.log", tmp, (int)getpid());

    struct ese_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.diag_log = log_path;

    struct ese_state st;
    ese_state_init(&st, &cfg);
    st.bapi.loaded = 1;
    st.bapi.AServiceManager_checkService = mock_check_svc;
    st.bapi.AIBinder_decStrong = mock_dec_strong;
    st.bapi.AIBinder_isAlive = mock_is_alive;
    st.bapi.AIBinder_prepareTransaction = mock_prep_tx;
    st.bapi.AIBinder_transact = mock_transact;
    st.bapi.AParcel_delete = mock_parcel_del;
    st.bapi.AParcel_writeByte = mock_write_byte;
    st.bapi.AParcel_writeByteArray = mock_write_barr;
    st.bapi.AParcel_readInt32 = mock_read_i32;
    st.bapi.AParcel_readBool = mock_read_bool;
    st.bapi.AParcel_readByte = mock_read_byte;
    st.bapi.AParcel_readByteArray = mock_read_barr;
    st.hw_svc = &g_fake_svc;
    st.hw_online = 1;

    enum { N_CLI = 5 };
    int peer_fds[N_CLI];
    for (int i = 0; i < N_CLI; i++) {
        int sv[2] = { -1, -1 };
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "ese socketpair");
        peer_fds[i] = sv[0];
        EXPECT(ese_spawn_client(&st, sv[1]) == 0, "ese_spawn_client");
    }

    /* Client 0 initializes eSE and opens basic channel; clients 1..4 open logical channels */
    struct dijun_ese_hdr rh;
    EXPECT(send_ese_req(peer_fds[0], DIJUN_ESE_MSG_INIT, 0u, NULL, 0u, &rh) == 0 && rh.status == DIJUN_SE_OK,
           "INIT ok");
    uint8_t aid[5] = { 0xA0, 0x00, 0x00, 0x01, 0x51 };
    EXPECT(send_ese_req(peer_fds[0], DIJUN_ESE_MSG_OPEN_BASIC, 0u, aid, sizeof(aid), &rh) == 0 &&
           rh.status == DIJUN_SE_OK, "OPEN_BASIC ok");
    for (int i = 1; i < N_CLI; i++) {
        EXPECT(send_ese_req(peer_fds[i], DIJUN_ESE_MSG_OPEN_LOGICAL, 0u, aid, sizeof(aid), &rh) == 0 &&
               rh.status == DIJUN_SE_OK, "OPEN_LOGICAL ok");
    }

    /* Keep ALL 5 client sockets open & blocked in server read_full(), then trigger shutdown! */
    ese_stop_and_drain_clients(&st);

    /* Reject any new client after stop */
    int extra_sv[2] = { -1, -1 };
    EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, extra_sv) == 0, "extra pair");
    EXPECT(ese_spawn_client(&st, extra_sv[1]) == -ESHUTDOWN, "reject client after stop");
    close(extra_sv[0]);

    /* Verify ALL channels were reaped BEFORE hw_svc release! */
    EXPECT(atomic_load(&g_svc_released) == 0, "hw_svc NOT released during channel reap");
    EXPECT(st.active_clients == 0u, "active_clients == 0");
    EXPECT(st.basic_open == 0, "basic channel reaped");
    for (uint32_t i = 0u; i < ESE_MAX_LOGICAL_CHANS; i++) {
        EXPECT(st.logical_open[i] == 0u, "logical channel reaped");
    }
    EXPECT(st.reaped_channels >= 5u, "all 5 client channels reaped");
    EXPECT(atomic_load(&g_close_chan_calls) >= 5, "hw close_channel called for all 5");

    /* Now destroy state: releases hw_svc and destroys mutexes with zero concurrent clients */
    ese_state_destroy(&st);
    EXPECT(atomic_load(&g_svc_released) == 1, "hw_svc released on destroy");
    EXPECT(atomic_load(&g_uaf_detected) == 0, "ZERO binder UAF after teardown");

    for (int i = 0; i < N_CLI; i++) close(peer_fds[i]);
    (void)unlink(log_path);

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "fd_delta == 0");

    printf("test_histfix_p1_19_ese_shutdown: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
