/* SPDX-License-Identifier: Apache-2.0
 * test_ir_p4a_dual_remote.c - Wave P4-A A-6 3-mode host verification suite
 * (Normal / ASan+UBSan+LSan / TSan):
 *   1. consumerir-dual: carrier/duty/burst bounds, dual-emitter TOP/REAR Fail-Closed
 *      and independent flock isolation, DIJUN_IR_LOCK_PATH custom-lock fix,
 *      bounded flock timeout (-ETIMEDOUT), 24B wire header compatibility,
 *      OP_GET_CAPABILITIES / OP_TRANSMIT_EX, and 6-thread concurrent nusers <= 1.
 *   2. ir-remote: SHA-256 FIPS vector, IEEE CRC-32, NEC/NEC_REPEAT/Sony12/15/20/
 *      RC5/RC6/Samsung32 encoders, Pronto Hex decoder & malformed rejection,
 *      DJRM v1 serialize/parse/tamper/truncate rejection, JSON manifest loader,
 *      SHA-256 asset check, symlink/FIFO rejection, opaque blob -ENOTSUP,
 *      missing SEEDED asset -ENOENT, LRU eviction, idle auto-unload,
 *      and end-to-end send_key over live ir.v1 UDS.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_ir_core.h"
#include "dijun_ir_remote.h"
#include "dijun_ir_v1_proto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_cond(int cond, int line, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[IR_P4A_FAIL] line=%d: %s\n", line, msg);
    }
}

#define CHECK(c, m) check_cond((c) ? 1 : 0, __LINE__, (m))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (d == NULL) {
        return -1;
    }
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (atoi(de->d_name) == dfd) {
            continue;
        }
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int write_all_file(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

/* ---- Mock Dual-Emitter Hardware enforcing ir-spi.c:181 nusers <= 1 per node ---- */
static char g_mock_top_dev[256] = {0};
static char g_mock_rear_dev[256] = {0};
static int g_top_open = 0;
static int g_rear_open = 0;
static int g_top_max_open = 0;
static int g_rear_max_open = 0;
static int g_top_tx_cnt = 0;
static int g_rear_tx_cnt = 0;
static int g_eperm_cnt = 0;

#define FAKE_TOP_FD  9101
#define FAKE_REAR_FD 9102

static int mock_open_fn(const char *path, int flags, unsigned int mode)
{
    if (path != NULL && g_mock_top_dev[0] != '\0' && strcmp(path, g_mock_top_dev) == 0) {
        int cur = __atomic_add_fetch(&g_top_open, 1, __ATOMIC_ACQ_REL);
        int prev = __atomic_load_n(&g_top_max_open, __ATOMIC_ACQUIRE);
        while (cur > prev &&
               !__atomic_compare_exchange_n(&g_top_max_open, &prev, cur, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        }
        return FAKE_TOP_FD;
    }
    if (path != NULL && g_mock_rear_dev[0] != '\0' && strcmp(path, g_mock_rear_dev) == 0) {
        int cur = __atomic_add_fetch(&g_rear_open, 1, __ATOMIC_ACQ_REL);
        int prev = __atomic_load_n(&g_rear_max_open, __ATOMIC_ACQUIRE);
        while (cur > prev &&
               !__atomic_compare_exchange_n(&g_rear_max_open, &prev, cur, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        }
        return FAKE_REAR_FD;
    }
    return open(path, flags | O_CLOEXEC, (mode_t)mode);
}

static int mock_close_fn(int fd)
{
    if (fd == FAKE_TOP_FD) {
        __atomic_sub_fetch(&g_top_open, 1, __ATOMIC_ACQ_REL);
        return 0;
    }
    if (fd == FAKE_REAR_FD) {
        __atomic_sub_fetch(&g_rear_open, 1, __ATOMIC_ACQ_REL);
        return 0;
    }
    return close(fd);
}

static int mock_ioctl_fn(int fd, unsigned long req, uint32_t *val)
{
    if (req != DIJUN_LIRC_SET_SEND_MODE || val == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (fd == FAKE_TOP_FD) {
        if (__atomic_load_n(&g_top_open, __ATOMIC_ACQUIRE) > 1) {
            __atomic_add_fetch(&g_eperm_cnt, 1, __ATOMIC_ACQ_REL);
            errno = EPERM;
            return -1;
        }
        return 0;
    }
    if (fd == FAKE_REAR_FD) {
        if (__atomic_load_n(&g_rear_open, __ATOMIC_ACQUIRE) > 1) {
            __atomic_add_fetch(&g_eperm_cnt, 1, __ATOMIC_ACQ_REL);
            errno = EPERM;
            return -1;
        }
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static ssize_t mock_write_fn(int fd, const void *buf, size_t len)
{
    if (buf == NULL || len == 0U) {
        errno = EINVAL;
        return -1;
    }
    if (fd == FAKE_TOP_FD) {
        if (__atomic_load_n(&g_top_open, __ATOMIC_ACQUIRE) > 1) {
            __atomic_add_fetch(&g_eperm_cnt, 1, __ATOMIC_ACQ_REL);
            errno = EPERM;
            return -1;
        }
        usleep(2000);
        __atomic_add_fetch(&g_top_tx_cnt, 1, __ATOMIC_ACQ_REL);
        return (ssize_t)len;
    }
    if (fd == FAKE_REAR_FD) {
        if (__atomic_load_n(&g_rear_open, __ATOMIC_ACQUIRE) > 1) {
            __atomic_add_fetch(&g_eperm_cnt, 1, __ATOMIC_ACQ_REL);
            errno = EPERM;
            return -1;
        }
        usleep(2000);
        __atomic_add_fetch(&g_rear_tx_cnt, 1, __ATOMIC_ACQ_REL);
        return (ssize_t)len;
    }
    errno = EBADF;
    return -1;
}

static int mock_flock_fn(int fd, int op)
{
    return flock(fd, op);
}

static int mock_is_chr_fn(int fd)
{
    return (fd == FAKE_TOP_FD || fd == FAKE_REAR_FD) ? 1 : 0;
}

static const struct dijun_ir_sys_ops kMockOps = {
    .open_fn      = mock_open_fn,
    .close_fn     = mock_close_fn,
    .ioctl_u32_fn = mock_ioctl_fn,
    .write_fn     = mock_write_fn,
    .flock_fn     = mock_flock_fn,
    .is_chr_fn    = mock_is_chr_fn,
};

struct srv_ctx {
    int listen_fd;
    volatile int stop_flag;
};

static void *v1_server_thread(void *raw)
{
    struct srv_ctx *ctx = (struct srv_ctx *)raw;
    (void)dijun_ir_v1_serve_loop(ctx->listen_fd, &ctx->stop_flag);
    return NULL;
}

struct tx_worker_arg {
    const char *sock_path;
    int emitter;
    int iters;
    int fail_cnt;
};

static void *tx_worker_main(void *raw)
{
    struct tx_worker_arg *arg = (struct tx_worker_arg *)raw;
    static const int32_t kPat[6] = { 9000, 4500, 560, 560, 560, 1690 };
    for (int i = 0; i < arg->iters; ++i) {
        struct dijun_ir_tx_params p = {
            .emitter = (enum dijun_ir_emitter_id)arg->emitter,
            .duty_pct = (i & 1) ? 35U : 45U,
            .timeout_ms = 1000U,
        };
        uint32_t spi_bytes = 0U;
        enum dijun_ir_channel ch = (i & 1) ? DIJUN_IR_CHAN_ANCO_CONT : DIJUN_IR_CHAN_NATIVE_HMOS;
        int rc = dijun_ir_v1_client_transmit_ex(arg->sock_path, 38000, kPat, 6, ch, &p, &spi_bytes);
        if (rc != 0 || spi_bytes == 0U || (spi_bytes % 1024U) != 0U) {
            __atomic_add_fetch(&arg->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
    }
    return NULL;
}

struct store_race_arg {
    struct dijun_ir_remote_store *store;
    int fail_cnt;
};

static void *store_race_worker(void *raw)
{
    struct store_race_arg *arg = (struct store_race_arg *)raw;
    for (int i = 0; i < 40; ++i) {
        struct dijun_ir_remote_key k = { 101U, DIJUN_IR_DEV_TV, 1U, (uint32_t)(1 + (i % 3)) };
        struct dijun_ir_waveform wf;
        int rc = dijun_ir_remote_lookup_waveform(arg->store, &k, &wf);
        if (rc == 0) {
            if (wf.pulse_count <= 0 || wf.pulses == NULL) {
                __atomic_add_fetch(&arg->fail_cnt, 1, __ATOMIC_ACQ_REL);
            }
            dijun_ir_waveform_free(&wf);
        } else {
            __atomic_add_fetch(&arg->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
        struct dijun_ir_remote_status st;
        if (dijun_ir_remote_get_status(arg->store, &st) != 0) {
            __atomic_add_fetch(&arg->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
        if ((i % 10) == 0) {
            (void)dijun_ir_remote_idle_tick(arg->store, 0ULL);
        }
    }
    return NULL;
}

static void test_dual_ir_suite(const char *td)
{
    char top_lock[384], rear_lock[384], missing_lock[384], sock_p[384];
    snprintf(g_mock_top_dev, sizeof(g_mock_top_dev), "%s/mock_ir_top", td);
    snprintf(g_mock_rear_dev, sizeof(g_mock_rear_dev), "%s/mock_ir_rear", td);
    snprintf(top_lock, sizeof(top_lock), "%s/top.lock", td);
    snprintf(rear_lock, sizeof(rear_lock), "%s/rear.lock", td);
    snprintf(missing_lock, sizeof(missing_lock), "%s/no_such_dir/ir.lock", td);
    snprintf(sock_p, sizeof(sock_p), "%s/ir.v1", td);

    __atomic_store_n(&g_top_open, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rear_open, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_top_max_open, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rear_max_open, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_top_tx_cnt, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rear_tx_cnt, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_eperm_cnt, 0, __ATOMIC_RELEASE);

    dijun_ir_set_sys_ops_for_test(&kMockOps);
    dijun_ir_reset_stats();
    dijun_ir_set_paths_for_test(g_mock_top_dev, top_lock);
    dijun_ir_set_rear_paths_for_test(NULL, NULL);
    dijun_ir_set_inproc_sole_arbiter(0);

    /* 1. Wire-format ABI checks */
    CHECK(sizeof(struct dijun_ir_v1_req_hdr) == 24U, "req_hdr 24B");
    CHECK(sizeof(struct dijun_ir_v1_resp_hdr) == 24U, "resp_hdr 24B");
    CHECK(sizeof(struct dijun_ir_v1_tx_ext) == 8U, "tx_ext 8B");

    /* 2. Carrier, duty cycle & burst safety boundaries */
    static const int32_t kNec[6] = { 9000, 4500, 560, 560, 560, 1690 };
    static const int32_t kHuge[2] = { 800000, 800000 };
    uint32_t *words = NULL;
    struct dijun_ir_encode_meta meta;
    CHECK(dijun_ir_validate_duty_pct(29U) == -EINVAL, "reject duty 29%");
    CHECK(dijun_ir_validate_duty_pct(30U) == 0, "accept duty 30%");
    CHECK(dijun_ir_validate_duty_pct(50U) == 0, "accept duty 50%");
    CHECK(dijun_ir_validate_duty_pct(51U) == -EINVAL, "reject duty 51%");
    CHECK(dijun_ir_encode_spi_words_ex(38000, kNec, 6, 33U, &words, &meta) == 0 && words != NULL,
          "encode 33% duty");
    CHECK(meta.duty_pct_x10 >= 300U && meta.duty_pct_x10 <= 360U && (meta.byte_len % 1024U) == 0U,
          "33% duty within bounds & 1024B aligned");
    free(words);
    CHECK(dijun_ir_encode_spi_words_ex(38000, kNec, 6, 25U, &words, &meta) == -EINVAL,
          "encode reject duty 25%");
    CHECK(dijun_ir_validate_request(29999, kNec, 6) == -EINVAL, "reject freq < 30k");
    CHECK(dijun_ir_validate_request(60001, kNec, 6) == -EINVAL, "reject freq > 60k");
    CHECK(dijun_ir_validate_request(38000, kHuge, 2) == -EMSGSIZE, "reject burst > 1.118s");

    /* 2b. Full sweep 30000..60000 Hz at duty 0/30/35/40/45/50 (including 36/38/56 kHz) */
    int sweep_bad = 0;
    for (int f = 30000; f <= 60000; f += 500) {
        static const uint32_t kDuties[] = { 0U, 30U, 35U, 40U, 45U, 50U };
        for (size_t di = 0U; di < sizeof(kDuties) / sizeof(kDuties[0]); ++di) {
            uint32_t *sw = NULL;
            struct dijun_ir_encode_meta sm;
            int src = dijun_ir_encode_spi_words_ex(f, kNec, 6, kDuties[di], &sw, &sm);
            if (src != 0 || sw == NULL || sm.duty_pct_x10 < 300U || sm.duty_pct_x10 > 500U) {
                sweep_bad++;
            }
            free(sw);
        }
    }
    static const int kEdgeFreqs[] = { 30000, 36000, 38000, 56000, 60000 };
    for (size_t fi = 0U; fi < sizeof(kEdgeFreqs) / sizeof(kEdgeFreqs[0]); ++fi) {
        uint32_t *sw = NULL;
        struct dijun_ir_encode_meta sm;
        CHECK(dijun_ir_encode_spi_words_ex(kEdgeFreqs[fi], kNec, 6, 30U, &sw, &sm) == 0 &&
                  sm.duty_pct_x10 >= 300U && sm.duty_pct_x10 <= 500U,
              "edge freq duty=30% succeeds within [30,50]%");
        free(sw);
        CHECK(dijun_ir_encode_spi_words_ex(kEdgeFreqs[fi], kNec, 6, 50U, &sw, &sm) == 0 &&
                  sm.duty_pct_x10 >= 300U && sm.duty_pct_x10 <= 500U,
              "edge freq duty=50% succeeds within [30,50]%");
        free(sw);
    }
    CHECK(sweep_bad == 0, "30..60kHz step 500Hz duty 0/30..50 sweep 0 failures");

    /* 2c. Path validation & O_NOFOLLOW symlink/FIFO lock rejection */
    {
        char sym_lk[384], fifo_lk[384], sym_dev[384], real_f[384];
        snprintf(real_f, sizeof(real_f), "%s/real_target", td);
        snprintf(sym_lk, sizeof(sym_lk), "%s/sym.lock", td);
        snprintf(fifo_lk, sizeof(fifo_lk), "%s/fifo.lock", td);
        snprintf(sym_dev, sizeof(sym_dev), "%s/sym_ir_dev", td);
        CHECK(write_all_file(real_f, (const uint8_t *)"X", 1U) == 0, "write real_target");
        CHECK(symlink(real_f, sym_lk) == 0, "create sym.lock");
        CHECK(mkfifo(fifo_lk, 0600) == 0, "create fifo.lock");
        CHECK(symlink(real_f, sym_dev) == 0, "create sym_ir_dev");

        dijun_ir_set_sys_ops_for_test(NULL);
        dijun_ir_set_paths_for_test(sym_dev, top_lock);
        CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, NULL, &meta) == -ELOOP,
              "O_NOFOLLOW rejects symlink TOP dev (-ELOOP)");
        dijun_ir_set_paths_for_test(real_f, sym_lk);
        CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, NULL, &meta) == -ELOOP,
              "O_NOFOLLOW rejects symlink lock (-ELOOP)");
        dijun_ir_set_paths_for_test(real_f, fifo_lk);
        CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, NULL, &meta) == -EINVAL,
              "fstat S_ISREG rejects FIFO lock without hanging (-EINVAL)");
        dijun_ir_set_paths_for_test("../bad/dev", top_lock);
        CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, NULL, &meta) == -EINVAL,
              "reject relative TOP dev path");
        dijun_ir_set_paths_for_test(g_mock_top_dev, "/tmp//bad.lock");
        CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, NULL, &meta) == -EINVAL,
              "reject double-slash lock path");
        dijun_ir_set_paths_for_test(NULL, NULL);
        setenv("DIJUN_IR_SPI_DEV", "rel/ir_spi", 1);
        char pbuf[256];
        CHECK(dijun_ir_copy_dev_path(DIJUN_IR_EMITTER_TOP, pbuf, sizeof(pbuf)) == -EINVAL,
              "env DIJUN_IR_SPI_DEV rejects relative path");
        unsetenv("DIJUN_IR_SPI_DEV");
        setenv("DIJUN_IR_LOCK_PATH", "/a/../b.lock", 1);
        CHECK(dijun_ir_copy_lock_path(DIJUN_IR_EMITTER_TOP, pbuf, sizeof(pbuf)) == -EINVAL,
              "env DIJUN_IR_LOCK_PATH rejects traversal");
        unsetenv("DIJUN_IR_LOCK_PATH");

        dijun_ir_set_sys_ops_for_test(&kMockOps);
        dijun_ir_set_paths_for_test(g_mock_top_dev, top_lock);
    }

    /* 3. Honest single-emitter stock dijun capabilities & REAR Fail-Closed (-ENODEV) */
    struct dijun_ir_capabilities caps;
    CHECK(dijun_ir_get_capabilities(&caps) == 0, "get_capabilities stock");
    CHECK(caps.emitter_count == 1U && caps.emitter_mask == (1U << DIJUN_IR_EMITTER_TOP),
          "stock dijun reports 1 physical TOP emitter");
    struct dijun_ir_tx_params p_rear = { DIJUN_IR_EMITTER_REAR, 40U, 500U };
    CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, &p_rear, &meta) == -ENODEV,
          "REAR emitter fails closed -ENODEV when absent");
    struct dijun_ir_tx_params p_bad_to = { DIJUN_IR_EMITTER_TOP, 40U, DIJUN_IR_MAX_TIMEOUT_MS + 1U };
    CHECK(dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, &p_bad_to, &meta) == -EINVAL,
          "reject timeout_ms > max");

    /* 4. Custom lock path Fail-Closed fix (even when inproc_sole_arbiter=1) */
    dijun_ir_set_inproc_sole_arbiter(1);
    dijun_ir_set_paths_for_test(g_mock_top_dev, missing_lock);
    CHECK(dijun_ir_transmit_serialized(38000, kNec, 6, DIJUN_IR_CHAN_CLI, &meta) == -ENOENT,
          "custom test lock missing fails closed -ENOENT");
    dijun_ir_set_paths_for_test(g_mock_top_dev, top_lock);

    /* 5. Bounded flock timeout (-ETIMEDOUT) when another process holds exclusive lock */
    int lfd = open(top_lock, O_RDWR | O_CREAT | O_CLOEXEC, 0660);
    CHECK(lfd >= 0, "open top_lock for contention test");
    if (lfd >= 0) {
        pid_t child = fork();
        if (child == 0) {
            (void)flock(lfd, LOCK_EX);
            usleep(450000);
            _exit(0);
        }
        CHECK(child > 0, "fork lock holder");
        usleep(50000);
        struct dijun_ir_tx_params p_short = { DIJUN_IR_EMITTER_TOP, 40U, 80U };
        int trc = dijun_ir_transmit_ex(38000, kNec, 6, DIJUN_IR_CHAN_CLI, &p_short, &meta);
        CHECK(trc == -ETIMEDOUT, "flock contention returns bounded -ETIMEDOUT");
        int wst = 0;
        if (child > 0) (void)waitpid(child, &wst, 0);
        close(lfd);
    }

    /* 6. Dual-emitter mode (TOP + configured REAR) + 6-thread concurrent ir.v1 server */
    dijun_ir_set_rear_paths_for_test(g_mock_rear_dev, rear_lock);
    CHECK(dijun_ir_get_capabilities(&caps) == 0 && caps.emitter_count == 2U &&
              (caps.emitter_mask & (1U << DIJUN_IR_EMITTER_REAR)) != 0U,
          "configured REAR enables emitter_count=2");

    struct srv_ctx sctx;
    sctx.listen_fd = dijun_ir_v1_listen_open(sock_p);
    sctx.stop_flag = 0;
    CHECK(sctx.listen_fd >= 0, "v1 listen_open");
    pthread_t stid;
    CHECK(pthread_create(&stid, NULL, v1_server_thread, &sctx) == 0, "spawn v1 server");

    CHECK(dijun_ir_v1_client_ping(sock_p) == 0, "v1 ping");
    struct dijun_ir_capabilities rcaps;
    CHECK(dijun_ir_v1_client_get_capabilities(sock_p, &rcaps) == 0 && rcaps.emitter_count == 2U,
          "v1 get_capabilities");

    pthread_t wt[6];
    struct tx_worker_arg warg[6];
    for (int i = 0; i < 6; ++i) {
        warg[i].sock_path = sock_p;
        warg[i].emitter = (i < 3) ? DIJUN_IR_EMITTER_TOP : DIJUN_IR_EMITTER_REAR;
        warg[i].iters = 4;
        warg[i].fail_cnt = 0;
        CHECK(pthread_create(&wt[i], NULL, tx_worker_main, &warg[i]) == 0, "spawn tx worker");
    }
    int total_fails = 0;
    for (int i = 0; i < 6; ++i) {
        pthread_join(wt[i], NULL);
        total_fails += warg[i].fail_cnt;
    }
    CHECK(total_fails == 0, "6-thread dual-emitter ir.v1 all OK");
    CHECK(__atomic_load_n(&g_top_max_open, __ATOMIC_ACQUIRE) <= 1, "TOP nusers <= 1");
    CHECK(__atomic_load_n(&g_rear_max_open, __ATOMIC_ACQUIRE) <= 1, "REAR nusers <= 1");
    CHECK(__atomic_load_n(&g_eperm_cnt, __ATOMIC_ACQUIRE) == 0, "zero -EPERM collisions");
    CHECK(__atomic_load_n(&g_top_tx_cnt, __ATOMIC_ACQUIRE) == 12, "TOP 12 transmits");
    CHECK(__atomic_load_n(&g_rear_tx_cnt, __ATOMIC_ACQUIRE) == 12, "REAR 12 transmits");

    struct dijun_ir_stats st;
    CHECK(dijun_ir_v1_client_get_stats(sock_p, &st) == 0 && st.tx_ok_total == 24ULL &&
              st.tx_ok_native == 12ULL && st.tx_ok_container == 12ULL,
          "v1 stats match dual channels");

    /* 7. P1-7: Dynamic SO_RCVTIMEO > 2500ms lets TRANSMIT_EX (timeout_ms=3800) survive 2700ms lock wait */
    {
        int rdy_pipe[2];
        CHECK(pipe(rdy_pipe) == 0, "pipe for 2.7s lock holder");
        pid_t ch = fork();
        if (ch == 0) {
            close(rdy_pipe[0]);
            /* Open AFTER fork() so parent does NOT retain the open file description after child exits */
            int clfd = open(top_lock, O_RDWR | O_CREAT | O_CLOEXEC, 0660);
            if (clfd >= 0) {
                (void)flock(clfd, LOCK_EX);
            }
            char b = 'R';
            (void)write(rdy_pipe[1], &b, 1U);
            close(rdy_pipe[1]);
            usleep(2700000);
            if (clfd >= 0) close(clfd);
            _exit(0);
        }
        CHECK(ch > 0, "fork 2.7s lock holder");
        close(rdy_pipe[1]);
        char rb = 0;
        (void)read(rdy_pipe[0], &rb, 1U);
        close(rdy_pipe[0]);
        CHECK(rb == 'R', "child acquired flock before client transmit");
        struct dijun_ir_tx_params p_long = { DIJUN_IR_EMITTER_TOP, 40U, 3800U };
        uint32_t spi_b = 0U;
        int lrc = dijun_ir_v1_client_transmit_ex(sock_p, 38000, kNec, 6,
                                                   DIJUN_IR_CHAN_CLI, &p_long, &spi_b);
        CHECK(lrc == 0 && spi_b > 0U,
              "ir.v1 dynamic SO_RCVTIMEO survives 2.7s wait (> old 2.5s cap)");
        int wst = 0;
        if (ch > 0) (void)waitpid(ch, &wst, 0);
    }

    __atomic_store_n(&sctx.stop_flag, 1, __ATOMIC_RELEASE);
    (void)shutdown(sctx.listen_fd, SHUT_RDWR);
    pthread_join(stid, NULL);
    close(sctx.listen_fd);
    unlink(sock_p);

    /* Reset test hooks */
    dijun_ir_set_inproc_sole_arbiter(0);
    dijun_ir_set_rear_paths_for_test(NULL, NULL);
    dijun_ir_set_paths_for_test(NULL, NULL);
    dijun_ir_set_sys_ops_for_test(NULL);
}

static void test_ir_remote_suite(const char *td)
{
    /* 1. FIPS 180-4 SHA-256 vector ("abc") & CRC-32 ("123456789") */
    uint8_t digest[32];
    char hex[65];
    dijun_ir_sha256_bytes((const uint8_t *)"abc", 3U, digest);
    dijun_ir_sha256_hex(digest, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256(\"abc\") FIPS vector");
    CHECK(dijun_ir_crc32((const uint8_t *)"123456789", 9U) == 0xcbf43926U,
          "CRC-32(\"123456789\") IEEE vector");

    /* 2. Standard protocol encoders */
    struct dijun_ir_waveform wf;
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_NEC, 0x00U, 0x45U, &wf) == 0 &&
              wf.pulse_count == 67 && wf.carrier_hz == 38000 && wf.pulses[0] == 9000,
          "NEC encode 67 pulses");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_NEC_REPEAT, 0U, 0U, &wf) == 0 && wf.pulse_count == 3,
          "NEC repeat encode 3 pulses");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_SONY_SIRC12, 0x01U, 0x15U, &wf) == 0 &&
              wf.carrier_hz == 40000 && wf.pulse_count == 25,
          "Sony SIRC12 encode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_SONY_SIRC15, 0x01U, 0x15U, &wf) == 0 &&
              wf.pulse_count == 31,
          "Sony SIRC15 encode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_SONY_SIRC20, 0x01U, 0x15U, &wf) == 0 &&
              wf.pulse_count == 41,
          "Sony SIRC20 encode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_RC5, 0x00U, 0x0cU, &wf) == 0 &&
              wf.carrier_hz == 36000 && wf.pulse_count > 10,
          "RC5 encode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_RC6, 0x00U, 0x0cU, &wf) == 0 &&
              wf.carrier_hz == 36000 && wf.pulse_count > 10,
          "RC6 encode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_encode_protocol(DIJUN_IR_PROTO_SAMSUNG32, 0x07U, 0x02U, &wf) == 0 &&
              wf.pulses[0] == 4500 && wf.pulse_count == 67,
          "Samsung32 encode");
    dijun_ir_waveform_free(&wf);

    /* 3. Pronto Hex (0000 raw learned) decode & malformed rejection */
    static const char *kPronto = "0000 006D 0004 0000 0156 00AB 0016 0015 0016 0041 0016 0015";
    CHECK(dijun_ir_decode_pronto_hex(kPronto, &wf) == 0 &&
              wf.carrier_hz >= 37500 && wf.carrier_hz <= 38500 && wf.pulse_count == 8,
          "Pronto Hex valid decode");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_decode_pronto_hex("0100 006D 0001 0000 0010 0010", &wf) == -ENOTSUP,
          "Pronto Hex non-0000 rejected");
    CHECK(dijun_ir_decode_pronto_hex("0000 006D 0002 0000 0010 0010", &wf) == -EINVAL,
          "Pronto Hex truncated rejected");

    /* 4. DJRM v1 serialize / SHA-256 / corrupt / truncate / missing / symlink / FIFO / opaque blob */
    static const int32_t kRawPool[4] = { 9000, 4500, 560, 1690 };
    struct dijun_ir_djrm_record recs[3];
    memset(recs, 0, sizeof(recs));
    recs[0].brand_id = 101U; recs[0].device_type = DIJUN_IR_DEV_TV;
    recs[0].protocol = DIJUN_IR_PROTO_NEC; recs[0].remote_id = 1U; recs[0].key_code = 1U;
    recs[0].address = 0x00U; recs[0].command = 0x45U; recs[0].emitter_hint = DIJUN_IR_EMITTER_TOP;
    recs[1].brand_id = 101U; recs[1].device_type = DIJUN_IR_DEV_TV;
    recs[1].protocol = DIJUN_IR_PROTO_SONY_SIRC12; recs[1].remote_id = 1U; recs[1].key_code = 2U;
    recs[1].address = 0x01U; recs[1].command = 0x15U;
    recs[2].brand_id = 101U; recs[2].device_type = DIJUN_IR_DEV_TV;
    recs[2].protocol = DIJUN_IR_PROTO_RAW_PULSE; recs[2].remote_id = 1U; recs[2].key_code = 3U;
    recs[2].carrier_hz = 38000U; recs[2].pulse_offset = 0U; recs[2].pulse_count = 4U;

    uint8_t *djrm = NULL;
    size_t djrm_len = 0U;
    CHECK(dijun_ir_djrm_serialize(recs, 3U, kRawPool, 4U, 1U, &djrm, &djrm_len) == 0 && djrm != NULL,
          "DJRM v1 serialize");
    dijun_ir_sha256_bytes(djrm, djrm_len, digest);
    dijun_ir_sha256_hex(digest, hex);

    char djrm_p[384], bad_p[384], sym_p[384], fifo_p[384], blob_p[384], json_p[384];
    snprintf(djrm_p, sizeof(djrm_p), "%s/index.djrm", td);
    snprintf(bad_p, sizeof(bad_p), "%s/corrupt.djrm", td);
    snprintf(sym_p, sizeof(sym_p), "%s/sym.djrm", td);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo.djrm", td);
    snprintf(blob_p, sizeof(blob_p), "%s/xmremote.sqlite", td);
    snprintf(json_p, sizeof(json_p), "%s/index.json", td);

    CHECK(write_all_file(djrm_p, djrm, djrm_len) == 0, "write index.djrm");
    /* Flip 1 byte in body to test CRC32 rejection */
    uint8_t *bad_buf = (uint8_t *)malloc(djrm_len);
    CHECK(bad_buf != NULL, "alloc bad_buf");
    if (bad_buf != NULL) {
        memcpy(bad_buf, djrm, djrm_len);
        bad_buf[sizeof(struct dijun_ir_djrm_header)] ^= 0x5aU;
        CHECK(write_all_file(bad_p, bad_buf, djrm_len) == 0, "write corrupt.djrm");
        free(bad_buf);
    }
    free(djrm);
    CHECK(symlink(djrm_p, sym_p) == 0, "create sym.djrm");
    CHECK(mkfifo(fifo_p, 0600) == 0, "create fifo.djrm");
    static const uint8_t kOpaqueSql[] = "SQLite format 3\0mock_closed_blob";
    CHECK(write_all_file(blob_p, kOpaqueSql, sizeof(kOpaqueSql)) == 0, "write mock opaque blob");

    /* Missing SEEDED asset -> -ENOENT */
    struct dijun_ir_remote_key k1 = { 101U, DIJUN_IR_DEV_TV, 1U, 1U };
    struct dijun_ir_remote_store *st_miss = dijun_ir_remote_store_create("/no/such/xm.djrm", NULL, 2U, 100U);
    CHECK(dijun_ir_remote_lookup_waveform(st_miss, &k1, &wf) == -ENOENT, "missing asset -ENOENT");
    dijun_ir_remote_store_destroy(st_miss);

    /* Symlink / FIFO / opaque closed blob / wrong SHA-256 */
    CHECK(dijun_ir_remote_probe_seeded_blob(sym_p, NULL) == -ELOOP, "reject symlink blob");
    CHECK(dijun_ir_remote_probe_seeded_blob(fifo_p, NULL) == -EINVAL, "reject fifo blob");
    CHECK(dijun_ir_remote_probe_seeded_blob(blob_p, NULL) == -ENOTSUP, "opaque SQLite blob -ENOTSUP");
    CHECK(dijun_ir_remote_probe_seeded_blob(djrm_p, hex) == 0, "valid DJRM + SHA-256 OK");

    struct dijun_ir_remote_store *st_bad_sha = dijun_ir_remote_store_create(
        djrm_p, "0000000000000000000000000000000000000000000000000000000000000000", 2U, 100U);
    CHECK(dijun_ir_remote_lookup_waveform(st_bad_sha, &k1, &wf) == -EACCES, "tampered SHA-256 -EACCES");
    dijun_ir_remote_store_destroy(st_bad_sha);

    struct dijun_ir_remote_store *st_crc = dijun_ir_remote_store_create(bad_p, NULL, 2U, 100U);
    CHECK(dijun_ir_remote_lookup_waveform(st_crc, &k1, &wf) == -EPROTO, "corrupt CRC32 -EPROTO");
    dijun_ir_remote_store_destroy(st_crc);

    /* 5. Lazy load, LRU eviction (cap=2), idle auto-unload & TSan concurrency */
    struct dijun_ir_remote_store *st = dijun_ir_remote_store_create(djrm_p, hex, 2U, 50U);
    struct dijun_ir_remote_status rst;
    CHECK(dijun_ir_remote_get_status(st, &rst) == 0 && rst.loaded == 0U, "lazy store initially unloaded");
    CHECK(dijun_ir_remote_lookup_waveform(st, &k1, &wf) == 0 && wf.pulse_count == 67, "lookup k1 miss->load");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_remote_lookup_waveform(st, &k1, &wf) == 0, "lookup k1 cache hit");
    dijun_ir_waveform_free(&wf);
    struct dijun_ir_remote_key k2 = { 101U, DIJUN_IR_DEV_TV, 1U, 2U };
    struct dijun_ir_remote_key k3 = { 101U, DIJUN_IR_DEV_TV, 1U, 3U };
    CHECK(dijun_ir_remote_lookup_waveform(st, &k2, &wf) == 0 && wf.carrier_hz == 40000, "lookup k2");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_remote_lookup_waveform(st, &k3, &wf) == 0 && wf.pulse_count == 4, "lookup k3 evicts LRU");
    dijun_ir_waveform_free(&wf);
    CHECK(dijun_ir_remote_get_status(st, &rst) == 0 && rst.cache_entries == 2U &&
              rst.cache_hits == 1U && rst.cache_misses == 3U && rst.seeded_private == 1U,
          "LRU cap=2 hits/misses verified");

    /* Idle auto-unload */
    usleep(65000);
    CHECK(dijun_ir_remote_idle_tick(st, 0ULL) == 1, "idle_tick unloads store");
    CHECK(dijun_ir_remote_get_status(st, &rst) == 0 && rst.loaded == 0U &&
              rst.cache_entries == 0U && rst.unload_count == 1U,
          "store completely unloaded after idle timeout");

    /* TSan concurrent lookup + status + idle_tick */
    pthread_t rt[4];
    struct store_race_arg rarg = { .store = st, .fail_cnt = 0 };
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&rt[i], NULL, store_race_worker, &rarg) == 0, "spawn store race worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(rt[i], NULL);
    }
    CHECK(rarg.fail_cnt == 0, "concurrent store lookup/idle_tick zero errors");
    dijun_ir_remote_store_destroy(st);

    /* 6. JSON index manifest load + end-to-end send_key via live ir.v1 */
    static const char *kJson =
        "{\"seeded_only\": true, \"records\": ["
        "{\"brand_id\":202,\"device_type\":1,\"remote_id\":7,\"key_code\":11,"
        "\"protocol\":\"nec\",\"address\":4,\"command\":8,\"emitter\":1,\"duty_pct\":40}"
        "]}\n";
    CHECK(write_all_file(json_p, (const uint8_t *)kJson, strlen(kJson)) == 0, "write index.json");
    struct dijun_ir_remote_store *jst = dijun_ir_remote_store_create(NULL, NULL, 8U, 5000U);
    CHECK(dijun_ir_remote_load_json_index(jst, json_p, NULL) == 0, "load JSON index");

    char top_lock[384], sock_p[384];
    snprintf(g_mock_top_dev, sizeof(g_mock_top_dev), "%s/mock_ir_e2e", td);
    snprintf(top_lock, sizeof(top_lock), "%s/e2e.lock", td);
    snprintf(sock_p, sizeof(sock_p), "%s/e2e.ir.v1", td);
    dijun_ir_set_sys_ops_for_test(&kMockOps);
    dijun_ir_set_paths_for_test(g_mock_top_dev, top_lock);
    dijun_ir_set_rear_paths_for_test(NULL, NULL);

    struct srv_ctx sctx;
    sctx.listen_fd = dijun_ir_v1_listen_open(sock_p);
    sctx.stop_flag = 0;
    CHECK(sctx.listen_fd >= 0, "e2e v1 listen");
    pthread_t stid;
    CHECK(pthread_create(&stid, NULL, v1_server_thread, &sctx) == 0, "e2e v1 server");

    struct dijun_ir_remote_key jk = { 202U, 1U, 7U, 11U };
    uint32_t spi_bytes = 0U;
    CHECK(dijun_ir_remote_send_key(jst, &jk, sock_p, DIJUN_IR_CHAN_ANCO_CONT,
                                   DIJUN_IR_EMITTER_AUTO, 1000U, 0, &spi_bytes) == 0 &&
              spi_bytes > 0U && (spi_bytes % 1024U) == 0U,
          "end-to-end send_key via ir.v1");
    CHECK(dijun_ir_remote_send_key(jst, &jk, sock_p, DIJUN_IR_CHAN_CLI,
                                   DIJUN_IR_EMITTER_REAR, 1000U, 0, &spi_bytes) == -ENODEV,
          "end-to-end send_key REAR fails closed -ENODEV");

    __atomic_store_n(&sctx.stop_flag, 1, __ATOMIC_RELEASE);
    (void)shutdown(sctx.listen_fd, SHUT_RDWR);
    pthread_join(stid, NULL);
    close(sctx.listen_fd);
    unlink(sock_p);
    dijun_ir_remote_store_destroy(jst);
    dijun_ir_set_paths_for_test(NULL, NULL);
    dijun_ir_set_sys_ops_for_test(NULL);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    int fd_start = count_open_fds();
    test_dual_ir_suite(td);
    test_ir_remote_suite(td);
    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_start;
    CHECK(fd_delta == 0, "fd_delta == 0");
    printf("SUMMARY_IR_P4A pass=%d fail=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
