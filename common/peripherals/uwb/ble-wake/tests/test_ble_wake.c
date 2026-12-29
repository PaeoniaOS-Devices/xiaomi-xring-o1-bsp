/* SPDX-License-Identifier: Apache-2.0
 * test_ble_wake.c - 3-Mode Host Test Suite (Normal / ASan+UBSan+LSan / TSan)
 * verifying BLE car-key whitelist parsing, injection rejection, ICCOA 2.0/CCC 3.0
 * matching, anti-storm cooldown/backoff/global limiting, monotonic lease file,
 * UDS pfusiond/anco_freezer wakeup IPC, daemon lifecycle, and fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ble_wake.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_checks = 0;
static atomic_int g_fails  = 0;

static void check(bool cond, const char *what)
{
    atomic_fetch_add(&g_checks, 1);
    if (!cond) {
        atomic_fetch_add(&g_fails, 1);
        fprintf(stderr, "FAIL: %s\n", what);
    }
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

struct cb_ctx {
    atomic_int count;
    char last_reason[64];
};

static int test_wake_cb(const ble_wake_action_t *act, void *ud)
{
    struct cb_ctx *c = (struct cb_ctx *)ud;
    atomic_fetch_add(&c->count, 1);
    snprintf(c->last_reason, sizeof(c->last_reason), "%s", act->reason);
    return 0;
}

struct uds_srv_ctx {
    char sock_path[128];
    atomic_int ready;
    atomic_int got_msgs;
    char last_msg[128];
};

static void *mock_uds_server(void *arg)
{
    struct uds_srv_ctx *s = (struct uds_srv_ctx *)arg;
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return NULL;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", s->sock_path);
    unlink(s->sock_path);
    if (bind(lfd, (const struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return NULL;
    }
    atomic_store(&s->ready, 1);
    int cfd = accept(lfd, NULL, NULL);
    if (cfd >= 0) {
        ssize_t n = recv(cfd, s->last_msg, sizeof(s->last_msg) - 1u, 0);
        if (n > 0) {
            s->last_msg[n] = '\0';
            atomic_fetch_add(&s->got_msgs, 1);
        }
        close(cfd);
    }
    close(lfd);
    unlink(s->sock_path);
    return NULL;
}

struct stress_arg {
    ble_wake_ctx_t *ctx;
    int tid;
    atomic_int wakes;
};

static void *stress_worker(void *arg)
{
    struct stress_arg *a = (struct stress_arg *)arg;
    ble_wake_adv_event_t ev;
    memset(&ev, 0, sizeof(ev));
    check(ble_wake_parse_uuid("0xFCD0", &ev.service_uuid) == 0, "stress parse uuid");
    ev.has_uuid = true;
    snprintf(ev.pkg_name, sizeof(ev.pkg_name), "com.xiaomi.digitalkey");
    ev.has_pkg = true;
    ev.rssi_dbm = -50;
    for (int i = 0; i < 40; ++i) {
        ev.timestamp_ms = 100000ULL + (uint64_t)(i * 150 + a->tid * 3);
        ble_wake_action_t act;
        if (ble_wake_process_event(a->ctx, &ev, &act) == BLE_WAKE_DECISION_WAKE) {
            atomic_fetch_add(&a->wakes, 1);
        }
    }
    return NULL;
}

struct daemon_thr_arg {
    ble_wake_ctx_t *ctx;
    char sock_path[128];
    const char *cfg_path;
    atomic_int stop;
};

static void *daemon_runner(void *arg)
{
    struct daemon_thr_arg *d = (struct daemon_thr_arg *)arg;
    (void)ble_wake_run_daemon(d->ctx, d->sock_path, d->cfg_path, &d->stop);
    return NULL;
}

static int uds_roundtrip_raw(const char *sock, const char *req, size_t req_len,
                             char *resp, size_t rcap, int timeout_ms)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock);
    if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (req_len > 0u) {
        (void)send(fd, req, req_len, MSG_NOSIGNAL);
    }
    ssize_t n = recv(fd, resp, rcap - 1u, 0);
    close(fd);
    if (n <= 0) return -1;
    resp[n] = '\0';
    return 0;
}

static int uds_roundtrip(const char *sock, const char *req, char *resp, size_t rcap)
{
    return uds_roundtrip_raw(sock, req, strlen(req), resp, rcap, 1500);
}

struct lease_race_arg {
    const char *lease_file;
    const char *boot_id;
    int tid;
    atomic_int *regressions;
    uint64_t max_written;
};

static uint64_t read_lease_num_test(const char *path, const char *expect_bid)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0u;
    char buf[192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0u;
    buf[n] = '\0';
    if (expect_bid && strstr(buf, expect_bid) == NULL) return 0u;
    return (uint64_t)strtoull(buf, NULL, 10);
}

static void *lease_race_worker(void *arg)
{
    struct lease_race_arg *a = (struct lease_race_arg *)arg;
    uint64_t prev_eff = 0u;
    for (int i = 0; i < 60; ++i) {
        uint64_t target = (i % 3 == 0)
            ? (500000ULL + (uint64_t)(a->tid * 100 + i))
            : (20000ULL + (uint64_t)(a->tid * 10 + i));
        uint64_t eff = 0u;
        uint64_t seq = (uint64_t)(a->tid * 1000 + i + 1);
        if (ble_wake_extend_lease_file_ex(a->lease_file, a->boot_id, target, seq, &eff) == 0) {
            if (eff > a->max_written) a->max_written = eff;
            if (eff < prev_eff) {
                atomic_fetch_add(a->regressions, 1);
            }
            prev_eff = eff;
            uint64_t rd = read_lease_num_test(a->lease_file, a->boot_id);
            if (rd < eff) {
                atomic_fetch_add(a->regressions, 1);
            }
        }
    }
    return NULL;
}

static void write_text_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    check(fd >= 0, "open temp test file");
    if (fd >= 0) {
        size_t len = strlen(content);
        ssize_t w = write(fd, content, len);
        check(w == (ssize_t)len, "write temp test file");
        close(fd);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <default_whitelist_json>\n", argv[0]);
        return 2;
    }
    int fd0 = count_open_fds();
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tmpdir[128];
    if (env_tmp && env_tmp[0] == '/') {
        snprintf(tmpdir, sizeof(tmpdir), "%s", env_tmp);
    } else {
        snprintf(tmpdir, sizeof(tmpdir), ".");
    }

    /* 1. UUID canonicalization */
    ble_wake_uuid_t u16, u128, uccc;
    check(ble_wake_parse_uuid("0xFCD0", &u16) == 0, "parse 0xFCD0");
    check(ble_wake_parse_uuid("0000fcd0-0000-1000-8000-00805f9b34fb", &u128) == 0, "parse 128-bit FCD0");
    check(ble_wake_uuid_equal(&u16, &u128), "16-bit FCD0 == canonical 128-bit FCD0");
    check(ble_wake_parse_uuid(BLE_WAKE_UUID_CCC3_ADV_STR, &uccc) == 0, "parse CCC3 adv UUID");
    check(!ble_wake_uuid_equal(&u16, &uccc), "FCD0 != CCC3 UUID");
    check(ble_wake_parse_uuid("0xZZZZ", &u16) < 0, "reject non-hex UUID");

    /* 2. Injection & malformed config rejection */
    ble_wake_rule_t rules[BLE_WAKE_MAX_RULES];
    uint32_t rcnt = 0u;
    char err[128];
    const char *bad_pkg_json = "{\"rules\":[{\"uuid\":\"0xFCD0\",\"pkg\":\"com.bad;recursive-remove /\"}]}";
    check(ble_wake_parse_config_buf(bad_pkg_json, strlen(bad_pkg_json), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
          "reject shell metachar in pkg");
    const char *bad_esc_json = "{\"rules\":[{\"uuid\":\"0xFCD0\",\"pkg\":\"com.bad\\n\"}]}";
    check(ble_wake_parse_config_buf(bad_esc_json, strlen(bad_esc_json), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
          "reject escaped newline in JSON");
    const char *bad_key_json = "{\"rules\":[{\"uuid\":\"0xFCD0\",\"evil\":1}]}";
    check(ble_wake_parse_config_buf(bad_key_json, strlen(bad_key_json), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
          "reject unknown JSON key");
    const char *bad_lease_json = "{\"rules\":[{\"uuid\":\"0xFCD0\",\"lease_ms\":999999}]}";
    check(ble_wake_parse_config_buf(bad_lease_json, strlen(bad_lease_json), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
          "reject huge lease_ms");
    const char *bad_dup_kv = "uuid=0xFCD0 uuid=0xFCD1 pkg=com.xiaomi.digitalkey\n";
    check(ble_wake_parse_config_buf(bad_dup_kv, strlen(bad_dup_kv), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
          "reject duplicate KV key");
    const char *good_kv = "# comment\nuuid=0xFCD1 pkg=com.xiaomi.digitalkey lease_ms=4000 cooldown_ms=1000 burst_allow=2 max_backoff_ms=8000 label=kv_iccoa\n";
    check(ble_wake_parse_config_buf(good_kv, strlen(good_kv), rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) == 0 && rcnt == 1u,
          "accept valid KV whitelist");

    /* 3. Symlink rejection */
    char sym_cfg[160];
    snprintf(sym_cfg, sizeof(sym_cfg), "%s/bw_sym_%d.json", tmpdir, (int)getpid());
    unlink(sym_cfg);
    check(symlink(argv[1], sym_cfg) == 0, "create test symlink");
    ble_wake_cfg_t cfg;
    ble_wake_cfg_defaults(&cfg);
    cfg.enable_lease_file = false;
    cfg.enable_wake_sock = false;
    ble_wake_ctx_t ctx;
    check(ble_wake_init(&ctx, &cfg) == 0, "init ctx");
    check(ble_wake_load_config_file(&ctx, sym_cfg, err, sizeof(err)) == -ELOOP, "reject symlink config O_NOFOLLOW");
    unlink(sym_cfg);

    /* 4. Load real default whitelist JSON + UDS + P1-06 boot_id lease file + callback */
    char lease_file[160], lease_lock[180], boot_id_file[160], wake_sock[128];
    const char *test_boot_id = "11112222-3333-4444-5555-666677778888";
    snprintf(lease_file, sizeof(lease_file), "%s/bw_lease_%d.state", tmpdir, (int)getpid());
    snprintf(lease_lock, sizeof(lease_lock), "%s.bw.lock", lease_file);
    snprintf(boot_id_file, sizeof(boot_id_file), "%s/bw_bootid_%d", tmpdir, (int)getpid());
    snprintf(wake_sock, sizeof(wake_sock), "%s/bw_wk_%d.sock", tmpdir, (int)getpid());
    unlink(lease_file);
    unlink(lease_lock);
    write_text_file(boot_id_file, "11112222-3333-4444-5555-666677778888\n");

    struct uds_srv_ctx srv;
    memset(&srv, 0, sizeof(srv));
    snprintf(srv.sock_path, sizeof(srv.sock_path), "%s", wake_sock);
    pthread_t srv_t;
    check(pthread_create(&srv_t, NULL, mock_uds_server, &srv) == 0, "spawn mock uds");
    while (!atomic_load(&srv.ready)) usleep(1000);

    struct cb_ctx cbc;
    memset(&cbc, 0, sizeof(cbc));
    ble_wake_cfg_defaults(&cfg);
    check(cfg.enable_lease_file == false, "prod default disables direct lease file write");
    cfg.enable_lease_file = true;
    snprintf(cfg.lease_file, sizeof(cfg.lease_file), "%s", lease_file);
    snprintf(cfg.boot_id_file, sizeof(cfg.boot_id_file), "%s", boot_id_file);
    snprintf(cfg.wake_sock, sizeof(cfg.wake_sock), "%s", wake_sock);
    cfg.wake_cb = test_wake_cb;
    cfg.wake_cb_ud = &cbc;
    ble_wake_destroy(&ctx);
    check(ble_wake_init(&ctx, &cfg) == 0, "reinit ctx with lease+uds+cb");
    check(ble_wake_load_config_file(&ctx, argv[1], err, sizeof(err)) == 0, "load default ble_wake_whitelist.json");

    /* ICCOA 2.0 match -> WAKE */
    ble_wake_adv_event_t ev;
    memset(&ev, 0, sizeof(ev));
    check(ble_wake_parse_uuid("0000fcd0-0000-1000-8000-00805f9b34fb", &ev.service_uuid) == 0, "build iccoa2 event");
    ev.has_uuid = true;
    snprintf(ev.pkg_name, sizeof(ev.pkg_name), "com.xiaomi.digitalkey");
    ev.has_pkg = true;
    ev.rssi_dbm = -60;
    ev.timestamp_ms = 10000ULL;
    ble_wake_action_t act;
    check(ble_wake_process_event(&ctx, &ev, &act) == BLE_WAKE_DECISION_WAKE, "first ICCOA2 adv wakes");
    pthread_join(srv_t, NULL);
    check(atomic_load(&srv.got_msgs) == 1 &&
          strcmp(srv.last_msg, "THAW reason=ble_carkey_iccoa2_adv lease_ms=5000\n") == 0,
          "mock anco_freezer UDS received KV THAW line");
    check(atomic_load(&cbc.count) == 1, "in-process wake callback invoked");

    /* Verify P1-06 boot_id= format and monotonic lease never shortens */
    {
        char lbuf[192];
        int lfd = open(lease_file, O_RDONLY | O_CLOEXEC);
        check(lfd >= 0, "open written lease file");
        ssize_t ln = (lfd >= 0) ? read(lfd, lbuf, sizeof(lbuf) - 1u) : -1;
        if (lfd >= 0) close(lfd);
        lbuf[(ln > 0) ? ln : 0] = '\0';
        check(strcmp(lbuf, "15000 boot_id=11112222-3333-4444-5555-666677778888\n") == 0,
              "P1-06 lease format exact match");
    }
    uint64_t eff = 0u;
    check(ble_wake_extend_lease_file_ex(lease_file, test_boot_id, 12000ULL, 99u, &eff) == 0 && eff == 15000ULL,
          "monotonic lease refuses shortening 15000 -> 12000");

    /* P1-06: bare numeric or mismatched boot_id treated as stale (0) */
    write_text_file(lease_file, "999999\n");
    check(ble_wake_extend_lease_file_ex(lease_file, test_boot_id, 16000ULL, 100u, &eff) == 0 && eff == 16000ULL,
          "P1-06 bare numeric lease ignored as stale");
    write_text_file(lease_file, "999999 boot_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
    check(ble_wake_extend_lease_file_ex(lease_file, test_boot_id, 17000ULL, 101u, &eff) == 0 && eff == 17000ULL,
          "P1-06 mismatched boot_id lease ignored as stale");
    check(ble_wake_extend_lease_file_ex(lease_file, "", 18000ULL, 102u, &eff) == BLE_WAKE_ERR_EINVAL,
          "P1-06 empty boot_id fail-closed");

    /* Preserve valid instance_gen= binding on same boot_id */
    write_text_file(lease_file, "16500 boot_id=11112222-3333-4444-5555-666677778888 instance_gen=7\n");
    check(ble_wake_extend_lease_file_ex(lease_file, test_boot_id, 18000ULL, 103u, &eff) == 0 && eff == 18000ULL,
          "P1-06 extend lease with instance_gen");
    {
        char lbuf[192];
        int lfd = open(lease_file, O_RDONLY | O_CLOEXEC);
        ssize_t ln = (lfd >= 0) ? read(lfd, lbuf, sizeof(lbuf) - 1u) : -1;
        if (lfd >= 0) close(lfd);
        lbuf[(ln > 0) ? ln : 0] = '\0';
        check(strcmp(lbuf, "18000 boot_id=11112222-3333-4444-5555-666677778888 instance_gen=7\n") == 0,
              "P1-06 instance_gen preserved");
    }

    /* FIFO non-blocking guard (O_NONBLOCK + S_ISREG) */
    char fifo_path[160];
    snprintf(fifo_path, sizeof(fifo_path), "%s/bw_fifo_%d", tmpdir, (int)getpid());
    unlink(fifo_path);
    check(mkfifo(fifo_path, 0600) == 0, "create test fifo");
    check(ble_wake_extend_lease_file_ex(fifo_path, test_boot_id, 19000ULL, 104u, &eff) == BLE_WAKE_ERR_EINVAL,
          "fifo lease path rejected without blocking");
    unlink(fifo_path);
    char fifo_lock[180];
    snprintf(fifo_lock, sizeof(fifo_lock), "%s.bw.lock", fifo_path);
    unlink(fifo_lock);

    /* Anti-storm cooldown -> backoff */
    ev.timestamp_ms = 10100ULL;
    check(ble_wake_process_event(&ctx, &ev, NULL) == BLE_WAKE_DECISION_COOLDOWN, "burst 1 suppressed by cooldown");
    ev.timestamp_ms = 10200ULL;
    check(ble_wake_process_event(&ctx, &ev, NULL) == BLE_WAKE_DECISION_COOLDOWN, "burst 2 suppressed by cooldown");
    ev.timestamp_ms = 10300ULL;
    check(ble_wake_process_event(&ctx, &ev, NULL) == BLE_WAKE_DECISION_BACKOFF, "burst 3 enters exponential backoff");
    ev.timestamp_ms = 11000ULL;
    check(ble_wake_process_event(&ctx, &ev, NULL) == BLE_WAKE_DECISION_BACKOFF, "still suppressed during backoff");

    /* CCC 3.0 128-bit adv UUID match on independent rule */
    memset(&ev, 0, sizeof(ev));
    check(ble_wake_parse_uuid(BLE_WAKE_UUID_CCC3_ADV_STR, &ev.service_uuid) == 0, "build ccc3 event");
    ev.has_uuid = true;
    snprintf(ev.pkg_name, sizeof(ev.pkg_name), "com.xiaomi.digitalkey");
    ev.has_pkg = true;
    ev.timestamp_ms = 10500ULL;
    check(ble_wake_process_event(&ctx, &ev, &act) == BLE_WAKE_DECISION_WAKE, "CCC3 adv wakes independently");

    /* CCC 3.0 GATT 0xFFF5 match */
    check(ble_wake_parse_uuid("0xFFF5", &ev.service_uuid) == 0, "build fff5 event");
    ev.timestamp_ms = 10600ULL;
    check(ble_wake_process_event(&ctx, &ev, &act) == BLE_WAKE_DECISION_WAKE, "CCC3 0xFFF5 wakes independently");

    /* Non-whitelisted UUID rejected */
    check(ble_wake_parse_uuid("0x180F", &ev.service_uuid) == 0, "build battery uuid event");
    ev.timestamp_ms = 10700ULL;
    check(ble_wake_process_event(&ctx, &ev, NULL) == BLE_WAKE_DECISION_NO_MATCH, "non-carkey UUID rejected");

    /* Global rate limit check */
    ble_wake_cfg_t gcfg;
    ble_wake_cfg_defaults(&gcfg);
    gcfg.enable_lease_file = false;
    gcfg.enable_wake_sock = false;
    gcfg.global_max_per_min = 2u;
    ble_wake_ctx_t gctx;
    check(ble_wake_init(&gctx, &gcfg) == 0, "init global-limit ctx");
    check(ble_wake_load_config_file(&gctx, argv[1], err, sizeof(err)) == 0, "load global-limit rules");
    ev.has_uuid = true;
    ev.has_pkg = true;
    snprintf(ev.pkg_name, sizeof(ev.pkg_name), "com.xiaomi.digitalkey");
    ev.timestamp_ms = 50000ULL;
    check(ble_wake_parse_uuid("0xFCD0", &ev.service_uuid) == 0, "g1 uuid");
    check(ble_wake_process_event(&gctx, &ev, NULL) == BLE_WAKE_DECISION_WAKE, "global 1/2 wake");
    check(ble_wake_parse_uuid("0xFCD1", &ev.service_uuid) == 0, "g2 uuid");
    check(ble_wake_process_event(&gctx, &ev, NULL) == BLE_WAKE_DECISION_WAKE, "global 2/2 wake");
    check(ble_wake_parse_uuid("0xFFF5", &ev.service_uuid) == 0, "g3 uuid");
    check(ble_wake_process_event(&gctx, &ev, NULL) == BLE_WAKE_DECISION_GLOBAL_LIMIT, "global 3/2 limited");

    /* TSan multi-threaded stress */
    struct stress_arg sa[4];
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        sa[i].ctx = &ctx;
        sa[i].tid = i;
        atomic_init(&sa[i].wakes, 0);
        check(pthread_create(&th[i], NULL, stress_worker, &sa[i]) == 0, "spawn stress thread");
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);

    /* Daemon UDS roundtrip + R1 red-team regression probes (8 classes) */
    {
        /* PROBE1_TIME_ROLLBACK: rolling timestamps backwards MUST NOT bypass limits */
        ble_wake_cfg_t rb_cfg;
        ble_wake_cfg_defaults(&rb_cfg);
        rb_cfg.global_max_per_min = 2u;
        ble_wake_ctx_t rb_ctx;
        check(ble_wake_init(&rb_ctx, &rb_cfg) == 0, "probe1 init");
        check(ble_wake_load_config_file(&rb_ctx, argv[1], err, sizeof(err)) == 0, "probe1 load");
        ble_wake_adv_event_t rev;
        memset(&rev, 0, sizeof(rev));
        check(ble_wake_parse_uuid("0xFCD0", &rev.service_uuid) == 0, "probe1 uuid");
        rev.has_uuid = true;
        snprintf(rev.pkg_name, sizeof(rev.pkg_name), "com.xiaomi.digitalkey");
        rev.has_pkg = true;
        rev.rssi_dbm = -50;
        int rb_wakes = 0;
        for (int i = 0; i < 30; ++i) {
            rev.timestamp_ms = 200000ULL - (uint64_t)(i * 3000);
            if (ble_wake_process_event(&rb_ctx, &rev, NULL) == BLE_WAKE_DECISION_WAKE) rb_wakes++;
        }
        check(rb_wakes <= 2, "PROBE1 time rollback cannot bypass rate limit");
        ble_wake_destroy(&rb_ctx);
    }

    {
        /* PROBE2_U64_OVERFLOW: UINT64_MAX - 100 MUST saturate cleanly */
        ble_wake_cfg_t ov_cfg;
        ble_wake_cfg_defaults(&ov_cfg);
        ov_cfg.global_max_per_min = 20u;
        ble_wake_ctx_t ov_ctx;
        check(ble_wake_init(&ov_ctx, &ov_cfg) == 0, "probe2 init");
        check(ble_wake_load_config_file(&ov_ctx, argv[1], err, sizeof(err)) == 0, "probe2 load");
        ble_wake_adv_event_t oev;
        memset(&oev, 0, sizeof(oev));
        check(ble_wake_parse_uuid("0xFCD0", &oev.service_uuid) == 0, "probe2 uuid");
        oev.has_uuid = true;
        snprintf(oev.pkg_name, sizeof(oev.pkg_name), "com.xiaomi.digitalkey");
        oev.has_pkg = true;
        oev.timestamp_ms = UINT64_MAX - 100ULL;
        ble_wake_action_t oact;
        check(ble_wake_process_event(&ov_ctx, &oev, &oact) == BLE_WAKE_DECISION_WAKE &&
              oact.lease_until_ms == UINT64_MAX,
              "PROBE2 lease_until_ms saturates at UINT64_MAX");
        oev.timestamp_ms = UINT64_MAX - 90ULL;
        check(ble_wake_process_event(&ov_ctx, &oev, NULL) == BLE_WAKE_DECISION_COOLDOWN, "probe2 burst1");
        check(ble_wake_process_event(&ov_ctx, &oev, NULL) == BLE_WAKE_DECISION_COOLDOWN, "probe2 burst2");
        check(ble_wake_process_event(&ov_ctx, &oev, NULL) == BLE_WAKE_DECISION_BACKOFF, "probe2 enter backoff");
        oev.timestamp_ms = UINT64_MAX - 89ULL;
        check(ble_wake_process_event(&ov_ctx, &oev, NULL) == BLE_WAKE_DECISION_BACKOFF,
              "PROBE2 backoff does not wrap past UINT64_MAX");
        ble_wake_destroy(&ov_ctx);
    }

    {
        /* PROBE6_LEASE_RACE: concurrent monotonic boot_id lease extensions have 0 regressions */
        char race_lease[160], race_lock[180];
        snprintf(race_lease, sizeof(race_lease), "%s/bw_race_%d.state", tmpdir, (int)getpid());
        snprintf(race_lock, sizeof(race_lock), "%s.bw.lock", race_lease);
        unlink(race_lease);
        unlink(race_lock);
        atomic_int regs = 0;
        struct lease_race_arg lra[4];
        pthread_t lth[4];
        for (int i = 0; i < 4; ++i) {
            lra[i].lease_file = race_lease;
            lra[i].boot_id = test_boot_id;
            lra[i].tid = i;
            lra[i].regressions = &regs;
            lra[i].max_written = 0u;
            check(pthread_create(&lth[i], NULL, lease_race_worker, &lra[i]) == 0, "spawn lease race thread");
        }
        uint64_t global_max = 0u;
        for (int i = 0; i < 4; ++i) {
            pthread_join(lth[i], NULL);
            if (lra[i].max_written > global_max) global_max = lra[i].max_written;
        }
        uint64_t final_val = read_lease_num_test(race_lease, test_boot_id);
        check(atomic_load(&regs) == 0 && final_val == global_max && global_max >= 500000ULL,
              "PROBE6 concurrent lease extension 0 regressions and max preserved");
        unlink(race_lease);
        unlink(race_lock);
    }

    {
        /* PROBE8: empty config reload rejected + P2 long description + isolated '-' rejected */
        char empty_kv[160];
        snprintf(empty_kv, sizeof(empty_kv), "%s/bw_empty_%d.kv", tmpdir, (int)getpid());
        write_text_file(empty_kv, "# only comment\n   \n");
        check(ble_wake_load_config_file(&gctx, empty_kv, err, sizeof(err)) < 0,
              "PROBE8 empty KV reload rejected");
        unlink(empty_kv);
        char empty_json[160];
        snprintf(empty_json, sizeof(empty_json), "%s/bw_empty_%d.json", tmpdir, (int)getpid());
        write_text_file(empty_json, "{\"rules\":[]}");
        check(ble_wake_load_config_file(&gctx, empty_json, err, sizeof(err)) < 0,
              "PROBE8 empty JSON rules reload rejected");
        unlink(empty_json);
        ble_wake_stats_t st_keep;
        ble_wake_get_stats(&gctx, &st_keep);
        check(st_keep.rule_count == 5u, "PROBE8 existing 5 rules preserved after empty reload");

        char long_desc_json[640];
        char desc220[221];
        memset(desc220, 'a', 220u);
        desc220[220] = '\0';
        snprintf(long_desc_json, sizeof(long_desc_json),
                 "{\"description\":\"%s\",\"rules\":[{\"uuid\":\"0xFCD0\",\"pkg\":\"com.xiaomi.digitalkey\"}]}",
                 desc220);
        check(ble_wake_parse_config_buf(long_desc_json, strlen(long_desc_json),
                                        rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) == 0 && rcnt == 1u,
              "P2-2 long description accepted");
        const char *bad_minus = "{\"version\":-,\"rules\":[{\"uuid\":\"0xFCD0\"}]}";
        check(ble_wake_parse_config_buf(bad_minus, strlen(bad_minus),
                                        rules, BLE_WAKE_MAX_RULES, &rcnt, err, sizeof(err)) < 0,
              "P2-2 isolated minus rejected");
    }

    /* Configure min_rssi_dbm=-70 on daemon context for PROBE7 */
    gctx.cfg.min_rssi_dbm = -70;

    /* P2-3: daemon refuses to unlink existing regular file */
    char non_sock[160];
    snprintf(non_sock, sizeof(non_sock), "%s/bw_nonsock_%d", tmpdir, (int)getpid());
    write_text_file(non_sock, "keep\n");
    atomic_int ns_stop = 1;
    check(ble_wake_run_daemon(&gctx, non_sock, argv[1], &ns_stop) == BLE_WAKE_ERR_EINVAL &&
          access(non_sock, F_OK) == 0,
          "P2-3 daemon refuses to unlink non-socket file");
    unlink(non_sock);

    struct daemon_thr_arg da;
    memset(&da, 0, sizeof(da));
    da.ctx = &gctx;
    snprintf(da.sock_path, sizeof(da.sock_path), "%s/bw_dm_%d.sock", tmpdir, (int)getpid());
    da.cfg_path = argv[1];
    atomic_init(&da.stop, 0);
    pthread_t dt;
    check(pthread_create(&dt, NULL, daemon_runner, &da) == 0, "spawn daemon thread");
    for (int i = 0; i < 50; ++i) {
        if (access(da.sock_path, F_OK) == 0) break;
        usleep(2000);
    }
    char resp[512];
    check(uds_roundtrip(da.sock_path, "STATUS\n", resp, sizeof(resp)) == 0 && strstr(resp, "\"rules\":5") != NULL,
          "daemon STATUS reports 5 rules");
    check(uds_roundtrip(da.sock_path, "RELOAD\n", resp, sizeof(resp)) == 0 && strncmp(resp, "OK RELOADED", 11) == 0,
          "daemon RELOAD succeeds");
    check(uds_roundtrip(da.sock_path, "ADV uuid=0xFCD0 pkg=com.bad;id\n", resp, sizeof(resp)) == 0 &&
          strncmp(resp, "ERR bad_pkg", 11) == 0,
          "daemon rejects injected ADV pkg");

    /* PROBE3_TRUNCATION_BYPASS */
    {
        char pad[400];
        memset(pad, ' ', 282u);
        snprintf(pad + 282, sizeof(pad) - 282u, "uuid=0xFCD0 pkg=com.xiaomi.digitalkey.evil.app rssi=-50\n");
        char req3[420];
        snprintf(req3, sizeof(req3), "ADV %s", pad);
        check(uds_roundtrip(da.sock_path, req3, resp, sizeof(resp)) == 0 &&
              strncmp(resp, "NO_MATCH", 8) == 0 && strstr(resp, "WAKE") == NULL,
              "PROBE3 padded truncation bypass blocked (NO_MATCH, zero WAKE)");
        char huge[420];
        memset(huge, 'A', 410u);
        huge[410] = '\n';
        huge[411] = '\0';
        check(uds_roundtrip(da.sock_path, huge, resp, sizeof(resp)) == 0 &&
              strncmp(resp, "ERR line_too_long", 17) == 0,
              "PROBE3 oversized line rejected");
    }

    /* PROBE4_ARBITRARY_RELOAD_AND_TS_POISON */
    check(uds_roundtrip(da.sock_path, "RELOAD /etc/passwd\n", resp, sizeof(resp)) == 0 &&
          strncmp(resp, "ERR reload_path_forbidden", 25) == 0,
          "PROBE4 arbitrary RELOAD path rejected");
    check(uds_roundtrip(da.sock_path,
                        "ADV uuid=0xFCD0 pkg=com.xiaomi.digitalkey ts=18446744073709400000\n",
                        resp, sizeof(resp)) == 0 &&
          strncmp(resp, "ERR ts_forbidden", 16) == 0,
          "PROBE4 external ts= poisoning rejected");

    /* PROBE7_GARBAGE_RSSI_BYPASS + unknown key + missing newline + embedded NUL */
    check(uds_roundtrip(da.sock_path,
                        "ADV uuid=0xFCD1 pkg=com.xiaomi.digitalkey rssi=garbage bogus=123\n",
                        resp, sizeof(resp)) == 0 &&
          strncmp(resp, "ERR bad_rssi", 12) == 0,
          "PROBE7 garbage rssi rejected");
    check(uds_roundtrip(da.sock_path,
                        "ADV uuid=0xFCD1 pkg=com.xiaomi.digitalkey rssi=-50 bogus=123\n",
                        resp, sizeof(resp)) == 0 &&
          strncmp(resp, "ERR unknown_key", 15) == 0,
          "PROBE7 unknown key rejected");
    {
        /* Half-close write end so daemon sees EOF without newline promptly */
        int mfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        check(mfd >= 0, "probe7 open missing-nl fd");
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", da.sock_path);
        bool ok_mn = false;
        if (mfd >= 0 && connect(mfd, (const struct sockaddr *)&sun, sizeof(sun)) == 0) {
            (void)send(mfd, "STATUS", 6u, MSG_NOSIGNAL);
            (void)shutdown(mfd, SHUT_WR);
            ssize_t mn = recv(mfd, resp, sizeof(resp) - 1u, 0);
            if (mn > 0) {
                resp[mn] = '\0';
                ok_mn = (strncmp(resp, "ERR missing_newline", 19) == 0);
            }
        }
        if (mfd >= 0) close(mfd);
        check(ok_mn, "PROBE7 missing newline rejected");
    }
    {
        const char nul_msg[] = "ADV uuid=0xFCD0\0pkg=com.xiaomi.digitalkey\n";
        check(uds_roundtrip_raw(da.sock_path, nul_msg, sizeof(nul_msg) - 1u, resp, sizeof(resp), 1000) == 0 &&
              strncmp(resp, "ERR embedded_nul", 16) == 0,
              "PROBE7 embedded NUL rejected");
    }

    /* PROBE5_SLOWLORIS_DOS: idle client must NOT block client2 or daemon shutdown */
    {
        int slow_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        check(slow_fd >= 0, "probe5 open slow fd");
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", da.sock_path);
        check(slow_fd >= 0 && connect(slow_fd, (const struct sockaddr *)&sun, sizeof(sun)) == 0,
              "probe5 slow client connected");
        usleep(30000);
        check(uds_roundtrip_raw(da.sock_path, "STATUS\n", 7u, resp, sizeof(resp), 1000) == 0 &&
              strstr(resp, "\"rules\":5") != NULL,
              "PROBE5 client2 STATUS succeeds despite idle client1");
        atomic_store(&da.stop, 1);
        pthread_join(dt, NULL);
        if (slow_fd >= 0) close(slow_fd);
    }

    unlink(lease_file);
    unlink(lease_lock);
    unlink(boot_id_file);
    ble_wake_destroy(&gctx);
    ble_wake_destroy(&ctx);

    int fd1 = count_open_fds();
    check(fd1 == fd0, "fd_delta == 0 across ble-wake suite");
    printf("SUMMARY suite=ble_wake checks=%d fails=%d fd_delta=%d status=%s\n",
           atomic_load(&g_checks), atomic_load(&g_fails), fd1 - fd0,
           atomic_load(&g_fails) == 0 ? "PASS" : "FAIL");
    return atomic_load(&g_fails) == 0 ? 0 : 1;
}
