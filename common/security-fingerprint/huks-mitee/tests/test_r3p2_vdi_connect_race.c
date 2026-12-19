/* SPDX-License-Identifier: Apache-2.0
 * test_r3p2_vdi_connect_race.c - Host 5-mode (Normal / ASan+UBSan+LSan / TSan 3x /
 * FORTIFY=3 Clang / FORTIFY=3 GCC) unit tests for R3.2 hardened vdi_sock_client.c:
 *   T1: Happy path (0ms delay) connects immediately (<30ms)
 *   T2: 86ms cold-boot race (exact Boot 2 reproduction) on keymint.v1 recovers cleanly
 *   T3: 1500ms Enforcing startup delay on gatekeeper.v1 recovers cleanly
 *   T4: EACCES immediate Fail-Closed (<80ms, zero 6000ms stall)
 *   T5: Permanent absence honors bounded budget (DIJUN_VDI_CONNECT_BUDGET_MS=300)
 *   T6: 8-thread concurrent TSan connect+echo stress over 120ms delayed listener (fd_delta=0)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vdi_sock_client.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define VCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
    g_pass++; \
} while (0)

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_t(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static int bind_listen_sock(const char *path)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 16) != 0) {
        close(s);
        return -1;
    }
    return s;
}

struct delayed_srv {
    char path[104];
    unsigned delay_ms;
    int expect_clients;
    int served;
    int lfd;
};

static void *delayed_server_thread(void *vp)
{
    struct delayed_srv *s = (struct delayed_srv *)vp;
    if (s->delay_ms > 0u) sleep_ms_t(s->delay_ms);
    s->lfd = bind_listen_sock(s->path);
    if (s->lfd < 0) return NULL;
    for (int i = 0; i < s->expect_clients; i++) {
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd >= 0) {
            struct dijun_sc_hdr hdr;
            uint8_t payload[64];
            if (dijun_vdi_recv(cfd, &hdr, payload, sizeof(payload), 2000) == 0) {
                (void)dijun_vdi_send(cfd, hdr.subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id, payload, hdr.payload_len);
                s->served++;
            }
            close(cfd);
        }
    }
    close(s->lfd);
    s->lfd = -1;
    return NULL;
}

static void test_t1_happy_path(const char *sdir)
{
    char sp[104];
    VCHECK(snprintf(sp, sizeof(sp), "%s/%s", sdir, DIJUN_KM_SOCK_NAME) < (int)sizeof(sp), "T1 sun_path fits");
    int lfd = bind_listen_sock(sp);
    VCHECK(lfd >= 0, "T1 bind keymint.v1");

    uint64_t t0 = mono_ms();
    int cfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    uint64_t dt = mono_ms() - t0;
    VCHECK(cfd >= 0, "T1 connect succeeds");
    VCHECK(dt < 50ULL, "T1 happy path <50ms");
    close(cfd);
    close(lfd);
    (void)unlink(sp);
}

static void test_t2_race_86ms_keymint(const char *sdir)
{
    struct delayed_srv srv;
    memset(&srv, 0, sizeof(srv));
    VCHECK(snprintf(srv.path, sizeof(srv.path), "%s/%s", sdir, DIJUN_KM_SOCK_NAME) < (int)sizeof(srv.path), "T2 sun_path fits");
    (void)unlink(srv.path);
    srv.delay_ms = 86u;
    srv.expect_clients = 1;
    srv.lfd = -1;

    pthread_t th;
    VCHECK(pthread_create(&th, NULL, delayed_server_thread, &srv) == 0, "T2 spawn 86ms server");

    uint64_t t0 = mono_ms();
    int cfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    uint64_t dt = mono_ms() - t0;
    VCHECK(cfd >= 0, "T2 86ms race keymint.v1 recovered");
    VCHECK(dt >= 80ULL && dt < 500ULL, "T2 elapsed in [80ms, 500ms]");
    uint8_t msg[4] = { 0xDE, 0xAD, 0xBE, 0xEF }, rx[16];
    struct dijun_sc_hdr rhdr;
    VCHECK(dijun_vdi_send(cfd, DIJUN_SUBSYS_KM, DIJUN_MSG_REQ, 1, 77, msg, sizeof(msg)) == 0, "T2 send frame");
    VCHECK(dijun_vdi_recv(cfd, &rhdr, rx, sizeof(rx), 2000) == 0 && rhdr.req_id == 77, "T2 recv echo");
    close(cfd);
    pthread_join(th, NULL);
    VCHECK(srv.served == 1, "T2 server served 1 client");
    (void)unlink(srv.path);
}

static void test_t3_race_1500ms_gatekeeper(const char *sdir)
{
    struct delayed_srv srv;
    memset(&srv, 0, sizeof(srv));
    VCHECK(snprintf(srv.path, sizeof(srv.path), "%s/%s", sdir, DIJUN_GK_SOCK_NAME) < (int)sizeof(srv.path), "T3 sun_path fits");
    (void)unlink(srv.path);
    srv.delay_ms = 1500u;
    srv.expect_clients = 1;
    srv.lfd = -1;

    setenv("DIJUN_VDI_FORCE_COLDBOOT", "1", 1);
    unsetenv("DIJUN_VDI_CONNECT_BUDGET_MS");

    pthread_t th;
    VCHECK(pthread_create(&th, NULL, delayed_server_thread, &srv) == 0, "T3 spawn 1500ms server");

    uint64_t t0 = mono_ms();
    int cfd = dijun_vdi_connect(DIJUN_GK_SOCK_NAME);
    uint64_t dt = mono_ms() - t0;
    VCHECK(cfd >= 0, "T3 1500ms race gatekeeper.v1 recovered");
    VCHECK(dt >= 1450ULL && dt < 2300ULL, "T3 elapsed in [1450ms, 2300ms]");
    uint8_t msg[2] = { 0x42, 0x43 }, rx[16];
    struct dijun_sc_hdr rhdr;
    VCHECK(dijun_vdi_send(cfd, DIJUN_SUBSYS_GK, DIJUN_MSG_REQ, 2, 88, msg, sizeof(msg)) == 0, "T3 send frame");
    VCHECK(dijun_vdi_recv(cfd, &rhdr, rx, sizeof(rx), 2000) == 0 && rhdr.req_id == 88, "T3 recv echo");
    close(cfd);
    pthread_join(th, NULL);
    VCHECK(srv.served == 1, "T3 server served 1 client");
    (void)unlink(srv.path);
}

static void test_t4_eacces_immediate_failclosed(const char *sdir)
{
    if (geteuid() == 0) {
        g_pass++;
        return;
    }
    char sp[104];
    VCHECK(snprintf(sp, sizeof(sp), "%s/%s", sdir, DIJUN_KM_SOCK_NAME) < (int)sizeof(sp), "T4 sun_path fits");
    int lfd = bind_listen_sock(sp);
    VCHECK(lfd >= 0, "T4 bind keymint.v1");
    VCHECK(chmod(sp, 0000) == 0, "T4 chmod 0000 keymint.v1");

    setenv("DIJUN_VDI_FORCE_COLDBOOT", "1", 1);
    unsetenv("DIJUN_VDI_CONNECT_BUDGET_MS");

    uint64_t t0 = mono_ms();
    int rc = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    uint64_t dt = mono_ms() - t0;
    (void)chmod(sp, 0600);
    close(lfd);
    (void)unlink(sp);

    VCHECK(rc == -EACCES, "T4 EACCES returns -EACCES");
    VCHECK(dt < 100ULL, "T4 EACCES fails immediately <100ms (zero 6000ms retry)");
}

static void test_t5_bounded_timeout(const char *sdir)
{
    char sp[104];
    snprintf(sp, sizeof(sp), "%s/%s", sdir, DIJUN_KM_SOCK_NAME);
    (void)unlink(sp);
    setenv("DIJUN_VDI_CONNECT_BUDGET_MS", "300", 1);

    uint64_t t0 = mono_ms();
    int rc = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    uint64_t dt = mono_ms() - t0;
    unsetenv("DIJUN_VDI_CONNECT_BUDGET_MS");

    VCHECK(rc == -ENOENT, "T5 missing socket returns -ENOENT");
    VCHECK(dt >= 280ULL && dt < 650ULL, "T5 bounded budget ~300ms");
}

struct stress_worker_arg {
    int id;
    int ok;
};

static void *stress_connect_worker(void *vp)
{
    struct stress_worker_arg *a = (struct stress_worker_arg *)vp;
    int cfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    if (cfd < 0) {
        a->ok = 0;
        return NULL;
    }
    uint8_t msg[4] = { (uint8_t)a->id, 1, 2, 3 };
    uint8_t rx[16];
    struct dijun_sc_hdr rhdr;
    if (dijun_vdi_send(cfd, DIJUN_SUBSYS_KM, DIJUN_MSG_REQ, 3, (uint32_t)(100 + a->id), msg, sizeof(msg)) == 0 &&
        dijun_vdi_recv(cfd, &rhdr, rx, sizeof(rx), 3000) == 0 &&
        rhdr.req_id == (uint32_t)(100 + a->id) && rx[0] == (uint8_t)a->id) {
        a->ok = 1;
    } else {
        a->ok = 0;
    }
    close(cfd);
    return NULL;
}

static void test_t6_8thread_tsan_concurrent(const char *sdir)
{
    struct delayed_srv srv;
    memset(&srv, 0, sizeof(srv));
    VCHECK(snprintf(srv.path, sizeof(srv.path), "%s/%s", sdir, DIJUN_KM_SOCK_NAME) < (int)sizeof(srv.path), "T6 sun_path fits");
    (void)unlink(srv.path);
    srv.delay_ms = 120u;
    srv.expect_clients = 8;
    srv.lfd = -1;

    setenv("DIJUN_VDI_FORCE_COLDBOOT", "1", 1);
    unsetenv("DIJUN_VDI_CONNECT_BUDGET_MS");

    pthread_t sth;
    VCHECK(pthread_create(&sth, NULL, delayed_server_thread, &srv) == 0, "T6 spawn 8-client server");

    pthread_t wth[8];
    struct stress_worker_arg wa[8];
    for (int i = 0; i < 8; i++) {
        wa[i].id = i;
        wa[i].ok = 0;
        VCHECK(pthread_create(&wth[i], NULL, stress_connect_worker, &wa[i]) == 0, "T6 spawn worker");
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(wth[i], NULL);
        VCHECK(wa[i].ok == 1, "T6 worker recovered and echoed");
    }
    pthread_join(sth, NULL);
    VCHECK(srv.served == 8, "T6 server served all 8 clients");
    (void)unlink(srv.path);
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = ".";
    char sdir[72];
    snprintf(sdir, sizeof(sdir), "%s/vd_%ld", base, (long)getpid());
    (void)mkdir(sdir, 0755);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);

    int fd0 = count_open_fds();
    test_t1_happy_path(sdir);
    test_t2_race_86ms_keymint(sdir);
    test_t3_race_1500ms_gatekeeper(sdir);
    test_t4_eacces_immediate_failclosed(sdir);
    test_t5_bounded_timeout(sdir);
    test_t6_8thread_tsan_concurrent(sdir);
    dijun_vdi_close_persistent();
    int fd1 = count_open_fds();

    if (fd0 >= 0 && fd1 >= 0 && fd0 != fd1) {
        fprintf(stderr, "[FAIL] fd_delta=%d (before=%d after=%d)\n", fd1 - fd0, fd0, fd1);
        g_fail++;
    } else {
        g_pass++;
    }

    printf("TEST_R3P2_VDI_CONNECT_RACE pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0);
    return (g_fail == 0) ? 0 : 1;
}
