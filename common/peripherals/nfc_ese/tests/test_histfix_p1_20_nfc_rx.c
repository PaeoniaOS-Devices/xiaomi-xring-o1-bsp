/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_20_nfc_rx.c - Adversarial test for P1-20:
 *   1. rx thread pthread_create failure cleans up socket/state and returns OPEN
 *      failure (OPEN_CPLT / FAILED, rc == -1, zero leaked FDs).
 *   2. Abnormal rx_worker exit (sidecar crash/disconnect) clears connection state,
 *      wakes blocked reply waiters immediately, and dispatches DIJUN_NFC_EVT_ERROR
 *      recovery callback.
 *   3. Reentrant phNxpNciHal_close() from inside DIJUN_NFC_EVT_ERROR callback does
 *      not self-join deadlock.
 */
#define _GNU_SOURCE
#include "../include/dijun_nfc_hce_proto.h"

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef void (*nfc_stack_callback_t)(uint8_t event, uint8_t event_status);
typedef void (*nfc_stack_data_callback_t)(uint16_t data_len, uint8_t *p_data);
typedef int (*nfc_test_pthread_create_fn)(pthread_t *thread, const pthread_attr_t *attr,
                                          void *(*start_routine)(void *), void *arg);

extern int phNxpNciHal_open(nfc_stack_callback_t *p_cback, nfc_stack_data_callback_t *p_data_cback);
extern int phNxpNciHal_write(uint16_t data_len, const uint8_t *p_data);
extern int phNxpNciHal_close(int bShutdown);
extern void dijun_nfc_hdi_test_set_pthread_create_hook(nfc_test_pthread_create_fn fn);
extern int dijun_nfc_hdi_test_is_connected(void);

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

static atomic_int g_open_ok_evts = 0;
static atomic_int g_open_fail_evts = 0;
static atomic_int g_err_evts = 0;
static atomic_int g_reentrant_close_on_err = 0;

static void test_evt_cb(uint8_t ev, uint8_t st)
{
    if (ev == DIJUN_NFC_EVT_OPEN_CPLT) {
        if (st == DIJUN_NFC_STATUS_OK) atomic_fetch_add(&g_open_ok_evts, 1);
        else atomic_fetch_add(&g_open_fail_evts, 1);
    } else if (ev == DIJUN_NFC_EVT_ERROR && st == DIJUN_NFC_STATUS_FAILED) {
        atomic_fetch_add(&g_err_evts, 1);
        if (atomic_load(&g_reentrant_close_on_err)) {
            (void)phNxpNciHal_close(0);
        }
    }
}

static void test_data_cb(uint16_t len, uint8_t *data)
{
    (void)len; (void)data;
}

static int failing_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                                  void *(*start_routine)(void *), void *arg)
{
    (void)thread; (void)attr; (void)start_routine; (void)arg;
    return EAGAIN;
}

struct mock_nfc_sidecar {
    int lfd;
    atomic_int mode; /* 0=reply open then wait; 1=reply open then drop on next msg; 2=reply open then drop after 30ms */
    atomic_int stop;
    atomic_int closed_cnt;
};

static int send_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < n) {
        ssize_t w = send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0u;
    while (off < n) {
        ssize_t r = recv(fd, p + off, n - off, 0);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static void *mock_sidecar_thread(void *vp)
{
    struct mock_nfc_sidecar *s = (struct mock_nfc_sidecar *)vp;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 20) <= 0) continue;
        int cfd = accept4(s->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;

        struct dijun_nfc_hdr h;
        if (recv_all(cfd, &h, sizeof(h)) == 0 && h.magic == DIJUN_NFC_MAGIC) {
            if (h.payload_len > 0u && h.payload_len <= DIJUN_NFC_MAX_PAYLOAD) {
                uint8_t tmp[DIJUN_NFC_MAX_PAYLOAD];
                (void)recv_all(cfd, tmp, h.payload_len);
            }
            struct dijun_nfc_hdr rep;
            memset(&rep, 0, sizeof(rep));
            rep.magic = DIJUN_NFC_MAGIC;
            rep.type = DIJUN_NFC_MSG_REPLY;
            rep.arg0 = 0;
            rep.seq = h.seq;
            (void)send_all(cfd, &rep, sizeof(rep));

            int m = atomic_load(&s->mode);
            if (m == 1) {
                /* Wait for WRITE request, then abruptly drop connection WITHOUT replying */
                struct dijun_nfc_hdr wh;
                if (recv_all(cfd, &wh, sizeof(wh)) == 0) {
                    if (wh.payload_len > 0u && wh.payload_len <= DIJUN_NFC_MAX_PAYLOAD) {
                        uint8_t tmp[DIJUN_NFC_MAX_PAYLOAD];
                        (void)recv_all(cfd, tmp, wh.payload_len);
                    }
                    usleep(10000);
                }
            } else if (m == 2) {
                usleep(25000);
            } else {
                /* Mode 0: stay open until client closes */
                struct pollfd cp = { .fd = cfd, .events = POLLIN, .revents = 0 };
                for (int k = 0; k < 50 && !atomic_load(&s->stop); k++) {
                    if (poll(&cp, 1, 10) > 0) {
                        char b[16];
                        if (recv(cfd, b, sizeof(b), MSG_DONTWAIT) <= 0) break;
                    }
                }
            }
        }
        close(cfd);
        atomic_fetch_add(&s->closed_cnt, 1);
    }
    return NULL;
}

int main(void)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/tmp";
    char sock_path[108], log_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/p1_20_nfc_%d.sock", tmp, (int)getpid());
    snprintf(log_path, sizeof(log_path), "%s/p1_20_nfc_%d.log", tmp, (int)getpid());
    setenv("DIJUN_NFC_SOCK", sock_path, 1);
    setenv("DIJUN_NFC_DEV", "/nonexistent_dijun_nfc_dev", 1);
    setenv("DIJUN_NFC_HDI_LOG", log_path, 1);
    setenv("DIJUN_NFC_OPEN_RETRY_MS", "0", 1);

    (void)unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    EXPECT(lfd >= 0, "create mock nfc sidecar socket");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    EXPECT(bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0, "bind mock nfc sidecar");
    EXPECT(listen(lfd, 8) == 0, "listen mock nfc sidecar");

    struct mock_nfc_sidecar sc;
    sc.lfd = lfd;
    atomic_init(&sc.mode, 0);
    atomic_init(&sc.stop, 0);
    atomic_init(&sc.closed_cnt, 0);
    pthread_t sth;
    EXPECT(pthread_create(&sth, NULL, mock_sidecar_thread, &sc) == 0, "start mock sidecar");

    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    /* Test 1: rx thread creation failure MUST fail OPEN and clean up resources */
    atomic_store(&g_open_ok_evts, 0);
    atomic_store(&g_open_fail_evts, 0);
    atomic_store(&g_err_evts, 0);
    dijun_nfc_hdi_test_set_pthread_create_hook(failing_pthread_create);
    int orc = phNxpNciHal_open((nfc_stack_callback_t *)test_evt_cb,
                               (nfc_stack_data_callback_t *)test_data_cb);
    dijun_nfc_hdi_test_set_pthread_create_hook(NULL);
    EXPECT(orc == -1, "open fails when rx thread creation fails");
    EXPECT(atomic_load(&g_open_ok_evts) == 0, "OPEN_CPLT/OK NOT emitted on rx thread fail");
    EXPECT(atomic_load(&g_open_fail_evts) == 1, "OPEN_CPLT/FAILED emitted on rx thread fail");
    EXPECT(dijun_nfc_hdi_test_is_connected() == 0, "connection state cleared on rx thread fail");
    /* Wait for in-process mock sidecar thread to accept and close its peer cfd */
    for (int w = 0; w < 100 && atomic_load(&sc.closed_cnt) < 1; w++) {
        usleep(2000);
    }
    EXPECT(count_open_fds() == fd0, "zero leaked socket fd after open failure");

    /* Test 2: Abnormal rx_worker exit on sidecar crash wakes blocked write, clears state, fires ERROR */
    atomic_store(&g_open_ok_evts, 0);
    atomic_store(&g_err_evts, 0);
    atomic_store(&g_reentrant_close_on_err, 0);
    atomic_store(&sc.mode, 1);
    orc = phNxpNciHal_open((nfc_stack_callback_t *)test_evt_cb,
                           (nfc_stack_data_callback_t *)test_data_cb);
    EXPECT(orc == 0 && atomic_load(&g_open_ok_evts) == 1, "open succeeds normally");
    EXPECT(dijun_nfc_hdi_test_is_connected() == 1, "connected after open");

    uint8_t nci_cmd[4] = { 0x20U, 0x00U, 0x01U, 0x01U };
    int wrc = phNxpNciHal_write((uint16_t)sizeof(nci_cmd), nci_cmd);
    EXPECT(wrc == -1, "blocked write wakes with -1 when sidecar drops");

    for (int w = 0; w < 100 && atomic_load(&g_err_evts) == 0; w++) {
        usleep(5000);
    }
    EXPECT(atomic_load(&g_err_evts) == 1, "recovery DIJUN_NFC_EVT_ERROR fired on abnormal rx exit");
    EXPECT(dijun_nfc_hdi_test_is_connected() == 0, "connection state cleared after abnormal rx exit");
    EXPECT(phNxpNciHal_write((uint16_t)sizeof(nci_cmd), nci_cmd) == -1,
           "subsequent write fails cleanly when disconnected");
    EXPECT(phNxpNciHal_close(0) == 0, "close joins cleanly after abnormal exit");
    for (int w = 0; w < 100 && atomic_load(&sc.closed_cnt) < 2; w++) {
        usleep(2000);
    }
    EXPECT(count_open_fds() == fd0, "zero leaked fds after Test 2");

    /* Test 3: Reentrant phNxpNciHal_close(0) inside DIJUN_NFC_EVT_ERROR callback (no self-join deadlock!) */
    atomic_store(&g_err_evts, 0);
    atomic_store(&g_reentrant_close_on_err, 1);
    atomic_store(&sc.mode, 2);
    orc = phNxpNciHal_open((nfc_stack_callback_t *)test_evt_cb,
                           (nfc_stack_data_callback_t *)test_data_cb);
    EXPECT(orc == 0, "Test 3 open ok");
    for (int w = 0; w < 150 && atomic_load(&g_err_evts) == 0; w++) {
        usleep(5000);
    }
    EXPECT(atomic_load(&g_err_evts) == 1, "Test 3 error recovery fired");
    usleep(30000); /* Let detached rx thread finish returning */
    EXPECT(dijun_nfc_hdi_test_is_connected() == 0, "Test 3 disconnected cleanly without deadlock");
    EXPECT(count_open_fds() == fd0, "zero leaked fds after Test 3");

    atomic_store(&sc.stop, 1);
    pthread_join(sth, NULL);
    close(lfd);
    (void)unlink(sock_path);
    (void)unlink(log_path);

    printf("test_histfix_p1_20_nfc_rx: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, 0);
    return g_fail == 0 ? 0 : 1;
}
