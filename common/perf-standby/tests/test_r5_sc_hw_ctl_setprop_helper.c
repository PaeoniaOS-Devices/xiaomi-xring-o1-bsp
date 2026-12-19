/* SPDX-License-Identifier: Apache-2.0
 * test_r5_sc_hw_ctl_setprop_helper.c - Dedicated TU testing sc_hw_ctl.c sidecar_setprop()
 * bounded SO_SNDTIMEO/SO_RCVTIMEO protection against stalled property_service.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SC_HW_CTL_UNIT_TEST 1

#include "../../security-codesign/huks-mitee/probe/sc_hw_ctl.c"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static uint64_t sc_mono_ms_t(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

struct prop_srv_arg {
    int lfd;
    bool reply_ok;
    bool got_valid_frame;
};

static void *prop_srv_thread(void *vp)
{
    struct prop_srv_arg *a = (struct prop_srv_arg *)vp;
    int cfd = accept(a->lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    if (a->reply_ok) {
        uint32_t cmd = 0, nl = 0, vl = 0;
        char nbuf[64] = {0}, vbuf[64] = {0};
        if (recv(cfd, &cmd, 4u, MSG_WAITALL) == 4 &&
            cmd == DIJUN_PROP_MSG_SETPROP2 &&
            recv(cfd, &nl, 4u, MSG_WAITALL) == 4 && nl > 0u && nl < sizeof(nbuf) &&
            recv(cfd, nbuf, nl, MSG_WAITALL) == (ssize_t)nl &&
            recv(cfd, &vl, 4u, MSG_WAITALL) == 4 && vl < sizeof(vbuf) &&
            (vl == 0u || recv(cfd, vbuf, vl, MSG_WAITALL) == (ssize_t)vl)) {
            if (strcmp(nbuf, "ro.product.device") == 0 && strcmp(vbuf, "dijun") == 0) {
                a->got_valid_frame = true;
            }
            int32_t st = 0;
            (void)send(cfd, &st, sizeof(st), MSG_NOSIGNAL);
        }
    } else {
        /* Silent stalled peer: keep fd open without replying until client times out */
        sleep_ms_eintr(450u);
    }
    close(cfd);
    return NULL;
}

static int bind_stream_sock(const char *path)
{
    struct sockaddr_un sa;
    if (!path || strlen(path) >= sizeof(sa.sun_path)) return -1;
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, strlen(path) + 1u);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int test_r5_sc_hw_ctl_setprop_suite(const char *td)
{
    (void)cmd_start_hals;
    (void)cmd_stop_hals;
    (void)cmd_status;
    (void)cmd_run_in_sidecar;
    int fails = 0;

    char spath[104];
    snprintf(spath, sizeof(spath), "%s/prop.sock", td);
    int lfd = bind_stream_sock(spath);
    if (lfd < 0) return 1;

    setenv("DIJUN_SC_HW_CTL_PROP_SOCK", spath, 1);
    setenv("DIJUN_SC_HW_CTL_PROP_TIMEO_MS", "150", 1);

    /* 1) Happy SETPROP2 path */
    struct prop_srv_arg ok_arg = { .lfd = lfd, .reply_ok = true, .got_valid_frame = false };
    pthread_t th1;
    if (pthread_create(&th1, NULL, prop_srv_thread, &ok_arg) != 0) {
        fails++;
    } else {
        int rc = sidecar_setprop("ro.product.device", "dijun");
        pthread_join(th1, NULL);
        if (rc != 0 || !ok_arg.got_valid_frame) {
            fprintf(stderr, "[FAIL] T3a sidecar_setprop happy path failed rc=%d valid=%d\n",
                    rc, ok_arg.got_valid_frame ? 1 : 0);
            fails++;
        }
    }

    /* 2) Silent stalled property_service MUST time out boundedly (~150ms) and NEVER hang */
    struct prop_srv_arg stall_arg = { .lfd = lfd, .reply_ok = false, .got_valid_frame = false };
    pthread_t th2;
    if (pthread_create(&th2, NULL, prop_srv_thread, &stall_arg) != 0) {
        fails++;
    } else {
        uint64_t t0 = sc_mono_ms_t();
        int rc = sidecar_setprop("ro.product.device", "dijun");
        uint64_t dt = sc_mono_ms_t() - t0;
        pthread_join(th2, NULL);
        if (rc != -ETIMEDOUT || dt < 120ULL || dt > 1000ULL) {
            fprintf(stderr, "[FAIL] T3b silent peer timeout failed rc=%d dt=%llu\n",
                    rc, (unsigned long long)dt);
            fails++;
        }
    }

    unsetenv("DIJUN_SC_HW_CTL_PROP_SOCK");
    unsetenv("DIJUN_SC_HW_CTL_PROP_TIMEO_MS");
    close(lfd);
    (void)unlink(spath);
    return fails;
}
