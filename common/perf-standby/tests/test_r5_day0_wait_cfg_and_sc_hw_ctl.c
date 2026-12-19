/* SPDX-License-Identifier: Apache-2.0
 * test_r5_day0_wait_cfg_and_sc_hw_ctl.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R5 Day-0 Ring-C wait budget, init.dijun.sidecar.cfg contract,
 * and sc_hw_ctl sidecar_setprop() bounded socket timeout hardening.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SIDECAR_WAIT_UNIT_TEST 1

#include "../src/dijun_sidecar_wait.c"

#include <dirent.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern int test_r5_sc_hw_ctl_setprop_suite(const char *td);

static int g_pass = 0;
static int g_fail = 0;

#define WCHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_w(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static int bind_listen_seq_w(const char *path)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 8) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static void test_t1_timeout_parser_and_30000ms(const char *td)
{
    unsigned v = 0u;
    WCHECK(parse_timeout_ms_arg("30000", &v) && v == 30000u, "T1 parse 30000 exact");
    WCHECK(parse_timeout_ms_arg("60000", &v) && v == 60000u, "T1 parse 60000 exact");
    WCHECK(parse_timeout_ms_arg("0", &v) && v == 0u, "T1 parse 0 exact");
    WCHECK(parse_timeout_ms_arg("999999", &v) && v == DIJUN_WAIT_TIMEOUT_MAX_MS,
           "T1 oversized timeout clamped cleanly to 120000");
    WCHECK(!parse_timeout_ms_arg("", &v), "T1 empty rejected");
    WCHECK(!parse_timeout_ms_arg("-5", &v), "T1 negative rejected");
    WCHECK(!parse_timeout_ms_arg("30000ms", &v), "T1 trailing garbage rejected");
    WCHECK(!parse_timeout_ms_arg("9999999999999999999999999999", &v), "T1 ERANGE overflow rejected");
    WCHECK(DIJUN_TEE_WAIT_DEFAULT_TIMEOUT_MS == 30000u, "T1 --tee-only default timeout is 30000ms");

    /* Live --tee-only --timeout-ms 30000 with ready sockets completes <200ms */
    char root[128], sdir[192], devdir[192], km[104], gk[104], rp[192];
    snprintf(root, sizeof(root), "%s/t1", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_w(sdir);
    mkdir_p_w(devdir);
    WCHECK(snprintf(km, sizeof(km), "%s/keymint.v1", sdir) < (int)sizeof(km), "T1 km path fits");
    WCHECK(snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir) < (int)sizeof(gk), "T1 gk path fits");
    int fkm = bind_listen_seq_w(km);
    int fgk = bind_listen_seq_w(gk);
    WCHECK(fkm >= 0 && fgk >= 0, "T1 bind km+gk");

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--ready-file", (char *)"/dev/.dijun_tee.ready",
        (char *)"--timeout-ms", (char *)"30000",
        (char *)"--dry-run",
        NULL
    };
    uint64_t t0 = monotonic_ms();
    int rc = dijun_sidecar_wait_main(9, argv);
    uint64_t dt = monotonic_ms() - t0;
    close(fkm);
    close(fgk);
    WCHECK(rc == 0 && dt < 300ULL, "T1 --tee-only --timeout-ms 30000 exits immediately when ready");

    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    int rfd = open(rp, O_RDONLY | O_CLOEXEC);
    char rbuf[256] = {0};
    ssize_t rn = (rfd >= 0) ? read(rfd, rbuf, sizeof(rbuf) - 1u) : -1;
    if (rfd >= 0) close(rfd);
    WCHECK(rn > 0 && strstr(rbuf, "tee_socks=2/2") != NULL && strstr(rbuf, "timed_out=0") != NULL,
           "T1 ready file confirms tee_socks=2/2 timed_out=0");
}

static void test_t2_init_cfg_contract(const char *bsp_root)
{
    if (!bsp_root || !bsp_root[0]) return;
    char cfg_p[512];
    snprintf(cfg_p, sizeof(cfg_p), "%s/bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg", bsp_root);
    FILE *fp = fopen(cfg_p, "rb");
    WCHECK(fp != NULL, "T2 open init.dijun.sidecar.cfg");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    WCHECK(buf != NULL && fread(buf, 1u, (size_t)sz, fp) == (size_t)sz, "T2 read init.dijun.sidecar.cfg");
    fclose(fp);
    if (!buf) return;

    unsigned tee_wait5_cnt = 0u;
    const char *scan = buf;
    while ((scan = strstr(scan, "\"wait /dev/.dijun_tee.ready 5\"")) != NULL) {
        tee_wait5_cnt++;
        scan += 30;
    }
    WCHECK(tee_wait5_cnt >= 7u,
           "T2 init.dijun.sidecar.cfg chains >=7x5s (=35s) waits for /dev/.dijun_tee.ready");
    WCHECK(strstr(buf, "\"wait /dev/.dijun_tee.ready 15\"") == NULL &&
           strstr(buf, "\"wait /dev/.dijun_tee.ready 35\"") == NULL,
           "T2 stale single >5s wait (clamped by OHOS init WaitForFile) removed");
    WCHECK(strstr(buf, "\"restorecon /data/vendor/dijun\"") != NULL &&
           strstr(buf, "\"restorecon /data/local/tmp\"") != NULL,
           "T2 init.dijun.sidecar.cfg restores /data/vendor/dijun and /data/local/tmp in fs");
    const char *svc = strstr(buf, "\"name\": \"dijun_tee_ready_wait\"");
    WCHECK(svc != NULL, "T2 dijun_tee_ready_wait service found");
    if (svc) {
        const char *end = strstr(svc, "\"uid\"");
        size_t slen = end ? (size_t)(end - svc) : strlen(svc);
        char *sub = (char *)calloc(1u, slen + 1u);
        if (sub) {
            memcpy(sub, svc, slen);
            WCHECK(strstr(sub, "\"--timeout-ms\"") != NULL && strstr(sub, "\"30000\"") != NULL,
                   "T2 dijun_tee_ready_wait passes --timeout-ms 30000");
            free(sub);
        }
    }
    free(buf);
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[80];
    snprintf(td, sizeof(td), "%s/r5wt_%ld", base, (long)getpid());
    mkdir_p_w(td);

    int fd0 = count_open_fds();
    test_t1_timeout_parser_and_30000ms(td);
    test_t2_init_cfg_contract(bsp_root);
    int sc_fails = test_r5_sc_hw_ctl_setprop_suite(td);
    WCHECK(sc_fails == 0, "T3 sc_hw_ctl sidecar_setprop bounded timeout & wire test");

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    WCHECK(fd_delta == 0, "strict fd_delta == 0");

    printf("TEST_R5_DAY0_WAIT_CFG_SC_HW_CTL pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
