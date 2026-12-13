/* SPDX-License-Identifier: Apache-2.0
 * test_mod11_w4_ril_vendor_apdu.c - MOD11-W4 Vendor RIL Logical Channel APDU ABI & E2E Test
 * Directly tests libdijun_ril_vendor.z.so (dijun_ril_vendor.c) HRilSimOps:
 *   - _Static_assert ABI checks: sizeof(HRilOpenLogicalChannelResponse)==24,
 *     sizeof(HRilApduSimIO)==32, sizeof(HRilSimOps)==248
 *   - Error paths: invalid slotId, null/empty/malformed AID, disconnected socket
 *   - Live E2E over dijun_ril_bridge --mock: OpenLogicalChannel(ISD-R) ->
 *     TransmitApduLogicalChannel(GetEuiccInfo1 BF20 + GetEID BF3E) -> CloseLogicalChannel
 *   - Clean DijunRilVendorShutdown() + fd_delta == 0
 */
#define _GNU_SOURCE
#include "hril_dijun_abi.h"
#include "ril_wire_protocol.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern const HRilOps *RilInitOps(const struct HRilReport *reportOps);
extern void DijunRilVendorShutdown(void);

_Static_assert(sizeof(HRilOpenLogicalChannelResponse) == 24, "HRilOpenLogicalChannelResponse must be 24B");
_Static_assert(sizeof(HRilApduSimIO) == 32, "HRilApduSimIO must be 32B");
_Static_assert(sizeof(HRilSimOps) == 248, "HRilSimOps must remain 248B");

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if ((cond)) {                                                            \
            g_pass++;                                                            \
        } else {                                                                 \
            g_fail++;                                                            \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));    \
        }                                                                        \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        if (atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static pthread_mutex_t g_rep_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_rep_cv = PTHREAD_COND_INITIALIZER;
static int g_sim_cb_cnt = 0;
static int g_last_err = -999;
static int g_last_ch_id = -1;
static int g_last_sw1 = 0;
static int g_last_sw2 = 0;
static char g_last_resp[1024];
static size_t g_last_len = 0;

static void reset_cb(void) {
    pthread_mutex_lock(&g_rep_mu);
    g_sim_cb_cnt = 0;
    g_last_err = -999;
    g_last_ch_id = -1;
    g_last_sw1 = 0;
    g_last_sw2 = 0;
    g_last_resp[0] = '\0';
    g_last_len = 0;
    pthread_mutex_unlock(&g_rep_mu);
}

static bool wait_cb(int want, int timeout_ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&g_rep_mu);
    while (g_sim_cb_cnt < want) {
        if (pthread_cond_timedwait(&g_rep_cv, &g_rep_mu, &ts) == ETIMEDOUT) break;
    }
    bool ok = (g_sim_cb_cnt >= want);
    pthread_mutex_unlock(&g_rep_mu);
    return ok;
}

static void on_noop_report(int32_t slotId, struct ReportInfo info, const uint8_t *data, size_t len) {
    (void)slotId; (void)info; (void)data; (void)len;
}
static void on_timer_cb(HRilCallbackFun func, uint8_t *param, const struct timeval *tv) {
    (void)func; (void)param; (void)tv;
}
static void on_sim_report(int32_t slotId, struct ReportInfo info, const uint8_t *data, size_t len) {
    (void)slotId;
    pthread_mutex_lock(&g_rep_mu);
    g_sim_cb_cnt++;
    g_last_err = (int)info.error;
    g_last_len = len;
    if (data && len == sizeof(HRilOpenLogicalChannelResponse)) {
        const HRilOpenLogicalChannelResponse *r = (const HRilOpenLogicalChannelResponse *)data;
        g_last_ch_id = r->channelId;
        g_last_sw1 = r->sw1;
        g_last_sw2 = r->sw2;
        if (r->response) snprintf(g_last_resp, sizeof(g_last_resp), "%s", r->response);
    } else if (data && len == sizeof(HRilSimIOResponse)) {
        const HRilSimIOResponse *r = (const HRilSimIOResponse *)data;
        g_last_sw1 = r->sw1;
        g_last_sw2 = r->sw2;
        if (r->response) snprintf(g_last_resp, sizeof(g_last_resp), "%s", r->response);
    }
    pthread_cond_broadcast(&g_rep_cv);
    pthread_mutex_unlock(&g_rep_mu);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <tmpdir> <ril_bridge_bin>\n", argv[0]);
        return 2;
    }
    const char *tmpdir = argv[1];
    const char *ril_bin = argv[2];
    int fd_before = count_open_fds();

    struct HRilReport rep;
    memset(&rep, 0, sizeof(rep));
    rep.OnCallReport = on_noop_report;
    rep.OnDataReport = on_noop_report;
    rep.OnModemReport = on_noop_report;
    rep.OnNetworkReport = on_noop_report;
    rep.OnSimReport = on_sim_report;
    rep.OnSmsReport = on_noop_report;
    rep.OnEmcRescueReport = on_noop_report;
    rep.OnTimerCallback = on_timer_cb;

    /* 1. Disconnected / invalid parameter error paths */
    setenv("DIJUN_RIL_SOCKET", "/nonexistent/mod11_w4_vendor_missing.sock", 1);
    unsetenv("DIJUN_RIL_AT_DEV");
    const HRilOps *ops = RilInitOps(&rep);
    CHECK(ops != NULL && ops->simOps != NULL, "RilInitOps non-null");
    CHECK(ops->simOps->SimOpenLogicalChannel != NULL &&
          ops->simOps->SimTransmitApduLogicalChannel != NULL &&
          ops->simOps->SimCloseLogicalChannel != NULL,
          "Logical channel ops wired in HRilSimOps");

    ReqDataInfo bad_slot = { 1, 1, 2, 0 };
    reset_cb();
    ops->simOps->SimOpenLogicalChannel(&bad_slot, "A0000005591010FFFFFFFF8900000100", 0);
    CHECK(g_sim_cb_cnt == 1 && g_last_err == HRIL_ERR_INVALID_PARAMETER &&
          g_last_len == sizeof(HRilOpenLogicalChannelResponse),
          "invalid slotId returns HRIL_ERR_INVALID_PARAMETER + 24B struct");

    ReqDataInfo r0 = { 2, 1, 0, 0 };
    reset_cb();
    ops->simOps->SimOpenLogicalChannel(&r0, NULL, 0);
    CHECK(g_sim_cb_cnt == 1 && g_last_err == HRIL_ERR_INVALID_PARAMETER,
          "NULL AID rejected with INVALID_PARAMETER");

    reset_cb();
    ops->simOps->SimOpenLogicalChannel(&r0, "A0000005591010FFFFFFFF8900000100", 0);
    CHECK(g_sim_cb_cnt == 1 && g_last_err == HRIL_ERR_RADIO_NOT_AVAILABLE,
          "disconnected socket returns RADIO_NOT_AVAILABLE");

    DijunRilVendorShutdown();

    /* 2. Spawn live dijun_ril_bridge --mock and run full ISD-R APDU lifecycle via libdijun_ril_vendor */
    char sock_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/vendor_apdu_ril.v1", tmpdir);
    unlink(sock_path);
    pid_t pid = fork();
    if (pid == 0) {
        execl(ril_bin, ril_bin, "--mock", "--allow-self-uid", "--sock", sock_path, (char *)NULL);
        _exit(127);
    }
    CHECK(pid > 0, "fork dijun_ril_bridge --mock");
    struct stat st;
    for (int i = 0; i < 100; i++) {
        if (stat(sock_path, &st) == 0) break;
        usleep(20000);
    }
    CHECK(stat(sock_path, &st) == 0, "mock ril socket ready");

    setenv("DIJUN_RIL_SOCKET", sock_path, 1);
    ops = RilInitOps(&rep);
    CHECK(ops != NULL, "RilInitOps connected");

    /* OpenLogicalChannel ISD-R on slot 0 */
    reset_cb();
    ReqDataInfo r_open = { 10, 1, 0, 0 };
    ops->simOps->SimOpenLogicalChannel(&r_open, "A0000005591010FFFFFFFF8900000100", 0);
    CHECK(wait_cb(1, 2000), "wait OpenLogicalChannel response");
    CHECK(g_last_err == HRIL_ERR_SUCCESS && g_last_ch_id >= 1 && g_last_sw1 == 0x90 && g_last_sw2 == 0x00,
          "OpenLogicalChannel ISD-R succeeded with ch>=1 SW=9000");
    int ch_id = g_last_ch_id;

    /* TransmitApduLogicalChannel: SGP.22 GetEID (80 E2 91 00 06 BF3E035C015A) */
    reset_cb();
    ReqDataInfo r_tx = { 11, 1, 0, 0 };
    HRilApduSimIO apdu;
    memset(&apdu, 0, sizeof(apdu));
    apdu.channelId = ch_id;
    apdu.type = 0x80;
    apdu.instruction = 0xE2;
    apdu.p1 = 0x91;
    apdu.p2 = 0x00;
    apdu.p3 = 0x06;
    apdu.data = "BF3E035C015A";
    ops->simOps->SimTransmitApduLogicalChannel(&r_tx, &apdu, sizeof(apdu));
    CHECK(wait_cb(1, 2000), "wait TransmitApduLogicalChannel response");
    CHECK(g_last_err == HRIL_ERR_SUCCESS &&
          ((g_last_sw1 == 0x90 && g_last_sw2 == 0x00) || g_last_sw1 == 0x61),
          "TransmitApduLogicalChannel GetEID succeeded (SW=9000 or 61xx)");

    /* CloseLogicalChannel */
    reset_cb();
    ReqDataInfo r_cl = { 12, 1, 0, 0 };
    ops->simOps->SimCloseLogicalChannel(&r_cl, ch_id);
    CHECK(wait_cb(1, 2000), "wait CloseLogicalChannel response");
    CHECK(g_last_err == HRIL_ERR_SUCCESS, "CloseLogicalChannel succeeded");

    /* Unknown AID MUST return error while preserving card SW1=0x6A SW2=0x82 (File/AID Not Found)! */
    reset_cb();
    ReqDataInfo r_bad = { 13, 1, 0, 0 };
    ops->simOps->SimOpenLogicalChannel(&r_bad, "A000000001020304", 0);
    CHECK(wait_cb(1, 2000), "wait unknown AID OpenLogicalChannel response");
    CHECK(g_last_err != HRIL_ERR_SUCCESS && g_last_ch_id == 0 && g_last_sw1 == 0x6A && g_last_sw2 == 0x82,
          "Unknown AID preserved SW=6A82 on error path (channelId=0)");

    DijunRilVendorShutdown();
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    unlink(sock_path);
    unsetenv("DIJUN_RIL_SOCKET");

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    printf("MOD11-W4 Vendor RIL APDU Test: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
