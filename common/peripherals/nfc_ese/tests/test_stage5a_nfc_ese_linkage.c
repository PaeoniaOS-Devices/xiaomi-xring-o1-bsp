/* SPDX-License-Identifier: Apache-2.0
 * test_stage5a_nfc_ese_linkage.c - Stage 5A cross-module linkage regression suite:
 *   - STAGE5A_PART_NFC: Managed RFST_DISCOVERY route commit primitive in dijun_nfc_bridge.c
 *     (RF_DEACTIVATE -> RF_SET_LISTEN_MODE_ROUTING w/ strict 41 01 01 00 validation +
 *      unexpected 41 01 shielding -> restore RF_DISCOVER_CMD, covering mock/ok/err/timeout).
 *   - STAGE5A_PART_ESE: DESE_MSG_INIT multi-client isolation in dijun_ese_bridge.c
 *     (second client INIT preserves active client's basic_open/logical_open[] ownership,
 *      transient !avail preserves active tracking, independent per-client reaping).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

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

#if defined(STAGE5A_PART_NFC)

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_NFC_BRIDGE_NO_MAIN 1
#include "../dijun_nfc_bridge.c"

struct mock_nfcc_arg {
    int fd;
    atomic_int mode; /* 0=ok+extra 41 01; 1=41 01 01 09; 2=drop 41 01; 3=drop 41 03; 4=idle no-disc; 5=drop 41 06+41 01 w/ stale ts */
    atomic_int stop;
    atomic_int cmd_count;
    uint8_t cmds[4][64];
    size_t cmd_lens[4];
};

static ssize_t read_one_nci(int fd, uint8_t *buf, size_t cap, atomic_int *stop)
{
    uint8_t hdr[3];
    size_t off = 0U;
    while (off < 3U) {
        if (atomic_load(stop)) return -1;
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&p, 1, 20);
        if (pr <= 0) continue;
        ssize_t n = read(fd, hdr + off, 3U - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    size_t plen = hdr[2];
    if (3U + plen > cap) return -1;
    memcpy(buf, hdr, 3U);
    off = 0U;
    while (off < plen) {
        ssize_t n = read(fd, buf + 3U + off, plen - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return (ssize_t)(3U + plen);
}

static void *mock_nfcc_fn(void *arg)
{
    struct mock_nfcc_arg *a = (struct mock_nfcc_arg *)arg;
    while (!atomic_load(&a->stop)) {
        uint8_t cmd[64];
        ssize_t n = read_one_nci(a->fd, cmd, sizeof(cmd), &a->stop);
        if (n < 3) break;
        int idx = atomic_load(&a->cmd_count);
        if (idx < 4 && (size_t)n <= sizeof(a->cmds[idx])) {
            memcpy(a->cmds[idx], cmd, (size_t)n);
            a->cmd_lens[idx] = (size_t)n;
        }
        atomic_fetch_add(&a->cmd_count, 1);
        int mode = atomic_load(&a->mode);
        if (cmd[0] == 0x21U && cmd[1] == 0x06U) {
            if (mode != 5 && mode != 7) {
                const uint8_t rsp[4] = { 0x41U, 0x06U, 0x01U, 0x00U };
                (void)write(a->fd, rsp, sizeof(rsp));
            }
            if (mode == 0) {
                /* Inject unexpected extra 41 01 01 00 right after deact to prove shielding */
                const uint8_t extra[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
                (void)write(a->fd, extra, sizeof(extra));
            }
        } else if (cmd[0] == 0x21U && cmd[1] == 0x01U) {
            if (mode == 7) {
                /* Late 41 06 arrives during Step 2 after Step 1 timed out */
                const uint8_t late_4106[4] = { 0x41U, 0x06U, 0x01U, 0x00U };
                (void)write(a->fd, late_4106, sizeof(late_4106));
            }
            if (mode == 0 || mode == 3 || mode == 4 || mode == 7) {
                const uint8_t rsp[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
                (void)write(a->fd, rsp, sizeof(rsp));
            } else if (mode == 1) {
                const uint8_t rsp[4] = { 0x41U, 0x01U, 0x01U, 0x09U };
                (void)write(a->fd, rsp, sizeof(rsp));
            }
            /* mode == 2, 5, 6: intentionally drop 41 01 to force timeout */
        } else if (cmd[0] == 0x21U && cmd[1] == 0x03U) {
            if (mode == 6) {
                /* Late 41 01 arrives DURING Step 3 while in_managed_route_cmd==1! */
                const uint8_t late_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
                (void)write(a->fd, late_4101, sizeof(late_4101));
            }
            if (mode != 3) {
                const uint8_t rsp[4] = { 0x41U, 0x03U, 0x01U, 0x00U };
                (void)write(a->fd, rsp, sizeof(rsp));
            }
        }
    }
    return NULL;
}

static void init_test_hw(struct nfc_hw_owner *hw, const struct bridge_cfg *cfg, int mock_mode, int dev_fd, int cli_fd)
{
    memset(hw, 0, sizeof(*hw));
    hw->cfg = cfg;
    hw->dev_fd = dev_fd;
    hw->nci_cli_fd = cli_fd;
    hw->mock_mode = mock_mode;
    hw->ven_powered = 1;
    pthread_mutex_init(&hw->cli_tx_lock, NULL);
    pthread_mutex_init(&hw->dev_tx_lock, NULL);
    pthread_mutex_init(&hw->state_lock, NULL);
    pthread_mutex_init(&hw->post_init_mu, NULL);
    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0 &&
        pthread_cond_init(&hw->post_init_cv, &cattr) == 0) {
        hw->post_init_cv_mono = 1;
    } else {
        pthread_cond_init(&hw->post_init_cv, NULL);
    }
    pthread_condattr_destroy(&cattr);
    dijun_hce_state_init(&hw->hce);
}

static void destroy_test_hw(struct nfc_hw_owner *hw)
{
    pthread_cond_destroy(&hw->post_init_cv);
    pthread_mutex_destroy(&hw->post_init_mu);
    pthread_mutex_destroy(&hw->state_lock);
    pthread_mutex_destroy(&hw->dev_tx_lock);
    pthread_mutex_destroy(&hw->cli_tx_lock);
}

static int drain_cli_check_41xx(int cli_rd_fd, uint8_t oid)
{
    int leaked = 0;
    for (;;) {
        struct pollfd p = { .fd = cli_rd_fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) break;
        struct dijun_nfc_hdr h;
        ssize_t n = recv(cli_rd_fd, &h, sizeof(h), MSG_DONTWAIT);
        if (n != (ssize_t)sizeof(h)) break;
        uint8_t buf[256];
        if (h.payload_len > 0U && h.payload_len <= sizeof(buf)) {
            ssize_t pn = recv(cli_rd_fd, buf, h.payload_len, 0);
            if (pn >= 2 && buf[0] == 0x41U && buf[1] == oid) leaked++;
        }
    }
    return leaked;
}

static int drain_cli_check_4101(int cli_rd_fd)
{
    return drain_cli_check_41xx(cli_rd_fd, 0x01U);
}

int main(void)
{
    int fd_before = count_open_fds();
    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) tmp_base = "/tmp";
    char diag_tmpl[256];
    snprintf(diag_tmpl, sizeof(diag_tmpl), "%s/dijun_s5a_nfc_XXXXXX", tmp_base);
    int dfd_tmp = mkstemp(diag_tmpl);
    EXPECT(dfd_tmp >= 0, "create temp diag log");
    if (dfd_tmp >= 0) close(dfd_tmp);

    struct bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.diag_log = diag_tmpl;

    /* Valid minimal RF_SET_LISTEN_MODE_ROUTING_CMD: ISO-DEP -> eSE 0xC0 / pwr 0x3F */
    static const uint8_t kRouteEse[] = {
        0x21U, 0x01U, 0x07U, 0x00U, 0x01U,
        0x01U, 0x03U, 0xC0U, 0x3FU, 0x04U
    };
    static const uint8_t kRouteDh[] = {
        0x21U, 0x01U, 0x07U, 0x00U, 0x01U,
        0x01U, 0x03U, 0x00U, 0x3BU, 0x04U
    };
    static const uint8_t kSaveDisc[] = { 0x21U, 0x03U, 0x05U, 0x02U, 0x00U, 0x01U, 0x80U, 0x01U };

    /* 1. Mock mode: commits route, restores discover, leaks 0 frames to nci_cli_fd */
    {
        int cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, cli_sp) == 0, "mock cli socketpair");
        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 1, -1, cli_sp[0]);
        hw.hce.discover_active = 1U;
        memcpy(hw.saved_discover_cmd, kSaveDisc, sizeof(kSaveDisc));
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        hw.has_saved_discover_cmd = 1;

        EXPECT(commit_managed_routing_hw(&hw, kRouteEse, (uint32_t)sizeof(kRouteEse)) == 0,
               "mock managed route commit succeeds");
        EXPECT(hw.hce.default_isodep_route == 0xC0U && hw.hce.discover_active == 1U,
               "mock managed route updated route=0xC0 and restored discover_active=1");
        EXPECT(hw.managed_route_ok_count == 1U, "mock managed_route_ok_count == 1");
        EXPECT(commit_managed_routing_hw(&hw, kRouteEse, 3U) == -EINVAL,
               "invalid short routing cmd rejected -EINVAL");
        EXPECT(drain_cli_check_4101(cli_sp[1]) == 0, "mock mode leaked 0x41 0x01 frames == 0");

        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    /* 2. Real hw_rx_thread mode: modes 0..5 covering ok/err/timeouts/idle/stale-ts/late-4106/late-4103 */
    EXPECT(setenv("DIJUN_NFC_POSTINIT_TIMEOUT_MS", "80", 1) == 0, "set fast postinit timeout");
    for (int test_mode = 0; test_mode < 6; test_mode++) {
        int hw_sp[2], cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hw_sp) == 0, "hw socketpair");
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, cli_sp) == 0, "cli socketpair");

        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 0, hw_sp[0], cli_sp[0]);
        hw.hce.default_isodep_route = 0x00U;
        hw.hce.discover_active = (test_mode == 4) ? 0U : 1U;
        if (test_mode == 5) {
            /* Pre-seed an expired timestamp to prove fresh timeout never races with stale TTL */
            hw.pending_route_rsp_set_ms = 1LL;
            hw.pending_internal_route_rsp = 0U;
        }
        memcpy(hw.saved_discover_cmd, kSaveDisc, sizeof(kSaveDisc));
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        hw.has_saved_discover_cmd = 1;
        __atomic_store_n(&hw.running, 1, __ATOMIC_RELEASE);

        struct mock_nfcc_arg mna;
        memset(&mna, 0, sizeof(mna));
        mna.fd = hw_sp[1];
        atomic_store(&mna.mode, test_mode);
        pthread_t rx_tid, nfcc_tid;
        EXPECT(pthread_create(&rx_tid, NULL, hw_rx_thread, &hw) == 0, "spawn hw_rx_thread");
        EXPECT(pthread_create(&nfcc_tid, NULL, mock_nfcc_fn, &mna) == 0, "spawn mock_nfcc_fn");
        hw.rx_started = 1;

        const uint8_t *cmd = (test_mode == 0 || test_mode == 3 || test_mode == 4) ? kRouteEse : kRouteDh;
        uint32_t clen = (test_mode == 0 || test_mode == 3 || test_mode == 4)
                            ? (uint32_t)sizeof(kRouteEse) : (uint32_t)sizeof(kRouteDh);
        int rc = commit_managed_routing_hw(&hw, cmd, clen);

        if (test_mode == 0) {
            EXPECT(rc == 0, "mode 0 managed route commit returns 0");
            EXPECT(hw.hce.default_isodep_route == 0xC0U, "mode 0 updates route to 0xC0");
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4101_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 0 shielded unexpected extra 41 01");
            EXPECT(hw.hce.discover_active == 1U, "mode 0 discover_active restored");
        } else if (test_mode == 1) {
            EXPECT(rc == -EIO, "mode 1 non-zero 41 01 status 0x09 returns -EIO");
            EXPECT(hw.hce.default_isodep_route == 0x00U, "mode 1 does NOT mutate route on error");
            EXPECT(hw.hce.discover_active == 1U, "mode 1 discover_active restored");
        } else if (test_mode == 2) {
            EXPECT(rc == -ETIMEDOUT, "mode 2 missing 41 01 returns -ETIMEDOUT");
            EXPECT(hw.hce.default_isodep_route == 0x00U, "mode 2 does NOT mutate route on timeout");
            const uint8_t late_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
            (void)write(hw_sp[1], late_4101, sizeof(late_4101));
            usleep(30000);
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4101_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 2 shielded late 41 01 after timeout");
            EXPECT(hw.hce.discover_active == 1U, "mode 2 discover_active restored");
        } else if (test_mode == 3) {
            EXPECT(rc == 0, "mode 3 route commit ok even when RF_DISCOVER restore times out");
            EXPECT(hw.hce.default_isodep_route == 0xC0U, "mode 3 committed route=0xC0");
            EXPECT(hw.hce.discover_active == 0U, "mode 3 leaves discover_active=0 honestly on restore timeout");
            const uint8_t late_4103[4] = { 0x41U, 0x03U, 0x01U, 0x00U };
            (void)write(hw_sp[1], late_4103, sizeof(late_4103));
            usleep(30000);
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4103_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 3 shielded late 41 03 after restore timeout");
            EXPECT(drain_cli_check_41xx(cli_sp[1], 0x03U) == 0, "mode 3 leaked 0 frames of 41 03");
        } else if (test_mode == 4) {
            EXPECT(rc == 0, "mode 4 idle route commit ok");
            EXPECT(hw.hce.default_isodep_route == 0xC0U, "mode 4 committed route=0xC0");
            EXPECT(atomic_load(&mna.cmd_count) == 1, "mode 4 skips DEACT/DISCOVER when idle");
            EXPECT(mna.cmd_lens[0] == clen && memcmp(mna.cmds[0], cmd, clen) == 0,
                   "mode 4 sends only RF_SET_LISTEN_MODE_ROUTING_CMD when idle");
            EXPECT(hw.hce.discover_active == 0U, "mode 4 stays idle");
        } else {
            EXPECT(rc == -ETIMEDOUT, "mode 5 timeout on missing 41 06 + 41 01");
            const uint8_t late_4106[4] = { 0x41U, 0x06U, 0x01U, 0x00U };
            const uint8_t late_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
            (void)write(hw_sp[1], late_4106, sizeof(late_4106));
            (void)write(hw_sp[1], late_4101, sizeof(late_4101));
            usleep(30000);
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4106_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 5 shielded late 41 06 after deact timeout");
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4101_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 5 shielded late 41 01 even with pre-seeded expired ts");
            EXPECT(drain_cli_check_41xx(cli_sp[1], 0x06U) == 0, "mode 5 leaked 0 frames of 41 06");
        }

        if (test_mode != 4) {
            EXPECT(atomic_load(&mna.cmd_count) == 3, "exact 3-cmd sequence (DEACT -> ROUTE -> DISCOVER)");
        }
        EXPECT(drain_cli_check_4101(cli_sp[1]) == 0, "zero 41 01 frames leaked to nfc_service");

        atomic_store(&mna.stop, 1);
        __atomic_store_n(&hw.running, 0, __ATOMIC_RELEASE);
        shutdown(hw_sp[0], SHUT_RDWR);
        shutdown(hw_sp[1], SHUT_RDWR);
        pthread_join(nfcc_tid, NULL);
        pthread_join(rx_tid, NULL);
        if (test_mode == 4) {
            EXPECT(atomic_load(&mna.cmd_count) == 1, "mode 4 final cmd_count == 1");
            EXPECT(mna.cmd_lens[0] == clen && memcmp(mna.cmds[0], cmd, clen) == 0,
                   "mode 4 sends only RF_SET_LISTEN_MODE_ROUTING_CMD when idle");
        } else {
            EXPECT(mna.cmd_lens[0] == 4U && mna.cmds[0][0] == 0x21U && mna.cmds[0][1] == 0x06U && mna.cmds[0][3] == 0x00U,
                   "step 1 is RF_DEACTIVATE(IDLE)");
            EXPECT(mna.cmd_lens[1] == clen && memcmp(mna.cmds[1], cmd, clen) == 0,
                   "step 2 is exact RF_SET_LISTEN_MODE_ROUTING_CMD");
            EXPECT(mna.cmd_lens[2] == sizeof(kSaveDisc) && memcmp(mna.cmds[2], kSaveDisc, sizeof(kSaveDisc)) == 0,
                   "step 3 restores saved RF_DISCOVER_CMD");
        }
        close(hw_sp[0]);
        close(hw_sp[1]);
        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    /* 3. Verify DIJUN_NFC_MSG_WRITE ignores malformed 21 03 (bad payload[2]) when caching saved_discover_cmd */
    {
        int cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, cli_sp) == 0, "malformed cli socketpair");
        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 1, -1, cli_sp[0]);
        uint8_t bad_disc[6] = { 0x21U, 0x03U, 0x09U, 0x01U, 0x80U, 0x01U };
        struct dijun_nfc_hdr wh;
        memset(&wh, 0, sizeof(wh));
        wh.magic = DIJUN_NFC_MAGIC;
        wh.type = DIJUN_NFC_MSG_WRITE;
        wh.seq = 1U;
        wh.payload_len = (uint32_t)sizeof(bad_disc);
        EXPECT(write_full(cli_sp[1], &wh, sizeof(wh)) == 0 &&
               write_full(cli_sp[1], bad_disc, sizeof(bad_disc)) == 0, "send malformed 21 03");
        EXPECT(handle_one_client_packet(&hw, cli_sp[0]) == true, "handle malformed 21 03");
        EXPECT(hw.has_saved_discover_cmd == 0, "malformed 21 03 NOT cached as saved_discover_cmd");
        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    /* 4. Stage 5A R5 [P1-4]: Zero ghost quota when late 41 01 arrives during Step 3
     *    or late 41 06 arrives during Step 2 (subsequent legitimate RSP forwarded cleanly). */
    for (int test_mode = 6; test_mode <= 7; test_mode++) {
        int hw_sp[2], cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hw_sp) == 0, "r5 hw socketpair");
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, cli_sp) == 0, "r5 cli socketpair");

        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 0, hw_sp[0], cli_sp[0]);
        hw.hce.discover_active = 1U;
        memcpy(hw.saved_discover_cmd, kSaveDisc, sizeof(kSaveDisc));
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        hw.has_saved_discover_cmd = 1;
        __atomic_store_n(&hw.running, 1, __ATOMIC_RELEASE);

        struct mock_nfcc_arg mna;
        memset(&mna, 0, sizeof(mna));
        mna.fd = hw_sp[1];
        atomic_store(&mna.mode, test_mode);
        pthread_t rx_tid, nfcc_tid;
        EXPECT(pthread_create(&rx_tid, NULL, hw_rx_thread, &hw) == 0, "r5 spawn hw_rx_thread");
        EXPECT(pthread_create(&nfcc_tid, NULL, mock_nfcc_fn, &mna) == 0, "r5 spawn mock_nfcc_fn");
        hw.rx_started = 1;

        int rc = commit_managed_routing_hw(&hw, kRouteEse, (uint32_t)sizeof(kRouteEse));
        if (test_mode == 6) {
            EXPECT(rc == -ETIMEDOUT, "mode 6 Step 2 timed out");
            pthread_mutex_lock(&hw.post_init_mu);
            uint32_t rem_q = hw.pending_internal_route_rsp;
            pthread_mutex_unlock(&hw.post_init_mu);
            EXPECT(rem_q == 0U, "mode 6 late 41 01 in Step 3 leaves ZERO ghost quota");
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4101_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 6 shielded late 41 01 once");
            EXPECT(drain_cli_check_4101(cli_sp[1]) == 0, "mode 6 leaked 0 late 41 01 frames");
            const uint8_t legit_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
            (void)write(hw_sp[1], legit_4101, sizeof(legit_4101));
            usleep(30000);
            EXPECT(drain_cli_check_4101(cli_sp[1]) == 1, "mode 6 forwards subsequent legitimate 41 01");
        } else {
            EXPECT(rc == 0, "mode 7 committed despite Step 1 timeout");
            pthread_mutex_lock(&hw.post_init_mu);
            uint32_t rem_q = hw.pending_internal_deact_rsp;
            pthread_mutex_unlock(&hw.post_init_mu);
            EXPECT(rem_q == 0U, "mode 7 late 41 06 in Step 2 leaves ZERO ghost quota");
            EXPECT(__atomic_load_n(&hw.managed_route_shield_4106_count, __ATOMIC_ACQUIRE) == 1U,
                   "mode 7 shielded late 41 06 once");
            EXPECT(drain_cli_check_41xx(cli_sp[1], 0x06U) == 0, "mode 7 leaked 0 late 41 06 frames");
            const uint8_t legit_4106[4] = { 0x41U, 0x06U, 0x01U, 0x00U };
            (void)write(hw_sp[1], legit_4106, sizeof(legit_4106));
            usleep(30000);
            EXPECT(drain_cli_check_41xx(cli_sp[1], 0x06U) == 1, "mode 7 forwards subsequent legitimate 41 06");
        }

        atomic_store(&mna.stop, 1);
        __atomic_store_n(&hw.running, 0, __ATOMIC_RELEASE);
        shutdown(hw_sp[0], SHUT_RDWR);
        shutdown(hw_sp[1], SHUT_RDWR);
        pthread_join(nfcc_tid, NULL);
        pthread_join(rx_tid, NULL);
        close(hw_sp[0]);
        close(hw_sp[1]);
        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    /* 5. Stage 5A R5 [P1-4]: POWER_CYCLE, shutdown_hw_explicit_off, and ensure_hw_opened clear
     *    discovery cache so COMMIT_MANAGED_ROUTE never replays stale RF_DEACTIVATE/RF_DISCOVER. */
    {
        int hw_sp[2], cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hw_sp) == 0, "pc hw socketpair");
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, cli_sp) == 0, "pc cli socketpair");

        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 0, hw_sp[0], cli_sp[0]);
        hw.hce.discover_active = 1U;
        hw.screen_off_lpm = 1;
        memcpy(hw.saved_discover_cmd, kSaveDisc, sizeof(kSaveDisc));
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        hw.has_saved_discover_cmd = 1;

        struct dijun_nfc_hdr ph;
        memset(&ph, 0, sizeof(ph));
        ph.magic = DIJUN_NFC_MAGIC;
        ph.type = DIJUN_NFC_MSG_POWER_CYCLE;
        ph.seq = 2U;
        EXPECT(write_full(cli_sp[1], &ph, sizeof(ph)) == 0, "send POWER_CYCLE");
        EXPECT(handle_one_client_packet(&hw, cli_sp[0]) == true, "handle POWER_CYCLE");
        EXPECT(hw.has_saved_discover_cmd == 0 && hw.saved_discover_len == 0U &&
               hw.hce.discover_active == 0U && hw.screen_off_lpm == 0,
               "POWER_CYCLE clears discovery cache and discover_active");

        __atomic_store_n(&hw.running, 1, __ATOMIC_RELEASE);
        struct mock_nfcc_arg mna;
        memset(&mna, 0, sizeof(mna));
        mna.fd = hw_sp[1];
        atomic_store(&mna.mode, 0);
        pthread_t rx_tid, nfcc_tid;
        EXPECT(pthread_create(&rx_tid, NULL, hw_rx_thread, &hw) == 0, "pc spawn hw_rx_thread");
        EXPECT(pthread_create(&nfcc_tid, NULL, mock_nfcc_fn, &mna) == 0, "pc spawn mock_nfcc_fn");
        hw.rx_started = 1;
        EXPECT(commit_managed_routing_hw(&hw, kRouteEse, (uint32_t)sizeof(kRouteEse)) == 0,
               "COMMIT_MANAGED_ROUTE after POWER_CYCLE ok");
        EXPECT(atomic_load(&mna.cmd_count) == 1 && mna.cmds[0][0] == 0x21U && mna.cmds[0][1] == 0x01U,
               "zero stale RF_DEACTIVATE/RF_DISCOVER replay after POWER_CYCLE");

        atomic_store(&mna.stop, 1);
        __atomic_store_n(&hw.running, 0, __ATOMIC_RELEASE);
        shutdown(hw_sp[0], SHUT_RDWR);
        shutdown(hw_sp[1], SHUT_RDWR);
        pthread_join(nfcc_tid, NULL);
        pthread_join(rx_tid, NULL);
        hw.rx_started = 0;

        /* Also verify ensure_hw_opened preserves live discovery cache when ven_powered==1
         * and clears it when reopening from ven_powered==0 (chip reset to RFST_IDLE). */
        hw.hce.discover_active = 1U;
        hw.screen_off_lpm = 1;
        hw.has_saved_discover_cmd = 1;
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        hw.ven_powered = 1;
        EXPECT(ensure_hw_opened(&hw, false) == 0, "ensure_hw_opened idempotent ok");
        EXPECT(hw.has_saved_discover_cmd == 1 && hw.saved_discover_len == (uint16_t)sizeof(kSaveDisc) &&
               hw.hce.discover_active == 1U && hw.screen_off_lpm == 1,
               "ensure_hw_opened preserves discovery cache while already powered");

        hw.ven_powered = 0;
        EXPECT(ensure_hw_opened(&hw, false) == 0, "ensure_hw_opened after power-off ok");
        EXPECT(hw.has_saved_discover_cmd == 0 && hw.saved_discover_len == 0U &&
               hw.hce.discover_active == 0U && hw.screen_off_lpm == 0,
               "ensure_hw_opened clears discovery cache when resetting from ven_powered==0");

        /* Also verify mock_mode reopen from ven_powered==0 clears stale discovery cache */
        hw.mock_mode = 1;
        hw.ven_powered = 0;
        hw.hce.discover_active = 1U;
        hw.has_saved_discover_cmd = 1;
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        EXPECT(ensure_hw_opened(&hw, false) == 0, "mock ensure_hw_opened after power-off ok");
        EXPECT(hw.has_saved_discover_cmd == 0 && hw.saved_discover_len == 0U &&
               hw.hce.discover_active == 0U && hw.ven_powered == 1,
               "mock ensure_hw_opened clears discovery cache on ven_powered==0");
        hw.mock_mode = 0;

        /* Also verify shutdown_hw_explicit_off clears stale discovery cache */
        hw.hce.discover_active = 1U;
        hw.has_saved_discover_cmd = 1;
        hw.saved_discover_len = (uint16_t)sizeof(kSaveDisc);
        shutdown_hw_explicit_off(&hw);
        EXPECT(hw.has_saved_discover_cmd == 0 && hw.saved_discover_len == 0U &&
               hw.hce.discover_active == 0U,
               "shutdown_hw_explicit_off clears discovery cache");

        close(hw_sp[1]);
        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    /* 6. Expired pending_internal_route_rsp (>1500ms TTL) MUST be purged before new timeout
     *    increments so a lost frame is never resurrected into a zombie quota. */
    {
        int hw_sp[2], cli_sp[2];
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hw_sp) == 0, "ttl hw socketpair");
        EXPECT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, cli_sp) == 0, "ttl cli socketpair");

        struct nfc_hw_owner hw;
        init_test_hw(&hw, &cfg, 0, hw_sp[0], cli_sp[0]);
        hw.hce.discover_active = 0U;
        hw.pending_internal_route_rsp = 1U;
        hw.pending_route_rsp_set_ms = 1LL; /* Expired relative to CLOCK_BOOTTIME */
        __atomic_store_n(&hw.running, 1, __ATOMIC_RELEASE);

        struct mock_nfcc_arg mna;
        memset(&mna, 0, sizeof(mna));
        mna.fd = hw_sp[1];
        atomic_store(&mna.mode, 6); /* drops 41 01 to force timeout */
        pthread_t rx_tid, nfcc_tid;
        EXPECT(pthread_create(&rx_tid, NULL, hw_rx_thread, &hw) == 0, "ttl spawn hw_rx_thread");
        EXPECT(pthread_create(&nfcc_tid, NULL, mock_nfcc_fn, &mna) == 0, "ttl spawn mock_nfcc_fn");
        hw.rx_started = 1;

        EXPECT(commit_managed_routing_hw(&hw, kRouteEse, (uint32_t)sizeof(kRouteEse)) == -ETIMEDOUT,
               "ttl test Step 2 timed out");
        pthread_mutex_lock(&hw.post_init_mu);
        uint32_t q_after = hw.pending_internal_route_rsp;
        pthread_mutex_unlock(&hw.post_init_mu);
        EXPECT(q_after == 1U, "expired route quota purged before increment (no zombie 2)");

        const uint8_t late_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
        (void)write(hw_sp[1], late_4101, sizeof(late_4101));
        usleep(30000);
        EXPECT(drain_cli_check_4101(cli_sp[1]) == 0, "ttl test shielded single late 41 01");
        pthread_mutex_lock(&hw.post_init_mu);
        uint32_t q_rem = hw.pending_internal_route_rsp;
        pthread_mutex_unlock(&hw.post_init_mu);
        EXPECT(q_rem == 0U, "ttl test quota drained to 0 (no zombie left)");

        const uint8_t legit_4101[4] = { 0x41U, 0x01U, 0x01U, 0x00U };
        (void)write(hw_sp[1], legit_4101, sizeof(legit_4101));
        usleep(30000);
        EXPECT(drain_cli_check_4101(cli_sp[1]) == 1, "ttl test forwards legitimate 41 01");

        atomic_store(&mna.stop, 1);
        __atomic_store_n(&hw.running, 0, __ATOMIC_RELEASE);
        shutdown(hw_sp[0], SHUT_RDWR);
        shutdown(hw_sp[1], SHUT_RDWR);
        pthread_join(nfcc_tid, NULL);
        pthread_join(rx_tid, NULL);
        close(hw_sp[0]);
        close(hw_sp[1]);
        close(cli_sp[0]);
        close(cli_sp[1]);
        destroy_test_hw(&hw);
    }

    (void)unlink(diag_tmpl);
    EXPECT(count_open_fds() == fd_before, "nfc stage5a fd_delta == 0");
    printf("STAGE5A_NFC_LINKAGE pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

#elif defined(STAGE5A_PART_ESE)

#define DIJUN_ESE_BRIDGE_EMBED 1
#include "../dijun_ese_bridge.c"

struct AIBinder { int dummy; };
struct AParcel { uint32_t tx_code; int step; };
static struct AIBinder g_fake_svc = { 1 };
static atomic_int g_hw_alive = 1;
static atomic_int g_next_logical = 1;
static atomic_int g_record_close = 0;
static int g_closed_ch_log[16];
static int g_closed_ch_cnt = 0;

static struct AIBinder *mock_check_svc(const char *inst)
{
    (void)inst;
    return atomic_load(&g_hw_alive) ? &g_fake_svc : NULL;
}
static void mock_dec_strong(struct AIBinder *b) { (void)b; }
static bool mock_is_alive(const struct AIBinder *b) { return atomic_load(&g_hw_alive) && b == &g_fake_svc; }
static void mock_parcel_del(struct AParcel *p) { free(p); }
static binder_status_t mock_write_byte(struct AParcel *p, int8_t v)
{
    if (atomic_load(&g_record_close) && p && p->tx_code == ESE_TX_CLOSE_CHANNEL && g_closed_ch_cnt < 16) {
        g_closed_ch_log[g_closed_ch_cnt++] = (int)v;
    }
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
    if (code == ESE_TX_CLOSE_CHANNEL && in && *in && (*in)->step == 1) {
        /* recorded in write_byte below via tx_code; keep placeholder */
    }
    if (in && *in) { free(*in); *in = NULL; }
    struct AParcel *rep = (struct AParcel *)calloc(1U, sizeof(struct AParcel));
    if (!rep) return -1;
    rep->tx_code = code;
    *out = rep;
    return 0;
}
static binder_status_t mock_read_i32(const struct AParcel *p, int32_t *v)
{
    struct AParcel *mp = (struct AParcel *)(uintptr_t)p;
    int s = mp ? mp->step++ : 0;
    if (mp && mp->tx_code == ESE_TX_OPEN_LOGICAL_CHAN) {
        *v = (s == 0) ? 0 : (s == 1 ? 1 : 8);
        return 0;
    }
    *v = 0;
    return 0;
}
static binder_status_t mock_read_bool(const struct AParcel *p, bool *v) { (void)p; *v = true; return 0; }
static binder_status_t mock_read_byte(const struct AParcel *p, int8_t *v)
{
    (void)p;
    *v = (int8_t)atomic_fetch_add(&g_next_logical, 1);
    return 0;
}
static binder_status_t mock_read_barr(const struct AParcel *p, void *data, fn_alloc_byte_arr alloc)
{
    (void)p;
    int8_t *buf = NULL;
    if (alloc(data, 2, &buf) != 0 || !buf) return -1;
    buf[0] = (int8_t)0x90;
    buf[1] = 0x00;
    return 0;
}

static binder_status_t mock_prep_close_safe(struct AIBinder *b, struct AParcel **in)
{
    (void)b;
    *in = (struct AParcel *)calloc(1U, sizeof(struct AParcel));
    if (*in) (*in)->tx_code = ESE_TX_CLOSE_CHANNEL;
    return *in ? 0 : -1;
}

static int do_ese_req(struct ese_state *st, uint64_t cid, uint16_t type, uint8_t p2,
                      const uint8_t *pay, uint32_t plen, uint8_t *out_chan)
{
    struct dijun_ese_hdr req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_ESE_MAGIC;
    req.type = type;
    req.p2_or_chan = p2;
    req.payload_len = plen;
    uint8_t rsp[256];
    uint32_t rlen = 0U;
    uint8_t ch = 0U, fl = 0U;
    int rc = handle_ese_request(st, cid, &req, pay, rsp, sizeof(rsp), &rlen, &ch, &fl);
    if (out_chan) *out_chan = ch;
    return rc;
}

int main(void)
{
    int fd_before = count_open_fds();
    struct ese_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    struct ese_state st;
    ese_state_init(&st, &cfg);
    st.bapi.loaded = 1;
    st.bapi.AServiceManager_checkService = mock_check_svc;
    st.bapi.AIBinder_decStrong = mock_dec_strong;
    st.bapi.AIBinder_isAlive = mock_is_alive;
    st.bapi.AIBinder_prepareTransaction = mock_prep_close_safe;
    st.bapi.AIBinder_transact = mock_transact;
    st.bapi.AParcel_delete = mock_parcel_del;
    st.bapi.AParcel_writeByte = mock_write_byte;
    st.bapi.AParcel_writeByteArray = mock_write_barr;
    st.bapi.AParcel_readInt32 = mock_read_i32;
    st.bapi.AParcel_readBool = mock_read_bool;
    st.bapi.AParcel_readByte = mock_read_byte;
    st.bapi.AParcel_readByteArray = mock_read_barr;

    static const uint8_t kAid[7] = { 0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01 };
    uint8_t ch1 = 0U, ch2 = 0U;

    /* Client 1 (se_service) initializes (twice, verifying idempotent refcount) and opens basic ch0 + logical ch1 */
    EXPECT(do_ese_req(&st, 1ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid1 INIT ok");
    EXPECT(do_ese_req(&st, 1ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid1 duplicate INIT ok");
    EXPECT(st.initialized == 1 && st.init_ref_count == 1U, "cid1 duplicate INIT keeps init_ref_count==1");
    EXPECT(do_ese_req(&st, 1ULL, DIJUN_ESE_MSG_OPEN_BASIC, 0U, kAid, sizeof(kAid), NULL) == DIJUN_SE_OK, "cid1 open basic ok");
    EXPECT(do_ese_req(&st, 1ULL, DIJUN_ESE_MSG_OPEN_LOGICAL, 0U, kAid, sizeof(kAid), &ch1) == DIJUN_SE_OK && ch1 == 1U, "cid1 open logical ch1 ok");

    /* Client 2 (anco s4b broker) sends INIT while Client 1 holds active channels */
    EXPECT(do_ese_req(&st, 2ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid2 idempotent INIT ok");
    EXPECT(st.init_ref_count == 2U, "cid2 INIT increments init_ref_count to 2");
    EXPECT(st.basic_open == 1 && st.basic_owner_cid == 1ULL, "cid2 INIT preserves cid1 basic channel ownership");
    EXPECT(st.logical_open[0] == 1U && st.logical_owner_cid[0] == 1ULL, "cid2 INIT preserves cid1 logical ch1 ownership");

    /* Transient force_unavail on Client 3 INIT MUST NOT wipe Client 1's active tracking */
    cfg.force_unavail = 1;
    EXPECT(do_ese_req(&st, 3ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_ERR_UNAVAILABLE, "cid3 INIT force_unavail");
    EXPECT(st.initialized == 1 && st.init_ref_count == 2U &&
           st.basic_open == 1 && st.basic_owner_cid == 1ULL && st.logical_open[0] == 1U,
           "transient force_unavail INIT preserves initialized & active channel ownership");
    cfg.force_unavail = 0;

    /* Client 2 opens logical ch2 */
    EXPECT(do_ese_req(&st, 2ULL, DIJUN_ESE_MSG_OPEN_LOGICAL, 0U, kAid, sizeof(kAid), &ch2) == DIJUN_SE_OK && ch2 == 2U, "cid2 open logical ch2 ok");

    /* Client 1 UNINIT releases ONLY cid1's ch0+ch1 and keeps initialized==1 while cid2 remains active */
    g_closed_ch_cnt = 0;
    atomic_store(&g_record_close, 1);
    EXPECT(do_ese_req(&st, 1ULL, DIJUN_ESE_MSG_UNINIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid1 UNINIT ok");
    EXPECT(st.initialized == 1 && st.init_ref_count == 1U, "cid1 UNINIT keeps initialized=1 for cid2");
    EXPECT(st.basic_open == 0 && st.logical_open[0] == 0U && st.reaped_channels == 2U, "cid1 UNINIT reaps ch0+ch1");
    EXPECT(st.logical_open[1] == 1U && st.logical_owner_cid[1] == 2ULL, "cid2 ch2 stays open after cid1 UNINIT");
    EXPECT(g_closed_ch_cnt == 2 && g_closed_ch_log[0] == 0 && g_closed_ch_log[1] == 1, "closed exact ch 0 and 1");

    /* Unknown cid99 UNINIT MUST NOT disturb cid2 */
    EXPECT(do_ese_req(&st, 99ULL, DIJUN_ESE_MSG_UNINIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid99 UNINIT ok");
    EXPECT(st.initialized == 1 && st.init_ref_count == 1U && st.logical_open[1] == 1U,
           "unknown cid99 UNINIT leaves cid2 intact");

    /* Client 2 disconnects -> reaps ch2 and drops initialized to 0 */
    ese_reap_client_channels(&st, 2ULL);
    atomic_store(&g_record_close, 0);
    EXPECT(st.logical_open[1] == 0U && st.reaped_channels == 3U, "cid2 disconnect reaps ch2");
    EXPECT(st.initialized == 0 && st.init_ref_count == 0U, "last client disconnect clears initialized=0");
    EXPECT(g_closed_ch_cnt == 3 && g_closed_ch_log[2] == 2, "closed exact ch 2");

    /* Stage 5A R5 [P2-1]: !AIBinder_isAlive purges stale basic_open/logical_open[]/init_ref_count */
    EXPECT(do_ese_req(&st, 10ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK, "cid10 INIT ok");
    EXPECT(do_ese_req(&st, 10ULL, DIJUN_ESE_MSG_OPEN_BASIC, 0U, kAid, sizeof(kAid), NULL) == DIJUN_SE_OK, "cid10 open basic ok");
    EXPECT(do_ese_req(&st, 10ULL, DIJUN_ESE_MSG_OPEN_LOGICAL, 0U, kAid, sizeof(kAid), &ch1) == DIJUN_SE_OK, "cid10 open logical ok");
    atomic_store(&g_hw_alive, 0);
    EXPECT(do_ese_req(&st, 10ULL, DIJUN_ESE_MSG_GET_ATR, 0U, NULL, 0U, NULL) == DIJUN_SE_ERR_UNAVAILABLE, "dead binder returns UNAVAILABLE");
    EXPECT(st.initialized == 0 && st.init_ref_count == 0U &&
           st.basic_open == 0 && st.basic_owner_cid == 0ULL &&
           st.logical_open[0] == 0U && st.logical_open[1] == 0U &&
           st.logical_open[2] == 0U && st.logical_open[3] == 0U,
           "!AIBinder_isAlive purges stale ownership and init refs");
    atomic_store(&g_hw_alive, 1);

    /* Reject client_id==0 and fail closed when init_cids[ESE_MAX_ACTIVE_CLIENTS] is full */
    EXPECT(do_ese_req(&st, 0ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_ERR_INVALID_ARG,
           "cid0 INIT rejected INVALID_ARG");
    EXPECT(st.initialized == 0 && st.init_ref_count == 0U, "cid0 INIT leaves initialized==0");
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        EXPECT(do_ese_req(&st, (uint64_t)(100U + i), DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_OK,
               "fill init_cids slot");
    }
    EXPECT(st.init_ref_count == ESE_MAX_ACTIVE_CLIENTS && st.initialized == 1,
           "init_cids full at ESE_MAX_ACTIVE_CLIENTS");
    EXPECT(do_ese_req(&st, 9999ULL, DIJUN_ESE_MSG_INIT, 0U, NULL, 0U, NULL) == DIJUN_SE_ERR_UNAVAILABLE,
           "overflow INIT fails closed UNAVAILABLE");
    EXPECT(st.init_ref_count == ESE_MAX_ACTIVE_CLIENTS && st.initialized == 1,
           "overflow INIT preserves refcount");
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        ese_reap_client_channels(&st, (uint64_t)(100U + i));
    }
    EXPECT(st.init_ref_count == 0U && st.initialized == 0,
           "reaping all active clients clears initialized=0");

    ese_state_destroy(&st);
    EXPECT(count_open_fds() == fd_before, "ese stage5a fd_delta == 0");
    printf("STAGE5A_ESE_LINKAGE pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

#else
#error "Define STAGE5A_PART_NFC or STAGE5A_PART_ESE"
#endif
