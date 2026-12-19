/* SPDX-License-Identifier: Apache-2.0
 * test_r8r5_pd_jeita_backoff.c - Regression suite for R8-r5 pd_jeita_guard fixes:
 *   1. w39_pd_jeita_ipc_accept_pending transient vs persistent error handling
 *   2. Real --daemon accept4 EACCES/EMFILE backoff (<= 5 calls in 500 ms, main loop alive)
 *   3. is_pd_adapter boolean/string parsing ("true"/"1"/"false"/"0")
 *   4. 5V PC USB-C (vmax_mv=4785, imax_ma=0) NOT synthesized to 18W vs real 9V/2A 18W
 *   5. W39_ADAPTER_SETTLE_STEP_MS = 1500 ms fast settle step
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                           \
    do {                                                                            \
        if (cond) {                                                                 \
            atomic_fetch_add(&g_pass, 1);                                           \
        } else {                                                                    \
            atomic_fetch_add(&g_fail, 1);                                           \
            fprintf(stderr, "[R8R5_PD_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        }                                                                           \
    } while (0)

static uint64_t mono_ms(void)
{
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[W39_PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        remove_tree(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static void seed_guard_sysroot(const char *sr)
{
    (void)w39_write_rel_fmt(sr, "/proc/uptime", "60.00 120.00\n");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "55\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "310\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4050000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/present", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/status", "Charging\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "256\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "0\n");
}

static void test_accept_pending_unit(const char *base)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pda_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp unit");
    if (!sr) return;
    seed_guard_sysroot(sr);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init");
    char sock_p[108];
    snprintf(sock_p, sizeof(sock_p), "%s/g.sock", sr);
    int lfd = w39_pd_jeita_ipc_listen_open(sock_p);
    TCHECK(lfd >= 0, "listen open");

    const int persist[] = { EACCES, EPERM, EMFILE, ENFILE, ENOMEM };
    for (size_t i = 0; i < sizeof(persist) / sizeof(persist[0]); ++i) {
        w39_guard_reset_test_accept4_calls();
        w39_guard_set_test_accept4_err(persist[i]);
        int rc = w39_pd_jeita_ipc_accept_pending(&ctx, lfd, 60000LL, 100000ULL, 8);
        TCHECK(rc == -persist[i], "persistent accept4 err returns -errno");
        TCHECK(w39_guard_get_test_accept4_calls() == 1ULL, "persistent err stops on 1st call");
    }

    w39_guard_reset_test_accept4_calls();
    w39_guard_set_test_accept4_err(EAGAIN);
    TCHECK(w39_pd_jeita_ipc_accept_pending(&ctx, lfd, 60000LL, 100000ULL, 8) == 0, "EAGAIN returns 0");
    TCHECK(w39_guard_get_test_accept4_calls() == 1ULL, "EAGAIN stops on 1st call");

    w39_guard_reset_test_accept4_calls();
    w39_guard_set_test_accept4_err(EINTR);
    TCHECK(w39_pd_jeita_ipc_accept_pending(&ctx, lfd, 60000LL, 100000ULL, 4) == 0, "EINTR bounded returns 0");
    TCHECK(w39_guard_get_test_accept4_calls() == 16ULL, "EINTR capped at max_clients*4");

    w39_guard_reset_test_accept4_calls();
    w39_guard_set_test_accept4_err(ECONNABORTED);
    TCHECK(w39_pd_jeita_ipc_accept_pending(&ctx, lfd, 60000LL, 100000ULL, 4) == 0, "ECONNABORTED bounded returns 0");
    TCHECK(w39_guard_get_test_accept4_calls() == 16ULL, "ECONNABORTED capped at max_clients*4");

    w39_guard_set_test_accept4_err(0);
    close(lfd);
    unlink(sock_p);
    w39_guard_destroy(&ctx);
    remove_tree(sr);
}

static void test_daemon_backoff(const char *daemon_bin, const char *base, int err_num, const char *label)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pdd_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp daemon");
    if (!sr) return;
    seed_guard_sysroot(sr);

    char sock_p[108];
    char cnt_p[256];
    snprintf(sock_p, sizeof(sock_p), "%s/ipc.sock", sr);
    snprintf(cnt_p, sizeof(cnt_p), "%s/cnt.txt", sr);

    int out_pipe[2] = {-1, -1};
    TCHECK(pipe(out_pipe) == 0, "pipe");
    char err_s[16];
    snprintf(err_s, sizeof(err_s), "%d", err_num);

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork daemon");
    if (pid == 0) {
        close(out_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(out_pipe[1]);
        execl(daemon_bin, daemon_bin,
              "--sysroot", sr,
              "--socket", sock_p,
              "--daemon",
              "--interval-ms", "100",
              "--json",
              "--test-accept-err", err_s,
              "--test-accept-count-file", cnt_p,
              (char *)NULL);
        _exit(127);
    }
    close(out_pipe[1]);
    int fl = fcntl(out_pipe[0], F_GETFL, 0);
    if (fl >= 0) fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);

    /* Wait for listening socket */
    uint64_t wait_start = mono_ms();
    int cfd = -1;
    while (mono_ms() - wait_start < 3000ULL) {
        struct stat st;
        if (stat(sock_p, &st) == 0) {
            cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            struct sockaddr_un sun;
            memset(&sun, 0, sizeof(sun));
            sun.sun_family = AF_UNIX;
            snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_p);
            if (cfd >= 0 && (connect(cfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 ||
                             errno == EINPROGRESS || errno == EAGAIN)) {
                break;
            }
            if (cfd >= 0) { close(cfd); cfd = -1; }
        }
        struct timespec ts = {0, 10000000L};
        nanosleep(&ts, NULL);
    }
    TCHECK(cfd >= 0, "connected client to keep POLLIN asserted");

    /* Run for 500 ms counting JSON snapshot lines */
    uint64_t t0 = mono_ms();
    int json_lines = 0;
    char rbuf[4096];
    while (mono_ms() - t0 < 500ULL) {
        uint64_t rem = 500ULL - (mono_ms() - t0);
        struct pollfd pfd = { .fd = out_pipe[0], .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, (int)rem) > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = read(out_pipe[0], rbuf, sizeof(rbuf));
            if (n > 0) {
                for (ssize_t i = 0; i < n; ++i) {
                    if (rbuf[i] == '\n') json_lines++;
                }
            }
        }
    }

    kill(pid, SIGTERM);
    int status = 0;
    uint64_t k0 = mono_ms();
    pid_t wp = 0;
    while (mono_ms() - k0 < 3000ULL) {
        wp = waitpid(pid, &status, WNOHANG);
        if (wp == pid) break;
        struct timespec ts = {0, 10000000L};
        nanosleep(&ts, NULL);
    }
    if (wp != pid) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    if (cfd >= 0) close(cfd);
    close(out_pipe[0]);

    char cbuf[64] = {0};
    int rrc = w39_read_text(cnt_p, cbuf, sizeof(cbuf), NULL);
    uint64_t calls = (rrc == W39_OK) ? strtoull(cbuf, NULL, 10) : 999999ULL;
    printf("[R8R5_PD_DAEMON] %s: accept4_calls=%llu json_lines=%d\n",
           label, (unsigned long long)calls, json_lines);
    TCHECK(rrc == W39_OK, "daemon wrote accept4 count file on SIGTERM");
    TCHECK(calls >= 1ULL && calls <= 5ULL, "daemon accept4 calls in 500ms <= 5");
    TCHECK(json_lines >= 2, "daemon main loop kept emitting JSON snapshots");

    remove_tree(sr);
}

static int run_single_adapter_case(const char *base, const char *is_pd, const char *real_type,
                                   const char *vmax, const char *imax)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pdc_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp adapter");
    if (!sr) return -1;
    seed_guard_sysroot(sr);
    if (is_pd) (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", "%s", is_pd);
    if (real_type) (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/real_type", "%s", real_type);
    if (vmax) (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/voltage_max", "%s", vmax);
    if (imax) (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/current_max", "%s", imax);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init case");
    TCHECK(w39_guard_step(&ctx, 60000LL, 100000ULL, &snap) == W39_OK, "guard step case");
    int max_w = snap.adapter_max_w;
    w39_guard_destroy(&ctx);
    remove_tree(sr);
    return max_w;
}

static void test_bool_and_5v_pc_and_settle(const char *base)
{
    /* Boolean parsing applies only on wired plug edge when real_type is Unknown/none/empty */
    TCHECK(run_single_adapter_case(base, "true\n", "Unknown\n", NULL, NULL) == 18, "is_pd_adapter=true -> 18W");
    TCHECK(run_single_adapter_case(base, "1\n", "none\n", NULL, NULL) == 18, "is_pd_adapter=1 -> 18W");
    TCHECK(run_single_adapter_case(base, "TRUE\r\n", NULL, NULL, NULL) == 18, "is_pd_adapter=TRUE -> 18W");
    TCHECK(run_single_adapter_case(base, "false\n", "Unknown\n", NULL, NULL) == 0, "is_pd_adapter=false -> 0W");
    TCHECK(run_single_adapter_case(base, "0\n", "Unknown\n", NULL, NULL) == 0, "is_pd_adapter=0 -> 0W");
    TCHECK(run_single_adapter_case(base, "maybe\n", "Unknown\n", NULL, NULL) == 0, "is_pd_adapter=maybe -> 0W");

    /* P1-12: Non-PD (SDP/DCP/QC) and pure-wireless paths must NEVER read is_pd_adapter */
    const char *non_pd_types[] = { "USB\n", "USB_SDP\n", "USB_DCP\n", "DCP\n", "QC2\n", "QC3\n", "HVDCP_3\n" };
    for (size_t i = 0; i < sizeof(non_pd_types) / sizeof(non_pd_types[0]); ++i) {
        w39_guard_reset_test_is_pd_reads();
        int mw = run_single_adapter_case(base, "true\n", non_pd_types[i], NULL, NULL);
        TCHECK(w39_guard_get_test_is_pd_reads() == 0ULL, "P1-12 non-PD skips is_pd_adapter");
        TCHECK(mw == 0, "P1-12 non-PD does not synthesize 18W from unread is_pd_adapter");
    }

    /* Known PD real_type infers PD without reading is_pd_adapter (incl. USB_PD_DRP) */
    w39_guard_reset_test_is_pd_reads();
    TCHECK(run_single_adapter_case(base, "false\n", "USB_PD\n", NULL, NULL) == 18, "P1-12 USB_PD inferred -> 18W");
    TCHECK(run_single_adapter_case(base, "false\n", "USB_PD_DRP\n", NULL, NULL) == 18, "P2-8 USB_PD_DRP inferred -> 18W");
    TCHECK(run_single_adapter_case(base, "false\n", "usb_pd_drp\n", NULL, NULL) == 18, "P2-8 usb_pd_drp ci -> 18W");
    TCHECK(run_single_adapter_case(base, "false\n", "USB_PD_DRP\n", "5000000\n", "500000\n") == 0,
           "P2-8 USB_PD_DRP 5V/500mA not synthesized to 18W");
    TCHECK(w39_guard_get_test_is_pd_reads() == 0ULL, "P1-12/P2-8 USB_PD and USB_PD_DRP skip is_pd_adapter");

    /* P2-8: Dual wired+wireless online must NOT mix wireless sysfs V/I into wired is_low_5v_bus */
    {
        struct {
            const char *w_v;
            const char *w_i;
            const char *u_v;
            const char *u_i;
            int exp_w;
            const char *msg;
        } dual_cases[] = {
            { "5000000\n", "500000\n", NULL, NULL, 18, "P2-8 dual wls 5V/0.5A + usb missing -> 18W" },
            { "5000000\n", "500000\n", "9000000\n", "0\n", 18, "P2-8 dual wls 5V/0.5A + usb 9V -> 18W" },
            { "5000000\n", "500000\n", "5000000\n", "500000\n", 0, "P2-8 dual wls 5V/0.5A + usb 5V/0.5A -> 0W" },
            { "20000000\n", "2500000\n", "5000000\n", "500000\n", 50, "P2-8 dual wls 50W + usb 5V/0.5A -> 50W" },
        };
        for (size_t i = 0; i < sizeof(dual_cases) / sizeof(dual_cases[0]); ++i) {
            char dtmpl[256];
            snprintf(dtmpl, sizeof(dtmpl), "%s/pdd2_XXXXXX", base);
            char *dsr = mkdtemp(dtmpl);
            TCHECK(dsr != NULL, "mkdtemp dual");
            if (!dsr) continue;
            seed_guard_sysroot(dsr);
            (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/usb/online", "1\n");
            (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/wireless/online", "1\n");
            (void)w39_write_rel_fmt(dsr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD\n");
            (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/wireless/voltage_max", "%s", dual_cases[i].w_v);
            (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/wireless/current_max", "%s", dual_cases[i].w_i);
            if (dual_cases[i].u_v) {
                (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/usb/voltage_max", "%s", dual_cases[i].u_v);
            }
            if (dual_cases[i].u_i) {
                (void)w39_write_rel_fmt(dsr, "/sys/class/power_supply/usb/current_max", "%s", dual_cases[i].u_i);
            }
            w39_guard_config_t dcfg;
            memset(&dcfg, 0, sizeof(dcfg));
            snprintf(dcfg.sysroot, sizeof(dcfg.sysroot), "%s", dsr);
            dcfg.policy = W39_CHG_POLICY_DRP_DAILY;
            dcfg.requested_max_ma = W39_MAX_FASTCHG_MA;
            dcfg.revchg_request = -1;
            w39_guard_ctx_t dctx;
            w39_guard_snapshot_t dsnap;
            TCHECK(w39_guard_init(&dctx, &dcfg) == W39_OK, "dual init");
            TCHECK(w39_guard_step(&dctx, 60000LL, 100000ULL, &dsnap) == W39_OK, "dual step");
            TCHECK(dsnap.adapter_max_w == dual_cases[i].exp_w, dual_cases[i].msg);
            w39_guard_destroy(&dctx);
            remove_tree(dsr);
        }
    }

    /* Pure wireless skips is_pd_adapter even when real_type is Unknown */
    {
        char wtmpl[256];
        snprintf(wtmpl, sizeof(wtmpl), "%s/pdw_XXXXXX", base);
        char *wsr = mkdtemp(wtmpl);
        TCHECK(wsr != NULL, "mkdtemp wireless");
        if (wsr) {
            seed_guard_sysroot(wsr);
            (void)w39_write_rel_fmt(wsr, "/sys/class/power_supply/usb/online", "0\n");
            (void)w39_write_rel_fmt(wsr, "/sys/class/power_supply/wireless/online", "1\n");
            (void)w39_write_rel_fmt(wsr, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", "true\n");
            w39_guard_config_t wcfg;
            memset(&wcfg, 0, sizeof(wcfg));
            snprintf(wcfg.sysroot, sizeof(wcfg.sysroot), "%s", wsr);
            wcfg.policy = W39_CHG_POLICY_DRP_DAILY;
            wcfg.requested_max_ma = W39_MAX_FASTCHG_MA;
            wcfg.revchg_request = -1;
            w39_guard_ctx_t wctx;
            w39_guard_snapshot_t wsnap;
            TCHECK(w39_guard_init(&wctx, &wcfg) == W39_OK, "wls init");
            w39_guard_reset_test_is_pd_reads();
            TCHECK(w39_guard_step(&wctx, 60000LL, 100000ULL, &wsnap) == W39_OK, "wls step t0");
            TCHECK(w39_guard_step(&wctx, 61500LL, 101500ULL, &wsnap) == W39_OK, "wls step t+1.5s");
            TCHECK(w39_guard_get_test_is_pd_reads() == 0ULL, "P1-12 pure wireless skips is_pd_adapter");
            TCHECK(wsnap.adapter_max_w == 0, "P1-12 pure wireless does not synthesize wired 18W");
            w39_guard_destroy(&wctx);
            remove_tree(wsr);
        }
    }

    /* Unknown wired real_type reads is_pd_adapter only once on plug edge, not on 1500ms settle ticks */
    {
        char utmpl[256];
        snprintf(utmpl, sizeof(utmpl), "%s/pdu_XXXXXX", base);
        char *usr = mkdtemp(utmpl);
        TCHECK(usr != NULL, "mkdtemp unknown plug edge");
        if (usr) {
            seed_guard_sysroot(usr);
            (void)w39_write_rel_fmt(usr, "/sys/class/xm_power/charger/charger_common/real_type", "Unknown\n");
            (void)w39_write_rel_fmt(usr, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", "true\n");
            w39_guard_config_t ucfg;
            memset(&ucfg, 0, sizeof(ucfg));
            snprintf(ucfg.sysroot, sizeof(ucfg.sysroot), "%s", usr);
            ucfg.policy = W39_CHG_POLICY_DRP_DAILY;
            ucfg.requested_max_ma = W39_MAX_FASTCHG_MA;
            ucfg.revchg_request = -1;
            w39_guard_ctx_t uctx;
            w39_guard_snapshot_t usnap;
            TCHECK(w39_guard_init(&uctx, &ucfg) == W39_OK, "unk init");
            w39_guard_reset_test_is_pd_reads();
            TCHECK(w39_guard_step(&uctx, 60000LL, 100000ULL, &usnap) == W39_OK && usnap.adapter_max_w == 18,
                   "P1-12 unknown plug edge reads is_pd_adapter -> 18W");
            TCHECK(w39_guard_get_test_is_pd_reads() == 1ULL, "P1-12 unknown plug edge reads once");
            TCHECK(w39_guard_step(&uctx, 61500LL, 101500ULL, &usnap) == W39_OK && usnap.adapter_max_w == 18,
                   "P1-12 settle tick preserves 18W");
            TCHECK(w39_guard_step(&uctx, 63000LL, 103000ULL, &usnap) == W39_OK, "P1-12 settle tick 2");
            TCHECK(w39_guard_get_test_is_pd_reads() == 1ULL, "P1-12 settle ticks do not re-read is_pd_adapter");
            /* Unplug + replug re-arms edge read */
            (void)w39_write_rel_fmt(usr, "/sys/class/power_supply/usb/online", "0\n");
            TCHECK(w39_guard_step(&uctx, 64000LL, 104000ULL, &usnap) == W39_OK, "P1-12 unplug");
            (void)w39_write_rel_fmt(usr, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", "false\n");
            (void)w39_write_rel_fmt(usr, "/sys/class/power_supply/usb/online", "1\n");
            TCHECK(w39_guard_step(&uctx, 65000LL, 105000ULL, &usnap) == W39_OK && usnap.adapter_max_w == 0,
                   "P1-12 replug edge reads updated false -> 0W");
            TCHECK(w39_guard_get_test_is_pd_reads() == 2ULL, "P1-12 replug edge triggers 2nd read");
            w39_guard_destroy(&uctx);
            remove_tree(usr);
        }
    }

    /* 5V PC USB-C (0mA, 500mA, and bypass state) must NOT synthesize 18W */
    TCHECK(run_single_adapter_case(base, "true\n", "USB_PD\n", "4785000\n", "0\n") == 0,
           "5V PC 4785mV/0mA uV not synthesized to 18W");
    TCHECK(run_single_adapter_case(base, "true\n", "USB_PD\n", "4785\n", "0\n") == 0,
           "5V PC 4785mV/0mA mV not synthesized to 18W");
    TCHECK(run_single_adapter_case(base, "true\n", "USB_PD\n", "5000000\n", "500000\n") == 0,
           "5V PC 5000mV/500mA not synthesized to 18W");
    {
        char btmpl[256];
        snprintf(btmpl, sizeof(btmpl), "%s/pdb_XXXXXX", base);
        char *bsr = mkdtemp(btmpl);
        TCHECK(bsr != NULL, "mkdtemp bypass 5V");
        if (bsr) {
            seed_guard_sysroot(bsr);
            (void)w39_write_rel_fmt(bsr, "/sys/class/power_supply/battery/capacity", "85\n");
            (void)w39_write_rel_fmt(bsr, "/data/vendor/dijun/unattended_mode", "1\n");
            (void)w39_write_rel_fmt(bsr, "/sys/class/xm_power/charger/charger_common/real_type", "USB_PD\n");
            (void)w39_write_rel_fmt(bsr, "/sys/class/power_supply/usb/voltage_max", "5000000\n");
            (void)w39_write_rel_fmt(bsr, "/sys/class/power_supply/usb/current_max", "1500000\n");
            w39_guard_config_t bcfg;
            memset(&bcfg, 0, sizeof(bcfg));
            snprintf(bcfg.sysroot, sizeof(bcfg.sysroot), "%s", bsr);
            bcfg.policy = W39_CHG_POLICY_DRP_DAILY;
            bcfg.requested_max_ma = W39_MAX_FASTCHG_MA;
            bcfg.revchg_request = -1;
            w39_guard_ctx_t bctx;
            w39_guard_snapshot_t bsnap;
            TCHECK(w39_guard_init(&bctx, &bcfg) == W39_OK, "bypass 5V init");
            bctx.has_ipc_bypass_ctrl = true;
            bctx.ipc_bypass_ctrl = 1;
            TCHECK(w39_guard_step(&bctx, 60000LL, 100000ULL, &bsnap) == W39_OK, "bypass 5V step");
            TCHECK(bsnap.adapter_max_w == 0, "5V PC 5V/1.5A in bypass not synthesized to 18W");
            w39_guard_destroy(&bctx);
            remove_tree(bsr);
        }
    }
    /* Real 9V/2A PD adapter MUST still report 18W */
    TCHECK(run_single_adapter_case(base, "true\n", "USB_PD\n", "9000000\n", "2000000\n") == 18,
           "9V/2A PD adapter -> 18W");
    /* 9V/0mA (vmax >= 6000) still allows 18W fallback */
    TCHECK(run_single_adapter_case(base, "true\n", "USB_PD\n", "9000000\n", "0\n") == 18,
           "9V/0mA PD adapter -> 18W");

    /* Settle step reduced from 6000 ms to 1500 ms */
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pds_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp settle");
    if (!sr) return;
    seed_guard_sysroot(sr);
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "18\n");
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;
    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t snap;
    TCHECK(w39_guard_init(&ctx, &cfg) == W39_OK, "guard init settle");
    TCHECK(w39_guard_step(&ctx, 60000LL, 100000ULL, &snap) == W39_OK && snap.adapter_max_w == 18, "settle t0 18W");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/apdo_max", "90\n");
    TCHECK(w39_guard_step(&ctx, 61000LL, 101000ULL, &snap) == W39_OK && snap.adapter_max_w == 18, "settle t+1s cached 18W");
    TCHECK(w39_guard_step(&ctx, 61500LL, 101500ULL, &snap) == W39_OK && snap.adapter_max_w == 90, "settle t+1.5s refreshed 90W");
    w39_guard_destroy(&ctx);
    remove_tree(sr);

    /* Delayed 90W PD/PPS transition from initial USB_SDP 5V/500mA */
    {
        char stmpl[256];
        snprintf(stmpl, sizeof(stmpl), "%s/pd90_XXXXXX", base);
        char *sr2 = mkdtemp(stmpl);
        TCHECK(sr2 != NULL, "mkdtemp delayed 90w");
        if (sr2) {
            seed_guard_sysroot(sr2);
            (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/charger_common/real_type", "USB_SDP\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/power_supply/usb/voltage_max", "5000000\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/power_supply/usb/current_max", "500000\n");
            w39_guard_config_t cfg2;
            memset(&cfg2, 0, sizeof(cfg2));
            snprintf(cfg2.sysroot, sizeof(cfg2.sysroot), "%s", sr2);
            cfg2.policy = W39_CHG_POLICY_DRP_DAILY;
            cfg2.requested_max_ma = W39_MAX_FASTCHG_MA;
            cfg2.revchg_request = -1;
            w39_guard_ctx_t ctx2;
            w39_guard_snapshot_t snap2;
            TCHECK(w39_guard_init(&ctx2, &cfg2) == W39_OK, "delayed 90w init");
            TCHECK(w39_guard_step(&ctx2, 60000LL, 100000ULL, &snap2) == W39_OK && snap2.adapter_max_w == 0,
                   "delayed 90w t0 SDP 5V/500mA -> 0W");
            (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/typec/apdo_max", "90\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
            (void)w39_write_rel_fmt(sr2, "/sys/class/power_supply/usb/current_max", "4500000\n");
            TCHECK(w39_guard_step(&ctx2, 62000LL, 102000ULL, &snap2) == W39_OK && snap2.adapter_max_w == 90,
                   "delayed 90w t+2s PD_PPS -> 90W");
            w39_guard_destroy(&ctx2);
            remove_tree(sr2);
        }
    }
}

static void sleep_ms(uint64_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000ULL);
    ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    nanosleep(&ts, NULL);
}

static bool wait_sock_state(const char *sock_path, bool want_present, uint64_t timeout_ms)
{
    uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < timeout_ms) {
        struct stat st;
        int rc = lstat(sock_path, &st);
        if (want_present) {
            if (rc == 0 && S_ISSOCK(st.st_mode)) return true;
        } else {
            if (rc != 0 && errno == ENOENT) return true;
        }
        sleep_ms(10ULL);
    }
    return false;
}

static bool ipc_ping_ok(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return false;
    }
    const char req[] = "PING\n";
    ssize_t wr = send(fd, req, sizeof(req) - 1U, MSG_NOSIGNAL);
    char resp[64] = {0};
    ssize_t rd = (wr == (ssize_t)(sizeof(req) - 1U)) ? recv(fd, resp, sizeof(resp) - 1U, 0) : -1;
    close(fd);
    return rd > 0 && strncmp(resp, "OK PONG", 7) == 0;
}

static int stop_and_reap(pid_t pid)
{
    kill(pid, SIGTERM);
    int status = 0;
    uint64_t k0 = mono_ms();
    while (mono_ms() - k0 < 3000ULL) {
        if (waitpid(pid, &status, WNOHANG) == pid) return status;
        sleep_ms(10ULL);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return status;
}

static int drain_lines_nonblock(int fd)
{
    int lines = 0;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') lines++;
        }
    }
    return lines;
}

static int connect_nonblock_retry(const char *sock_path, uint64_t timeout_ms)
{
    uint64_t ws = mono_ms();
    while (mono_ms() - ws < timeout_ms) {
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            struct sockaddr_un sun;
            memset(&sun, 0, sizeof(sun));
            sun.sun_family = AF_UNIX;
            snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
            if (cfd >= 0 && (connect(cfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 ||
                             errno == EINPROGRESS || errno == EAGAIN)) {
                return cfd;
            }
            if (cfd >= 0) close(cfd);
        }
        sleep_ms(10ULL);
    }
    return -1;
}

static void test_daemon_fatal_revents(const char *daemon_bin, const char *base,
                                      int revents_mask, int accept_err,
                                      uint64_t exp_calls, const char *label)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pdf_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp fatal");
    if (!sr) return;
    seed_guard_sysroot(sr);

    char sock_p[108], cnt_p[256], err_p[256];
    snprintf(sock_p, sizeof(sock_p), "%s/ipc.sock", sr);
    snprintf(cnt_p, sizeof(cnt_p), "%s/cnt.txt", sr);
    snprintf(err_p, sizeof(err_p), "%s/err.log", sr);
    char rev_s[16], aerr_s[16], uid_s[24];
    snprintf(rev_s, sizeof(rev_s), "%d", revents_mask);
    snprintf(aerr_s, sizeof(aerr_s), "%d", accept_err);
    snprintf(uid_s, sizeof(uid_s), "%u", (unsigned)geteuid());

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork daemon fatal");
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDOUT_FILENO); close(devnull); }
        int efd = open(err_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (efd >= 0) { dup2(efd, STDERR_FILENO); close(efd); }
        execl(daemon_bin, daemon_bin,
              "--sysroot", sr,
              "--socket", sock_p,
              "--daemon",
              "--interval-ms", "100",
              "--allow-uid", uid_s,
              "--test-ipc-revents", rev_s,
              "--test-accept-err", aerr_s,
              "--test-ipc-reopen-ms", "400",
              "--test-accept-count-file", cnt_p,
              (char *)NULL);
        _exit(127);
    }

    TCHECK(wait_sock_state(sock_p, true, 3000ULL), "fatal revents initial socket ready");
    uint64_t t_trig = mono_ms();
    int cfd = connect_nonblock_retry(sock_p, 1500ULL);
    TCHECK(cfd >= 0, "fatal revents client connected");
    /* Dead socket must be safely unlinked immediately on fatal close */
    TCHECK(wait_sock_state(sock_p, false, 1500ULL), "P1-G1 dead socket unlinked on fatal close");
    if (cfd >= 0) { close(cfd); cfd = -1; }

    /* After backoff (>= 400 ms from trigger), daemon must automatically reopen ipc_lfd */
    bool reopened = wait_sock_state(sock_p, true, 3000ULL);
    uint64_t t_back = mono_ms();
    TCHECK(reopened, "P1-G1 ipc_lfd automatically reopened after backoff");
    TCHECK(t_back >= t_trig && (t_back - t_trig) >= 350ULL,
           "P1-G1 ipc_lfd reopen respected backoff without busy loop");

    if (accept_err == 0) {
        bool pinged = false;
        uint64_t p0 = mono_ms();
        while (mono_ms() - p0 < 1500ULL) {
            if (ipc_ping_ok(sock_p)) { pinged = true; break; }
            sleep_ms(15ULL);
        }
        TCHECK(pinged, "P1-G1 new client PING -> OK PONG after reopen");
        sleep_ms(50ULL);
    } else {
        /* Persistent fatal accept4 err: 2nd client triggers close+unlink again without spinning */
        int cfd2 = connect_nonblock_retry(sock_p, 1500ULL);
        TCHECK(cfd2 >= 0, "P1-G1 second client connected after reopen on fatal accept4");
        TCHECK(wait_sock_state(sock_p, false, 1500ULL), "P1-G1 second fatal accept4 unlinks socket");
        if (cfd2 >= 0) close(cfd2);
        sleep_ms(150ULL);
        struct stat st_after;
        TCHECK(lstat(sock_p, &st_after) != 0 && errno == ENOENT,
               "P1-G1 repeated fatal accept4 stays in doubled backoff");
    }

    (void)stop_and_reap(pid);
    struct stat st_exit;
    TCHECK(lstat(sock_p, &st_exit) != 0 && errno == ENOENT, "P1-G1 socket cleaned on exit");

    char cbuf[64] = {0}, ebuf[2048] = {0};
    int rrc = w39_read_text(cnt_p, cbuf, sizeof(cbuf), NULL);
    (void)w39_read_text(err_p, ebuf, sizeof(ebuf), NULL);
    uint64_t calls = (rrc == W39_OK) ? strtoull(cbuf, NULL, 10) : 999999ULL;
    printf("[R8R6_PD_FATAL] %s: accept4_calls=%llu reopen_dt_ms=%llu\n",
           label, (unsigned long long)calls, (unsigned long long)(t_back - t_trig));
    TCHECK(rrc == W39_OK && calls == exp_calls, "fatal revents/err exact accept4 call count");
    TCHECK(strstr(ebuf, "closing ipc_lfd") != NULL, "fatal revents/err logged closing ipc_lfd");
    TCHECK(strstr(ebuf, "listen fd reopened") != NULL, "P1-G1 logged listen fd reopened");
    remove_tree(sr);
}

static void test_daemon_ipc_reopen_keeps_deepsleep(const char *daemon_bin, const char *base)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pdds_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp deepsleep");
    if (!sr) return;
    seed_guard_sysroot(sr);
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/status", "Discharging\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");

    char sock_p[108], rev_s[16], uid_s[24];
    snprintf(sock_p, sizeof(sock_p), "%s/ipc.sock", sr);
    snprintf(rev_s, sizeof(rev_s), "%d", POLLIN | POLLERR);
    snprintf(uid_s, sizeof(uid_s), "%u", (unsigned)geteuid());

    int out_pipe[2] = {-1, -1};
    TCHECK(pipe(out_pipe) == 0, "deepsleep pipe");
    pid_t pid = fork();
    TCHECK(pid >= 0, "fork deepsleep");
    if (pid == 0) {
        close(out_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        close(out_pipe[1]);
        execl(daemon_bin, daemon_bin,
              "--sysroot", sr,
              "--socket", sock_p,
              "--daemon",
              "--interval-ms", "100",
              "--standby-interval-ms", "1200",
              "--json",
              "--allow-uid", uid_s,
              "--test-ipc-revents", rev_s,
              "--test-ipc-reopen-ms", "200",
              (char *)NULL);
        _exit(127);
    }
    close(out_pipe[1]);
    int fl = fcntl(out_pipe[0], F_GETFL, 0);
    if (fl >= 0) fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);

    int json_lines = 0;
    uint64_t t_start = mono_ms();
    while (mono_ms() - t_start < 3000ULL && json_lines == 0) {
        json_lines += drain_lines_nonblock(out_pipe[0]);
        if (json_lines == 0) sleep_ms(10ULL);
    }
    uint64_t t_step1 = mono_ms();
    TCHECK(json_lines >= 1, "deepsleep initial JSON snapshot emitted");

    int cfd = connect_nonblock_retry(sock_p, 1500ULL);
    TCHECK(cfd >= 0, "deepsleep client triggered POLLERR");
    TCHECK(wait_sock_state(sock_p, false, 1000ULL), "deepsleep dead socket unlinked");
    if (cfd >= 0) close(cfd);

    /* Wait past 200 ms reopen backoff (to ~600 ms) while well inside 1200 ms standby window */
    while (mono_ms() - t_step1 < 600ULL) {
        json_lines += drain_lines_nonblock(out_pipe[0]);
        sleep_ms(20ULL);
    }
    struct stat st_mid;
    TCHECK(lstat(sock_p, &st_mid) != 0 && errno == ENOENT,
           "P1-G1 reopen backoff (200ms) does NOT shorten 1200ms deep-sleep window");
    TCHECK(json_lines <= 2, "P1-G1 no spurious step wakeups during deep sleep");

    bool reopened = wait_sock_state(sock_p, true, 3000ULL);
    uint64_t t_back = mono_ms();
    TCHECK(reopened, "P1-G1 deep-sleep daemon reopens ipc_lfd on natural wake");
    TCHECK(t_back >= t_step1 && (t_back - t_step1) >= 1050ULL,
           "P1-G1 reopen waited for natural standby wake (>=1050ms)");
    TCHECK(ipc_ping_ok(sock_p), "P1-G1 deep-sleep reopened socket serves PING -> OK PONG");

    (void)stop_and_reap(pid);
    close(out_pipe[0]);
    struct stat st_end;
    TCHECK(lstat(sock_p, &st_end) != 0 && errno == ENOENT, "deepsleep socket cleaned on exit");
    remove_tree(sr);
}

static void test_daemon_exit_cleanup_when_closed(const char *daemon_bin, const char *base, bool create_regular_file)
{
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/pdex_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    TCHECK(sr != NULL, "mkdtemp exit cleanup");
    if (!sr) return;
    seed_guard_sysroot(sr);

    char sock_p[108], rev_s[16];
    snprintf(sock_p, sizeof(sock_p), "%s/ipc.sock", sr);
    snprintf(rev_s, sizeof(rev_s), "%d", POLLIN | POLLERR);

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork exit cleanup");
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDOUT_FILENO); dup2(devnull, STDERR_FILENO); close(devnull); }
        execl(daemon_bin, daemon_bin,
              "--sysroot", sr,
              "--socket", sock_p,
              "--daemon",
              "--interval-ms", "100",
              "--test-ipc-revents", rev_s,
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_nonblock_retry(sock_p, 3000ULL);
    TCHECK(cfd >= 0, "exit cleanup trigger connected");
    TCHECK(wait_sock_state(sock_p, false, 1500ULL), "exit cleanup socket unlinked before reopen");
    if (cfd >= 0) close(cfd);

    /* With default 15s backoff, ipc_lfd remains -1 when SIGTERM arrives */
    if (create_regular_file) {
        int rfd = open(sock_p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        TCHECK(rfd >= 0, "planted regular file at sock_path");
        if (rfd >= 0) close(rfd);
    } else {
        int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_p);
        TCHECK(sfd >= 0 && bind(sfd, (struct sockaddr *)&sun, sizeof(sun)) == 0,
               "planted stale AF_UNIX socket at sock_path");
        if (sfd >= 0) close(sfd);
    }

    (void)stop_and_reap(pid);
    struct stat st;
    int rc = lstat(sock_p, &st);
    if (create_regular_file) {
        TCHECK(rc == 0 && S_ISREG(st.st_mode), "P1-G1 exit does NOT unlink non-socket regular file");
    } else {
        TCHECK(rc != 0 && errno == ENOENT, "P1-G1 exit unlinks stale socket even when ipc_lfd < 0");
    }
    remove_tree(sr);
}

int main(int argc, char **argv)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";

    test_accept_pending_unit(base);
    test_bool_and_5v_pc_and_settle(base);
    if (argc >= 2 && argv[1][0] != '\0') {
        test_daemon_backoff(argv[1], base, EACCES, "EACCES");
        test_daemon_backoff(argv[1], base, EMFILE, "EMFILE");
        test_daemon_fatal_revents(argv[1], base, POLLIN | POLLERR, 0, 2ULL, "POLLIN|POLLERR");
        test_daemon_fatal_revents(argv[1], base, POLLIN | POLLHUP, 0, 2ULL, "POLLIN|POLLHUP");
        test_daemon_fatal_revents(argv[1], base, POLLIN | POLLNVAL, 0, 2ULL, "POLLIN|POLLNVAL");
        test_daemon_fatal_revents(argv[1], base, 0, EINVAL, 2ULL, "ACCEPT_EINVAL");
        test_daemon_ipc_reopen_keeps_deepsleep(argv[1], base);
        test_daemon_exit_cleanup_when_closed(argv[1], base, false);
        test_daemon_exit_cleanup_when_closed(argv[1], base, true);
    } else {
        fprintf(stderr, "Usage: %s <host_dijun_pd_jeita_guard>\n", argv[0]);
        return 2;
    }

    printf("R8R5_PD_JEITA_BACKOFF_SUMMARY pass=%d fail=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail));
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
