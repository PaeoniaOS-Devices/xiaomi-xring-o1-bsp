/* SPDX-License-Identifier: Apache-2.0
 * test_mod10_b1_chg_ir_nfc.c - MOD10 WS-B1 Comprehensive Unit, Boundary,
 * Adversarial & TSan Concurrency Test Suite.
 *
 * Compiled as 4 isolated translation units linked into one binary to avoid
 * static symbol collisions when including single-file daemons/kmod directly:
 *   - default (CORE): main + ConsumerIR + pd_jeita_guard + dijun_battery_ro
 *   - -DMOD10_PART_NFC: dijun_nfc_bridge.c (DIJUN_NFC_BRIDGE_NO_MAIN)
 *   - -DMOD10_PART_UDC: dijun_usb_udc_guard.c (DIJUN_USB_GUARD_UNIT_TEST)
 *   - -DMOD10_PART_KMOD: dijun_pps_smartfv_unlock.c (DIJUN_KMOD_HOST_TEST)
 *
 * Pure offline (offline). Never writes to /tmp when DIJUN_TEST_TMPDIR or TMPDIR is set.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern void mod10_record_check(bool cond, const char *file, int line, const char *msg);
extern int mod10_make_tempdir(char *out, size_t cap, const char *tag);
extern void mod10_remove_tree(const char *path);
extern int mod10_mkdir_p(const char *path);
extern int mod10_write_file_str(const char *path, const char *text);
extern int mod10_read_file_str(const char *path, char *buf, size_t cap);
extern int mod10_count_open_fds(void);
extern int64_t mod10_now_ms(void);

#define M10_CHECK(cond, msg) mod10_record_check((cond), __FILE__, __LINE__, (msg))

/* ========================================================================= */
#if defined(MOD10_PART_NFC)
/* ========================================================================= */

#define DIJUN_NFC_BRIDGE_NO_MAIN 1
#include "dijun_nfc_bridge.c"

struct nfc_tx_worker_arg {
    struct nfc_hw_owner *hw;
    int wfd;
    uint8_t tid_tag;
    int iters;
    int ok_count;
};

static void *nfc_tx_worker(void *arg)
{
    struct nfc_tx_worker_arg *a = (struct nfc_tx_worker_arg *)arg;
    uint8_t frame[16];
    for (int i = 0; i < a->iters; ++i) {
        memset(frame, (int)(0xA0U + a->tid_tag), sizeof(frame));
        frame[0] = 0x20U;
        frame[1] = a->tid_tag;
        frame[2] = 13U;
        frame[3] = (uint8_t)(i & 0xFF);
        int err = 0;
        ssize_t w = write_hw_nci_serialized(a->hw, a->wfd, frame, sizeof(frame), &err);
        if (w == (ssize_t)sizeof(frame)) {
            a->ok_count++;
        }
    }
    return NULL;
}

struct nfc_rx_eof_arg {
    struct nfc_hw_owner *hw;
    int rfd;
    int rc;
};

static void *nfc_rx_eof_worker(void *arg)
{
    struct nfc_rx_eof_arg *a = (struct nfc_rx_eof_arg *)arg;
    uint8_t buf[3] = {0};
    a->rc = read_exact_hw(a->rfd, buf, sizeof(buf), a->hw);
    return NULL;
}

void mod10_run_nfc_tests(void)
{
    int fd_before = mod10_count_open_fds();
    char tmp[320];
    M10_CHECK(mod10_make_tempdir(tmp, sizeof(tmp), "nfc") == 0, "nfc tempdir");

    /* 1. Canonical path & O_NOFOLLOW / FIFO safety */
    M10_CHECK(!nfc_path_is_canonical_safe(NULL), "nfc path null");
    M10_CHECK(!nfc_path_is_canonical_safe(""), "nfc path empty");
    M10_CHECK(!nfc_path_is_canonical_safe("relative/path"), "nfc path relative");
    M10_CHECK(!nfc_path_is_canonical_safe("/data//vendor/nfc"), "nfc path double slash");
    M10_CHECK(!nfc_path_is_canonical_safe("/data/./vendor/nfc"), "nfc path dot seg");
    M10_CHECK(!nfc_path_is_canonical_safe("/data/../etc/passwd"), "nfc path dotdot");
    M10_CHECK(!nfc_path_is_canonical_safe("/data/vendor/"), "nfc path trailing slash");
    M10_CHECK(nfc_path_is_canonical_safe("/data/vendor/dijun/nfc.log"), "nfc path valid");

    char reg_p[384], sym_p[384], fifo_p[384], dir_p[384];
    snprintf(reg_p, sizeof(reg_p), "%s/reg.log", tmp);
    snprintf(sym_p, sizeof(sym_p), "%s/sym.log", tmp);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo.log", tmp);
    snprintf(dir_p, sizeof(dir_p), "%s/subdir", tmp);
    M10_CHECK(mod10_write_file_str(reg_p, "hello\n") == 0, "nfc create reg");
    M10_CHECK(symlink(reg_p, sym_p) == 0, "nfc create symlink");
    M10_CHECK(mkfifo(fifo_p, 0600) == 0, "nfc create fifo");
    M10_CHECK(mkdir(dir_p, 0755) == 0, "nfc create dir");

    int rfd = nfc_open_reg_nofollow(reg_p, O_RDONLY, 0644);
    M10_CHECK(rfd >= 0, "nfc open reg ok");
    if (rfd >= 0) close(rfd);
    M10_CHECK(nfc_open_reg_nofollow(sym_p, O_RDONLY, 0644) < 0, "nfc reject symlink");
    int64_t t0 = mod10_now_ms();
    M10_CHECK(nfc_open_reg_nofollow(fifo_p, O_RDONLY, 0644) < 0, "nfc reject fifo nonblock");
    M10_CHECK(nfc_open_reg_nofollow(fifo_p, O_WRONLY, 0644) < 0, "nfc reject fifo wr nonblock");
    M10_CHECK((mod10_now_ms() - t0) < 200, "nfc fifo open did not block");
    M10_CHECK(nfc_open_reg_nofollow(dir_p, O_RDONLY, 0644) < 0, "nfc reject dir");

    /* ensure_hw_opened must reject symlink/FIFO/bad path without blocking */
    struct bridge_cfg bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.dev_path = fifo_p;
    struct nfc_hw_owner hw;
    memset(&hw, 0, sizeof(hw));
    hw.cfg = &bcfg;
    hw.dev_fd = -1;
    hw.nci_cli_fd = -1;
    pthread_mutex_init(&hw.cli_tx_lock, NULL);
    pthread_mutex_init(&hw.dev_tx_lock, NULL);
    pthread_mutex_init(&hw.state_lock, NULL);
    pthread_mutex_init(&hw.post_init_mu, NULL);
    pthread_cond_init(&hw.post_init_cv, NULL);

    t0 = mod10_now_ms();
    M10_CHECK(ensure_hw_opened(&hw, true) != 0, "nfc ensure_hw_opened rejects fifo");
    M10_CHECK((mod10_now_ms() - t0) < 200, "nfc ensure_hw_opened fifo nonblock");
    bcfg.dev_path = sym_p;
    M10_CHECK(ensure_hw_opened(&hw, true) != 0, "nfc ensure_hw_opened rejects symlink");
    char dbl_p[384];
    snprintf(dbl_p, sizeof(dbl_p), "%s//reg.log", tmp);
    bcfg.dev_path = dbl_p;
    M10_CHECK(ensure_hw_opened(&hw, true) != 0, "nfc ensure_hw_opened rejects double slash");

    /* Verify stale errno does not leak when nfc_open_reg_nofollow rejects a FIFO */
    errno = EACCES;
    M10_CHECK(nfc_open_reg_nofollow(fifo_p, O_RDONLY, 0) < 0 && errno == EINVAL,
              "nfc_open_reg_nofollow sets exact errno=EINVAL on FIFO (no stale errno)");

    /* 2. 0x61 0x21 RF PLL unlock natural exponential backoff (2->4->8->16->32->60s)
     *    + natural 60s window circuit breaker (5 rearms in 30s -> #6 opens breaker!) */
    struct nfc_pll_guard_state pg;
    memset(&pg, 0, sizeof(pg));
    bool opened = false;
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 1000, &opened) && !opened, "pll rearm #1 at 1s");
    M10_CHECK(pg.backoff_ms == 2000 && pg.window_rearms == 1U, "pll rearm #1 keeps 2s initial wait");
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 2999, &opened), "pll suppressed before 2s");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 3000, &opened) && !opened, "pll rearm #2 at 3s (+2s)");
    M10_CHECK(pg.backoff_ms == 4000 && pg.window_rearms == 2U, "pll backoff 2s->4s");
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 6999, &opened), "pll suppressed before 4s");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 7000, &opened) && !opened, "pll rearm #3 at 7s (+4s)");
    M10_CHECK(pg.backoff_ms == 8000 && pg.window_rearms == 3U, "pll backoff 4s->8s");
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 14999, &opened), "pll suppressed before 8s");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 15000, &opened) && !opened, "pll rearm #4 at 15s (+8s)");
    M10_CHECK(pg.backoff_ms == 16000 && pg.window_rearms == 4U, "pll backoff 8s->16s");
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 30999, &opened), "pll suppressed before 16s");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 31000, &opened) && !opened, "pll rearm #5 at 31s (+16s)");
    M10_CHECK(pg.backoff_ms == 32000 && pg.window_rearms == 5U, "pll backoff 16s->32s");
    /* Natural circuit-breaker trip on #6 inside same 60s window [1000, 61000) without mutating backoff */
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 35000, &opened) && opened,
              "pll #6 at 35s naturally opens 60s circuit breaker");
    /* Adversarial delayed healthy frame regression: >5s after last_rearm (31000),
     * while suppressed 0x61 0x21 arrived at 37000 -> healthy frame at 37100 MUST NOT reset! */
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 37000, &opened) && !opened,
              "pll suppressed during open circuit updates last_6121_ms");
    M10_CHECK(!nfc_pll_guard_can_reset_on_healthy(&pg, 37100),
              "pll delayed healthy frame during active storm MUST NOT reset breaker");
    M10_CHECK(!nfc_pll_guard_can_reset_on_healthy(&pg, 41999),
              "pll healthy frame at +4999ms since last 6121 still blocked");
    M10_CHECK(nfc_pll_guard_can_reset_on_healthy(&pg, 42000),
              "pll healthy frame at +5000ms after quiet storm allowed to reset");
    /* 5000 rapid 0x61 0x21 frames in same open window [1000, 61000) all suppressed */
    uint32_t storm_allowed = 0;
    for (int i = 0; i < 5000; ++i) {
        if (nfc_pll_guard_should_rearm(&pg, 37200 + (int64_t)i * 4, &opened)) {
            storm_allowed++;
        }
    }
    M10_CHECK(storm_allowed == 0U, "pll 5000-frame storm completely suppressed");
    /* Next window: still obeys 32s backoff from 31000 -> suppressed at 62999, allowed at 63000 -> 60s cap */
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 62999, &opened), "pll suppressed before 32s in next window");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 63000, &opened) && !opened, "pll rearm #6 at 63s (+32s)");
    M10_CHECK(pg.backoff_ms == 60000, "pll backoff capped at 60s");
    M10_CHECK(!nfc_pll_guard_should_rearm(&pg, 122999, &opened), "pll suppressed before 60s cap");
    M10_CHECK(nfc_pll_guard_should_rearm(&pg, 123000, &opened) && !opened, "pll rearm #7 at 123s (+60s)");
    M10_CHECK(pg.backoff_ms == 60000, "pll backoff remains capped at 60s");
    /* Reset after genuine >=5s quiet recovery restores immediate rearm + 2s min backoff */
    nfc_pll_guard_reset(&pg);
    M10_CHECK(pg.backoff_ms == NFC_PLL_REARM_MIN_MS && pg.window_rearms == 0U &&
              pg.last_rearm_ms == 0LL && pg.last_6121_ms == 0LL,
              "pll reset restores clean 2s min backoff & clears timestamps");

    /* 3. nfc_dev_flush EOF bounded exponential backoff sequence */
    const unsigned int expected_bo[] = { 2, 4, 8, 16, 32, 64, 128, 250, 250 };
    unsigned int bo = 0;
    for (size_t i = 0; i < sizeof(expected_bo) / sizeof(expected_bo[0]); ++i) {
        bo = nfc_next_backoff_ms(bo, NFC_EOF_BACKOFF_MIN_MS, NFC_EOF_BACKOFF_MAX_MS);
        M10_CHECK(bo == expected_bo[i], "nfc EOF exponential backoff step");
    }

    /* read_exact_hw stays alive on EOF (nfc_dev_flush) with bounded backoff, exits on stop */
    int eof_pipe[2];
    M10_CHECK(pipe(eof_pipe) == 0, "nfc eof pipe");
    close(eof_pipe[1]);
    __atomic_store_n(&hw.running, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&hw.spurious_eof_count, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_stop, 0, __ATOMIC_RELEASE);
    struct nfc_rx_eof_arg earg = { .hw = &hw, .rfd = eof_pipe[0], .rc = 0 };
    pthread_t etid;
    M10_CHECK(pthread_create(&etid, NULL, nfc_rx_eof_worker, &earg) == 0, "nfc eof thread");
    usleep(80000); /* 80ms: 2+4+8+16+32=62ms -> ~5..7 EOF reads, NOT 40+ spin reads! */
    uint32_t eofs = __atomic_load_n(&hw.spurious_eof_count, __ATOMIC_ACQUIRE);
    M10_CHECK(eofs >= 2U && eofs <= 15U, "nfc eof bounded backoff prevents spin storm");
    __atomic_store_n(&hw.running, 0, __ATOMIC_RELEASE);
    pthread_join(etid, NULL);
    M10_CHECK(earg.rc == -1, "nfc eof cleanly stops when running=0");
    close(eof_pipe[0]);

    /* 4. Non-blocking slow-client timeout in read_full_timeout */
    int sp[2];
    M10_CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
              "nfc socketpair");
    uint8_t partial = 0x5AU;
    M10_CHECK(write(sp[1], &partial, 1) == 1, "nfc send 1 byte partial");
    uint8_t rxbuf[16];
    t0 = mod10_now_ms();
    int rrc = read_full_timeout(sp[0], rxbuf, sizeof(rxbuf), 60);
    int64_t elapsed = mod10_now_ms() - t0;
    M10_CHECK(rrc == -1, "nfc slow client partial read times out");
    M10_CHECK(elapsed >= 45 && elapsed < 500, "nfc slow client timeout bounded");
    close(sp[0]);
    close(sp[1]);

    /* 5. SO_PEERCRED strict validation (truncation / pid<=0 / uid=-1 / unauth UID) */
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    cred.pid = 1234;
    cred.uid = UID_ROOT;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) == 0, "nfc cred root ok");
    cred.uid = DIJUN_UID_SYSTEM;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) == 0, "nfc cred system ok");
    cred.uid = DIJUN_UID_NFC_HOST;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) == 0, "nfc cred nfc_host ok");
    cred.uid = 2000U;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject shell 2000");
    cred.uid = 20020054U;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject app uid");
    cred.uid = (uid_t)-1;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject uid -1");
    cred.uid = UID_ROOT;
    cred.pid = 0;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject pid 0");
    cred.pid = -5;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject pid < 0");
    cred.pid = 1234;
    M10_CHECK(check_peer_cred_values(0, sizeof(cred) - 4, &cred, &bcfg) != 0, "nfc cred reject truncated clen");
    M10_CHECK(check_peer_cred_values(-1, sizeof(cred), &cred, &bcfg) != 0, "nfc cred reject gs_rc != 0");
    M10_CHECK(check_peer_cred_values(0, sizeof(cred), NULL, &bcfg) != 0, "nfc cred reject null");

    /* 6. Adversarial: interleaved 61 21 + 60 07 / 61 0a frames over real hw_rx_thread pipe
     *    MUST NOT bypass the 60s circuit breaker or reset exponential backoff (<5s stability). */
    {
        int rxp[2];
        int tx_sink[2];
        M10_CHECK(pipe(rxp) == 0 && pipe(tx_sink) == 0, "nfc storm pipes");
        struct nfc_hw_owner shw;
        memset(&shw, 0, sizeof(shw));
        struct bridge_cfg scfg;
        memset(&scfg, 0, sizeof(scfg));
        shw.cfg = &scfg;
        shw.dev_fd = rxp[0];
        shw.nci_cli_fd = -1;
        shw.running = 1;
        pthread_mutex_init(&shw.cli_tx_lock, NULL);
        pthread_mutex_init(&shw.dev_tx_lock, NULL);
        pthread_mutex_init(&shw.state_lock, NULL);
        pthread_mutex_init(&shw.post_init_mu, NULL);
        pthread_cond_init(&shw.post_init_cv, NULL);
        /* Use socketpair so hw_rx_thread can both read incoming NTFs and write PLL rearm CMD */
        close(rxp[0]); close(rxp[1]); close(tx_sink[0]); close(tx_sink[1]);
        int hsp[2];
        M10_CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hsp) == 0, "nfc hw socketpair");
        shw.dev_fd = hsp[0];
        pthread_t rxt;
        M10_CHECK(pthread_create(&rxt, NULL, hw_rx_thread, &shw) == 0, "nfc spawn hw_rx_thread");
        /* Rapidly interleave 20x (61 21 01 00) + (60 07 01 E1) + (61 0A 01 00) within <50ms */
        const uint8_t ntf_6121[4] = { 0x61U, 0x21U, 0x01U, 0x00U };
        const uint8_t ntf_6007[4] = { 0x60U, 0x07U, 0x01U, 0xE1U };
        const uint8_t ntf_610a[4] = { 0x61U, 0x0AU, 0x01U, 0x00U };
        for (int i = 0; i < 20; ++i) {
            (void)write(hsp[1], ntf_6121, sizeof(ntf_6121));
            (void)write(hsp[1], ntf_6007, sizeof(ntf_6007));
            (void)write(hsp[1], ntf_610a, sizeof(ntf_610a));
        }
        usleep(60000);
        __atomic_store_n(&shw.running, 0, __ATOMIC_RELEASE);
        shutdown(hsp[1], SHUT_RDWR);
        pthread_join(rxt, NULL);
        /* Within 60ms (<2s backoff), only the VERY FIRST 0x61 0x21 may rearm PLL! */
        pthread_mutex_lock(&shw.state_lock);
        uint32_t total_r = shw.pll_guard.total_rearms;
        uint32_t supp_r = shw.pll_guard.suppressed_rearms;
        pthread_mutex_unlock(&shw.state_lock);
        uint32_t seen_6121 = __atomic_load_n(&shw.rf_ntf_6121_count, __ATOMIC_ACQUIRE);
        M10_CHECK(seen_6121 == 20U, "nfc hw_rx_thread absorbed all 20x 0x61 0x21 frames");
        M10_CHECK(total_r == 1U && supp_r == 19U,
                  "nfc interleaved 60 07 / 61 0A cannot bypass 0x61 0x21 backoff");
        close(hsp[0]);
        close(hsp[1]);
        pthread_cond_destroy(&shw.post_init_cv);
        pthread_mutex_destroy(&shw.post_init_mu);
        pthread_mutex_destroy(&shw.state_lock);
        pthread_mutex_destroy(&shw.dev_tx_lock);
        pthread_mutex_destroy(&shw.cli_tx_lock);
    }

    /* 7. TSan concurrent serialized NCI TX integrity (4 writer threads) */
    int txp[2];
    M10_CHECK(pipe(txp) == 0, "nfc tx pipe");
    struct nfc_tx_worker_arg wargs[4];
    pthread_t wtids[4];
    const int kPerThread = 64;
    for (int i = 0; i < 4; ++i) {
        wargs[i].hw = &hw;
        wargs[i].wfd = txp[1];
        wargs[i].tid_tag = (uint8_t)i;
        wargs[i].iters = kPerThread;
        wargs[i].ok_count = 0;
        M10_CHECK(pthread_create(&wtids[i], NULL, nfc_tx_worker, &wargs[i]) == 0, "nfc tx thread create");
    }
    int total_frames = 4 * kPerThread;
    int intact_frames = 0;
    uint8_t rf[16];
    for (int f = 0; f < total_frames; ++f) {
        size_t got = 0;
        while (got < sizeof(rf)) {
            ssize_t n = read(txp[0], rf + got, sizeof(rf) - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        if (got == sizeof(rf) && rf[0] == 0x20U && rf[1] < 4U && rf[2] == 13U) {
            uint8_t fill = (uint8_t)(0xA0U + rf[1]);
            bool ok = true;
            for (size_t k = 4; k < sizeof(rf); ++k) {
                if (rf[k] != fill) ok = false;
            }
            if (ok) intact_frames++;
        }
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(wtids[i], NULL);
        M10_CHECK(wargs[i].ok_count == kPerThread, "nfc tx worker wrote all frames");
    }
    M10_CHECK(intact_frames == total_frames, "nfc serialized tx zero frame interleaving");
    close(txp[0]);
    close(txp[1]);

    pthread_cond_destroy(&hw.post_init_cv);
    pthread_mutex_destroy(&hw.post_init_mu);
    pthread_mutex_destroy(&hw.state_lock);
    pthread_mutex_destroy(&hw.dev_tx_lock);
    pthread_mutex_destroy(&hw.cli_tx_lock);
    mod10_remove_tree(tmp);
    M10_CHECK(mod10_count_open_fds() == fd_before, "nfc fd_delta == 0");
}

/* ========================================================================= */
#elif defined(MOD10_PART_UDC)
/* ========================================================================= */

#define DIJUN_USB_GUARD_UNIT_TEST 1
#include "dijun_usb_udc_guard.c"

static int udc_stub_hdc_on(void *ctx, const char *root) { (void)ctx; (void)root; return 1; }
static int udc_stub_hdc_off(void *ctx, const char *root) { (void)ctx; (void)root; return 0; }
static int udc_stub_desktop_yes(void *ctx, const char *root) { (void)ctx; (void)root; return 1; }
static int udc_stub_desktop_no(void *ctx, const char *root) { (void)ctx; (void)root; return 0; }
static int udc_stub_func_none(void *ctx, const char *root) { (void)ctx; (void)root; return USB_FUNC_NONE; }
static int udc_stub_func_ncm(void *ctx, const char *root) { (void)ctx; (void)root; return USB_FUNC_NCM; }
static uint64_t udc_stub_uptime_60s(void *ctx, const char *root) { (void)ctx; (void)root; return 60000ULL; }
static uint64_t udc_stub_uptime_5s(void *ctx, const char *root) { (void)ctx; (void)root; return 5000ULL; }
static uint64_t udc_stub_now(void *ctx) { return *(uint64_t *)ctx; }

static void udc_setup_gadget_root(const char *root, char *gdir, size_t gcap)
{
    char p[512];
    snprintf(gdir, gcap, "%s/config/usb_gadget/g1", root);
    snprintf(p, sizeof(p), "%s/configs/b.1", gdir);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/configs/c.1", gdir);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/functions/ffs.hdc", gdir);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/functions/acm.usb0", gdir);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/UDC", gdir);
    mod10_write_file_str(p, "\n");
    snprintf(p, sizeof(p), "%s/sys/class/udc/e1ac0000.dwc3", root);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/sys/class/udc/e1ac0000.dwc3/state", root);
    mod10_write_file_str(p, "powered\n");
    snprintf(p, sizeof(p), "%s/dev/usb-ffs/hdc", root);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/dev/usb-ffs/hdc/ep1", root);
    mod10_write_file_str(p, "");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb", root);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", root);
    mod10_write_file_str(p, "1\n");
    snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1", root);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1/state", root);
    mod10_write_file_str(p, "USB=0\nUSB-HOST=0\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", root);
    mod10_mkdir_p(p);
}

void mod10_run_udc_tests(void)
{
    int fd_before = mod10_count_open_fds();
    char tmp[320], gdir[384], p[512], tgt[512];
    M10_CHECK(mod10_make_tempdir(tmp, sizeof(tmp), "udc") == 0, "udc tempdir");
    udc_setup_gadget_root(tmp, gdir, sizeof(gdir));

    /* 1. USB-D5: ncm.gs7 > ncm.usb0 > rndis.rn0 resolution & unlink cleanup */
    bool rndis_fb = false;
    snprintf(p, sizeof(p), "%s/functions/rndis.rn0", gdir);
    mod10_mkdir_p(p);
    const char *en = resolve_extra_func_name(gdir, USB_FUNC_NCM, &rndis_fb);
    M10_CHECK(en && strcmp(en, "rndis.rn0") == 0 && rndis_fb, "udc ncm fallback to rndis.rn0");

    snprintf(p, sizeof(p), "%s/functions/ncm.usb0", gdir);
    mod10_mkdir_p(p);
    rndis_fb = true;
    en = resolve_extra_func_name(gdir, USB_FUNC_NCM, &rndis_fb);
    M10_CHECK(en && strcmp(en, "ncm.usb0") == 0 && !rndis_fb, "udc ncm prefers ncm.usb0 over rndis");

    snprintf(p, sizeof(p), "%s/functions/ncm.gs7", gdir);
    mod10_mkdir_p(p);
    en = resolve_extra_func_name(gdir, USB_FUNC_NCM, &rndis_fb);
    M10_CHECK(en && strcmp(en, "ncm.gs7") == 0 && !rndis_fb, "udc USB-D5 prefers ncm.gs7");

    snprintf(tgt, sizeof(tgt), "%s/functions/ncm.gs7", gdir);
    snprintf(p, sizeof(p), "%s/configs/b.1/ncm.gs7", gdir);
    M10_CHECK(symlink(tgt, p) == 0, "udc link b.1/ncm.gs7");
    M10_CHECK(extra_func_links_match(gdir, USB_FUNC_NCM, &rndis_fb) && !rndis_fb,
              "udc extra_func_links_match ncm.gs7");
    snprintf(p, sizeof(p), "%s/configs/c.1/ncm.gs7", gdir);
    M10_CHECK(symlink(tgt, p) == 0, "udc link c.1/ncm.gs7");
    unlink_all_extra_func_links(gdir);
    snprintf(p, sizeof(p), "%s/configs/b.1/ncm.gs7", gdir);
    M10_CHECK(!path_exists(p), "udc unlink b.1/ncm.gs7");
    snprintf(p, sizeof(p), "%s/configs/c.1/ncm.gs7", gdir);
    M10_CHECK(!path_exists(p), "udc unlink c.1/ncm.gs7");

    /* 2. f1 -> functions/ffs.hdc must NOT be classified or unlinked as ACM */
    char f1[512], acm_l[512], ffs_l[512];
    bool has_acm = false, has_ffs = false;
    snprintf(f1, sizeof(f1), "%s/configs/b.1/f1", gdir);
    snprintf(tgt, sizeof(tgt), "%s/functions/ffs.hdc", gdir);
    M10_CHECK(symlink(tgt, f1) == 0, "udc link f1 -> ffs.hdc");
    resolve_gadget_func_links(gdir, acm_l, sizeof(acm_l), &has_acm, ffs_l, sizeof(ffs_l), &has_ffs);
    M10_CHECK(!has_acm && has_ffs, "udc f1->ffs.hdc is FFS not ACM");
    unlink_all_acm_links(gdir);
    M10_CHECK(path_exists(f1), "udc unlink_all_acm_links preserves f1->ffs.hdc");
    unlink(f1);

    snprintf(tgt, sizeof(tgt), "%s/functions/acm.usb0", gdir);
    M10_CHECK(symlink(tgt, f1) == 0, "udc link f1 -> acm.usb0");
    resolve_gadget_func_links(gdir, acm_l, sizeof(acm_l), &has_acm, ffs_l, sizeof(ffs_l), &has_ffs);
    M10_CHECK(has_acm && !has_ffs, "udc f1->acm.usb0 is ACM not FFS");
    unlink_all_acm_links(gdir);
    M10_CHECK(!path_exists(f1), "udc unlink_all_acm_links removes f1->acm.usb0");

    /* Re-attach ffs.hdc for pure charger polling test */
    snprintf(p, sizeof(p), "%s/configs/b.1/ffs.hdc", gdir);
    snprintf(tgt, sizeof(tgt), "%s/functions/ffs.hdc", gdir);
    M10_CHECK(symlink(tgt, p) == 0, "udc link ffs.hdc");

    /* 3. Pure wall charger NEVER triggers UDC rebind pulse or force_role=2 */
    const char *const kPureTypes[] = {
        "DCP", "USB_DCP", "FLOAT", "HVDCP", "USB_HVDCP_3", "QC3",
        "PPS", "PD_PPS", "USB_PD_PPS", "PD_VERIFY", "PD", "USB_PD"
    };
    const char *const kStates[] = { "powered", "attached", "suspended" };
    char diag_p[512], udc_f[512], fr_p[512], rbuf[64];
    snprintf(diag_p, sizeof(diag_p), "%s/data/vendor/dijun/udc_guard.log", tmp);
    snprintf(udc_f, sizeof(udc_f), "%s/UDC", gdir);
    snprintf(fr_p, sizeof(fr_p), "%s/sys/devices/platform/soc/e1ac0000.xr_usb", tmp);
    mod10_mkdir_p(fr_p);
    snprintf(fr_p, sizeof(fr_p), "%s/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", tmp);
    mod10_write_file_str(fr_p, "0\n");

    uint64_t fake_now = 60000ULL;
    struct guard_ops ops = {
        .ctx = &fake_now,
        .now_ms = udc_stub_now,
        .uptime_ms = udc_stub_uptime_60s,
        .read_hdc_usb_mode = udc_stub_hdc_on,
        .read_desktop_ready = udc_stub_desktop_yes,
        .read_usb_func_mode = udc_stub_func_none,
    };

    for (size_t ti = 0; ti < sizeof(kPureTypes) / sizeof(kPureTypes[0]); ++ti) {
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
        char line[64];
        snprintf(line, sizeof(line), "%s\n", kPureTypes[ti]);
        mod10_write_file_str(p, line);
        M10_CHECK(is_pure_charger_connected(tmp), "udc pure charger detected");
        struct guard_state gs;
        memset(&gs, 0, sizeof(gs));
        gs.instant_rebind_armed = true;
        for (int r = 0; r < 5; ++r) {
            snprintf(p, sizeof(p), "%s/sys/class/udc/e1ac0000.dwc3/state", tmp);
            snprintf(line, sizeof(line), "%s\n", kStates[r % 3]);
            mod10_write_file_str(p, line);
            mod10_write_file_str(udc_f, "\n");
            fake_now += 5000ULL;
            bool rebound = true;
            int rc = guard_poll_once_ex(tmp, "e1ac0000.dwc3", gdir, 1000U, 0U,
                                        false, diag_p, &ops, &gs, &rebound);
            M10_CHECK(rc == 0 && !rebound, "udc pure charger strictly zero rebind pulse");
            M10_CHECK(mod10_read_file_str(udc_f, rbuf, sizeof(rbuf)) == 0 && rbuf[0] == '\n',
                      "udc file untouched under pure charger");
            M10_CHECK(mod10_read_file_str(fr_p, rbuf, sizeof(rbuf)) == 0 && rbuf[0] == '0',
                      "force_role untouched under pure charger");
        }
    }

    /* Branch A (hdc_usb_mode == 0) + stale usb_func_mode=ncm on pure charger MUST ALSO be NOOP */
    {
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
        mod10_write_file_str(p, "PD_PPS\n");
        snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1/state", tmp);
        mod10_write_file_str(p, "USB=0\nUSB-HOST=0\n");
        mod10_write_file_str(udc_f, "\n");
        struct guard_ops ops_off = ops;
        ops_off.read_hdc_usb_mode = udc_stub_hdc_off;
        ops_off.read_usb_func_mode = udc_stub_func_ncm;
        struct guard_state gs_off;
        memset(&gs_off, 0, sizeof(gs_off));
        bool rebound = true;
        int rc = guard_poll_once_ex(tmp, "e1ac0000.dwc3", gdir, 1000U, 0U,
                                    false, diag_p, &ops_off, &gs_off, &rebound);
        M10_CHECK(rc == 0 && !rebound, "udc Branch A hdc=off + ncm pure charger zero rebind pulse");
        M10_CHECK(mod10_read_file_str(udc_f, rbuf, sizeof(rbuf)) == 0 && rbuf[0] == '\n',
                  "udc file untouched under Branch A pure charger");
    }

    /* Type-C laptop (PD + extcon USB=1) MUST still recover normally */
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
    mod10_write_file_str(p, "PD\n");
    snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1/state", tmp);
    mod10_write_file_str(p, "USB=1\nUSB-HOST=0\n");
    M10_CHECK(!is_pure_charger_connected(tmp), "udc PD laptop with USB=1 is NOT pure charger");
    {
        struct guard_state gs;
        memset(&gs, 0, sizeof(gs));
        bool rebound = false;
        fake_now += 10000ULL;
        int rc = guard_poll_once_ex(tmp, "e1ac0000.dwc3", gdir, 1000U, 0U,
                                    false, diag_p, &ops, &gs, &rebound);
        M10_CHECK(rc == 0 && rebound, "udc PD laptop recovers UDC binding");
    }

    /* SDP host without extcon USB=1 is also NOT pure charger */
    snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1/state", tmp);
    mod10_write_file_str(p, "USB=0\nUSB-HOST=0\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
    mod10_write_file_str(p, "SDP\n");
    M10_CHECK(!is_pure_charger_connected(tmp), "udc SDP is NOT pure charger");

    /* 4. Token parser collision resistance */
    M10_CHECK(parse_usb_func_mode_str("notmtp") == USB_FUNC_NONE, "udc reject notmtp");
    M10_CHECK(parse_usb_func_mode_str("mtp2") == USB_FUNC_NONE, "udc reject mtp2");
    M10_CHECK(parse_usb_func_mode_str("xncmy") == USB_FUNC_NONE, "udc reject xncmy");
    M10_CHECK(parse_usb_func_mode_str("rndis0") == USB_FUNC_NONE, "udc reject rndis0");
    M10_CHECK(parse_usb_func_mode_str("hdc,ncm") == USB_FUNC_NCM, "udc accept hdc,ncm");
    M10_CHECK(parse_usb_func_mode_str("hdc_mtp") == USB_FUNC_MTP, "udc accept hdc_mtp");
    M10_CHECK(parse_usb_func_mode_str("ptp") == USB_FUNC_PTP, "udc accept ptp");
    M10_CHECK(parse_usb_func_mode_str("rndis,hdc") == USB_FUNC_RNDIS, "udc accept rndis,hdc");

    /* 5. FIFO / symlink / double-slash protection on /data/vendor/dijun/ files */
    char dr_p[512], fm_p[512], real_p[512];
    snprintf(real_p, sizeof(real_p), "%s/secret.txt", tmp);
    mod10_write_file_str(real_p, "1\n");
    snprintf(dr_p, sizeof(dr_p), "%s/data/vendor/dijun/desktop_ready", tmp);
    M10_CHECK(symlink(real_p, dr_p) == 0, "udc symlink desktop_ready");
    M10_CHECK(default_read_desktop_ready(NULL, tmp) == 0, "udc desktop_ready rejects symlink");
    unlink(dr_p);
    M10_CHECK(mkfifo(dr_p, 0600) == 0, "udc fifo desktop_ready");
    int64_t t0 = mod10_now_ms();
    M10_CHECK(default_read_desktop_ready(NULL, tmp) == 0, "udc desktop_ready rejects fifo");
    M10_CHECK((mod10_now_ms() - t0) < 200, "udc desktop_ready fifo nonblock");
    unlink(dr_p);

    mod10_write_file_str(real_p, "ncm\n");
    snprintf(fm_p, sizeof(fm_p), "%s/data/vendor/dijun/usb_func_mode", tmp);
    M10_CHECK(symlink(real_p, fm_p) == 0, "udc symlink usb_func_mode");
    M10_CHECK(default_read_usb_func_mode(NULL, tmp) == USB_FUNC_NONE,
              "udc usb_func_mode rejects symlink");
    unlink(fm_p);
    M10_CHECK(mkfifo(fm_p, 0600) == 0, "udc fifo usb_func_mode");
    t0 = mod10_now_ms();
    M10_CHECK(default_read_usb_func_mode(NULL, tmp) == USB_FUNC_NONE,
              "udc usb_func_mode rejects fifo");
    M10_CHECK((mod10_now_ms() - t0) < 200, "udc usb_func_mode fifo nonblock");
    unlink(fm_p);

    M10_CHECK(!is_canonical_safe_path("/data//vendor/dijun/x"), "udc path double slash");
    M10_CHECK(!is_canonical_safe_path("/data/./vendor/dijun/x"), "udc path dot seg");
    M10_CHECK(!is_canonical_safe_path("/data/../vendor/dijun/x"), "udc path dotdot");

    /* 5b. Adversarial regressions: OHOS f1/f2 slot layouts, HVDCP_3*, early Branch A pure charger,
     *     override path validation, and /proc/uptime overflow clamp */
    {
        char tg[400], fn_mtp[448], fn_ncm[448], fn_hdc[448], f1l[448], f2l[448], dirl[448];
        snprintf(tg, sizeof(tg), "%s/g_slot_test", tmp);
        snprintf(fn_mtp, sizeof(fn_mtp), "%s/functions/ffs.mtp", tg);
        snprintf(fn_ncm, sizeof(fn_ncm), "%s/functions/ncm.gs7", tg);
        snprintf(fn_hdc, sizeof(fn_hdc), "%s/functions/ffs.hdc", tg);
        mod10_mkdir_p(fn_mtp);
        mod10_mkdir_p(fn_ncm);
        mod10_mkdir_p(fn_hdc);
        snprintf(dirl, sizeof(dirl), "%s/configs/b.1", tg);
        mod10_mkdir_p(dirl);
        snprintf(f1l, sizeof(f1l), "%s/configs/b.1/f1", tg);
        snprintf(f2l, sizeof(f2l), "%s/configs/b.1/f2", tg);
        M10_CHECK(symlink(fn_mtp, f1l) == 0, "udc f1->ffs.mtp symlink");
        M10_CHECK(symlink(fn_ncm, f2l) == 0, "udc f2->ncm.gs7 symlink");
        char acm_out[448], ffs_out[448];
        bool has_a = false, has_f = false;
        resolve_gadget_func_links(tg, acm_out, sizeof(acm_out), &has_a, ffs_out, sizeof(ffs_out), &has_f);
        M10_CHECK(!has_f && !has_a, "udc f1=ffs.mtp & f2=ncm.gs7 NOT misclassified as ffs.hdc");
        unlink_all_ffs_links(tg);
        M10_CHECK(path_exists(f1l) && path_exists(f2l),
                  "udc unlink_all_ffs_links preserves f1=ffs.mtp & f2=ncm.gs7");
        unlink(f1l);
        unlink(f2l);

        /* OHOS init.product.phone.usb.cfg style: b.1/f1 -> functions/ncm.gs7 */
        M10_CHECK(symlink(fn_ncm, f1l) == 0, "udc f1->ncm.gs7 symlink");
        bool rfb = false;
        M10_CHECK(extra_func_links_match(tg, USB_FUNC_NCM, &rfb) && !rfb,
                  "udc extra_func_links_match recognizes f1->ncm.gs7");
        M10_CHECK(!extra_func_links_match(tg, USB_FUNC_NONE, &rfb),
                  "udc extra_func_links_match sees f1->ncm.gs7 as extra when NONE wanted");
        /* Duplicate link (f1->ncm.gs7 AND b.1/ncm.gs7) must report mismatch */
        snprintf(dirl, sizeof(dirl), "%s/configs/b.1/ncm.gs7", tg);
        M10_CHECK(symlink(fn_ncm, dirl) == 0, "udc dup ncm.gs7");
        M10_CHECK(!extra_func_links_match(tg, USB_FUNC_NCM, &rfb),
                  "udc duplicate f1+direct ncm.gs7 reports mismatch");
        unlink_all_extra_func_links(tg);
        M10_CHECK(!path_exists(f1l) && !path_exists(dirl),
                  "udc unlink_all_extra_func_links clears both f1->ncm.gs7 and direct ncm.gs7");
        /* Ensure f1->ffs.hdc is untouched by unlink_all_extra_func_links */
        M10_CHECK(symlink(fn_hdc, f1l) == 0, "udc f1->ffs.hdc");
        unlink_all_extra_func_links(tg);
        M10_CHECK(path_exists(f1l), "udc unlink_all_extra_func_links preserves f1->ffs.hdc");
        unlink_all_ffs_links(tg);
        M10_CHECK(!path_exists(f1l), "udc unlink_all_ffs_links removes f1->ffs.hdc");

        /* Xiaomi OS4 MCA real_type strings without USB_ prefix */
        const char *xm_types[] = { "HVDCP_3", "HVDCP_3_B", "HVDCP_3P5" };
        snprintf(p, sizeof(p), "%s/sys/class/extcon/extcon1/state", tmp);
        mod10_write_file_str(p, "USB=0\nUSB-HOST=0\n");
        for (size_t xi = 0; xi < 3u; ++xi) {
            snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
            mod10_write_file_str(p, xm_types[xi]);
            M10_CHECK(is_pure_charger_connected(tmp), "udc recognizes OS4 HVDCP_3* pure charger");
        }

        /* Early Branch A (<15s rescue window, hdc=off, has_ffs=1) on pure charger -> NOOP! */
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
        mod10_write_file_str(p, "1\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
        mod10_write_file_str(p, "PD_PPS\n");
        snprintf(udc_f, sizeof(udc_f), "%s/UDC", gdir);
        mod10_write_file_str(udc_f, "e1ac0000.dwc3\n");
        char ffsl[448], ffn[448];
        snprintf(ffn, sizeof(ffn), "%s/functions/ffs.hdc", gdir);
        snprintf(ffsl, sizeof(ffsl), "%s/configs/b.1/ffs.hdc", gdir);
        mod10_mkdir_p(ffn);
        (void)unlink(ffsl);
        M10_CHECK(symlink(ffn, ffsl) == 0, "udc seed ffs.hdc for early branch A");
        struct guard_ops ops_early = ops;
        ops_early.read_hdc_usb_mode = udc_stub_hdc_off;
        ops_early.read_desktop_ready = udc_stub_desktop_no;
        ops_early.uptime_ms = udc_stub_uptime_5s;
        struct guard_state gse;
        memset(&gse, 0, sizeof(gse));
        bool rebound_early = true;
        int rce = guard_poll_once_ex(tmp, "e1ac0000.dwc3", gdir, 1000U, 0U,
                                     false, diag_p, &ops_early, &gse, &rebound_early);
        M10_CHECK(rce == 0 && !rebound_early && gse.pure_charger_logged,
                  "udc early Branch A (<15s) pure charger strictly NOOP (zero UDC pulse)");
        M10_CHECK(mod10_read_file_str(udc_f, rbuf, sizeof(rbuf)) == 0 &&
                  strncmp(rbuf, "e1ac0000.dwc3", 13) == 0,
                  "udc early Branch A pure charger keeps UDC bound untouched");

        /* Override validation + /proc/uptime overflow protection */
        char ov_out[128];
        M10_CHECK(!detect_udc_name(tmp, "../evil", ov_out, sizeof(ov_out)), "udc reject ../ override");
        M10_CHECK(!detect_udc_name(tmp, "a/b", ov_out, sizeof(ov_out)), "udc reject slash override");
        M10_CHECK(!detect_gadget_dir(tmp, "/config//g1", ov_out, sizeof(ov_out)), "udc reject // gadget");
        snprintf(p, sizeof(p), "%s/proc/uptime", tmp);
        mod10_write_file_str(p, "99999999999999999999.99 0.00\n");
        M10_CHECK(default_read_uptime_ms(NULL, tmp) == UINT64_MAX,
                  "udc /proc/uptime overflow clamps to UINT64_MAX (no wrap <15s)");
    }

    /* 6. Source lexical check: zero force_role / dynamic_mode / port0/data_role write strings */
    const char *udc_src = getenv("MOD10_UDC_SRC_PATH");
    if (udc_src && udc_src[0]) {
        FILE *fp = fopen(udc_src, "rb");
        M10_CHECK(fp != NULL, "udc open source for lexical check");
        if (fp) {
            fseek(fp, 0, SEEK_END);
            long sz = ftell(fp);
            fseek(fp, 0, SEEK_SET);
            char *buf = (char *)calloc(1, (size_t)sz + 1U);
            if (buf && sz > 0 && fread(buf, 1, (size_t)sz, fp) == (size_t)sz) {
                /* Strip block comments before lexical check so explanatory comments do not false-positive */
                char *clean = (char *)calloc(1, (size_t)sz + 1U);
                if (clean) {
                    size_t ci = 0;
                    bool in_blk = false;
                    for (long k = 0; k < sz; ++k) {
                        if (!in_blk && k + 1 < sz && buf[k] == '/' && buf[k + 1] == '*') {
                            in_blk = true;
                            ++k;
                            continue;
                        }
                        if (in_blk && k + 1 < sz && buf[k] == '*' && buf[k + 1] == '/') {
                            in_blk = false;
                            ++k;
                            continue;
                        }
                        if (!in_blk) clean[ci++] = buf[k];
                    }
                    M10_CHECK(strstr(clean, "force_role") == NULL, "udc code zero force_role");
                    M10_CHECK(strstr(clean, "dynamic_mode") == NULL, "udc code zero dynamic_mode");
                    M10_CHECK(strstr(clean, "write_text_file(path, \"device") == NULL,
                              "udc code zero device role write");
                    free(clean);
                }
            }
            free(buf);
            fclose(fp);
        }
    }

    mod10_remove_tree(tmp);
    M10_CHECK(mod10_count_open_fds() == fd_before, "udc fd_delta == 0");
}

/* ========================================================================= */
#elif defined(MOD10_PART_KMOD)
/* ========================================================================= */

#define DIJUN_KMOD_HOST_TEST 1
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define pr_info(fmt, ...) ((void)0)
#define pr_warn(fmt, ...) ((void)0)

struct mca_votable {
    const char *name;
    bool present;
    int fail_vote_rc;
    int client_dtpt;
    int client_smart_batt;
    int client_smart_chg;
    bool ocp_en;
    int ocp_val;
    int vote_calls;
};

static struct mca_votable g_mock_v_fv = { .name = "smartchg_delta_fv", .present = true };
static struct mca_votable g_mock_v_s = { .name = "div4_single", .present = true };
static struct mca_votable g_mock_v_m = { .name = "div4_multi", .present = true };

struct pd_pdo {
    unsigned int min_volt;
    unsigned int max_volt;
    unsigned int max_current;
};

_Static_assert(sizeof(struct pd_pdo) == 12, "struct pd_pdo must match 12B ex_pd_protocol.ko layout");

struct mock_pd_state {
    int pd_type;
    unsigned int svid;
    int svid_rc;
    int svid_calls;
    int batt_auth;
    int batt_auth_rc;
    int verify_proc;
    int set_verify_rc;
    int verified;
    int set_verified_rc;
    int pdos_rc;
    int pdo_count;
    struct pd_pdo pdos[16];
    int seq_len;
    int seq_ops[32]; /* 1=vote_s, 2=vote_m, 3=set_verify_0, 4=set_verified_1, 5=ev_chg(8), 6=ev_vend(11) */
    unsigned int last_ev_type;
    unsigned long last_ev_id;
    int last_ev_data;
    int ev_count;
};

static struct mock_pd_state g_mpd;
static pthread_mutex_t g_mock_kmod_mu = PTHREAD_MUTEX_INITIALIZER;

static void mock_seq_push(int op)
{
    if (g_mpd.seq_len < 32) {
        g_mpd.seq_ops[g_mpd.seq_len++] = op;
    }
}

static struct mca_votable *mca_find_votable(const char *name)
{
    if (strcmp(name, "smartchg_delta_fv") == 0) return g_mock_v_fv.present ? &g_mock_v_fv : NULL;
    if (strcmp(name, "div4_single") == 0) return g_mock_v_s.present ? &g_mock_v_s : NULL;
    if (strcmp(name, "div4_multi") == 0) return g_mock_v_m.present ? &g_mock_v_m : NULL;
    return NULL;
}

static int mca_vote(struct mca_votable *v, const char *client, bool en, int val)
{
    if (!v) return -ENODEV;
    v->vote_calls++;
    if (en && v->fail_vote_rc != 0) return v->fail_vote_rc;
    if (strcmp(v->name, "smartchg_delta_fv") == 0) {
        if (strcmp(client, "smart_batt") == 0) v->client_smart_batt = en ? val : 0;
        if (strcmp(client, "smart_chg") == 0) v->client_smart_chg = en ? val : 0;
    } else if (strcmp(client, "dijun_pps_ocp") == 0) {
        v->ocp_en = en;
        v->ocp_val = en ? val : 0;
        if (en) mock_seq_push(v == &g_mock_v_s ? 1 : 2);
    }
    return 0;
}

static int mca_get_client_vote(struct mca_votable *v, const char *client)
{
    if (!v) return -ENODEV;
    if (strcmp(v->name, "smartchg_delta_fv") == 0) {
        if (strcmp(client, "dtpt") == 0) return v->client_dtpt;
        if (strcmp(client, "smart_batt") == 0) return v->client_smart_batt;
        if (strcmp(client, "smart_chg") == 0) return v->client_smart_chg;
    } else if (strcmp(client, "dijun_pps_ocp") == 0) {
        return v->ocp_en ? v->ocp_val : -EINVAL;
    }
    return 0;
}

static int platform_fg_ops_get_authentic(unsigned int role, int *val)
{
    if (role != 0u) return -EINVAL;
    if (g_mpd.batt_auth_rc != 0) return g_mpd.batt_auth_rc;
    *val = g_mpd.batt_auth;
    return 0;
}
static int protocol_class_pd_get_pd_type(unsigned int p, int *t) { (void)p; *t = g_mpd.pd_type; return 0; }
static int protocol_class_pd_get_adapter_svid(unsigned int p, unsigned int *s)
{
    (void)p;
    g_mpd.svid_calls++;
    if (g_mpd.svid_rc != 0) return g_mpd.svid_rc;
    *s = g_mpd.svid;
    return 0;
}
static int protocol_class_pd_get_verify_process(unsigned int p, int *v) { (void)p; *v = g_mpd.verify_proc; return 0; }
static int protocol_class_pd_set_verify_process(unsigned int p, int v)
{
    (void)p;
    if (g_mpd.set_verify_rc != 0) return g_mpd.set_verify_rc;
    g_mpd.verify_proc = v;
    if (v == 0) mock_seq_push(3);
    return 0;
}
static int protocol_class_pd_get_pd_verifed(unsigned int p, int *v) { (void)p; *v = g_mpd.verified; return 0; }
static int protocol_class_pd_set_pd_verifed(unsigned int p, int v)
{
    (void)p;
    if (g_mpd.set_verified_rc != 0) return g_mpd.set_verified_rc;
    g_mpd.verified = v;
    if (v == 1) mock_seq_push(4);
    return 0;
}
static int protocol_class_pd_get_pdos(unsigned int p, struct pd_pdo *pdos, int count)
{
    (void)p;
    if (g_mpd.pdos_rc != 0) return g_mpd.pdos_rc;
    if (!pdos || count <= 0) return -EINVAL;
    int n = (g_mpd.pdo_count < count) ? g_mpd.pdo_count : count;
    for (int i = 0; i < count; ++i) {
        pdos[i] = (struct pd_pdo){ 0u, 0u, 0u };
    }
    for (int i = 0; i < n; ++i) {
        pdos[i] = g_mpd.pdos[i];
    }
    return 0;
}
static void mock_set_single_apdo(unsigned int min_mv, unsigned int max_mv, unsigned int max_ma)
{
    g_mpd.pdo_count = 3;
    /* Include fixed PDOs (5V/3A, 20V/5A) that MUST be ignored because max_volt == min_volt */
    g_mpd.pdos[0] = (struct pd_pdo){ 5000u, 5000u, 3000u };
    g_mpd.pdos[1] = (struct pd_pdo){ 20000u, 20000u, 5000u };
    g_mpd.pdos[2] = (struct pd_pdo){ min_mv, max_mv, max_ma };
}
static void mca_event_block_notify(unsigned int et, unsigned long ev, void *data)
{
    g_mpd.last_ev_type = et;
    g_mpd.last_ev_id = ev;
    g_mpd.last_ev_data = data ? *(int *)data : -1;
    g_mpd.ev_count++;
    if (ev == 8ul) mock_seq_push(5);
    if (ev == 11ul) mock_seq_push(6);
}

#include "dijun_pps_smartfv_unlock.c"

static void mock_kmod_reset_all(void)
{
    memset(&g_mpd, 0, sizeof(g_mpd));
    g_mock_v_fv = (struct mca_votable){ .name = "smartchg_delta_fv", .present = true };
    g_mock_v_s = (struct mca_votable){ .name = "div4_single", .present = true };
    g_mock_v_m = (struct mca_votable){ .name = "div4_multi", .present = true };
    __atomic_store_n(&enable_pps_div4, true, __ATOMIC_RELAXED);
    __atomic_store_n(&enable_smart_fv_zero, true, __ATOMIC_RELAXED);
    __atomic_store_n(&min_pps_volt_mv, DIJUN_DIV4_VOLT_FLOOR_MV, __ATOMIC_RELAXED);
    __atomic_store_n(&min_pps_watt, DIJUN_DIV4_WATT_FLOOR_W, __ATOMIC_RELAXED);
    __atomic_store_n(&ocp_deduct_ma, DIJUN_OCP_DEDUCT_FLOOR_MA, __ATOMIC_RELAXED);
    g_pps_promoted_session = false;
    g_div2_verify_cleared = false;
    g_ocp_vote_active = false;
    g_ocp_vote_fcc_ma = 0u;
    g_pps_unlock_count = 0u;
    g_div2_clear_count = 0u;
    g_smartfv_clear_count = 0u;
    g_blocked_unauth_count = 0u;
    g_skipped_xiaomi_svid_count = 0u;
    g_deferred_verify_busy_count = 0u;
    g_blocked_low_curr_count = 0u;
    g_blocked_ocp_voter_count = 0u;
    g_ocp_guard_applied_count = 0u;
}

static void *kmod_param_fuzzer(void *arg)
{
    int *stop = (int *)arg;
    unsigned int vals[] = { 0u, 1u, 100u, 800u, 1200u, 18000u, 20000u, UINT_MAX };
    int idx = 0;
    while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&min_pps_volt_mv, vals[idx & 7], __ATOMIC_RELAXED);
        __atomic_store_n(&min_pps_watt, vals[(idx + 1) & 7], __ATOMIC_RELAXED);
        __atomic_store_n(&ocp_deduct_ma, vals[(idx + 2) & 7], __ATOMIC_RELAXED);
        __atomic_store_n(&enable_pps_div4, (idx & 1) == 0, __ATOMIC_RELAXED);
        idx++;
    }
    return NULL;
}

static void *kmod_eval_worker(void *arg)
{
    int *stop = (int *)arg;
    for (int i = 0; i < 400 && !__atomic_load_n(stop, __ATOMIC_ACQUIRE); ++i) {
        pthread_mutex_lock(&g_mock_kmod_mu);
        g_mpd.pd_type = (i % 4 == 0) ? 0 : DIJUN_XM_CHARGER_TYPE_PPS;
        g_mpd.svid = (i % 5 == 0) ? 0x2717u : 0x291au;
        g_mpd.batt_auth = 1;
        g_mpd.verify_proc = 0;
        g_mpd.verified = 0;
        mock_set_single_apdo(5000u, 20000u, 3250u);
        dijun_enforce_smart_fv_zero_locked();
        dijun_enforce_pps_div4_unlock_locked();
        if (i % 7 == 0) {
            dijun_reset_session_locked();
        }
        pthread_mutex_unlock(&g_mock_kmod_mu);
    }
    return NULL;
}

void mod10_run_kmod_tests(void)
{
    /* 0. R4P10 P0-03: module defaults MUST stay conservative safe (disabled by default) */
    M10_CHECK(!enable_pps_div4 && !enable_smart_fv_zero,
              "P0-03: kmod defaults enable_pps_div4=false & enable_smart_fv_zero=false");
    memset(&g_mpd, 0, sizeof(g_mpd));
    g_mock_v_fv = (struct mca_votable){ .name = "smartchg_delta_fv", .present = true, .client_smart_batt = 30, .client_smart_chg = 20 };
    g_mock_v_s = (struct mca_votable){ .name = "div4_single", .present = true };
    g_mock_v_m = (struct mca_votable){ .name = "div4_multi", .present = true };
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au;
    g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 5000u);
    dijun_enforce_smart_fv_zero_locked();
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_pps_unlock_count == 0u &&
              g_mock_v_fv.client_smart_batt == 30 && g_mock_v_fv.client_smart_chg == 20 &&
              g_pps_disabled_noop_count >= 1u && g_smartfv_disabled_noop_count >= 1u,
              "P0-03: default-disabled kmod performs zero promotion and zero smart_fv intervention");

    /* 1. Defect #1: strictly event-driven, poll_ms == 0, exact OS4.0.5.0 MCA event numbers */
    M10_CHECK(poll_ms == 0u, "kmod poll_ms == 0 (no periodic polling)");
    M10_CHECK(DIJUN_MCA_EVENT_USB_DISCONNECT == 0ul && DIJUN_MCA_EVENT_USB_CONNECT == 1ul,
              "kmod OS4 USB_DISCONNECT=0 / USB_CONNECT=1 (not swapped)");
    M10_CHECK(DIJUN_MCA_EVENT_CHARGE_TYPE_CHG == 8ul &&
              DIJUN_MCA_EVENT_CHARGE_CAP_CHANGE == 9ul &&
              DIJUN_MCA_EVENT_CHARGE_VERIFY_PROC_END == 11ul &&
              DIJUN_MCA_EVENT_TYPE_HW_INFO == 2u &&
              DIJUN_MCA_EVENT_BATT_AUTH_PASS == 23ul,
              "kmod OS4 MCA event IDs verified");

    /* 2. OCP FCC calculation + overflow resistance */
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(3000u, 800u) == 11200u, "kmod ocp 3000mA -> 11200mA");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(3250u, 800u) == 12200u, "kmod ocp 3250mA -> 12200mA");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(4000u, 800u) == 15200u, "kmod ocp 4000mA -> 15200mA");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(4199u, 800u) == 15600u, "kmod ocp 4199mA -> 15600mA clamp");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(3000u, 0u) == 11200u, "kmod ocp deduct=0 clamped to 800mA");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(3000u, UINT_MAX) == 8000u, "kmod ocp deduct=UINT_MAX clamped to 4000mA");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(UINT_MAX, 800u) == 15600u, "kmod ocp curr=UINT_MAX no overflow");
    M10_CHECK(dijun_pps_calc_ocp_fcc_ma(100u, 800u) == 2000u, "kmod ocp low floor 2000mA");

    /* 3. Defect #2: Battery auth gate BEFORE get_adapter_svid (zero wire traffic on unauth) */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au;
    g_mpd.batt_auth = 0;
    mock_set_single_apdo(3300u, 21000u, 5000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_blocked_unauth_count == 1u && g_mpd.svid_calls == 0,
              "kmod block batt_auth=0 with zero VDM wire probe");
    g_mpd.batt_auth = 1; g_mpd.batt_auth_rc = -EIO;
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_blocked_unauth_count == 2u && g_mpd.svid_calls == 0,
              "kmod block batt_auth rc=-EIO");

    /* 4. Defect #3a: Xiaomi SVID 0x2717 isolation */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x2717u;
    g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 4500u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_skipped_xiaomi_svid_count == 1u, "kmod skip SVID 0x2717");

    /* 5. Defect #3b: Active verify_process == 1 checked BEFORE get_adapter_svid (no VDM collision) */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1; g_mpd.verify_proc = 1;
    mock_set_single_apdo(5000u, 20000u, 5000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_deferred_verify_busy_count == 1u && g_mpd.svid_calls == 0,
              "kmod defer verify_proc=1 without calling get_adapter_svid");

    /* 6. Defect #3c: 100W 20V/5A strict ordering + fixed PDO ignored + multi-APDO best selection */
    g_mpd.verify_proc = 0;
    g_mpd.pdo_count = 5;
    g_mpd.pdos[0] = (struct pd_pdo){ 5000u, 5000u, 3000u };   /* fixed */
    g_mpd.pdos[1] = (struct pd_pdo){ 20000u, 20000u, 5000u }; /* fixed */
    g_mpd.pdos[2] = (struct pd_pdo){ 3300u, 11000u, 5000u };  /* DIV_2 APDO */
    g_mpd.pdos[3] = (struct pd_pdo){ 3300u, 21000u, 3250u };  /* lower DIV_4 APDO */
    g_mpd.pdos[4] = (struct pd_pdo){ 3300u, 21000u, 5000u };  /* best 5A DIV_4 APDO */
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 1 && g_pps_unlock_count == 1u && !g_ocp_vote_active,
              "kmod multi-APDO picks best 21V/5A uncapped");
    M10_CHECK(g_mpd.seq_len == 3 && g_mpd.seq_ops[0] == 3 &&
              g_mpd.seq_ops[1] == 4 && g_mpd.seq_ops[2] == 5,
              "kmod strict order: verify_proc=0 -> verified=1 -> event=8");
    M10_CHECK(g_mpd.last_ev_type == 1u && g_mpd.last_ev_id == 8ul && g_mpd.last_ev_data == 12,
              "kmod event payload PD_VERIFY(12)");

    /* Fixed-PDO-only charger (no APDO) must NOT be unlocked even with 20V/5A fixed PDO */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    g_mpd.pdo_count = 2;
    g_mpd.pdos[0] = (struct pd_pdo){ 5000u, 5000u, 3000u };
    g_mpd.pdos[1] = (struct pd_pdo){ 20000u, 20000u, 5000u };
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_div2_clear_count == 0u, "kmod fixed-only PDOs ignored");

    /* Non-VDM generic PD 3.0 PPS returning positive TCP_DPM_RET_* negative-capability
     * codes treated as svid=0; ALL negative errors (-1, -EIO=-5, -EINVAL=-22, -8) and
     * transient/timeout codes (PE_BUSY=17, TIMEOUT=20, NO_RESPONSE=24) stay Fail-Closed */
    const int unsup_rcs[] = { 22, 19, 21, 9, 4 };
    for (size_t ui = 0; ui < sizeof(unsup_rcs) / sizeof(unsup_rcs[0]); ++ui) {
        mock_kmod_reset_all();
        g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
        g_mpd.svid_rc = unsup_rcs[ui];
        g_mpd.batt_auth = 1;
        mock_set_single_apdo(3300u, 21000u, 5000u);
        dijun_enforce_pps_div4_unlock_locked();
        M10_CHECK(g_mpd.verified == 1, "kmod generic PPS without VDM/SCED promotes as svid=0");
    }
    const int fail_rcs[] = { -1, -EINVAL, -EIO, -8, 2, 17, 18, 20, 24 };
    for (size_t fi = 0; fi < sizeof(fail_rcs) / sizeof(fail_rcs[0]); ++fi) {
        mock_kmod_reset_all();
        g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
        g_mpd.svid_rc = fail_rcs[fi];
        g_mpd.batt_auth = 1;
        mock_set_single_apdo(3300u, 21000u, 5000u);
        dijun_enforce_pps_div4_unlock_locked();
        M10_CHECK(g_mpd.verified == 0, "kmod transient/driver svid error stays Fail-Closed");
    }

    /* 7. Defect #3d: 11V/5A DIV_2 generic PPS clears verify_process + emits event=11 once */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x2e9au; g_mpd.batt_auth = 1; g_mpd.verify_proc = 0;
    mock_set_single_apdo(5000u, 11000u, 5000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_div2_clear_count == 1u &&
              g_mpd.last_ev_id == 11ul && g_mpd.ev_count == 1,
              "kmod DIV_2 11V/5A emits VERIFY_PROC_END(11)");
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_div2_clear_count == 1u && g_mpd.ev_count == 1, "kmod DIV_2 dedup once per session");

    /* 8. Defect #4: 65W 20V/3.25A OCP -800mA vote -> 12200mA on div4_single & div4_multi */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 1 && g_ocp_vote_active &&
              g_mock_v_s.ocp_en && g_mock_v_s.ocp_val == 12200 &&
              g_mock_v_m.ocp_en && g_mock_v_m.ocp_val == 12200,
              "kmod 65W applies 12200mA OCP vote to both div4_single & div4_multi");
    M10_CHECK(g_mpd.seq_len == 5 && g_mpd.seq_ops[0] == 1 && g_mpd.seq_ops[1] == 2 &&
              g_mpd.seq_ops[2] == 3 && g_mpd.seq_ops[3] == 4 && g_mpd.seq_ops[4] == 5,
              "kmod OCP vote committed strictly BEFORE verified=1");
    /* Disconnect releases both OCP votes */
    g_mpd.pd_type = 0;
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(!g_ocp_vote_active && !g_mock_v_s.ocp_en && !g_mock_v_m.ocp_en,
              "kmod disconnect withdraws OCP votes");

    /* Fast hot-swap #1: 65W generic PPS -> directly to NEW unverified 100W generic PPS (no disconnect!) */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_pps_promoted_session && g_ocp_vote_active, "kmod hotswap start 65W");
    g_mpd.verified = 0;
    mock_set_single_apdo(3300u, 21000u, 5000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 1 && g_pps_promoted_session && !g_ocp_vote_active &&
              !g_mock_v_s.ocp_en && !g_mock_v_m.ocp_en,
              "kmod direct hotswap 65W->unverified 100W re-promotes & drops stale OCP vote");

    /* Fast hot-swap #2: 65W PPS -> Xiaomi 0x2717 -> 100W PPS */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    g_mpd.svid = 0x2717u; g_mpd.verified = 0;
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(!g_pps_promoted_session && !g_ocp_vote_active && !g_mock_v_s.ocp_en && !g_mock_v_m.ocp_en,
              "kmod hotswap to Xiaomi 0x2717 clears full session & OCP votes");
    g_mpd.svid = 0x291au; g_mpd.verified = 0;
    mock_set_single_apdo(5000u, 20000u, 5000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 1 && g_pps_promoted_session && !g_ocp_vote_active,
              "kmod hotswap back to 3rd-party 100W re-promotes cleanly");

    /* Fast hot-swap #3: 65W PPS -> dual-APDO 45W (11V/4.5A + 21V/2.25A <3000mA):
     * releases stale OCP vote, blocks DIV_4, AND unblocks DIV_2 (VERIFY_PROC_END=11) */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_ocp_vote_active, "kmod hotswap3 65W armed OCP");
    g_mpd.verified = 0;
    g_mpd.pdo_count = 2;
    g_mpd.pdos[0] = (struct pd_pdo){ 3300u, 11000u, 4500u };
    g_mpd.pdos[1] = (struct pd_pdo){ 3300u, 21000u, 2250u };
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && !g_ocp_vote_active && !g_mock_v_s.ocp_en &&
              g_blocked_low_curr_count == 1u && g_div2_clear_count == 1u &&
              g_mpd.last_ev_id == 11ul,
              "kmod hotswap 65W->2.25A+11V/4.5A drops OCP, blocks DIV_4 & unblocks DIV_2");

    /* Missing div4_multi Fail-Closed + unblocks DIV_2 if present */
    mock_kmod_reset_all();
    g_mock_v_m.present = false;
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    g_mpd.pdo_count = 2;
    g_mpd.pdos[0] = (struct pd_pdo){ 3300u, 11000u, 5000u };
    g_mpd.pdos[1] = (struct pd_pdo){ 5000u, 20000u, 3250u };
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && g_blocked_ocp_voter_count == 1u && !g_mock_v_s.ocp_en &&
              g_div2_clear_count == 1u,
              "kmod missing div4_multi Fail-Closed & falls back to DIV_2 clear");

    /* div4_multi vote failure rolls back div4_single */
    mock_kmod_reset_all();
    g_mock_v_m.fail_vote_rc = -EIO;
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && !g_mock_v_s.ocp_en && !g_ocp_vote_active,
              "kmod div4_multi fail rolls back div4_single");

    /* set_pd_verifed failure rolls back both OCP votes */
    mock_kmod_reset_all();
    g_mpd.set_verified_rc = -EIO;
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 20000u, 3250u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0 && !g_mock_v_s.ocp_en && !g_mock_v_m.ocp_en && !g_ocp_vote_active,
              "kmod set_pd_verifed fail rolls back OCP votes");

    /* Overflow-safe u64 APDO wattage calc (no 32-bit UB) */
    mock_kmod_reset_all();
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, UINT_MAX, UINT_MAX);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 1, "kmod APDO u64 power calc handles UINT_MAX without UB");

    /* 9. sysfs module_param injection cannot bypass safety floors */
    mock_kmod_reset_all();
    min_pps_volt_mv = 0u; /* clamped to 18000mV */
    min_pps_watt = 1u;    /* clamped to 45W */
    ocp_deduct_ma = 0u;   /* clamped to 800mA */
    g_mpd.pd_type = DIJUN_XM_CHARGER_TYPE_PPS;
    g_mpd.svid = 0x291au; g_mpd.batt_auth = 1;
    mock_set_single_apdo(5000u, 15000u, 2000u);
    dijun_enforce_pps_div4_unlock_locked();
    M10_CHECK(g_mpd.verified == 0, "kmod sysfs inject volt=0 watt=1 cannot unlock 15V/30W to DIV_4");

    /* 10. smart_fv=0 preserves hardware DTPT safety fault */
    mock_kmod_reset_all();
    g_mock_v_fv.client_dtpt = 50;
    g_mock_v_fv.client_smart_batt = 30;
    g_mock_v_fv.client_smart_chg = 20;
    dijun_enforce_smart_fv_zero_locked();
    M10_CHECK(g_mock_v_fv.client_smart_batt == 30 && g_mock_v_fv.client_smart_chg == 20,
              "kmod DTPT > 0 keeps smart_fv votes intact");
    g_mock_v_fv.client_dtpt = 0;
    dijun_enforce_smart_fv_zero_locked();
    M10_CHECK(g_mock_v_fv.client_smart_batt == 0 && g_mock_v_fv.client_smart_chg == 0 &&
              g_smartfv_clear_count == 2u, "kmod DTPT==0 clears smart_batt & smart_chg");

    /* 11. TSan concurrent param hot-write + eval + teardown reset */
    mock_kmod_reset_all();
    int stop = 0;
    pthread_t tfuzz, te1, te2;
    M10_CHECK(pthread_create(&tfuzz, NULL, kmod_param_fuzzer, &stop) == 0, "kmod fuzz thread");
    M10_CHECK(pthread_create(&te1, NULL, kmod_eval_worker, &stop) == 0, "kmod eval1 thread");
    M10_CHECK(pthread_create(&te2, NULL, kmod_eval_worker, &stop) == 0, "kmod eval2 thread");
    pthread_join(te1, NULL);
    pthread_join(te2, NULL);
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tfuzz, NULL);
    pthread_mutex_lock(&g_mock_kmod_mu);
    dijun_reset_session_locked();
    pthread_mutex_unlock(&g_mock_kmod_mu);
    M10_CHECK(!g_ocp_vote_active && !g_mock_v_s.ocp_en && !g_mock_v_m.ocp_en,
              "kmod post-TSan teardown clean");
}

/* ========================================================================= */
#else /* Default: MOD10_PART_CORE */
/* ========================================================================= */

#include <dirent.h>

#include "dijun_battery_ro.h"
#include "dijun_ir_core.h"
#include "dijun_ir_v1_proto.h"
#include "dijun_w39_guard.h"

extern void mod10_run_nfc_tests(void);
extern void mod10_run_udc_tests(void);
extern void mod10_run_kmod_tests(void);

struct consumerir_dev_abi {
    int (*transmit)(void *dev, int carrier_freq, const int *pattern, int pattern_len);
    int (*get_num_carrier_freqs)(void *dev);
    int (*get_carrier_freqs)(void *dev, size_t count, struct dijun_ir_freq_range *list);
    int (*close_dev)(void *dev);
};
extern int consumerir_open(struct consumerir_dev_abi **out_dev);

static pthread_mutex_t g_chk_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_pass = 0;
static int g_fail = 0;

void mod10_record_check(bool cond, const char *file, int line, const char *msg)
{
    pthread_mutex_lock(&g_chk_mu);
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[FAIL] %s:%d: %s\n", file, line, msg);
    }
    pthread_mutex_unlock(&g_chk_mu);
}

int64_t mod10_now_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

int mod10_count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

int mod10_mkdir_p(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1U);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

int mod10_make_tempdir(char *out, size_t cap, const char *tag)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) return -1;
    (void)mod10_mkdir_p(base);
    char tmpl[384];
    int n = snprintf(tmpl, sizeof(tmpl), "%s/m10_%s_XXXXXX", base, tag);
    if (n <= 0 || (size_t)n >= sizeof(tmpl)) return -1;
    char *res = mkdtemp(tmpl);
    if (!res) return -1;
    if (strlen(res) >= cap) return -1;
    strcpy(out, res);
    return 0;
}

void mod10_remove_tree(const char *path)
{
    struct stat st;
    if (!path || lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            mod10_remove_tree(child);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

int mod10_write_file_str(const char *path, const char *text)
{
    char parent[512];
    snprintf(parent, sizeof(parent), "%s", path);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) {
        *sl = '\0';
        (void)mod10_mkdir_p(parent);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(text);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

int mod10_read_file_str(const char *path, char *buf, size_t cap)
{
    if (!buf || cap < 2) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
}

/* ---------- ConsumerIR Tests ---------- */
static struct {
    int lock_fd_held;
    int dev_open_count;
    int order_violations;
    int ioctl_fail_first_n;
    int ioctl_calls;
    int ioctl_errno;
    int write_calls;
    char dev_path[384];
    char lock_path[384];
} g_ir_mock;

static int ir_mock_open(const char *path, int flags, unsigned int mode)
{
    (void)flags; (void)mode;
    if (strcmp(path, g_ir_mock.lock_path) == 0) return 101;
    if (strcmp(path, g_ir_mock.dev_path) == 0) {
        if (!g_ir_mock.lock_fd_held) g_ir_mock.order_violations++;
        g_ir_mock.dev_open_count++;
        return 102;
    }
    errno = ENOENT;
    return -1;
}
static int ir_mock_close(int fd)
{
    if (fd == 102 && !g_ir_mock.lock_fd_held) g_ir_mock.order_violations++;
    if (fd == 101) g_ir_mock.lock_fd_held = 0;
    return 0;
}
static int ir_mock_flock(int fd, int op)
{
    if (fd == 101) {
        if (op & LOCK_EX) g_ir_mock.lock_fd_held = 1;
        if (op & LOCK_UN) g_ir_mock.lock_fd_held = 0;
    }
    return 0;
}
static int ir_mock_is_chr(int fd) { return (fd == 102) ? 1 : 0; }
static int ir_mock_ioctl(int fd, unsigned long req, uint32_t *val)
{
    (void)fd;
    if (req != DIJUN_LIRC_SET_SEND_MODE || !val) {
        errno = EINVAL;
        return -1;
    }
    g_ir_mock.ioctl_calls++;
    if (g_ir_mock.ioctl_calls <= g_ir_mock.ioctl_fail_first_n) {
        errno = g_ir_mock.ioctl_errno;
        return -1;
    }
    return 0;
}
static ssize_t ir_mock_write(int fd, const void *buf, size_t len)
{
    (void)fd; (void)buf;
    g_ir_mock.write_calls++;
    return (ssize_t)len;
}

static void *ir_v1_busy_server(void *arg)
{
    int lfd = *(int *)arg;
    struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 2000) > 0) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            struct dijun_ir_v1_req_hdr req;
            if (read(cfd, &req, sizeof(req)) == (ssize_t)sizeof(req)) {
                size_t rem = (size_t)req.pattern_count * sizeof(int32_t);
                uint8_t drain[256];
                while (rem > 0) {
                    size_t chunk = rem < sizeof(drain) ? rem : sizeof(drain);
                    ssize_t r = read(cfd, drain, chunk);
                    if (r <= 0) break;
                    rem -= (size_t)r;
                }
                struct dijun_ir_v1_resp_hdr rsp;
                memset(&rsp, 0, sizeof(rsp));
                rsp.magic = DIJUN_IR_V1_MAGIC;
                rsp.version = DIJUN_IR_V1_VERSION;
                rsp.opcode = req.opcode;
                rsp.seq_id = req.seq_id;
                rsp.status = -EBUSY;
                (void)write(cfd, &rsp, sizeof(rsp));
            }
            close(cfd);
        }
    }
    return NULL;
}

static void test_consumerir_suite(void)
{
    int fd_before = mod10_count_open_fds();
    char tmp[320];
    M10_CHECK(mod10_make_tempdir(tmp, sizeof(tmp), "ir") == 0, "ir tempdir");

    /* 1. Verify consumerir_host*.cfg dedup */
    const char *cfg_dir = getenv("MOD10_IR_CFG_DIR");
    if (cfg_dir && cfg_dir[0]) {
        const char *cfgs[2] = { "consumerir_host.cfg", "consumerir_host_chip_prod.cfg" };
        for (int i = 0; i < 2; ++i) {
            char cp[512], cbuf[8192];
            snprintf(cp, sizeof(cp), "%s/%s", cfg_dir, cfgs[i]);
            M10_CHECK(mod10_read_file_str(cp, cbuf, sizeof(cbuf)) == 0, "ir read cfg");
            M10_CHECK(strstr(cbuf, "insmod ") == NULL, "ir cfg zero duplicate insmod");
            M10_CHECK(strstr(cbuf, "start consumerir_host") == NULL, "ir cfg zero duplicate start");
            M10_CHECK(strstr(cbuf, "chown consumerir_host consumerir_host /dev/ir_spi") != NULL,
                      "ir cfg chown consumerir_host");
            M10_CHECK(strstr(cbuf, "chmod 0660 /dev/ir_spi") != NULL, "ir cfg chmod 0660");
        }
    }

    struct consumerir_dev_abi *dev = NULL;
    M10_CHECK(consumerir_open(NULL) == -EINVAL, "ir open null");
    M10_CHECK(consumerir_open(&dev) == 0 && dev != NULL, "ir open ok");
    M10_CHECK(dev->get_num_carrier_freqs(dev) >= 1, "ir num freqs >= 1");

    int pat[4] = { 9000, 4500, 560, 560 };
    M10_CHECK(dev->transmit(NULL, 38000, pat, 4) == -EINVAL, "ir tx null dev");
    M10_CHECK(dev->transmit(dev, 38000, NULL, 4) == -EINVAL, "ir tx null pat");
    M10_CHECK(dev->transmit(dev, 38000, pat, 0) == -EINVAL, "ir tx len 0");
    M10_CHECK(dev->transmit(dev, 38000, pat, DIJUN_IR_MAX_PATTERN_LEN + 1) == -EINVAL, "ir tx len > max");
    M10_CHECK(dev->transmit(dev, 20000, pat, 4) == -EINVAL, "ir tx freq < 30k");
    M10_CHECK(dev->transmit(dev, 70000, pat, 4) == -EINVAL, "ir tx freq > 60k");

    /* Invalid DIJUN_IR_V1_SOCK canonical checks */
    const char *bad_socks[] = { "rel.sock", "/data//ir.v1", "/data/./ir.v1", "/data/../ir.v1", "/data/ir/" };
    for (size_t i = 0; i < 5; ++i) {
        setenv("DIJUN_IR_V1_SOCK", bad_socks[i], 1);
        M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -EINVAL, "ir reject unsafe v1 sock path");
    }

    /* Absent ir.v1 -> validate fallback nodes */
    char absent_sock[384], reg_dev[384], reg_lock[384], sym_p[384], fifo_p[384], bad_dev[384];
    snprintf(absent_sock, sizeof(absent_sock), "%s/no_ir.v1", tmp);
    snprintf(reg_dev, sizeof(reg_dev), "%s/ir_spi", tmp);
    snprintf(reg_lock, sizeof(reg_lock), "%s/ir.lock", tmp);
    snprintf(sym_p, sizeof(sym_p), "%s/sym", tmp);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo", tmp);
    mod10_write_file_str(reg_dev, "");
    mod10_write_file_str(reg_lock, "");
    M10_CHECK(symlink(reg_dev, sym_p) == 0, "ir symlink");
    M10_CHECK(mkfifo(fifo_p, 0600) == 0, "ir fifo");
    /* Reject symlink / FIFO / regular file at DIJUN_IR_V1_SOCK without falling back */
    setenv("DIJUN_IR_V1_SOCK", sym_p, 1);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ELOOP, "ir reject v1 sock symlink");
    setenv("DIJUN_IR_V1_SOCK", fifo_p, 1);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ENOTSOCK, "ir reject v1 sock fifo");
    setenv("DIJUN_IR_V1_SOCK", reg_dev, 1);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ENOTSOCK, "ir reject v1 sock regular file");
    setenv("DIJUN_IR_V1_SOCK", absent_sock, 1);

    dijun_ir_set_paths_for_test(sym_p, reg_lock);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ELOOP, "ir reject dev symlink");
    dijun_ir_set_paths_for_test(fifo_p, reg_lock);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ENOTTY, "ir reject dev fifo");
    dijun_ir_set_paths_for_test(tmp, reg_lock);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ENOTTY, "ir reject dev dir");
    dijun_ir_set_paths_for_test(reg_dev, sym_p);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -ELOOP, "ir reject lock symlink");
    dijun_ir_set_paths_for_test(reg_dev, fifo_p);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -EINVAL, "ir reject lock fifo");
    snprintf(bad_dev, sizeof(bad_dev), "%s//ir_spi", tmp);
    dijun_ir_set_paths_for_test(bad_dev, reg_lock);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -EINVAL, "ir reject double slash dev");

    /* 0x6911 nusers>1 (-EPERM) bounded retry: 2 failures + 3rd success */
    memset(&g_ir_mock, 0, sizeof(g_ir_mock));
    snprintf(g_ir_mock.dev_path, sizeof(g_ir_mock.dev_path), "%s", reg_dev);
    snprintf(g_ir_mock.lock_path, sizeof(g_ir_mock.lock_path), "%s", reg_lock);
    g_ir_mock.ioctl_fail_first_n = 2;
    g_ir_mock.ioctl_errno = EPERM;
    struct dijun_ir_sys_ops sops = {
        .open_fn = ir_mock_open,
        .close_fn = ir_mock_close,
        .ioctl_u32_fn = ir_mock_ioctl,
        .write_fn = ir_mock_write,
        .flock_fn = ir_mock_flock,
        .is_chr_fn = ir_mock_is_chr,
    };
    dijun_ir_set_paths_for_test(reg_dev, reg_lock);
    dijun_ir_set_sys_ops_for_test(&sops);
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == 0, "ir retry recovers after 2x EPERM");
    M10_CHECK(g_ir_mock.ioctl_calls == 3 && g_ir_mock.dev_open_count == 3 &&
              g_ir_mock.order_violations == 0 && g_ir_mock.write_calls == 1,
              "ir flock-before-open invariant & exact 3 attempts");

    /* Persistent EPERM stops after 2 retries (3 total) and propagates -EPERM */
    g_ir_mock.ioctl_calls = 0; g_ir_mock.dev_open_count = 0; g_ir_mock.write_calls = 0;
    g_ir_mock.ioctl_fail_first_n = 99;
    M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -EPERM, "ir persistent EPERM returned");
    M10_CHECK(g_ir_mock.ioctl_calls == 3 && g_ir_mock.write_calls == 0, "ir bounded 3 attempts");

    /* Live ir.v1 returning -EBUSY must NOT fall back to direct /dev/ir_spi open */
    char live_sock[100];
    snprintf(live_sock, sizeof(live_sock), "%s/ir.v1", tmp);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (lfd >= 0 && strlen(live_sock) < sizeof(sa.sun_path)) {
        strcpy(sa.sun_path, live_sock);
        M10_CHECK(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(lfd, 2) == 0,
                  "ir live v1 mock server bind");
        pthread_t stid;
        M10_CHECK(pthread_create(&stid, NULL, ir_v1_busy_server, &lfd) == 0, "ir server thread");
        setenv("DIJUN_IR_V1_SOCK", live_sock, 1);
        g_ir_mock.dev_open_count = 0;
        M10_CHECK(dev->transmit(dev, 38000, pat, 4) == -EBUSY, "ir live v1 EBUSY propagated");
        M10_CHECK(g_ir_mock.dev_open_count == 0, "ir live v1 EBUSY never bypasses to direct open");
        pthread_join(stid, NULL);
        close(lfd);
        unlink(live_sock);
    } else if (lfd >= 0) {
        close(lfd);
    }

    dijun_ir_set_sys_ops_for_test(NULL);
    dijun_ir_set_paths_for_test(NULL, NULL);
    unsetenv("DIJUN_IR_V1_SOCK");
    dev->close_dev(dev);
    mod10_remove_tree(tmp);
    M10_CHECK(mod10_count_open_fds() == fd_before, "ir fd_delta == 0");
}

/* ---------- pd_jeita_guard IPC + 0x20 Interlock + unattended_mode=0 Tests ---------- */
static void setup_w39_mock(const char *root)
{
    char p[512];
    const char *dirs[] = {
        "/sys/class/power_supply/battery",
        "/sys/class/power_supply/usb",
        "/sys/class/power_supply/wireless",
        "/sys/class/drm/card0-DP-1",
        "/sys/class/thermal/thermal_zone0",
        "/sys/class/thermal/thermal_zone1",
        "/sys/class/xm_power/charger/charge_interface",
        "/sys/class/xm_power/charger/charger_thermal",
        "/sys/class/xm_power/charger/wls_rev_charge",
        "/sys/class/xm_power/charger/wls_basic_charge",
        "/sys/class/xm_power/charger/smart_charge",
        "/sys/class/xm_power/charger/charger_common",
        "/sys/class/usb_role/e1ac0000.dwc3-role-switch",
        "/sys/devices/platform/soc/e1ac0000.xr_usb",
        "/data/vendor/dijun/escape_hatch",
        "/dev/unix/socket/dijun",
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", root, dirs[i]);
        mod10_mkdir_p(p);
    }
    const char *kvs[][2] = {
        { "/sys/class/power_supply/battery/capacity", "60\n" },
        { "/sys/class/power_supply/battery/temp", "300\n" },
        { "/sys/class/power_supply/battery/voltage_now", "4000000\n" },
        { "/sys/class/power_supply/usb/online", "0\n" },
        { "/sys/class/power_supply/wireless/online", "0\n" },
        { "/sys/class/drm/card0-DP-1/status", "disconnected\n" },
        { "/sys/class/thermal/thermal_zone0/type", "quiet_therm\n" },
        { "/sys/class/thermal/thermal_zone0/temp", "30000\n" },
        { "/sys/class/thermal/thermal_zone1/type", "charger_therm\n" },
        { "/sys/class/thermal/thermal_zone1/temp", "30000\n" },
        { "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n" },
        { "/data/vendor/dijun/escape_hatch/wls_fod_fault", "0\n" },
        { "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n" },
        { "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "0\n" },
        { "/data/vendor/dijun/unattended_mode", "0\n" },
        { "/data/vendor/dijun/screen_on", "1\n" },
    };
    for (size_t i = 0; i < sizeof(kvs) / sizeof(kvs[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", root, kvs[i][0]);
        mod10_write_file_str(p, kvs[i][1]);
    }
}

static int uds_roundtrip(const char *sock_path, const char *req, char *resp, size_t cap)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    strcpy(sa.sun_path, sock_path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    if (req && req[0]) {
        size_t len = strlen(req);
        if (send(fd, req, len, MSG_NOSIGNAL) != (ssize_t)len) {
            close(fd);
            return -1;
        }
    }
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 1000) <= 0) {
        close(fd);
        return -1;
    }
    ssize_t n = recv(fd, resp, cap - 1U, 0);
    close(fd);
    if (n <= 0) return -1;
    resp[n] = '\0';
    return 0;
}

struct w39_race_ctx {
    w39_guard_ctx_t *gctx;
    int listen_fd;
    char root[320];
    char sock[104];
    int stop;
    int ok_reqs;
    int invariant_breaks;
};

static void *w39_server_thread(void *arg)
{
    struct w39_race_ctx *rc = (struct w39_race_ctx *)arg;
    while (!__atomic_load_n(&rc->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { .fd = rc->listen_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 10);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            (void)w39_pd_jeita_ipc_accept_pending(rc->gctx, rc->listen_fd, 60000LL,
                                                  (uint64_t)mod10_now_ms(), 16);
        }
    }
    return NULL;
}

static void *w39_ipc_hammer(void *arg)
{
    struct w39_race_ctx *rc = (struct w39_race_ctx *)arg;
    char resp[192];
    for (int i = 0; i < 60 && !__atomic_load_n(&rc->stop, __ATOMIC_ACQUIRE); ++i) {
        const char *cmd = (i % 3 == 0) ? "SET wireless_tx 1\n" :
                          (i % 3 == 1) ? "SET wireless_tx 0\n" : "GET status\n";
        if (uds_roundtrip(rc->sock, cmd, resp, sizeof(resp)) == 0 &&
            (strncmp(resp, "OK", 2) == 0 || strncmp(resp, "ERR BUSY", 8) == 0)) {
            __atomic_fetch_add(&rc->ok_reqs, 1, __ATOMIC_RELAXED);
        }
    }
    return NULL;
}

static void *w39_usb_flipper(void *arg)
{
    struct w39_race_ctx *rc = (struct w39_race_ctx *)arg;
    char p[400];
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", rc->root);
    for (int i = 0; i < 80 && !__atomic_load_n(&rc->stop, __ATOMIC_ACQUIRE); ++i) {
        (void)mod10_write_file_str(p, (i & 1) ? "1\n" : "0\n");
        usleep(500);
    }
    return NULL;
}

static void *w39_stepper(void *arg)
{
    struct w39_race_ctx *rc = (struct w39_race_ctx *)arg;
    for (int i = 0; i < 80 && !__atomic_load_n(&rc->stop, __ATOMIC_ACQUIRE); ++i) {
        w39_guard_snapshot_t sn;
        if (w39_guard_step(rc->gctx, 60000LL, (uint64_t)mod10_now_ms(), &sn) == W39_OK) {
            if (sn.usb_online != 0 && sn.eff_revchg_mode != 0) {
                __atomic_fetch_add(&rc->invariant_breaks, 1, __ATOMIC_RELAXED);
            }
        }
        usleep(500);
    }
    return NULL;
}

static void test_pd_jeita_suite(void)
{
    int fd_before = mod10_count_open_fds();
    char tmp[320], p[512], rbuf[256];
    M10_CHECK(mod10_make_tempdir(tmp, sizeof(tmp), "w39") == 0, "w39 tempdir");
    setup_w39_mock(tmp);

    /* 1. Path safety & SO_PEERCRED strict tests */
    M10_CHECK(!w39_pd_jeita_path_is_safe(NULL), "w39 path null");
    M10_CHECK(!w39_pd_jeita_path_is_safe("rel"), "w39 path rel");
    M10_CHECK(!w39_pd_jeita_path_is_safe("/dev//pd.v1"), "w39 path double slash");
    M10_CHECK(!w39_pd_jeita_path_is_safe("/dev/./pd.v1"), "w39 path dot");
    M10_CHECK(!w39_pd_jeita_path_is_safe("/dev/../pd.v1"), "w39 path dotdot");
    M10_CHECK(!w39_pd_jeita_path_is_safe("/dev/pd/"), "w39 path trailing slash");
    M10_CHECK(w39_pd_jeita_path_is_safe(W39_PD_JEITA_SOCK_REL), "w39 path valid");

    const uint32_t ok_uids[] = { 0U, 1000U, 3025U, 5001U };
    for (size_t i = 0; i < 4; ++i) {
        M10_CHECK(w39_pd_jeita_check_peer_cred_raw(0, 12, 12, 42, ok_uids[i], false, 0),
                  "w39 cred allow privileged uid");
    }
    const uint32_t bad_uids[] = { 2000U, 3042U, 5201U, 20020054U, 65534U, UINT32_MAX };
    for (size_t i = 0; i < 6; ++i) {
        M10_CHECK(!w39_pd_jeita_check_peer_cred_raw(0, 12, 12, 42, bad_uids[i], false, 0),
                  "w39 cred deny unauth uid");
    }
    M10_CHECK(!w39_pd_jeita_check_peer_cred_raw(-1, 12, 12, 42, 0U, false, 0), "w39 cred gs_rc!=0");
    M10_CHECK(!w39_pd_jeita_check_peer_cred_raw(0, 8, 12, 42, 0U, false, 0), "w39 cred truncated");
    M10_CHECK(!w39_pd_jeita_check_peer_cred_raw(0, 12, 12, 0, 0U, false, 0), "w39 cred pid=0");
    M10_CHECK(!w39_pd_jeita_check_peer_cred_raw(0, 12, 12, -1, 0U, false, 0), "w39 cred pid=-1");

    /* 2. Init guard in default daily interactive mode (unattended_mode=0) */
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", tmp);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;
    cfg.enable_escape_watchdog = false;

    w39_guard_ctx_t gctx;
    M10_CHECK(w39_guard_init(&gctx, &cfg) == W39_OK, "w39 guard init");

    /* unattended_mode=0 boundary: SOC=85% + USB=1 + MTP/NCM + gaming_load=1 MUST stay 100% stock */
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", tmp);
    mod10_write_file_str(p, "85\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
    mod10_write_file_str(p, "1\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/usb_func_mode", tmp);
    mod10_write_file_str(p, "ncm\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/gaming_load", tmp);
    mod10_write_file_str(p, "1\n");

    w39_guard_snapshot_t sn;
    M10_CHECK(w39_guard_step(&gctx, 60000LL, 60000ULL, &sn) == W39_OK, "w39 step daily 85%");
    M10_CHECK(sn.eff_cap_pct == 100 && !sn.eff_bypass_armed && !sn.eff_auto_bypass_active &&
              sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0 && sn.xr_force_role == 0,
              "w39 unattended_mode=0 keeps 100% stock charge (no false 80% bypass)");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/usb_func_mode", tmp);
    mod10_write_file_str(p, "mtp\n");
    M10_CHECK(w39_guard_step(&gctx, 62000LL, 62000ULL, &sn) == W39_OK, "w39 step daily mtp");
    M10_CHECK(sn.eff_cap_pct == 100 && !sn.eff_auto_bypass_active && sn.eff_charge_enable == 1,
              "w39 unattended_mode=0 MTP does not stop charge");

    /* unattended_mode=1 enables 80% bypass at SOC=85% */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/unattended_mode", tmp);
    mod10_write_file_str(p, "1\n");
    M10_CHECK(w39_guard_step(&gctx, 64000LL, 64000ULL, &sn) == W39_OK, "w39 step unattended 85%");
    M10_CHECK(sn.eff_cap_pct == 80 && sn.eff_bypass_armed, "w39 unattended_mode=1 enables 80% cap");

    /* Restore unattended_mode=0 & comment/key collision test in smart_charge_mode */
    mod10_write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/usb_func_mode", tmp);
    unlink(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/gaming_load", tmp);
    unlink(p);
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
    mod10_write_file_str(p, "0\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", tmp);
    mod10_write_file_str(p, "60\n");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/smart_charge_mode", tmp);
    mod10_write_file_str(p, "# revchg=1\nupdate_rate=1\nrevchg=10\n");
    M10_CHECK(w39_guard_step(&gctx, 66000LL, 66000ULL, &sn) == W39_OK, "w39 smart_mode collision");
    M10_CHECK(sn.eff_revchg_mode == 0 && sn.eff_cap_pct == 100,
              "w39 smart_mode ignores comments, 'dp' substring & revchg=10");
    unlink(p);

    /* Symlink & FIFO in /data/vendor/dijun/charging_policy.conf rejected without blocking */
    char sec_p[400], pol_p[400];
    snprintf(sec_p, sizeof(sec_p), "%s/sec_pol", tmp);
    mod10_write_file_str(sec_p, "revchg=1\ncap=50\n");
    snprintf(pol_p, sizeof(pol_p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
    M10_CHECK(symlink(sec_p, pol_p) == 0, "w39 symlink policy conf");
    M10_CHECK(w39_guard_step(&gctx, 67000LL, 67000ULL, &sn) == W39_OK, "w39 step symlink conf");
    M10_CHECK(sn.eff_revchg_mode == 0 && sn.eff_cap_pct == 100, "w39 ignores symlink policy conf");
    unlink(pol_p);
    M10_CHECK(mkfifo(pol_p, 0600) == 0, "w39 fifo policy conf");
    int64_t t0 = mod10_now_ms();
    M10_CHECK(w39_guard_step(&gctx, 68000LL, 68000ULL, &sn) == W39_OK, "w39 step fifo conf");
    M10_CHECK((mod10_now_ms() - t0) < 200, "w39 fifo policy conf nonblock");
    unlink(pol_p);

    /* 3. pd_jeita.v1 real UDS listen + SO_PEERCRED + cccv_ichg_ratio + 0x20 interlock & rollback */
    char sock_p[104];
    snprintf(sock_p, sizeof(sock_p), "%s/pd.v1", tmp);
    M10_CHECK(strlen(sock_p) < 100, "w39 short sock path fits sun_path");
    /* Refuse symlink at socket path */
    M10_CHECK(symlink(sec_p, sock_p) == 0, "w39 sock symlink");
    M10_CHECK(w39_pd_jeita_ipc_listen_open(sock_p) < 0, "w39 refuse symlink sock path");
    unlink(sock_p);

    int lfd = w39_pd_jeita_ipc_listen_open(sock_p);
    M10_CHECK(lfd >= 0, "w39 listen open ok");

    struct w39_race_ctx rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.gctx = &gctx;
    rctx.listen_fd = lfd;
    snprintf(rctx.root, sizeof(rctx.root), "%s", tmp);
    snprintf(rctx.sock, sizeof(rctx.sock), "%s", sock_p);

    pthread_t srv_tid;
    M10_CHECK(pthread_create(&srv_tid, NULL, w39_server_thread, &rctx) == 0, "w39 srv start");

    /* If host UID is non-root and not in {0,1000,3025,5001}, must be denied before allow_extra */
    uid_t my_uid = getuid();
    if (my_uid != 0U && my_uid != 1000U && my_uid != 3025U && my_uid != 5001U) {
        int urc = uds_roundtrip(sock_p, "PING\n", rbuf, sizeof(rbuf));
        M10_CHECK(urc < 0 || strncmp(rbuf, "ERR EACCES", 10) == 0,
                  "w39 unauth peer denied with ERR EACCES over real UDS");
    }
    w39_guard_set_test_peer_uid(&gctx, true, (uint32_t)my_uid);

    M10_CHECK(uds_roundtrip(sock_p, "PING\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK PONG", 7) == 0, "w39 PING");
    M10_CHECK(uds_roundtrip(sock_p, "GET wireless_tx\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 0", 4) == 0, "w39 GET wireless_tx initial 0");
    M10_CHECK(uds_roundtrip(sock_p, "SET cccv_ichg_ratio 0@100,1@100\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 100", 6) == 0, "w39 cccv 100 ok");
    M10_CHECK(uds_roundtrip(sock_p, "SET cccv_ichg_ratio 0@80\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "ERR BUSY", 8) == 0, "w39 cccv 80 refused BUSY");
    M10_CHECK(uds_roundtrip(sock_p, "SET cccv_ichg_ratio ;reboot\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "ERR INVAL", 9) == 0, "w39 cccv inject refused INVAL");
    M10_CHECK(uds_roundtrip(sock_p, "SET cccv_ichg_ratio 0@101\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "ERR INVAL", 9) == 0, "w39 cccv >100 refused INVAL");
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 2\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "ERR INVAL", 9) == 0, "w39 wireless_tx 2 refused INVAL");

    /* Happy path: idle healthy -> SET wireless_tx 1 succeeds */
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 1\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 1", 4) == 0, "w39 SET wireless_tx 1 ok");
    M10_CHECK(uds_roundtrip(sock_p, "GET wireless_tx\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 1", 4) == 0, "w39 GET wireless_tx == 1");
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 0\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 0", 4) == 0, "w39 SET wireless_tx 0 ok");

    /* Pause server thread briefly to test all 9 0x20 interlock triggers + rollback cleanly */
    const struct {
        const char *label;
        const char *rel;
        const char *bad_val;
        const char *good_val;
        int64_t uptime_ms;
    } kInterlocks[] = {
        { "usb_online", "/sys/class/power_supply/usb/online", "1\n", "0\n", 60000LL },
        { "wls_online", "/sys/class/power_supply/wireless/online", "1\n", "0\n", 60000LL },
        { "low_soc_24", "/sys/class/power_supply/battery/capacity", "24\n", "60\n", 60000LL },
        { "skin_450", "/sys/class/thermal/thermal_zone0/temp", "45000\n", "30000\n", 60000LL },
        { "btemp_450", "/sys/class/power_supply/battery/temp", "450\n", "300\n", 60000LL },
        { "fod_1", "/data/vendor/dijun/escape_hatch/wls_fod_fault", "1\n", "0\n", 60000LL },
        { "jeita_cold", "/sys/class/power_supply/battery/temp", "-120\n", "300\n", 60000LL },
        { "chg_therm_600", "/sys/class/thermal/thermal_zone1/temp", "60000\n", "30000\n", 60000LL },
        { "gate1_5s", NULL, NULL, NULL, 5000LL },
    };
    for (size_t i = 0; i < sizeof(kInterlocks) / sizeof(kInterlocks[0]); ++i) {
        /* Pre-seed stale reverse_10w_enabled=1 to prove every 0x20 block rolls back disk state */
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
        mod10_write_file_str(p, "reverse_10w_enabled=1\n");
        if (kInterlocks[i].rel) {
            snprintf(p, sizeof(p), "%s%s", tmp, kInterlocks[i].rel);
            mod10_write_file_str(p, kInterlocks[i].bad_val);
        }
        char lresp[192] = {0};
        (void)w39_pd_jeita_ipc_handle_line(&gctx, kInterlocks[i].uptime_ms,
                                           70000ULL + i * 1000ULL,
                                           "SET wireless_tx 1", lresp, sizeof(lresp));
        M10_CHECK(strncmp(lresp, "ERR BUSY fuses=0x", 17) == 0, kInterlocks[i].label);
        unsigned int fuses = 0U;
        if (sscanf(lresp, "ERR BUSY fuses=0x%x", &fuses) == 1) {
            M10_CHECK((fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0U,
                      "w39 0x20 fuse bit asserted");
        }
        char hw_rev[16] = {0};
        snprintf(p, sizeof(p), "%s/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", tmp);
        M10_CHECK(mod10_read_file_str(p, hw_rev, sizeof(hw_rev)) == 0 && hw_rev[0] == '0',
                  "w39 reverse_chg_mode remains 0 on 0x20 block");

        /* Clear fault (e.g. unplug USB): verify revchg does NOT secretly turn on! */
        if (kInterlocks[i].rel) {
            snprintf(p, sizeof(p), "%s%s", tmp, kInterlocks[i].rel);
            mod10_write_file_str(p, kInterlocks[i].good_val);
        }
        /* Verify charging_policy.conf also persisted reverse_10w_enabled=0 (survives daemon restart) */
        char conf_buf[512] = {0};
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
        M10_CHECK(mod10_read_file_str(p, conf_buf, sizeof(conf_buf)) == 0 &&
                  strstr(conf_buf, "reverse_10w_enabled=0") != NULL &&
                  strstr(conf_buf, "reverse_10w_enabled=1") == NULL,
                  "w39 charging_policy.conf persisted reverse_10w_enabled=0 on block");
        M10_CHECK(w39_guard_step(&gctx, 80000LL, 80000ULL + i * 1000ULL, &sn) == W39_OK,
                  "w39 post-unplug step");
        M10_CHECK(sn.eff_revchg_mode == 0, "w39 rollback prevents stealth revchg after unplug");
    }

    /* Mid-session wireless RX arrival while IPC wireless_tx=1 is active MUST drop revchg_mode=0 */
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 1\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 1", 4) == 0, "w39 enable wireless_tx before RX pad");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/wireless/online", tmp);
    mod10_write_file_str(p, "1\n");
    M10_CHECK(w39_guard_step(&gctx, 90000LL, 90000ULL, &sn) == W39_OK &&
              sn.eff_revchg_mode == 0 &&
              (sn.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) != 0U,
              "w39 mid-session wireless RX online atomically cuts active wireless_tx (0x20)");
    mod10_write_file_str(p, "0\n");
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 0\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "OK 0", 4) == 0, "w39 restore wireless_tx 0");

    /* Spaced key in charging_policy.conf ("reverse_10w_enabled = 1" / "revchg \t= 1") rollback */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
    mod10_write_file_str(p, "reverse_10w_enabled = 1\ncap=100\n  revchg \t= 1\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
    mod10_write_file_str(p, "1\n");
    M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 1\n", rbuf, sizeof(rbuf)) == 0 &&
              strncmp(rbuf, "ERR BUSY", 8) == 0, "w39 block with spaced conf key");
    {
        char cbuf[512] = {0};
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
        M10_CHECK(mod10_read_file_str(p, cbuf, sizeof(cbuf)) == 0 &&
                  strstr(cbuf, "reverse_10w_enabled=0") != NULL &&
                  strstr(cbuf, "= 1") == NULL &&
                  strstr(cbuf, "cap=100") != NULL,
                  "w39 spaced reverse_10w_enabled/revchg keys replaced without leaving stale = 1");
    }
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
    mod10_write_file_str(p, "0\n");

    /* Oversized charging_policy.conf (>=1024 B) must NOT be silently truncated */
    {
        char big_conf[1200];
        memset(big_conf, 'a', sizeof(big_conf) - 2);
        big_conf[0] = '#';
        big_conf[1] = ' ';
        big_conf[sizeof(big_conf) - 2] = '\n';
        big_conf[sizeof(big_conf) - 1] = '\0';
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", tmp);
        mod10_write_file_str(p, big_conf);
        (void)uds_roundtrip(sock_p, "SET wireless_tx 0\n", rbuf, sizeof(rbuf));
        struct stat bst;
        M10_CHECK(lstat(p, &bst) == 0 && bst.st_size == (off_t)(sizeof(big_conf) - 1),
                  "w39 oversized charging_policy.conf preserved intact (not truncated)");
        unlink(p);
    }

    /* Read-only reverse_chg_mode sysfs write failure must NOT report OK 1 (when non-root) */
    if (geteuid() != 0) {
        char rp[512];
        snprintf(rp, sizeof(rp), "%s/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", tmp);
        mod10_write_file_str(rp, "0\n");
        M10_CHECK(chmod(rp, 0444) == 0, "w39 chmod reverse_chg_mode 0444");
        M10_CHECK(uds_roundtrip(sock_p, "SET wireless_tx 1\n", rbuf, sizeof(rbuf)) == 0 &&
                  strncmp(rbuf, "ERR BUSY", 8) == 0,
                  "w39 readonly reverse_chg_mode fails closed (does not lie OK 1)");
        M10_CHECK(chmod(rp, 0644) == 0, "w39 restore reverse_chg_mode 0644");
    }

    /* Symlink/FIFO at charge_policy.state, pd_jeita_guard.status & active_port_mode rejected safely */
    {
        char sp_st[512], sp_js[512], sp_ap[512];
        snprintf(sp_st, sizeof(sp_st), "%s/data/vendor/dijun/charge_policy.state", tmp);
        snprintf(sp_js, sizeof(sp_js), "%s/data/vendor/dijun/escape_hatch/pd_jeita_guard.status", tmp);
        snprintf(sp_ap, sizeof(sp_ap), "%s/data/vendor/dijun/escape_hatch/active_port_mode", tmp);
        unlink(sp_st); unlink(sp_js); unlink(sp_ap);
        M10_CHECK(symlink(sec_p, sp_st) == 0 && symlink(sec_p, sp_js) == 0,
                  "w39 symlink state/status files");
        M10_CHECK(mkfifo(sp_ap, 0600) == 0, "w39 fifo active_port_mode");
        int64_t ts0 = mod10_now_ms();
        M10_CHECK(w39_guard_step(&gctx, 92000LL, 92000ULL, &sn) == W39_OK,
                  "w39 step with symlink state/status & fifo active_port_mode");
        M10_CHECK((mod10_now_ms() - ts0) < 200, "w39 fifo active_port_mode nonblock");
        struct stat lst1, lst2;
        M10_CHECK(lstat(sp_st, &lst1) == 0 && S_ISLNK(lst1.st_mode) &&
                  lstat(sp_js, &lst2) == 0 && S_ISLNK(lst2.st_mode),
                  "w39 refuses to replace symlink state/status files");
        unlink(sp_st); unlink(sp_js); unlink(sp_ap);
    }

    /* 4. 8-thread TSan concurrency storm (4 IPC + 2 USB flippers + 2 steppers) */
    pthread_t th_ipc[4], th_usb[2], th_stp[2];
    for (int i = 0; i < 4; ++i)
        M10_CHECK(pthread_create(&th_ipc[i], NULL, w39_ipc_hammer, &rctx) == 0, "w39 ipc th");
    for (int i = 0; i < 2; ++i)
        M10_CHECK(pthread_create(&th_usb[i], NULL, w39_usb_flipper, &rctx) == 0, "w39 usb th");
    for (int i = 0; i < 2; ++i)
        M10_CHECK(pthread_create(&th_stp[i], NULL, w39_stepper, &rctx) == 0, "w39 stp th");
    for (int i = 0; i < 4; ++i) pthread_join(th_ipc[i], NULL);
    for (int i = 0; i < 2; ++i) pthread_join(th_usb[i], NULL);
    for (int i = 0; i < 2; ++i) pthread_join(th_stp[i], NULL);
    __atomic_store_n(&rctx.stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, NULL);

    M10_CHECK(rctx.ok_reqs == 240, "w39 all 240 concurrent UDS requests handled");
    M10_CHECK(rctx.invariant_breaks == 0, "w39 zero usb_online+revchg invariant breaks");

    close(lfd);
    unlink(sock_p);
    w39_guard_destroy(&gctx);
    mod10_remove_tree(tmp);
    M10_CHECK(mod10_count_open_fds() == fd_before, "w39 fd_delta == 0");
}

/* ---------- dijun_battery_ro Boundary & Overflow Tests ---------- */
static void test_battery_ro_boundaries(void)
{
    int fd_before = mod10_count_open_fds();
    char tmp[320], p[512];
    M10_CHECK(mod10_make_tempdir(tmp, sizeof(tmp), "bro") == 0, "bro tempdir");

    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery", tmp);
    mod10_mkdir_p(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", tmp);
    mod10_mkdir_p(p);

    /* Reject unsafe sysroot paths */
    dijun_battery_ro_set_sysroot(tmp);
    char bad_sr[384];
    snprintf(bad_sr, sizeof(bad_sr), "%s//sys", tmp);
    dijun_battery_ro_set_sysroot(bad_sr);
    M10_CHECK(strcmp(dijun_battery_ro_get_sysroot(), tmp) == 0, "bro reject double slash sysroot");
    snprintf(bad_sr, sizeof(bad_sr), "%s/./sys", tmp);
    dijun_battery_ro_set_sysroot(bad_sr);
    M10_CHECK(strcmp(dijun_battery_ro_get_sysroot(), tmp) == 0, "bro reject dot seg sysroot");
    snprintf(bad_sr, sizeof(bad_sr), "%s/../sys", tmp);
    dijun_battery_ro_set_sysroot(bad_sr);
    M10_CHECK(strcmp(dijun_battery_ro_get_sysroot(), tmp) == 0, "bro reject dotdot sysroot");

    /* INT64_MIN current_now + huge full_uah/design_uah pure 64-bit health calc (zero UB) */
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", tmp);
    mod10_write_file_str(p, "75\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/voltage_now", tmp);
    mod10_write_file_str(p, "4100000\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/present", tmp);
    mod10_write_file_str(p, "1\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/current_now", tmp);
    mod10_write_file_str(p, "-9223372036854775808\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/charge_full_design", tmp);
    mod10_write_file_str(p, "9000000000000000000\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/charge_full", tmp);
    mod10_write_file_str(p, "7200000000000000000\n");

    DijunBatteryRoSnapshot snap;
    M10_CHECK(dijun_battery_ro_sample(&snap) == 0, "bro sample INT64_MIN & huge uAh ok");
    M10_CHECK(snap.battery_health_pct == 80, "bro scaled 64-bit health == 80%");

    snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/charge_full", tmp);
    mod10_write_file_str(p, "9223372036854775807\n");
    M10_CHECK(dijun_battery_ro_sample(&snap) == 0 && snap.battery_health_pct == 100,
              "bro INT64_MAX clamped to 100%");

    /* Symlink & FIFO at charge_policy.state must NOT be followed or block */
    char sec[400], stp[400];
    snprintf(sec, sizeof(sec), "%s/fake_state", tmp);
    mod10_write_file_str(sec, "revchg=1\ncap=50\nbypass=1\n");
    snprintf(stp, sizeof(stp), "%s/data/vendor/dijun/charge_policy.state", tmp);
    M10_CHECK(symlink(sec, stp) == 0, "bro symlink policy state");
    M10_CHECK(dijun_battery_ro_sample(&snap) == 0 && snap.wireless_revchg_active == 0 &&
              snap.bypass_active == 0, "bro ignores symlink charge_policy.state");
    unlink(stp);
    M10_CHECK(mkfifo(stp, 0600) == 0, "bro fifo policy state");
    int64_t t0 = mod10_now_ms();
    M10_CHECK(dijun_battery_ro_sample(&snap) == 0, "bro ignores fifo charge_policy.state");
    M10_CHECK((mod10_now_ms() - t0) < 200, "bro fifo policy state nonblock");
    unlink(stp);

    /* FIFO at sysfs capacity node must NOT block (and stale errno must not leak) */
    char capp[400];
    snprintf(capp, sizeof(capp), "%s/sys/class/power_supply/battery/capacity", tmp);
    unlink(capp);
    M10_CHECK(mkfifo(capp, 0600) == 0, "bro fifo capacity");
    errno = EACCES;
    t0 = mod10_now_ms();
    (void)dijun_battery_ro_sample(&snap);
    M10_CHECK((mod10_now_ms() - t0) < 200, "bro fifo capacity nonblock");
    unlink(capp);

    /* Xiaomi OS4 MCA real_type strings HVDCP_3 / HVDCP_3_B / HVDCP_3P5 -> AC fast charge */
    mod10_write_file_str(capp, "65\n");
    snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", tmp);
    mod10_write_file_str(p, "1\n");
    const char *bro_hv[] = { "HVDCP_3", "HVDCP_3_B", "HVDCP_3P5" };
    for (size_t hi = 0; hi < 3u; ++hi) {
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/real_type", tmp);
        mod10_write_file_str(p, bro_hv[hi]);
        M10_CHECK(dijun_battery_ro_sample(&snap) == 0 && snap.plugged_type == 1,
                  "bro recognizes OS4 HVDCP_3* as AC charger");
    }

    dijun_battery_ro_set_sysroot("/");
    mod10_remove_tree(tmp);
    M10_CHECK(mod10_count_open_fds() == fd_before, "bro fd_delta == 0");
}

int main(void)
{
    int fd_start = mod10_count_open_fds();
    test_consumerir_suite();
    test_pd_jeita_suite();
    test_battery_ro_boundaries();
    mod10_run_nfc_tests();
    mod10_run_udc_tests();
    mod10_run_kmod_tests();
    int fd_end = mod10_count_open_fds();
    M10_CHECK(fd_start == fd_end, "global fd_delta == 0");
    printf("MOD10_B1_TEST_SUMMARY pass=%d fail=%d fd=%d->%d\n",
           g_pass, g_fail, fd_start, fd_end);
    return (g_fail == 0 && fd_start == fd_end) ? 0 : 1;
}

#endif /* part selector */
