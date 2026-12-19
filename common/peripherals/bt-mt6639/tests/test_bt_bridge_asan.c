/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_bt_bridge_asan.c - Comprehensive Normal / ASan+UBSan+LSan / TSan verification suite
 *                         for dijun MT6639 Bluetooth 5.4 bridge & libbt_vendor.z.so.
 *
 * Covers:
 *   1. Strict CLI / env numeric & mode parsing + hard clamping (open_retry_ms <= 4000ms)
 *   2. Exact 63-site VSC classification (Google 0xFD53..0xFD5F & MTK native zero-block)
 *   3. 128 KiB H4 ring buffer: CMD/ACL/SCO/EVT/ISO boundaries (full 65540 B max ACL), bad type, wrap-around
 *   4. FIFO late-reply suppression, duplicate in-flight VSCs, NOP credit resync, short EVT
 *   5. 8-thread concurrent bounded LRU neg_cache stress + atomic persistence + poison rejection
 *   6. Real CLI spawn validation (--open-retry-ms 6000/4500/0/-1/abc, --block-vsc guard)
 *   7. Real PTY E2E: --wait-dev, 0xFD61 byte-by-byte split, 800ms watchdog, 13 Google + 5 MTK
 *      passthrough, slow Google VSC not timed out, sticky multi-type H4 burst, 20 consecutive
 *      BT off/on toggle cycles hitting daemon neg_cache, cross-restart cache file reload
 *   8. 0xFC72 8-byte voice interface frame (01 72 FC 04 49 00 80 00) A/B:
 *      off / --inject-fc72 (fwcfg) / env / env+CLI override / post-reset / ACK timeout + late drop
 *   9. Malformed H4 client session isolation & recovery
 *  10. libbt_vendor.z.so LPM=5000ms, 8-thread concurrent stress, retry budget clamp <= 4000ms
 *  11. Strict fd_delta == 0 check across all tests
 */
#define _XOPEN_SOURCE 600
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "dijun_bt_core.h"

static uint64_t mono_ms(void)
{
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void msleep(unsigned int ms)
{
    struct timespec ts = { (time_t)(ms / 1000U), (long)(ms % 1000U) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    assert(d != NULL);
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') {
            continue;
        }
        if (atoi(e->d_name) != dfd) {
            n++;
        }
    }
    closedir(d);
    return n;
}

static int write_exact(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    size_t got = 0U;
    uint64_t end = mono_ms() + (uint64_t)timeout_ms;
    while (got < len) {
        uint64_t now = mono_ms();
        if (now >= end) {
            return -ETIMEDOUT;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, (int)(end - now));
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return -ETIMEDOUT;
        }
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -EIO;
        }
        got += (size_t)n;
    }
    return 0;
}

static int wait_for_file(const char *path, int timeout_ms)
{
    uint64_t end = mono_ms() + (uint64_t)timeout_ms;
    while (mono_ms() < end) {
        if (access(path, F_OK) == 0) {
            return 0;
        }
        msleep(15U);
    }
    return -ETIMEDOUT;
}

static int connect_unix_retry(const char *path, int timeout_ms)
{
    assert(strlen(path) < sizeof(((struct sockaddr_un *)0)->sun_path));
    uint64_t end = mono_ms() + (uint64_t)timeout_ms;
    while (mono_ms() < end) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert(fd >= 0);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, path, strlen(path) + 1U);
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        msleep(15U);
    }
    return -1;
}

static char *slurp_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    assert(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    assert(sz >= 0);
    assert(fseek(f, 0, SEEK_SET) == 0);
    char *buf = (char *)calloc(1U, (size_t)sz + 1U);
    assert(buf != NULL);
    if (sz > 0) {
        assert(fread(buf, 1U, (size_t)sz, f) == (size_t)sz);
    }
    fclose(f);
    return buf;
}

static void stop_and_reap(pid_t pid)
{
    int st = 0;
    for (int i = 0; i < 40; ++i) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            return;
        }
        msleep(25U);
    }
    (void)kill(pid, SIGTERM);
    assert(waitpid(pid, &st, 0) == pid);
}

static int run_cli_expect_exit(const char *bridge_bin, char *const argv[])
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        execv(bridge_bin, argv);
        _exit(127);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st));
    return WEXITSTATUS(st);
}

/* ============================================================================
 * 1. Unit tests: strict parsers & clamping
 * ============================================================================ */
static void test_unit_parsers_and_clamping(void)
{
    uint32_t u32 = 0U;
    uint16_t u16 = 0U;
    int cl = 0;

    assert(dijun_bt_parse_u32_strict(NULL, &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("-1", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("+5", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict(" 10", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("10 ", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("10ms", &u32) == -EINVAL);
    assert(dijun_bt_parse_u32_strict("4294967296", &u32) == -ERANGE);
    assert(dijun_bt_parse_u32_strict("4294967295", &u32) == 0 && u32 == UINT32_MAX);
    assert(dijun_bt_parse_u32_strict("0", &u32) == 0 && u32 == 0U);

    assert(dijun_bt_parse_u16_hex_strict(NULL, &u16) == -EINVAL);
    assert(dijun_bt_parse_u16_hex_strict("", &u16) == -EINVAL);
    assert(dijun_bt_parse_u16_hex_strict("0x", &u16) == -EINVAL);
    assert(dijun_bt_parse_u16_hex_strict("-1", &u16) == -EINVAL);
    assert(dijun_bt_parse_u16_hex_strict("0x10000", &u16) == -ERANGE);
    assert(dijun_bt_parse_u16_hex_strict("0xzzzz", &u16) == -EINVAL);
    assert(dijun_bt_parse_u16_hex_strict("0xfd61", &u16) == 0 && u16 == 0xfd61U);
    assert(dijun_bt_parse_u16_hex_strict("FC72", &u16) == 0 && u16 == 0xfc72U);

    assert(dijun_bt_parse_open_retry_ms("2500", &u32, &cl) == 0 && u32 == 2500U && cl == 0);
    assert(dijun_bt_parse_open_retry_ms("4000", &u32, &cl) == 0 && u32 == 4000U && cl == 0);
    assert(dijun_bt_parse_open_retry_ms("4500", &u32, &cl) == 0 && u32 == 4000U && cl == 1);
    assert(dijun_bt_parse_open_retry_ms("6000", &u32, &cl) == 0 && u32 == 4000U && cl == 1);
    assert(dijun_bt_parse_open_retry_ms("20000", &u32, &cl) == 0 && u32 == 4000U && cl == 1);
    assert(dijun_bt_parse_open_retry_ms("0", &u32, &cl) == 0 && u32 == 100U && cl == -1);
    assert(dijun_bt_parse_open_retry_ms("99", &u32, &cl) == 0 && u32 == 100U && cl == -1);
    assert(dijun_bt_parse_open_retry_ms("-1", &u32, &cl) == -EINVAL);
    assert(dijun_bt_parse_open_retry_ms("-500", &u32, &cl) == -EINVAL);
    assert(dijun_bt_parse_open_retry_ms("abc", &u32, &cl) == -EINVAL);

    assert(dijun_bt_parse_vsc_timeout_ms("800", &u32, &cl) == 0 && u32 == 800U && cl == 0);
    assert(dijun_bt_parse_vsc_timeout_ms("0", &u32, &cl) == 0 && u32 == 100U && cl == -1);
    assert(dijun_bt_parse_vsc_timeout_ms("9000", &u32, &cl) == 0 && u32 == 4000U && cl == 1);
    assert(dijun_bt_parse_vsc_timeout_ms("-10", &u32, &cl) == -EINVAL);

    assert(dijun_bt_parse_fc72_timeout_ms("800", &u32, &cl) == 0 && u32 == 800U && cl == 0);
    assert(dijun_bt_parse_fc72_timeout_ms("10", &u32, &cl) == 0 && u32 == 100U && cl == -1);
    assert(dijun_bt_parse_fc72_timeout_ms("9999", &u32, &cl) == 0 && u32 == 2000U && cl == 1);

    DijunFc72Mode fm = DIJUN_FC72_MODE_FWCFG;
    assert(dijun_bt_parse_fc72_mode("0", &fm) == 0 && fm == DIJUN_FC72_MODE_OFF);
    assert(dijun_bt_parse_fc72_mode("off", &fm) == 0 && fm == DIJUN_FC72_MODE_OFF);
    assert(dijun_bt_parse_fc72_mode("1", &fm) == 0 && fm == DIJUN_FC72_MODE_FWCFG);
    assert(dijun_bt_parse_fc72_mode("fwcfg", &fm) == 0 && fm == DIJUN_FC72_MODE_FWCFG);
    assert(dijun_bt_parse_fc72_mode("post-reset", &fm) == 0 && fm == DIJUN_FC72_MODE_POST_RESET);
    assert(dijun_bt_parse_fc72_mode("post_reset", &fm) == 0 && fm == DIJUN_FC72_MODE_POST_RESET);
    assert(dijun_bt_parse_fc72_mode("bogus", &fm) == -EINVAL);
    assert(dijun_bt_parse_fc72_mode("", &fm) == -EINVAL);
    assert(dijun_bt_parse_fc72_mode(NULL, &fm) == -EINVAL);
    printf("[PASS] test_unit_parsers_and_clamping\n");
}

/* ============================================================================
 * 2. Unit tests: 63-site VSC classification & builders
 * ============================================================================ */
static void test_unit_vsc_classifier_63_sites(void)
{
    const uint16_t core_ops[] = { 0x0000U, 0x0401U, 0x0c03U, 0x1001U, 0x1009U, 0x2001U, 0xfbffU };
    for (size_t i = 0; i < sizeof(core_ops) / sizeof(core_ops[0]); ++i) {
        assert(dijun_vsc_classify(core_ops[i]) == DIJUN_VSC_CLASS_CORE_HCI);
        assert(!dijun_vsc_is_cacheable(core_ops[i]));
        assert(!dijun_vsc_can_dynamic_block(core_ops[i]));
        assert(!dijun_vsc_should_track(core_ops[i]));
    }

    for (uint16_t op = 0xfd53U; op <= 0xfd5fU; ++op) {
        assert(dijun_vsc_classify(op) == DIJUN_VSC_CLASS_GOOGLE_STD);
        assert(!dijun_vsc_is_cacheable(op));
        assert(!dijun_vsc_can_dynamic_block(op));
        assert(!dijun_vsc_should_track(op));
        const char *reason = NULL;
        assert(dijun_vsc_session_should_intercept(NULL, NULL, &op, 1U, 1, op, &reason) == 0);
    }

    const uint16_t mtk_ops[] = {
        0xfc1aU, 0xfc1bU, 0xfc22U, 0xfc2dU, 0xfc6fU, 0xfc72U, 0xfc74U,
        0xfc75U, 0xfc76U, 0xfc79U, 0xfc7aU, 0xfc7bU, 0xfc7cU, 0xfc7dU,
        0xfc93U, 0xfcb0U, 0xfcc5U, 0xfcfbU, 0xfcfcU
    };
    for (size_t i = 0; i < sizeof(mtk_ops) / sizeof(mtk_ops[0]); ++i) {
        uint16_t op = mtk_ops[i];
        assert(dijun_vsc_classify(op) == DIJUN_VSC_CLASS_MTK_NATIVE);
        assert(!dijun_vsc_is_huawei_known_obs(op));
        assert(!dijun_vsc_is_huawei_static_blocked(op));
        assert(!dijun_vsc_is_cacheable(op));
        assert(!dijun_vsc_can_dynamic_block(op));
        assert(!dijun_vsc_should_track(op));
        assert(dijun_vsc_session_should_intercept(NULL, NULL, &op, 1U, 1, op, NULL) == 0);
    }

    assert(dijun_vsc_classify(0xfd61U) == DIJUN_VSC_CLASS_HUAWEI_STATIC_BLK);
    assert(!dijun_vsc_is_cacheable(0xfd61U));
    const char *r = NULL;
    assert(dijun_vsc_session_should_intercept(NULL, NULL, NULL, 0U, 0, 0xfd61U, &r) == 1);
    assert(strcmp(r, "huawei_vsc_static") == 0);

    const uint16_t hw_ops[] = {
        0xfc09U, 0xfc0bU, 0xfc17U, 0xfc1eU, 0xfc1fU, 0xfc28U, 0xfc4aU,
        0xfc4bU, 0xfc4cU, 0xfc4fU, 0xfc50U, 0xfc57U, 0xfc64U, 0xfc7fU,
        0xfcdaU, 0xfe01U, 0xfe02U, 0xfe04U, 0xfe99U, 0xfff1U
    };
    for (size_t i = 0; i < sizeof(hw_ops) / sizeof(hw_ops[0]); ++i) {
        uint16_t op = hw_ops[i];
        assert(dijun_vsc_classify(op) == DIJUN_VSC_CLASS_HUAWEI_KNOWN_OBS);
        assert(!dijun_vsc_is_google_std(op));
        assert(!dijun_vsc_is_mtk_native(op));
        assert(dijun_vsc_is_cacheable(op));
        assert(dijun_vsc_can_dynamic_block(op));
        assert(dijun_vsc_should_track(op));
        assert(dijun_vsc_session_should_intercept(NULL, NULL, NULL, 0U, 0, op, &r) == 0);
        assert(dijun_vsc_session_should_intercept(NULL, NULL, NULL, 0U, 1, op, &r) == 1);
        assert(strcmp(r, "huawei_vsc_policy") == 0);
    }

    assert(dijun_vsc_classify(0xfd60U) == DIJUN_VSC_CLASS_UNKNOWN_VSC);
    assert(dijun_vsc_classify(0xffffU) == DIJUN_VSC_CLASS_UNKNOWN_VSC);
    assert(dijun_vsc_classify(0xfc00U) == DIJUN_VSC_CLASS_UNKNOWN_VSC);

    uint8_t cc[7];
    dijun_vsc_build_cc_unknown(0xfd61U, cc);
    const uint8_t exp_cc[7] = { 0x04, 0x0e, 0x04, 0x01, 0x61, 0xfd, 0x01 };
    assert(memcmp(cc, exp_cc, sizeof(exp_cc)) == 0);

    uint8_t fc72[8];
    dijun_bt_build_fc72_frame(fc72);
    const uint8_t exp_fc72[8] = { 0x01, 0x72, 0xfc, 0x04, 0x49, 0x00, 0x80, 0x00 };
    assert(memcmp(fc72, exp_fc72, sizeof(exp_fc72)) == 0);

    uint8_t nop[6];
    dijun_vsc_build_nop_credit(0x02U, nop);
    const uint8_t exp_nop[6] = { 0x04, 0x0e, 0x03, 0x02, 0x00, 0x00 };
    assert(memcmp(nop, exp_nop, sizeof(exp_nop)) == 0);
    printf("[PASS] test_unit_vsc_classifier_63_sites\n");
}

/* ============================================================================
 * 3. Unit tests: H4 ring buffer boundaries & wrap-around
 * ============================================================================ */
static void test_unit_h4_ring_boundaries_and_wrap(void)
{
    DijunH4Ring *r = (DijunH4Ring *)calloc(1U, sizeof(*r));
    uint8_t *scratch = (uint8_t *)calloc(1U, DIJUN_H4_RING_CAP);
    uint8_t *big = (uint8_t *)calloc(1U, DIJUN_H4_RING_CAP);
    assert(r && scratch && big);

    dijun_h4_ring_init(r);
    assert(dijun_h4_ring_push(r, NULL, 0U) == 0);
    assert(dijun_h4_ring_peek_frame(r) == 0);
    assert(dijun_h4_ring_free_space(r) == DIJUN_H4_RING_CAP);

    /* Invalid H4 packet indicators */
    const uint8_t bad_types[] = { 0x00U, 0x06U, 0x0aU, 0x7fU, 0xffU };
    for (size_t i = 0; i < sizeof(bad_types); ++i) {
        dijun_h4_ring_init(r);
        assert(dijun_h4_ring_push(r, &bad_types[i], 1U) == 0);
        assert(dijun_h4_ring_peek_frame(r) == -EBADMSG);
    }

    /* Full 16-bit legal ACL frames (dlen = 65532..65535 -> total 65537..65540 B, w37 parity) */
    for (uint32_t dlen = 65532U; dlen <= 65535U; ++dlen) {
        dijun_h4_ring_init(r);
        uint8_t acl_hdr[5] = {
            HCI_PKT_ACL, 0x01, 0x20,
            (uint8_t)(dlen & 0xffU), (uint8_t)(dlen >> 8)
        };
        assert(dijun_h4_ring_push(r, acl_hdr, 5U) == 0);
        assert(dijun_h4_ring_peek_frame(r) == 0); /* valid header, waiting for payload */
    }

    /* Exact maximum legal Bluetooth H4 ACL frame (dlen = 65535 -> total = 65540 B) with wrap-around! */
    dijun_h4_ring_init(r);
    r->head = DIJUN_H4_RING_CAP - 3U; /* Header split 3B at tail, 2B at index 0 */
    r->len = 0U;
    big[0] = HCI_PKT_ACL;
    big[1] = 0x12U;
    big[2] = 0x34U;
    big[3] = 0xffU;
    big[4] = 0xffU;
    for (size_t i = 5U; i < DIJUN_H4_MAX_FRAME_LEN; ++i) {
        big[i] = (uint8_t)((i * 37U + 11U) & 0xffU);
    }
    assert(dijun_h4_ring_push(r, big, DIJUN_H4_MAX_FRAME_LEN) == 0);
    assert(dijun_h4_ring_peek_frame(r) == (ssize_t)DIJUN_H4_MAX_FRAME_LEN);
    const uint8_t *lin = dijun_h4_ring_peek_linear(r, DIJUN_H4_MAX_FRAME_LEN,
                                                   scratch, DIJUN_H4_MAX_FRAME_LEN);
    assert(lin == scratch && memcmp(lin, big, DIJUN_H4_MAX_FRAME_LEN) == 0);
    dijun_h4_ring_consume(r, DIJUN_H4_MAX_FRAME_LEN);
    assert(r->head == 0U && r->len == 0U);

    /* Full 128 KiB capacity saturation guard */
    assert(dijun_h4_ring_push(r, big, DIJUN_H4_RING_CAP) == 0);
    assert(dijun_h4_ring_push(r, big, 1U) == -ENOSPC);
    dijun_h4_ring_init(r);

    /* Corrupted ring metadata rejected with -EINVAL */
    r->head = DIJUN_H4_RING_CAP;
    r->len = 1U;
    assert(dijun_h4_ring_peek_frame(r) == -EINVAL);
    r->head = 0U;
    r->len = DIJUN_H4_RING_CAP + 1U;
    assert(dijun_h4_ring_peek_frame(r) == -EINVAL);
    dijun_h4_ring_init(r);

    /* Commit write guard */
    r->head = DIJUN_H4_RING_CAP - 4U;
    r->len = 0U;
    size_t contig = 0U;
    uint8_t *wp = dijun_h4_ring_write_ptr(r, &contig);
    assert(wp == r->buf + (DIJUN_H4_RING_CAP - 4U) && contig == 4U);
    assert(dijun_h4_ring_commit_write(r, 5U) == -ENOSPC);
    assert(dijun_h4_ring_commit_write(r, 4U) == 0 && r->len == 4U);

    /* All 5 H4 packet types across every wrap split offset k = 1..7, fed 1 byte at a time */
    const uint8_t f_cmd[8]  = { HCI_PKT_COMMAND, 0x61, 0xfd, 0x04, 0xde, 0xad, 0xbe, 0xef };
    const uint8_t f_acl[9]  = { HCI_PKT_ACL, 0x40, 0x20, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44 };
    const uint8_t f_sco[7]  = { HCI_PKT_SCO, 0x01, 0x00, 0x03, 0xaa, 0xbb, 0xcc };
    const uint8_t f_evt[7]  = { HCI_PKT_EVENT, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
    /* ISO with upper 2 RFU bits set (0xC004 -> masked 14-bit len = 4 -> total 9B) */
    const uint8_t f_iso[9]  = { HCI_PKT_ISO, 0x10, 0x60, 0x04, 0xc0, 0x55, 0x66, 0x77, 0x88 };
    const uint8_t *frames[] = { f_cmd, f_acl, f_sco, f_evt, f_iso };
    const size_t flens[]    = { 8U, 9U, 7U, 7U, 9U };

    for (size_t k = 1U; k <= 7U; ++k) {
        for (size_t t = 0U; t < 5U; ++t) {
            dijun_h4_ring_init(r);
            r->head = DIJUN_H4_RING_CAP - k;
            for (size_t b = 0U; b < flens[t]; ++b) {
                assert(dijun_h4_ring_push(r, &frames[t][b], 1U) == 0);
                ssize_t pk = dijun_h4_ring_peek_frame(r);
                if (b + 1U < flens[t]) {
                    assert(pk == 0);
                } else {
                    assert(pk == (ssize_t)flens[t]);
                }
            }
            const uint8_t *out = dijun_h4_ring_peek_linear(r, flens[t], scratch, DIJUN_H4_RING_CAP);
            assert(out != NULL && memcmp(out, frames[t], flens[t]) == 0);
            if (flens[t] > k) {
                assert(out == scratch);
            } else {
                assert(out == r->buf + (DIJUN_H4_RING_CAP - k));
            }
            dijun_h4_ring_consume(r, flens[t]);
            assert(r->len == 0U);
        }
    }

    /* Max CMD (259B), max SCO (259B), max EVT (258B), max ISO (16388B) */
    big[0] = HCI_PKT_ISO; big[1] = 0x01; big[2] = 0x00; big[3] = 0xff; big[4] = 0x3f;
    dijun_h4_ring_init(r);
    assert(dijun_h4_ring_push(r, big, 16388U) == 0);
    assert(dijun_h4_ring_peek_frame(r) == 16388);
    dijun_h4_ring_consume(r, 16388U);

    big[0] = HCI_PKT_COMMAND; big[1] = 0x03; big[2] = 0x0c; big[3] = 0xff;
    assert(dijun_h4_ring_push(r, big, 259U) == 0 && dijun_h4_ring_peek_frame(r) == 259);
    dijun_h4_ring_consume(r, 259U);

    big[0] = HCI_PKT_SCO; big[1] = 0x01; big[2] = 0x00; big[3] = 0xff;
    assert(dijun_h4_ring_push(r, big, 259U) == 0 && dijun_h4_ring_peek_frame(r) == 259);
    dijun_h4_ring_consume(r, 259U);

    big[0] = HCI_PKT_EVENT; big[1] = 0xff; big[2] = 0xff;
    assert(dijun_h4_ring_push(r, big, 258U) == 0 && dijun_h4_ring_peek_frame(r) == 258);

    free(big);
    free(scratch);
    free(r);
    printf("[PASS] test_unit_h4_ring_boundaries_and_wrap\n");
}

/* ============================================================================
 * 4. Unit tests: FIFO late-reply collision, duplicate pending, NOP credit, LRU
 * ============================================================================ */
static void test_unit_session_late_reply_and_credits(const char *tmp)
{
    DijunVscNegCache nc;
    assert(dijun_vsc_neg_cache_init(&nc) == 0);
    DijunVscSession sess;
    dijun_vsc_session_init(&sess);

    /* Case A: 0xFD60 #1 expires -> evicted from neg_cache -> #2 sent -> late #1 arrives first */
    assert(dijun_vsc_session_track(&sess, 0xfd60U, 1000ULL, 800U, NULL) == 0);
    uint16_t exp_op = 0U;
    int cached = 0, dirty = 0;
    assert(dijun_vsc_session_expire_one(&sess, &nc, 1799ULL, &exp_op, &cached, &dirty) == 0);
    assert(dijun_vsc_session_expire_one(&sess, &nc, 1800ULL, &exp_op, &cached, &dirty) == 1);
    assert(exp_op == 0xfd60U && cached == 1 && dirty == 1);

    /* Evict 0xFD60 from 64-entry LRU by inserting 64 other unknown opcodes */
    uint16_t inserted = 0U;
    for (uint16_t op = 0xfe10U; inserted < DIJUN_VSC_NEG_CACHE_CAP; ++op) {
        if (dijun_vsc_is_cacheable(op) && op != 0xfd60U) {
            assert(dijun_vsc_neg_cache_add(&nc, op, NULL) == 1);
            inserted++;
        }
    }
    assert(dijun_vsc_neg_cache_size(&nc) == DIJUN_VSC_NEG_CACHE_CAP);
    assert(dijun_vsc_neg_cache_evictions(&nc) >= 1ULL);
    assert(!dijun_vsc_neg_cache_contains(&nc, 0xfd60U));

    /* Now re-send 0xFD60 #2 while #1's late CC is still on the wire */
    assert(dijun_vsc_session_track(&sess, 0xfd60U, 2000ULL, 800U, NULL) == 0);
    const uint8_t late_cc1[7] = { 0x04, 0x0e, 0x04, 0x01, 0x60, 0xfd, 0x00 };
    DijunEvtDecision dec;
    dijun_vsc_session_on_event(&sess, late_cc1, sizeof(late_cc1), &dec);
    assert(dec.action == DIJUN_EVT_DROP_LATE);

    /* #2's real CC arrives next -> MUST be forwarded and clear #2's pending slot! */
    const uint8_t real_cc2[7] = { 0x04, 0x0e, 0x04, 0x01, 0x60, 0xfd, 0x00 };
    dijun_vsc_session_on_event(&sess, real_cc2, sizeof(real_cc2), &dec);
    assert(dec.action == DIJUN_EVT_FORWARD && dec.was_tracked == 1U);
    assert(dijun_vsc_session_expire_one(&sess, &nc, 9999ULL, &exp_op, NULL, NULL) == 0);

    /* Case B: Two duplicate in-flight 0xFC0B commands expire independently in FIFO order */
    dijun_vsc_session_init(&sess);
    assert(dijun_vsc_session_track(&sess, 0xfc0bU, 100ULL, 800U, NULL) == 0);
    assert(dijun_vsc_session_track(&sess, 0xfc0bU, 400ULL, 800U, NULL) == 0);
    assert(dijun_vsc_session_expire_one(&sess, &nc, 900ULL, &exp_op, NULL, NULL) == 1 && exp_op == 0xfc0bU);
    assert(dijun_vsc_session_expire_one(&sess, &nc, 900ULL, &exp_op, NULL, NULL) == 0);
    assert(dijun_vsc_session_expire_one(&sess, &nc, 1200ULL, &exp_op, NULL, NULL) == 1 && exp_op == 0xfc0bU);

    /* Case C: Credit starvation NOP resync when host_known_credits == 0 */
    const uint8_t rst_zero_cred[7] = { 0x04, 0x0e, 0x04, 0x00, 0x03, 0x0c, 0x00 };
    dijun_vsc_session_on_event(&sess, rst_zero_cred, sizeof(rst_zero_cred), &dec);
    assert(dec.action == DIJUN_EVT_FORWARD && sess.host_known_credits == 0U);
    const uint8_t late_cs_cred[7] = { 0x04, 0x0f, 0x04, 0x00, 0x01, 0x0b, 0xfc };
    dijun_vsc_session_on_event(&sess, late_cs_cred, sizeof(late_cs_cred), &dec);
    assert(dec.action == DIJUN_EVT_DROP_EMIT_NOP_CREDIT && dec.num_pkts == 1U);
    assert(sess.host_known_credits == 1U && sess.credit_resync_cnt == 1U);

    /* Case D: Malformed short Command Complete / Command Status events (zero OOB) */
    const uint8_t short_cc[5] = { 0x04, 0x0e, 0x02, 0x01, 0x60 };
    const uint8_t short_cs[6] = { 0x04, 0x0f, 0x03, 0x00, 0x01, 0x60 };
    dijun_vsc_session_on_event(&sess, short_cc, 3U, &dec);
    assert(dec.action == DIJUN_EVT_FORWARD);
    dijun_vsc_session_on_event(&sess, short_cc, 5U, &dec);
    assert(dec.action == DIJUN_EVT_FORWARD);
    dijun_vsc_session_on_event(&sess, short_cs, 6U, &dec);
    assert(dec.action == DIJUN_EVT_FORWARD);

    /* Case E: Pending table saturation (>32) evicts oldest and registers suppress */
    dijun_vsc_session_init(&sess);
    for (uint16_t i = 0U; i < DIJUN_VSC_PENDING_CAP; ++i) {
        assert(dijun_vsc_session_track(&sess, (uint16_t)(0xfd70U + i), 100ULL + i, 800U, NULL) == 0);
    }
    uint16_t evicted = 0U;
    assert(dijun_vsc_session_track(&sess, 0xfda0U, 200ULL, 800U, &evicted) == 1);
    assert(evicted == 0xfd70U);
    const uint8_t ev_cc[7] = { 0x04, 0x0e, 0x04, 0x01, 0x70, 0xfd, 0x00 };
    dijun_vsc_session_on_event(&sess, ev_cc, sizeof(ev_cc), &dec);
    assert(dec.action == DIJUN_EVT_DROP_LATE);

    /* Case F: LRU seq wrap-around compression + poisoned cache file + symlink rejection */
    dijun_vsc_neg_cache_clear(&nc);
    nc.seq = UINT64_MAX - 1ULL;
    assert(dijun_vsc_neg_cache_add(&nc, 0xfd62U, NULL) == 1);
    assert(dijun_vsc_neg_cache_add(&nc, 0xfd63U, NULL) == 1);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd62U) == 1);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd63U) == 1);
    assert(nc.seq < 10ULL);

    char poison_path[512], sym_path[512];
    snprintf(poison_path, sizeof(poison_path), "%s/poison.cache", tmp);
    snprintf(sym_path, sizeof(sym_path), "%s/sym.cache", tmp);
    FILE *pf = fopen(poison_path, "wb");
    assert(pf != NULL);
    fputs("# comment line\n0x0c03\n0xfd57\n0xfc72\n0xfd61\nnothex\n0x10000\n0xfd68\n0xFC0B\r\n", pf);
    fclose(pf);

    dijun_vsc_neg_cache_clear(&nc);
    assert(dijun_vsc_neg_cache_load_file(&nc, poison_path) == 2);
    assert(dijun_vsc_neg_cache_size(&nc) == 2U);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd68U) == 1);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfc0bU) == 1);
    assert(dijun_vsc_neg_cache_contains(&nc, 0x0c03U) == 0);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd57U) == 0);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfc72U) == 0);

    (void)unlink(sym_path);
    assert(symlink(poison_path, sym_path) == 0);
    assert(dijun_vsc_neg_cache_load_file(&nc, sym_path) == -ELOOP);
    (void)unlink(sym_path);
    (void)unlink(poison_path);

    /* Case G: FIFO non-blocking rejection, directory rejection, oversize, embedded NUL lines */
    char fifo_path[512], nul_path[512], big_path[512];
    snprintf(fifo_path, sizeof(fifo_path), "%s/nc.fifo", tmp);
    snprintf(nul_path, sizeof(nul_path), "%s/nc.nul", tmp);
    snprintf(big_path, sizeof(big_path), "%s/nc.big", tmp);
    (void)unlink(fifo_path);
    assert(mkfifo(fifo_path, 0600) == 0);
    uint64_t ft0 = mono_ms();
    assert(dijun_vsc_neg_cache_load_file(&nc, fifo_path) == -EINVAL);
    assert((mono_ms() - ft0) < 200ULL);
    (void)unlink(fifo_path);

    assert(dijun_vsc_neg_cache_load_file(&nc, tmp) == -EINVAL);

    int nfd = open(nul_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(nfd >= 0);
    const char nul_data[] = "0xfd62\0evil\n0xfd63\n0xfd64\0\r\n0xfd65";
    assert(write(nfd, nul_data, sizeof(nul_data) - 1U) == (ssize_t)(sizeof(nul_data) - 1U));
    close(nfd);
    dijun_vsc_neg_cache_clear(&nc);
    assert(dijun_vsc_neg_cache_load_file(&nc, nul_path) == 2);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd62U) == 0);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd63U) == 1);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd64U) == 0);
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfd65U) == 1);
    (void)unlink(nul_path);

    int bfd = open(big_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(bfd >= 0);
    char pad[DIJUN_VSC_CACHE_FILE_MAX + 1U];
    memset(pad, '#', sizeof(pad));
    assert(write(bfd, pad, sizeof(pad)) == (ssize_t)sizeof(pad));
    close(bfd);
    assert(dijun_vsc_neg_cache_load_file(&nc, big_path) == -EFBIG);
    (void)unlink(big_path);

    dijun_vsc_neg_cache_destroy(&nc);
    printf("[PASS] test_unit_session_late_reply_and_credits\n");
}

/* ============================================================================
 * 5. 8-thread concurrent neg_cache TSan/ASan stress
 * ============================================================================ */
typedef struct {
    DijunVscNegCache *nc;
    const char       *cache_path;
    unsigned int      tid;
    int               fails;
} CacheStressArg;

static void *neg_cache_stress_worker(void *arg)
{
    CacheStressArg *a = (CacheStressArg *)arg;
    for (unsigned int i = 0U; i < 600U; ++i) {
        uint16_t op = (uint16_t)(0xfd00U + ((a->tid * 97U + i) & 0x01ffU));
        int ok = dijun_vsc_neg_cache_add(a->nc, op, NULL);
        if (dijun_vsc_is_google_std(op) || dijun_vsc_is_mtk_native(op) || op == 0xfd61U) {
            if (ok != 0 || dijun_vsc_neg_cache_contains(a->nc, op) != 0) {
                __atomic_fetch_add(&a->fails, 1, __ATOMIC_SEQ_CST);
            }
        }
        (void)dijun_vsc_neg_cache_contains(a->nc, op);
        if (dijun_vsc_neg_cache_size(a->nc) > DIJUN_VSC_NEG_CACHE_CAP) {
            __atomic_fetch_add(&a->fails, 1, __ATOMIC_SEQ_CST);
        }
        if ((i % 150U) == 0U) {
            if (dijun_vsc_neg_cache_save_file(a->nc, a->cache_path) != 0) {
                __atomic_fetch_add(&a->fails, 1, __ATOMIC_SEQ_CST);
            }
            (void)dijun_vsc_neg_cache_load_file(a->nc, a->cache_path);
        }
    }
    return NULL;
}

static void test_unit_neg_cache_8thread_tsan(const char *tmp)
{
    DijunVscNegCache nc;
    assert(dijun_vsc_neg_cache_init(&nc) == 0);
    char cpath[512];
    snprintf(cpath, sizeof(cpath), "%s/t8.cache", tmp);

    pthread_t th[8];
    CacheStressArg args[8];
    for (unsigned int i = 0U; i < 8U; ++i) {
        args[i].nc = &nc;
        args[i].cache_path = cpath;
        args[i].tid = i;
        args[i].fails = 0;
        assert(pthread_create(&th[i], NULL, neg_cache_stress_worker, &args[i]) == 0);
    }
    for (unsigned int i = 0U; i < 8U; ++i) {
        pthread_join(th[i], NULL);
        assert(__atomic_load_n(&args[i].fails, __ATOMIC_SEQ_CST) == 0);
    }
    assert(dijun_vsc_neg_cache_size(&nc) <= DIJUN_VSC_NEG_CACHE_CAP);
    assert(dijun_vsc_neg_cache_evictions(&nc) > 0ULL);
    for (uint16_t op = 0xfd53U; op <= 0xfd5fU; ++op) {
        assert(dijun_vsc_neg_cache_contains(&nc, op) == 0);
    }
    assert(dijun_vsc_neg_cache_contains(&nc, 0xfc72U) == 0);
    (void)unlink(cpath);
    dijun_vsc_neg_cache_destroy(&nc);
    printf("[PASS] test_unit_neg_cache_8thread_tsan\n");
}

/* ============================================================================
 * 6. Real CLI flag validation & clamping
 * ============================================================================ */
static void test_e2e_cli_validation(const char *bridge_bin, const char *tmp)
{
    char *bad1[] = { (char *)bridge_bin, "--open-retry-ms", "-1", NULL };
    char *bad2[] = { (char *)bridge_bin, "--open-retry-ms", "-500", NULL };
    char *bad3[] = { (char *)bridge_bin, "--open-retry-ms", "abc", NULL };
    char *bad4[] = { (char *)bridge_bin, "--open-retry-ms", "99999999999", NULL };
    char *bad5[] = { (char *)bridge_bin, "--open-retry-ms", NULL };
    char *bad6[] = { (char *)bridge_bin, "--vsc-timeout-ms", "-5", NULL };
    char *bad7[] = { (char *)bridge_bin, "--fc72-mode", "badmode", NULL };
    char *bad8[] = { (char *)bridge_bin, "--block-vsc", "0xfd57", NULL };
    char *bad9[] = { (char *)bridge_bin, "--block-vsc", "0xfc72", NULL };
    char *bad10[] = { (char *)bridge_bin, "--block-vsc", "0x0c03", NULL };
    assert(run_cli_expect_exit(bridge_bin, bad1) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad2) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad3) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad4) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad5) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad6) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad7) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad8) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad9) == 2);
    assert(run_cli_expect_exit(bridge_bin, bad10) == 2);

    /* --mock-drop-vsc rejects >8 distinct entries with exit 2 */
    char *bad_drop_overflow[] = {
        (char *)bridge_bin,
        "--mock-drop-vsc", "0xfe10", "--mock-drop-vsc", "0xfe11",
        "--mock-drop-vsc", "0xfe12", "--mock-drop-vsc", "0xfe13",
        "--mock-drop-vsc", "0xfe14", "--mock-drop-vsc", "0xfe15",
        "--mock-drop-vsc", "0xfe16", "--mock-drop-vsc", "0xfe17",
        "--mock-drop-vsc", "0xfe18", NULL
    };
    assert(run_cli_expect_exit(bridge_bin, bad_drop_overflow) == 2);

    /* --open-retry-ms 6000 --help must NOT write spurious cfg-clamp to diag log */
    char hlog[256];
    snprintf(hlog, sizeof(hlog), "%s/help_noop.log", tmp);
    (void)unlink(hlog);
    setenv("DIJUN_BT_BRIDGE_LOG", hlog, 1);
    char *help_args[] = { (char *)bridge_bin, "--open-retry-ms", "6000", "--help", NULL };
    assert(run_cli_expect_exit(bridge_bin, help_args) == 0);
    assert(access(hlog, F_OK) != 0);

    /* DIJUN_BT_BLOCK_HUAWEI_VSC=1 overridden by --no-block-huawei-vsc + --tty then --stpbt resets wait_dev=1 */
    {
        char sp_ov[256], lp_ov[256];
        snprintf(sp_ov, sizeof(sp_ov), "%s/ov.s", tmp);
        snprintf(lp_ov, sizeof(lp_ov), "%s/ov.log", tmp);
        (void)unlink(sp_ov);
        (void)unlink(lp_ov);
        setenv("DIJUN_BT_BRIDGE_LOG", lp_ov, 1);
        setenv("DIJUN_BT_BLOCK_HUAWEI_VSC", "1", 1);
        pid_t opid = fork();
        assert(opid >= 0);
        if (opid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sp_ov,
                  "--tty", "/dev/null", "--stpbt", "/dev/null",
                  "--no-block-huawei-vsc", "--allow-self-uid", NULL);
            _exit(127);
        }
        assert(wait_for_file(sp_ov, 2000) == 0);
        (void)kill(opid, SIGTERM);
        stop_and_reap(opid);
        unsetenv("DIJUN_BT_BLOCK_HUAWEI_VSC");
        char *otxt = slurp_file(lp_ov);
        assert(strstr(otxt, "wait_dev=1") != NULL);
        assert(strstr(otxt, "block_hw_all=0") != NULL);
        free(otxt);
    }

    /* Verify --open-retry-ms 6000 -> 4000, 4500 -> 4000, 0 -> 100, default -> 2500/800/off */
    const char *raw_vals[] = { "6000", "4500", "0", NULL };
    const char *exp_strs[] = {
        "open_retry_ms=4000 vsc_timeout_ms=800 fc72_mode=off",
        "open_retry_ms=4000 vsc_timeout_ms=800 fc72_mode=off",
        "open_retry_ms=100 vsc_timeout_ms=800 fc72_mode=off",
        "open_retry_ms=2500 vsc_timeout_ms=800 fc72_mode=off",
    };
    unsetenv(DIJUN_BT_FC72_ENV_NAME);
    unsetenv("DIJUN_BT_NEG_CACHE_FILE");
    for (size_t i = 0U; i < 4U; ++i) {
        char sp[256], lp[256];
        snprintf(sp, sizeof(sp), "%s/c%zu.s", tmp, i);
        snprintf(lp, sizeof(lp), "%s/c%zu.log", tmp, i);
        (void)unlink(sp);
        (void)unlink(lp);
        setenv("DIJUN_BT_BRIDGE_LOG", lp, 1);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
            if (raw_vals[i]) {
                execl(bridge_bin, bridge_bin, "--socket", sp, "--mock-hci",
                      "--open-retry-ms", raw_vals[i], "--allow-self-uid", NULL);
            } else {
                execl(bridge_bin, bridge_bin, "--socket", sp, "--mock-hci",
                      "--allow-self-uid", NULL);
            }
            _exit(127);
        }
        assert(wait_for_file(sp, 2000) == 0);
        (void)kill(pid, SIGTERM);
        stop_and_reap(pid);
        char *txt = slurp_file(lp);
        assert(strstr(txt, exp_strs[i]) != NULL);
        if (raw_vals[i]) {
            assert(strstr(txt, "cfg-clamp param=open_retry_ms") != NULL);
        }
        free(txt);
    }
    printf("[PASS] test_e2e_cli_validation\n");
}

/* ============================================================================
 * PTY MT6639 Simulator used by E2E tests 7, 8, 9
 * ============================================================================ */
typedef struct {
    int      master_fd;
    int      saw_fd61;
    int      saw_fd60;
    int      saw_fc0b;
    int      saw_fc72;
    int      saw_google;
    int      saw_mtk;
    int      saw_reset;
    int      saw_acl;
    int      saw_sco;
    int      saw_iso;
    int      fc72_before_reset;
    int      fc72_after_reset;
    int      fc72_exact_match;
    int      fc72_stall_ms;
    int      fc72_wrap_events;
    int      drop_fd60_late_ms; /* >0: stall and emit late CC; 0: instant CC */
    int      drop_fc0b_silent;
    int      delay_fd57_ms;
    int      reset_zero_credit;
    uint16_t last_fc72_order;
    volatile int stop;
} PtySim;

static void *pty_sim_thread(void *arg)
{
    PtySim *s = (PtySim *)arg;
    uint8_t buf[1024];
    size_t blen = 0U;
    const uint8_t exp_fc72[8] = { 0x01, 0x72, 0xfc, 0x04, 0x49, 0x00, 0x80, 0x00 };

    while (!__atomic_load_n(&s->stop, __ATOMIC_SEQ_CST)) {
        struct pollfd pfd = { .fd = s->master_fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 25);
        if (prc <= 0 || !(pfd.revents & POLLIN)) {
            continue;
        }
        ssize_t n = read(s->master_fd, buf + blen, sizeof(buf) - blen);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            /* PTY slave closed between client sessions; Linux PTY returns EIO briefly */
            msleep(10U);
            continue;
        }
        blen += (size_t)n;
        for (;;) {
            if (blen == 0U) {
                break;
            }
            size_t hlen = dijun_h4_header_len(buf[0]);
            if (hlen == 0U) {
                blen = 0U;
                break;
            }
            if (blen < hlen) {
                break;
            }
            size_t total = hlen + dijun_h4_payload_len(buf);
            if (blen < total) {
                break;
            }
            uint8_t ptype = buf[0];
            if (ptype == HCI_PKT_ACL) {
                __atomic_fetch_add(&s->saw_acl, 1, __ATOMIC_SEQ_CST);
                (void)write_exact(s->master_fd, buf, total);
            } else if (ptype == HCI_PKT_SCO) {
                __atomic_fetch_add(&s->saw_sco, 1, __ATOMIC_SEQ_CST);
                (void)write_exact(s->master_fd, buf, total);
            } else if (ptype == HCI_PKT_ISO) {
                __atomic_fetch_add(&s->saw_iso, 1, __ATOMIC_SEQ_CST);
                (void)write_exact(s->master_fd, buf, total);
            } else if (ptype == HCI_PKT_COMMAND) {
                uint16_t op = (uint16_t)buf[1] | ((uint16_t)buf[2] << 8);
                if (op == 0xfd61U) {
                    __atomic_fetch_add(&s->saw_fd61, 1, __ATOMIC_SEQ_CST);
                } else if (op == 0xfc72U) {
                    int rc_cnt = __atomic_load_n(&s->saw_reset, __ATOMIC_SEQ_CST);
                    __atomic_fetch_add(&s->saw_fc72, 1, __ATOMIC_SEQ_CST);
                    __atomic_fetch_add(&s->saw_mtk, 1, __ATOMIC_SEQ_CST);
                    if (total == 8U && memcmp(buf, exp_fc72, 8U) == 0) {
                        __atomic_fetch_add(&s->fc72_exact_match, 1, __ATOMIC_SEQ_CST);
                    }
                    if (rc_cnt == 0) {
                        __atomic_fetch_add(&s->fc72_before_reset, 1, __ATOMIC_SEQ_CST);
                    } else {
                        __atomic_fetch_add(&s->fc72_after_reset, 1, __ATOMIC_SEQ_CST);
                    }
                    if (s->fc72_stall_ms > 0) {
                        msleep((unsigned int)s->fc72_stall_ms);
                    }
                    if (s->fc72_wrap_events) {
                        /* Send unsolicited pre-event + CC(0xFC72) + trailing post-event glued! */
                        const uint8_t glued[17] = {
                            0x04, 0xff, 0x02, 0xaa, 0xbb,
                            0x04, 0x0e, 0x04, 0x01, 0x72, 0xfc, 0x00,
                            0x04, 0xff, 0x02, 0xcc, 0xdd,
                        };
                        (void)write_exact(s->master_fd, glued, sizeof(glued));
                    } else {
                        const uint8_t cc[7] = { 0x04, 0x0e, 0x04, 0x01, 0x72, 0xfc, 0x00 };
                        (void)write_exact(s->master_fd, cc, sizeof(cc));
                    }
                } else if (op == 0xfd60U && s->drop_fd60_late_ms > 0) {
                    __atomic_fetch_add(&s->saw_fd60, 1, __ATOMIC_SEQ_CST);
                    msleep((unsigned int)s->drop_fd60_late_ms);
                    const uint8_t late[7] = { 0x04, 0x0e, 0x04, 0x01, 0x60, 0xfd, 0x00 };
                    (void)write_exact(s->master_fd, late, sizeof(late));
                } else if (op == 0xfc0bU && s->drop_fc0b_silent) {
                    __atomic_fetch_add(&s->saw_fc0b, 1, __ATOMIC_SEQ_CST);
                    /* Silent drop */
                } else {
                    if (op == 0x0c03U) {
                        __atomic_fetch_add(&s->saw_reset, 1, __ATOMIC_SEQ_CST);
                    } else if (dijun_vsc_is_google_std(op)) {
                        __atomic_fetch_add(&s->saw_google, 1, __ATOMIC_SEQ_CST);
                        int dms = __atomic_load_n(&s->delay_fd57_ms, __ATOMIC_SEQ_CST);
                        if (op == 0xfd57U && dms > 0) {
                            msleep((unsigned int)dms);
                        }
                    } else if (dijun_vsc_is_mtk_native(op)) {
                        __atomic_fetch_add(&s->saw_mtk, 1, __ATOMIC_SEQ_CST);
                    }
                    uint8_t np = (op == 0x0c03U && __atomic_load_n(&s->reset_zero_credit, __ATOMIC_SEQ_CST))
                                     ? 0x00U : 0x01U;
                    uint8_t cc[7] = {
                        0x04, 0x0e, 0x04, np,
                        (uint8_t)(op & 0xffU), (uint8_t)(op >> 8), 0x00
                    };
                    (void)write_exact(s->master_fd, cc, sizeof(cc));
                }
            }
            if (total < blen) {
                memmove(buf, buf + total, blen - total);
            }
            blen -= total;
        }
    }
    return NULL;
}

static int open_raw_pty(char *slave_out, size_t cap)
{
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0);
    assert(grantpt(mfd) == 0 && unlockpt(mfd) == 0);
    const char *sn = ptsname(mfd);
    assert(sn != NULL && strlen(sn) < cap);
    memcpy(slave_out, sn, strlen(sn) + 1U);
    struct termios tio;
    if (tcgetattr(mfd, &tio) == 0) {
        cfmakeraw(&tio);
        tcsetattr(mfd, TCSANOW, &tio);
    }
    return mfd;
}

typedef struct {
    const char  *target;
    const char  *link_path;
    unsigned int delay_ms;
} DelayLinkArg;

static void *delay_link_thread(void *arg)
{
    DelayLinkArg *a = (DelayLinkArg *)arg;
    msleep(a->delay_ms);
    assert(symlink(a->target, a->link_path) == 0);
    return NULL;
}

static int g_init_cb_cnt = 0;
static DijunBtOpResultT g_init_cb_res = DIJUN_BT_OP_RESULT_FAIL;
static void on_bt_init(DijunBtOpResultT res)
{
    __atomic_fetch_add(&g_init_cb_cnt, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_init_cb_res, res, __ATOMIC_SEQ_CST);
}
static void *on_alloc(int sz) { return calloc(1U, (size_t)(sz > 0 ? sz : 1)); }
static void on_free(void *p) { free(p); }
static size_t on_xmit(uint16_t op, void *buf, void (*cb)(void *))
{
    (void)op; (void)buf; (void)cb; return 0U;
}

/* ============================================================================
 * 7. E2E PTY: --wait-dev, 0xFD61 split, 800ms watchdog, Google/MTK passthrough,
 *             sticky burst, 20 BT toggle cycles, cross-restart neg_cache file
 * ============================================================================ */
static void test_e2e_pty_20_toggles_and_800ms_watchdog(const DijunBtVendorInterfaceT *iface,
                                                       const char *bridge_bin,
                                                       const char *tmp)
{
    char sname[128], dlink[256], sock[256], blog[256], cfile[256];
    int mfd = open_raw_pty(sname, sizeof(sname));
    snprintf(dlink, sizeof(dlink), "%s/p1", tmp);
    snprintf(sock, sizeof(sock), "%s/s1.h4", tmp);
    snprintf(blog, sizeof(blog), "%s/b1.log", tmp);
    snprintf(cfile, sizeof(cfile), "%s/persist.nc", tmp);
    (void)unlink(dlink);
    (void)unlink(sock);
    (void)unlink(blog);
    (void)unlink(cfile);

    setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
    setenv("DIJUN_BT_SOCKET", sock, 1);
    unsetenv(DIJUN_BT_FC72_ENV_NAME);
    unsetenv("DIJUN_BT_CONNECT_RETRY_MS");

    /* Default --vsc-timeout-ms = 800ms */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        execl(bridge_bin, bridge_bin,
              "--socket", sock,
              "--tty", dlink,
              "--wait-dev",
              "--neg-cache-file", cfile,
              "--allow-self-uid",
              "--max-h4-sessions", "20",
              NULL);
        _exit(127);
    }

    msleep(120U);
    assert(access(sock, F_OK) != 0);

    DelayLinkArg dla = { sname, dlink, 120U };
    pthread_t th_link, th_pty;
    assert(pthread_create(&th_link, NULL, delay_link_thread, &dla) == 0);

    PtySim sim;
    memset(&sim, 0, sizeof(sim));
    sim.master_fd = mfd;
    sim.drop_fd60_late_ms = 980; /* > 800ms default watchdog, sends late CC after watchdog fires */
    sim.drop_fc0b_silent = 1;
    assert(pthread_create(&th_pty, NULL, pty_sim_thread, &sim) == 0);

    /* Keep one open dummy holder on slave so PTY does not tear down buffers mid-toggle */
    assert(wait_for_file(dlink, 2000) == 0);
    int slave_hold = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
    assert(slave_hold >= 0);

    DijunBtVendorCallbacksT cbs = { sizeof(cbs), on_bt_init, on_alloc, on_free, on_xmit };
    unsigned char bd[6] = { 0x02, 0x66, 0x39, 0x54, 0xd1, 0x01 };
    assert(iface->init(&cbs, bd) == 0);

    uint8_t rsp[64];
    const uint8_t cmd_fd61[8] = { 0x01, 0x61, 0xfd, 0x04, 0xee, 0x01, 0x02, 0x03 };
    const uint8_t cmd_fd60[6] = { 0x01, 0x60, 0xfd, 0x02, 0xaa, 0x55 };
    const uint8_t cmd_fc0b[5] = { 0x01, 0x0b, 0xfc, 0x01, 0x01 };
    const uint8_t cmd_rst[4]  = { 0x01, 0x03, 0x0c, 0x00 };

    /* Session 1: verify 1-byte split 0xFD61, all 13 Google VSC, 5 MTK VSC, sticky burst, 800ms WD */
    assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == 0);
    int h4 = -1;
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &h4) == 1 && h4 >= 0);
    assert(iface->op(DIJUN_BT_OP_INIT, NULL) == 0);

    /* Byte-by-byte split 0xFD61 */
    uint64_t t0 = mono_ms();
    for (size_t i = 0U; i < sizeof(cmd_fd61); ++i) {
        assert(write_exact(h4, &cmd_fd61[i], 1U) == 0);
        msleep(2U);
    }
    assert(read_exact(h4, rsp, 7U, 1000) == 0);
    uint64_t dt_fd61 = mono_ms() - t0;
    assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[2] == 0x04 &&
           rsp[3] == 0x01 && rsp[4] == 0x61 && rsp[5] == 0xfd && rsp[6] == 0x01);
    assert(dt_fd61 < 250ULL);
    assert(__atomic_load_n(&sim.saw_fd61, __ATOMIC_SEQ_CST) == 0);

    /* All 13 Google standard VSCs 0xFD53..0xFD5F pass through cleanly */
    for (uint16_t op = 0xfd53U; op <= 0xfd5fU; ++op) {
        uint8_t c[5] = { 0x01, (uint8_t)(op & 0xffU), (uint8_t)(op >> 8), 0x01, 0x01 };
        assert(write_exact(h4, c, sizeof(c)) == 0);
        assert(read_exact(h4, rsp, 7U, 1000) == 0);
        assert(rsp[4] == (uint8_t)(op & 0xffU) && rsp[5] == (uint8_t)(op >> 8) && rsp[6] == 0x00);
    }
    assert(__atomic_load_n(&sim.saw_google, __ATOMIC_SEQ_CST) == 13);

    /* 5 MTK native VSCs pass through cleanly */
    const uint16_t mtk_sample[5] = { 0xfc1aU, 0xfc2dU, 0xfc6fU, 0xfc72U, 0xfc7aU };
    for (size_t i = 0U; i < 5U; ++i) {
        uint16_t op = mtk_sample[i];
        uint8_t c[5] = { 0x01, (uint8_t)(op & 0xffU), (uint8_t)(op >> 8), 0x01, 0x42 };
        assert(write_exact(h4, c, sizeof(c)) == 0);
        assert(read_exact(h4, rsp, 7U, 1000) == 0);
        assert(rsp[4] == (uint8_t)(op & 0xffU) && rsp[5] == (uint8_t)(op >> 8) && rsp[6] == 0x00);
    }
    assert(__atomic_load_n(&sim.saw_mtk, __ATOMIC_SEQ_CST) == 5);

    /* Sticky multi-type burst: CMD + ACL + SCO + ISO in one single write! */
    const uint8_t burst[] = {
        0x01, 0x03, 0x0c, 0x00,
        0x02, 0x01, 0x20, 0x03, 0x00, 0x11, 0x22, 0x33,
        0x03, 0x02, 0x00, 0x02, 0xaa, 0xbb,
        0x05, 0x03, 0x40, 0x02, 0x00, 0x55, 0x66,
    };
    assert(write_exact(h4, burst, sizeof(burst)) == 0);
    assert(read_exact(h4, rsp, 7U + 8U + 6U + 7U, 1500) == 0);
    assert(rsp[0] == 0x04 && rsp[4] == 0x03 && rsp[5] == 0x0c && rsp[6] == 0x00);
    assert(memcmp(rsp + 7U, burst + 4U, 8U + 6U + 7U) == 0);
    assert(__atomic_load_n(&sim.saw_acl, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&sim.saw_sco, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&sim.saw_iso, __ATOMIC_SEQ_CST) == 1);

    /* Default 800ms watchdog on unknown VSC 0xFD60 + late duplicate CC suppression */
    t0 = mono_ms();
    assert(write_exact(h4, cmd_fd60, sizeof(cmd_fd60)) == 0);
    assert(read_exact(h4, rsp, 7U, 2500) == 0);
    uint64_t dt_wd800 = mono_ms() - t0;
    assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[2] == 0x04 &&
           rsp[3] == 0x01 && rsp[4] == 0x60 && rsp[5] == 0xfd && rsp[6] == 0x01);
    assert(dt_wd800 >= 740ULL && dt_wd800 < 2000ULL);

    /* Wait for PTY's late CC for 0xFD60 (at ~980ms), then send HCI_Reset -> must get Reset CC */
    msleep(320U);
    assert(write_exact(h4, cmd_rst, sizeof(cmd_rst)) == 0);
    assert(read_exact(h4, rsp, 7U, 1500) == 0);
    assert(rsp[4] == 0x03 && rsp[5] == 0x0c && rsp[6] == 0x00);

    /* Silent Huawei known-obs 0xFC0B -> 800ms watchdog + daemon neg_cache */
    t0 = mono_ms();
    assert(write_exact(h4, cmd_fc0b, sizeof(cmd_fc0b)) == 0);
    assert(read_exact(h4, rsp, 7U, 2500) == 0);
    uint64_t dt_fc0b = mono_ms() - t0;
    assert(rsp[4] == 0x0b && rsp[5] == 0xfc && rsp[6] == 0x01);
    assert(dt_fc0b >= 740ULL && dt_fc0b < 2000ULL);

    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) == 0);
    assert(iface->op(DIJUN_BT_OP_POWER_OFF, NULL) == 0);

    /* Sessions 2..20: 19 more consecutive BT off/on toggles hitting daemon neg_cache instantly! */
    uint64_t toggles_t0 = mono_ms();
    for (int cyc = 2; cyc <= 20; ++cyc) {
        assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == 0);
        int fd = -1;
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &fd) == 1 && fd >= 0);
        assert(iface->op(DIJUN_BT_OP_INIT, NULL) == 0);

        const uint8_t cmd_fd57[5] = { 0x01, 0x57, 0xfd, 0x01, 0x01 };
        uint64_t ct0 = mono_ms();
        assert(write_exact(fd, cmd_fd61, sizeof(cmd_fd61)) == 0);
        assert(read_exact(fd, rsp, 7U, 1000) == 0 && rsp[4] == 0x61 && rsp[6] == 0x01);
        assert(write_exact(fd, cmd_fd60, sizeof(cmd_fd60)) == 0);
        assert(read_exact(fd, rsp, 7U, 1000) == 0 && rsp[4] == 0x60 && rsp[6] == 0x01);
        assert(write_exact(fd, cmd_fc0b, sizeof(cmd_fc0b)) == 0);
        assert(read_exact(fd, rsp, 7U, 1000) == 0 && rsp[4] == 0x0b && rsp[6] == 0x01);
        assert(write_exact(fd, cmd_fd57, sizeof(cmd_fd57)) == 0);
        assert(read_exact(fd, rsp, 7U, 1000) == 0 && rsp[4] == 0x57 && rsp[6] == 0x00);
        assert(write_exact(fd, cmd_rst, sizeof(cmd_rst)) == 0);
        assert(read_exact(fd, rsp, 7U, 1000) == 0 && rsp[4] == 0x03 && rsp[6] == 0x00);
        assert((mono_ms() - ct0) < 350ULL);

        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) == 0);
        assert(iface->op(DIJUN_BT_OP_POWER_OFF, NULL) == 0);
    }
    uint64_t toggles_dt = mono_ms() - toggles_t0;
    assert(toggles_dt < 5000ULL); /* 19 toggles total way under 5s (would be >30s without neg_cache!) */

    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(__atomic_load_n(&sim.saw_fd61, __ATOMIC_SEQ_CST) == 0);
    assert(__atomic_load_n(&sim.saw_fd60, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&sim.saw_fc0b, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&sim.saw_google, __ATOMIC_SEQ_CST) == 13 + 19);
    assert(__atomic_load_n(&sim.saw_reset, __ATOMIC_SEQ_CST) == 2 + 19);

    /* Cross-restart persistence + slow Google 0xFD57 (220ms > 120ms vsc-timeout-ms) NOT timed out! */
    __atomic_store_n(&sim.delay_fd57_ms, 220, __ATOMIC_SEQ_CST);
    pid_t pid2 = fork();
    assert(pid2 >= 0);
    if (pid2 == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        execl(bridge_bin, bridge_bin,
              "--socket", sock,
              "--tty", dlink,
              "--vsc-timeout-ms", "120",
              "--block-vsc", "0xfe55",
              "--block-vsc", "0xfe55", /* verify dedup */
              "--neg-cache-file", cfile,
              "--allow-self-uid",
              "--max-h4-sessions", "1",
              NULL);
        _exit(127);
    }
    int fd2 = -1;
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &fd2) == 1 && fd2 >= 0);
    t0 = mono_ms();
    assert(write_exact(fd2, cmd_fd60, sizeof(cmd_fd60)) == 0);
    assert(read_exact(fd2, rsp, 7U, 1000) == 0 && rsp[4] == 0x60 && rsp[6] == 0x01);
    assert(write_exact(fd2, cmd_fc0b, sizeof(cmd_fc0b)) == 0);
    assert(read_exact(fd2, rsp, 7U, 1000) == 0 && rsp[4] == 0x0b && rsp[6] == 0x01);
    const uint8_t cmd_fe55[4] = { 0x01, 0x55, 0xfe, 0x00 };
    assert(write_exact(fd2, cmd_fe55, sizeof(cmd_fe55)) == 0);
    assert(read_exact(fd2, rsp, 7U, 1000) == 0 && rsp[4] == 0x55 && rsp[5] == 0xfe && rsp[6] == 0x01);
    assert((mono_ms() - t0) < 120ULL);
    assert(__atomic_load_n(&sim.saw_fd60, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&sim.saw_fc0b, __ATOMIC_SEQ_CST) == 1);

    const uint8_t cmd_fd57[5] = { 0x01, 0x57, 0xfd, 0x01, 0x09 };
    assert(write_exact(fd2, cmd_fd57, sizeof(cmd_fd57)) == 0);
    assert(read_exact(fd2, rsp, 7U, 1500) == 0);
    assert(rsp[4] == 0x57 && rsp[5] == 0xfd && rsp[6] == 0x00); /* NOT 0x01! */
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) == 0);
    assert(waitpid(pid2, &st, 0) == pid2 && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    char *logtxt = slurp_file(blog);
    assert(strstr(logtxt, "vdi-build=mod06-wsb-bt-bridge-20261205") != NULL);
    assert(strstr(logtxt, "vsc-intercept opcode=0xfd61 reason=huawei_vsc_static") != NULL);
    assert(strstr(logtxt, "vsc-watchdog opcode=0xfd60 class=unknown_vsc action=synth_cc_0x01") != NULL);
    assert(strstr(logtxt, "vsc-watchdog opcode=0xfc0b class=huawei_known_obs action=synth_cc_0x01") != NULL);
    assert(strstr(logtxt, "vsc-late-drop opcode=0xfd60") != NULL);
    assert(strstr(logtxt, "vsc-intercept opcode=0xfd60 reason=daemon_neg_cache") != NULL);
    assert(strstr(logtxt, "vsc-intercept opcode=0xfc0b reason=daemon_neg_cache") != NULL);
    assert(strstr(logtxt, "neg_cache_loaded=2") != NULL);
    free(logtxt);

    __atomic_store_n(&sim.stop, 1, __ATOMIC_SEQ_CST);
    pthread_join(th_link, NULL);
    pthread_join(th_pty, NULL);
    close(slave_hold);
    close(mfd);
    printf("[PASS] test_e2e_pty_20_toggles_and_800ms_watchdog fd61_ms=%llu wd800_ms=%llu toggles19_ms=%llu\n",
           (unsigned long long)dt_fd61,
           (unsigned long long)dt_wd800,
           (unsigned long long)toggles_dt);
}

/* ============================================================================
 * 8 & 9. E2E 0xFC72 8-byte H4 frame injection A/B + timeout + malformed recovery
 * ============================================================================ */
static void run_fc72_case(const char *bridge_bin, const char *tmp, const char *tag,
                          const char *env_val, const char *cli_flag,
                          int stall_ms, int wrap_events, int send_bad_first,
                          int exp_before, int exp_after, int exp_exact)
{
    char sname[128], sock[256], blog[256];
    int mfd = open_raw_pty(sname, sizeof(sname));
    int slave_hold = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
    assert(slave_hold >= 0);
    snprintf(sock, sizeof(sock), "%s/f_%s.s", tmp, tag);
    snprintf(blog, sizeof(blog), "%s/f_%s.log", tmp, tag);
    (void)unlink(sock);
    (void)unlink(blog);

    setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
    if (env_val) {
        setenv(DIJUN_BT_FC72_ENV_NAME, env_val, 1);
    } else {
        unsetenv(DIJUN_BT_FC72_ENV_NAME);
    }

    PtySim sim;
    memset(&sim, 0, sizeof(sim));
    sim.master_fd = mfd;
    sim.fc72_stall_ms = stall_ms;
    sim.fc72_wrap_events = wrap_events;
    pthread_t th_pty;
    assert(pthread_create(&th_pty, NULL, pty_sim_thread, &sim) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        const char *msess = send_bad_first ? "2" : "1";
        if (cli_flag) {
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  cli_flag, "--fc72-timeout-ms", "150",
                  "--allow-self-uid", "--max-h4-sessions", msess, NULL);
        } else {
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--fc72-timeout-ms", "150",
                  "--allow-self-uid", "--max-h4-sessions", msess, NULL);
        }
        _exit(127);
    }
    assert(wait_for_file(sock, 2000) == 0);

    /* 0-byte POWER_ON probe MUST NOT trigger 0xFC72 */
    int pfd = connect_unix_retry(sock, 1000);
    assert(pfd >= 0);
    close(pfd);
    msleep(40U);
    assert(__atomic_load_n(&sim.saw_fc72, __ATOMIC_SEQ_CST) == 0);

    if (send_bad_first) {
        int bfd = connect_unix_retry(sock, 1000);
        assert(bfd >= 0);
        uint8_t bad = 0x7fU;
        assert(write_exact(bfd, &bad, 1U) == 0);
        uint8_t dummy;
        /* Bridge tears down malformed client cleanly (EOF) */
        assert(read_exact(bfd, &dummy, 1U, 1000) == -EIO);
        close(bfd);
    }

    int cfd = connect_unix_retry(sock, 1000);
    assert(cfd >= 0);
    const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
    assert(write_exact(cfd, rst, sizeof(rst)) == 0);

    uint8_t rsp[32];
    if (wrap_events) {
        /* Expect pre-event (5B) + trailing post-event (5B) + CC(0x0C03) (7B), ZERO CC(0xFC72)! */
        assert(read_exact(cfd, rsp, 17U, 1500) == 0);
        const uint8_t pre[5]  = { 0x04, 0xff, 0x02, 0xaa, 0xbb };
        const uint8_t post[5] = { 0x04, 0xff, 0x02, 0xcc, 0xdd };
        assert(memcmp(rsp, pre, 5U) == 0);
        assert(memcmp(rsp + 5U, post, 5U) == 0);
        assert(rsp[10] == 0x04 && rsp[11] == 0x0e && rsp[14] == 0x03 && rsp[15] == 0x0c && rsp[16] == 0x00);
    } else if (stall_ms > 0) {
        /* 0xFC72 timed out at 150ms, late CC(0xFC72) arrives at ~260ms and must be suppressed */
        assert(read_exact(cfd, rsp, 7U, 1500) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[4] == 0x03 && rsp[5] == 0x0c && rsp[6] == 0x00);
        msleep(200U);
        /* Second Reset confirms late CC(0xFC72) was silently dropped */
        assert(write_exact(cfd, rst, sizeof(rst)) == 0);
        assert(read_exact(cfd, rsp, 7U, 1500) == 0);
        assert(rsp[4] == 0x03 && rsp[5] == 0x0c && rsp[6] == 0x00);
    } else {
        assert(read_exact(cfd, rsp, 7U, 1500) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[4] == 0x03 && rsp[5] == 0x0c && rsp[6] == 0x00);
    }
    close(cfd);

    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(__atomic_load_n(&sim.fc72_before_reset, __ATOMIC_SEQ_CST) == exp_before);
    assert(__atomic_load_n(&sim.fc72_after_reset, __ATOMIC_SEQ_CST) == exp_after);
    assert(__atomic_load_n(&sim.fc72_exact_match, __ATOMIC_SEQ_CST) == exp_exact);

    char *ltxt = slurp_file(blog);
    if (stall_ms > 0) {
        assert(strstr(ltxt, "fc72-voice-cfg stage=fwcfg action=timeout") != NULL);
        assert(strstr(ltxt, "vsc-late-drop opcode=0xfc72") != NULL);
    } else if (exp_before > 0) {
        assert(strstr(ltxt, "fc72-voice-cfg stage=fwcfg action=ack") != NULL);
    } else if (exp_after > 0) {
        assert(strstr(ltxt, "fc72-voice-cfg stage=post-reset action=ack") != NULL);
    } else {
        assert(strstr(ltxt, "fc72-voice-cfg") == NULL);
    }
    if (send_bad_first) {
        assert(strstr(ltxt, "h4-framing-err dir=c2b") != NULL);
    }
    free(ltxt);

    __atomic_store_n(&sim.stop, 1, __ATOMIC_SEQ_CST);
    pthread_join(th_pty, NULL);
    close(slave_hold);
    close(mfd);
}

static void test_e2e_fc72_ab_modes_and_timeout(const char *bridge_bin, const char *tmp)
{
    /* Default OFF */
    run_fc72_case(bridge_bin, tmp, "off", NULL, NULL, 0, 0, 0, 0, 0, 0);
    /* CLI --inject-fc72 + glued pre/post unsolicited events + malformed client #1 recovery */
    run_fc72_case(bridge_bin, tmp, "fw", NULL, "--inject-fc72", 0, 1, 1, 1, 0, 1);
    /* Env enable */
    run_fc72_case(bridge_bin, tmp, "env", "1", NULL, 0, 0, 0, 1, 0, 1);
    /* Env enable overridden by CLI --no-inject-fc72 */
    run_fc72_case(bridge_bin, tmp, "ovr", "1", "--no-inject-fc72", 0, 0, 0, 0, 0, 0);
    /* Post-reset timing via env */
    run_fc72_case(bridge_bin, tmp, "pr", "post-reset", NULL, 0, 0, 0, 0, 1, 1);
    /* ACK timeout (150ms) + late ACK suppression (260ms), zero deadlock */
    run_fc72_case(bridge_bin, tmp, "to", NULL, "--inject-fc72", 260, 0, 0, 1, 0, 1);

    /* Post-reset credit preservation: Reset CC(num_pkts=0) + 0xFC72 ACK(num_pkts=1) -> client gets num_pkts=1 */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        int shold = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
        assert(shold >= 0);
        snprintf(sock, sizeof(sock), "%s/f_cr.s", tmp);
        snprintf(blog, sizeof(blog), "%s/f_cr.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
        setenv(DIJUN_BT_FC72_ENV_NAME, "post-reset", 1);
        PtySim sim;
        memset(&sim, 0, sizeof(sim));
        sim.master_fd = mfd;
        sim.reset_zero_credit = 1;
        pthread_t th;
        assert(pthread_create(&th, NULL, pty_sim_thread, &sim) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(mfd); /* Do not hold PTY master open across exec so parent close(mfd) sends HUP/EOF */
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
        uint8_t rsp[16];
        assert(write_exact(cfd, rst, sizeof(rst)) == 0);
        assert(read_exact(cfd, rsp, 7U, 1500) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[3] == 0x01 && rsp[4] == 0x03 && rsp[5] == 0x0c);
        close(cfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        __atomic_store_n(&sim.stop, 1, __ATOMIC_SEQ_CST);
        pthread_join(th, NULL);
        close(shold); close(mfd);
    }

    /* Post-reset credit preservation matrix:
     *   (1) Reset CC(np=0) + 0xFC72 timeout -> stays np=0 (NO credit fabrication!),
     *       then late CC(0xFC72, np=1) -> emits NOP credit 04 0E 03 01 00 00!
     *   (2) Reset CC(np=1) + 0xFC72 ACK(np=0) -> propagates np=0 (NO stale np=1 overwrite!)
     *   (3) Reset CC(np=1) + 0xFC72 ACK(np=2) -> propagates np=2
     */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        int shold = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
        assert(shold >= 0);
        snprintf(sock, sizeof(sock), "%s/f_cm.s", tmp);
        snprintf(blog, sizeof(blog), "%s/f_cm.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
        unsetenv(DIJUN_BT_FC72_ENV_NAME);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--fc72-mode", "post-reset", "--fc72-timeout-ms", "150",
                  "--allow-self-uid", "--max-h4-sessions", "3", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
        const uint8_t exp_fc72[8] = { 0x01, 0x72, 0xfc, 0x04, 0x49, 0x00, 0x80, 0x00 };
        uint8_t cmd_rx[16], rsp[16];

        /* (1) Reset np=0 + 0xFC72 timeout -> np=0, then late CC(0xFC72, np=1) -> NOP(1) */
        int c1 = connect_unix_retry(sock, 1000);
        assert(c1 >= 0);
        assert(write_exact(c1, rst, 4U) == 0);
        assert(read_exact(mfd, cmd_rx, 4U, 1000) == 0);
        const uint8_t rst_cc0[7] = { 0x04, 0x0e, 0x04, 0x00, 0x03, 0x0c, 0x00 };
        assert(write_exact(mfd, rst_cc0, 7U) == 0);
        assert(read_exact(mfd, cmd_rx, 8U, 1000) == 0 && memcmp(cmd_rx, exp_fc72, 8U) == 0);
        assert(read_exact(c1, rsp, 7U, 1500) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[3] == 0x00 && rsp[4] == 0x03 && rsp[5] == 0x0c);
        const uint8_t late_fc1[7] = { 0x04, 0x0e, 0x04, 0x01, 0x72, 0xfc, 0x00 };
        assert(write_exact(mfd, late_fc1, 7U) == 0);
        assert(read_exact(c1, rsp, 6U, 1000) == 0);
        const uint8_t exp_nop1[6] = { 0x04, 0x0e, 0x03, 0x01, 0x00, 0x00 };
        assert(memcmp(rsp, exp_nop1, 6U) == 0);
        close(c1);

        /* (2) Reset np=1 + 0xFC72 ACK np=0 -> np=0 */
        int c2 = connect_unix_retry(sock, 1000);
        assert(c2 >= 0);
        assert(write_exact(c2, rst, 4U) == 0);
        assert(read_exact(mfd, cmd_rx, 4U, 1000) == 0);
        const uint8_t rst_cc1[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        assert(write_exact(mfd, rst_cc1, 7U) == 0);
        assert(read_exact(mfd, cmd_rx, 8U, 1000) == 0 && memcmp(cmd_rx, exp_fc72, 8U) == 0);
        const uint8_t fc_cc0[7] = { 0x04, 0x0e, 0x04, 0x00, 0x72, 0xfc, 0x00 };
        assert(write_exact(mfd, fc_cc0, 7U) == 0);
        assert(read_exact(c2, rsp, 7U, 1000) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[3] == 0x00 && rsp[4] == 0x03 && rsp[5] == 0x0c);
        close(c2);

        /* (3) Reset np=1 + 0xFC72 ACK np=2 -> np=2 */
        int c3 = connect_unix_retry(sock, 1000);
        assert(c3 >= 0);
        assert(write_exact(c3, rst, 4U) == 0);
        assert(read_exact(mfd, cmd_rx, 4U, 1000) == 0);
        assert(write_exact(mfd, rst_cc1, 7U) == 0);
        assert(read_exact(mfd, cmd_rx, 8U, 1000) == 0 && memcmp(cmd_rx, exp_fc72, 8U) == 0);
        const uint8_t fc_cc2[7] = { 0x04, 0x0e, 0x04, 0x02, 0x72, 0xfc, 0x00 };
        assert(write_exact(mfd, fc_cc2, 7U) == 0);
        assert(read_exact(c3, rsp, 7U, 1000) == 0);
        assert(rsp[0] == 0x04 && rsp[1] == 0x0e && rsp[3] == 0x02 && rsp[4] == 0x03 && rsp[5] == 0x0c);
        close(c3);

        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        close(shold); close(mfd);
    }

    /* Congested backend TX (full unread PTY) must hit bounded -ETIMEDOUT (not block forever!) */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        int shold = open(sname, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        assert(shold >= 0);
        struct termios stio;
        if (tcgetattr(shold, &stio) == 0) {
            cfmakeraw(&stio);
            (void)tcsetattr(shold, TCSANOW, &stio);
        }
        uint8_t fill[4096];
        memset(fill, 0xaa, sizeof(fill));
        for (int pass = 0; pass < 3; ++pass) {
            while (write(shold, fill, sizeof(fill)) > 0) {
            }
            while (write(shold, fill, 1U) > 0) {
            }
            msleep(15U);
        }
        snprintf(sock, sizeof(sock), "%s/f_txf.s", tmp);
        snprintf(blog, sizeof(blog), "%s/f_txf.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
        unsetenv(DIJUN_BT_FC72_ENV_NAME);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--stpbt", sname,
                  "--no-wait-dev", "--inject-fc72", "--fc72-timeout-ms", "150",
                  "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        /* Top off again after child launch in case kworker flush_to_ldisc freed flip-buffer room */
        while (write(shold, fill, 1U) > 0) {
        }
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
        uint64_t t0 = mono_ms();
        assert(write_exact(cfd, rst, sizeof(rst)) == 0);
        /* SEC-2 zero-EOF contract: backend TX timeout emits HCI HW Error + CC(0x03), NOT EOF! */
        uint8_t ev[11];
        assert(read_exact(cfd, ev, sizeof(ev), 1000) == 0);
        uint64_t dt = mono_ms() - t0;
        assert(dt >= 120ULL && dt < 700ULL);
        assert(ev[0] == 0x04 && ev[1] == 0x10 && ev[2] == 0x01 && ev[3] == DIJUN_BT_HW_ERR_TX_TIMEOUT);
        assert(ev[4] == 0x04 && ev[5] == 0x0e && ev[6] == 0x04 && ev[7] == 0x01 &&
               ev[8] == 0x03 && ev[9] == 0x0c && ev[10] == HCI_ERR_HARDWARE_FAILURE);
        /* Socket must stay quiet (no EOF / readLen=0 storm) until peer closes */
        struct pollfd qfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        assert(poll(&qfd, 1, 80) == 0);
        close(cfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "fc72-voice-cfg stage=fwcfg action=write_err") != NULL);
        assert(strstr(ltxt, "session-fault-hold reason=fc72_fwcfg_err") != NULL);
        assert(strstr(ltxt, "session-fault-hold-exit reason=peer_eof") != NULL);
        free(ltxt);
        close(shold); close(mfd);
    }

    /* Client disconnect mid-0xFC72 wait aborts promptly (< 600ms despite 1500ms timeout) */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        int shold = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
        assert(shold >= 0);
        snprintf(sock, sizeof(sock), "%s/f_cg.s", tmp);
        snprintf(blog, sizeof(blog), "%s/f_cg.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
        unsetenv(DIJUN_BT_FC72_ENV_NAME);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--inject-fc72", "--fc72-timeout-ms", "1500",
                  "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
        uint64_t t0 = mono_ms();
        assert(write_exact(cfd, rst, sizeof(rst)) == 0);
        msleep(30U);
        close(cfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        uint64_t dt = mono_ms() - t0;
        assert(dt < 600ULL);
        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "fc72-voice-cfg stage=fwcfg action=client_gone") != NULL);
        free(ltxt);
        close(shold); close(mfd);
    }

    unsetenv(DIJUN_BT_FC72_ENV_NAME);
    printf("[PASS] test_e2e_fc72_ab_modes_and_timeout\n");
}

/* ============================================================================
 * 10. libbt_vendor.z.so: LPM=5000ms, 8-thread stress, retry budget clamp <= 4000ms
 * ============================================================================ */
typedef struct {
    const DijunBtVendorInterfaceT *iface;
    int fails;
    int open_ok;
    int open_cancel;
} VendorStressCtx;

static void *vendor_8thread_worker(void *arg)
{
    VendorStressCtx *c = (VendorStressCtx *)arg;
    for (int i = 0; i < 64; ++i) {
        uint32_t lpm = 0U;
        if (c->iface->op(DIJUN_BT_OP_GET_LPM_TIMER, &lpm) != 0 || lpm != 5000U) {
            __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
        }
        if (c->iface->op(DIJUN_BT_OP_LPM_ENABLE, NULL) != 0 ||
            c->iface->op(DIJUN_BT_OP_LPM_DISABLE, NULL) != 0 ||
            c->iface->op(DIJUN_BT_OP_WAKEUP_LOCK, NULL) != 0 ||
            c->iface->op(DIJUN_BT_OP_WAKEUP_UNLOCK, NULL) != 0 ||
            c->iface->op(DIJUN_BT_OP_EVENT_CALLBACK, NULL) != 0) {
            __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
        }
        if ((i % 16) == 0) {
            if (c->iface->op(DIJUN_BT_OP_INIT, NULL) != 0) {
                __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
            }
            if (c->iface->op(DIJUN_BT_OP_POWER_ON, NULL) != 0) {
                __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
            }
        }
        if ((i % 32) == 0) {
            int fd = 9999;
            int rc = c->iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &fd);
            if (rc == 1 && fd >= 0) {
                __atomic_fetch_add(&c->open_ok, 1, __ATOMIC_SEQ_CST);
            } else if (rc == -1 && fd == -1) {
                /* Safely cancelled by concurrent HCI_CHANNEL_CLOSE lifecycle generation bump */
                __atomic_fetch_add(&c->open_cancel, 1, __ATOMIC_SEQ_CST);
            } else {
                __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
            }
            if (c->iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) != 0) {
                __atomic_fetch_add(&c->fails, 1, __ATOMIC_SEQ_CST);
            }
        }
    }
    return NULL;
}

typedef struct {
    const DijunBtVendorInterfaceT *iface;
    DijunBtOpcodeT                 op;
    unsigned int                   delay_ms;
} DelayedVendorOpArg;

static void *delayed_vendor_op_thread(void *arg)
{
    DelayedVendorOpArg *a = (DelayedVendorOpArg *)arg;
    msleep(a->delay_ms);
    (void)a->iface->op(a->op, NULL);
    return NULL;
}

typedef struct {
    int          srv_fd;
    unsigned int delay_ms;
    int          filler_count;
    int          accepted_fd;
} DelayedAcceptArg;

static void *delayed_accept_thread(void *arg)
{
    DelayedAcceptArg *a = (DelayedAcceptArg *)arg;
    msleep(a->delay_ms);
    int matched = -1;
    int total = a->filler_count + 1;
    for (int i = 0; i < total; ++i) {
        int afd = accept4(a->srv_fd, NULL, NULL, SOCK_CLOEXEC);
        if (afd < 0) {
            break;
        }
        uint8_t req[DIJUN_BT_HS_LEN];
        /* Fillers never write anything; only the final HCI_CHANNEL_OPEN socket sends DBH1 */
        int to_ms = (i < a->filler_count) ? 0 : 1000;
        if (to_ms > 0 &&
            read_exact(afd, req, sizeof(req), to_ms) == 0 &&
            req[0] == DIJUN_BT_HS_REQ_0 && req[1] == DIJUN_BT_HS_REQ_1 &&
            req[2] == DIJUN_BT_HS_REQ_2 && req[3] == DIJUN_BT_HS_REQ_3) {
            const uint8_t ok[DIJUN_BT_HS_LEN] = {
                DIJUN_BT_HS_OK_0, DIJUN_BT_HS_OK_1, DIJUN_BT_HS_OK_2, DIJUN_BT_HS_OK_3
            };
            (void)write_exact(afd, ok, sizeof(ok));
            matched = afd;
            break;
        }
        close(afd);
        if (i == 0 && a->filler_count > 1) {
            /* Give HCI_CHANNEL_OPEN retry loop time to enqueue right after slot opens */
            msleep(100U);
        }
    }
    __atomic_store_n(&a->accepted_fd, matched, __ATOMIC_SEQ_CST);
    return NULL;
}

static void test_e2e_vendor_dso_8thread_and_lpm_5000(const DijunBtVendorInterfaceT *iface,
                                                     const char *bridge_bin,
                                                     const char *tmp,
                                                     const char *vlog)
{
    /* Invalid callback rejection */
    DijunBtVendorCallbacksT bad_cb = { 8U, on_bt_init, on_alloc, on_free, on_xmit };
    assert(iface->init(NULL, NULL) == -1);
    assert(iface->init(&bad_cb, NULL) == -1);
    bad_cb.size = sizeof(bad_cb);
    bad_cb.init_cb = NULL;
    assert(iface->init(&bad_cb, NULL) == -1);

    /* NULL param checks */
    assert(iface->op(DIJUN_BT_OP_GET_LPM_TIMER, NULL) == -1);
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, NULL) == -1);

    DijunBtVendorCallbacksT good_cb = { sizeof(good_cb), on_bt_init, on_alloc, on_free, on_xmit };
    assert(iface->init(&good_cb, NULL) == 0);

    uint32_t lpm = 0U;
    assert(iface->op(DIJUN_BT_OP_GET_LPM_TIMER, &lpm) == 0 && lpm == 5000U);

    /* 8-thread concurrent stress including live POWER_ON + OPEN/CLOSE against mock bridge */
    char msock[256], mlog[256];
    snprintf(msock, sizeof(msock), "%s/mk.s", tmp);
    snprintf(mlog, sizeof(mlog), "%s/mk.log", tmp);
    (void)unlink(msock);
    setenv("DIJUN_BT_BRIDGE_LOG", mlog, 1);
    setenv("DIJUN_BT_SOCKET", msock, 1);
    pid_t mpid = fork();
    assert(mpid >= 0);
    if (mpid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        execl(bridge_bin, bridge_bin, "--socket", msock, "--mock-hci",
              "--allow-self-uid", NULL);
        _exit(127);
    }
    assert(wait_for_file(msock, 2000) == 0);

    VendorStressCtx sctx = { iface, 0, 0, 0 };
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, vendor_8thread_worker, &sctx) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    assert(__atomic_load_n(&sctx.fails, __ATOMIC_SEQ_CST) == 0);
    assert(__atomic_load_n(&sctx.open_ok, __ATOMIC_SEQ_CST) >= 1);

    /* Core BT 5.4 mock HCI command verification + getpeername check */
    int mfd = -1;
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &mfd) == 1 && mfd >= 0);
    struct sockaddr_un mpeer;
    socklen_t mplen = sizeof(mpeer);
    memset(&mpeer, 0, sizeof(mpeer));
    assert(getpeername(mfd, (struct sockaddr *)&mpeer, &mplen) == 0);
    const uint8_t ver[4] = { 0x01, 0x01, 0x10, 0x00 };
    uint8_t rsp[32];
    assert(write_exact(mfd, ver, 4U) == 0);
    assert(read_exact(mfd, rsp, 15U, 1000) == 0);
    assert(rsp[7] == 0x0d && rsp[11] == 0x46 && rsp[12] == 0x00);
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) == 0);

    /* Verify AF_UNIX EAGAIN (full listen backlog) NEVER returns an unconnected socket fd */
    {
        char full_s[256];
        snprintf(full_s, sizeof(full_s), "%s/full.s", tmp);
        (void)unlink(full_s);
        int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert(srv >= 0);
        struct sockaddr_un au;
        memset(&au, 0, sizeof(au));
        au.sun_family = AF_UNIX;
        memcpy(au.sun_path, full_s, strlen(full_s) + 1U);
        assert(bind(srv, (const struct sockaddr *)&au, sizeof(au)) == 0);
        assert(listen(srv, 1) == 0);
        int fillers[16];
        int nfill = 0;
        for (int i = 0; i < 16; ++i) {
            int f = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            assert(f >= 0);
            if (connect(f, (const struct sockaddr *)&au, sizeof(au)) == 0) {
                fillers[nfill++] = f;
            } else {
                assert(errno == EAGAIN);
                close(f);
                break;
            }
        }
        assert(nfill > 0);
        setenv("DIJUN_BT_SOCKET", full_s, 1);
        setenv("DIJUN_BT_CONNECT_RETRY_MS", "150", 1);
        int ufd = 1234;
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &ufd) == -1 && ufd == -1);
        assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == -1);

        /* When server drains one queued slot mid-retry, OPEN recovers with a connected socket */
        setenv("DIJUN_BT_CONNECT_RETRY_MS", "600", 1);
        DelayedAcceptArg da = { srv, 80U, nfill, -1 };
        pthread_t ath;
        assert(pthread_create(&ath, NULL, delayed_accept_thread, &da) == 0);
        int okfd = -1;
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &okfd) == 1 && okfd >= 0);
        struct sockaddr_un p2;
        socklen_t p2l = sizeof(p2);
        memset(&p2, 0, sizeof(p2));
        assert(getpeername(okfd, (struct sockaddr *)&p2, &p2l) == 0);
        pthread_join(ath, NULL);
        int afd = __atomic_load_n(&da.accepted_fd, __ATOMIC_SEQ_CST);
        if (afd >= 0) {
            close(afd);
        }
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_CLOSE, NULL) == 0);
        for (int i = 0; i < nfill; ++i) {
            close(fillers[i]);
        }
        close(srv);
        (void)unlink(full_s);
        unsetenv("DIJUN_BT_CONNECT_RETRY_MS");
        setenv("DIJUN_BT_SOCKET", msock, 1);
    }

    /* Verify concurrent POWER_OFF and HCI_CHANNEL_CLOSE cancel in-flight OPEN cleanly (0 zombie fd) */
    {
        char no_s[256];
        snprintf(no_s, sizeof(no_s), "%s/cancel.s", tmp);
        (void)unlink(no_s);
        setenv("DIJUN_BT_SOCKET", no_s, 1);
        setenv("DIJUN_BT_CONNECT_RETRY_MS", "1500", 1);

        DijunBtOpcodeT cancel_ops[2] = { DIJUN_BT_OP_POWER_OFF, DIJUN_BT_OP_HCI_CHANNEL_CLOSE };
        for (int k = 0; k < 2; ++k) {
            DelayedVendorOpArg doa = { iface, cancel_ops[k], 60U };
            pthread_t cth;
            assert(pthread_create(&cth, NULL, delayed_vendor_op_thread, &doa) == 0);
            uint64_t ct0 = mono_ms();
            int zfd = 777;
            assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &zfd) == -1 && zfd == -1);
            uint64_t cdt = mono_ms() - ct0;
            pthread_join(cth, NULL);
            assert(cdt < 500ULL);
        }
        unsetenv("DIJUN_BT_CONNECT_RETRY_MS");
        setenv("DIJUN_BT_SOCKET", msock, 1);
    }

    /* Verify HCI_CHANNEL_OPEN fast-fails with 0 fd leak after cleanup() against a LIVE socket */
    iface->cleanup();
    assert(iface->op(DIJUN_BT_OP_INIT, NULL) == -1);
    int leak_fd = -1;
    assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &leak_fd) == -1 && leak_fd == -1);

    (void)kill(mpid, SIGTERM);
    stop_and_reap(mpid);

    /* Re-init for absent-socket retry budget checks: 0->100ms, default->2500ms, 9000->4000ms */
    assert(iface->init(&good_cb, NULL) == 0);
    char absent[256];
    snprintf(absent, sizeof(absent), "%s/no.s", tmp);
    setenv("DIJUN_BT_SOCKET", absent, 1);

    setenv("DIJUN_BT_CONNECT_RETRY_MS", "0", 1);
    uint64_t t0 = mono_ms();
    assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == -1);
    uint64_t dt0 = mono_ms() - t0;
    assert(dt0 >= 80ULL && dt0 < 500ULL);

    unsetenv("DIJUN_BT_CONNECT_RETRY_MS");
    t0 = mono_ms();
    assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == -1);
    uint64_t dt_def = mono_ms() - t0;
    assert(dt_def >= 2400ULL && dt_def < 3500ULL);

    setenv("DIJUN_BT_CONNECT_RETRY_MS", "9000", 1);
    t0 = mono_ms();
    assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == -1);
    uint64_t dt_hi = mono_ms() - t0;
    assert(dt_hi >= 3900ULL && dt_hi < 4450ULL);
    unsetenv("DIJUN_BT_CONNECT_RETRY_MS");

    iface->cleanup();

    char *vtxt = slurp_file(vlog);
    assert(strstr(vtxt, "vdi-build=mod06-wsb-bt-vendor-20261205") != NULL);
    assert(strstr(vtxt, "lpm_ms=5000") != NULL);
    assert(strstr(vtxt, "budget_ms=100") != NULL);
    assert(strstr(vtxt, "budget_ms=2500") != NULL);
    assert(strstr(vtxt, "budget_ms=4000") != NULL);
    free(vtxt);

    printf("[PASS] test_e2e_vendor_dso_8thread_and_lpm_5000 dt0=%llu dt_def=%llu dt_clamp4000=%llu\n",
           (unsigned long long)dt0,
           (unsigned long long)dt_def,
           (unsigned long long)dt_hi);
}

static int count_pid_fds(pid_t pid)
{
    char pdir[64];
    snprintf(pdir, sizeof(pdir), "/proc/%ld/fd", (long)pid);
    DIR *d = opendir(pdir);
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
}

/* ============================================================================
 * 12. SEC-2: Sync handshake, /dev/stpbt fail zero-EOF storm guard, dup/partial
 *     handshake, runtime backend EOF, preemption, concurrent cancel, SIGTERM,
 *     overlong frame sink, --fault-hold-ms bounds, and daemon fd_delta == 0
 * ============================================================================ */
static void test_e2e_sec2_eof_storm_prevention_and_edges(const DijunBtVendorInterfaceT *iface,
                                                         const char *bridge_bin,
                                                         const char *tmp)
{
    const uint8_t hs_req[4] = {
        DIJUN_BT_HS_REQ_0, DIJUN_BT_HS_REQ_1, DIJUN_BT_HS_REQ_2, DIJUN_BT_HS_REQ_3
    };
    const uint8_t rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
    const uint8_t ver[4] = { 0x01, 0x01, 0x10, 0x00 };
    DijunBtVendorCallbacksT good_cb = { sizeof(good_cb), on_bt_init, on_alloc, on_free, on_xmit };

    /* (a) CLI validation for --fault-hold-ms */
    {
        char *a_neg[] = { (char *)bridge_bin, (char *)"--fault-hold-ms", (char *)"-1", NULL };
        char *a_abc[] = { (char *)bridge_bin, (char *)"--fault-hold-ms", (char *)"abc", NULL };
        char *a_mis[] = { (char *)bridge_bin, (char *)"--fault-hold-ms", NULL };
        assert(run_cli_expect_exit(bridge_bin, a_neg) == 2);
        assert(run_cli_expect_exit(bridge_bin, a_abc) == 2);
        assert(run_cli_expect_exit(bridge_bin, a_mis) == 2);
    }

    /* (b) Absent /dev/stpbt (ENOENT): vendor HCI_CHANNEL_OPEN fails cleanly (-1),
     *     raw H4 gets HW Error + CC(0x03) with ZERO EOF storm, dup DBH1 gets DBE,
     *     new peer preempts stale fault-hold, oversize junk sinks safely, daemon fd_delta == 0 */
    {
        char sock[256], blog[256], missing_dev[256];
        snprintf(sock, sizeof(sock), "%s/s2_miss.s", tmp);
        snprintf(blog, sizeof(blog), "%s/s2_miss.log", tmp);
        snprintf(missing_dev, sizeof(missing_dev), "%s/no_stpbt", tmp);
        (void)unlink(sock); (void)unlink(blog); (void)unlink(missing_dev);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
            execl(bridge_bin, bridge_bin, "--socket", sock, "--stpbt", missing_dev,
                  "--no-wait-dev", "--open-retry-ms", "150", "--allow-self-uid", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        msleep(30U);
        int base_daemon_fds = count_pid_fds(pid);
        assert(base_daemon_fds > 0);

        /* Vendor DSO: POWER_ON ok, HCI_CHANNEL_OPEN returns -1 (fd == -1, never enters HciWatcher) */
        assert(iface->init(&good_cb, NULL) == 0);
        setenv("DIJUN_BT_SOCKET", sock, 1);
        setenv("DIJUN_BT_CONNECT_RETRY_MS", "1000", 1);
        assert(iface->op(DIJUN_BT_OP_POWER_ON, NULL) == 0);
        int vfd = 555;
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &vfd) == -1 && vfd == -1);
        iface->cleanup();
        unsetenv("DIJUN_BT_CONNECT_RETRY_MS");

        /* Handshake client ignoring DBE and repeating DBH1: gets DBE again, zero EOF storm */
        int hfd = connect_unix_retry(sock, 1000);
        assert(hfd >= 0);
        assert(write_exact(hfd, hs_req, 4U) == 0);
        uint8_t hrsp[4];
        assert(read_exact(hfd, hrsp, 4U, 1000) == 0);
        assert(hrsp[0] == 'D' && hrsp[1] == 'B' && hrsp[2] == 'E' && hrsp[3] == (uint8_t)ENOENT);
        struct pollfd hpfd = { .fd = hfd, .events = POLLIN, .revents = 0 };
        assert(poll(&hpfd, 1, 120) == 0); /* ZERO premature EOF! */
        assert(write_exact(hfd, hs_req, 4U) == 0);
        assert(read_exact(hfd, hrsp, 4U, 1000) == 0);
        assert(hrsp[0] == 'D' && hrsp[1] == 'B' && hrsp[2] == 'E' && hrsp[3] == (uint8_t)ENOENT);
        close(hfd);

        /* Raw legacy H4 client: receives HW Error (0x02) + CC(0x03), ZERO EOF over 200ms,
         * answers follow-up cmd with CC(0x03), swallows >70 KiB overlong/malformed flood */
        int rfd = connect_unix_retry(sock, 1000);
        assert(rfd >= 0);
        assert(write_exact(rfd, rst, 4U) == 0);
        uint8_t ev[11];
        assert(read_exact(rfd, ev, sizeof(ev), 1000) == 0);
        assert(ev[0] == 0x04 && ev[1] == 0x10 && ev[2] == 0x01 && ev[3] == DIJUN_BT_HW_ERR_OPEN_FAIL);
        assert(ev[4] == 0x04 && ev[5] == 0x0e && ev[6] == 0x04 && ev[7] == 0x01 &&
               ev[8] == 0x03 && ev[9] == 0x0c && ev[10] == HCI_ERR_HARDWARE_FAILURE);
        struct pollfd rpfd = { .fd = rfd, .events = POLLIN, .revents = 0 };
        assert(poll(&rpfd, 1, 200) == 0); /* Simulate H4Protocol::ReadData: 0 readLen=0 events */
        assert(write_exact(rfd, ver, 4U) == 0);
        uint8_t cc2[7];
        assert(read_exact(rfd, cc2, 7U, 1000) == 0);
        assert(cc2[0] == 0x04 && cc2[1] == 0x0e && cc2[4] == 0x01 && cc2[5] == 0x10 &&
               cc2[6] == HCI_ERR_HARDWARE_FAILURE);
        /* Flood 72 KiB (exceeding DIJUN_H4_MAX_FRAME_LEN=65540) starting with ACL max header */
        uint8_t *big = (uint8_t *)malloc(73728U);
        assert(big != NULL);
        memset(big, 0x5a, 73728U);
        big[0] = 0x02; big[1] = 0x01; big[2] = 0x00; big[3] = 0xff; big[4] = 0xff;
        big[65540] = 0x99; /* malformed byte right after 65540B frame -> forces sink mode */
        assert(write_exact(rfd, big, 73728U) == 0);
        free(big);
        assert(poll(&rpfd, 1, 100) == 0); /* Still alive, zero EOF storm */

        /* New peer preemption while rfd is still parked in fault-hold */
        int p2 = connect_unix_retry(sock, 1000);
        assert(p2 >= 0);
        assert(write_exact(p2, hs_req, 4U) == 0);
        assert(read_exact(p2, hrsp, 4U, 1000) == 0);
        assert(hrsp[0] == 'D' && hrsp[1] == 'B' && hrsp[2] == 'E');
        close(rfd);
        close(p2);

        /* Bad handshake prefix ("DX") and stalled partial ("DB") rejected cleanly */
        int b1 = connect_unix_retry(sock, 1000);
        assert(b1 >= 0);
        const uint8_t bad_hs[2] = { 'D', 'X' };
        assert(write_exact(b1, bad_hs, 2U) == 0);
        uint8_t dmy = 0;
        assert(read_exact(b1, &dmy, 1U, 1000) == -EIO);
        close(b1);

        int b2 = connect_unix_retry(sock, 1000);
        assert(b2 >= 0);
        const uint8_t part_hs[2] = { 'D', 'B' };
        assert(write_exact(b2, part_hs, 2U) == 0);
        uint64_t pt0 = mono_ms();
        assert(read_exact(b2, &dmy, 1U, 2000) == -EIO);
        uint64_t pdt = mono_ms() - pt0;
        assert(pdt >= 900ULL && pdt < 1800ULL);
        close(b2);

        msleep(60U);
        int end_daemon_fds = count_pid_fds(pid);
        assert(end_daemon_fds == base_daemon_fds);

        /* SIGTERM while parked inside fault-hold exits cleanly with rc=0 and unlinks socket */
        int sfd = connect_unix_retry(sock, 1000);
        assert(sfd >= 0);
        assert(write_exact(sfd, rst, 4U) == 0);
        assert(read_exact(sfd, ev, sizeof(ev), 1000) == 0);
        uint64_t st0 = mono_ms();
        assert(kill(pid, SIGTERM) == 0);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        assert((mono_ms() - st0) < 1000ULL);
        close(sfd);
        assert(access(sock, F_OK) != 0);

        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "sec2=r3p1-sec2-eof-guard-20261207") != NULL);
        assert(strstr(ltxt, "handshake-fail") != NULL);
        assert(strstr(ltxt, "session-fault-hold reason=lazy_open_fail") != NULL);
        assert(strstr(ltxt, "session-fault-hold-exit reason=new_peer") != NULL);
        assert(strstr(ltxt, "handshake-timeout") != NULL);
        assert(strstr(ltxt, "session-fault-hold-exit reason=signal") != NULL);
        free(ltxt);
    }

    /* (c) EACCES fast-fail (if non-root) + concurrent cancel mid-open_retry_ms + --fault-hold-ms timeout */
    {
        char sock[256], blog[256], no_dev[256], perm_dev[256];
        snprintf(sock, sizeof(sock), "%s/s2_cnc.s", tmp);
        snprintf(blog, sizeof(blog), "%s/s2_cnc.log", tmp);
        snprintf(no_dev, sizeof(no_dev), "%s/no_stpbt2", tmp);
        snprintf(perm_dev, sizeof(perm_dev), "%s/eacces_stpbt", tmp);
        (void)unlink(sock); (void)unlink(blog); (void)unlink(no_dev); (void)unlink(perm_dev);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
            execl(bridge_bin, bridge_bin, "--socket", sock, "--stpbt", no_dev,
                  "--no-wait-dev", "--open-retry-ms", "2500", "--fault-hold-ms", "150",
                  "--allow-self-uid", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);

        /* Concurrent client close cancels 2500ms open_retry_ms promptly (< 500ms) */
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        assert(write_exact(cfd, hs_req, 4U) == 0);
        msleep(60U);
        close(cfd);

        /* Concurrent vendor POWER_OFF cancels in-flight handshake promptly */
        assert(iface->init(&good_cb, NULL) == 0);
        setenv("DIJUN_BT_SOCKET", sock, 1);
        setenv("DIJUN_BT_CONNECT_RETRY_MS", "2500", 1);
        DelayedVendorOpArg doa = { iface, DIJUN_BT_OP_POWER_OFF, 80U };
        pthread_t cth;
        assert(pthread_create(&cth, NULL, delayed_vendor_op_thread, &doa) == 0);
        uint64_t ct0 = mono_ms();
        int zfd = 42;
        assert(iface->op(DIJUN_BT_OP_HCI_CHANNEL_OPEN, &zfd) == -1 && zfd == -1);
        uint64_t cdt = mono_ms() - ct0;
        pthread_join(cth, NULL);
        assert(cdt < 600ULL);
        iface->cleanup();
        unsetenv("DIJUN_BT_CONNECT_RETRY_MS");

        /* SIGINT clean exit while idle */
        assert(kill(pid, SIGINT) == 0);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

        /* EACCES fast-fail (non-root) + bounded --fault-hold-ms=150 timeout check */
        if (geteuid() != 0) {
            int pf = open(perm_dev, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0000);
            assert(pf >= 0);
            close(pf);
            (void)chmod(perm_dev, 0000);
            (void)unlink(sock); (void)unlink(blog);
            pid_t ep = fork();
            assert(ep >= 0);
            if (ep == 0) {
                prctl(PR_SET_PDEATHSIG, SIGTERM);
                int dn = open("/dev/null", O_WRONLY);
                if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
                execl(bridge_bin, bridge_bin, "--socket", sock, "--stpbt", perm_dev,
                      "--no-wait-dev", "--open-retry-ms", "2500", "--fault-hold-ms", "150",
                      "--allow-self-uid", NULL);
                _exit(127);
            }
            assert(wait_for_file(sock, 2000) == 0);
            int ef = connect_unix_retry(sock, 1000);
            assert(ef >= 0);
            uint64_t et0 = mono_ms();
            assert(write_exact(ef, hs_req, 4U) == 0);
            uint8_t hrsp[4];
            assert(read_exact(ef, hrsp, 4U, 1000) == 0);
            uint64_t edt = mono_ms() - et0;
            assert(hrsp[0] == 'D' && hrsp[1] == 'B' && hrsp[2] == 'E' && hrsp[3] == (uint8_t)EACCES);
            assert(edt < 500ULL); /* Fast-failed EACCES without sleeping 2500ms! */
            /* Bounded --fault-hold-ms=150 closes after ~150ms */
            uint8_t dmy = 0;
            uint64_t ht0 = mono_ms();
            assert(read_exact(ef, &dmy, 1U, 1000) == -EIO);
            uint64_t hdt = mono_ms() - ht0;
            assert(hdt >= 110ULL && hdt < 700ULL);
            close(ef);
            assert(kill(ep, SIGTERM) == 0);
            assert(waitpid(ep, &st, 0) == ep && WIFEXITED(st) && WEXITSTATUS(st) == 0);
            (void)chmod(perm_dev, 0600);
            (void)unlink(perm_dev);
        }
    }

    /* (d) Healthy PTY: split byte-by-byte DBH1, idempotent dup DBH1 (0 extra fds),
     *     sticky DBH1 + HCI_Reset, then runtime backend EOF -> HW Error + zero-EOF hold */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        snprintf(sock, sizeof(sock), "%s/s2_pty.s", tmp);
        snprintf(blog, sizeof(blog), "%s/s2_pty.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(mfd); /* Do not hold PTY master open across exec so parent close(mfd) sends HUP/EOF */
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        /* Split byte-by-byte DBH1 */
        for (size_t i = 0; i < 4U; ++i) {
            assert(write_exact(cfd, &hs_req[i], 1U) == 0);
            msleep(10U);
        }
        uint8_t ok[4];
        assert(read_exact(cfd, ok, 4U, 1000) == 0 && memcmp(ok, "DBOK", 4U) == 0);
        int fds_after_open = count_pid_fds(pid);
        /* Duplicate DBH1 must be idempotent with 0 extra open fds */
        assert(write_exact(cfd, hs_req, 4U) == 0);
        assert(read_exact(cfd, ok, 4U, 1000) == 0 && memcmp(ok, "DBOK", 4U) == 0);
        assert(count_pid_fds(pid) == fds_after_open);
        /* Sticky duplicate DBH1 + HCI_Reset */
        uint8_t sticky[8] = { 'D', 'B', 'H', '1', 0x01, 0x03, 0x0c, 0x00 };
        assert(write_exact(cfd, sticky, 8U) == 0);
        assert(read_exact(cfd, ok, 4U, 1000) == 0 && memcmp(ok, "DBOK", 4U) == 0);
        uint8_t rx_cmd[4];
        assert(read_exact(mfd, rx_cmd, 4U, 1000) == 0 && memcmp(rx_cmd, rst, 4U) == 0);
        const uint8_t cc_ok[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        assert(write_exact(mfd, cc_ok, 7U) == 0);
        uint8_t cc_rx[7];
        assert(read_exact(cfd, cc_rx, 7U, 1000) == 0 && memcmp(cc_rx, cc_ok, 7U) == 0);

        /* Trigger runtime backend EOF/HUP by closing PTY master */
        close(mfd);
        uint8_t hwe[4];
        assert(read_exact(cfd, hwe, 4U, 1000) == 0);
        assert(hwe[0] == 0x04 && hwe[1] == 0x10 && hwe[2] == 0x01 && hwe[3] == DIJUN_BT_HW_ERR_BACKEND_IO);
        /* dev_fd must have been closed immediately (fd count decreased by 1) */
        msleep(30U);
        assert(count_pid_fds(pid) == fds_after_open - 1);
        /* Zero EOF storm on client_fd */
        struct pollfd cpfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        assert(poll(&cpfd, 1, 150) == 0);
        /* Follow-up HCI command gets CC(0x03) */
        assert(write_exact(cfd, ver, 4U) == 0);
        assert(read_exact(cfd, cc_rx, 7U, 1000) == 0 && cc_rx[6] == HCI_ERR_HARDWARE_FAILURE);
        /* Real peer close tears down bridge cleanly */
        close(cfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "handshake-dup status=ok") != NULL);
        assert(strstr(ltxt, "session-fault-hold-exit reason=peer_eof") != NULL);
        free(ltxt);
    }

    printf("[PASS] test_e2e_sec2_eof_storm_prevention_and_edges\n");
}

/* ============================================================================
 * 12. W6 P1-06/P1-07: dijun_bt_bridge LHDC V5 H4 Proxy Toggle & 100% Transparent
 *     SBC/AAC/LDAC/L2HC Full Wire Replay over Real PTY <-> UDS
 * ============================================================================ */
static size_t bt_mk_acl_l2cap(uint16_t h, uint16_t cid, const uint8_t *pay, size_t plen, uint8_t *out)
{
    out[0] = HCI_PKT_ACL;
    out[1] = (uint8_t)(h & 0xFFu);
    out[2] = (uint8_t)((h >> 8) & 0xFFu);
    uint16_t alen = (uint16_t)(4u + plen);
    out[3] = (uint8_t)(alen & 0xFFu);
    out[4] = (uint8_t)((alen >> 8) & 0xFFu);
    out[5] = (uint8_t)(plen & 0xFFu);
    out[6] = (uint8_t)((plen >> 8) & 0xFFu);
    out[7] = (uint8_t)(cid & 0xFFu);
    out[8] = (uint8_t)((cid >> 8) & 0xFFu);
    if (plen > 0u && pay) memcpy(out + 9, pay, plen);
    return 9u + plen;
}

static void test_e2e_lhdcv5_h4_proxy_toggle_and_transparent_replay(const char *bridge_bin, const char *tmp)
{
    const uint16_t H = 0x0044u;
    const uint8_t hs_req[4] = { 'D', 'B', 'H', '1' };
    uint8_t ok[4];

    /* Helper payloads: L2CAP signaling channel 0x0040 <-> 0x0050 */
    const uint8_t creq[8]  = { 0x02, 1, 4, 0, 0x19, 0x00, 0x40, 0x00 };
    const uint8_t crsp[12] = { 0x03, 1, 8, 0, 0x50, 0x00, 0x40, 0x00, 0, 0, 0, 0 };
    /* SBC / AAC / LDAC / L2HC SET_CONFIGURATION frames (MUST pass 100% unmodified!) */
    const uint8_t set_sbc[16]  = { 0x30, 0x03, 0x04, 0x04, 0x01, 0, 0x07, 6, 0x00, 0x00, 0x21, 0x15, 2, 53, 0, 0 };
    const uint8_t set_aac[16]  = { 0x40, 0x03, 0x08, 0x04, 0x01, 0, 0x07, 8, 0x00, 0x02, 0x80, 0x01, 0x04, 0x84, 0xE2, 0x00 };
    const uint8_t set_ldac[18] = { 0x50, 0x03, 0x0C, 0x04, 0x01, 0, 0x07, 10, 0x00, 0xFF,
                                   0x2D, 0x01, 0x00, 0x00, 0xAA, 0x00, 0x04, 0x01 };
    const uint8_t set_l2hc[18] = { 0x60, 0x03, 0x10, 0x04, 0x01, 0, 0x07, 10, 0x00, 0xFF,
                                   0x7D, 0x02, 0x00, 0x00, 0x37, 0x4C, 0x01, 0x02 };

    /* Part A: --lhdcv5-proxy ON -> SBC/AAC/LDAC/L2HC 100% byte-identical transparent passthrough,
     *         AND HiResBt LHDC V5 SEP 5 transparently rewritten on wire! */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        snprintf(sock, sizeof(sock), "%s/lhdc_on.s", tmp);
        snprintf(blog, sizeof(blog), "%s/lhdc_on.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(mfd);
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--lhdcv5-proxy", "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        assert(write_exact(cfd, hs_req, 4U) == 0);
        assert(read_exact(cfd, ok, 4U, 1000) == 0 && memcmp(ok, "DBOK", 4U) == 0);

        uint8_t tx[128], rx[128];
        size_t n = bt_mk_acl_l2cap(H, 0x0001u, creq, sizeof(creq), tx);
        assert(write_exact(cfd, tx, n) == 0 && read_exact(mfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);
        n = bt_mk_acl_l2cap(H, 0x0001u, crsp, sizeof(crsp), tx);
        assert(write_exact(mfd, tx, n) == 0 && read_exact(cfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);

        /* Non-LHDC headsets: SBC, AAC, LDAC, L2HC MUST arrive 100% byte-identical! */
        const uint8_t *non_lhdc[4] = { set_sbc, set_aac, set_ldac, set_l2hc };
        const size_t non_lhdc_len[4] = { 14u, 16u, 18u, 18u };
        for (int i = 0; i < 4; i++) {
            n = bt_mk_acl_l2cap(H, 0x0050u, non_lhdc[i], non_lhdc_len[i], tx);
            assert(write_exact(cfd, tx, n) == 0);
            assert(read_exact(mfd, rx, n, 1000) == 0);
            assert(memcmp(tx, rx, n) == 0);
        }

        /* Disconnect non-LHDC headset (HCI Disconnection Complete 0x05) so proxy resets cleanly */
        const uint8_t disc_evt[7] = { 0x04, 0x05, 0x04, 0x00, (uint8_t)(H & 0xFFu), (uint8_t)(H >> 8), 0x13 };
        assert(write_exact(mfd, disc_evt, sizeof(disc_evt)) == 0 &&
               read_exact(cfd, rx, sizeof(disc_evt), 1000) == 0 &&
               memcmp(disc_evt, rx, sizeof(disc_evt)) == 0);

        /* Reconnect new LHDC V5 headset L2CAP signaling channel & advertise HiResBt LHDC V5 on SEP 5 */
        n = bt_mk_acl_l2cap(H, 0x0001u, creq, sizeof(creq), tx);
        assert(write_exact(cfd, tx, n) == 0 && read_exact(mfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);
        n = bt_mk_acl_l2cap(H, 0x0001u, crsp, sizeof(crsp), tx);
        assert(write_exact(mfd, tx, n) == 0 && read_exact(cfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);

        const uint8_t gcap_cmd[3] = { 0x20, 0x0C, (uint8_t)(5u << 2) };
        n = bt_mk_acl_l2cap(H, 0x0050u, gcap_cmd, sizeof(gcap_cmd), tx);
        assert(write_exact(cfd, tx, n) == 0 && read_exact(mfd, rx, n, 1000) == 0);

        const uint8_t gcap_rsp[19] = {
            0x22, 0x0C, 0x01, 0, 0x07, 13, 0x00, 0xFF,
            0x3A, 0x05, 0x00, 0x00, 0x35, 0x4C, 0x35, 0x37, 0x31, 0x40, 0x00
        };
        n = bt_mk_acl_l2cap(H, 0x0040u, gcap_rsp, sizeof(gcap_rsp), tx);
        assert(write_exact(mfd, tx, n) == 0 && read_exact(cfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);

        /* Host sends SBC SET_CONFIGURATION (14B payload) -> bridge rewrites to LHDC V5 SEP 5! */
        n = bt_mk_acl_l2cap(H, 0x0050u, set_sbc, 14u, tx);
        assert(write_exact(cfd, tx, n) == 0);
        uint8_t hdr5[5];
        assert(read_exact(mfd, hdr5, 5u, 1000) == 0 && hdr5[0] == HCI_PKT_ACL);
        uint16_t rew_alen = (uint16_t)hdr5[3] | ((uint16_t)hdr5[4] << 8);
        assert(rew_alen > 18u && rew_alen < 80u);
        assert(read_exact(mfd, rx, rew_alen, 1000) == 0);
        /* Rewritten AVDTP ACP SEID == 5 and HiResBt VID 0x053A / CID 0x4C35 present */
        assert(((rx[4 + 2] >> 2) & 0x3Fu) == 5u);
        assert(rx[rew_alen - 11] == 0x3Au && rx[rew_alen - 10] == 0x05u &&
               rx[rew_alen - 7] == 0x35u && rx[rew_alen - 6] == 0x4Cu);

        close(cfd);
        close(mfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "lhdcv5_proxy=1") != NULL);
        free(ltxt);
    }

    /* Part B: Default (no --lhdcv5-proxy) -> lhdcv5_proxy=0 & zero rewrite even when LHDC V5 SEP advertised */
    {
        char sname[128], sock[256], blog[256];
        int mfd = open_raw_pty(sname, sizeof(sname));
        snprintf(sock, sizeof(sock), "%s/lhdc_off.s", tmp);
        snprintf(blog, sizeof(blog), "%s/lhdc_off.log", tmp);
        (void)unlink(sock); (void)unlink(blog);
        setenv("DIJUN_BT_BRIDGE_LOG", blog, 1);
        unsetenv("DIJUN_BT_LHDCV5_PROXY");

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(mfd);
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            execl(bridge_bin, bridge_bin, "--socket", sock, "--tty", sname,
                  "--allow-self-uid", "--max-h4-sessions", "1", NULL);
            _exit(127);
        }
        assert(wait_for_file(sock, 2000) == 0);
        int cfd = connect_unix_retry(sock, 1000);
        assert(cfd >= 0);
        assert(write_exact(cfd, hs_req, 4U) == 0 && read_exact(cfd, ok, 4U, 1000) == 0);
        uint8_t tx[128], rx[128];
        size_t n = bt_mk_acl_l2cap(H, 0x0050u, set_sbc, 14u, tx);
        assert(write_exact(cfd, tx, n) == 0 && read_exact(mfd, rx, n, 1000) == 0 && memcmp(tx, rx, n) == 0);
        close(cfd);
        close(mfd);
        int st = 0;
        assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        char *ltxt = slurp_file(blog);
        assert(strstr(ltxt, "lhdcv5_proxy=0") != NULL);
        free(ltxt);
    }

    printf("[PASS] test_e2e_lhdcv5_h4_proxy_toggle_and_transparent_replay\n");
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <libbt_vendor.host.so> <dijun_bt_bridge.host> <work_dir>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *vendor_so = argv[1];
    const char *bridge_bin = argv[2];
    const char *tmp = argv[3];

    assert(strlen(tmp) < 90U); /* Ensure Unix sun_path fits cleanly inside 108B */
    int base_fds = count_open_fds();

    test_unit_parsers_and_clamping();
    test_unit_vsc_classifier_63_sites();
    test_unit_h4_ring_boundaries_and_wrap();
    test_unit_session_late_reply_and_credits(tmp);
    test_unit_neg_cache_8thread_tsan(tmp);
    test_e2e_cli_validation(bridge_bin, tmp);

    char vlog[256];
    snprintf(vlog, sizeof(vlog), "%s/vendor.log", tmp);
    (void)unlink(vlog);
    setenv("DIJUN_BT_VENDOR_LOG", vlog, 1);

    void *dl = dlopen(vendor_so, RTLD_NOW);
    assert(dl != NULL);
    const DijunBtVendorInterfaceT *iface =
        (const DijunBtVendorInterfaceT *)dlsym(dl, "BLUETOOTH_VENDOR_LIB_INTERFACE");
    assert(iface != NULL && iface->size == 32U);

    test_e2e_vendor_dso_8thread_and_lpm_5000(iface, bridge_bin, tmp, vlog);
    test_e2e_pty_20_toggles_and_800ms_watchdog(iface, bridge_bin, tmp);
    test_e2e_fc72_ab_modes_and_timeout(bridge_bin, tmp);
    test_e2e_sec2_eof_storm_prevention_and_edges(iface, bridge_bin, tmp);
    test_e2e_lhdcv5_h4_proxy_toggle_and_transparent_replay(bridge_bin, tmp);

    iface->cleanup();
    dlclose(dl);

    int end_fds = count_open_fds();
    int fd_delta = end_fds - base_fds;
    assert(fd_delta == 0);
    printf("MOD06_WSB_BT_SUITE=PASS fd_delta=%d\n", fd_delta);
    return 0;
}
