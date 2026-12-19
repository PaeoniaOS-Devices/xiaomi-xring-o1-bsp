/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_h1_gnss_s1_proto_and_dnsproxy.c
 *
 * Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan) host verification suite for
 * Batch P1 / R3.1-H1 (S1 hardware GNSS 7 fixes + P0-A anti-poisoning + bionic_dnsproxyd):
 *   T1: Byte-exact OS4 gps.default.so wire encoders (301/302[5x32b]/303/501/502/108/105/106)
 *       and mnl2hal ID constants (1=MNLD_REBOOT, 301=REQUEST_UTC_TIME).
 *   T2: Live dijun_gnss_sidecar_runner E2E:
 *       - Online SET_POSITION_MODE=1 (MS_BASED), 501/502 network state, 301/302/303
 *       - mnl2hal 301 -> immediate INJECT_TIME(105) with CLOCK_BOOTTIME, 0 sync_state_to_mnl()
 *       - mnl2hal 1 -> real reboot replay (sync_state_to_mnl())
 *       - SET_PRIVACY_MODE(1) -> mode=0 (STANDALONE) + 501(0)/502(0)
 *       - poll(-1) zero idle busy-wait + fast SIGTERM clean exit
 *   T3: P0-A anti-AGPS-poisoning + honest IP accuracy (5000..25000m) + 0 fake 6-SV $GNGGA/$GNRMC
 *       + 3..5s HW-first window + 0644 gnss_bridge.status S0+S1 summary (zero PII).
 *   T4: P0-E bionic_dnsproxyd:
 *       - Bionic <-> host AI_* & EAI_* ABI translation
 *       - Byte-exact OS4 Bionic libc.so android_getaddrinfo_proxy & android_read_hostent decode
 *       - offline_privacy_mode=1 -> 0 resolver calls (0 B outbound) + 401 reply
 *       - Malformed / oversized / 24-thread concurrent stress + embedded bridge integration
 *   T5: P0-F CLOCK_BOOTTIME & SV CN0 max/avg stats + global fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dijun_bionic_dnsproxyd.h"
#include "dijun_gnss_proto.h"
#include "dijun_mtk_mnl_proto.h"
#include "dijun_nlp_resolver.h"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            atomic_fetch_add(&g_pass, 1);                                          \
        } else {                                                                   \
            atomic_fetch_add(&g_fail, 1);                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));      \
        }                                                                          \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static uint64_t boottime_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int mkdir_p(const char *path)
{
    char tmp[384];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_text_file(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t wn = write(fd, txt, len);
    close(fd);
    return (wn == (ssize_t)len) ? 0 : -1;
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static int count_proc_threads(void)
{
    DIR *dp = opendir("/proc/self/task");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(dp);
    return cnt;
}

static int send_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0u;
    uint64_t deadline = boottime_ms_now() + (uint64_t)timeout_ms;
    while (off < len) {
        uint64_t now = boottime_ms_now();
        if (now >= deadline) return -ETIMEDOUT;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) return -ETIMEDOUT;
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -EPIPE;
        off += (size_t)n;
    }
    return 0;
}

static int send_gnss_frame(int fd, uint16_t type, const void *pay, uint32_t plen)
{
    DijunGnssFrameHdr h;
    h.magic       = DIJUN_GNSS_WIRE_MAGIC;
    h.version     = DIJUN_GNSS_WIRE_VERSION;
    h.msg_type    = type;
    h.payload_len = plen;
    h.reserved    = 0u;
    if (send_all_fd(fd, &h, sizeof(h)) != 0) return -1;
    if (plen > 0u && pay) return send_all_fd(fd, pay, plen);
    return 0;
}

static int set_sun_path(struct sockaddr_un *sa, const char *path)
{
    if (!sa || !path) return -1;
    size_t n = strnlen(path, sizeof(sa->sun_path));
    if (n == 0u || n >= sizeof(sa->sun_path)) return -1;
    memset(sa, 0, sizeof(*sa));
    sa->sun_family = AF_UNIX;
    memcpy(sa->sun_path, path, n + 1u);
    return 0;
}

static int connect_unix_retry(const char *path, int tries)
{
    for (int i = 0; i < tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un sa;
        if (set_sun_path(&sa, path) != 0) {
            close(fd);
            return -1;
        }
        if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) == 0) return fd;
        close(fd);
        usleep(20000);
    }
    return -1;
}

static uint32_t read_be32_buf(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

/* ==================== T1: OS4 gps.default.so Byte-Exact Protocol Verification ==================== */
static void test_t1_os4_wire_protocol(void)
{
    CHECK(MTK_MNL2HAL_MNLD_REBOOT == 1, "T1: MTK_MNL2HAL_MNLD_REBOOT == 1");
    CHECK(MTK_MNL2HAL_REQUEST_UTC_TIME == 301, "T1: MTK_MNL2HAL_REQUEST_UTC_TIME == 301");
    CHECK(MTK_HAL2MNL_AGPS_SET_SERVER == 301, "T1: MTK_HAL2MNL_AGPS_SET_SERVER == 301");
    CHECK(MTK_HAL2MNL_SET_REF_LOCATION == 302, "T1: MTK_HAL2MNL_SET_REF_LOCATION == 302");
    CHECK(MTK_HAL2MNL_SET_ID == 303, "T1: MTK_HAL2MNL_SET_ID == 303");
    CHECK(MTK_HAL2MNL_UPDATE_NETWORK_STATE == 501, "T1: MTK_HAL2MNL_UPDATE_NETWORK_STATE == 501");
    CHECK(MTK_HAL2MNL_UPDATE_NETWORK_AVAIL == 502, "T1: MTK_HAL2MNL_UPDATE_NETWORK_AVAIL == 502");

    uint8_t buf[256];
    size_t len = 0u;

    /* 1. hal2mnl 301 SET_SERVER (gps.default.so @ 0xd25c):
     *    put_int(1), put_int(301), put_int(type=1), put_string("supl.bd-caict.com"), put_int(7275) */
    CHECK(mtk_encode_set_server(buf, sizeof(buf), &len, 1, "supl.bd-caict.com", 7275) == 0,
          "T1: encode set_server");
    CHECK(len == 4u + 4u + 4u + 1u + 4u + 18u + 4u, "T1: set_server exact 39 bytes");
    size_t off = 0u;
    int32_t v = 0, cmd = 0, stype = 0, port = 0;
    char host[64] = {0};
    size_t hlen = 0u;
    CHECK(mtk_get_int(buf, len, &off, &v) == 0 && v == 1, "T1: 301 ver=1");
    CHECK(mtk_get_int(buf, len, &off, &cmd) == 0 && cmd == 301, "T1: 301 cmd=301");
    CHECK(mtk_get_int(buf, len, &off, &stype) == 0 && stype == 1, "T1: 301 type=1");
    CHECK(mtk_get_string(buf, len, &off, host, sizeof(host), &hlen) == 0 &&
          strcmp(host, "supl.bd-caict.com") == 0, "T1: 301 host=supl.bd-caict.com");
    CHECK(mtk_get_int(buf, len, &off, &port) == 0 && port == 7275 && off == len, "T1: 301 port=7275");

    /* 2. hal2mnl 302 SET_REF_LOCATION (gps.default.so @ 0xd358):
     *    STRICTLY 5 x 32-bit int -> total 28 bytes (fixes old 64-bit cid 32-byte bug!) */
    CHECK(mtk_encode_set_ref_location(buf, sizeof(buf), &len, 2, 460, 0, 12345, 6789012) == 0,
          "T1: encode set_ref_location");
    CHECK(len == 28u, "T1: set_ref_location exact 28 bytes (5x32-bit int)");
    const uint8_t expected_302[28] = {
        0x01, 0x00, 0x00, 0x00, /* ver = 1 */
        0x2e, 0x01, 0x00, 0x00, /* cmd = 302 (0x12e) */
        0x02, 0x00, 0x00, 0x00, /* type = 2 */
        0xcc, 0x01, 0x00, 0x00, /* mcc = 460 */
        0x00, 0x00, 0x00, 0x00, /* mnc = 0 */
        0x39, 0x30, 0x00, 0x00, /* lac = 12345 */
        0x94, 0x97, 0x67, 0x00, /* cid = 6789012 (32-bit LE!) */
    };
    CHECK(memcmp(buf, expected_302, sizeof(expected_302)) == 0,
          "T1: set_ref_location byte-exact vs gps.default.so @ 0xd358");

    /* 3. hal2mnl 303 SET_ID (gps.default.so @ 0xd480) */
    CHECK(mtk_encode_set_id(buf, sizeof(buf), &len, 1, "460001234567890") == 0, "T1: encode set_id");
    CHECK(len == 4u + 4u + 4u + 1u + 4u + 16u, "T1: set_id exact 33 bytes");
    off = 0u;
    int32_t id_type = 0;
    char id_str[64] = {0};
    CHECK(mtk_get_int(buf, len, &off, &v) == 0 && v == 1 &&
          mtk_get_int(buf, len, &off, &cmd) == 0 && cmd == 303 &&
          mtk_get_int(buf, len, &off, &id_type) == 0 && id_type == 1 &&
          mtk_get_string(buf, len, &off, id_str, sizeof(id_str), NULL) == 0 &&
          strcmp(id_str, "460001234567890") == 0 && off == len,
          "T1: set_id byte-exact vs gps.default.so @ 0xd480");

    /* 4. hal2mnl 501 UPDATE_NETWORK_STATE (gps.default.so @ 0xd718 & gnss_daemon @ 0x18a3c):
     *    ver(1), cmd(501), long(netHandle), byte(isConnected), short(caps), string(apn) */
    CHECK(mtk_encode_update_network_state(buf, sizeof(buf), &len,
                                          0x0102030405060708ULL, 1u, 0x0003u, "cmnet") == 0,
          "T1: encode update_network_state 501");
    CHECK(len == 4u + 4u + 8u + 1u + 2u + 1u + 4u + 6u, "T1: 501 exact 30 bytes");
    off = 0u;
    int64_t nh = 0;
    uint8_t conn = 0u;
    uint16_t caps = 0u;
    char apn[32] = {0};
    CHECK(mtk_get_int(buf, len, &off, &v) == 0 && v == 1 &&
          mtk_get_int(buf, len, &off, &cmd) == 0 && cmd == 501 &&
          mtk_get_long(buf, len, &off, &nh) == 0 && (uint64_t)nh == 0x0102030405060708ULL &&
          mtk_get_byte(buf, len, &off, &conn) == 0 && conn == 1u &&
          mtk_get_short(buf, len, &off, &caps) == 0 && caps == 0x0003u &&
          mtk_get_string(buf, len, &off, apn, sizeof(apn), NULL) == 0 &&
          strcmp(apn, "cmnet") == 0 && off == len,
          "T1: 501 byte-exact vs gps.default.so @ 0xd718 & gnss_daemon @ 0x18a88");

    /* 5. hal2mnl 502 UPDATE_NETWORK_AVAIL (gps.default.so @ 0xd834) */
    CHECK(mtk_encode_update_network_avail(buf, sizeof(buf), &len, 1, "cmnet") == 0,
          "T1: encode update_network_avail 502");
    CHECK(len == 4u + 4u + 4u + 1u + 4u + 6u, "T1: 502 exact 23 bytes");
    off = 0u;
    int32_t avail = 0;
    CHECK(mtk_get_int(buf, len, &off, &v) == 0 && v == 1 &&
          mtk_get_int(buf, len, &off, &cmd) == 0 && cmd == 502 &&
          mtk_get_int(buf, len, &off, &avail) == 0 && avail == 1 &&
          mtk_get_string(buf, len, &off, apn, sizeof(apn), NULL) == 0 &&
          strcmp(apn, "cmnet") == 0 && off == len,
          "T1: 502 byte-exact vs gps.default.so @ 0xd834");

    /* 6. hal2mnl 108 SET_POSITION_MODE (gps.default.so @ 0xc8c8): 29 bytes */
    CHECK(mtk_encode_set_pos_mode(buf, sizeof(buf), &len,
                                  MTK_GPS_POSITION_MODE_MS_BASED, 0, 1000, 0, 0, 0u) == 0,
          "T1: encode set_pos_mode MS_BASED");
    CHECK(len == 29u, "T1: set_pos_mode exact 29 bytes");
    off = 0u;
    int32_t mode = -1, rec = -1, min_iv = 0, pacc = -1, ptime = -1;
    uint8_t lp = 9u;
    CHECK(mtk_get_int(buf, len, &off, &v) == 0 && v == 1 &&
          mtk_get_int(buf, len, &off, &cmd) == 0 && cmd == 108 &&
          mtk_get_int(buf, len, &off, &mode) == 0 && mode == 1 &&
          mtk_get_int(buf, len, &off, &rec) == 0 && rec == 0 &&
          mtk_get_int(buf, len, &off, &min_iv) == 0 && min_iv == 1000 &&
          mtk_get_int(buf, len, &off, &pacc) == 0 && pacc == 0 &&
          mtk_get_int(buf, len, &off, &ptime) == 0 && ptime == 0 &&
          mtk_get_byte(buf, len, &off, &lp) == 0 && lp == 0u && off == len,
          "T1: 108 MS_BASED byte-exact vs gps.default.so @ 0xc8c8");

    CHECK(mtk_encode_set_pos_mode(buf, sizeof(buf), &len,
                                  MTK_GPS_POSITION_MODE_STANDALONE, 0, 1000, 0, 0, 0u) == 0,
          "T1: encode set_pos_mode STANDALONE");
    off = 8u;
    CHECK(mtk_get_int(buf, len, &off, &mode) == 0 && mode == 0,
          "T1: 108 STANDALONE mode==0");

    /* 7. hal2mnl 105 INJECT_TIME & 106 INJECT_LOCATION: 28 bytes each */
    CHECK(mtk_encode_inject_time(buf, sizeof(buf), &len, 1765000000000LL, 123456LL, 500) == 0 &&
          len == 28u, "T1: 105 INJECT_TIME exact 28 bytes");
    CHECK(mtk_encode_inject_location(buf, sizeof(buf), &len, 31.2304, 121.4737, 25.0f) == 0 &&
          len == 28u, "T1: 106 INJECT_LOCATION exact 28 bytes");

    printf("[PASS] T1: OS4 gps.default.so byte-exact wire protocol verified\n");
}

/* ==================== T2: Live dijun_gnss_sidecar_runner E2E ==================== */
static int bind_abstract_dgram_test(const char *name)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, strlen(name));
    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_abstract_dgram_test(const char *name, const uint8_t *buf, size_t len)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, strlen(name));
    ssize_t n = sendto(fd, buf, len, MSG_NOSIGNAL,
                       (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static long read_proc_voluntary_ctxt(pid_t pid)
{
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/status", (int)pid);
    char buf[4096];
    if (read_text_file(p, buf, sizeof(buf)) <= 0) return -1;
    const char *hit = strstr(buf, "voluntary_ctxt_switches:");
    if (!hit) return -1;
    return strtol(hit + 24, NULL, 10);
}

static int recv_hal2mnl_cmd(int fd, int32_t *out_cmd, uint8_t *out_buf, size_t cap,
                            size_t *out_len, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return -1;
    ssize_t n = recv(fd, out_buf, cap, 0);
    if (n < 8) return -1;
    size_t off = 0u;
    int32_t ver = 0, cmd = 0;
    if (mtk_get_int(out_buf, (size_t)n, &off, &ver) != 0 || ver != 1 ||
        mtk_get_int(out_buf, (size_t)n, &off, &cmd) != 0) {
        return -1;
    }
    *out_cmd = cmd;
    *out_len = (size_t)n;
    return 0;
}

static void test_t2_sidecar_runner_e2e(const char *wd, const char *runner_bin)
{
    if (!runner_bin || !runner_bin[0]) return;
    char dir[80], sock[108], ddir[108], h2m[64], m2h[64];
    snprintf(dir, sizeof(dir), "%s/t2_sc", wd);
    mkdir_p(dir);
    snprintf(sock, sizeof(sock), "%s/gnss.v1", dir);
    snprintf(ddir, sizeof(ddir), "%s/data", dir);
    mkdir_p(ddir);
    snprintf(h2m, sizeof(h2m), "dijun_t2_h2m_%d", (int)getpid());
    snprintf(m2h, sizeof(m2h), "dijun_t2_m2h_%d", (int)getpid());
    (void)unlink(sock);

    int h2m_fd = bind_abstract_dgram_test(h2m);
    CHECK(h2m_fd >= 0, "T2: bind mock abstract hal2mnl");

    pid_t pid = fork();
    CHECK(pid >= 0, "T2: fork dijun_gnss_sidecar_runner");
    if (pid == 0) {
        execl(runner_bin, runner_bin,
              "--socket", sock,
              "--data-dir", ddir,
              "--hal2mnl", h2m,
              "--mnl2hal", m2h,
              "--no-spawn",
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(sock, 80);
    CHECK(cfd >= 0, "T2: connect to sidecar_runner");

    /* Wait 550ms completely idle to verify poll(-1) does NOT busy-wake at 5Hz! */
    usleep(80000);
    long vc0 = read_proc_voluntary_ctxt(pid);
    usleep(550000);
    long vc1 = read_proc_voluntary_ctxt(pid);
    CHECK(vc0 >= 0 && vc1 >= vc0 && (vc1 - vc0) <= 1,
          "T2: poll(-1) zero idle busy-wait (delta voluntary_ctxt_switches <= 1 in 550ms)");

    /* Online ENABLE -> expect 101 (INIT), 501 (conn=1), 502 (avail=1) */
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T2: send ENABLE");
    int got_101 = 0, got_501_on = 0, got_502_on = 0;
    uint8_t pkt[256];
    size_t plen = 0u;
    int32_t cmd = 0;
    for (int i = 0; i < 6; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, pkt, sizeof(pkt), &plen, 300) != 0) break;
        if (cmd == 101) got_101++;
        if (cmd == 501) {
            size_t o = 8u;
            int64_t nh = 0; uint8_t conn = 0u; uint16_t caps = 0u;
            if (mtk_get_long(pkt, plen, &o, &nh) == 0 &&
                mtk_get_byte(pkt, plen, &o, &conn) == 0 &&
                mtk_get_short(pkt, plen, &o, &caps) == 0 &&
                conn == 1u && caps == 3u) {
                got_501_on++;
            }
        }
        if (cmd == 502) {
            size_t o = 8u;
            int32_t av = 0;
            if (mtk_get_int(pkt, plen, &o, &av) == 0 && av == 1) got_502_on++;
        }
    }
    CHECK(got_101 == 1 && got_501_on == 1 && got_502_on == 1,
          "T2: ENABLE emitted hal2mnl 101 + 501(conn=1) + 502(avail=1)");

    /* Send SET_AGNSS_SERVER(301), SET_REF_LOCATION(302, 28 B), SET_SET_ID(303), START(108=1, 102) */
    DijunGnssWireAgnssServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.agnss_type = 1u;
    srv.port = 7275;
    snprintf(srv.host, sizeof(srv.host), "supl.bd-caict.com");
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &srv, sizeof(srv)) == 0,
          "T2: send SET_AGNSS_SERVER");
    DijunGnssWireRefLoc ref = { .cell_type = 2u, .mcc = 460u, .mnc = 0u, .lac = 100u, .cid = 987654ULL };
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_REF_LOCATION, &ref, sizeof(ref)) == 0,
          "T2: send SET_REF_LOCATION");
    DijunGnssWireSetId sid;
    memset(&sid, 0, sizeof(sid));
    sid.setid_type = 1u;
    snprintf(sid.setid, sizeof(sid.setid), "460000000000001");
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_SET_ID, &sid, sizeof(sid)) == 0,
          "T2: send SET_SET_ID");
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T2: send START");

    int got_301 = 0, got_302_28b = 0, got_303 = 0, got_108_msbased = 0, got_102 = 0;
    for (int i = 0; i < 8; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, pkt, sizeof(pkt), &plen, 300) != 0) break;
        if (cmd == 301) got_301++;
        if (cmd == 302 && plen == 28u) {
            size_t o = 24u;
            int32_t cid32 = 0;
            if (mtk_get_int(pkt, plen, &o, &cid32) == 0 && cid32 == 987654) got_302_28b++;
        }
        if (cmd == 303) got_303++;
        if (cmd == 108 && plen == 29u) {
            size_t o = 8u;
            int32_t pm = -1;
            if (mtk_get_int(pkt, plen, &o, &pm) == 0 && pm == MTK_GPS_POSITION_MODE_MS_BASED) {
                got_108_msbased++;
            }
        }
        if (cmd == 102) got_102++;
    }
    CHECK(got_301 == 1 && got_302_28b == 1 && got_303 == 1 && got_108_msbased == 1 && got_102 == 1,
          "T2: sidecar emitted 301 + 302(28B 32b cid) + 303 + 108(mode=1 MS_BASED) + 102");

    /* P0-B CRITICAL: Inject mnl2hal 301 (REQUEST_UTC_TIME) -> MUST trigger 105 (INJECT_TIME)
     * with CLOCK_BOOTTIME reference and 0 sync_state_to_mnl() (no 101/102/108)! */
    uint8_t m2h_pkt[16];
    size_t moff = 0u;
    mtk_put_int(m2h_pkt, sizeof(m2h_pkt), &moff, 1);
    mtk_put_int(m2h_pkt, sizeof(m2h_pkt), &moff, MTK_MNL2HAL_REQUEST_UTC_TIME);
    uint64_t bt_before = boottime_ms_now();
    CHECK(send_abstract_dgram_test(m2h, m2h_pkt, moff) == 0, "T2: inject mnl2hal 301 (REQUEST_UTC_TIME)");

    int got_105_utc = 0, unexpected_sync = 0;
    for (int i = 0; i < 4; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, pkt, sizeof(pkt), &plen, 250) != 0) break;
        if (cmd == 105 && plen == 28u) {
            size_t o = 8u;
            int64_t t_ms = 0, tref_ms = 0;
            int32_t unc = 0;
            if (mtk_get_long(pkt, plen, &o, &t_ms) == 0 &&
                mtk_get_long(pkt, plen, &o, &tref_ms) == 0 &&
                mtk_get_int(pkt, plen, &o, &unc) == 0) {
                uint64_t bt_after = boottime_ms_now();
                if (t_ms > 1700000000000LL &&
                    tref_ms >= (int64_t)bt_before - 100LL &&
                    tref_ms <= (int64_t)bt_after + 100LL &&
                    unc == 500) {
                    got_105_utc++;
                }
            }
        } else if (cmd == 101 || cmd == 102 || cmd == 108) {
            unexpected_sync++;
        }
    }
    CHECK(got_105_utc == 1 && unexpected_sync == 0,
          "T2: mnl2hal 301 triggered hal2mnl 105(INJECT_TIME CLOCK_BOOTTIME) and 0 sync_state_to_mnl()");

    /* Inject real mnl2hal 1 (MNLD_REBOOT) -> MUST trigger sync_state_to_mnl()! */
    moff = 0u;
    mtk_put_int(m2h_pkt, sizeof(m2h_pkt), &moff, 1);
    mtk_put_int(m2h_pkt, sizeof(m2h_pkt), &moff, MTK_MNL2HAL_MNLD_REBOOT);
    CHECK(send_abstract_dgram_test(m2h, m2h_pkt, moff) == 0, "T2: inject mnl2hal 1 (MNLD_REBOOT)");
    int r_101 = 0, r_501 = 0, r_502 = 0, r_108 = 0, r_102 = 0;
    for (int i = 0; i < 8; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, pkt, sizeof(pkt), &plen, 250) != 0) break;
        if (cmd == 101) r_101++;
        if (cmd == 501) r_501++;
        if (cmd == 502) r_502++;
        if (cmd == 108) r_108++;
        if (cmd == 102) r_102++;
    }
    CHECK(r_101 == 1 && r_501 == 1 && r_502 == 1 && r_108 == 1 && r_102 == 1,
          "T2: mnl2hal 1 (MNLD_REBOOT) triggered full sync_state_to_mnl() replay");

    /* P0-D: Flip offline_privacy_mode=1 -> expect 501(conn=0), 502(avail=0), 108(mode=0 STANDALONE) */
    DijunGnssWirePrivacyMode pm = { .offline_privacy_mode = 1u, .reserved = {0, 0, 0} };
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm, sizeof(pm)) == 0,
          "T2: send SET_PRIVACY_MODE(1)");
    int off_501 = 0, off_502 = 0, off_108_standalone = 0;
    for (int i = 0; i < 6; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, pkt, sizeof(pkt), &plen, 250) != 0) break;
        if (cmd == 501) {
            size_t o = 16u; uint8_t c = 9u;
            if (mtk_get_byte(pkt, plen, &o, &c) == 0 && c == 0u) off_501++;
        }
        if (cmd == 502) {
            size_t o = 8u; int32_t av = 9;
            if (mtk_get_int(pkt, plen, &o, &av) == 0 && av == 0) off_502++;
        }
        if (cmd == 108) {
            size_t o = 8u; int32_t m = 9;
            if (mtk_get_int(pkt, plen, &o, &m) == 0 && m == MTK_GPS_POSITION_MODE_STANDALONE) {
                off_108_standalone++;
            }
        }
    }
    CHECK(off_501 == 1 && off_502 == 1 && off_108_standalone == 1,
          "T2: offline_privacy_mode=1 switched to mode=0 (STANDALONE) + 501(0)/502(0)");

    /* Drain client frames and check EVT_SIDECAR_DIAG counters */
    DijunGnssWireSidecarDiag last_diag;
    memset(&last_diag, 0, sizeof(last_diag));
    int saw_diag = 0;
    for (int i = 0; i < 32; ++i) {
        DijunGnssFrameHdr fh;
        if (recv_exact_to(cfd, &fh, sizeof(fh), 80) != 0) break;
        uint8_t fbuf[512];
        if (fh.payload_len > 0u && fh.payload_len <= sizeof(fbuf)) {
            if (recv_exact_to(cfd, fbuf, fh.payload_len, 80) != 0) break;
        }
        if (fh.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG && fh.payload_len >= sizeof(last_diag)) {
            memcpy(&last_diag, fbuf, sizeof(last_diag));
            saw_diag = 1;
        }
    }
    CHECK(saw_diag == 1 && last_diag.mnl2hal_301_utc_req_cnt == 1u &&
          last_diag.mnl2hal_1_reboot_cnt == 1u && last_diag.hal2mnl_501_502_cnt >= 6u &&
          last_diag.last_pos_mode == 0u,
          "T2: EVT_SIDECAR_DIAG reported exact 301/1/501_502/pos_mode counters");

    close(cfd);

    /* Fast SIGTERM shutdown under poll(-1) */
    uint64_t t_term = boottime_ms_now();
    kill(pid, SIGTERM);
    int wst = 0;
    CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
          "T2: sidecar_runner clean exit 0 on SIGTERM");
    uint64_t term_ms = boottime_ms_now() - t_term;
    CHECK(term_ms < 500ULL, "T2: poll(-1) SIGTERM graceful exit < 500ms");

    close(h2m_fd);
    printf("[PASS] T2: live dijun_gnss_sidecar_runner E2E (P0-B/C/D/F + poll(-1)) verified\n");
}

/* ==================== T3: P0-A Anti-Poisoning, Honest IP Accuracy, 0 Fake NMEA, HW-First ==================== */
typedef struct {
    const char *body;
    int         calls;
} MockHttpCtx;

static int mock_http_transport(const char *url, const char *method, const char *ct,
                               const void *req_body, size_t req_len, uint32_t tmo,
                               uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                               int *out_http, void *user)
{
    (void)url; (void)method; (void)ct; (void)req_body; (void)req_len; (void)tmo;
    MockHttpCtx *m = (MockHttpCtx *)user;
    m->calls++;
    size_t n = strlen(m->body);
    if (n >= resp_cap) n = resp_cap - 1u;
    memcpy(resp_buf, m->body, n);
    resp_buf[n] = '\0';
    *out_len = n;
    *out_http = 200;
    return 0;
}

typedef struct {
    int lfd;
    atomic_int stop;
    atomic_int served;
    const char *json_body;
} LocalHttpSrv;

static void *local_http_srv_main(void *arg)
{
    LocalHttpSrv *s = (LocalHttpSrv *)arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept4(s->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        char rbuf[1024];
        (void)recv(cfd, rbuf, sizeof(rbuf), 0);
        char resp[512];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                         strlen(s->json_body), s->json_body);
        (void)send_all_fd(cfd, resp, (size_t)n);
        close(cfd);
        atomic_fetch_add(&s->served, 1);
    }
    return NULL;
}

typedef struct {
    int lfd;
    atomic_int stop;
    atomic_int inject_loc_cnt;
    atomic_int start_cnt;
    atomic_int priv_mode_cnt;
    atomic_int net_state_cnt;
    atomic_int set_id_cnt;
} MockSidecarS1;

static void *mock_sidecar_s1_main(void *arg)
{
    MockSidecarS1 *ms = (MockSidecarS1 *)arg;
    int cfd = -1;
    while (!atomic_load(&ms->stop)) {
        struct pollfd pfds[2];
        nfds_t nf = 1;
        pfds[0].fd = ms->lfd; pfds[0].events = POLLIN; pfds[0].revents = 0;
        if (cfd >= 0) {
            pfds[1].fd = cfd; pfds[1].events = POLLIN; pfds[1].revents = 0;
            nf = 2;
        }
        if (poll(pfds, nf, 50) <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            int nfd = accept4(ms->lfd, NULL, NULL, SOCK_CLOEXEC);
            if (nfd >= 0) {
                if (cfd >= 0) close(cfd);
                cfd = nfd;
                /* Push a realistic SV status (CN0 = 32.0, 44.0 -> max=44.0, avg=38.0) + SIDECAR_DIAG */
                uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + 2u * sizeof(DijunGnssWireSvItem)];
                DijunGnssWireSvHdr sh = { .count = 2u, .reserved = 0u };
                DijunGnssWireSvItem svs[2];
                memset(svs, 0, sizeof(svs));
                svs[0].satellite_id = 1; svs[0].constellation_type = 1; svs[0].cn0 = 32.0f;
                svs[1].satellite_id = 19; svs[1].constellation_type = 5; svs[1].cn0 = 44.0f;
                memcpy(sbuf, &sh, sizeof(sh));
                memcpy(sbuf + sizeof(sh), svs, sizeof(svs));
                (void)send_gnss_frame(cfd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, sizeof(sbuf));

                DijunGnssWireSidecarDiag dg = {
                    .mnl2hal_301_utc_req_cnt = 3u,
                    .mnl2hal_1_reboot_cnt    = 1u,
                    .hal2mnl_501_502_cnt     = 4u,
                    .last_pos_mode           = 1u,
                };
                (void)send_gnss_frame(cfd, DIJUN_GNSS_EVT_SIDECAR_DIAG, &dg, sizeof(dg));
            }
        }
        if (nf == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            DijunGnssFrameHdr fh;
            if (recv_exact_to(cfd, &fh, sizeof(fh), 100) != 0) {
                close(cfd); cfd = -1; continue;
            }
            uint8_t pay[512];
            if (fh.payload_len > 0u && fh.payload_len <= sizeof(pay)) {
                if (recv_exact_to(cfd, pay, fh.payload_len, 100) != 0) {
                    close(cfd); cfd = -1; continue;
                }
            }
            if (fh.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) atomic_fetch_add(&ms->inject_loc_cnt, 1);
            if (fh.msg_type == DIJUN_GNSS_CMD_START)           atomic_fetch_add(&ms->start_cnt, 1);
            if (fh.msg_type == DIJUN_GNSS_CMD_SET_PRIVACY_MODE) atomic_fetch_add(&ms->priv_mode_cnt, 1);
            if (fh.msg_type == DIJUN_GNSS_CMD_UPDATE_NET_STATE) atomic_fetch_add(&ms->net_state_cnt, 1);
            if (fh.msg_type == DIJUN_GNSS_CMD_SET_SET_ID)       atomic_fetch_add(&ms->set_id_cnt, 1);
        }
    }
    if (cfd >= 0) close(cfd);
    return NULL;
}

static void test_t3_anti_poison_and_bridge_s1(const char *wd, const char *bridge_bin)
{
    char dir[80];
    snprintf(dir, sizeof(dir), "%s/t3_p0a", wd);
    mkdir_p(dir);

    /* Part 3A: Unit test dijun_nlp_resolver IP anti-cache & honest 5000..25000m accuracy */
    char wpath[128], cpath[128], ppath[128];
    snprintf(wpath, sizeof(wpath), "%s/wifi.txt", dir);
    snprintf(cpath, sizeof(cpath), "%s/cache.bin", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    CHECK(write_text_file(wpath, "aa:bb:cc:dd:ee:01,-55,5180\naa:bb:cc:dd:ee:02,-62,5200\n") == 0,
          "T3A: write wifi scan");
    CHECK(write_text_file(ppath, "offline_privacy_mode=0\n") == 0, "T3A: write priv");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1, sizeof(*res));
    CHECK(res != NULL, "T3A: alloc resolver");
    dijun_nlp_init(res, NULL);
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s", wpath);
    snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s", cpath);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);
    res->cfg.allow_public_api = 1;
    res->cfg.offline_privacy_mode = 0;

    /* 1. BeaconDB IP fallback ("fallback":"ipf", accuracy 1200) -> MUST become honest >=5000m & 0 cache writes! */
    MockHttpCtx mh = { .body = "{\"location\":{\"lat\":1.3521,\"lng\":103.8198},\"accuracy\":1200.0,\"fallback\":\"ipf\"}", .calls = 0 };
    res->http_transport_hook = mock_http_transport;
    res->http_transport_user = &mh;
    DijunNlpFix fix;
    memset(&fix, 0, sizeof(fix));
    CHECK(dijun_nlp_resolve(res, 10000ULL, 1765000000000LL, &fix) == 0, "T3A: resolve IP fallback");
    CHECK(fix.source == DIJUN_NLP_SRC_IP, "T3A: fix source == DIJUN_NLP_SRC_IP");
    CHECK(fix.accuracy_m >= 5000.0f && fix.accuracy_m <= 25000.0f,
          "T3A: IP fallback honest accuracy in [5000, 25000]m (NOT 1500m!)");
    CHECK(res->cache_count == 0u, "T3A: DIJUN_NLP_SRC_IP wrote 0 entries to fingerprint cache");
    CHECK(dijun_nlp_source_may_cache(&fix) == 0, "T3A: source_may_cache(IP) == 0");
    CHECK(dijun_nlp_source_may_inject_agps(&fix) == 0, "T3A: source_may_inject_agps(IP) == 0");

    /* 2. Legitimate multi-AP API response (42m) -> allowed to cache & inject AGPS */
    MockHttpCtx mh2 = { .body = "{\"location\":{\"lat\":31.2304,\"lng\":121.4737},\"accuracy\":42.0}", .calls = 0 };
    res->http_transport_user = &mh2;
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 50000ULL, 1765000040000LL, &fix) == 0, "T3A: resolve multi-AP API");
    CHECK(fix.source == DIJUN_NLP_SRC_API && fix.accuracy_m == 42.0f, "T3A: multi-AP source=API acc=42m");
    CHECK(dijun_nlp_source_may_cache(&fix) == 1, "T3A: source_may_cache(API) == 1");
    CHECK(dijun_nlp_source_may_inject_agps(&fix) == 1, "T3A: source_may_inject_agps(API) == 1");
    CHECK(res->cache_count == 2u, "T3A: multi-AP API wrote 2 AP entries to cache");
    free(res);

    /* Part 3B: Live dijun_gnss_bridge E2E with IP-only local HTTP server + mock Sidecar + embedded dnsproxyd */
    if (!bridge_bin || !bridge_bin[0]) return;
    int hlfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int opt = 1;
    setsockopt(hlfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in haddr;
    memset(&haddr, 0, sizeof(haddr));
    haddr.sin_family = AF_INET;
    haddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    haddr.sin_port = 0;
    CHECK(bind(hlfd, (const struct sockaddr *)&haddr, sizeof(haddr)) == 0 && listen(hlfd, 4) == 0,
          "T3B: bind local HTTP IP mock server");
    socklen_t halen = sizeof(haddr);
    getsockname(hlfd, (struct sockaddr *)&haddr, &halen);
    uint16_t hport = ntohs(haddr.sin_port);

    LocalHttpSrv hsrv = { .lfd = hlfd, .stop = 0, .served = 0,
                          .json_body = "{\"lat\":1.3521,\"lon\":103.8198}" };
    pthread_t hth;
    CHECK(pthread_create(&hth, NULL, local_http_srv_main, &hsrv) == 0, "T3B: start HTTP thread");

    char sock[108], sc_sock[108], dns_sock[108], mirror[128], blog[128], cfg_p[128];
    snprintf(sock, sizeof(sock), "%s/gnss.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(dns_sock, sizeof(dns_sock), "%s/dnsproxyd", dir);
    snprintf(mirror, sizeof(mirror), "%s/gnss_bridge.status", dir);
    snprintf(blog, sizeof(blog), "%s/bridge.log", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp_config.json", dir);
    (void)unlink(sock); (void)unlink(sc_sock); (void)unlink(dns_sock); (void)unlink(mirror);

    int slfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un ssun;
    CHECK(set_sun_path(&ssun, sc_sock) == 0 &&
          bind(slfd, (const struct sockaddr *)&ssun, sizeof(ssun)) == 0 && listen(slfd, 4) == 0,
          "T3B: bind mock sidecar");
    MockSidecarS1 ms = { .lfd = slfd, .stop = 0, .inject_loc_cnt = 0, .start_cnt = 0,
                         .priv_mode_cnt = 0, .net_state_cnt = 0, .set_id_cnt = 0 };
    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, mock_sidecar_s1_main, &ms) == 0, "T3B: start mock sidecar");

    char cj[2048];
    snprintf(cj, sizeof(cj),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":true,"
             "\"inject_agps_ref_loc\":true,\"qepo_enabled\":false,"
             "\"privacy_conf_path\":\"%s\",\"wifi_scan_path\":\"%s/no_w\","
             "\"cell_info_path\":\"%s/no_c\",\"cache_path\":\"%s/cache2.bin\","
             "\"anchor_path\":\"%s/no_anc\","
             "\"fallback_scheme\":\"http\",\"fallback_host\":\"127.0.0.1\","
             "\"fallback_port\":%u,\"fallback_path\":\"/json\",\"http_timeout_ms\":500}\n",
             ppath, dir, dir, dir, dir, (unsigned)hport);
    CHECK(write_text_file(cfg_p, cj) == 0, "T3B: write bridge nlp_config.json");

    /* Run bridge with 300ms HW-first window to prove: (a) 0 NLP before 300ms, (b) IP fix after 300ms
     * has honest 5000..25000m accuracy, (c) 0 fake NMEA, (d) 0 hal2mnl 106 AGPS poison! */
    pid_t bpid = fork();
    CHECK(bpid >= 0, "T3B: fork dijun_gnss_bridge");
    if (bpid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", mirror, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", blog, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--allow-self-uid", "--max-sessions", "1",
              "--socket", sock,
              "--sidecar-sock", sc_sock,
              "--dnsproxyd-sock", dns_sock,
              "--nlp-config", cfg_p,
              "--nlp-delay-ms", "300",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(sock, 80);
    CHECK(cfd >= 0, "T3B: connect bridge");

    /* Also send 1 numeric getaddrinfo query to bridge's embedded bionic_dnsproxyd! */
    int dfd = connect_unix_retry(dns_sock, 40);
    CHECK(dfd >= 0, "T3B: connect bridge embedded bionic_dnsproxyd");
    if (dfd >= 0) {
        const char q[] = "getaddrinfo 127.0.0.1 443 4 2 1 6 0";
        CHECK(send_all_fd(dfd, q, sizeof(q)) == 0, "T3B: send dnsproxyd numeric query");
        uint8_t dbuf[256];
        ssize_t dn = recv(dfd, dbuf, sizeof(dbuf), 0);
        CHECK(dn >= 36 && memcmp(dbuf, "222\0", 4) == 0,
              "T3B: embedded bionic_dnsproxyd returned 222 binary reply");
        close(dfd);
    }

    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T3B: send ENABLE");
    usleep(120000);
    DijunGnssWireSetId sid;
    memset(&sid, 0, sizeof(sid));
    sid.setid_type = 1u;
    snprintf(sid.setid, sizeof(sid.setid), "460011122233344");
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_SET_ID, &sid, sizeof(sid)) == 0, "T3B: send SET_SET_ID");

    uint64_t t_start = boottime_ms_now();
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T3B: send START");

    int loc_cnt = 0, nmea_cnt = 0, early_nlp = 0;
    float got_acc = 0.0f;
    uint64_t deadline = t_start + 1200ULL;
    while (boottime_ms_now() < deadline) {
        DijunGnssFrameHdr fh;
        if (recv_exact_to(cfd, &fh, sizeof(fh), 100) != 0) {
            if (loc_cnt > 0) break;
            continue;
        }
        uint8_t fbuf[1024];
        if (fh.payload_len > 0u && fh.payload_len <= sizeof(fbuf)) {
            if (recv_exact_to(cfd, fbuf, fh.payload_len, 100) != 0) break;
        }
        if (fh.msg_type == DIJUN_GNSS_EVT_LOCATION && fh.payload_len >= sizeof(DijunGnssWireLocation)) {
            DijunGnssWireLocation wl;
            memcpy(&wl, fbuf, sizeof(wl));
            uint64_t dt = boottime_ms_now() - t_start;
            if (dt < 250ULL) early_nlp = 1;
            got_acc = wl.horizontal_accuracy;
            loc_cnt++;
        } else if (fh.msg_type == DIJUN_GNSS_EVT_NMEA) {
            nmea_cnt++;
        }
    }

    CHECK(loc_cnt >= 1, "T3B: received IP fallback location after HW-first window");
    CHECK(early_nlp == 0, "T3B: HW-first window withheld premature 0ms NLP emission");
    CHECK(got_acc >= 5000.0f && got_acc <= 25000.0f,
          "T3B: emitted IP location carries honest 5000..25000m accuracy");
    CHECK(nmea_cnt == 0, "T3B: ZERO fake 6-SV $GNGGA/$GNRMC emitted for NLP fix");
    CHECK(atomic_load(&ms.inject_loc_cnt) == 0,
          "T3B: P0-A blocked 100% of DIJUN_NLP_SRC_IP from hal2mnl 106 (INJECT_LOCATION)!");
    CHECK(atomic_load(&ms.priv_mode_cnt) >= 1 && atomic_load(&ms.net_state_cnt) >= 1 &&
          atomic_load(&ms.set_id_cnt) == 1,
          "T3B: bridge synced PRIVACY_MODE + NET_STATE + SET_SET_ID to sidecar");

    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T3B: send STOP");
    usleep(50000);
    CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) == 0, "T3B: send DISABLE");
    close(cfd);

    int wst = 0;
    CHECK(waitpid(bpid, &wst, 0) == bpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
          "T3B: bridge clean exit 0");

    atomic_store(&ms.stop, 1);
    pthread_join(sth, NULL);
    close(slfd);
    atomic_store(&hsrv.stop, 1);
    pthread_join(hth, NULL);
    close(hlfd);

    /* Audit 0644 gnss_bridge.status S0+S1 summary fields & zero PII */
    struct stat mst;
    CHECK(lstat(mirror, &mst) == 0 && S_ISREG(mst.st_mode) && (mst.st_mode & 0777) == 0644,
          "T3B: gnss_bridge.status is regular 0644 file");
    char stbuf[1024];
    CHECK(read_text_file(mirror, stbuf, sizeof(stbuf)) > 0, "T3B: read gnss_bridge.status");
    CHECK(strstr(stbuf, "build=fix-r8-r7-gnss-20261217") != NULL, "T3B: new build id");
    CHECK(strstr(stbuf, "epo_last_curl_rc=") != NULL &&
          strstr(stbuf, "epo_last_http_code=") != NULL &&
          strstr(stbuf, "epo_fail_stage=") != NULL,
          "T3B: status mirror exports split EPO diagnostic fields");
    CHECK(strstr(stbuf, "sv_in_view=2 ") != NULL &&
          strstr(stbuf, "max_cn0=44.0 ") != NULL &&
          strstr(stbuf, "avg_cn0=38.0 ") != NULL,
          "T3B: status mirror has sv_in_view=2 max_cn0=44.0 avg_cn0=38.0");
    unsigned int ip_blk_cnt = 0u;
    const char *p_blk = strstr(stbuf, "agps_ip_blocked_cnt=");
    if (p_blk) {
        (void)sscanf(p_blk, "agps_ip_blocked_cnt=%u", &ip_blk_cnt);
    }
    CHECK(strstr(stbuf, "mnl2hal_301_utc_req_cnt=3 ") != NULL &&
          strstr(stbuf, "mnl2hal_1_reboot_cnt=1 ") != NULL &&
          strstr(stbuf, "hal2mnl_501_502_cnt=4 ") != NULL &&
          ip_blk_cnt >= 1u &&
          strstr(stbuf, "qepo_dns_queries=1 ") != NULL,
          "T3B: status mirror has all S0+S1 diagnostic counters");
    CHECK(strstr(stbuf, "1.352") == NULL && strstr(stbuf, "103.819") == NULL &&
          strstr(stbuf, "460011") == NULL,
          "T3B: zero coordinate or IMSI PII in gnss_bridge.status");

    printf("[PASS] T3: P0-A anti-poisoning, honest IP accuracy, 0 fake NMEA, HW-first & status mirror verified\n");
}

/* ==================== T4: P0-E bionic_dnsproxyd Byte-Exact Codec, Privacy & Stress ==================== */
typedef struct {
    atomic_int offline;
    atomic_int resolve_calls;
} MockDnsEnv;

static int mock_dns_is_offline(void *user)
{
    MockDnsEnv *e = (MockDnsEnv *)user;
    return atomic_load(&e->offline);
}

static int mock_dns_resolve(const char *host, const char *serv, const struct addrinfo *hints,
                            DijunDnsResolvedEntry *out_entries, size_t max_entries,
                            size_t *out_count, void *user)
{
    MockDnsEnv *e = (MockDnsEnv *)user;
    atomic_fetch_add(&e->resolve_calls, 1);
    if (!host || strcmp(host, "nxdomain.invalid") == 0) {
        *out_count = 0u;
        return EAI_NONAME;
    }
    uint16_t port = 0u;
    if (serv) {
        if (strcmp(serv, "https") == 0 || strcmp(serv, "443") == 0) port = 443u;
        else if (strcmp(serv, "7275") == 0) port = 7275u;
        else port = (uint16_t)atoi(serv);
    }

    size_t n = 0u;
    if ((!hints || hints->ai_family == AF_UNSPEC || hints->ai_family == AF_INET) && n < max_entries) {
        DijunDnsResolvedEntry *dst = &out_entries[n++];
        memset(dst, 0, sizeof(*dst));
        dst->ai_flags    = hints ? hints->ai_flags : 0;
        dst->ai_family   = AF_INET;
        dst->ai_socktype = (hints && hints->ai_socktype) ? hints->ai_socktype : SOCK_STREAM;
        dst->ai_protocol = (hints && hints->ai_protocol) ? hints->ai_protocol : IPPROTO_TCP;
        dst->addrlen     = (uint32_t)sizeof(struct sockaddr_in);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port   = htons(port);
        inet_pton(AF_INET, "203.0.113.42", &sin.sin_addr);
        memcpy(&dst->addr, &sin, sizeof(sin));
        snprintf(dst->canonname, sizeof(dst->canonname), "%s", host);
    }
    if ((!hints || hints->ai_family == AF_UNSPEC || hints->ai_family == AF_INET6) && n < max_entries) {
        DijunDnsResolvedEntry *dst = &out_entries[n++];
        memset(dst, 0, sizeof(*dst));
        dst->ai_flags    = hints ? hints->ai_flags : 0;
        dst->ai_family   = AF_INET6;
        dst->ai_socktype = (hints && hints->ai_socktype) ? hints->ai_socktype : SOCK_STREAM;
        dst->ai_protocol = (hints && hints->ai_protocol) ? hints->ai_protocol : IPPROTO_TCP;
        dst->addrlen     = (uint32_t)sizeof(struct sockaddr_in6);
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port   = htons(port);
        inet_pton(AF_INET6, "2001:db8::7275", &sin6.sin6_addr);
        memcpy(&dst->addr, &sin6, sizeof(sin6));
    }
    *out_count = n;
    return (n > 0u) ? 0 : EAI_NONAME;
}

/* Exact Bionic libc.so android_getaddrinfo_proxy (0xa9a58..0xa9cb4) response decoder */
static int bionic_decode_gai_wire(const uint8_t *buf, size_t len, int *out_entries,
                                  uint32_t *out_first_flags, uint16_t *out_first_port,
                                  char *out_first_ip, size_t ip_cap,
                                  char *out_first_canon, size_t canon_cap)
{
    if (len < 8u) return -1;
    char code_s[5];
    memcpy(code_s, buf, 4u);
    code_s[4] = '\0';
    long code = strtol(code_s, NULL, 10);
    if (code != 222L) return (int)code;

    size_t off = 4u;
    int cnt = 0;
    while (off + 4u <= len) {
        uint32_t present = read_be32_buf(buf + off); off += 4u;
        if (present == 0u) {
            *out_entries = cnt;
            return 222;
        }
        if (off + 20u > len) return -2;
        uint32_t flags = read_be32_buf(buf + off); off += 4u;
        uint32_t fam   = read_be32_buf(buf + off); off += 4u;
        uint32_t stype = read_be32_buf(buf + off); off += 4u;
        uint32_t proto = read_be32_buf(buf + off); off += 4u;
        uint32_t alen  = read_be32_buf(buf + off); off += 4u;
        (void)stype; (void)proto;
        if (alen > 128u || off + alen + 4u > len) return -3;
        if (cnt == 0) {
            *out_first_flags = flags;
            if (fam == AF_INET && alen == sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin;
                memcpy(&sin, buf + off, sizeof(sin));
                *out_first_port = ntohs(sin.sin_port);
                inet_ntop(AF_INET, &sin.sin_addr, out_first_ip, (socklen_t)ip_cap);
            } else if (fam == AF_INET6 && alen == sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 sin6;
                memcpy(&sin6, buf + off, sizeof(sin6));
                *out_first_port = ntohs(sin6.sin6_port);
                inet_ntop(AF_INET6, &sin6.sin6_addr, out_first_ip, (socklen_t)ip_cap);
            }
        }
        off += alen;
        uint32_t clen = read_be32_buf(buf + off); off += 4u;
        if (clen > 0u) {
            if (off + clen > len) return -4;
            /* OS4 Bionic libc.so @ 0xa9be4: last byte MUST be NUL! */
            if (buf[off + clen - 1u] != '\0') return -5;
            if (cnt == 0 && out_first_canon && canon_cap > 0u) {
                snprintf(out_first_canon, canon_cap, "%s", (const char *)(buf + off));
            }
            off += clen;
        }
        cnt++;
    }
    return -6;
}

typedef struct {
    const char *sock_path;
    int         tid;
    atomic_int *ok_cnt;
    atomic_int *err_cnt;
} DnsStressArg;

static void *dns_stress_worker(void *arg)
{
    DnsStressArg *a = (DnsStressArg *)arg;
    for (int iter = 0; iter < 4; ++iter) {
        int fd = connect_unix_retry(a->sock_path, 20);
        if (fd < 0) {
            atomic_fetch_add(a->err_cnt, 1);
            continue;
        }
        char req[128];
        int n = snprintf(req, sizeof(req),
                         "getaddrinfo epodownload.mediatek.com 443 %u 0 1 6 0",
                         (unsigned)DIJUN_BIONIC_AI_ADDRCONFIG);
        if (send_all_fd(fd, req, (size_t)n + 1u) != 0) {
            close(fd);
            atomic_fetch_add(a->err_cnt, 1);
            continue;
        }
        uint8_t rbuf[1024];
        size_t got = 0u;
        for (;;) {
            ssize_t r = recv(fd, rbuf + got, sizeof(rbuf) - got, 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
            if (got >= sizeof(rbuf)) break;
        }
        close(fd);
        int entries = 0; uint32_t fl = 0u; uint16_t port = 0u;
        char ip[64] = {0}, canon[128] = {0};
        int code = bionic_decode_gai_wire(rbuf, got, &entries, &fl, &port,
                                          ip, sizeof(ip), canon, sizeof(canon));
        if ((code == 222 && entries == 2 && port == 443u) || code == 401) {
            atomic_fetch_add(a->ok_cnt, 1);
        } else {
            atomic_fetch_add(a->err_cnt, 1);
        }
    }
    return NULL;
}

static void test_t4_bionic_dnsproxyd(const char *wd)
{
    /* 1. ABI translation unit checks (CRITICAL: Bionic AI_ADDRCONFIG=0x400 vs musl/glibc AI_NUMERICSERV=0x400!) */
    int hf_ac = dijun_dnsproxy_bionic_flags_to_host((int32_t)DIJUN_BIONIC_AI_ADDRCONFIG);
    CHECK((hf_ac & AI_ADDRCONFIG) != 0 && (hf_ac & AI_NUMERICSERV) == 0,
          "T4: Bionic AI_ADDRCONFIG(0x400) maps to host AI_ADDRCONFIG, NOT AI_NUMERICSERV");
    int hf_ns = dijun_dnsproxy_bionic_flags_to_host((int32_t)DIJUN_BIONIC_AI_NUMERICSERV);
    CHECK((hf_ns & AI_NUMERICSERV) != 0 && (hf_ns & AI_V4MAPPED) == 0,
          "T4: Bionic AI_NUMERICSERV(0x8) maps to host AI_NUMERICSERV, NOT AI_V4MAPPED");
    uint32_t bf_rt = dijun_dnsproxy_host_flags_to_bionic(AI_CANONNAME | AI_ADDRCONFIG | AI_NUMERICSERV);
    CHECK(bf_rt == (DIJUN_BIONIC_AI_CANONNAME | DIJUN_BIONIC_AI_ADDRCONFIG | DIJUN_BIONIC_AI_NUMERICSERV),
          "T4: host -> Bionic AI_* roundtrip exact");
    CHECK(dijun_dnsproxy_host_eai_to_bionic(EAI_NONAME) == DIJUN_BIONIC_EAI_NONAME &&
          dijun_dnsproxy_host_eai_to_bionic(EAI_FAIL) == DIJUN_BIONIC_EAI_FAIL,
          "T4: host EAI_* -> positive Bionic EAI_* exact");

    /* 2. Request parser edge cases */
    DijunDnsParsedReq preq;
    const char q7[] = "getaddrinfo supl.bd-caict.com 7275 1024 0 1 6 100";
    CHECK(dijun_dnsproxy_parse_request(q7, sizeof(q7), &preq) == 0 &&
          preq.kind == DIJUN_DNS_CMD_GETADDRINFO && strcmp(preq.host, "supl.bd-caict.com") == 0 &&
          strcmp(preq.serv, "7275") == 0 && preq.bionic_ai_flags == 1024 && preq.netid == 100u,
          "T4: parse 7-arg OS4 getaddrinfo");
    const char q8[] = "getaddrinfo epodownload.mediatek.com ^ -1 -1 -1 -1 0 99";
    CHECK(dijun_dnsproxy_parse_request(q8, sizeof(q8), &preq) == 0 &&
          preq.has_host == 1 && preq.has_serv == 0 && preq.ai_family == AF_UNSPEC && preq.mark == 99u,
          "T4: parse 8-arg getaddrinfo with ^ serv and -1 hints");
    const char qbad1[] = "getaddrinfo ^ ^ -1 -1 -1 -1 0";
    CHECK(dijun_dnsproxy_parse_request(qbad1, sizeof(qbad1), &preq) != 0,
          "T4: reject both ^ host and ^ serv");
    const char qbad2[] = "getaddrinfo bad.host 443 0 999 1 6 0";
    CHECK(dijun_dnsproxy_parse_request(qbad2, sizeof(qbad2), &preq) == -EAFNOSUPPORT,
          "T4: reject unsupported ai_family");
    const char qhb[] = "gethostbyname 0 epodownload.mediatek.com 2";
    CHECK(dijun_dnsproxy_parse_request(qhb, sizeof(qhb), &preq) == 0 &&
          preq.kind == DIJUN_DNS_CMD_GETHOSTBYNAME && preq.ai_family == AF_INET,
          "T4: parse gethostbyname");

    /* 3. Live socket server tests (mock resolver) */
    char dir[80], sock[108];
    snprintf(dir, sizeof(dir), "%s/t4_dns", wd);
    mkdir_p(dir);
    snprintf(sock, sizeof(sock), "%s/dnsproxyd", dir);
    (void)unlink(sock);

    MockDnsEnv denv = { .offline = 0, .resolve_calls = 0 };
    DijunDnsProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path       = sock;
    cfg.allow_self_uid  = 1;
    cfg.io_timeout_ms   = 1500;
    cfg.max_workers     = 8u;
    cfg.is_offline_fn   = mock_dns_is_offline;
    cfg.is_offline_user = &denv;
    cfg.resolve_fn      = mock_dns_resolve;
    cfg.resolve_user    = &denv;

    /* R2-3 regression: hostent family-matched canonname + gai invalid addrlen skip */
    {
        DijunDnsResolvedEntry ents[2];
        memset(ents, 0, sizeof(ents));
        ents[0].ai_family = AF_INET;
        ents[0].addrlen = 4u; /* Too short for sockaddr_in -> must be skipped by gai encoder */
        snprintf(ents[0].canonname, sizeof(ents[0].canonname), "wrong-v4.example");
        ents[1].ai_family = AF_INET6;
        ents[1].ai_socktype = SOCK_STREAM;
        ents[1].ai_protocol = IPPROTO_TCP;
        ents[1].addrlen = (uint32_t)sizeof(struct sockaddr_in6);
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        s6.sin6_family = AF_INET6;
        s6.sin6_port = htons(7275u);
        inet_pton(AF_INET6, "2001:db8::42", &s6.sin6_addr);
        memcpy(&ents[1].addr, &s6, sizeof(s6));
        snprintf(ents[1].canonname, sizeof(ents[1].canonname), "matched-v6.example");

        uint8_t gbuf[512];
        size_t glen = 0u;
        CHECK(dijun_dnsproxy_encode_gai_reply(ents, 2u, gbuf, sizeof(gbuf), &glen) == 0,
              "T4-R2-3: gai encoder skips undersized v4 and encodes valid v6");
        int gcnt = 0; uint32_t gfl = 0u; uint16_t gport = 0u;
        char gip[64] = {0}, gcn[128] = {0};
        int gcode = bionic_decode_gai_wire(gbuf, glen, &gcnt, &gfl, &gport, gip, sizeof(gip), gcn, sizeof(gcn));
        CHECK(gcode == 222 && gcnt == 1 && strcmp(gcn, "matched-v6.example") == 0,
              "T4-R2-3: gai decoded strictly 1 valid AF_INET6 entry");

        uint8_t hbuf[512];
        size_t hlen = 0u;
        CHECK(dijun_dnsproxy_encode_hostent_reply("query.example", AF_INET6, ents, 2u, hbuf, sizeof(hbuf), &hlen) == 0,
              "T4-R2-3: hostent AF_INET6 encode ok");
        uint32_t clen = read_be32_buf(hbuf + 4u);
        CHECK(clen == strlen("matched-v6.example") + 1u &&
              memcmp(hbuf + 8u, "matched-v6.example\0", clen) == 0,
              "T4-R2-3: hostent picked AF-matched canonname (not AF_INET entries[0])");
    }

    int base_threads = count_proc_threads();
    DijunBionicDnsProxy *proxy = dijun_bionic_dnsproxyd_start(&cfg);
    CHECK(proxy != NULL, "T4: start bionic_dnsproxyd");

    /* 3a: Online getaddrinfo -> Bionic 222 binary decode */
    {
        int fd = connect_unix_retry(sock, 20);
        CHECK(fd >= 0, "T4: connect online getaddrinfo");
        const char req[] = "getaddrinfo supl.bd-caict.com 7275 1026 0 1 6 0";
        CHECK(send_all_fd(fd, req, sizeof(req)) == 0, "T4: send getaddrinfo");
        uint8_t rbuf[1024];
        size_t got = 0u;
        for (;;) {
            ssize_t r = recv(fd, rbuf + got, sizeof(rbuf) - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        int entries = 0; uint32_t fl = 0u; uint16_t port = 0u;
        char ip[64] = {0}, canon[128] = {0};
        int code = bionic_decode_gai_wire(rbuf, got, &entries, &fl, &port,
                                          ip, sizeof(ip), canon, sizeof(canon));
        CHECK(code == 222 && entries == 2 && port == 7275u &&
              strcmp(ip, "203.0.113.42") == 0 && strcmp(canon, "supl.bd-caict.com") == 0 &&
              fl == (DIJUN_BIONIC_AI_CANONNAME | DIJUN_BIONIC_AI_ADDRCONFIG),
              "T4: online getaddrinfo 222 response matches OS4 Bionic libc.so byte-for-byte");
    }

    /* 3b: Online gethostbyname -> Bionic android_read_hostent 222 decode */
    {
        int fd = connect_unix_retry(sock, 20);
        const char req[] = "gethostbyname 0 epodownload.mediatek.com 2";
        CHECK(send_all_fd(fd, req, sizeof(req)) == 0, "T4: send gethostbyname");
        uint8_t rbuf[512];
        size_t got = 0u;
        for (;;) {
            ssize_t r = recv(fd, rbuf + got, sizeof(rbuf) - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        CHECK(got >= 40u && memcmp(rbuf, "222\0", 4) == 0, "T4: gethostbyname returned 222");
        size_t o = 4u;
        uint32_t clen = read_be32_buf(rbuf + o); o += 4u;
        CHECK(clen == strlen("epodownload.mediatek.com") + 1u &&
              rbuf[o + clen - 1u] == '\0', "T4: hostent canonname NUL-terminated");
        o += clen;
        uint32_t al = read_be32_buf(rbuf + o); o += 4u;
        uint32_t af = read_be32_buf(rbuf + o); o += 4u;
        uint32_t hl = read_be32_buf(rbuf + o); o += 4u;
        uint32_t a1 = read_be32_buf(rbuf + o); o += 4u;
        char ip[32] = {0};
        inet_ntop(AF_INET, rbuf + o, ip, sizeof(ip)); o += 4u;
        uint32_t aend = read_be32_buf(rbuf + o);
        CHECK(al == 0u && af == AF_INET && hl == 4u && a1 == 4u &&
              strcmp(ip, "203.0.113.42") == 0 && aend == 0u,
              "T4: gethostbyname matches OS4 android_read_hostent byte-for-byte");
    }

    /* 3c: offline_privacy_mode=1 -> STRICT 0 calls to resolver (0 B outbound) + 401 reply */
    {
        int calls_before = atomic_load(&denv.resolve_calls);
        atomic_store(&denv.offline, 1);
        int fd = connect_unix_retry(sock, 20);
        const char req[] = "getaddrinfo epodownload.mediatek.com 443 -1 -1 -1 -1 0";
        CHECK(send_all_fd(fd, req, sizeof(req)) == 0, "T4: send offline query");
        uint8_t rbuf[64];
        size_t got = 0u;
        for (;;) {
            ssize_t r = recv(fd, rbuf + got, sizeof(rbuf) - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        CHECK(got == 8u && memcmp(rbuf, "401\0", 4) == 0 &&
              atomic_load(&denv.resolve_calls) == calls_before,
              "T4: offline_privacy_mode=1 -> 0 resolver calls (0 B outbound) + 401 reply");
        atomic_store(&denv.offline, 0);
    }

    /* 3d: Oversized (> 1024 B) & malformed request -> clean 401 & no crash/leak */
    {
        int fd = connect_unix_retry(sock, 20);
        char big[1400];
        memset(big, 'A', sizeof(big));
        (void)send_all_fd(fd, big, sizeof(big));
        uint8_t rbuf[32];
        ssize_t r = recv(fd, rbuf, sizeof(rbuf), 0);
        close(fd);
        CHECK(r == 8 && memcmp(rbuf, "401\0", 4) == 0,
              "T4: oversized >1024B line rejected with 401");
    }

    /* 3e: 24 concurrent client threads x 4 requests = 96 requests over 8-worker pool */
    {
        pthread_t ths[24];
        DnsStressArg args[24];
        atomic_int ok_cnt = 0, err_cnt = 0;
        for (int i = 0; i < 24; ++i) {
            args[i].sock_path = sock;
            args[i].tid       = i;
            args[i].ok_cnt    = &ok_cnt;
            args[i].err_cnt   = &err_cnt;
            CHECK(pthread_create(&ths[i], NULL, dns_stress_worker, &args[i]) == 0, "T4: spawn stress thread");
        }
        for (int i = 0; i < 24; ++i) {
            pthread_join(ths[i], NULL);
        }
        CHECK(atomic_load(&ok_cnt) == 96 && atomic_load(&err_cnt) == 0,
              "T4: 24-thread concurrent stress 96/96 clean replies (0 errors)");
    }

    /* R2-1 regression: worker threads MUST be reaped immediately via wake_pipe during idle
     * (0 unjoined worker threads left behind during #10B deep sleep, zero new connections). */
    usleep(120000);
    int idle_threads = count_proc_threads();
    CHECK(base_threads > 0 && idle_threads == base_threads + 1,
          "T4-R2-1: all 8 worker threads reaped promptly while idle (accept thread only)");

    DijunDnsProxyStats st;
    dijun_bionic_dnsproxyd_get_stats(proxy, &st);
    CHECK(st.total_queries + st.dropped_busy >= 99ULL && st.total_queries >= 3ULL &&
          st.privacy_blocked == 1ULL && st.rejected_peers == 0ULL,
          "T4: dnsproxyd stats accounted accurately");

    dijun_bionic_dnsproxyd_stop(proxy);
    printf("[PASS] T4: bionic_dnsproxyd ABI, 222/hostent codec, privacy 0B block, R2-1/R2-3 & stress verified\n");
}

/* ==================== T5: R2 Regressions (Adapter SET_SET_ID, Privacy Toggle & Sidecar Net) ==================== */
static int listen_unix_stream(const char *path)
{
    (void)unlink(path);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un addr;
    if (set_sun_path(&addr, path) != 0 ||
        bind(lfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0 ||
        listen(lfd, 4) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

static void dummy_ad_loc(OhosGnssLocation *loc) { (void)loc; }
static void dummy_ad_status(uint16_t *st) { (void)st; }
static void dummy_ad_caps(uint32_t caps) { (void)caps; }

static void test_t5_r2_regressions(const char *wd, const char *bridge_bin,
                                   const char *runner_bin, const char *adapter_so)
{
    /* T5a (R2-8): vendor_gnss_adapter.so pre-enable SET_SET_ID cache & replay + validation */
    if (adapter_so && adapter_so[0] && access(adapter_so, R_OK) == 0) {
        char adir[80], asock[108], alog[128];
        snprintf(adir, sizeof(adir), "%s/t5a_adapter", wd);
        mkdir_p(adir);
        snprintf(asock, sizeof(asock), "%s/ad.sock", adir);
        snprintf(alog, sizeof(alog), "%s/ad.log", adir);
        setenv("DIJUN_GNSS_SOCKET", asock, 1);
        setenv("DIJUN_GNSS_ADAPTER_LOG", alog, 1);

        int lfd = listen_unix_stream(asock);
        CHECK(lfd >= 0, "T5a: listen adapter sock");
        void *dl = dlopen(adapter_so, RTLD_NOW | RTLD_LOCAL);
        CHECK(dl != NULL, "T5a: dlopen host vendorGnssAdapter.so");
        const OhosGnssVendorInterface *vi = dl ? (const OhosGnssVendorInterface *)dlsym(dl, "GnssVendorInterface") : NULL;
        const OhosGnssVendorDevice *vdev = vi ? vi->getGnssInterface() : NULL;
        const OhosAgnssModuleInterface *agnss = vdev ? (const OhosAgnssModuleInterface *)vdev->getGnssModuleIface(OHOS_GNSS_MOD_AGNSS) : NULL;
        CHECK(vdev != NULL && agnss != NULL, "T5a: resolved GnssVendorInterface + AGNSS");

        CHECK(agnss->setSetid(1u, NULL, 0u) == -EINVAL &&
              agnss->setSetid(1u, "", 0u) == -EINVAL &&
              agnss->setSetid(1u, "bad\x01id", 6u) == -EINVAL,
              "T5a: adapter setSetid rejects NULL/empty/control-byte");
        /* Call setSetid BEFORE enableGnss -> must cache and replay on connect! */
        CHECK(agnss->setSetid(1u, "460001234567890", 15u) == 0,
              "T5a-R2-8: pre-enable setSetid cached cleanly");

        OhosGnssCallbackStruct cb;
        memset(&cb, 0, sizeof(cb));
        cb.size = sizeof(cb);
        cb.locationUpdate = dummy_ad_loc;
        cb.gnssWorkingStatusUpdate = dummy_ad_status;
        cb.gnssCapabilitiesUpdate = dummy_ad_caps;
        CHECK(vdev->enableGnss(&cb) == 0, "T5a: enableGnss");

        struct pollfd apfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int cfd = (poll(&apfd, 1, 2000) > 0) ? accept(lfd, NULL, NULL) : -1;
        CHECK(cfd >= 0, "T5a: accepted adapter connection");
        int got_enable = 0, got_setid = 0;
        for (int i = 0; i < 4 && cfd >= 0 && !(got_enable && got_setid); ++i) {
            DijunGnssFrameHdr fh;
            if (recv_exact_to(cfd, &fh, sizeof(fh), 500) != 0) break;
            uint8_t pb[256];
            if (fh.payload_len > 0u && fh.payload_len <= sizeof(pb)) {
                if (recv_exact_to(cfd, pb, fh.payload_len, 500) != 0) break;
            }
            if (fh.msg_type == DIJUN_GNSS_CMD_ENABLE) got_enable = 1;
            if (fh.msg_type == DIJUN_GNSS_CMD_SET_SET_ID && fh.payload_len >= sizeof(DijunGnssWireSetId)) {
                DijunGnssWireSetId sid;
                memcpy(&sid, pb, sizeof(sid));
                if (sid.setid_type == 1u && strcmp(sid.setid, "460001234567890") == 0) {
                    got_setid = 1;
                }
            }
        }
        CHECK(got_enable == 1 && got_setid == 1,
              "T5a-R2-8: pre-enable SET_SET_ID replayed over wire on enableGnss");
        CHECK(vdev->disableGnss() == 0, "T5a: disableGnss");
        if (cfd >= 0) close(cfd);
        close(lfd);
        usleep(120000);
        if (dl) dlclose(dl);
        unsetenv("DIJUN_GNSS_SOCKET");
        unsetenv("DIJUN_GNSS_ADAPTER_LOG");
    }

    /* T5b (R2-4 + R2-5): Bridge live privacy toggle before START + delete nlp_privacy.conf DNS recovery */
    if (bridge_bin && bridge_bin[0] && access(bridge_bin, X_OK) == 0) {
        char bdir[80], bsock[108], scsock[108], dnssock[108], privp[128], cfgp[128], mirp[128], logp[128];
        snprintf(bdir, sizeof(bdir), "%s/t5b_priv", wd);
        mkdir_p(bdir);
        snprintf(bsock, sizeof(bsock), "%s/gnss.sock", bdir);
        snprintf(scsock, sizeof(scsock), "%s/sc.sock", bdir);
        snprintf(dnssock, sizeof(dnssock), "%s/dns.sock", bdir);
        snprintf(privp, sizeof(privp), "%s/nlp_privacy.conf", bdir);
        snprintf(cfgp, sizeof(cfgp), "%s/nlp_config.json", bdir);
        snprintf(mirp, sizeof(mirp), "%s/status.txt", bdir);
        snprintf(logp, sizeof(logp), "%s/bridge.log", bdir);

        write_text_file(privp, "offline_privacy_mode=0\n");
        char cjson[1024];
        snprintf(cjson, sizeof(cjson),
                 "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":false,"
                 "\"qepo_enabled\":false,\"privacy_conf_path\":\"%s\",\"cache_path\":\"%s/c.dat\"}\n",
                 privp, bdir);
        write_text_file(cfgp, cjson);

        int slfd = listen_unix_stream(scsock);
        CHECK(slfd >= 0, "T5b: listen mock sidecar");

        pid_t bpid = fork();
        if (bpid == 0) {
            setenv("DIJUN_GNSS_STATUS_MIRROR", mirp, 1);
            setenv("DIJUN_GNSS_BRIDGE_LOG", logp, 1);
            setenv("DIJUN_NLP_PRIVACY_CONF", privp, 1);
            char *argv_b[] = {
                (char *)bridge_bin,
                "--socket", bsock,
                "--sidecar-sock", scsock,
                "--dnsproxyd-sock", dnssock,
                "--nlp-config", cfgp,
                "--allow-self-uid",
                "--max-sessions", "1",
                NULL
            };
            execv(bridge_bin, argv_b);
            _exit(127);
        }
        CHECK(bpid > 0, "T5b: fork bridge");

        int cfd = connect_unix_retry(bsock, 50);
        CHECK(cfd >= 0, "T5b: connect bridge");
        struct pollfd spfd = { .fd = slfd, .events = POLLIN, .revents = 0 };
        int sfd = (poll(&spfd, 1, 2000) > 0) ? accept(slfd, NULL, NULL) : -1;
        CHECK(sfd >= 0, "T5b: mock sidecar accepted bridge");

        /* Drain initial privacy=0 + net_state=1 */
        for (int i = 0; i < 2; ++i) {
            DijunGnssFrameHdr fh;
            uint8_t pb[256];
            if (recv_exact_to(sfd, &fh, sizeof(fh), 500) == 0 && fh.payload_len <= sizeof(pb)) {
                if (fh.payload_len > 0u) (void)recv_exact_to(sfd, pb, fh.payload_len, 500);
            }
        }

        /* Toggle nlp_privacy.conf 0 -> 1 BEFORE sending CMD_START (R2-5) */
        usleep(20000);
        write_text_file(privp, "offline_privacy_mode=1\n");

        /* Verify embedded bionic_dnsproxyd immediately blocks with 401 */
        {
            int dfd = connect_unix_retry(dnssock, 20);
            CHECK(dfd >= 0, "T5b: connect embedded dnsproxyd");
            const char q[] = "getaddrinfo 127.0.0.1 80 4 2 1 6 0";
            CHECK(send_all_fd(dfd, q, sizeof(q)) == 0, "T5b: send query while offline=1");
            uint8_t rb[32];
            ssize_t rn = recv(dfd, rb, sizeof(rb), 0);
            close(dfd);
            CHECK(rn == 8 && memcmp(rb, "401\0", 4) == 0,
                  "T5b-R2-4: embedded dnsproxyd blocked with 401 when offline_privacy_mode=1");
        }

        /* Now send CMD_START: bridge MUST sync SET_PRIVACY_MODE(1) BEFORE CMD_START! */
        CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5b: send CMD_START");
        int seen_priv1_before_start = 0, seen_start = 0;
        for (int i = 0; i < 8 && !seen_start; ++i) {
            DijunGnssFrameHdr fh;
            if (recv_exact_to(sfd, &fh, sizeof(fh), 500) != 0) break;
            uint8_t pb[256];
            if (fh.payload_len > 0u && fh.payload_len <= sizeof(pb)) {
                if (recv_exact_to(sfd, pb, fh.payload_len, 500) != 0) break;
            }
            if (fh.msg_type == DIJUN_GNSS_CMD_SET_PRIVACY_MODE && fh.payload_len >= sizeof(DijunGnssWirePrivacyMode)) {
                DijunGnssWirePrivacyMode pm;
                memcpy(&pm, pb, sizeof(pm));
                if (pm.offline_privacy_mode == 1u) seen_priv1_before_start = 1;
            } else if (fh.msg_type == DIJUN_GNSS_CMD_START) {
                seen_start = 1;
            }
        }
        CHECK(seen_priv1_before_start == 1 && seen_start == 1,
              "T5b-R2-5: live privacy=1 synced to Sidecar strictly BEFORE CMD_START");

        /* R2-4: Delete nlp_privacy.conf -> embedded dnsproxyd MUST revert to base=0 and resolve numeric 127.0.0.1 -> 222! */
        unlink(privp);
        {
            int dfd = connect_unix_retry(dnssock, 20);
            CHECK(dfd >= 0, "T5b: connect embedded dnsproxyd after unlink");
            const char q[] = "getaddrinfo 127.0.0.1 80 4 2 1 6 0";
            CHECK(send_all_fd(dfd, q, sizeof(q)) == 0, "T5b: send numeric query after unlink");
            uint8_t rb[256];
            size_t got = 0u;
            for (;;) {
                ssize_t rn = recv(dfd, rb + got, sizeof(rb) - got, 0);
                if (rn <= 0) break;
                got += (size_t)rn;
            }
            close(dfd);
            CHECK(got > 8u && memcmp(rb, "222\0", 4) == 0,
                  "T5b-R2-4: deleting nlp_privacy.conf reverted dnsproxyd cleanly to base=0 (222 OK)");
        }

        close(cfd);
        close(sfd);
        close(slfd);
        int wst = 0;
        CHECK(waitpid(bpid, &wst, 0) == bpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "T5b: bridge clean exit 0");
    }

    /* T5c (R2-6): Sidecar preserves real net_connected=0 across SET_PRIVACY_MODE(1 -> 0) */
    if (runner_bin && runner_bin[0] && access(runner_bin, X_OK) == 0) {
        char sdir[80], ssock[108], datadir[128], hal_name[64], mnl_name[64];
        snprintf(sdir, sizeof(sdir), "%s/t5c_sidecar", wd);
        snprintf(datadir, sizeof(datadir), "%s/data", sdir);
        mkdir_p(datadir);
        snprintf(ssock, sizeof(ssock), "%s/gnss.v1", sdir);
        snprintf(hal_name, sizeof(hal_name), "dijun_t5c_hal_%d", (int)getpid());
        snprintf(mnl_name, sizeof(mnl_name), "dijun_t5c_mnl_%d", (int)getpid());

        int hal_fd = bind_abstract_dgram_test(hal_name);
        CHECK(hal_fd >= 0, "T5c: bind hal2mnl");

        pid_t rpid = fork();
        if (rpid == 0) {
            char *argv_r[] = {
                (char *)runner_bin,
                "--socket", ssock,
                "--data-dir", datadir,
                "--hal2mnl", hal_name,
                "--mnl2hal", mnl_name,
                "--no-spawn",
                "--allow-self-uid",
                NULL
            };
            execv(runner_bin, argv_r);
            _exit(127);
        }
        CHECK(rpid > 0, "T5c: fork sidecar");

        int cfd = connect_unix_retry(ssock, 50);
        CHECK(cfd >= 0, "T5c: connect sidecar");
        CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5c: ENABLE");
        usleep(30000);
        uint8_t dgram[512];
        int32_t dcmd = 0;
        size_t dlen = 0u;
        while (recv_hal2mnl_cmd(hal_fd, &dcmd, dgram, sizeof(dgram), &dlen, 20) == 0) {}

        /* Set underlying real network = disconnected (0) */
        DijunGnssWireNetState ns;
        memset(&ns, 0, sizeof(ns));
        ns.network_handle = 7ULL;
        ns.is_connected   = 0u;
        ns.available      = 0u;
        CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_UPDATE_NET_STATE, &ns, sizeof(ns)) == 0,
              "T5c: UPDATE_NET_STATE(0,0)");
        usleep(30000);
        while (recv_hal2mnl_cmd(hal_fd, &dcmd, dgram, sizeof(dgram), &dlen, 20) == 0) {}

        /* Toggle privacy 0 -> 1 -> 0: net_connected MUST remain 0 (not clobbered to 1!) */
        DijunGnssWirePrivacyMode pm1 = { 1u, {0, 0, 0} };
        DijunGnssWirePrivacyMode pm0 = { 0u, {0, 0, 0} };
        CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm1, sizeof(pm1)) == 0, "T5c: priv=1");
        usleep(20000);
        while (recv_hal2mnl_cmd(hal_fd, &dcmd, dgram, sizeof(dgram), &dlen, 20) == 0) {}
        CHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm0, sizeof(pm0)) == 0, "T5c: priv=0");

        int got_501 = 0, conn_501 = -1;
        for (int i = 0; i < 4; ++i) {
            if (recv_hal2mnl_cmd(hal_fd, &dcmd, dgram, sizeof(dgram), &dlen, 200) != 0) break;
            if (dcmd == MTK_HAL2MNL_UPDATE_NETWORK_STATE) {
                size_t o = 8u;
                int64_t nh = 0; uint8_t ic = 9u;
                mtk_get_long(dgram, dlen, &o, &nh);
                mtk_get_byte(dgram, dlen, &o, &ic);
                got_501 = 1;
                conn_501 = (int)ic;
            }
        }
        CHECK(got_501 == 1 && conn_501 == 0,
              "T5c-R2-6: privacy 1->0 preserved underlying net_connected=0 (not clobbered to 1)");

        close(cfd);
        kill(rpid, SIGTERM);
        int wst = 0;
        CHECK(waitpid(rpid, &wst, 0) == rpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "T5c: sidecar clean exit 0");
        close(hal_fd);
    }
    printf("[PASS] T5: R2 regressions (adapter SET_SET_ID cache, live privacy before START, unlink recovery, sidecar net state) verified\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <workdir> [host_bridge_bin] [host_sidecar_bin] [host_adapter_so]\n", argv[0]);
        return 2;
    }
    const char *wd         = argv[1];
    const char *bridge_bin = (argc >= 3) ? argv[2] : NULL;
    const char *runner_bin = (argc >= 4) ? argv[3] : NULL;
    const char *adapter_so = (argc >= 5) ? argv[4] : NULL;
    mkdir_p(wd);

    signal(SIGPIPE, SIG_IGN);
    int fd_init = count_open_fds();

    test_t1_os4_wire_protocol();
    test_t2_sidecar_runner_e2e(wd, runner_bin);
    test_t3_anti_poison_and_bridge_s1(wd, bridge_bin);
    test_t4_bionic_dnsproxyd(wd);
    test_t5_r2_regressions(wd, bridge_bin, runner_bin, adapter_so);

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_init;
    CHECK(fd_delta == 0, "Global fd_delta == 0 (zero FD leaks)");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("R3P1_H1_GNSS_S1_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
           p, f, fd_init, fd_end, fd_delta);
    return (f == 0) ? 0 : 1;
}
