/* SPDX-License-Identifier: Apache-2.0
 * test_b000037_e_gnss_offline_standalone.c - b000037 Track E (P1-1) regression suite
 *
 * Covers:
 *   T1: net_connected=0 && offline_privacy_mode=0 (even with qepo_enabled=true):
 *       - bridge sends UPDATE_NET_STATE(0,0) before CMD_START
 *       - sidecar_runner emits hal2mnl 108 MTK_GPS_POSITION_MODE_STANDALONE (0)
 *       - dnsproxyd blocks DNS with 0 total_queries (qepo_dns_queries==0) and 0 HTTP calls
 *       - gnss_bridge.status records pos_mode=STANDALONE net_connected=0 offline_utc_injected=1
 *   T2: Network recovery (0 -> 1 -> 0):
 *       - switches sidecar hal2mnl 108 back to MTK_GPS_POSITION_MODE_MS_BASED (1)
 *       - resumes EPO download against loopback HTTP mock (72B aligned EPO.DAT)
 *       - switching back to 0 returns to STANDALONE (0) and pauses EPO
 *   T3: gnss_last_fix.bin atomic 0600 persistence, CRC32/mode/age/coord Fail-Closed checks,
 *       aiding-only INJECT_LOCATION (NEVER spoofed as EVT_LOCATION to client),
 *       and real 3D Fix persistence E2E via bridge
 *   T4: dijun_location_engine hw.gnssFeed validation (rejects null-island/out-of-range/acc>30m),
 *       real AP cache persistence, offlineOnly hit vs non-matching AP miss (never spoofs last_hw_gnss),
 *       and redacted location_engine.status check
 *   T5: Bridge -> dijun_location_engine live hw.gnssFeed IPC chaining (hw_feed_engine_cnt==1, hw_feeds==1)
 *   T6: Global fd_delta == 0
 *
 * Args: <tmp_dir> <host_bridge_bin> <host_runner_bin>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include "../dijun_agnss_proxy.h"
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int  mfd;
    int  sfd;
    char slave_path[128];
} MockAgnssPtyE;

static int mock_agnss_pty_e_open(MockAgnssPtyE *p) {
    memset(p, 0, sizeof(*p));
    p->mfd = -1;
    p->sfd = -1;
    int mfd = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (mfd < 0) return -1;
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0 ||
        ptsname_r(mfd, p->slave_path, sizeof(p->slave_path)) != 0) {
        close(mfd);
        return -1;
    }
    int sfd = open(p->slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (sfd < 0) {
        close(mfd);
        return -1;
    }
    struct termios tio;
    if (tcgetattr(sfd, &tio) == 0) {
        cfmakeraw(&tio);
        (void)tcsetattr(sfd, TCSANOW, &tio);
    }
    p->mfd = mfd;
    p->sfd = sfd;
    return 0;
}

static void mock_agnss_pty_e_close(MockAgnssPtyE *p) {
    if (!p) return;
    if (p->sfd >= 0) { close(p->sfd); p->sfd = -1; }
    if (p->mfd >= 0) { close(p->mfd); p->mfd = -1; }
}

static int mock_agnss_pty_e_send_ready(MockAgnssPtyE *p) {
    if (!p || p->mfd < 0) return -1;
    uint8_t frm[12];
    uint32_t sz = 8u;
    int32_t proto = DIJUN_AGNSS_PROTO_REQ;
    int32_t mid = DIJUN_AGNSS_REQ_AGPS_READY;
    memcpy(frm + 0, &sz, 4);
    memcpy(frm + 4, &proto, 4);
    memcpy(frm + 8, &mid, 4);
    if (write(p->mfd, frm, sizeof(frm)) != (ssize_t)sizeof(frm)) return -1;
    uint8_t rbuf[128];
    size_t got = 0u;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t end = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL) + 1500ULL;
    while (got < 12u) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
        if (now >= end) return -1;
        struct pollfd pfd = { .fd = p->mfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, (int)(end - now)) <= 0) return -1;
        ssize_t n = read(p->mfd, rbuf + got, sizeof(rbuf) - got);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            return -1;
        }
        got += (size_t)n;
    }
    int32_t rproto = 0, rmid = 0;
    memcpy(&rproto, rbuf + 4, 4);
    memcpy(&rmid, rbuf + 8, 4);
    return (rproto == DIJUN_AGNSS_PROTO_RESP && rmid == DIJUN_AGNSS_RESP_PROXY_READY) ? 0 : -1;
}

#define DIJUN_GNSS_BRIDGE_NO_MAIN
#include "../dijun_gnss_bridge.c"
#undef DIJUN_GNSS_BRIDGE_NO_MAIN
#include "../dijun_mtk_mnl_proto.h"
#include "../../../location-stack/engine/dijun_location_engine.h"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                            \
    do {                                                                             \
        if (cond) {                                                                  \
            atomic_fetch_add(&g_pass, 1);                                            \
        } else {                                                                     \
            atomic_fetch_add(&g_fail, 1);                                            \
            fprintf(stderr, "[TRACK_E_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg);  \
        }                                                                            \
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
    return cnt - 1;
}

static void rm_tree(const char *path)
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
        char child[512];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        rm_tree(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static int write_text_file(const char *path, const char *txt, mode_t mode)
{
    (void)unlink(path);
    mode_t old = umask((mode_t)(0777 & ~mode));
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t wn = write(fd, txt, len);
    int rc = (wn == (ssize_t)len) ? 0 : -1;
    close(fd);
    return rc;
}

static int write_bytes_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    (void)unlink(path);
    mode_t old = umask((mode_t)(0777 & ~mode));
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old);
    if (fd < 0) return -1;
    ssize_t wn = write(fd, buf, len);
    int rc = (wn == (ssize_t)len) ? 0 : -1;
    close(fd);
    return rc;
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t rn = read(fd, buf, cap - 1u);
    close(fd);
    if (rn < 0) return -1;
    buf[rn] = '\0';
    return (int)rn;
}

static int read_exact_tmo(int fd, void *buf, size_t len, int tmo_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    uint64_t end = monotonic_ms() + (uint64_t)tmo_ms;
    while (got < len) {
        uint64_t now = monotonic_ms();
        if (now >= end) return -ETIMEDOUT;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(end - now));
        if (pr <= 0) return (pr == 0) ? -ETIMEDOUT : -errno;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -ECONNRESET;
        }
        got += (size_t)n;
    }
    return 0;
}

static int send_gnss_frame(int fd, uint16_t msg_type, const void *pay, uint32_t plen)
{
    DijunGnssFrameHdr hdr = {
        .magic       = DIJUN_GNSS_WIRE_MAGIC,
        .version     = DIJUN_GNSS_WIRE_VERSION,
        .msg_type    = msg_type,
        .payload_len = plen,
        .reserved    = 0u,
    };
    if (send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) return -1;
    if (plen > 0u && pay) {
        if (send(fd, pay, plen, MSG_NOSIGNAL) != (ssize_t)plen) return -1;
    }
    return 0;
}

static int recv_gnss_frame(int fd, DijunGnssFrameHdr *hdr, uint8_t *pay, size_t cap, int tmo_ms)
{
    if (read_exact_tmo(fd, hdr, sizeof(*hdr), tmo_ms) != 0) return -1;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->version != DIJUN_GNSS_WIRE_VERSION) return -1;
    if (hdr->payload_len > cap) return -1;
    if (hdr->payload_len > 0u) {
        if (read_exact_tmo(fd, pay, hdr->payload_len, tmo_ms) != 0) return -1;
    }
    return 0;
}

static int connect_unix_retry(const char *path, int max_tries)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int bind_abstract_dgram_test(const char *name)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(name);
    if (nlen + 1u > sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path + 1, name, nlen);
    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)(sizeof(addr))) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int recv_hal2mnl_cmd(int fd, int32_t *out_cmd, uint8_t *buf, size_t cap,
                            size_t *out_len, int tmo_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, tmo_ms);
    if (pr <= 0) return -1;
    ssize_t rn = recv(fd, buf, cap, 0);
    if (rn < 8) return -1;
    size_t off = 0u;
    int32_t ver = 0;
    if (mtk_get_int(buf, (size_t)rn, &off, &ver) != 0 ||
        mtk_get_int(buf, (size_t)rn, &off, out_cmd) != 0) {
        return -1;
    }
    *out_len = (size_t)rn;
    return 0;
}

typedef struct {
    int         lfd;
    int         port;
    atomic_int  stop;
    atomic_int  epo_hits;
    atomic_int  total_hits;
    pthread_t   tid;
} MockHttpSrv;

static void *mock_http_thread(void *arg)
{
    MockHttpSrv *s = (MockHttpSrv *)arg;
    uint8_t epo_body[72 * 4];
    memset(epo_body, 0x5A, sizeof(epo_body));
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
        if (pr <= 0) continue;
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) continue;
        char req[1024];
        ssize_t rn = recv(cfd, req, sizeof(req) - 1u, 0);
        if (rn > 0) {
            req[rn] = '\0';
            atomic_fetch_add(&s->total_hits, 1);
            if (strstr(req, "EPO.DAT") != NULL) {
                atomic_fetch_add(&s->epo_hits, 1);
                char hdr[256];
                int hn = snprintf(hdr, sizeof(hdr),
                                  "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                                  sizeof(epo_body));
                ssize_t w1 = send(cfd, hdr, (size_t)hn, MSG_NOSIGNAL);
                ssize_t w2 = send(cfd, epo_body, sizeof(epo_body), MSG_NOSIGNAL);
                (void)w1;
                (void)w2;
            } else {
                const char *nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                ssize_t w1 = send(cfd, nf, strlen(nf), MSG_NOSIGNAL);
                (void)w1;
            }
        }
        close(cfd);
    }
    return NULL;
}

static int mock_http_start(MockHttpSrv *s)
{
    memset(s, 0, sizeof(*s));
    s->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(s->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port        = 0;
    if (bind(s->lfd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 ||
        listen(s->lfd, 8) != 0) {
        close(s->lfd);
        return -1;
    }
    socklen_t sl = sizeof(sin);
    if (getsockname(s->lfd, (struct sockaddr *)&sin, &sl) != 0) {
        close(s->lfd);
        return -1;
    }
    s->port = (int)ntohs(sin.sin_port);
    return pthread_create(&s->tid, NULL, mock_http_thread, s) == 0 ? 0 : -1;
}

static void mock_http_stop(MockHttpSrv *s)
{
    atomic_store(&s->stop, 1);
    pthread_join(s->tid, NULL);
    close(s->lfd);
}

static int query_dnsproxyd_once(const char *sock_path, const char *req_str, char *resp4)
{
    int fd = connect_unix_retry(sock_path, 40);
    if (fd < 0) return -1;
    size_t len = strlen(req_str) + 1u;
    if (send(fd, req_str, len, MSG_NOSIGNAL) != (ssize_t)len) {
        close(fd);
        return -1;
    }
    uint8_t buf[8];
    int rc = read_exact_tmo(fd, buf, sizeof(buf), 1000);
    close(fd);
    if (rc != 0) return -1;
    memcpy(resp4, buf, 4u);
    return 0;
}

typedef struct {
    atomic_int offline_calls;
} MockLocHttp;

static int loc_mock_http_offline(const char *url, const char *post_body,
                                 const char *ct, uint32_t timeout_ms,
                                 dijun_loc_http_rsp_t *rsp, void *ctx)
{
    (void)url;
    (void)post_body;
    (void)ct;
    (void)timeout_ms;
    (void)rsp;
    MockLocHttp *m = (MockLocHttp *)ctx;
    atomic_fetch_add(&m->offline_calls, 1);
    return -EHOSTUNREACH;
}

static void test_t3_last_fix_unit_fail_closed(const char *tmp_dir)
{
    char p[320];
    snprintf(p, sizeof(p), "%s/unit_last_fix.bin", tmp_dir);
    int64_t now_utc = realtime_ms();
    TCHECK(dijun_gnss_utc_time_is_valid(DIJUN_GNSS_MIN_VALID_UTC_MS) == 1, "UTC min 2025-01-01 valid");
    TCHECK(dijun_gnss_utc_time_is_valid(DIJUN_GNSS_MIN_VALID_UTC_MS - 1LL) == 0, "UTC 2024-12-31 invalid");
    TCHECK(dijun_gnss_utc_time_is_valid(DIJUN_GNSS_MAX_VALID_UTC_MS) == 0, "UTC 2100-01-01 invalid");
    TCHECK(dijun_gnss_utc_time_is_valid(now_utc) == 1, "host UTC valid");

    DijunGnssLastFixRec rec;
    memset(&rec, 0, sizeof(rec));
    rec.flags      = DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT;
    rec.utc_ms     = now_utc - 60000LL;
    rec.latitude   = 39.904211;
    rec.longitude  = 116.407412;
    rec.altitude_m = 48.5;
    rec.accuracy_m = 6.2f;
    rec.sv_used    = 7u;

    TCHECK(bridge_last_fix_save_atomic(p, &rec) == 0, "save valid last_fix.bin");
    struct stat st;
    TCHECK(lstat(p, &st) == 0 && S_ISREG(st.st_mode) &&
           (st.st_mode & 0777) == 0600 &&
           st.st_size == (off_t)sizeof(DijunGnssLastFixRec),
           "last_fix.bin exact 0600 and 60 bytes");

    DijunGnssLastFixRec loaded;
    TCHECK(bridge_last_fix_load_verified(p, now_utc, &loaded) == 0 &&
           fabs(loaded.latitude - rec.latitude) < 1e-6 &&
           fabs(loaded.longitude - rec.longitude) < 1e-6 &&
           loaded.sv_used == 7u,
           "load valid last_fix.bin");

    /* 0640 allowed */
    TCHECK(chmod(p, 0640) == 0 && bridge_last_fix_load_verified(p, now_utc, &loaded) == 0,
           "0640 mode accepted");
    /* 0644 and 0660 rejected */
    TCHECK(chmod(p, 0644) == 0 && bridge_last_fix_load_verified(p, now_utc, &loaded) == -EPERM,
           "0644 mode rejected Fail-Closed");
    TCHECK(chmod(p, 0660) == 0 && bridge_last_fix_load_verified(p, now_utc, &loaded) == -EPERM,
           "0660 mode rejected Fail-Closed");
    TCHECK(chmod(p, 0600) == 0, "restore 0600");

    /* CRC corruption */
    uint8_t raw[sizeof(DijunGnssLastFixRec)];
    int fd = open(p, O_RDONLY);
    TCHECK(fd >= 0 && read(fd, raw, sizeof(raw)) == (ssize_t)sizeof(raw), "read raw rec");
    if (fd >= 0) close(fd);
    raw[24] ^= 0x01u;
    TCHECK(write_bytes_file(p, raw, sizeof(raw), 0600) == 0 &&
           bridge_last_fix_load_verified(p, now_utc, &loaded) == -EBADMSG,
           "corrupted CRC rejected");

    /* Bad magic / version / length */
    raw[24] ^= 0x01u;
    raw[0] ^= 0xFFu;
    TCHECK(write_bytes_file(p, raw, sizeof(raw), 0600) == 0 &&
           bridge_last_fix_load_verified(p, now_utc, &loaded) == -EPROTO,
           "bad magic rejected");
    TCHECK(write_bytes_file(p, raw, sizeof(raw) - 1u, 0600) == 0 &&
           bridge_last_fix_load_verified(p, now_utc, &loaded) == -EPROTO,
           "truncated length rejected");

    /* Symlink rejected */
    char sym[320];
    snprintf(sym, sizeof(sym), "%s/sym_last_fix.bin", tmp_dir);
    (void)unlink(sym);
    TCHECK(bridge_last_fix_save_atomic(p, &rec) == 0 &&
           symlink(p, sym) == 0 &&
           bridge_last_fix_load_verified(sym, now_utc, &loaded) == -ELOOP,
           "symlink rejected Fail-Closed");
    (void)unlink(sym);

    /* Expired (> 7 days) and future timestamp rejected */
    rec.utc_ms = now_utc - DIJUN_GNSS_LAST_FIX_MAX_AGE_MS - 1000LL;
    TCHECK(bridge_last_fix_save_atomic(p, &rec) == 0 &&
           bridge_last_fix_load_verified(p, now_utc, &loaded) == -ESTALE,
           "expired (>7d) rejected");
    rec.utc_ms = now_utc + 10000LL;
    TCHECK(bridge_last_fix_save_atomic(p, &rec) == 0 &&
           bridge_last_fix_load_verified(p, now_utc, &loaded) == -ESTALE,
           "future timestamp rejected");
    /* Invalid RTC on load */
    rec.utc_ms = now_utc - 1000LL;
    TCHECK(bridge_last_fix_save_atomic(p, &rec) == 0 &&
           bridge_last_fix_load_verified(p, DIJUN_GNSS_MIN_VALID_UTC_MS - 5000LL, &loaded) == -ERANGE,
           "invalid RTC rejected on load");

    /* Null-island / out-of-range / NaN / bad accuracy rejected on save */
    DijunGnssLastFixRec bad = rec;
    bad.latitude = 0.0; bad.longitude = 0.0;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "null-island rejected");
    bad = rec; bad.latitude = 91.0;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "lat>90 rejected");
    bad = rec; bad.longitude = -181.0;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "lon<-180 rejected");
    bad = rec; bad.accuracy_m = 0.0f;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "acc=0 rejected");
    bad = rec; bad.accuracy_m = 5001.0f;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "acc>5000 rejected");
    bad = rec; bad.latitude = NAN;
    TCHECK(bridge_last_fix_save_atomic(p, &bad) == -EINVAL, "NaN lat rejected");
}

static void *loc_srv_thread_fn(void *arg)
{
    (void)dijun_loc_server_run((dijun_loc_server_t *)arg);
    return NULL;
}

static void test_t1_t2_t3_t5_e2e(const char *tmp_dir, const char *bridge_bin, const char *runner_bin)
{
    char dir[256];
    snprintf(dir, sizeof(dir), "%s/e2e", tmp_dir);
    mkdir(dir, 0700);

    char loc_sock[104], br_sock[104], sc_sock[104], dns_sock[104];
    char net_p[256], priv_p[256], lf_p[256], nlp_p[256], st_p[256], log_p[256];
    char epo_p[256], epo_m1[256], epo_m2[256], data_dir[256], wifi_p[256], ap_p[256], lst_p[256], vault_p[256], ready_p[256];
    char hal_name[64], mnl_name[64];

    snprintf(loc_sock, sizeof(loc_sock), "%s/loc.sock", dir);
    snprintf(br_sock, sizeof(br_sock), "%s/br.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(dns_sock, sizeof(dns_sock), "%s/dns.sock", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.state", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/gnss_last_fix.bin", dir);
    snprintf(nlp_p, sizeof(nlp_p), "%s/nlp.json", dir);
    snprintf(st_p, sizeof(st_p), "%s/gnss_bridge.status", dir);
    snprintf(log_p, sizeof(log_p), "%s/gnss_bridge.log", dir);
    snprintf(epo_p, sizeof(epo_p), "%s/EPO.DAT", dir);
    snprintf(epo_m1, sizeof(epo_m1), "%s/m1_EPO.DAT", dir);
    snprintf(epo_m2, sizeof(epo_m2), "%s/m2_EPO.DAT", dir);
    snprintf(data_dir, sizeof(data_dir), "%s/sc_data", dir);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_scan.txt", dir);
    snprintf(ap_p, sizeof(ap_p), "%s/loc_ap_cache.json", dir);
    snprintf(lst_p, sizeof(lst_p), "%s/location_engine.status", dir);
    snprintf(vault_p, sizeof(vault_p), "%s/empty_keys.json", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready.txt", dir);
    snprintf(hal_name, sizeof(hal_name), "dijun_te_hal_%d", (int)getpid());
    snprintf(mnl_name, sizeof(mnl_name), "dijun_te_mnl_%d", (int)getpid());
    mkdir(data_dir, 0700);

    TCHECK(write_text_file(net_p, "0\n", 0644) == 0, "init net=0");
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "init priv=0");
    TCHECK(write_text_file(ready_p, "ready=1\n", 0644) == 0, "init sap_ready=1");
    MockAgnssPtyE apty;
    TCHECK(mock_agnss_pty_e_open(&apty) == 0, "open mock AGNSS PTY");
    TCHECK(write_text_file(wifi_p, "10:22:33:44:55:01,-52,5180,HomeLab\n10:22:33:44:55:02,-61,2412,OfficeNet\n", 0644) == 0,
           "write wifi_scan.txt");
    TCHECK(write_text_file(vault_p, "{\"beacondb_enabled\":false,\"offline_privacy_mode\":false}\n", 0600) == 0,
           "write empty vault");

    /* Seed valid last_fix.bin (10 min old) */
    int64_t now_utc = realtime_ms();
    DijunGnssLastFixRec seed;
    memset(&seed, 0, sizeof(seed));
    seed.flags      = DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT;
    seed.utc_ms     = now_utc - 600000LL;
    seed.latitude   = 31.230416;
    seed.longitude  = 121.473701;
    seed.altitude_m = 18.0;
    seed.accuracy_m = 8.0f;
    seed.sv_used    = 6u;
    TCHECK(bridge_last_fix_save_atomic(lf_p, &seed) == 0, "seed last_fix.bin");

    MockHttpSrv http;
    TCHECK(mock_http_start(&http) == 0, "start loopback HTTP mock");

    char nlp_cfg[1536];
    snprintf(nlp_cfg, sizeof(nlp_cfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":true,\"inject_agps_ref_loc\":true,\"nlp_emit_hw_location\":false,"
             "\"nlp_fallback_delay_ms\":5000,\"qepo_enabled\":true,\"qepo_interval_ms\":21600000,"
             "\"qepo_primary_url\":\"http://127.0.0.1:%d/EPO.DAT\","
             "\"qepo_fallback_url\":\"http://127.0.0.1:%d/EPO.DAT\","
             "\"epo_output_path\":\"%s\",\"epo_mirror_path\":\"%s\",\"epo_gps_mirror_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"cache_path\":\"%s/l1.json\",\"anchor_path\":\"%s/anc.json\","
             "\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s/no_cell.txt\","
             "\"geolocate_scheme\":\"http\",\"geolocate_host\":\"127.0.0.1\",\"geolocate_port\":%d,"
             "\"fallback_scheme\":\"http\",\"fallback_host\":\"127.0.0.1\",\"fallback_port\":%d}\n",
             http.port, http.port, epo_p, epo_m1, epo_m2, priv_p, dir, dir, wifi_p, dir, http.port, http.port);
    TCHECK(write_text_file(nlp_p, nlp_cfg, 0644) == 0, "write nlp.json");

    /* Start in-process dijun_location_engine server for T5 chaining */
    MockLocHttp loc_http;
    atomic_init(&loc_http.offline_calls, 0);
    dijun_loc_cfg_t lcfg;
    dijun_loc_cfg_defaults(&lcfg);
    snprintf(lcfg.vault_path, sizeof(lcfg.vault_path), "%s", vault_p);
    snprintf(lcfg.anon_id_path, sizeof(lcfg.anon_id_path), "%s/anon.json", dir);
    snprintf(lcfg.sock_path, sizeof(lcfg.sock_path), "%s", loc_sock);
    snprintf(lcfg.wifi_scan_path, sizeof(lcfg.wifi_scan_path), "%s", wifi_p);
    snprintf(lcfg.cell_info_path, sizeof(lcfg.cell_info_path), "%s/no_cell.txt", dir);
    snprintf(lcfg.ap_cache_path, sizeof(lcfg.ap_cache_path), "%s", ap_p);
    snprintf(lcfg.status_path, sizeof(lcfg.status_path), "%s", lst_p);
    lcfg.disable_nl80211 = 1;
    lcfg.http_fn = loc_mock_http_offline;
    lcfg.http_ctx = &loc_http;
    int llfd = dijun_loc_bind_unix_socket(loc_sock, 0600);
    TCHECK(llfd >= 0, "bind location_engine socket");
    dijun_loc_server_t *lsrv = dijun_loc_server_create(&lcfg, llfd, 1);
    TCHECK(lsrv != NULL, "create location_engine server");
    pthread_t loc_tid;
    int loc_started = (lsrv && pthread_create(&loc_tid, NULL, loc_srv_thread_fn, lsrv) == 0) ? 1 : 0;
    TCHECK(loc_started == 1, "start location_engine thread");

    int h2m_fd = bind_abstract_dgram_test(hal_name);
    TCHECK(h2m_fd >= 0, "bind mock hal2mnl dgram");

    pid_t rpid = fork();
    if (rpid == 0) {
        char *argv_r[] = {
            (char *)runner_bin, "--socket", sc_sock, "--data-dir", data_dir,
            "--hal2mnl", hal_name, "--mnl2hal", mnl_name, "--no-spawn", "--allow-self-uid", NULL
        };
        execv(runner_bin, argv_r);
        _exit(127);
    }
    TCHECK(rpid > 0, "fork sidecar_runner");

    pid_t bpid = fork();
    if (bpid == 0) {
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", data_dir, 1);
        setenv("DIJUN_GNSS_NET_RECHECK_MS", "100", 1);
        setenv("DIJUN_GNSS_EPO_RETRY_MS", "100", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        char *argv_b[] = {
            (char *)bridge_bin, "--socket", br_sock, "--sidecar-sock", sc_sock,
            "--dnsproxyd-sock", dns_sock, "--loc-engine-sock", loc_sock,
            "--nlp-config", nlp_p, "--allow-self-uid", NULL
        };
        execv(bridge_bin, argv_b);
        _exit(127);
    }
    TCHECK(bpid > 0, "fork gnss_bridge");

    int cfd = connect_unix_retry(br_sock, 80);
    TCHECK(cfd >= 0, "connect gnss_bridge");

    /* T1: CMD_ENABLE + AGPS_READY + CMD_START with net=0, priv=0, qepo_enabled=true */
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send ENABLE");
    TCHECK(mock_agnss_pty_e_send_ready(&apty) == 0, "mock AGNSS agpsReady acked");
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send START");

    int got_mode_standalone = 0, got_501_zero = 0, got_502_zero = 0;
    int got_105_utc = 0, got_106_last_fix = 0;
    double inj_lat = 0.0, inj_lon = 0.0;
    float inj_acc = 0.0f;
    uint8_t dgram[512];
    int32_t dcmd = 0;
    size_t dlen = 0u;
    uint64_t deadline = monotonic_ms() + 1500ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) != 0) {
            if (got_mode_standalone && got_501_zero && got_502_zero && got_105_utc && got_106_last_fix) break;
            continue;
        }
        if (dcmd == MTK_HAL2MNL_UPDATE_NETWORK_STATE) {
            size_t o = 8u; int64_t nh = -1; uint8_t ic = 9u;
            if (mtk_get_long(dgram, dlen, &o, &nh) == 0 && mtk_get_byte(dgram, dlen, &o, &ic) == 0 &&
                nh == 0LL && ic == 0u) got_501_zero = 1;
        } else if (dcmd == MTK_HAL2MNL_UPDATE_NETWORK_AVAIL) {
            size_t o = 8u; int32_t av = 9;
            if (mtk_get_int(dgram, dlen, &o, &av) == 0 && av == 0) got_502_zero = 1;
        } else if (dcmd == MTK_HAL2MNL_GPS_SET_POSITION_MODE) {
            size_t o = 8u; int32_t pm = -1;
            if (mtk_get_int(dgram, dlen, &o, &pm) == 0 && pm == MTK_GPS_POSITION_MODE_STANDALONE) {
                got_mode_standalone = 1;
            }
        } else if (dcmd == MTK_HAL2MNL_INJECT_TIME) {
            got_105_utc = 1;
        } else if (dcmd == MTK_HAL2MNL_INJECT_LOCATION) {
            if (dlen >= 28u) {
                double la = 0.0, lo = 0.0; float ac = 0.0f;
                memcpy(&la, dgram + 8u, sizeof(la));
                memcpy(&lo, dgram + 16u, sizeof(lo));
                memcpy(&ac, dgram + 24u, sizeof(ac));
                got_106_last_fix = 1;
                inj_lat = la; inj_lon = lo; inj_acc = ac;
            }
        }
        if (got_mode_standalone && got_501_zero && got_502_zero && got_105_utc && got_106_last_fix) break;
    }
    TCHECK(got_501_zero == 1 && got_502_zero == 1, "T1: net=0 emitted hal2mnl 501(0)/502(0)");
    TCHECK(got_mode_standalone == 1, "T1: net=0 && priv=0 automatically sent STANDALONE(0)");
    TCHECK(got_105_utc == 1, "T1: valid RTC emitted hal2mnl 105 INJECT_TIME");
    TCHECK(got_106_last_fix == 1 && fabs(inj_lat - seed.latitude) < 1e-6 &&
           fabs(inj_lon - seed.longitude) < 1e-6 && inj_acc >= 100.0f,
           "T3: valid last_fix.bin emitted hal2mnl 106 aiding location");

    /* Probe dnsproxyd while offline -> MUST return 401 and keep qepo_dns_queries == 0 */
    char dresp[5] = {0};
    TCHECK(query_dnsproxyd_once(dns_sock, "getaddrinfo epodownload.mediatek.com 443 0 0 1 0 0", dresp) == 0 &&
           strncmp(dresp, "401", 3) == 0,
           "T1: dnsproxyd short-circuited offline DNS with 401");

    /* Drain client_fd for 600ms: MUST receive ZERO spoofed EVT_LOCATION frames! */
    int spoofed_loc = 0;
    uint64_t wait_end = monotonic_ms() + 600ULL;
    while (monotonic_ms() < wait_end) {
        DijunGnssFrameHdr h;
        uint8_t pay[4096];
        if (recv_gnss_frame(cfd, &h, pay, sizeof(pay), 80) == 0 &&
            h.msg_type == DIJUN_GNSS_EVT_LOCATION) {
            spoofed_loc++;
        }
    }
    TCHECK(spoofed_loc == 0, "T3: NEVER spoof last_fix.bin as EVT_LOCATION to client");
    TCHECK(atomic_load(&http.total_hits) == 0, "T1: 0 HTTP/EPO requests while net_connected=0");
    TCHECK(atomic_load(&loc_http.offline_calls) == 0, "T1: 0 location_engine HTTP calls while offline");

    char stbuf[2048] = {0};
    TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0, "T1: read gnss_bridge.status");
    TCHECK(strstr(stbuf, "pos_mode=STANDALONE") != NULL &&
           strstr(stbuf, "net_connected=0") != NULL &&
           strstr(stbuf, "qepo_dns_queries=0") != NULL &&
           strstr(stbuf, "offline_utc_injected=1") != NULL &&
           strstr(stbuf, "last_fix_injected=1") != NULL,
           "T1/T3: status reports STANDALONE, net=0, qepo_dns=0, utc=1, last_fix=1");

    /* T2: Restore network (0 -> 1) -> MUST switch to MS_BASED(1) and fetch EPO.DAT */
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T2: flip net=1");
    int got_mode_msbased = 0, got_501_one = 0;
    deadline = monotonic_ms() + 2000ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) == 0) {
            if (dcmd == MTK_HAL2MNL_UPDATE_NETWORK_STATE) {
                size_t o = 8u; int64_t nh = -1; uint8_t ic = 0u;
                if (mtk_get_long(dgram, dlen, &o, &nh) == 0 && mtk_get_byte(dgram, dlen, &o, &ic) == 0 &&
                    nh == 0LL && ic == 1u) got_501_one = 1;
            } else if (dcmd == MTK_HAL2MNL_GPS_SET_POSITION_MODE) {
                size_t o = 8u; int32_t pm = -1;
                if (mtk_get_int(dgram, dlen, &o, &pm) == 0 && pm == MTK_GPS_POSITION_MODE_MS_BASED) {
                    got_mode_msbased = 1;
                }
            }
        }
        if (got_mode_msbased && got_501_one && atomic_load(&http.epo_hits) >= 1) break;
    }
    TCHECK(got_501_one == 1 && got_mode_msbased == 1,
           "T2: network recovery switched back to hal2mnl 501(1) + MS_BASED(1)");
    TCHECK(atomic_load(&http.epo_hits) >= 1, "T2: network recovery resumed EPO download");
    usleep(150000);
    TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
           strstr(stbuf, "pos_mode=MS_BASED") != NULL &&
           strstr(stbuf, "net_connected=1") != NULL,
           "T2: status updated to MS_BASED net_connected=1");

    /* T5: Real hardware 3D Fix arriving from Sidecar persists gnss_last_fix.bin AND feeds location_engine */
    (void)unlink(lf_p);
    int mnl_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    TCHECK(mnl_fd >= 0, "open mnl2hal sender");
    struct sockaddr_un maddr;
    memset(&maddr, 0, sizeof(maddr));
    maddr.sun_family = AF_UNIX;
    memcpy(maddr.sun_path + 1, mnl_name, strlen(mnl_name));

    /* Send SV status (8 open-sky SVs used in fix, CN0=38..45 -> top4>=38, avg>=32)
     * followed by 3 consecutive stable 3D LOCATION epochs (acc=4.2m, jump<5m) */
    MtkGnssSvInfoWire svw;
    memset(&svw, 0, sizeof(svw));
    svw.num_svs = 8;
    for (int i = 0; i < 8; ++i) {
        svw.sv_list[i].svid = (int16_t)(i + 1);
        svw.sv_list[i].constellation = OHOS_GNSS_CONSTELLATION_GPS;
        svw.sv_list[i].c_n0_dbhz = 38.0f + (float)i;
        svw.sv_list[i].elevation = 45.0f;
        svw.sv_list[i].azimuth = (float)(i * 45);
        svw.sv_list[i].carrier_frequency = DIJUN_GNSS_FREQ_GPS_L1_HZ;
        svw.sv_list[i].flags = 0x0Du;
    }
    uint8_t spkt[sizeof(MtkGnssSvInfoWire) + 32];
    size_t soff = 0u;
    mtk_put_int(spkt, sizeof(spkt), &soff, 1);
    mtk_put_int(spkt, sizeof(spkt), &soff, MTK_MNL2HAL_GPS_SV);
    mtk_put_binary(spkt, sizeof(spkt), &soff, &svw, sizeof(svw));
    ssize_t sn1 = sendto(mnl_fd, spkt, soff, 0, (const struct sockaddr *)&maddr, sizeof(maddr));
    TCHECK(sn1 == (ssize_t)soff, "send mnl2hal SV(8)");
    /* Wait until bridge processes SV(8) before pacing the 3 open-sky epochs */
    {
        uint64_t sv_dl = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < sv_dl) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd, &hdr, pay, sizeof(pay), 50) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) {
                break;
            }
        }
        usleep(30000);
    }

    for (int ep = 0; ep < 3; ++ep) {
        MtkGpsLocationWire mloc;
        memset(&mloc, 0, sizeof(mloc));
        mloc.flags = 0x1Fu | OHOS_LOC_ALTITUDE_VALID;
        mloc.lat = 39.904210 + (double)ep * 0.00001; /* ~1.1m per epoch (<5.0m) */
        mloc.lng = 116.407420;
        mloc.alt = 52.0;
        mloc.h_accuracy = 4.2f;
        mloc.v_accuracy = 6.5f;
        mloc.timestamp  = realtime_ms();
        uint8_t lpkt[sizeof(MtkGpsLocationWire) + 32];
        size_t loff = 0u;
        mtk_put_int(lpkt, sizeof(lpkt), &loff, 1);
        mtk_put_int(lpkt, sizeof(lpkt), &loff, MTK_MNL2HAL_LOCATION);
        mtk_put_binary(lpkt, sizeof(lpkt), &loff, &mloc, sizeof(mloc));
        ssize_t sn2 = sendto(mnl_fd, lpkt, loff, 0, (const struct sockaddr *)&maddr, sizeof(maddr));
        TCHECK(sn2 == (ssize_t)loff, "send mnl2hal 3D LOCATION epoch");
        uint64_t ep_dl = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < ep_dl) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd, &hdr, pay, sizeof(pay), 50) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                break;
            }
        }
        usleep(30000);
    }
    close(mnl_fd);

    int saved_ok = 0, feed_ok = 0;
    deadline = monotonic_ms() + 1500ULL;
    while (monotonic_ms() < deadline) {
        DijunGnssLastFixRec lf_new;
        if (bridge_last_fix_load_verified(lf_p, realtime_ms(), &lf_new) == 0 &&
            fabs(lf_new.latitude - 39.904210) < 1e-4 &&
            lf_new.sv_used == 8u) {
            saved_ok = 1;
        }
        if (read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
            strstr(stbuf, "hw_feed_engine_cnt=1") != NULL) {
            feed_ok = 1;
        }
        if (saved_ok && feed_ok) break;
        usleep(40000);
    }
    TCHECK(saved_ok == 1, "T3: real HW 3D Fix persisted valid 0600 gnss_last_fix.bin");
    TCHECK(feed_ok == 1, "T5: bridge chained HW 3D Fix to dijun_location_engine (hw_feed_engine_cnt=1)");

    char lst_buf[1024] = {0};
    TCHECK(read_text_file(lst_p, lst_buf, sizeof(lst_buf)) > 0 &&
           strstr(lst_buf, "hw_feeds=1") != NULL &&
           strstr(lst_buf, "ap_cache=2") != NULL,
           "T5: location_engine.status reflects hw_feeds=1 ap_cache=2");

    close(cfd);
    kill(bpid, SIGTERM);
    kill(rpid, SIGTERM);
    int wst = 0;
    (void)waitpid(bpid, &wst, 0);
    (void)waitpid(rpid, &wst, 0);
    mock_agnss_pty_e_close(&apty);
    close(h2m_fd);
    if (lsrv) {
        dijun_loc_server_stop(lsrv);
        if (loc_started) pthread_join(loc_tid, NULL);
        dijun_loc_server_destroy(lsrv);
    }
    mock_http_stop(&http);
}

static void test_t4_location_engine_offline_and_hw_feed(const char *tmp_dir)
{
    char dir[256], vault_p[280], ap_p[280], st_p[280];
    snprintf(dir, sizeof(dir), "%s/loc_eng", tmp_dir);
    mkdir(dir, 0700);
    snprintf(vault_p, sizeof(vault_p), "%s/keys.json", dir);
    snprintf(ap_p, sizeof(ap_p), "%s/ap_cache.json", dir);
    snprintf(st_p, sizeof(st_p), "%s/location_engine.status", dir);
    TCHECK(write_text_file(vault_p, "{\"beacondb_enabled\":true,\"offline_privacy_mode\":false}\n", 0600) == 0,
           "T4: write vault");

    MockLocHttp mh;
    atomic_init(&mh.offline_calls, 0);
    dijun_loc_cfg_t cfg;
    dijun_loc_cfg_defaults(&cfg);
    snprintf(cfg.vault_path, sizeof(cfg.vault_path), "%s", vault_p);
    snprintf(cfg.anon_id_path, sizeof(cfg.anon_id_path), "%s/anon.json", dir);
    snprintf(cfg.wifi_scan_path, sizeof(cfg.wifi_scan_path), "%s/no_wifi.txt", dir);
    snprintf(cfg.cell_info_path, sizeof(cfg.cell_info_path), "%s/no_cell.txt", dir);
    snprintf(cfg.ap_cache_path, sizeof(cfg.ap_cache_path), "%s", ap_p);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s", st_p);
    cfg.disable_nl80211 = 1;
    cfg.http_fn = loc_mock_http_offline;
    cfg.http_ctx = &mh;

    dijun_loc_engine_t eng;
    dijun_loc_engine_init(&eng, &cfg);
    (void)dijun_loc_vault_load(&eng);
    char rsp[2048];
    int64_t now_ms = realtime_ms();

    /* 1. Empty cache + offlineOnly -> 3301100 net_offline, 0 HTTP calls */
    int n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"loc.request\",\"params\":{\"aps\":[{\"bssid\":\"10:22:33:44:55:01\",\"rssi\":-55}],\"offlineOnly\":true}}",
        now_ms, 1000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":false") != NULL &&
           strstr(rsp, "3301100") != NULL && strstr(rsp, "net_offline") != NULL &&
           atomic_load(&mh.offline_calls) == 0,
           "T4: offlineOnly cache miss returns 3301100 with 0 HTTP calls");

    /* 2. Negative hw.gnssFeed validations (null-island, lat>90, acc>30m) */
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"hw.gnssFeed\",\"params\":{\"latitude\":0.0,\"longitude\":0.0,\"accuracy\":5.0,"
        "\"aps\":[{\"bssid\":\"10:22:33:44:55:01\",\"rssi\":-55}]}}",
        now_ms, 1100LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":false") != NULL && eng.hw_gnss_feeds == 0U,
           "T4: reject null-island hw.gnssFeed");
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"hw.gnssFeed\",\"params\":{\"latitude\":39.91,\"longitude\":116.41,\"accuracy\":35.0,"
        "\"aps\":[{\"bssid\":\"10:22:33:44:55:01\",\"rssi\":-55}]}}",
        now_ms, 1200LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":false") != NULL && eng.hw_gnss_feeds == 0U,
           "T4: reject coarse acc>30m hw.gnssFeed");
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"hw.gnssFeed\",\"params\":{\"latitude\":95.0,\"longitude\":116.41,\"accuracy\":5.0}}",
        now_ms, 1300LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":false") != NULL && eng.hw_gnss_feeds == 0U,
           "T4: reject lat>90 hw.gnssFeed");

    /* 3. Valid hw.gnssFeed -> learns AP, flushes 0600 ap_cache.json immediately, hw_feeds==1 */
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"hw.gnssFeed\",\"params\":{\"latitude\":39.912345,\"longitude\":116.412345,\"accuracy\":4.5,"
        "\"aps\":[{\"bssid\":\"10:22:33:44:55:01\",\"rssi\":-55},{\"bssid\":\"10:22:33:44:55:02\",\"rssi\":-63}]}}",
        now_ms, 2000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":true") != NULL &&
           strstr(rsp, "\"learned_aps\":2") != NULL && eng.hw_gnss_feeds == 1U,
           "T4: valid hw.gnssFeed learns 2 APs");
    struct stat st;
    TCHECK(lstat(ap_p, &st) == 0 && (st.st_mode & 0777) == 0600,
           "T4: ap_cache.json flushed immediately with exact 0600");

    /* 4. offlineOnly with matching AP -> hits offline_ap with 0 HTTP calls */
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"loc.request\",\"params\":{\"aps\":[{\"bssid\":\"10:22:33:44:55:01\",\"rssi\":-54}],\"offlineOnly\":true}}",
        now_ms + 5000LL, 7000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":true") != NULL &&
           strstr(rsp, "\"provider\":\"offline_ap\"") != NULL &&
           atomic_load(&mh.offline_calls) == 0,
           "T4: offlineOnly matching AP hits offline_ap");

    /* 5. offlineOnly with UNMATCHED AP -> MUST NOT spoof last_hw_gnss! */
    n = dijun_loc_engine_dispatch_ex(&eng,
        "{\"op\":\"loc.request\",\"params\":{\"aps\":[{\"bssid\":\"FE:DC:BA:98:76:54\",\"rssi\":-60}],\"offlineOnly\":true}}",
        now_ms + 6000LL, 8000LL, rsp, sizeof(rsp));
    TCHECK(n > 0 && strstr(rsp, "\"ok\":false") != NULL &&
           strstr(rsp, "3301100") != NULL && strstr(rsp, "net_offline") != NULL,
           "T4: unmatched AP NEVER spoofs last_hw_gnss offline");

    /* 6. Status observability check (zero PII/coords/BSSID) */
    dijun_loc_write_status(&eng);
    char sbuf[1024] = {0};
    TCHECK(read_text_file(st_p, sbuf, sizeof(sbuf)) > 0 &&
           strstr(sbuf, "hw_feeds=1") != NULL &&
           strstr(sbuf, "ap_cache=2") != NULL &&
           strstr(sbuf, "net_connected=0") != NULL &&
           strstr(sbuf, "hw_fix_valid=1") != NULL &&
           strstr(sbuf, "39.91") == NULL &&
           strstr(sbuf, "10:22:33") == NULL,
           "T4: location_engine.status clean and redacted");
    dijun_loc_engine_zero_secrets(&eng);
}

static void test_t7_udp_route_probe_no_env(void)
{
    /* Strictly unset env override to verify real bridge_probe_net_connected() path */
    unsetenv("DIJUN_GNSS_NET_STATE_PATH");

    /* 1. IPv4 routability filter */
    const char *v4_reject[] = {
        "0.0.0.0", "127.0.0.1", "127.255.255.254", "169.254.1.2",
        "224.0.0.1", "255.255.255.255"
    };
    const char *v4_accept[] = {
        "192.168.1.201", "10.10.20.30", "100.64.0.5", "172.16.5.4", "223.5.5.5"
    };
    for (size_t i = 0u; i < sizeof(v4_reject) / sizeof(v4_reject[0]); ++i) {
        struct in_addr a;
        TCHECK(inet_pton(AF_INET, v4_reject[i], &a) == 1 &&
               bridge_ipv4_addr_is_routable(&a) == 0,
               "T7: IPv4 filter rejects non-routable/loopback");
    }
    for (size_t i = 0u; i < sizeof(v4_accept) / sizeof(v4_accept[0]); ++i) {
        struct in_addr a;
        TCHECK(inet_pton(AF_INET, v4_accept[i], &a) == 1 &&
               bridge_ipv4_addr_is_routable(&a) == 1,
               "T7: IPv4 filter accepts unicast routable");
    }
    TCHECK(bridge_ipv4_addr_is_routable(NULL) == 0, "T7: IPv4 NULL rejected");

    /* 2. IPv6 routability filter */
    const char *v6_reject[] = { "::", "::1", "fe80::1", "febf::1234", "ff02::1" };
    const char *v6_accept[] = { "2409:8a62:ad2c:2581::1", "2400:3200::1", "2001:db8::1" };
    for (size_t i = 0u; i < sizeof(v6_reject) / sizeof(v6_reject[0]); ++i) {
        struct in6_addr a6;
        TCHECK(inet_pton(AF_INET6, v6_reject[i], &a6) == 1 &&
               bridge_ipv6_addr_is_routable(&a6) == 0,
               "T7: IPv6 filter rejects ::/::1/fe80::/ff00::");
    }
    for (size_t i = 0u; i < sizeof(v6_accept) / sizeof(v6_accept[0]); ++i) {
        struct in6_addr a6;
        TCHECK(inet_pton(AF_INET6, v6_accept[i], &a6) == 1 &&
               bridge_ipv6_addr_is_routable(&a6) == 1,
               "T7: IPv6 filter accepts global unicast");
    }
    TCHECK(bridge_ipv6_addr_is_routable(NULL) == 0, "T7: IPv6 NULL rejected");

    /* 3. Invalid targets & real kernel loopback rejection */
    struct in_addr src4;
    struct in6_addr src6;
    TCHECK(bridge_probe_udp_route_v4(NULL, 53u, &src4) == 0, "T7: v4 NULL target -> 0");
    TCHECK(bridge_probe_udp_route_v4("not-an-ip", 53u, &src4) == 0, "T7: v4 bad ip -> 0");
    TCHECK(bridge_probe_udp_route_v4("114.114.114.114", 0u, &src4) == 0, "T7: v4 port 0 -> 0");
    TCHECK(bridge_probe_udp_route_v4("127.0.0.1", 53u, &src4) == 0 &&
           (ntohl(src4.s_addr) & 0xFF000000u) == 0x7F000000u,
           "T7: real UDP connect(127.0.0.1:53) returns 0 (loopback filtered)");
    TCHECK(bridge_probe_udp_route_v4("0.0.0.0", 53u, &src4) == 0,
           "T7: real UDP connect(0.0.0.0:53) returns 0");
    TCHECK(bridge_probe_udp_route_v6("not-an-ip6", 53u, &src6) == 0, "T7: v6 bad ip -> 0");
    TCHECK(bridge_probe_udp_route_v6("::1", 53u, &src6) == 0,
           "T7: real UDP connect(::1:53) returns 0 (loopback filtered)");

    /* 4. Zero-packet verification against real local IPv4 & IPv6 UDP listeners */
    int lfd4 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    TCHECK(lfd4 >= 0, "T7: create loopback IPv4 UDP listener");
    if (lfd4 >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0u;
        socklen_t slen = (socklen_t)sizeof(sin);
        TCHECK(bind(lfd4, (const struct sockaddr *)&sin, sizeof(sin)) == 0 &&
               getsockname(lfd4, (struct sockaddr *)&sin, &slen) == 0,
               "T7: bind loopback IPv4 UDP listener");
        uint16_t port4 = ntohs(sin.sin_port);
        for (int i = 0; i < 8; ++i) {
            TCHECK(bridge_probe_udp_route_v4("127.0.0.1", port4, NULL) == 0,
                   "T7: v4 zero-packet probe to listener returns 0");
        }
        struct pollfd pfd4 = { .fd = lfd4, .events = POLLIN, .revents = 0 };
        TCHECK(poll(&pfd4, 1, 30) == 0, "T7: IPv4 UDP connect() emitted strictly 0 packets");
        close(lfd4);
    }
    int lfd6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (lfd6 >= 0) {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr = in6addr_loopback;
        sin6.sin6_port = 0u;
        socklen_t slen6 = (socklen_t)sizeof(sin6);
        if (bind(lfd6, (const struct sockaddr *)&sin6, sizeof(sin6)) == 0 &&
            getsockname(lfd6, (struct sockaddr *)&sin6, &slen6) == 0) {
            uint16_t port6 = ntohs(sin6.sin6_port);
            for (int i = 0; i < 8; ++i) {
                TCHECK(bridge_probe_udp_route_v6("::1", port6, NULL) == 0,
                       "T7: v6 zero-packet probe to listener returns 0");
            }
            struct pollfd pfd6 = { .fd = lfd6, .events = POLLIN, .revents = 0 };
            TCHECK(poll(&pfd6, 1, 30) == 0, "T7: IPv6 UDP connect() emitted strictly 0 packets");
        }
        close(lfd6);
    }

    /* 5. Real no-env bridge_probe_net_connected() matches live kernel route state */
    int expected_online =
        (bridge_probe_udp_route_v4("114.114.114.114", 53u, NULL) ||
         bridge_probe_udp_route_v4("8.8.8.8", 53u, NULL) ||
         bridge_probe_udp_route_v6("2400:3200::1", 53u, NULL) ||
         bridge_probe_udp_route_v6("2001:4860:4860::8888", 53u, NULL)) ? 1 : 0;
    int actual_online = bridge_probe_net_connected();
    TCHECK(actual_online == expected_online,
           "T7: no-env bridge_probe_net_connected() matches live UDP route probe");
    printf("[T7_UDP_ROUTE_PROBE] env_bypass=OFF net_connected=%d expected=%d zero_packet=PASS\n",
           actual_online, expected_online);
}

static void test_t8_r7_gnss_boot_ts_monotonic_clamp(const char *tmp_dir,
                                                    const char *bridge_bin,
                                                    const char *runner_bin)
{
    /* 1. Direct unit checks on bridge_clamp_loc_boot_ns() */
    int64_t last_ns = 0LL;
    int64_t base_ns = 500000000000LL; /* 500 s since boot */
    int64_t out_ns = 0LL, age_ms = 0LL;
    /* Normal -210ms pipeline lag -> accepted & clamped to now_ns */
    TCHECK(bridge_clamp_loc_boot_ns(base_ns - 210000000LL, base_ns, &last_ns, &out_ns, &age_ms) == 0 &&
           out_ns == base_ns && last_ns == base_ns && age_ms == 210LL,
           "T8: normal -210ms PVT lag clamped to now_ns (0 negative deltaMs)");
    /* Seriously stale -60s PVT -> MUST BE REJECTED (never laundered to now_ns, last_ns unchanged!) */
    int64_t stale_out = -1LL, stale_age = 0LL;
    TCHECK(bridge_clamp_loc_boot_ns(base_ns - 60000000000LL, base_ns, &last_ns, &stale_out, &stale_age) != 0 &&
           last_ns == base_ns && stale_age == 60000LL,
           "T8: P1-1 -60s stale PVT strictly rejected without advancing last_ns");
    /* Just over 5s cutoff (-5001ms) -> REJECTED; just under (-4900ms) -> ACCEPTED */
    TCHECK(bridge_clamp_loc_boot_ns(base_ns - 5001000000LL, base_ns, &last_ns, &stale_out, &stale_age) != 0 &&
           last_ns == base_ns,
           "T8: P1-1 -5001ms (>5s cap) strictly rejected");
    TCHECK(bridge_clamp_loc_boot_ns(-1000LL, base_ns, &last_ns, &stale_out, &stale_age) != 0 &&
           last_ns == base_ns,
           "T8: P1-1 negative boot_ns strictly rejected");
    /* Regressed -500ms at same now_ns -> accepted & strictly monotonic (+1ns) */
    int64_t c2 = 0LL;
    TCHECK(bridge_clamp_loc_boot_ns(base_ns - 500000000LL, base_ns, &last_ns, &c2, &age_ms) == 0 &&
           c2 == base_ns + 1LL && c2 > out_ns,
           "T8: regressed -500ms timestamp stays strictly monotonic");
    /* Future +60s clock skew -> clamped to now_ns + 10ms */
    int64_t base2_ns = base_ns + 10000000LL;
    int64_t c3 = 0LL;
    TCHECK(bridge_clamp_loc_boot_ns(base2_ns + 60000000000LL, base2_ns, &last_ns, &c3, &age_ms) == 0 &&
           c3 == base2_ns && c3 > c2,
           "T8: future +60s skew clamped to now_ns");
    /* Within 500us window (e.g. -200us) -> accepted as-is, deltaMs >= 0 */
    int64_t base3_ns = base2_ns + 5000000LL;
    int64_t c4 = 0LL;
    TCHECK(bridge_clamp_loc_boot_ns(base3_ns - 200000LL, base3_ns, &last_ns, &c4, &age_ms) == 0 &&
           c4 == base3_ns - 200000LL && c4 > c3,
           "T8: fresh -200us timestamp within 500us window preserved");

    /* 2. E2E runner -> bridge -> client: stale -210ms, regressed -500ms, future +60s */
    char dir[256], sc_sock[280], br_sock[280], dns_sock[280], data_dir[280];
    char net_p[280], lf_p[280], st_p[280], log_p[280], nlp_p[280], ready_p[280];
    char hal_name[64], mnl_name[64];
    snprintf(dir, sizeof(dir), "%s/t8_boot_ts", tmp_dir);
    mkdir(dir, 0700);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(br_sock, sizeof(br_sock), "%s/br.sock", dir);
    snprintf(dns_sock, sizeof(dns_sock), "%s/dns.sock", dir);
    snprintf(data_dir, sizeof(data_dir), "%s/data", dir);
    mkdir(data_dir, 0700);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/last_fix.bin", dir);
    snprintf(st_p, sizeof(st_p), "%s/bridge.status", dir);
    snprintf(log_p, sizeof(log_p), "%s/bridge.log", dir);
    snprintf(nlp_p, sizeof(nlp_p), "%s/nlp.json", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready", dir);
    snprintf(hal_name, sizeof(hal_name), "dijun_t8_h2m_%d", (int)getpid());
    snprintf(mnl_name, sizeof(mnl_name), "dijun_t8_m2h_%d", (int)getpid());

    TCHECK(write_text_file(net_p, "0\n", 0644) == 0, "T8: init net=0");
    TCHECK(write_text_file(ready_p, "ready=1\n", 0644) == 0, "T8: init sap_ready=1");
    TCHECK(write_text_file(nlp_p, "{\"enabled\":false,\"offline_privacy_mode\":true,\"qepo_enabled\":false}\n", 0644) == 0,
           "T8: write disabled nlp.json");
    int h2m_fd = bind_abstract_dgram_test(hal_name);
    TCHECK(h2m_fd >= 0, "T8: bind mock hal2mnl dgram");

    pid_t rpid = fork();
    if (rpid == 0) {
        char *argv_r[] = {
            (char *)runner_bin, "--socket", sc_sock, "--data-dir", data_dir,
            "--hal2mnl", hal_name, "--mnl2hal", mnl_name, "--no-spawn", "--allow-self-uid", NULL
        };
        execv(runner_bin, argv_r);
        _exit(127);
    }
    TCHECK(rpid > 0, "T8: fork sidecar_runner");

    pid_t bpid = fork();
    if (bpid == 0) {
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", data_dir, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        char *argv_b[] = {
            (char *)bridge_bin, "--socket", br_sock, "--sidecar-sock", sc_sock,
            "--dnsproxyd-sock", dns_sock, "--nlp-config", nlp_p, "--allow-self-uid", NULL
        };
        execv(bridge_bin, argv_b);
        _exit(127);
    }
    TCHECK(bpid > 0, "T8: fork gnss_bridge");

    int cfd = connect_unix_retry(br_sock, 80);
    TCHECK(cfd >= 0, "T8: connect gnss_bridge");
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T8: send ENABLE");
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T8: send START");
    usleep(120000);

    int mnl_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    TCHECK(mnl_fd >= 0, "T8: open mnl2hal sender");
    struct sockaddr_un maddr;
    memset(&maddr, 0, sizeof(maddr));
    maddr.sun_family = AF_UNIX;
    memcpy(maddr.sun_path + 1, mnl_name, strlen(mnl_name));

    /* P1-1 E2E: Inject -60s stale PVT to runner -> MUST be dropped (0 frames delivered) */
    {
        int64_t stale_ref = monotonic_ns();
        MtkGpsLocationWire stale_mloc;
        memset(&stale_mloc, 0, sizeof(stale_mloc));
        stale_mloc.flags = 0x1Fu | OHOS_LOC_ALTITUDE_VALID;
        stale_mloc.lat = 39.900001;
        stale_mloc.lng = 116.400001;
        stale_mloc.alt = 50.0;
        stale_mloc.h_accuracy = 4.0f;
        stale_mloc.v_accuracy = 6.0f;
        stale_mloc.timestamp = realtime_ms() - 60000LL;
        stale_mloc.elapsed_realtime_flags = 1u;
        stale_mloc.elapsed_realtime_ns =
            (stale_ref > 60000000000LL) ? (uint64_t)(stale_ref - 60000000000LL) : 1ULL;
        stale_mloc.elapsed_realtime_unc_ns = 2000000ULL;
        uint8_t spkt[sizeof(MtkGpsLocationWire) + 32];
        size_t sloff = 0u;
        mtk_put_int(spkt, sizeof(spkt), &sloff, 1);
        mtk_put_int(spkt, sizeof(spkt), &sloff, MTK_MNL2HAL_LOCATION);
        mtk_put_binary(spkt, sizeof(spkt), &sloff, &stale_mloc, sizeof(stale_mloc));
        TCHECK(sendto(mnl_fd, spkt, sloff, 0, (const struct sockaddr *)&maddr, sizeof(maddr)) == (ssize_t)sloff,
               "T8: P1-1 send -60s stale mnl2hal LOCATION");
        int stale_leaked = 0;
        uint64_t sdl = monotonic_ms() + 300ULL;
        while (monotonic_ms() < sdl) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd, &hdr, pay, sizeof(pay), 60) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                stale_leaked++;
                break;
            }
        }
        TCHECK(stale_leaked == 0, "T8: P1-1 runner dropped -60s stale PVT (0 frames delivered)");
    }

    /* Send outdoor SV(8, CN0=38..45) through mnl2hal so R11 indoor emit gate sees fresh outdoor CN0 */
    {
        MtkGnssSvInfoWire svw;
        memset(&svw, 0, sizeof(svw));
        svw.num_svs = 8;
        for (int i = 0; i < 8; ++i) {
            svw.sv_list[i].svid = (int16_t)(i + 1);
            svw.sv_list[i].constellation = OHOS_GNSS_CONSTELLATION_GPS;
            svw.sv_list[i].c_n0_dbhz = 38.0f + (float)i;
            svw.sv_list[i].elevation = 45.0f;
            svw.sv_list[i].azimuth = (float)(i * 45);
            svw.sv_list[i].carrier_frequency = DIJUN_GNSS_FREQ_GPS_L1_HZ;
            svw.sv_list[i].flags = 0x0Du;
        }
        uint8_t svpkt[sizeof(MtkGnssSvInfoWire) + 32];
        size_t svoff = 0u;
        mtk_put_int(svpkt, sizeof(svpkt), &svoff, 1);
        mtk_put_int(svpkt, sizeof(svpkt), &svoff, MTK_MNL2HAL_GPS_SV);
        mtk_put_binary(svpkt, sizeof(svpkt), &svoff, &svw, sizeof(svw));
        TCHECK(sendto(mnl_fd, svpkt, svoff, 0, (const struct sockaddr *)&maddr, sizeof(maddr)) == (ssize_t)svoff,
               "T8: send mnl2hal outdoor SV(8)");
        uint64_t sv_dl = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < sv_dl) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd, &hdr, pay, sizeof(pay), 50) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) {
                break;
            }
        }
        usleep(30000);
    }

    const int64_t offsets_ns[3] = {
        -200000000LL,   /* -200ms normal pipeline lag (FIRST_3D_FIX live drop pattern) */
        -500000000LL,   /* -500ms regressed timestamp within 5s window */
        +60000000000LL  /* +60s future skew */
    };
    int64_t prev_boot_ns = 0LL;
    for (int i = 0; i < 3; ++i) {
        int64_t before_ns = monotonic_ns();
        MtkGpsLocationWire mloc;
        memset(&mloc, 0, sizeof(mloc));
        mloc.flags = 0x1Fu | OHOS_LOC_ALTITUDE_VALID;
        mloc.lat = 39.904210 + (double)i * 0.0001;
        mloc.lng = 116.407420;
        mloc.alt = 52.0;
        mloc.h_accuracy = 4.0f;
        mloc.v_accuracy = 6.0f;
        mloc.timestamp = realtime_ms();
        mloc.elapsed_realtime_flags = 1u;
        mloc.elapsed_realtime_ns = (uint64_t)(before_ns + offsets_ns[i]);
        mloc.elapsed_realtime_unc_ns = 2000000ULL;

        uint8_t lpkt[sizeof(MtkGpsLocationWire) + 32];
        size_t loff = 0u;
        mtk_put_int(lpkt, sizeof(lpkt), &loff, 1);
        mtk_put_int(lpkt, sizeof(lpkt), &loff, MTK_MNL2HAL_LOCATION);
        mtk_put_binary(lpkt, sizeof(lpkt), &loff, &mloc, sizeof(mloc));
        ssize_t sn = sendto(mnl_fd, lpkt, loff, 0, (const struct sockaddr *)&maddr, sizeof(maddr));
        TCHECK(sn == (ssize_t)loff, "T8: send mnl2hal LOCATION");

        DijunGnssWireLocation rx;
        memset(&rx, 0, sizeof(rx));
        int got = 0;
        uint64_t dl = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < dl) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd, &hdr, pay, sizeof(pay), 100) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                hdr.payload_len >= sizeof(rx)) {
                memcpy(&rx, pay, sizeof(rx));
                got = 1;
                break;
            }
        }
        int64_t after_ns = monotonic_ns();
        TCHECK(got == 1, "T8: received forwarded EVT_LOCATION");
        int64_t delta_ms = (rx.time_since_boot - before_ns) / 1000000LL;
        TCHECK(delta_ms >= 0LL, "T8: runner+bridge clamped time_since_boot eliminates negative deltaMs");
        TCHECK(rx.time_since_boot <= after_ns + 1000000LL,
               "T8: time_since_boot does not jump into future");
        if (i > 0) {
            TCHECK(rx.time_since_boot > prev_boot_ns,
                   "T8: consecutive EVT_LOCATION timestamps strictly monotonic");
        }
        prev_boot_ns = rx.time_since_boot;
        usleep(5000);
    }

    close(mnl_fd);
    close(cfd);
    kill(bpid, SIGTERM);
    kill(rpid, SIGTERM);
    int wst = 0;
    (void)waitpid(bpid, &wst, 0);
    (void)waitpid(rpid, &wst, 0);
    close(h2m_fd);

    /* 3. Direct mock-sidecar -> bridge_bin defense-in-depth check (even without runner) */
    char dir2[256], msc_sock[280], br2_sock[280], dns2_sock[280];
    snprintf(dir2, sizeof(dir2), "%s/t8_bridge_only", tmp_dir);
    mkdir(dir2, 0700);
    snprintf(msc_sock, sizeof(msc_sock), "%s/mock_sc.sock", dir2);
    snprintf(br2_sock, sizeof(br2_sock), "%s/br2.sock", dir2);
    snprintf(dns2_sock, sizeof(dns2_sock), "%s/dns2.sock", dir2);

    int mlisten = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    TCHECK(mlisten >= 0, "T8: create mock sidecar listen sock");
    struct sockaddr_un msu;
    memset(&msu, 0, sizeof(msu));
    msu.sun_family = AF_UNIX;
    snprintf(msu.sun_path, sizeof(msu.sun_path), "%s", msc_sock);
    TCHECK(bind(mlisten, (const struct sockaddr *)&msu, sizeof(msu)) == 0 &&
           listen(mlisten, 2) == 0,
           "T8: bind/listen mock sidecar");

    pid_t bpid2 = fork();
    if (bpid2 == 0) {
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", data_dir, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        char *argv_b2[] = {
            (char *)bridge_bin, "--socket", br2_sock, "--sidecar-sock", msc_sock,
            "--dnsproxyd-sock", dns2_sock, "--nlp-config", nlp_p, "--allow-self-uid", NULL
        };
        execv(bridge_bin, argv_b2);
        _exit(127);
    }
    TCHECK(bpid2 > 0, "T8: fork bridge_bin for defense-in-depth check");

    int cfd2 = connect_unix_retry(br2_sock, 80);
    TCHECK(cfd2 >= 0, "T8: connect bridge_bin #2");
    TCHECK(send_gnss_frame(cfd2, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T8: send ENABLE #2");
    TCHECK(send_gnss_frame(cfd2, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T8: send START #2");

    struct pollfd apfd = { .fd = mlisten, .events = POLLIN, .revents = 0 };
    int msc_fd = -1;
    if (poll(&apfd, 1, 2000) > 0) {
        msc_fd = accept4(mlisten, NULL, NULL, SOCK_CLOEXEC);
    }
    TCHECK(msc_fd >= 0, "T8: mock sidecar accepted bridge_bin connection");
    if (msc_fd >= 0) {
        usleep(60000);
        int64_t b2_before = monotonic_ns();
        /* P1-1 direct bridge check: -60s stale PVT injected straight to bridge_bin MUST be dropped */
        DijunGnssWireLocation very_stale;
        memset(&very_stale, 0, sizeof(very_stale));
        very_stale.field_flags = 0x1Fu | OHOS_LOC_ALTITUDE_VALID;
        very_stale.latitude = 39.901000;
        very_stale.longitude = 116.401000;
        very_stale.altitude = 50.0;
        very_stale.horizontal_accuracy = 5.0f;
        very_stale.vertical_accuracy = 8.0f;
        very_stale.time_for_fix = realtime_ms() - 60000LL;
        very_stale.time_since_boot =
            (b2_before > 60000000000LL) ? (b2_before - 60000000000LL) : 1LL;
        very_stale.time_uncertainty = 5000000ULL;
        TCHECK(send_gnss_frame(msc_fd, DIJUN_GNSS_EVT_LOCATION, &very_stale, sizeof(very_stale)) == 0,
               "T8: P1-1 mock sidecar injected -60s stale EVT_LOCATION");
        int b2_stale_leaked = 0;
        uint64_t sdl2 = monotonic_ms() + 300ULL;
        while (monotonic_ms() < sdl2) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd2, &hdr, pay, sizeof(pay), 60) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                b2_stale_leaked++;
                break;
            }
        }
        TCHECK(b2_stale_leaked == 0, "T8: P1-1 bridge_bin independently dropped -60s stale EVT_LOCATION");
        char blog[4096] = {0};
        TCHECK(read_text_file(log_p, blog, sizeof(blog)) > 0 &&
               strstr(blog, "reason=stale_pvt") != NULL,
               "T8: P1-1 bridge_bin logged reason=stale_pvt diagnostic");

        /* Send outdoor EVT_SV_STATUS before normal -300ms lag fix so R11 indoor emit gate passes */
        {
            const float t8_cn0[8] = { 45.0f, 44.0f, 43.0f, 42.0f, 41.0f, 40.0f, 39.0f, 38.0f };
            uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 8u * sizeof(DijunGnssWireSvItem)];
            memset(svpkt, 0, sizeof(svpkt));
            DijunGnssWireSvHdr svh = { .count = 8u, .reserved = 0u };
            memcpy(svpkt, &svh, sizeof(svh));
            DijunGnssWireSvItem *items = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
            for (int i = 0; i < 8; ++i) {
                items[i].satellite_id = (int16_t)(i + 1);
                items[i].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
                items[i].elevation = 45.0f;
                items[i].azimuth = (float)((i * 45) % 360);
                items[i].cn0 = t8_cn0[i];
                items[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
            }
            TCHECK(send_gnss_frame(msc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, sizeof(svpkt)) == 0,
                   "T8: send outdoor EVT_SV_STATUS directly to bridge_bin");
            uint64_t sv_dl = monotonic_ms() + 1000ULL;
            while (monotonic_ms() < sv_dl) {
                DijunGnssFrameHdr hdr;
                uint8_t pay[4096];
                if (recv_gnss_frame(cfd2, &hdr, pay, sizeof(pay), 50) == 0 &&
                    hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) {
                    break;
                }
            }
            usleep(20000);
        }

        /* Normal -300ms lag directly to bridge_bin MUST still clamp & forward cleanly */
        b2_before = monotonic_ns();
        DijunGnssWireLocation stale_loc;
        memset(&stale_loc, 0, sizeof(stale_loc));
        stale_loc.field_flags = 0x1Fu | OHOS_LOC_ALTITUDE_VALID;
        stale_loc.latitude = 39.905000;
        stale_loc.longitude = 116.408000;
        stale_loc.altitude = 50.0;
        stale_loc.horizontal_accuracy = 5.0f;
        stale_loc.vertical_accuracy = 8.0f;
        stale_loc.time_for_fix = realtime_ms();
        stale_loc.time_since_boot = b2_before - 300000000LL; /* -300ms stale direct injection */
        stale_loc.time_uncertainty = 5000000ULL;
        TCHECK(send_gnss_frame(msc_fd, DIJUN_GNSS_EVT_LOCATION, &stale_loc, sizeof(stale_loc)) == 0,
               "T8: mock sidecar injected -300ms stale EVT_LOCATION");

        DijunGnssWireLocation rx2;
        memset(&rx2, 0, sizeof(rx2));
        int got2 = 0;
        uint64_t dl2 = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < dl2) {
            DijunGnssFrameHdr hdr;
            uint8_t pay[4096];
            if (recv_gnss_frame(cfd2, &hdr, pay, sizeof(pay), 100) == 0 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                hdr.payload_len >= sizeof(rx2)) {
                memcpy(&rx2, pay, sizeof(rx2));
                got2 = 1;
                break;
            }
        }
        TCHECK(got2 == 1, "T8: bridge_bin forwarded mock sidecar EVT_LOCATION");
        TCHECK(((rx2.time_since_boot - b2_before) / 1000000LL) >= 0LL,
               "T8: bridge_bin independently clamped -300ms stale time_since_boot");
        close(msc_fd);
    }
    close(mlisten);
    close(cfd2);
    kill(bpid2, SIGTERM);
    (void)waitpid(bpid2, &wst, 0);
}

typedef struct {
    int        lfd;
    atomic_int stop;
    atomic_int hw_feed_cnt;
} R9MockLocEng;

static void *r9_mock_loc_eng_thread(void *arg)
{
    R9MockLocEng *m = (R9MockLocEng *)arg;
    while (!atomic_load(&m->stop)) {
        struct pollfd pfd = { .fd = m->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(m->lfd, NULL, NULL);
        if (cfd < 0) continue;
        uint8_t lh[4];
        if (recv_exact(cfd, lh, 4u, 500) == 0) {
            uint32_t rlen = (uint32_t)lh[0] | ((uint32_t)lh[1] << 8) |
                            ((uint32_t)lh[2] << 16) | ((uint32_t)lh[3] << 24);
            if (rlen > 0u && rlen < 2048u) {
                char req[2048];
                if (recv_exact(cfd, req, rlen, 500) == 0) {
                    req[rlen] = '\0';
                    const char *rsp = "{\"ok\":false,\"code\":3301100}";
                    if (strstr(req, "\"hw.gnssFeed\"") != NULL) {
                        atomic_fetch_add(&m->hw_feed_cnt, 1);
                        rsp = "{\"ok\":true,\"learned_aps\":2}";
                    }
                    uint32_t rl = (uint32_t)strlen(rsp);
                    uint8_t rh[4] = {
                        (uint8_t)(rl & 0xFFu), (uint8_t)((rl >> 8) & 0xFFu),
                        (uint8_t)((rl >> 16) & 0xFFu), (uint8_t)((rl >> 24) & 0xFFu)
                    };
                    (void)write(cfd, rh, 4u);
                    (void)write(cfd, rsp, rl);
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static int r9_bind_unix_sock(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    (void)unlink(path);
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(su.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", path);
    if (bind(fd, (const struct sockaddr *)&su, sizeof(su)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void r9_send_sv_array(int sc_fd, const float *cn0s, uint32_t total_sv, uint32_t used_sv)
{
    uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 32u * sizeof(DijunGnssWireSvItem)];
    memset(svpkt, 0, sizeof(svpkt));
    DijunGnssWireSvHdr svh = { .count = total_sv, .reserved = 0u };
    memcpy(svpkt, &svh, sizeof(svh));
    DijunGnssWireSvItem *items = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
    for (uint32_t i = 0u; i < total_sv && i < 32u; ++i) {
        items[i].satellite_id = (int16_t)(i + 1u);
        items[i].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
        items[i].elevation = 45.0f;
        items[i].azimuth = (float)((i * 45u) % 360u);
        items[i].cn0 = cn0s[i];
        items[i].additional_info = OHOS_SV_INFO_EPHEMERIS_EXIST |
                                   ((i < used_sv) ? OHOS_SV_INFO_USED_IN_FIX : 0u);
    }
    size_t plen = sizeof(svh) + (size_t)total_sv * sizeof(DijunGnssWireSvItem);
    TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, (uint32_t)plen) == 0,
           "T9: send custom EVT_SV_STATUS");
}

static void r9_send_nmea_line(int sc_fd, const char *body_no_dollar_csum)
{
    uint8_t csum = 0u;
    for (const char *p = body_no_dollar_csum; *p; ++p) {
        csum ^= (uint8_t)*p;
    }
    char sentence[240];
    int sn = snprintf(sentence, sizeof(sentence), "$%s*%02X", body_no_dollar_csum, (unsigned)csum);
    TCHECK(sn > 0 && sn < (int)sizeof(sentence), "T10: format NMEA sentence with checksum");
    uint8_t npkt[sizeof(DijunGnssWireNmeaHdr) + 256u];
    DijunGnssWireNmeaHdr nh = {
        .timestamp_ms = realtime_ms(),
        .length = (uint32_t)sn,
        .reserved = 0u
    };
    memcpy(npkt, &nh, sizeof(nh));
    memcpy(npkt + sizeof(nh), sentence, (size_t)sn);
    TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_NMEA, npkt,
                      (uint32_t)(sizeof(nh) + (size_t)sn)) == 0,
           "T10: send EVT_NMEA");
}

static void r9_drain_client(int cfd, int wait_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)wait_ms;
    while (monotonic_ms() < dl) {
        struct pollfd p = { .fd = cfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        if (recv_exact(cfd, &hdr, sizeof(hdr), 40) != 0) break;
        if (hdr.payload_len > 0u && hdr.payload_len <= sizeof(pay)) {
            (void)recv_exact(cfd, pay, hdr.payload_len, 40);
        }
    }
}

static int r9_send_loc_wait_ex(int sc_fd, int cfd,
                               double lat, double lon, float hacc,
                               uint32_t field_flags, int64_t boot_ns,
                               int expect_fwd, float *out_fwd_hacc)
{
    if (out_fwd_hacc) *out_fwd_hacc = -1.0f;
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags = field_flags;
    loc.latitude = lat;
    loc.longitude = lon;
    loc.altitude = 42.0;
    loc.horizontal_accuracy = hacc;
    loc.time_for_fix = realtime_ms();
    loc.time_since_boot = (boot_ns >= 0LL) ? boot_ns : monotonic_ns();
    if (send_frame(sc_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc)) != 0) {
        return -1;
    }
    int got_loc = 0;
    uint64_t dl = monotonic_ms() + (expect_fwd ? 1000ULL : 120ULL);
    while (monotonic_ms() < dl) {
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        if (recv_exact(cfd, &hdr, sizeof(hdr), 40) == 0 &&
            hdr.payload_len <= sizeof(pay) &&
            (hdr.payload_len == 0u || recv_exact(cfd, pay, hdr.payload_len, 40) == 0)) {
            if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                if (out_fwd_hacc && hdr.payload_len >= sizeof(DijunGnssWireLocation)) {
                    DijunGnssWireLocation rx;
                    memcpy(&rx, pay, sizeof(rx));
                    *out_fwd_hacc = rx.horizontal_accuracy;
                }
                got_loc = 1;
                break;
            }
        }
    }
    usleep(20000); /* guarantee distinct monotonic_ms across epochs */
    return got_loc;
}

static int r9_send_loc_wait(int sc_fd, int cfd,
                            double lat, double lon, float hacc,
                            uint32_t field_flags, int64_t boot_ns,
                            int expect_fwd)
{
    return r9_send_loc_wait_ex(sc_fd, cfd, lat, lon, hacc, field_flags, boot_ns, expect_fwd, NULL);
}

static void r9_drain_sidecar_cmds(int sc_fd, int wait_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)wait_ms;
    while (monotonic_ms() < dl) {
        struct pollfd p = { .fd = sc_fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 25) <= 0) continue;
        DijunGnssFrameHdr hdr;
        uint8_t pay[1024];
        if (recv_exact(sc_fd, &hdr, sizeof(hdr), 50) != 0) break;
        if (hdr.payload_len > 0u && hdr.payload_len <= sizeof(pay)) {
            (void)recv_exact(sc_fd, pay, hdr.payload_len, 50);
        }
    }
}

static void test_t9_r9_hw_feed_multipath_and_stability_gate(const char *tmp_dir,
                                                            const char *bridge_bin)
{
    /* 1. White-box unit tests: update_sv_cn0_stats_at + bridge_clear_feed_cn0 + bridge_hw_feed_gate_eval_at */
    NmeaState ns;
    memset(&ns, 0, sizeof(ns));
    DijunGnssWireSvItem sv3[3];
    memset(sv3, 0, sizeof(sv3));
    sv3[0].cn0 = 45.0f; sv3[1].cn0 = 44.0f; sv3[2].cn0 = 43.0f;
    update_sv_cn0_stats_at(&ns, sv3, 3u, 1000ULL);
    TCHECK(ns.top4_cn0 == 0.0f && ns.feed_top4_cn0 == 0.0f && ns.sv_cn0_mono_ms == 1000ULL,
           "T9: <4 tracked SVs must report top4_cn0 == 0.0 with valid timestamp");

    DijunGnssWireSvItem sv8[8];
    memset(sv8, 0, sizeof(sv8));
    const float c8[8] = { 25.0f, 39.0f, 25.0f, 39.0f, 25.0f, 39.0f, 25.0f, 39.0f };
    for (int i = 0; i < 8; ++i) sv8[i].cn0 = c8[i];
    update_sv_cn0_stats_at(&ns, sv8, 8u, 2000ULL);
    TCHECK(fabsf(ns.top4_cn0 - 39.0f) < 0.01f && fabsf(ns.avg_cn0 - 32.0f) < 0.01f &&
               fabsf(ns.feed_top4_cn0 - 39.0f) < 0.01f && fabsf(ns.feed_avg_cn0 - 32.0f) < 0.01f &&
               ns.sv_cn0_mono_ms == 2000ULL,
           "T9: update_sv_cn0_stats_at computes exact feed_top4_cn0=39.0, feed_avg_cn0=32.0 & ts");

    /* bridge_clear_feed_cn0 clears session feed CN0/ts without clobbering status mirror max_cn0/avg_cn0 */
    bridge_clear_feed_cn0(&ns);
    TCHECK(ns.feed_top4_cn0 == 0.0f && ns.feed_avg_cn0 == 0.0f && ns.sv_cn0_mono_ms == 0ULL &&
               fabsf(ns.max_cn0 - 39.0f) < 0.01f && fabsf(ns.avg_cn0 - 32.0f) < 0.01f,
           "T9: bridge_clear_feed_cn0 clears gate CN0/ts while preserving display mirror");

    DijunHwFeedGateState g;
    bridge_hw_feed_gate_reset(&g);
    uint64_t t = 10000ULL;

    /* Indoor multipath: avg_cn0=29.9, top4_cn0=43.0, sv_used=20, acc=4.0m -> MUST BLOCK! */
    for (int i = 0; i < 5; ++i) {
        t += 1000ULL;
        int ok = bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 4.0f, 20u, 43.0f, 29.9f, t, t);
        TCHECK(ok == 0 && g.stable_epochs == 0u,
               "T9: indoor multipath avg_cn0=29.9 acc=4.0m MUST be blocked");
    }

    /* Single-dimension boundary rejections: MUST keep stable_epochs==0 across 3 epochs */
    bridge_hw_feed_gate_reset(&g);
    for (int i = 0; i < 3; ++i) {
        t += 1000ULL;
        TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 7u, 40.0f, 35.0f, t, t) == 0 &&
                   g.stable_epochs == 0u,
               "T9: sv_used=7 (<8) blocked with stable_epochs==0");
    }
    bridge_hw_feed_gate_reset(&g);
    for (int i = 0; i < 3; ++i) {
        t += 1000ULL;
        TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 8u, 37.9f, 35.0f, t, t) == 0 &&
                   g.stable_epochs == 0u,
               "T9: top4_cn0=37.9 (<38.0) blocked with stable_epochs==0");
    }
    bridge_hw_feed_gate_reset(&g);
    for (int i = 0; i < 3; ++i) {
        t += 1000ULL;
        TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 8u, 38.0f, 31.9f, t, t) == 0 &&
                   g.stable_epochs == 0u,
               "T9: avg_cn0=31.9 (<32.0) blocked with stable_epochs==0");
    }
    bridge_hw_feed_gate_reset(&g);
    for (int i = 0; i < 3; ++i) {
        t += 1000ULL;
        TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 10.1f, 8u, 38.0f, 32.0f, t, t) == 0 &&
                   g.stable_epochs == 0u,
               "T9: acc=10.1m (>10.0m) blocked with stable_epochs==0");
    }

    /* Raw NaN / <=0 / Inf horizontal accuracy MUST be rejected and reset streak */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-acc: seed streak=1 before invalid acc");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, NAN, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 0u && g.has_prev == 0,
           "T9-acc: NAN raw acc rejected and resets gate");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 0.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 0u,
           "T9-acc: 0.0m raw acc rejected");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, -2.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 0u,
           "T9-acc: negative raw acc rejected");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, INFINITY, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 0u,
           "T9-acc: INFINITY raw acc rejected");

    /* P0-1 CN0 freshness checks: 0 ts, future ts, age==5000ms OK, age==5001ms REJECT */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 10u, 42.0f, 36.0f, 0ULL, t) == 0 &&
               g.stable_epochs == 0u,
           "T9-cn0-age: cn0_mono_ms==0 rejected");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.2304, 121.4737, 4.0f, 10u, 42.0f, 36.0f, t + 10ULL, t) == 0 &&
               g.stable_epochs == 0u,
           "T9-cn0-age: future cn0_mono_ms > now_ms rejected");
    uint64_t cn0_t = t;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 4.0f, 10u, 42.0f, 36.0f, cn0_t, cn0_t + 2000ULL) == 0 &&
               g.stable_epochs == 1u,
           "T9-cn0-age: age=2000ms accepted (streak=1)");
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230405, 121.473700, 4.0f, 10u, 42.0f, 36.0f, cn0_t, cn0_t + 5000ULL) == 0 &&
               g.stable_epochs == 2u,
           "T9-cn0-age: boundary age==5000ms accepted (streak=2)");
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230410, 121.473700, 4.0f, 10u, 42.0f, 36.0f, cn0_t, cn0_t + 5001ULL) == 0 &&
               g.stable_epochs == 0u && g.has_prev == 0,
           "T9-cn0-age: stale age==5001ms rejected and resets gate");
    t = cn0_t + 6000ULL;

    /* P0-2 Monotonic prev_mono_ms: same-ms replay, time rollback, and >5000ms inter-epoch gap */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-mono: epoch 1 streak=1");
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230405, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 0u && g.has_prev == 0,
           "T9-mono: same-ms replay (now_ms == prev_mono_ms) rejected and resets gate");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-mono: re-seed streak=1 before rollback");
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230405, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t - 50ULL, t - 50ULL) == 0 &&
               g.stable_epochs == 0u && g.has_prev == 0,
           "T9-mono: time rollback (now_ms < prev_mono_ms) rejected and resets gate");
    /* Large inter-epoch gap (>5000ms) resets streak to 1 */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-gap: epoch 1 streak=1");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230405, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 2u,
           "T9-gap: epoch 2 streak=2");
    t += 5001ULL; /* > 5000ms gap */
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230410, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-gap: >5000ms inter-epoch gap resets streak to 1");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230415, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 2u,
           "T9-gap: epoch 2 after gap streak=2 (still blocked)");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230420, 121.473700, 4.0f, 10u, 42.0f, 36.0f, t, t) == 1 &&
               g.stable_epochs == 3u,
           "T9-gap: epoch 3 after gap streak=3 (released)");

    /* Exact open-sky boundary (sv=8, top4=38.0, avg=32.0, acc=10.0m) + 3 stable epochs (<5m) -> ALLOW */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 10.0f, 8u, 38.0f, 32.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9: open-sky epoch 1 accumulates stable_epochs=1 (not yet released)");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230420, 121.473700, 10.0f, 8u, 38.0f, 32.0f, t, t) == 0 &&
               g.stable_epochs == 2u,
           "T9: open-sky epoch 2 (~2.2m < 5.0m) accumulates stable_epochs=2");
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230440, 121.473700, 10.0f, 8u, 38.0f, 32.0f, t, t) == 1 &&
               g.stable_epochs == 3u,
           "T9: open-sky epoch 3 (~2.2m < 5.0m) passes gate!");

    /* Epoch 2 jump >= 5.0m MUST reset stability count back to 1 */
    bridge_hw_feed_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230400, 121.473700, 5.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-jump: epoch 1 stable_epochs=1");
    /* 0.000060 deg lat ~= 6.67m >= 5.0m -> resets to 1 */
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230460, 121.473700, 5.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 1u,
           "T9-jump: epoch 2 >=5m jump (~6.7m) MUST reset stable_epochs to 1");
    /* Epoch 3 small step (~1.1m) -> only 2 consecutive epochs since reset -> still blocked! */
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230470, 121.473700, 5.0f, 10u, 42.0f, 36.0f, t, t) == 0 &&
               g.stable_epochs == 2u,
           "T9-jump: epoch 3 after reset reaches stable_epochs=2 (still blocked)");
    /* Epoch 4 small step (~1.1m) -> 3 consecutive epochs -> allowed! */
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230480, 121.473700, 5.0f, 10u, 42.0f, 36.0f, t, t) == 1 &&
               g.stable_epochs == 3u,
           "T9-jump: epoch 4 after reset reaches stable_epochs=3 (released)");

    /* Quality drop mid-streak resets count to 0 */
    t += 1000ULL;
    TCHECK(bridge_hw_feed_gate_eval_at(&g, 31.230485, 121.473700, 5.0f, 10u, 42.0f, 29.9f, t, t) == 0 &&
               g.stable_epochs == 0u && g.has_prev == 0,
           "T9-drop: CN0 drop resets stability state to 0");

    /* 2. End-to-end live bridge_bin process test:
     *    - Indoor multipath (avg_cn0=29.9, acc=4.0m) x4 epochs -> HW loc forwarded 4/4, hw.gnssFeed==0
     *    - Open-sky (sv=10, top4=42, avg=36, acc=4.0m) with epoch-2 >=5m jump -> blocked at epoch 3,
     *      released on epoch 4 (hw.gnssFeed==1 & hw_feed_engine_cnt=1) */
    char dir[256], br_s[280], sc_s[280], eng_s[280], st_p[280], lg_p[280], cfg_p[280], priv_p[280], net_p[280];
    snprintf(dir, sizeof(dir), "%s/t9_r9", tmp_dir);
    (void)mkdir(dir, 0700);
    snprintf(br_s, sizeof(br_s), "%s/br.sock", dir);
    snprintf(sc_s, sizeof(sc_s), "%s/sc.sock", dir);
    snprintf(eng_s, sizeof(eng_s), "%s/eng.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/bridge.status", dir);
    snprintf(lg_p, sizeof(lg_p), "%s/bridge.log", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T9-e2e: write priv");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T9-e2e: write net");
    char jcfg[1024];
    snprintf(jcfg, sizeof(jcfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":false,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s/l1.json\",\"wifi_scan_path\":\"%s/wifi.txt\","
             "\"cell_info_path\":\"%s/cell.txt\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false}\n",
             dir, dir, dir, priv_p);
    TCHECK(write_text_file(cfg_p, jcfg, 0644) == 0, "T9-e2e: write nlp cfg");

    int eng_lfd = r9_bind_unix_sock(eng_s);
    int sc_lfd  = r9_bind_unix_sock(sc_s);
    TCHECK(eng_lfd >= 0 && sc_lfd >= 0, "T9-e2e: bind mock sockets");
    if (eng_lfd < 0 || sc_lfd < 0) {
        if (eng_lfd >= 0) close(eng_lfd);
        if (sc_lfd >= 0) close(sc_lfd);
        return;
    }

    R9MockLocEng meng;
    meng.lfd = eng_lfd;
    atomic_init(&meng.stop, 0);
    atomic_init(&meng.hw_feed_cnt, 0);
    pthread_t eng_tid;
    TCHECK(pthread_create(&eng_tid, NULL, r9_mock_loc_eng_thread, &meng) == 0,
           "T9-e2e: start mock loc_engine");

    pid_t bpid = fork();
    if (bpid == 0) {
        char lf_p[280];
        snprintf(lf_p, sizeof(lf_p), "%s/last_fix.bin", dir);
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", lg_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", br_s,
              "--sidecar-sock", sc_s,
              "--no-dnsproxyd",
              "--loc-engine-sock", eng_s,
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              "--max-sessions", "1",
              (char *)NULL);
        _exit(127);
    }
    TCHECK(bpid > 0, "T9-e2e: fork bridge_bin");
    int cfd = connect_unix_retry(br_s, 3000);
    TCHECK(cfd >= 0, "T9-e2e: connect bridge_bin");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T9-e2e: CMD_ENABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T9-e2e: CMD_START");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        int msc_fd = (poll(&sp, 1, 3000) > 0) ? accept(sc_lfd, NULL, NULL) : -1;
        TCHECK(msc_fd >= 0, "T9-e2e: bridge connected to mock sidecar");
        if (msc_fd >= 0) {
            /* Drain CMD_START forwarded by bridge BEFORE sending EVT_SV_STATUS so CMD_START
             * session-reset does not wipe Phase A SV CN0 freshness. */
            r9_drain_sidecar_cmds(msc_fd, 80);
            /* Phase A: Semi-open/multipath (15 SVs, top4=42.0, avg=29.9) + 4 stable acc=4.0m fixes */
            const float indoor_cn0[15] = {
                45.0f, 43.0f, 41.0f, 39.0f,
                26.0f, 26.0f, 26.0f, 26.0f, 26.0f, 26.0f, 25.0f, 25.0f, 25.0f, 25.0f, 25.5f
            }; /* sum=448.5 / 15 = 29.9 dB-Hz, top4=42.0 */
            r9_send_sv_array(msc_fd, indoor_cn0, 15u, 15u);
            usleep(60000);
            int indoor_rx = 0;
            for (int ep = 0; ep < 4; ++ep) {
                DijunGnssWireLocation loc;
                memset(&loc, 0, sizeof(loc));
                loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_ALTITUDE_VALID;
                loc.latitude = 31.230400 + (double)ep * 0.000005;
                loc.longitude = 121.473700;
                loc.altitude = 40.0;
                loc.horizontal_accuracy = 4.0f;
                loc.time_since_boot = monotonic_ns();
                TCHECK(send_frame(msc_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc)) == 0,
                       "T9-e2e: send indoor multipath fix");
                uint64_t dl = monotonic_ms() + 800ULL;
                while (monotonic_ms() < dl) {
                    DijunGnssFrameHdr hdr;
                    uint8_t pay[512];
                    if (recv_exact(cfd, &hdr, sizeof(hdr), 150) == 0 &&
                        hdr.payload_len <= sizeof(pay) &&
                        (hdr.payload_len == 0u || recv_exact(cfd, pay, hdr.payload_len, 150) == 0)) {
                        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                            indoor_rx++;
                            break;
                        }
                    }
                }
            }
            usleep(180000);
            TCHECK(indoor_rx == 4, "T9-e2e: normal HW location forwarding unaffected (4/4)");
            TCHECK(atomic_load(&meng.hw_feed_cnt) == 0,
                   "T9-e2e: indoor multipath avg_cn0=29.9 acc=4.0m MUST yield 0 hw.gnssFeed");

            /* Phase B: Clean open-sky (10 SVs, top4=42.5, avg=36.5) with epoch-2 jump >=5m */
            const float outdoor_cn0[10] = {
                44.0f, 43.0f, 42.0f, 41.0f, 35.0f, 34.0f, 33.0f, 32.0f, 31.0f, 30.0f
            }; /* top4=42.5, avg=36.5 */
            r9_send_sv_array(msc_fd, outdoor_cn0, 10u, 10u);
            usleep(60000);
            const double lats[4] = {
                31.230400, /* ep1: streak=1 */
                31.230480, /* ep2: ~8.9m jump >=5m -> resets streak=1 */
                31.230490, /* ep3: ~1.1m <5m -> streak=2 (still blocked!) */
                31.230500  /* ep4: ~1.1m <5m -> streak=3 -> feeds hw.gnssFeed! */
            };
            for (int ep = 0; ep < 4; ++ep) {
                DijunGnssWireLocation loc;
                memset(&loc, 0, sizeof(loc));
                loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_ALTITUDE_VALID;
                loc.latitude = lats[ep];
                loc.longitude = 121.473700;
                loc.altitude = 42.0;
                loc.horizontal_accuracy = 4.0f;
                loc.time_since_boot = monotonic_ns();
                TCHECK(send_frame(msc_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc)) == 0,
                       "T9-e2e: send open-sky epoch");
                usleep(60000);
                if (ep == 2) {
                    usleep(120000);
                    TCHECK(atomic_load(&meng.hw_feed_cnt) == 0,
                           "T9-e2e: epoch-2 >=5m jump reset prevents premature feed on epoch 3");
                }
            }
            uint64_t fdl = monotonic_ms() + 1500ULL;
            while (monotonic_ms() < fdl && atomic_load(&meng.hw_feed_cnt) == 0) {
                usleep(30000);
            }
            TCHECK(atomic_load(&meng.hw_feed_cnt) == 1,
                   "T9-e2e: clean open-sky 3rd stable epoch after reset released hw.gnssFeed");
            usleep(120000);
            char stbuf[2048] = {0};
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "hw_feed_engine_cnt=1") != NULL,
                   "T9-e2e: bridge status reflects hw_feed_engine_cnt=1");
            close(msc_fd);
        }
        close(cfd);
    }
    kill(bpid, SIGTERM);
    int wst = 0;
    (void)waitpid(bpid, &wst, 0);
    atomic_store(&meng.stop, 1);
    pthread_join(eng_tid, NULL);
    close(eng_lfd);
    close(sc_lfd);
}

typedef struct {
    char         dir[256];
    char         br_s[280];
    char         sc_s[280];
    char         eng_s[280];
    char         st_p[280];
    char         lg_p[280];
    char         cfg_p[280];
    char         priv_p[280];
    char         net_p[280];
    int          eng_lfd;
    int          sc_lfd;
    int          cfd;
    int          msc_fd;
    pid_t        bpid;
    R9MockLocEng meng;
    pthread_t    eng_tid;
    int          tid_started;
} R9E2EHarness;

static int r9_harness_start(R9E2EHarness *h, const char *tmp_dir,
                            const char *tag, const char *bridge_bin)
{
    memset(h, 0, sizeof(*h));
    h->eng_lfd = -1;
    h->sc_lfd  = -1;
    h->cfd     = -1;
    h->msc_fd  = -1;
    h->bpid    = -1;
    snprintf(h->dir,    sizeof(h->dir),    "%s/%s", tmp_dir, tag);
    (void)mkdir(h->dir, 0700);
    snprintf(h->br_s,   sizeof(h->br_s),   "%s/br.sock", h->dir);
    snprintf(h->sc_s,   sizeof(h->sc_s),   "%s/sc.sock", h->dir);
    snprintf(h->eng_s,  sizeof(h->eng_s),  "%s/eng.sock", h->dir);
    snprintf(h->st_p,   sizeof(h->st_p),   "%s/bridge.status", h->dir);
    snprintf(h->lg_p,   sizeof(h->lg_p),   "%s/bridge.log", h->dir);
    snprintf(h->cfg_p,  sizeof(h->cfg_p),  "%s/nlp.json", h->dir);
    snprintf(h->priv_p, sizeof(h->priv_p), "%s/priv.conf", h->dir);
    snprintf(h->net_p,  sizeof(h->net_p),  "%s/net.txt", h->dir);
    if (write_text_file(h->priv_p, "offline_privacy_mode=0\n", 0644) != 0) return -1;
    if (write_text_file(h->net_p, "1\n", 0644) != 0) return -1;
    char jcfg[1024];
    snprintf(jcfg, sizeof(jcfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":false,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s/l1.json\",\"wifi_scan_path\":\"%s/wifi.txt\","
             "\"cell_info_path\":\"%s/cell.txt\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false}\n",
             h->dir, h->dir, h->dir, h->priv_p);
    if (write_text_file(h->cfg_p, jcfg, 0644) != 0) return -1;
    h->eng_lfd = r9_bind_unix_sock(h->eng_s);
    h->sc_lfd  = r9_bind_unix_sock(h->sc_s);
    if (h->eng_lfd < 0 || h->sc_lfd < 0) return -1;
    h->meng.lfd = h->eng_lfd;
    atomic_init(&h->meng.stop, 0);
    atomic_init(&h->meng.hw_feed_cnt, 0);
    if (pthread_create(&h->eng_tid, NULL, r9_mock_loc_eng_thread, &h->meng) != 0) return -1;
    h->tid_started = 1;

    h->bpid = fork();
    if (h->bpid == 0) {
        char lf_p[280];
        snprintf(lf_p, sizeof(lf_p), "%s/last_fix.bin", h->dir);
        setenv("DIJUN_GNSS_STATUS_MIRROR", h->st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", h->lg_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", h->net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", h->br_s,
              "--sidecar-sock", h->sc_s,
              "--no-dnsproxyd",
              "--loc-engine-sock", h->eng_s,
              "--nlp-config", h->cfg_p,
              "--allow-self-uid",
              "--max-sessions", "1",
              (char *)NULL);
        _exit(127);
    }
    if (h->bpid < 0) return -1;
    h->cfd = connect_unix_retry(h->br_s, 3000);
    if (h->cfd < 0) return -1;
    if (send_frame(h->cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) != 0) return -1;
    if (send_frame(h->cfd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) return -1;
    struct pollfd sp = { .fd = h->sc_lfd, .events = POLLIN, .revents = 0 };
    h->msc_fd = (poll(&sp, 1, 3000) > 0) ? accept(h->sc_lfd, NULL, NULL) : -1;
    if (h->msc_fd < 0) return -1;
    r9_drain_sidecar_cmds(h->msc_fd, 80);
    return 0;
}

static void r9_harness_stop(R9E2EHarness *h)
{
    if (h->msc_fd >= 0) { close(h->msc_fd); h->msc_fd = -1; }
    if (h->cfd >= 0)    { close(h->cfd);    h->cfd = -1; }
    if (h->bpid > 0) {
        kill(h->bpid, SIGTERM);
        int wst = 0;
        (void)waitpid(h->bpid, &wst, 0);
        h->bpid = -1;
    }
    if (h->tid_started) {
        atomic_store(&h->meng.stop, 1);
        pthread_join(h->eng_tid, NULL);
        h->tid_started = 0;
    }
    if (h->eng_lfd >= 0) { close(h->eng_lfd); h->eng_lfd = -1; }
    if (h->sc_lfd >= 0)  { close(h->sc_lfd);  h->sc_lfd = -1; }
}

static void test_t10_r9_r1_audit_e2e_regressions(const char *tmp_dir,
                                                 const char *bridge_bin)
{
    const float strong_cn0[10] = {
        44.0f, 43.0f, 42.0f, 41.0f, 38.0f, 37.0f, 36.0f, 35.0f, 34.0f, 33.0f
    };
    const uint32_t k_loc_flags =
        OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_ALTITUDE_VALID;
    const char *k_gga_12sv =
        "GNGGA,120000.00,3113.8240,N,12128.4220,E,1,12,0.8,42.0,M,0.0,M,,";

    /* M1 (P0-2): Early drops (multipath_outlier>500m, invalid_coord, stale_pvt) AND
     *            NaN/<=0 raw hAcc MUST NOT reuse stale nstate.loc.horizontal_accuracy or keep streak! */
    {
        R9E2EHarness h;
        TCHECK(r9_harness_start(&h, tmp_dir, "t10_m1", bridge_bin) == 0, "T10-m1: start harness");
        if (h.msc_fd >= 0) {
            /* Seed nstate.has_loc BEFORE EVT_SV_STATUS so GGA sets nstate.loc.horizontal_accuracy (~5.2m <= 10m)
             * without accumulating gate epochs (sv_cn0_mono_ms==0), making old L6955 NaN fallback <= 10m! */
            r9_send_nmea_line(h.msc_fd, k_gga_12sv);
            r9_drain_client(h.cfd, 80);
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);

            /* Subcase 1a: 2 clean -> multipath_outlier (600m) -> 2 clean -> MUST stay 0 */
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230400, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: clean ep1 before outlier");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230405, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: clean ep2 before outlier");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230410, 121.473700, 600.0f, k_loc_flags, -1LL, 0) == 0,
                   "T10-m1: multipath_outlier (600m) dropped");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230412, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-outlier clean ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230415, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-outlier clean ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: multipath_outlier reset streak (2 post-drop epochs yield 0 feeds)");

            /* Subcase 1b: invalid_coord (0,0) -> 2 clean -> MUST stay 0 */
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 0.0, 0.0, 4.0f, k_loc_flags, -1LL, 0) == 0,
                   "T10-m1: invalid_coord (0,0) dropped");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230418, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-invalid clean ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230420, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-invalid clean ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: invalid_coord reset streak");

            /* Subcase 1c: stale_pvt (-60s) -> 2 clean -> MUST stay 0 */
            int64_t now_ns = monotonic_ns();
            int64_t stale_ns = (now_ns > 60000000000LL) ? (now_ns - 60000000000LL) : 1LL;
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230422, 121.473700, 4.0f, k_loc_flags, stale_ns, 0) == 0,
                   "T10-m1: stale_pvt (-60s) dropped");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230424, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-stale clean ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230426, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-stale clean ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: stale_pvt reset streak");

            /* Subcase 1d: NaN raw hAcc (with valid nstate.loc<=10m from GGA!) -> MUST NOT bypass gate & MUST reset */
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(30000);
            float nan_fwd_hacc = -1.0f;
            TCHECK(r9_send_loc_wait_ex(h.msc_fd, h.cfd, 31.230428, 121.473700, NAN,
                                       k_loc_flags, -1LL, 1, &nan_fwd_hacc) == 1 &&
                       nan_fwd_hacc > 0.0f && nan_fwd_hacc <= 10.0f,
                   "T10-m1: NaN raw hAcc forwarded with <=10m UI fallback (proving L6955 fallback active)");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: NaN raw hAcc MUST NOT bypass gate via stale nstate.loc.horizontal_accuracy");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230430, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-NaN clean ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230432, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-NaN clean ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: NaN raw hAcc reset streak (2 post-NaN epochs still 0)");

            /* Subcase 1e: 0.0f raw hAcc -> MUST also reject & reset; then 3 consecutive clean epochs release */
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230434, 121.473700, 0.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: 0.0f raw hAcc forwarded to client UI");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230436, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-zero clean ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230438, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-zero clean ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m1: 0.0f raw hAcc reset streak");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230440, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m1: post-zero clean ep3");
            uint64_t dl = monotonic_ms() + 1500ULL;
            while (monotonic_ms() < dl && atomic_load(&h.meng.hw_feed_cnt) == 0) usleep(30000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 1,
                   "T10-m1: 3 clean epochs after reset properly release hw.gnssFeed=1");
        }
        r9_harness_stop(&h);
    }

    /* M2 (P0-1): Stale CN0 across CMD_STOP->CMD_START and CMD_DISABLE->CMD_ENABLE->CMD_START
     *            with $GNGGA(sv=12) + 4 clean EVT_LOCATION and NO new EVT_SV_STATUS MUST yield 0 feeds */
    {
        R9E2EHarness h;
        TCHECK(r9_harness_start(&h, tmp_dir, "t10_m2", bridge_bin) == 0, "T10-m2: start harness");
        if (h.msc_fd >= 0) {
            /* Session 1: strong outdoor CN0=43 */
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(50000);
            TCHECK(send_frame(h.cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T10-m2: CMD_STOP");
            r9_drain_sidecar_cmds(h.msc_fd, 60);
            TCHECK(send_frame(h.cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T10-m2: Session 2 CMD_START");
            r9_drain_sidecar_cmds(h.msc_fd, 60);

            /* Session 2 (indoor, NO new EVT_SV_STATUS): $GNGGA(sv=12) + 4 fixes -> R11 suppresses emit AND R9 keeps 0 feeds */
            r9_send_nmea_line(h.msc_fd, k_gga_12sv);
            r9_drain_client(h.cfd, 80);
            for (int ep = 0; ep < 4; ++ep) {
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230500 + (double)ep * 0.000005,
                                        121.473700, 4.0f, k_loc_flags, -1LL, 0) == 0,
                       "T10-m2: Session 2 no-SV loc suppressed by R11 indoor emit gate");
            }
            usleep(180000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m2: stale CN0 cleared across STOP->START (0 feeds without fresh EVT_SV_STATUS)");

            /* Also verify CMD_DISABLE -> CMD_ENABLE -> CMD_START clears CN0 */
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            TCHECK(send_frame(h.cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) == 0, "T10-m2: CMD_DISABLE");
            r9_drain_sidecar_cmds(h.msc_fd, 60);
            TCHECK(send_frame(h.cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T10-m2: CMD_ENABLE");
            TCHECK(send_frame(h.cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T10-m2: Session 3 CMD_START");
            r9_drain_sidecar_cmds(h.msc_fd, 60);
            r9_send_nmea_line(h.msc_fd, k_gga_12sv);
            r9_drain_client(h.cfd, 80);
            for (int ep = 0; ep < 4; ++ep) {
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230600 + (double)ep * 0.000005,
                                        121.473700, 4.0f, k_loc_flags, -1LL, 0) == 0,
                       "T10-m2: Session 3 no-SV loc suppressed by R11 indoor emit gate");
            }
            usleep(180000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m2: stale CN0 cleared across DISABLE->ENABLE->START");

            /* Fresh EVT_SV_STATUS + 3 clean epochs -> releases hw.gnssFeed=1 */
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            for (int ep = 0; ep < 3; ++ep) {
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230700 + (double)ep * 0.000005,
                                        121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                       "T10-m2: fresh SV clean ep forwarded");
            }
            uint64_t dl = monotonic_ms() + 1500ULL;
            while (monotonic_ms() < dl && atomic_load(&h.meng.hw_feed_cnt) == 0) usleep(30000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 1,
                   "T10-m2: fresh EVT_SV_STATUS + 3 clean epochs releases hw.gnssFeed=1");
        }
        r9_harness_stop(&h);
    }

    /* M3 (P0-2): EVT_SV_STATUS blackout (count=0 and used_sv=0) MUST reset hw_feed_gate streak */
    {
        R9E2EHarness h;
        TCHECK(r9_harness_start(&h, tmp_dir, "t10_m3", bridge_bin) == 0, "T10-m3: start harness");
        if (h.msc_fd >= 0) {
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230800, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: pre-blackout ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230805, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: pre-blackout ep2");

            /* Blackout #1: count=0 */
            r9_send_sv_array(h.msc_fd, strong_cn0, 0u, 0u);
            usleep(50000);
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230808, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: post-blackout0 ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230810, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: post-blackout0 ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m3: EVT_SV_STATUS count=0 blackout reset streak");

            /* Blackout #2: 10 SVs tracked with used_sv=0 (loss of fix) */
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 0u);
            usleep(50000);
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230812, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: post-used0 ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230814, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: post-used0 ep2");
            usleep(120000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                   "T10-m3: EVT_SV_STATUS used_sv=0 degradation reset streak");

            /* 3rd consecutive clean epoch releases */
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230816, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m3: post-used0 ep3");
            uint64_t dl = monotonic_ms() + 1500ULL;
            while (monotonic_ms() < dl && atomic_load(&h.meng.hw_feed_cnt) == 0) usleep(30000);
            TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 1,
                   "T10-m3: 3rd clean epoch after SV recovery releases hw.gnssFeed=1");
        }
        r9_harness_stop(&h);
    }

    /* M4 (P0-1 + P0-2): Sidecar disconnect/reconnect MUST clear CN0 AND reset streak */
    {
        R9E2EHarness h;
        TCHECK(r9_harness_start(&h, tmp_dir, "t10_m4", bridge_bin) == 0, "T10-m4: start harness");
        if (h.msc_fd >= 0) {
            r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
            usleep(40000);
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230900, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m4: pre-drop ep1");
            TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230905, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                   "T10-m4: pre-drop ep2");

            /* Simulate Sidecar crash/disconnect and wait for automatic reconnect */
            close(h.msc_fd);
            h.msc_fd = -1;
            struct pollfd rp = { .fd = h.sc_lfd, .events = POLLIN, .revents = 0 };
            h.msc_fd = (poll(&rp, 1, 3000) > 0) ? accept(h.sc_lfd, NULL, NULL) : -1;
            TCHECK(h.msc_fd >= 0, "T10-m4: bridge reconnected to mock sidecar");
            if (h.msc_fd >= 0) {
                r9_drain_sidecar_cmds(h.msc_fd, 80);
                /* Without fresh EVT_SV_STATUS, even $GNGGA(sv=12) + 3 fixes MUST be suppressed by R11 AND stay 0 feeds */
                r9_send_nmea_line(h.msc_fd, k_gga_12sv);
                r9_drain_client(h.cfd, 80);
                for (int ep = 0; ep < 3; ++ep) {
                    TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230910 + (double)ep * 0.000005,
                                            121.473700, 4.0f, k_loc_flags, -1LL, 0) == 0,
                           "T10-m4: post-reconnect no-SV loc suppressed by R11 indoor emit gate");
                }
                usleep(150000);
                TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                       "T10-m4: sidecar disconnect cleared stale CN0 (0 feeds without fresh SV)");

                /* Fresh EVT_SV_STATUS + 2 clean epochs -> MUST still stay 0 (streak reset!) */
                r9_send_sv_array(h.msc_fd, strong_cn0, 10u, 10u);
                usleep(40000);
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230925, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                       "T10-m4: post-reconnect fresh-SV ep1");
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230928, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                       "T10-m4: post-reconnect fresh-SV ep2");
                usleep(120000);
                TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 0,
                       "T10-m4: sidecar reconnect reset streak (2 epochs still blocked)");

                /* 3rd clean epoch releases */
                TCHECK(r9_send_loc_wait(h.msc_fd, h.cfd, 31.230931, 121.473700, 4.0f, k_loc_flags, -1LL, 1) == 1,
                       "T10-m4: post-reconnect fresh-SV ep3");
                uint64_t dl = monotonic_ms() + 1500ULL;
                while (monotonic_ms() < dl && atomic_load(&h.meng.hw_feed_cnt) == 0) usleep(30000);
                TCHECK(atomic_load(&h.meng.hw_feed_cnt) == 1,
                       "T10-m4: 3rd clean epoch after sidecar reconnect releases hw.gnssFeed=1");
            }
        }
        r9_harness_stop(&h);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--probe-net-once") == 0) {
        unsetenv("DIJUN_GNSS_NET_STATE_PATH");
        int conn = bridge_probe_net_connected();
        printf("NET_CONNECTED=%d\n", conn);
        return 0;
    }
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <tmp_dir> <host_bridge_bin> <host_runner_bin>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *tmp_dir    = argv[1];
    const char *bridge_bin = argv[2];
    const char *runner_bin = argv[3];
    (void)mkdir(tmp_dir, 0700);
    int fd_before = count_open_fds();

    test_t3_last_fix_unit_fail_closed(tmp_dir);
    test_t4_location_engine_offline_and_hw_feed(tmp_dir);
    test_t1_t2_t3_t5_e2e(tmp_dir, bridge_bin, runner_bin);
    test_t7_udp_route_probe_no_env();
    test_t8_r7_gnss_boot_ts_monotonic_clamp(tmp_dir, bridge_bin, runner_bin);
    test_t9_r9_hw_feed_multipath_and_stability_gate(tmp_dir, bridge_bin);
    test_t10_r9_r1_audit_e2e_regressions(tmp_dir, bridge_bin);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "T6: global fd_delta == 0");

    rm_tree(tmp_dir);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[TRACK_E_SUMMARY] pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0) ? 0 : 1;
}
