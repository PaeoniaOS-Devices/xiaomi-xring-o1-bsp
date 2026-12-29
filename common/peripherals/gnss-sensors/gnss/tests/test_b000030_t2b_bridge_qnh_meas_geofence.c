/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t2b_bridge_qnh_meas_geofence.c
 *
 * Comprehensive Track 2B host unit + E2E integration test suite:
 *   1. F3: Pure musl /dev/wwanD0AGNSS proxy wired in dijun_gnss_bridge.c,
 *      net_handle=0ULL, DIJUN_GNSS_USE_NATIVE_AGNSS toggle, offline_privacy_mode
 *      hot-switch (immediate TCP close + 0 B outbound for domain & literal IP),
 *      desensitized supl_* counters in gnss_bridge.status (zero IP/domain PII).
 *   2. F5: screen_brightness strictly in-place O_WRONLY|O_TRUNC write preserving
 *      st_ino and delivering inotify IN_MODIFY (zero rename/unlink, symlink reject).
 *   3. F6: Production nlp_config.json (qepo_enabled=false, nlp_emit_hw_location=false),
 *      dijun_nlp_resolver refuses EPOHAL.DAT overwrite (managed_mnld), and
 *      read-only 5-file ephemeris stat() probe bitmask in gnss_bridge.status.
 *   4. QNH: $GNGGA f[11] geoid separation parsing ([-120, 120], fix_q>0 gate),
 *      rejection of raw ellipsoidal height / stale geoid / baro self-feed,
 *      MSL and h_ellip-N calibration + atomic baro_qnh.json + status fields.
 *   5. EVT_MEASUREMENT defensive validation (bridge + vendorGnssAdapter.so)
 *      with malformed drop + unused tail zeroing, plus 0 Hz gated circular
 *      Geofence engine (64-slot limit, ID conflict, Haversine hysteresis,
 *      ENTER/EXIT/DWELL, pause/resume, E2E bridge + adapter checks, fd_delta=0).
 *
 * Args: <tmp_dir> <host_dijun_gnss_bridge_bin> <host_vendorGnssAdapter_so> <prod_nlp_config_json>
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
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_GNSS_BRIDGE_NO_MAIN
#include "dijun_gnss_bridge.c"
#undef DIJUN_GNSS_BRIDGE_NO_MAIN

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            atomic_fetch_add(&g_pass, 1);                                      \
        } else {                                                               \
            atomic_fetch_add(&g_fail, 1);                                      \
            fprintf(stderr, "[T2B_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        }                                                                      \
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

static int write_text_mode(const char *path, const char *txt, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    ssize_t wn = write(fd, txt, len);
    int rc = (wn == (ssize_t)len) ? 0 : -1;
    close(fd);
    return rc;
}

static int write_bytes_mode(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    ssize_t wn = write(fd, buf, len);
    int rc = (wn == (ssize_t)len) ? 0 : -1;
    close(fd);
    return rc;
}

static int read_text_all(const char *path, char *buf, size_t cap)
{
    if (!buf || cap == 0u) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t n = read(fd, buf + off, cap - 1u - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    return (int)off;
}

static void make_nmea(const char *body, char *out, size_t cap)
{
    uint8_t cs = 0u;
    for (const char *p = body; *p; ++p) cs ^= (uint8_t)(*p);
    snprintf(out, cap, "$%s*%02X\r\n", body, (unsigned)cs);
}

static int listen_unix_sock(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sun.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (bind(fd, (const struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix_wait(const char *path, int tries)
{
    for (int i = 0; i < tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
        if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) == 0) {
            return fd;
        }
        close(fd);
        (void)poll(NULL, 0, 20);
    }
    return -1;
}

static int recv_wire_frame(int fd, DijunGnssFrameHdr *hdr, uint8_t *buf, size_t cap, int tmo_ms)
{
    int rc = recv_exact(fd, hdr, sizeof(*hdr), tmo_ms);
    if (rc != 0) return rc;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->payload_len > cap) return -EPROTO;
    if (hdr->payload_len > 0u) {
        rc = recv_exact(fd, buf, hdr->payload_len, tmo_ms);
        if (rc != 0) return rc;
    }
    return 0;
}

static int wait_for_msg(int fd, uint16_t want_type, DijunGnssFrameHdr *hdr,
                        uint8_t *buf, size_t cap, int max_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)max_ms;
    while (monotonic_ms() < dl) {
        int rem = (int)(dl - monotonic_ms());
        if (rem <= 0) break;
        int rc = recv_wire_frame(fd, hdr, buf, cap, rem > 200 ? 200 : rem);
        if (rc == -ETIMEDOUT) continue;
        if (rc != 0) return rc;
        if (hdr->msg_type == want_type) return 0;
    }
    return -ETIMEDOUT;
}

/* ==================== Helpers for AGNSS CLDMA frames ==================== */
static void put_u16_le(uint8_t *b, size_t *off, uint16_t v)
{
    b[*off] = (uint8_t)(v & 0xFFu);
    b[*off + 1u] = (uint8_t)((v >> 8) & 0xFFu);
    *off += 2u;
}

static void put_i32_le(uint8_t *b, size_t *off, int32_t v)
{
    uint32_t u = (uint32_t)v;
    for (size_t i = 0u; i < 4u; ++i) b[*off + i] = (uint8_t)((u >> (i * 8u)) & 0xFFu);
    *off += 4u;
}

static void put_i64_le(uint8_t *b, size_t *off, int64_t v)
{
    uint64_t u = (uint64_t)v;
    for (size_t i = 0u; i < 8u; ++i) b[*off + i] = (uint8_t)((u >> (i * 8u)) & 0xFFu);
    *off += 8u;
}

static int32_t get_i32_le(const uint8_t *b, size_t *off)
{
    uint32_t u = (uint32_t)b[*off] | ((uint32_t)b[*off + 1u] << 8) |
                 ((uint32_t)b[*off + 2u] << 16) | ((uint32_t)b[*off + 3u] << 24);
    *off += 4u;
    return (int32_t)u;
}

static int send_cldma_req(int fd, const uint8_t *payload, size_t plen)
{
    uint8_t frame[2048];
    size_t total = 0u;
    int rc = dijun_agnss_encode_frame(frame, sizeof(frame), payload, plen, &total);
    if (rc != 0) return rc;
    return send_all(fd, frame, total);
}

static int recv_cldma_msg(int fd, uint8_t *payload, size_t cap,
                          int32_t *out_proto, int32_t *out_mid, size_t *out_plen, int tmo_ms)
{
    uint8_t szb[4];
    int rc = recv_exact(fd, szb, 4u, tmo_ms);
    if (rc != 0) return rc;
    size_t off = 0u;
    int32_t msz = get_i32_le(szb, &off);
    if (msz < 8 || (size_t)msz > cap) return -EPROTO;
    rc = recv_exact(fd, payload, (size_t)msz, tmo_ms);
    if (rc != 0) return rc;
    off = 0u;
    if (out_proto) *out_proto = get_i32_le(payload, &off);
    if (out_mid) *out_mid = get_i32_le(payload, &off);
    if (out_plen) *out_plen = (size_t)msz;
    return 0;
}

typedef struct {
    int        lfd;
    uint16_t   port;
    atomic_int stop;
    atomic_int accept_cnt;
    atomic_int rx_bytes;
} TcpEchoSrv;

static void *tcp_echo_thread(void *arg)
{
    TcpEchoSrv *s = (TcpEchoSrv *)arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) continue;
        atomic_fetch_add(&s->accept_cnt, 1);
        uint8_t buf[256];
        for (;;) {
            if (atomic_load(&s->stop)) break;
            struct pollfd cp = { .fd = cfd, .events = POLLIN, .revents = 0 };
            int pr = poll(&cp, 1, 50);
            if (pr < 0) break;
            if (pr == 0) continue;
            ssize_t r = recv(cfd, buf, sizeof(buf), 0);
            if (r <= 0) break;
            atomic_fetch_add(&s->rx_bytes, (int)r);
            (void)send(cfd, buf, (size_t)r, MSG_NOSIGNAL);
        }
        close(cfd);
    }
    return NULL;
}

/* ==================== Test 1: F3 native AGNSS proxy + privacy hot-switch ==================== */
static void test_f3_agnss_proxy_and_privacy(const char *td)
{
    /* Verify DIJUN_GNSS_USE_NATIVE_AGNSS default=1, explicit "0"=0 */
    unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");
    TCHECK(bridge_use_native_agnss() == 1, "F3 default DIJUN_GNSS_USE_NATIVE_AGNSS == 1");
    setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
    TCHECK(bridge_use_native_agnss() == 1, "F3 explicit 1 == 1");
    setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
    TCHECK(bridge_use_native_agnss() == 0, "F3 explicit 0 == 0");
    unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");

    /* Start local loopback TCP echo server */
    TcpEchoSrv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    TCHECK(srv.lfd >= 0, "F3 echo socket");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    TCHECK(bind(srv.lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(srv.lfd, 4) == 0,
           "F3 echo bind/listen");
    socklen_t slen = sizeof(sin);
    TCHECK(getsockname(srv.lfd, (struct sockaddr *)&sin, &slen) == 0, "F3 getsockname");
    srv.port = ntohs(sin.sin_port);
    pthread_t echo_tid;
    TCHECK(pthread_create(&echo_tid, NULL, tcp_echo_thread, &srv) == 0, "F3 start echo thread");

    /* Setup privacy file (initially 0) + status mirror path */
    char priv_p[256], status_p[256];
    snprintf(priv_p, sizeof(priv_p), "%s/f3_priv.conf", td);
    snprintf(status_p, sizeof(status_p), "%s/f3_gnss.status", td);
    TCHECK(write_text_mode(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "F3 write priv=0");
    setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
    bridge_dnsproxy_init_priv_base(priv_p, 0, 0);

    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "F3 socketpair");
    TCHECK(bridge_agnss_start_with_fd(sp[1], 1) == 0, "F3 bridge_agnss_start_with_fd");

    /* 1. agpsReady -> proxyReady ONLY */
    uint8_t req[256], rsp[1024];
    size_t off = 0u, rlen = 0u;
    int32_t proto = 0, mid = 0;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_AGPS_READY);
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "F3 send agpsReady");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 1000) == 0 &&
           proto == DIJUN_AGNSS_PROTO_RESP && mid == DIJUN_AGNSS_RESP_PROXY_READY,
           "F3 agpsReady -> proxyReady");

    /* 2. dnsQuery("127.0.0.1") -> dnsQueryResult(0) + timeSync (OS4 0xddb8: no u8 present byte) */
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_DNS_QUERY);
    put_i32_le(req, &off, 10);
    memcpy(req + off, "127.0.0.1", 10u);
    off += 10u;
    put_u16_le(req, &off, srv.port);
    put_i64_le(req, &off, 12345LL);
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "F3 send dnsQuery");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           proto == DIJUN_AGNSS_PROTO_RESP && mid == DIJUN_AGNSS_RESP_DNS_QUERY_RESULT,
           "F3 got dnsQueryResult");
    size_t ro = 8u;
    TCHECK(get_i32_le(rsp, &ro) == 0, "F3 dnsQueryResult == 0");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 1000) == 0 &&
           proto == DIJUN_AGNSS_PROTO_RESP && mid == DIJUN_AGNSS_RESP_TIME_SYNC,
           "F3 dnsQueryResult(0) followed by timeSync");

    /* 3. connectServer(sid=7, 127.0.0.1:port) + sendData -> echo receiveData */
    DijunAgnssSocAddress soc;
    memset(&soc, 0, sizeof(soc));
    soc.v4_valid    = 1;
    soc.v4_family   = AF_INET;
    soc.v4_socktype = SOCK_STREAM;
    soc.v4_protocol = IPPROTO_TCP;
    soc.v4_port     = htons(srv.port);
    soc.v4_addr     = (int32_t)htonl(INADDR_LOOPBACK);
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 7);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "F3 encode soc_addr");
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "F3 send connectServer");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "F3 got connectResult");
    ro = 8u;
    TCHECK(get_i32_le(rsp, &ro) == 7 && get_i32_le(rsp, &ro) == 0, "F3 connectResult(7, 0)");

    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_SEND_DATA);
    put_i32_le(req, &off, 7);
    put_i32_le(req, &off, 5);
    memcpy(req + off, "HELLO", 5u);
    off += 5u;
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "F3 sendData HELLO");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_RECEIVE_DATA, "F3 got echoed receiveData");

    /* 4. Hot-switch offline_privacy_mode=1 -> immediate disconnectResult + 0 B blocked */
    int accepts_before = atomic_load(&srv.accept_cnt);
    bridge_dnsproxy_sync_priv_hint(NULL, 1);
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_DISCONNECT_RESULT, "F3 privacy hot-switch closed active TCP");

    /* Literal IP connect while offline -> blocked (-1), zero server accepts */
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 8);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "F3 encode soc_addr 2");
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "F3 send offline literal-IP connectServer");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "F3 offline connectResult");
    ro = 8u;
    TCHECK(get_i32_le(rsp, &ro) == 8 && get_i32_le(rsp, &ro) == DIJUN_AGNSS_RES_FAIL,
           "F3 offline literal-IP connect rejected (-1)");
    TCHECK(atomic_load(&srv.accept_cnt) == accepts_before, "F3 offline literal-IP sent 0 B");

    /* Check desensitized stats & status mirror */
    DijunAgnssProxyStats ps;
    bridge_agnss_get_stats(&ps);
    TCHECK(ps.supl_dns_ok >= 1u && ps.supl_tcp_conn >= 1u &&
           ps.supl_tx_bytes >= 5u && ps.supl_rx_bytes >= 5u &&
           ps.supl_priv_blocked >= 1u,
           "F3 desensitized stats populated");

    SessionMirrorCtx mc;
    NmeaState ns;
    memset(&mc, 0, sizeof(mc));
    memset(&ns, 0, sizeof(ns));
    mc.last_offline_priv = 1;
    flush_session_status_mirror(&mc, 1, &ns, 0u, "f3_test", "none", monotonic_ms());
    char stbuf[2048];
    TCHECK(read_text_all(status_p, stbuf, sizeof(stbuf)) > 0, "F3 read status mirror");
    int f3_st_ok = (strstr(stbuf, "supl_dns_ok=1 ") != NULL &&
                    strstr(stbuf, "supl_dns_fail=") != NULL &&
                    strstr(stbuf, "supl_tcp_conn=1 ") != NULL &&
                    strstr(stbuf, "supl_rx_bytes=5 ") != NULL &&
                    strstr(stbuf, "supl_tx_bytes=5 ") != NULL &&
                    strstr(stbuf, "supl_priv_blocked=") != NULL &&
                    strstr(stbuf, "supl_priv_blocked=0 ") == NULL);
    if (!f3_st_ok) {
        fprintf(stderr, "F3_STATUS=%s", stbuf);
    }
    TCHECK(f3_st_ok, "F3 status mirror exports all 6 supl_* counters");
    TCHECK(strstr(stbuf, "127.0.0.1") == NULL && strstr(stbuf, "supl.bd-caict.com") == NULL,
           "F3 status mirror contains zero IP or domain PII");

    /* Flip privacy back to 0 via nlp_privacy.conf and verify bridge_dnsproxy_is_offline reloads */
    TCHECK(write_text_mode(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "F3 flip priv file=0");
    struct timespec ut[2];
    ut[0].tv_sec = time(NULL) + 2; ut[0].tv_nsec = 0;
    ut[1] = ut[0];
    (void)utimensat(AT_FDCWD, priv_p, ut, 0);
    TCHECK(bridge_dnsproxy_is_offline(NULL) == 0, "F3 privacy conf reload 1->0");

    /* P0-1 regression: nlp_privacy.conf(=0) exists and cached_present==0 (no prior DNS read).
     * IPC SET_PRIVACY_MODE(1) must override file=0, keep blocking even after is_offline() &
     * stale worker hint(0), immediately close active TCP, and release only on new mtime/ino. */
    char priv0_p[256];
    snprintf(priv0_p, sizeof(priv0_p), "%s/f3_priv_p01.conf", td);
    TCHECK(write_text_mode(priv0_p, "offline_privacy_mode=0\n", 0644) == 0, "P0-1 write priv=0");
    bridge_dnsproxy_init_priv_base(priv0_p, 0, 0); /* cached_present == 0 */
    bridge_dnsproxy_set_ipc_privacy(1);
    TCHECK(bridge_dnsproxy_is_offline(NULL) == 1, "P0-1 IPC override(1) beats unread file=0");
    bridge_dnsproxy_sync_priv_hint(NULL, 0); /* stale worker hint must not clobber IPC override */
    TCHECK(bridge_dnsproxy_is_offline(NULL) == 1, "P0-1 stale hint(0) cannot revert IPC override");
    /* Send connectServer(sid=9) while IPC override=1 -> blocked (-1), 0 accepts */
    accepts_before = atomic_load(&srv.accept_cnt);
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 9);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "P0-1 encode soc 9");
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "P0-1 send connectServer 9");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "P0-1 got connectResult 9");
    ro = 8u;
    TCHECK(get_i32_le(rsp, &ro) == 9 && get_i32_le(rsp, &ro) == DIJUN_AGNSS_RES_FAIL &&
           atomic_load(&srv.accept_cnt) == accepts_before, "P0-1 IPC override blocks TCP 0 B");
    /* Now update nlp_privacy.conf mtime/ino with =0 -> override releases cleanly */
    TCHECK(write_text_mode(priv0_p, "offline_privacy_mode=0\n", 0644) == 0, "P0-1 touch file=0");
    ut[0].tv_sec = time(NULL) + 4; ut[0].tv_nsec = 0; ut[1] = ut[0];
    (void)utimensat(AT_FDCWD, priv0_p, ut, 0);
    TCHECK(bridge_dnsproxy_is_offline(NULL) == 0, "P0-1 new mtime releases IPC override");

    /* P0-1 live TCP disconnect with unread priv=0 file: open TCP, reset base(cached_present=0),
     * then IPC set_privacy(1) must immediately close the live TCP socket. */
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 10);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "P0-1 encode soc 10");
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "P0-1 connect live TCP 10");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "P0-1 connectResult 10");
    bridge_dnsproxy_init_priv_base(priv0_p, 0, 0); /* simulate cached_present == 0 */
    bridge_dnsproxy_set_ipc_privacy(1);
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_DISCONNECT_RESULT, "P0-1 IPC(1) closes live TCP despite priv=0 file");

    /* P0-3 regression: CLDMA disconnect -> exit pipe fires -> auto reap -> stats retained ->
     * idle 0 Hz (-1) vs active bounded backoff -> reopen restores SUPL TX/RX & fd_delta=0. */
    close(sp[0]);
    sp[0] = -1;
    int exit_fd = bridge_agnss_get_exit_fd();
    struct pollfd epfd = { .fd = exit_fd, .events = POLLIN, .revents = 0 };
    TCHECK(exit_fd >= 0 && poll(&epfd, 1, 2000) > 0, "P0-3 exit pipe fires on CLDMA close");
    uint64_t rnow = monotonic_ms();
    TCHECK(bridge_agnss_reap_if_exited(rnow, 1) == 1 && !bridge_agnss_is_running(),
           "P0-3 supervisor reaped exited proxy cleanly");
    TCHECK(bridge_agnss_compute_timeout_ms(0, 1, rnow) == -1,
           "P0-3 idle mode stays strictly 0 Hz (-1)");
    int active_tmo = bridge_agnss_compute_timeout_ms(1, 1, rnow);
    TCHECK(active_tmo >= 0 && active_tmo <= 5000,
           "P0-3 active mode schedules bounded retry backoff");

    /* Reopen on new socketpair after flipping privacy back to 0 */
    bridge_dnsproxy_init_priv_base(priv_p, 0, 0);
    int sp2[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp2) == 0, "P0-3 socketpair 2");
    TCHECK(bridge_agnss_start_with_fd(sp2[1], 1) == 0 && bridge_agnss_is_running(),
           "P0-3 reopen proxy after CLDMA disconnect");
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 11);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "P0-3 encode soc 11");
    TCHECK(send_cldma_req(sp2[0], req, off) == 0, "P0-3 connectServer 11");
    TCHECK(recv_cldma_msg(sp2[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "P0-3 connectResult 11");
    ro = 8u;
    TCHECK(get_i32_le(rsp, &ro) == 11 && get_i32_le(rsp, &ro) == 0, "P0-3 connectResult(11, 0)");
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_SEND_DATA);
    put_i32_le(req, &off, 11);
    put_i32_le(req, &off, 5);
    memcpy(req + off, "WORLD", 5u);
    off += 5u;
    TCHECK(send_cldma_req(sp2[0], req, off) == 0, "P0-3 sendData WORLD");
    TCHECK(recv_cldma_msg(sp2[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_RECEIVE_DATA, "P0-3 received echoed WORLD after reopen");
    bridge_agnss_get_stats(&ps);
    TCHECK(ps.supl_tx_bytes >= 10u && ps.supl_rx_bytes >= 10u && ps.supl_tcp_conn >= 2u,
           "P0-3 cumulative stats preserved across disconnect+reopen");

    bridge_agnss_shutdown();
    close(sp2[0]);
    atomic_store(&srv.stop, 1);
    pthread_join(echo_tid, NULL);
    close(srv.lfd);
}

/* ==================== Test R2: P0-1 prc==0 timeout/privacy + P1-1 smon ENOBUFS/POLLERR ==================== */
static atomic_int g_r2_off_mode = 0;
static atomic_int g_r2_off_calls = 0;
static int r2_offline_flip_cb(void *user)
{
    (void)user;
    int c = atomic_fetch_add(&g_r2_off_calls, 1);
    int m = atomic_load(&g_r2_off_mode);
    if (m == 1) return 1;
    if (m == 2 && c >= 1) return 1;
    return 0;
}

static int g_r2_recv_calls = 0;
static int g_r2_recv_scenario = 0;
static ssize_t r2_mock_uevent_recv(int fd, void *buf, size_t len, int flags)
{
    (void)fd; (void)flags;
    int idx = g_r2_recv_calls++;
    if (g_r2_recv_scenario == 0) {
        if (idx == 0) { errno = ENOBUFS; return -1; }
        if (idx == 1) {
            const char msg[] = "change@/devices/platform/backlight\0SUBSYSTEM=backlight\0";
            size_t cp = (sizeof(msg) < len) ? sizeof(msg) : len;
            memcpy(buf, msg, cp);
            return (ssize_t)cp;
        }
        errno = EAGAIN;
        return -1;
    }
    /* Pathological ENOBUFS flood must stop at bounded 64 iterations */
    errno = ENOBUFS;
    return -1;
}

static int count_proc_inotify_fds(pid_t pid)
{
    char fddir[64];
    snprintf(fddir, sizeof(fddir), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(fddir);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char lp[128], dst[256];
        snprintf(lp, sizeof(lp), "%s/%s", fddir, de->d_name);
        ssize_t n = readlink(lp, dst, sizeof(dst) - 1u);
        if (n > 0) {
            dst[n] = '\0';
            if (strstr(dst, "inotify") != NULL) cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void test_r2_prc0_and_smon_enobufs(const char *td)
{
    /* Start loopback echo server */
    TcpEchoSrv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    TCHECK(srv.lfd >= 0, "R2 echo socket");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    TCHECK(bind(srv.lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(srv.lfd, 4) == 0,
           "R2 echo bind/listen");
    socklen_t slen = sizeof(sin);
    TCHECK(getsockname(srv.lfd, (struct sockaddr *)&sin, &slen) == 0, "R2 getsockname");
    srv.port = ntohs(sin.sin_port);
    pthread_t echo_tid;
    TCHECK(pthread_create(&echo_tid, NULL, tcp_echo_thread, &srv) == 0, "R2 start echo");

    /* R2 P0-1a: Force fill_pollfds() to return tmo=0 -> poll() returns prc==0 while NO fd
     * is ready. Before fix, bridge_agnss_thread_main skipped prc==0 and spun 100% CPU forever! */
    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "R2 P0-1 socketpair");
    BridgeAgnssSup sup;
    memset(&sup, 0, sizeof(sup));
    sup.stop_pipe[0] = -1;
    sup.stop_pipe[1] = -1;
    TCHECK(pipe2(sup.stop_pipe, O_NONBLOCK | O_CLOEXEC) == 0, "R2 P0-1 stop_pipe");
    atomic_store(&g_r2_off_mode, 0);
    atomic_store(&g_r2_off_calls, 0);
    DijunAgnssProxyCfg pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.cldma_fd = sp[1];
    pcfg.own_cldma_fd = 1;
    pcfg.connect_timeout_ms = 120;
    pcfg.is_offline_fn = r2_offline_flip_cb;
    sup.p = dijun_agnss_proxy_create(&pcfg);
    TCHECK(sup.p != NULL, "R2 P0-1 create proxy");
    TCHECK(pthread_create(&sup.tid, NULL, bridge_agnss_thread_main, &sup) == 0,
           "R2 P0-1 start supervisor");

    uint8_t req[256], rsp[1024];
    size_t off = 0u, rlen = 0u;
    int32_t proto = 0, mid = 0;
    DijunAgnssSocAddress soc;
    memset(&soc, 0, sizeof(soc));
    soc.v4_valid = 1; soc.v4_family = AF_INET; soc.v4_socktype = SOCK_STREAM;
    soc.v4_protocol = IPPROTO_TCP; soc.v4_port = htons(srv.port);
    soc.v4_addr = (int32_t)htonl(INADDR_LOOPBACK);
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 30);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "R2 P0-1 enc soc");
    TCHECK(send_cldma_req(sp[0], req, off) == 0, "R2 P0-1 connect 30");
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "R2 P0-1 connected 30");

    /* Flip offline cb ON via fill_pollfds -> tmo=0 -> prc==0 (no wake_pipe write!) */
    atomic_store(&g_r2_off_calls, 0);
    atomic_store(&g_r2_off_mode, 2);
    /* Write 1 byte to stop_pipe (with stop_req=0) only to cycle loop once into fill_pollfds */
    uint8_t wb = 'W';
    ssize_t wr = write(sup.stop_pipe[1], &wb, 1u);
    (void)wr;
    TCHECK(recv_cldma_msg(sp[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 1500) == 0 &&
           mid == DIJUN_AGNSS_RESP_DISCONNECT_RESULT,
           "R2 P0-1 prc==0 closed active TCP immediately without busy-loop");
    DijunAgnssProxyStats r2st;
    dijun_agnss_proxy_get_stats(sup.p, &r2st);
    TCHECK(r2st.active_sessions == 0u && r2st.supl_priv_blocked >= 1u,
           "R2 P0-1 active_sessions=0 priv_blocked>=1 after prc==0");

    atomic_store(&sup.stop_req, 1);
    wr = write(sup.stop_pipe[1], &wb, 1u);
    (void)wr;
    pthread_join(sup.tid, NULL);
    dijun_agnss_proxy_destroy(sup.p);
    close(sup.stop_pipe[0]);
    close(sup.stop_pipe[1]);
    close(sp[0]);

    /* R2 P0-1b: Real bridge_agnss_start_with_fd + external nlp_privacy.conf flip=1 + active TCP */
    char pconf[256];
    snprintf(pconf, sizeof(pconf), "%s/r2_priv.conf", td);
    TCHECK(write_text_mode(pconf, "offline_privacy_mode=0\n", 0644) == 0, "R2 P0-1b write priv=0");
    bridge_dnsproxy_init_priv_base(pconf, 0, 0);
    int spb[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, spb) == 0, "R2 P0-1b socketpair");
    TCHECK(bridge_agnss_start_with_fd(spb[1], 1) == 0, "R2 P0-1b start_with_fd");
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(req, &off, 31);
    TCHECK(dijun_agnss_encode_soc_address(req, sizeof(req), &off, &soc) == 0, "R2 P0-1b enc 31");
    TCHECK(send_cldma_req(spb[0], req, off) == 0, "R2 P0-1b connect 31");
    TCHECK(recv_cldma_msg(spb[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_CONNECT_RESULT, "R2 P0-1b connected 31");
    TCHECK(write_text_mode(pconf, "offline_privacy_mode=1\n", 0644) == 0, "R2 P0-1b ext flip=1");
    struct timespec ut2[2];
    ut2[0].tv_sec = time(NULL) + 6; ut2[0].tv_nsec = 0; ut2[1] = ut2[0];
    (void)utimensat(AT_FDCWD, pconf, ut2, 0);
    /* Trigger sendData so loop checks external privacy file and immediately closes TCP */
    off = 0u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_SEND_DATA);
    put_i32_le(req, &off, 31);
    put_i32_le(req, &off, 4);
    memcpy(req + off, "TEST", 4u);
    off += 4u;
    TCHECK(send_cldma_req(spb[0], req, off) == 0, "R2 P0-1b sendData after ext flip=1");
    TCHECK(recv_cldma_msg(spb[0], rsp, sizeof(rsp), &proto, &mid, &rlen, 2000) == 0 &&
           mid == DIJUN_AGNSS_RESP_DISCONNECT_RESULT,
           "R2 P0-1b external priv=1 closes TCP via start_with_fd");
    bridge_agnss_get_stats(&r2st);
    TCHECK(r2st.active_sessions == 0u && r2st.supl_priv_blocked >= 1u,
           "R2 P0-1b active_sessions=0 priv_blocked>=1");
    bridge_agnss_shutdown();
    close(spb[0]);
    atomic_store(&srv.stop, 1);
    pthread_join(echo_tid, NULL);
    close(srv.lfd);

    /* R2 P1-1: ENOBUFS/POLLERR/POLLHUP/POLLNVAL handling in DijunScreenMonitor */
    DijunScreenMonitor m;
    screen_monitor_init_empty(&m);
    int dsp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, dsp) == 0,
           "R2 P1-1 dgram pair");
    m.uevent_fd = dsp[0];
    g_r2_recv_calls = 0;
    g_r2_recv_scenario = 0;
    int rel = screen_monitor_drain_uevent_ex(&m, POLLERR, r2_mock_uevent_recv);
    TCHECK(rel == 1 && g_r2_recv_calls == 3 && m.uevent_fd == dsp[0],
           "R2 P1-1 ENOBUFS sets relevant=1 and keeps draining until EAGAIN");

    g_r2_recv_calls = 0;
    g_r2_recv_scenario = 1;
    rel = screen_monitor_drain_uevent_ex(&m, POLLERR, r2_mock_uevent_recv);
    TCHECK(rel == 1 && g_r2_recv_calls == 64 && m.uevent_fd == dsp[0],
           "R2 P1-1 ENOBUFS flood bounded at 64 iterations");

    /* POLLERR with zero bytes clears SO_ERROR safely */
    TCHECK(screen_monitor_drain_uevent(&m, POLLERR) == 0 && m.uevent_fd == dsp[0],
           "R2 P1-1 real POLLERR clears SO_ERROR cleanly");
    /* POLLHUP closes uevent_fd to prevent 100% CPU busy-loop */
    (void)screen_monitor_drain_uevent(&m, POLLHUP);
    TCHECK(m.uevent_fd == -1, "R2 P1-1 POLLHUP closes uevent_fd");
    close(dsp[1]);

    /* inotify POLLERR|POLLHUP closes inotify_fd cleanly */
    char bl_dir[256];
    snprintf(bl_dir, sizeof(bl_dir), "%s/r2_bl_dir", td);
    (void)mkdir(bl_dir, 0755);
    char bl_f[300];
    snprintf(bl_f, sizeof(bl_f), "%s/bl", bl_dir);
    (void)write_text_mode(bl_f, "255\n", 0644);
    screen_monitor_open(&m, bl_f);
    TCHECK(m.inotify_fd >= 0, "R2 P1-1 open inotify");
    (void)screen_monitor_drain_inotify(&m, POLLERR | POLLHUP);
    TCHECK(m.inotify_fd == -1 && m.watch_fd == -1,
           "R2 P1-1 inotify POLLERR|POLLHUP closes fd safely");
}

/* ==================== Test 2: F5 screen_brightness in-place write ==================== */
static void test_f5_screen_brightness_inplace(const char *td)
{
    char bl_p[256], sb_p[256], sym_p[256], miss_p[256];
    snprintf(bl_p, sizeof(bl_p), "%s/f5_backlight", td);
    snprintf(sb_p, sizeof(sb_p), "%s/f5_screen_brightness", td);
    snprintf(sym_p, sizeof(sym_p), "%s/f5_sb_sym", td);
    snprintf(miss_p, sizeof(miss_p), "%s/f5_sb_missing", td);

    TCHECK(write_text_mode(bl_p, "120\n", 0644) == 0, "F5 seed backlight=120");
    TCHECK(write_text_mode(sb_p, "0\n", 0664) == 0, "F5 seed screen_brightness=0");
    struct stat st0, st1;
    TCHECK(stat(sb_p, &st0) == 0, "F5 stat initial sb");

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    TCHECK(ifd >= 0, "F5 inotify_init1");
    int wd = inotify_add_watch(ifd, sb_p, IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF);
    TCHECK(wd >= 0, "F5 inotify_add_watch");

    setenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH", sb_p, 1);
    atomic_store_explicit(&g_screen_bri_last_state, -1, memory_order_relaxed);
    bridge_sync_screen_brightness(bl_p);

    char val[32];
    TCHECK(read_text_all(sb_p, val, sizeof(val)) > 0 && strcmp(val, "255\n") == 0,
           "F5 screen on wrote 255\\n");
    TCHECK(stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
           "F5 screen on preserved st_ino");

    uint8_t evbuf[1024];
    int saw_mod = 0, saw_bad = 0;
    ssize_t en = read(ifd, evbuf, sizeof(evbuf));
    for (ssize_t p = 0; en > 0 && p + (ssize_t)sizeof(struct inotify_event) <= en; ) {
        const struct inotify_event *ev = (const struct inotify_event *)(evbuf + p);
        if (ev->mask & IN_MODIFY) saw_mod++;
        if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) saw_bad++;
        p += (ssize_t)(sizeof(struct inotify_event) + ev->len);
    }
    TCHECK(saw_mod >= 1 && saw_bad == 0, "F5 inotify IN_MODIFY fired without unlink/rename");

    /* Flip off -> 0\n, verify inode unchanged & IN_MODIFY fired */
    TCHECK(write_text_mode(bl_p, "0\n", 0644) == 0, "F5 backlight=0");
    bridge_sync_screen_brightness(bl_p);
    TCHECK(read_text_all(sb_p, val, sizeof(val)) > 0 && strcmp(val, "0\n") == 0,
           "F5 screen off wrote 0\\n");
    TCHECK(stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
           "F5 screen off preserved st_ino");

    saw_mod = 0; saw_bad = 0;
    en = read(ifd, evbuf, sizeof(evbuf));
    for (ssize_t p = 0; en > 0 && p + (ssize_t)sizeof(struct inotify_event) <= en; ) {
        const struct inotify_event *ev = (const struct inotify_event *)(evbuf + p);
        if (ev->mask & IN_MODIFY) saw_mod++;
        if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) saw_bad++;
        p += (ssize_t)(sizeof(struct inotify_event) + ev->len);
    }
    TCHECK(saw_mod >= 1 && saw_bad == 0, "F5 screen off fired IN_MODIFY only");

    /* Reject symlink and do not create missing file */
    TCHECK(symlink(sb_p, sym_p) == 0, "F5 create symlink");
    TCHECK(bridge_write_screen_brightness_inplace(sym_p, 1) == -ELOOP, "F5 rejects symlink");
    TCHECK(bridge_write_screen_brightness_inplace(miss_p, 1) == -ENOENT, "F5 no O_CREAT on missing");
    TCHECK(access(miss_p, F_OK) != 0, "F5 missing file not created");

    close(ifd);
    unsetenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH");
}

/* ==================== Test 3: F6 EPOHAL disable + 5-file probe ==================== */
static int g_f6_http_calls = 0;
static int f6_http_fail_hook(const char *url, const char *method, const char *ct,
                             const void *req_body, size_t req_len, uint32_t timeout_ms,
                             uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                             int *out_status, void *user)
{
    (void)url; (void)method; (void)ct; (void)req_body; (void)req_len;
    (void)timeout_ms; (void)resp_buf; (void)resp_cap; (void)user;
    g_f6_http_calls++;
    *out_len = 0u;
    *out_status = 500;
    return 0;
}

static void test_f6_epo_disable_and_5file_probe(const char *td, const char *prod_cfg)
{
    /* Defaults and production nlp_config.json */
    DijunNlpConfig def;
    dijun_nlp_config_defaults(&def);
    TCHECK(def.qepo_enabled == 0 && def.emit_hw_location == 0,
           "F6 defaults: qepo_enabled=0 emit_hw_location=0");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, prod_cfg) == 0, "F6 init prod nlp_config.json");
    if (res) {
        TCHECK(res->cfg.qepo_enabled == 0 && res->cfg.emit_hw_location == 0,
               "F6 prod nlp_config.json: qepo_enabled=false nlp_emit_hw_location=false");

        /* Default disabled config does not touch EPOHAL.DAT and makes 0 HTTP calls */
        char epo_dir[256], epo_p[300], hal_p[300];
        snprintf(epo_dir, sizeof(epo_dir), "%s/f6_epo", td);
        (void)mkdir(epo_dir, 0755);
        snprintf(epo_p, sizeof(epo_p), "%s/EPO.DAT", epo_dir);
        snprintf(hal_p, sizeof(hal_p), "%s/EPOHAL.DAT", epo_dir);
        uint8_t orig[72];
        memset(orig, 0x5A, sizeof(orig));
        TCHECK(write_bytes_mode(hal_p, orig, sizeof(orig), 0644) == 0, "F6 seed EPOHAL.DAT");
        struct stat st0, st1;
        TCHECK(stat(hal_p, &st0) == 0, "F6 stat EPOHAL.DAT");
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s", epo_p);
        res->http_transport_hook = f6_http_fail_hook;
        g_f6_http_calls = 0;
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 10000ULL, 1797850000000LL, 1) == -ENOENT &&
               g_f6_http_calls == 0,
               "F6 disabled qepo returns -ENOENT with 0 HTTP calls");
        uint8_t verify[72];
        int rfd = open(hal_p, O_RDONLY | O_CLOEXEC);
        ssize_t rn = (rfd >= 0) ? read(rfd, verify, sizeof(verify)) : -1;
        if (rfd >= 0) close(rfd);
        TCHECK(rn == 72 && memcmp(verify, orig, 72) == 0 &&
               stat(hal_p, &st1) == 0 && st1.st_ino == st0.st_ino,
               "F6 pre-existing EPOHAL.DAT untouched");

        /* Forced qepo_enabled=1 against gnss_daemon-managed path MUST refuse */
        res->cfg.qepo_enabled = 1;
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                 "/data/dijun-sidecar/data_vendor/gnss/EPOHAL.DAT");
        g_f6_http_calls = 0;
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 20000ULL, 1797850000000LL, 1) == -EPERM &&
               strcmp(res->epo_fail_stage, "managed_mnld") == 0 &&
               g_f6_http_calls == 0,
               "F6 managed Sidecar EPOHAL.DAT refused even if qepo_enabled=1");
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                 "/data/vendor/gnss//./EPOHAL.DAT");
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 30000ULL, 1797850000000LL, 1) == -EPERM &&
               g_f6_http_calls == 0,
               "F6 managed normalized /data/vendor/gnss/EPOHAL.DAT refused");
        /* P1-3(1): dotdot traversal variants MUST be refused with -EPERM and ZERO HTTP calls */
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                 "/data/vendor/gnss/../gnss/EPOHAL.DAT");
        g_f6_http_calls = 0;
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 40000ULL, 1797850000000LL, 1) == -EPERM &&
               strcmp(res->epo_fail_stage, "managed_mnld") == 0 &&
               g_f6_http_calls == 0,
               "P1-3 dotdot /data/vendor/gnss/../gnss/EPOHAL.DAT refused with 0 HTTP");
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                 "/data/dijun-sidecar/data_vendor/gnss/../gnss/EPOHAL.DAT");
        g_f6_http_calls = 0;
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 50000ULL, 1797850000000LL, 1) == -EPERM &&
               strcmp(res->epo_fail_stage, "managed_mnld") == 0 &&
               g_f6_http_calls == 0,
               "P1-3 dotdot Sidecar EPOHAL.DAT refused with 0 HTTP");
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                 "/data/vendor/gnss/../gnss/EPO.DAT");
        g_f6_http_calls = 0;
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 60000ULL, 1797850000000LL, 1) == -EPERM &&
               g_f6_http_calls == 0,
               "P1-3 dotdot EPO.DAT refused with 0 HTTP");
        /* b000044 R6-4: F6 single-writer guards ALL promoted & staging mnld/gnss_daemon files */
        static const char *const kManagedPaths[] = {
            "/data/vendor/gnss/EPO.DAT",
            "/data/dijun-sidecar/data_vendor/gnss/EPO.DAT",
            "/data/vendor/gnss/QEPO.DAT",
            "/data/vendor/gnss/QEPOHAL.DAT",
            "/data/vendor/gnss/QEPO_BD.DAT",
            "/data/vendor/gnss/QEPOTMP_BD.DAT",
            "/data/vendor/gnss/QEPO_GA.DAT",
            "/data/vendor/gnss/QEPOTMP_GA.DAT",
            "/data/vendor/gnss/MTKNAV.DAT",
            "/data/vendor/gnss/MTKNAVHAL.DAT",
            "/data/vendor/gnss/MTKNAV.MD5",
            "/data/dijun-sidecar/data_vendor/gnss/MTKNAVHAL.MD5",
        };
        for (size_t mi = 0u; mi < sizeof(kManagedPaths) / sizeof(kManagedPaths[0]); ++mi) {
            snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path),
                     "%s", kManagedPaths[mi]);
            g_f6_http_calls = 0;
            TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 70000ULL + (uint64_t)mi * 1000ULL,
                                                  1797850000000LL, 1) == -EPERM &&
                   strcmp(res->epo_fail_stage, "managed_mnld") == 0 &&
                   g_f6_http_calls == 0,
                   "R6-4 F6 managed promoted/staging ephemeris path refused with 0 HTTP");
        }
        free(res);
    }

    /* 5-file ephemeris probe bitmask test */
    char pdir[256], fpath[320];
    snprintf(pdir, sizeof(pdir), "%s/f6_probe", td);
    (void)mkdir(pdir, 0755);
    setenv("DIJUN_GNSS_EPO_DIR", pdir, 1);

    DijunEpo5Probe ep;
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0u && ep.epo_ready == 0 && ep.qepo_ready == 0 &&
           ep.qepo_bd_ready == 0 && ep.qepo_ga_ready == 0 && ep.mtknav_ready == 0,
           "F6 empty probe mask == 0");

    /* Invalid files: unaligned 50B EPOHAL.DAT, empty QEPOHAL.DAT, symlink MTKNAVHAL.DAT */
    uint8_t bad50[50];
    memset(bad50, 1, sizeof(bad50));
    snprintf(fpath, sizeof(fpath), "%s/EPOHAL.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, bad50, sizeof(bad50), 0644) == 0, "F6 write bad 50B EPOHAL");
    snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, "", 0u, 0644) == 0, "F6 write 0B QEPOHAL");
    char real_nav[320];
    snprintf(real_nav, sizeof(real_nav), "%s/real_nav.dat", td);
    TCHECK(write_bytes_mode(real_nav, "nav", 3u, 0644) == 0, "F6 write real_nav");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAVHAL.DAT", pdir);
    TCHECK(symlink(real_nav, fpath) == 0, "F6 symlink MTKNAVHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0u, "F6 rejects unaligned/empty/symlink ephemeris files");

    /* Populate all 5 valid files one by one */
    uint8_t rec72[72];
    memset(rec72, 0x33, sizeof(rec72));
    snprintf(fpath, sizeof(fpath), "%s/EPOHAL.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "F6 valid EPOHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x01u && ep.epo_ready == 1, "F6 bit0 EPOHAL");

    snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "F6 valid QEPOHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x03u && ep.qepo_ready == 1, "F6 bit1 QEPOHAL");

    snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_BD.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "F6 valid QEPOTMP_BD");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x07u && ep.qepo_bd_ready == 1, "F6 bit2 QEPOTMP_BD");

    snprintf(fpath, sizeof(fpath), "%s/QEPOTMP_GA.DAT", pdir);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "F6 valid QEPOTMP_GA");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x0Fu && ep.qepo_ga_ready == 1, "F6 bit3 QEPOTMP_GA");

    snprintf(fpath, sizeof(fpath), "%s/MTKNAVHAL.DAT", pdir);
    (void)unlink(fpath);
    TCHECK(write_bytes_mode(fpath, "MTKNAV", 6u, 0644) == 0, "F6 valid MTKNAVHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x1Fu && ep.mtknav_ready == 1 && ep.raw_mask == 0u,
           "F6 all 5 staging bits mask == 31 raw_mask == 0");

    /* b000044 R6-4: Promoted active persistent files (after sAP mnld rename) */
    char pdir2[256];
    snprintf(pdir2, sizeof(pdir2), "%s/f6_probe_promoted", td);
    (void)mkdir(pdir2, 0755);
    setenv("DIJUN_GNSS_EPO_DIR", pdir2, 1);

    /* Invalid promoted files rejected when staging absent */
    snprintf(fpath, sizeof(fpath), "%s/EPO.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, bad50, sizeof(bad50), 0644) == 0, "R6-4 bad 50B promoted EPO.DAT");
    snprintf(fpath, sizeof(fpath), "%s/QEPO.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, "", 0u, 0644) == 0, "R6-4 empty promoted QEPO.DAT");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.DAT", pdir2);
    TCHECK(symlink(real_nav, fpath) == 0, "R6-4 symlink promoted MTKNAV.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0u && strcmp(ep.diag, "UZMMT") == 0 && ep.raw_mask == 1u,
           "R6-4 rejects invalid promoted files with UZMMT");

    /* Valid staging rescues slot when promoted is 0B */
    snprintf(fpath, sizeof(fpath), "%s/QEPOHAL.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 staging QEPOHAL rescues empty QEPO.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x02u && ep.qepo_ready == 1 && strcmp(ep.diag, "URMMT") == 0,
           "R6-4 staging QEPOHAL rescues empty promoted QEPO.DAT");
    (void)unlink(fpath);

    /* Populate all 5 promoted files one by one (ZERO staging files on disk) */
    snprintf(fpath, sizeof(fpath), "%s/EPO.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 promoted EPO.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x01u && ep.epo_ready == 1 && ep.raw_mask == 1u, "R6-4 bit0 promoted EPO.DAT");

    snprintf(fpath, sizeof(fpath), "%s/QEPO.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 promoted QEPO.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x03u && ep.qepo_ready == 1 && ep.raw_mask == 9u, "R6-4 bit1 promoted QEPO.DAT");

    snprintf(fpath, sizeof(fpath), "%s/QEPO_BD.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 promoted QEPO_BD.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x07u && ep.qepo_bd_ready == 1 && ep.raw_mask == 25u, "R6-4 bit2 promoted QEPO_BD.DAT");

    snprintf(fpath, sizeof(fpath), "%s/QEPO_GA.DAT", pdir2);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 promoted QEPO_GA.DAT");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x0Fu && ep.qepo_ga_ready == 1 && ep.raw_mask == 57u, "R6-4 bit3 promoted QEPO_GA.DAT");

    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.DAT", pdir2);
    (void)unlink(fpath);
    TCHECK(write_bytes_mode(fpath, "MTKNAV", 6u, 0644) == 0, "R6-4 promoted MTKNAV.DAT");
    snprintf(fpath, sizeof(fpath), "%s/MTKNAV.MD5", pdir2);
    TCHECK(write_bytes_mode(fpath, "0123456789abcdef0123456789abcdef", 32u, 0644) == 0, "R6-4 MTKNAV.MD5");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x1Fu && ep.mtknav_ready == 1 && ep.raw_mask == 63u &&
           strcmp(ep.diag, "RRRRR") == 0 && ep.total_bytes == (4u * 72u + 6u) && ep.fresh_7d == 1,
           "R6-4 all 5 promoted files mask=31 raw_mask=63 diag=RRRRR exact bytes");

    /* Dual-file (both promoted EPO.DAT and staging EPOHAL.DAT): zero double-count, fresh staging beats stale promoted */
    char pdir3[256];
    snprintf(pdir3, sizeof(pdir3), "%s/f6_probe_dual", td);
    (void)mkdir(pdir3, 0755);
    setenv("DIJUN_GNSS_EPO_DIR", pdir3, 1);
    uint8_t rec144[144];
    memset(rec144, 0x44, sizeof(rec144));
    snprintf(fpath, sizeof(fpath), "%s/EPO.DAT", pdir3);
    TCHECK(write_bytes_mode(fpath, rec144, sizeof(rec144), 0644) == 0, "R6-4 dual promoted EPO.DAT 144B");
    struct timespec old_ts[2];
    old_ts[0].tv_sec = time(NULL) - (9 * 86400);
    old_ts[0].tv_nsec = 0;
    old_ts[1] = old_ts[0];
    TCHECK(utimensat(AT_FDCWD, fpath, old_ts, AT_SYMLINK_NOFOLLOW) == 0, "R6-4 backdate promoted EPO.DAT 9d");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x01u && ep.total_bytes == 144u && ep.fresh_7d == 0,
           "R6-4 stale 9d promoted EPO.DAT alone reports fresh_7d=0");
    snprintf(fpath, sizeof(fpath), "%s/EPOHAL.DAT", pdir3);
    TCHECK(write_bytes_mode(fpath, rec72, 72u, 0644) == 0, "R6-4 fresh staging EPOHAL.DAT 72B");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0x01u && ep.total_bytes == 144u && ep.fresh_7d == 1,
           "R6-4 dual promoted+staging avoids double-count and keeps fresh_7d=1");

    unsetenv("DIJUN_GNSS_EPO_DIR");
}

/* ==================== Test 4: QNH + $GNGGA f[11] geoid separation ==================== */
static void test_qnh_and_gga_geoid(const char *td)
{
    NmeaState st;
    memset(&st, 0, sizeof(st));
    char line[256];

    /* fix_q=0 must NOT cache geoid separation */
    make_nmea("GNGGA,120000.00,3954.2520,N,11624.4440,E,0,00,99.9,45.0,M,15.5,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 1);
    TCHECK(st.has_gga_geoid == 0, "QNH fix_q=0 does not cache f[11]");

    /* Valid fix_q=1 with f[11]=-31.4 caches both MSL and geoid */
    make_nmea("GNGGA,120001.00,3954.2520,N,11624.4440,E,1,10,0.8,52.3,M,-31.4,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 1);
    TCHECK(st.has_gga_alt == 1 && fabs(st.last_gga_alt_m - 52.3) < 0.01 &&
           st.has_gga_geoid == 1 && fabs(st.last_gga_geoid_sep_m - (-31.4)) < 0.01,
           "QNH valid GGA caches f[9]=52.3 and f[11]=-31.4");

    /* Out-of-range f[11] values rejected without overwriting cached -31.4 */
    make_nmea("GNGGA,120002.00,3954.2520,N,11624.4440,E,1,10,0.8,52.3,M,125.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 1);
    make_nmea("GNGGA,120003.00,3954.2520,N,11624.4440,E,1,10,0.8,52.3,M,-121.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 1);
    make_nmea("GNGGA,120004.00,3954.2520,N,11624.4440,E,1,10,0.8,52.3,M,10x,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 1);
    TCHECK(fabs(st.last_gga_geoid_sep_m - (-31.4)) < 0.01,
           "QNH invalid f[11] rejected and preserves prior geoid");

    /* Prepare fresh baro_alt_m.txt and QNH contexts */
    char baro_p[256], qnh_p[256];
    snprintf(baro_p, sizeof(baro_p), "%s/qnh_baro.txt", td);
    snprintf(qnh_p, sizeof(qnh_p), "%s/qnh_out.json", td);
    int64_t now_ms_s = bridge_monotonic_sec_raw();
    char btxt[128];
    snprintf(btxt, sizeof(btxt), "1012.50,6.25,%lld\n", (long long)now_ms_s);
    TCHECK(write_text_mode(baro_p, btxt, 0644) == 0, "QNH write fresh baro_alt_m.txt");

    DijunBaroQnhCtx *qctx = (DijunBaroQnhCtx *)calloc(1u, sizeof(*qctx));
    TCHECK(qctx != NULL && dijun_baro_qnh_ctx_init(qctx, qnh_p) == 0, "QNH ctx init");
    g_qnh_ctx = qctx;

    DijunGnssWireLocation hw;
    memset(&hw, 0, sizeof(hw));
    hw.field_flags         = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID |
                             OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID;
    hw.latitude            = 39.9042;
    hw.longitude           = 116.4074;
    hw.horizontal_accuracy = 5.0f;
    hw.vertical_accuracy   = 8.0f;
    hw.altitude            = 20.9; /* ellipsoidal = 52.3 + (-31.4) */

    NmeaState empty_st;
    memset(&empty_st, 0, sizeof(empty_st));
    empty_st.hw_sv_used = 10u;
    uint64_t now_m = monotonic_ms();
    DijunBaroQnhUpdateInfo ui;

    /* Raw ellipsoidal height WITHOUT f[9] or f[11] MUST be rejected */
    TCHECK(bridge_maybe_update_qnh(qctx, baro_p, &hw, 1, hw.altitude, "hw",
                                   &empty_st, now_m, &ui) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "QNH rejects raw ellipsoidal height without geoid N");

    /* Baro-fallback altitude MUST NOT self-calibrate QNH */
    TCHECK(bridge_maybe_update_qnh(qctx, baro_p, &hw, 0, 0.0, "baro",
                                   &st, now_m, &ui) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "QNH rejects baro alt_src self-poisoning");

    /* Stale geoid (> 30 s) MUST be rejected */
    NmeaState stale_g = empty_st;
    stale_g.has_gga_geoid = 1;
    stale_g.last_gga_geoid_sep_m = -31.4;
    stale_g.last_gga_geoid_ms = (now_m > 35000ULL) ? (now_m - 35000ULL) : 0ULL;
    if (now_m > 35000ULL) {
        TCHECK(bridge_maybe_update_qnh(qctx, baro_p, &hw, 1, hw.altitude, "hw",
                                       &stale_g, now_m, &ui) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
               "QNH rejects stale geoid (>30s)");
    }

    /* Direct ellipsoidal minus fresh geoid (h_ellip=20.9, N=-31.4 -> MSL=52.3):
     * Reset slope context and feed 5 strictly monotonic baro timestamps (<= now, <= 10s age):
     * samples 0..1 arm the 3-point slope window (PENDING_SLOPE), samples 2..4 populate the
     * 3-frame median initializer (PENDING_INIT -> PENDING_INIT -> OK_INITIALIZED). */
    dijun_baro_qnh_ctx_destroy(qctx);
    TCHECK(dijun_baro_qnh_ctx_init(qctx, qnh_p) == 0, "QNH ctx re-init for monotonic series");
    NmeaState g_only = empty_st;
    g_only.has_gga_geoid = 1;
    g_only.last_gga_geoid_sep_m = -31.4;
    g_only.last_gga_geoid_ms = now_m;
    int64_t b0 = bridge_monotonic_sec_raw() - 8;
    double qnh_geoid = 0.0;
    int qnh_inited = 0;
    for (int i = 0; i < 5; ++i) {
        snprintf(btxt, sizeof(btxt), "1012.50,6.25,%lld\n", (long long)(b0 + i * 2));
        TCHECK(write_text_mode(baro_p, btxt, 0644) == 0, "QNH write baro sample");
        DijunBaroQnhStatus rc = bridge_maybe_update_qnh(qctx, baro_p, &hw, 1, hw.altitude, "hw",
                                                       &g_only, now_m, &ui);
        if (rc == DIJUN_BARO_QNH_OK_INITIALIZED) {
            qnh_inited = 1;
            qnh_geoid = ui.qnh_hpa;
        } else {
            TCHECK(rc == DIJUN_BARO_QNH_PENDING_SLOPE || rc == DIJUN_BARO_QNH_PENDING_INIT,
                   "QNH collects initial slope/median samples");
        }
    }
    TCHECK(qnh_inited == 1, "QNH initializes from h_ellip - N");
    double expect_qnh = dijun_baro_qnh_calc_raw(1012.50, 52.3);
    TCHECK(fabs(qnh_geoid - expect_qnh) < 0.05, "QNH h_ellip-N matches exact MSL formula");

    struct stat qst;
    TCHECK(stat(qnh_p, &qst) == 0 && qst.st_size > 20, "QNH persisted baro_qnh.json");

    setenv("DIJUN_GNSS_BARO_ALT_PATH", baro_p, 1);
    double out_qnh = 0.0;
    int64_t out_age = -1;
    bridge_query_qnh_status(&out_qnh, &out_age);
    TCHECK(fabs(out_qnh - expect_qnh) < 0.05 && out_age >= 0 && out_age <= 10,
           "QNH status query returns calibrated qnh_hpa and baro_alt_age_s");
    unsetenv("DIJUN_GNSS_BARO_ALT_PATH");

    g_qnh_ctx = NULL;
    dijun_baro_qnh_ctx_destroy(qctx);
    free(qctx);
}

/* ==================== Test 5A: Geofence engine unit tests ==================== */
static void test_geofence_engine_unit(void)
{
    DijunGeofenceEngine gf;
    geofence_engine_init(&gf, 500ULL);
    DijunGnssWireGeofenceTrans evs[8];

    /* 0 active fences -> strictly 0 Hz / zero evaluation work */
    TCHECK(geofence_engine_eval_fix(&gf, 39.9042, 116.4074, 5.0f, 1000ULL, evs, 8u) == 0u &&
           gf.eval_count == 0u,
           "GF 0 active fences performs zero evaluation");

    /* Bounds validation */
    TCHECK(geofence_engine_add(&gf, 1, 95.0, 116.4, 100.0, 1) == -EINVAL, "GF reject lat>90");
    TCHECK(geofence_engine_add(&gf, 1, 39.9, 116.4, 0.0, 1) == -EINVAL, "GF reject radius=0");
    TCHECK(geofence_engine_add(&gf, 1, 39.9, 116.4, 100.0, 0) == -EINVAL, "GF reject trans=0");
    TCHECK(geofence_engine_add(&gf, 1, 39.9, 116.4, 100.0, 7) == 0, "GF add id=1 ok");
    TCHECK(geofence_engine_add(&gf, 1, 39.9, 116.4, 100.0, 7) == -EEXIST, "GF duplicate ID -EEXIST");
    TCHECK(geofence_engine_remove(&gf, 999) == -ENOENT, "GF remove missing -ENOENT");

    /* Hysteresis test (r=100m -> hyst=10m): 1 deg lat ~ 111195 m */
    double base_lat = 39.9000, base_lon = 116.4000;
    double deg_per_m = 1.0 / 111194.9266;
    /* Start 200m outside -> silent OUTSIDE */
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 200.0 * deg_per_m, base_lon, 5.0f,
                                    1000ULL, evs, 8u) == 0u, "GF cold outside silent");
    /* Move 50m inside -> ENTER */
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 50.0 * deg_per_m, base_lon, 5.0f,
                                    2000ULL, evs, 8u) == 1u &&
           evs[0].fence_id == 1 && evs[0].transition == (int32_t)DIJUN_GEOFENCE_TRANS_ENTER,
           "GF enter emits ENTER");
    /* Move into deadband (105m) -> NO EXIT */
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 105.0 * deg_per_m, base_lon, 5.0f,
                                    2200ULL, evs, 8u) == 0u, "GF deadband 105m debounces EXIT");
    /* Move back inside after dwell_ms -> DWELL */
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 40.0 * deg_per_m, base_lon, 5.0f,
                                    2600ULL, evs, 8u) == 1u &&
           evs[0].transition == (int32_t)DIJUN_GEOFENCE_TRANS_DWELL,
           "GF dwell emits DWELL");
    /* Move past r+hyst (115m) -> EXIT */
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 115.0 * deg_per_m, base_lon, 5.0f,
                                    3000ULL, evs, 8u) == 1u &&
           evs[0].transition == (int32_t)DIJUN_GEOFENCE_TRANS_EXIT,
           "GF exit past r+hyst emits EXIT");

    /* Pause last fence -> active_count=0, eval_count frozen */
    TCHECK(geofence_engine_pause(&gf, 1) == 0 && gf.active_count == 0u, "GF pause -> active=0");
    uint64_t ev_before = gf.eval_count;
    TCHECK(geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 4000ULL, evs, 8u) == 0u &&
           gf.eval_count == ev_before, "GF paused 0 Hz skips eval");
    TCHECK(geofence_engine_resume(&gf, 1) == 0 && gf.active_count == 1u, "GF resume -> active=1");
    TCHECK(geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 5000ULL, evs, 8u) == 1u &&
           evs[0].transition == (int32_t)DIJUN_GEOFENCE_TRANS_ENTER,
           "GF resumed emits ENTER");

    /* P1-1 regression: ENTER -> PAUSE -> RESUME while INSIDE -> DWELL must rearm & fire */
    TCHECK(geofence_engine_add(&gf, 3, base_lat, base_lon, 100.0, 7) == 0, "P1-1 add id=3");
    uint32_t ne = geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 10000ULL, evs, 8u);
    int saw_gf3_enter = 0, saw_gf3_dwell = 0;
    for (uint32_t k = 0u; k < ne; ++k) {
        if (evs[k].fence_id == 3 && evs[k].transition == (int32_t)DIJUN_GEOFENCE_TRANS_ENTER) {
            saw_gf3_enter = 1;
        }
    }
    TCHECK(saw_gf3_enter == 1, "P1-1 id=3 ENTER");
    TCHECK(geofence_engine_pause(&gf, 3) == 0, "P1-1 id=3 pause while INSIDE");
    TCHECK(geofence_engine_resume(&gf, 3) == 0, "P1-1 id=3 resume while INSIDE");
    ne = geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 11000ULL, evs, 8u);
    for (uint32_t k = 0u; k < ne; ++k) {
        if (evs[k].fence_id == 3 && evs[k].transition == (int32_t)DIJUN_GEOFENCE_TRANS_DWELL) {
            saw_gf3_dwell = 1;
        }
    }
    TCHECK(saw_gf3_dwell == 0, "P1-1 first fix after resume rearms enter_ms without early DWELL");
    ne = geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 11400ULL, evs, 8u);
    for (uint32_t k = 0u; k < ne; ++k) {
        if (evs[k].fence_id == 3 && evs[k].transition == (int32_t)DIJUN_GEOFENCE_TRANS_DWELL) {
            saw_gf3_dwell = 1;
        }
    }
    TCHECK(saw_gf3_dwell == 0, "P1-1 400ms < 500ms does not trigger DWELL");
    ne = geofence_engine_eval_fix(&gf, base_lat, base_lon, 5.0f, 11600ULL, evs, 8u);
    for (uint32_t k = 0u; k < ne; ++k) {
        if (evs[k].fence_id == 3 && evs[k].transition == (int32_t)DIJUN_GEOFENCE_TRANS_DWELL) {
            saw_gf3_dwell = 1;
        }
    }
    TCHECK(saw_gf3_dwell == 1, "P1-1 600ms >= 500ms after resume emits DWELL");
    TCHECK(geofence_engine_remove(&gf, 3) == 0, "P1-1 remove id=3");

    /* Small radius min hysteresis max(10, 0.1*20) = 10m */
    TCHECK(geofence_engine_add(&gf, 2, base_lat, base_lon, 20.0, 7) == 0, "GF add r=20m");
    ne = geofence_engine_eval_fix(&gf, base_lat + 5.0 * deg_per_m, base_lon, 5.0f,
                                  6000ULL, evs, 8u);
    int saw_gf2_enter = 0;
    for (uint32_t k = 0u; k < ne; ++k) {
        if (evs[k].fence_id == 2 && evs[k].transition == (int32_t)DIJUN_GEOFENCE_TRANS_ENTER) {
            saw_gf2_enter = 1;
        }
    }
    TCHECK(saw_gf2_enter == 1, "GF r=20m ENTER");
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 28.0 * deg_per_m, base_lon, 5.0f,
                                    6100ULL, evs, 8u) == 0u, "GF r=20m 28m stays in 10m hyst");
    TCHECK(geofence_engine_eval_fix(&gf, base_lat + 32.0 * deg_per_m, base_lon, 5.0f,
                                    6200ULL, evs, 8u) == 1u &&
           evs[0].fence_id == 2 && evs[0].transition == (int32_t)DIJUN_GEOFENCE_TRANS_EXIT,
           "GF r=20m 32m emits EXIT");

    /* Fill 64 slots -> 65th returns -ENOSPC */
    for (int32_t id = 100; id < 162; ++id) {
        TCHECK(geofence_engine_add(&gf, id, base_lat, base_lon, 50.0, 1) == 0, "GF fill to 64");
    }
    TCHECK(gf.total_count == 64u && gf.active_count == 64u, "GF count == 64");
    TCHECK(geofence_engine_add(&gf, 999, base_lat, base_lon, 50.0, 1) == -ENOSPC, "GF 65th -ENOSPC");
    TCHECK(geofence_engine_remove(&gf, 100) == 0 && gf.total_count == 63u, "GF remove frees slot");
    TCHECK(geofence_engine_add(&gf, 999, base_lat, base_lon, 50.0, 1) == 0, "GF add after remove ok");
}

/* ==================== Test 5B: E2E bridge + vendorGnssAdapter measurement & geofence ==================== */
static atomic_int g_meas_cb_cnt = 0;
static atomic_int g_meas_tail_clean = 1;
static atomic_size_t g_meas_last_cnt = 0;

static void on_meas_cb(OhosGnssMeasurementInfo *mi)
{
    if (!mi) return;
    atomic_fetch_add(&g_meas_cb_cnt, 1);
    atomic_store(&g_meas_last_cnt, mi->measurementCount);
    int clean = 1;
    for (size_t i = mi->measurementCount; i < OHOS_GNSS_MAX_MEASUREMENTS; ++i) {
        const uint8_t *p = (const uint8_t *)&mi->measurements[i];
        for (size_t b = 0u; b < sizeof(OhosGnssMeasurement); ++b) {
            if (p[b] != 0u) {
                clean = 0;
                break;
            }
        }
        if (!clean) break;
    }
    atomic_store(&g_meas_tail_clean, clean);
}

static void on_dummy_loc(OhosGnssLocation *loc) { (void)loc; }
static void on_dummy_status(uint16_t *st) { (void)st; }

static void test_e2e_bridge_and_adapter(const char *td, const char *bridge_bin,
                                        const char *adapter_so, const char *prod_cfg)
{
    char b_sock[160], sc_sock[160], status_p[160], log_p[160], epo_dir[160], qnh_p[160], baro_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/e2e_br.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/e2e_sc.sock", td);
    snprintf(status_p, sizeof(status_p), "%s/e2e.status", td);
    snprintf(log_p, sizeof(log_p), "%s/e2e.log", td);
    snprintf(epo_dir, sizeof(epo_dir), "%s/e2e_epo", td);
    snprintf(qnh_p, sizeof(qnh_p), "%s/e2e_qnh.json", td);
    snprintf(baro_p, sizeof(baro_p), "%s/e2e_baro.txt", td);
    (void)mkdir(epo_dir, 0755);

    uint8_t rec72[72];
    memset(rec72, 0x42, sizeof(rec72));
    char fp[256];
    snprintf(fp, sizeof(fp), "%s/EPOHAL.DAT", epo_dir);
    (void)write_bytes_mode(fp, rec72, 72u, 0644);
    snprintf(fp, sizeof(fp), "%s/QEPOTMP_BD.DAT", epo_dir);
    (void)write_bytes_mode(fp, rec72, 72u, 0644);

    int sc_lfd = listen_unix_sock(sc_sock);
    TCHECK(sc_lfd >= 0, "E2E listen mock sidecar");

    pid_t pid = fork();
    TCHECK(pid >= 0, "E2E fork dijun_gnss_bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_BARO_QNH_PATH", qnh_p, 1);
        setenv("DIJUN_GNSS_BARO_ALT_PATH", baro_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t2b_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", prod_cfg,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_wait(b_sock, 80);
    TCHECK(cfd >= 0, "E2E client connect bridge");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "E2E send ENABLE");
        struct pollfd spfd = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        TCHECK(poll(&spfd, 1, 2000) > 0, "E2E sidecar accepted");
        int sc_fd = accept(sc_lfd, NULL, NULL);
        TCHECK(sc_fd >= 0, "E2E sidecar fd");

        DijunGnssFrameHdr hdr;
        uint8_t *buf = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
        TCHECK(buf != NULL, "E2E alloc buf");

        /* Verify bridge sent net_handle == 0ULL to Sidecar! */
        if (sc_fd >= 0 && buf &&
            wait_for_msg(sc_fd, DIJUN_GNSS_CMD_UPDATE_NET_STATE, &hdr, buf,
                         DIJUN_GNSS_MAX_PAYLOAD, 2000) == 0) {
            DijunGnssWireNetState ns;
            memcpy(&ns, buf, sizeof(ns));
            TCHECK(ns.network_handle == 0ULL, "E2E F3 net_handle == 0ULL on Sidecar wire");
        } else {
            TCHECK(0, "E2E F3 received UPDATE_NET_STATE");
        }

        /* Geofence ADD -> conflict -> PAUSE -> HW fix (no event) -> RESUME -> HW fix (ENTER) -> REMOVE */
        DijunGnssWireGeofenceAdd ga;
        memset(&ga, 0, sizeof(ga));
        ga.fence_id = 42; ga.monitor_transitions = 7;
        ga.lat = 39.9042; ga.lon = 116.4074; ga.radius_m = 100.0;
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_GEOFENCE_ADD, &ga, sizeof(ga)) == 0, "E2E GF ADD");
        TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E GF ADD ack");
        DijunGnssWireGeofenceAck gack;
        memcpy(&gack, buf, sizeof(gack));
        TCHECK(gack.status == 0 && gack.active_count == 1u && gack.total_count == 1u,
               "E2E GF ADD status=0 active=1");

        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_GEOFENCE_ADD, &ga, sizeof(ga)) == 0, "E2E GF dup ADD");
        TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E GF dup ack");
        memcpy(&gack, buf, sizeof(gack));
        TCHECK(gack.status == -EEXIST, "E2E GF dup status=-EEXIST");

        DijunGnssWireGeofenceId gid = { .fence_id = 42, .reserved = 0u };
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_GEOFENCE_PAUSE, &gid, sizeof(gid)) == 0 &&
               wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E GF PAUSE ack");
        memcpy(&gack, buf, sizeof(gack));
        TCHECK(gack.status == 0 && gack.active_count == 0u, "E2E GF PAUSE active=0");

        /* R11 indoor emit gate requires fresh outdoor EVT_SV_STATUS before HW EVT_LOCATION */
        {
            uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 8u * sizeof(DijunGnssWireSvItem)];
            memset(svpkt, 0, sizeof(svpkt));
            DijunGnssWireSvHdr svh = { .count = 8u, .reserved = 0u };
            memcpy(svpkt, &svh, sizeof(svh));
            DijunGnssWireSvItem *svi = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
            for (int i = 0; i < 8; ++i) {
                svi[i].satellite_id = (int16_t)(i + 1);
                svi[i].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
                svi[i].elevation = 45.0f;
                svi[i].azimuth = (float)((i * 45) % 360);
                svi[i].cn0 = 38.0f + (float)i;
                svi[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
            }
            TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, sizeof(svpkt)) == 0,
                   "E2E send outdoor SV_STATUS for geofence fixes");
            TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_SV_STATUS, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
                   "E2E client got outdoor SV_STATUS");
        }

        DijunGnssWireLocation hw;
        memset(&hw, 0, sizeof(hw));
        hw.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
        hw.latitude = 39.9042; hw.longitude = 116.4074; hw.horizontal_accuracy = 5.0f;
        TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hw, sizeof(hw)) == 0, "E2E send HW fix paused");
        TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_LOCATION, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E client got HW fix");
        TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_TRANS, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 150) == -ETIMEDOUT,
               "E2E paused GF emitted zero transitions");

        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_GEOFENCE_RESUME, &gid, sizeof(gid)) == 0 &&
               wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E GF RESUME ack");
        TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hw, sizeof(hw)) == 0, "E2E send HW fix resumed");
        TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_TRANS, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E resumed GF emitted ENTER");
        DijunGnssWireGeofenceTrans gtr;
        memcpy(&gtr, buf, sizeof(gtr));
        TCHECK(gtr.fence_id == 42 && gtr.transition == (int32_t)DIJUN_GEOFENCE_TRANS_ENTER,
               "E2E GF trans == ENTER");

        /* EVT_MEASUREMENT: malformed dropped, valid forwarded with zeroed tail */
        OhosGnssMeasurementInfo *mi = (OhosGnssMeasurementInfo *)malloc(sizeof(*mi));
        TCHECK(mi != NULL, "E2E alloc meas");
        if (mi) {
            memset(mi, 0xAB, sizeof(*mi));
            mi->size = sizeof(*mi);
            mi->measurementCount = 129u; /* invalid > 128 */
            TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi)) == 0,
                   "E2E send bad meas cnt=129");
            TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_MEASUREMENT, mi, (uint32_t)(sizeof(*mi) - 8u)) == 0,
                   "E2E send bad meas short len");
            mi->size = sizeof(*mi) - 1u;
            mi->measurementCount = 1u;
            TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi)) == 0,
                   "E2E send bad meas wrong size");

            /* Valid measurement with dirty tail 0xAB */
            memset(mi, 0xAB, sizeof(*mi));
            mi->size = sizeof(*mi);
            mi->measurementCount = 2u;
            mi->measurements[0].size = sizeof(OhosGnssMeasurement);
            mi->measurements[1].size = sizeof(OhosGnssMeasurement);
            TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi)) == 0,
                   "E2E send valid meas cnt=2 dirty tail");
            TCHECK(wait_for_msg(cfd, DIJUN_GNSS_EVT_MEASUREMENT, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0 &&
                   hdr.payload_len == sizeof(*mi),
                   "E2E bridge forwarded only valid meas");
            size_t tail_off = offsetof(OhosGnssMeasurementInfo, measurements) +
                              2u * sizeof(OhosGnssMeasurement);
            int tail_ok = 1;
            for (size_t i = tail_off; i < sizeof(*mi); ++i) {
                if (buf[i] != 0u) { tail_ok = 0; break; }
            }
            TCHECK(tail_ok == 1, "E2E bridge zeroed unused meas tail [2..127]");
            free(mi);
        }

        /* Inspect gnss_bridge.status for all Track 2B fields */
        char stbuf[2048];
        TCHECK(read_text_all(status_p, stbuf, sizeof(stbuf)) > 0, "E2E read status mirror");
        int e2e_st_ok = (strstr(stbuf, "epo_5files_mask=5 ") != NULL &&
                         strstr(stbuf, "qepo_ready=0 ") != NULL &&
                         strstr(stbuf, "qepo_bd_ready=1 ") != NULL &&
                         strstr(stbuf, "qepo_ga_ready=0 ") != NULL &&
                         strstr(stbuf, "mtknav_ready=0 ") != NULL &&
                         strstr(stbuf, "meas_rx_cnt=1 ") != NULL &&
                         strstr(stbuf, "geofence_active=1 ") != NULL &&
                         strstr(stbuf, "geofence_evt_cnt=1 ") != NULL &&
                         strstr(stbuf, "pos_mode=") != NULL &&
                         strstr(stbuf, "net_connected=") != NULL &&
                         strstr(stbuf, "offline_utc_injected=") != NULL &&
                         strstr(stbuf, "last_fix_injected=") != NULL &&
                         strstr(stbuf, "qnh_hpa=1013.25 ") != NULL &&
                         strstr(stbuf, "baro_alt_age_s=-1 ") != NULL &&
                         strstr(stbuf, "nlp_emit_hw_loc=0 ") != NULL);
        if (!e2e_st_ok) {
            fprintf(stderr, "E2E_STATUS=%s", stbuf);
        }
        TCHECK(e2e_st_ok, "E2E status mirror contains all Track 2B observability fields");

        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_GEOFENCE_REMOVE, &gid, sizeof(gid)) == 0 &&
               wait_for_msg(cfd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &hdr, buf, DIJUN_GNSS_MAX_PAYLOAD, 1500) == 0,
               "E2E GF REMOVE ack");
        memcpy(&gack, buf, sizeof(gack));
        TCHECK(gack.status == 0 && gack.active_count == 0u && gack.total_count == 0u,
               "E2E GF REMOVE active=0 total=0");

        free(buf);
        if (sc_fd >= 0) close(sc_fd);
        close(cfd);
    }

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    close(sc_lfd);

    /* Direct vendorGnssAdapter.so dlopen test: meas validation + tail zero + geofence 64/conflict */
    char ad_sock[160], ad_log[160];
    snprintf(ad_sock, sizeof(ad_sock), "%s/ad_t2b.sock", td);
    snprintf(ad_log, sizeof(ad_log), "%s/ad_t2b.log", td);
    int ad_lfd = listen_unix_sock(ad_sock);
    TCHECK(ad_lfd >= 0, "AD listen mock bridge");
    setenv("DIJUN_GNSS_SOCKET", ad_sock, 1);
    setenv("DIJUN_GNSS_ADAPTER_LOG", ad_log, 1);

    void *dl = dlopen(adapter_so, RTLD_NOW | RTLD_LOCAL);
    TCHECK(dl != NULL, "AD dlopen vendorGnssAdapter_host.so");
    if (dl && ad_lfd >= 0) {
        const OhosGnssVendorInterface *vi =
            (const OhosGnssVendorInterface *)dlsym(dl, "GnssVendorInterface");
        TCHECK(vi != NULL && vi->getGnssInterface != NULL, "AD dlsym GnssVendorInterface");
        const OhosGnssVendorDevice *dev = vi->getGnssInterface();
        OhosGnssCallbackStruct cb;
        memset(&cb, 0, sizeof(cb));
        cb.size = sizeof(cb);
        cb.locationUpdate = on_dummy_loc;
        cb.gnssWorkingStatusUpdate = on_dummy_status;
        OhosGnssMeasurementCallbackIfaces mcb = {
            .size = sizeof(mcb),
            .gnssMeasurementUpdate = on_meas_cb,
        };
        const OhosGnssMeasurementInterface *mi_if =
            (const OhosGnssMeasurementInterface *)dev->getGnssModuleIface(OHOS_GNSS_MOD_MEASUREMENT);
        const OhosGnssGeofencingModuleInterface *gf_if =
            (const OhosGnssGeofencingModuleInterface *)dev->getGnssModuleIface(OHOS_GNSS_MOD_GEOFENCING);

        atomic_store(&g_meas_cb_cnt, 0);
        TCHECK(mi_if && mi_if->init(&mcb) == 1, "AD measInit == 1");
        TCHECK(dev->enableGnss(&cb) == 0, "AD enableGnss == 0");

        struct pollfd apfd = { .fd = ad_lfd, .events = POLLIN, .revents = 0 };
        TCHECK(poll(&apfd, 1, 2000) > 0, "AD connected to mock bridge");
        int afd = accept(ad_lfd, NULL, NULL);
        TCHECK(afd >= 0, "AD accepted fd");

        OhosGnssMeasurementInfo *mi = (OhosGnssMeasurementInfo *)malloc(sizeof(*mi));
        if (afd >= 0 && mi) {
            /* 3 malformed frames must be dropped */
            memset(mi, 0xCD, sizeof(*mi));
            mi->size = sizeof(*mi);
            mi->measurementCount = 129u;
            (void)send_frame(afd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi));
            mi->size = sizeof(*mi) - 16u;
            mi->measurementCount = 1u;
            (void)send_frame(afd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi));
            mi->size = sizeof(*mi);
            mi->measurementCount = 1u;
            (void)send_frame(afd, DIJUN_GNSS_EVT_MEASUREMENT, mi, (uint32_t)(sizeof(*mi) - 4u));
            (void)poll(NULL, 0, 100);
            TCHECK(atomic_load(&g_meas_cb_cnt) == 0, "AD dropped all 3 malformed EVT_MEASUREMENT");

            /* 1 valid frame with dirty tail 0xCD -> callback fired + tail zeroed */
            memset(mi, 0xCD, sizeof(*mi));
            mi->size = sizeof(*mi);
            mi->measurementCount = 3u;
            (void)send_frame(afd, DIJUN_GNSS_EVT_MEASUREMENT, mi, sizeof(*mi));
            for (int t = 0; t < 40 && atomic_load(&g_meas_cb_cnt) == 0; ++t) {
                (void)poll(NULL, 0, 20);
            }
            TCHECK(atomic_load(&g_meas_cb_cnt) == 1 &&
                   atomic_load(&g_meas_last_cnt) == 3u &&
                   atomic_load(&g_meas_tail_clean) == 1,
                   "AD delivered valid meas and zeroed unused tail [3..127]");
            free(mi);
        } else {
            free(mi);
            TCHECK(0, "AD setup meas failed");
        }

        /* Adapter geofence 64-slot limit + ID conflict + remove */
        TCHECK(gf_if != NULL, "AD gf_if non-null");
        if (gf_if) {
            gf_if->init(NULL);
            TCHECK(gf_if->addGnssGeofence(1, 39.9, 116.4, 100.0, 1) == 0, "AD gf add 1");
            TCHECK(gf_if->addGnssGeofence(1, 39.9, 116.4, 100.0, 1) == -EEXIST, "AD gf dup -EEXIST");
            for (int32_t i = 2; i <= 64; ++i) {
                TCHECK(gf_if->addGnssGeofence(i, 39.9, 116.4, 50.0, 3) == 0, "AD gf fill 64");
            }
            TCHECK(gf_if->addGnssGeofence(65, 39.9, 116.4, 50.0, 3) == -ENOSPC, "AD gf 65th -ENOSPC");
            TCHECK(gf_if->deleteGnssGeofence(64) == 0, "AD gf del 64");
            TCHECK(gf_if->deleteGnssGeofence(64) == -ENOENT, "AD gf del missing -ENOENT");
        }

        (void)dev->disableGnss();
        (void)poll(NULL, 0, 80);
        if (afd >= 0) close(afd);

        /* P1-2 regression: while disabled, queue 64 ADD + 64 DEL + 64 ADD + 64 DEL + 64 ADD
         * (>256 total ops), then enableGnss -> must wake NEW ctx and replay all 64 ADDs (201..264). */
        if (gf_if) {
            for (int32_t i = 1; i <= 64; ++i) (void)gf_if->deleteGnssGeofence(i);
            (void)gf_if->deleteGnssGeofence(999);
            for (int32_t i = 1; i <= 64; ++i) {
                TCHECK(gf_if->addGnssGeofence(i, 39.9, 116.4, 50.0, 3) == 0, "P1-2 batch1 add");
            }
            for (int32_t i = 1; i <= 64; ++i) {
                TCHECK(gf_if->deleteGnssGeofence(i) == 0, "P1-2 batch1 del");
            }
            for (int32_t i = 101; i <= 164; ++i) {
                TCHECK(gf_if->addGnssGeofence(i, 39.9, 116.4, 50.0, 3) == 0, "P1-2 batch2 add");
            }
            for (int32_t i = 101; i <= 164; ++i) {
                TCHECK(gf_if->deleteGnssGeofence(i) == 0, "P1-2 batch2 del");
            }
            for (int32_t i = 201; i <= 264; ++i) {
                TCHECK(gf_if->addGnssGeofence(i, 39.9, 116.4, 50.0, 3) == 0, "P1-2 final add 201..264");
            }
            TCHECK(dev->enableGnss(&cb) == 0, "P1-2 enableGnss after queued ops");
            struct pollfd p2 = { .fd = ad_lfd, .events = POLLIN, .revents = 0 };
            TCHECK(poll(&p2, 1, 2000) > 0, "P1-2 new ctx connected");
            int afd2 = accept(ad_lfd, NULL, NULL);
            TCHECK(afd2 >= 0, "P1-2 accepted new ctx fd");
            int seen_mask[64];
            memset(seen_mask, 0, sizeof(seen_mask));
            int seen_cnt = 0;
            uint64_t deadline = monotonic_ms() + 2000ULL;
            while (afd2 >= 0 && seen_cnt < 64 && monotonic_ms() < deadline) {
                DijunGnssFrameHdr fh;
                if (recv_exact(afd2, &fh, sizeof(fh), 200) != 0) break;
                uint8_t fb[256];
                if (fh.payload_len > sizeof(fb)) break;
                if (fh.payload_len > 0u && recv_exact(afd2, fb, fh.payload_len, 200) != 0) break;
                if (fh.msg_type == DIJUN_GNSS_CMD_GEOFENCE_ADD &&
                    fh.payload_len == sizeof(DijunGnssWireGeofenceAdd)) {
                    DijunGnssWireGeofenceAdd rx;
                    memcpy(&rx, fb, sizeof(rx));
                    if (rx.fence_id >= 201 && rx.fence_id <= 264 &&
                        !seen_mask[rx.fence_id - 201]) {
                        seen_mask[rx.fence_id - 201] = 1;
                        seen_cnt++;
                    }
                }
            }
            TCHECK(seen_cnt == 64, "P1-2 new ctx received all 64 final ADD geofences");
            (void)dev->disableGnss();
            (void)poll(NULL, 0, 80);
            if (afd2 >= 0) close(afd2);
        }
        dlclose(dl);
    }
    if (ad_lfd >= 0) close(ad_lfd);
}

/* ==================== Test 6: Live F5 0 Hz inotify + P0-3 late FIFO + P1-3(2) epo_ready ==================== */
static int wait_sb_value(const char *sb_p, const char *want, int max_ms)
{
    char val[32];
    for (int t = 0; t < max_ms / 20; ++t) {
        if (read_text_all(sb_p, val, sizeof(val)) > 0 && strcmp(val, want) == 0) return 1;
        (void)poll(NULL, 0, 20);
    }
    return 0;
}

static int proc_has_open_path(pid_t pid, const char *target_path)
{
    char fddir[64];
    snprintf(fddir, sizeof(fddir), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(fddir);
    if (!d) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char lp[128], dst[512];
        snprintf(lp, sizeof(lp), "%s/%s", fddir, de->d_name);
        ssize_t n = readlink(lp, dst, sizeof(dst) - 1u);
        if (n > 0) {
            dst[n] = '\0';
            if (strcmp(dst, target_path) == 0) {
                found = 1;
                break;
            }
        }
    }
    closedir(d);
    return found;
}

static void test_live_p02_p03_p13(const char *td, const char *bridge_bin, const char *prod_cfg)
{
    char b_sock[160], bl_p[160], sb_p[160], status_p[160], log_p[160], epo_dir[160], late_dev[160];
    snprintf(b_sock, sizeof(b_sock), "%s/live_br.sock", td);
    snprintf(bl_p, sizeof(bl_p), "%s/live_bl", td);
    snprintf(sb_p, sizeof(sb_p), "%s/live_sb", td);
    snprintf(status_p, sizeof(status_p), "%s/live.status", td);
    snprintf(log_p, sizeof(log_p), "%s/live.log", td);
    snprintf(epo_dir, sizeof(epo_dir), "%s/live_epo", td);
    snprintf(late_dev, sizeof(late_dev), "%s/late_agnss.fifo", td);
    (void)mkdir(epo_dir, 0755);

    /* P1-3(2): ONLY QEPOTMP_BD.DAT (no EPOHAL.DAT, mask=4) with qepo_enabled=false */
    uint8_t rec72[72];
    memset(rec72, 0x55, sizeof(rec72));
    char fp[256];
    snprintf(fp, sizeof(fp), "%s/QEPOTMP_BD.DAT", epo_dir);
    TCHECK(write_bytes_mode(fp, rec72, 72u, 0644) == 0, "P1-3(2) seed only QEPOTMP_BD.DAT");

    TCHECK(write_text_mode(bl_p, "255\n", 0644) == 0, "P0-2 seed bl=255");
    TCHECK(write_text_mode(sb_p, "0\n", 0664) == 0, "P0-2 seed sb=0");
    struct stat st0, st1;
    TCHECK(stat(sb_p, &st0) == 0, "P0-2 stat sb0");
    (void)unlink(late_dev);

    pid_t pid = fork();
    TCHECK(pid >= 0, "LIVE fork dijun_gnss_bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_BACKLIGHT_PATH", bl_p, 1);
        setenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH", sb_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", late_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t2b_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--no-sidecar",
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", prod_cfg,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    /* P0-2: startup sync 255, then idle 0 Hz flip 255 -> 0 -> 255 with unchanged st_ino */
    TCHECK(wait_sb_value(sb_p, "255\n", 1500) == 1 &&
           stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
           "P0-2 startup sb=255 inode preserved");
    TCHECK(write_text_mode(bl_p, "0\n", 0644) == 0, "P0-2 idle bl=0");
    TCHECK(wait_sb_value(sb_p, "0\n", 1500) == 1 &&
           stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
           "P0-2 idle inotify flips sb->0 without polling");
    TCHECK(write_text_mode(bl_p, "255\n", 0644) == 0, "P0-2 idle bl=255");
    TCHECK(wait_sb_value(sb_p, "255\n", 1500) == 1 &&
           stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
           "P0-2 idle inotify flips sb->255 without polling");

    /* P1-3(2): verify startup status reports epo_5files_mask=4 AND epo_ready=1 */
    char stbuf[2048];
    TCHECK(read_text_all(status_p, stbuf, sizeof(stbuf)) > 0 &&
           strstr(stbuf, "epo_5files_mask=4 ") != NULL &&
           strstr(stbuf, "epo_ready=1 ") != NULL,
           "P1-3(2) mask=4 sets epo_ready=1 even when qepo_enabled=false");

    /* Connect client, ENABLE, test P0-3 late readiness FIFO + P0-2 STOP/DISABLE sync */
    int inotify_base = count_proc_inotify_fds(getpid());
    int inotify_idle = count_proc_inotify_fds(pid);
    TCHECK(inotify_base >= 0 && inotify_idle == inotify_base + 1,
           "R2 P1-1 idle bridge opens exactly 1 extra inotify fd");
    int cfd = connect_unix_wait(b_sock, 80);
    TCHECK(cfd >= 0, "LIVE connect bridge");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "LIVE ENABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "LIVE START");
        (void)poll(NULL, 0, 120);
        int inotify_active = count_proc_inotify_fds(pid);
        TCHECK(inotify_active == inotify_idle,
               "R2 P1-1 run_session reuses main_smon (zero double-open)");
        TCHECK(mkfifo(late_dev, 0600) == 0, "P0-3 create late AGNSS FIFO after ENABLE/START");
        int opened = 0;
        for (int t = 0; t < 120; ++t) {
            if (proc_has_open_path(pid, late_dev)) { opened = 1; break; }
            (void)poll(NULL, 0, 25);
        }
        TCHECK(opened == 1, "P0-3 bridge auto-opened late AGNSS device during active session");

        /* P0-2 STOP sync */
        TCHECK(write_text_mode(bl_p, "0\n", 0644) == 0, "P0-2 bl=0 before STOP");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "P0-2 send STOP");
        TCHECK(wait_sb_value(sb_p, "0\n", 1500) == 1 &&
               stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
               "P0-2 STOP synced sb=0 with st_ino preserved");

        /* P0-2 DISABLE sync */
        TCHECK(write_text_mode(bl_p, "255\n", 0644) == 0, "P0-2 bl=255 before DISABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) == 0, "P0-2 send DISABLE");
        TCHECK(wait_sb_value(sb_p, "255\n", 1500) == 1 &&
               stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino,
               "P0-2 DISABLE synced sb=255 with st_ino preserved");

        close(cfd);
    }

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    (void)unlink(late_dev);
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <tmp_dir> <gnss_bridge_host> <adapter_host_so> <prod_nlp_config>\n",
                argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *td = argv[1];
    const char *bridge_bin = argv[2];
    const char *adapter_so = argv[3];
    const char *prod_cfg = argv[4];
    (void)mkdir(td, 0755);

    int fd_before = count_open_fds();
    test_f3_agnss_proxy_and_privacy(td);
    test_r2_prc0_and_smon_enobufs(td);
    test_f5_screen_brightness_inplace(td);
    test_f6_epo_disable_and_5file_probe(td, prod_cfg);
    test_qnh_and_gga_geoid(td);
    test_geofence_engine_unit();
    test_e2e_bridge_and_adapter(td, bridge_bin, adapter_so, prod_cfg);
    test_live_p02_p03_p13(td, bridge_bin, prod_cfg);
    int fd_after = count_open_fds();
    TCHECK(fd_before >= 0 && fd_after == fd_before, "zero FD leak (fd_delta == 0)");

    rm_tree(td);
    printf("T2B_BRIDGE_QNH_MEAS_GEOFENCE pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail),
           fd_before, fd_after, fd_after - fd_before);
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
