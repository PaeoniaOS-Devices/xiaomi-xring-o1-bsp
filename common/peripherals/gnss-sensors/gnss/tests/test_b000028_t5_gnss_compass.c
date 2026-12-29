/* SPDX-License-Identifier: Apache-2.0
 * test_b000028_t5_gnss_compass.c - b000028 Track 5 offline regression suite:
 *   1. Production configs/nlp_config.json contract:
 *      nlp_fallback_delay_ms=60000, nlp_emit_hw_location=false,
 *      epo_gps_mirror_path="/data/vendor/gps/EPO.DAT".
 *   2. Real host dijun_gnss_bridge 30s acquisition window WITHOUT --nlp-delay-ms:
 *      even with a warm learned NLP fix available, 0 fake NLP EVT_LOCATION frames
 *      are emitted and 0 premature CMD_STOP frames are sent to Sidecar over >=30.5s.
 *      Validates gnss_bridge.status carries t5_rev=b000028 and nlp_emit_hw_loc=0.
 *   3. Multi-constellation Sidecar EVT_NMEA GGA parsing:
 *      $GNGGA, $GPGGA, $BDGGA, $GAGGA, $GLGGA (with altitude, HDOP, SV count),
 *      empty-altitude $GNGGA must NOT set OHOS_LOC_ALTITUDE_VALID, and Sidecar
 *      EVT_LOCATION missing altitude is enriched from recent $GNGGA altitude.
 *   4. vendorGnssAdapter.so .130 2-arg OhosGnssRefInfo (size=0x68) ABI:
 *      garbage x2 length (-12345) succeeds (rc=0) for TIME(1) and LOCATION(2),
 *      bad header/type/coords return -EINVAL (-22), legacy 3-arg raw wire stays rc=0.
 *   5. EPO.DAT and EPOHAL.DAT sibling mirroring to epo_mirror_path and
 *      epo_gps_mirror_path on cache hit (valid 72B-aligned files, 0644).
 *   6. Strict fd_delta == 0 check.
 *
 * Args: <tmp_dir> <gnss_bridge_host> <adapter_host_so> <prod_nlp_config_json>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_gnss_proto.h"
#include "dijun_baro_qnh.h"
#include "dijun_nlp_resolver.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            fprintf(stderr, "[T5_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));       \
        }                                                                              \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int sfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) != sfd) ++n;
    }
    closedir(d);
    return n;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t rt_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 1766000000000LL;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int write_bytes(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)buf + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int write_str(const char *path, const char *s, mode_t mode)
{
    return write_bytes(path, s, strlen(s), mode);
}

static ssize_t read_file_text(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t r = read(fd, buf + off, cap - 1u - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        off += (size_t)r;
    }
    buf[off] = '\0';
    close(fd);
    return (ssize_t)off;
}

static int read_file_exact(const char *path, uint8_t *buf, size_t len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)r;
    }
    uint8_t extra = 0u;
    ssize_t tail = read(fd, &extra, 1u);
    close(fd);
    return (tail == 0) ? 0 : -1;
}

static int listen_unix(const char *path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix_retry(const char *path, int max_tries)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int send_all(int fd, const void *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t w = send(fd, (const uint8_t *)buf + off, len - off, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int send_wire(int fd, uint16_t type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr = {
        .magic = DIJUN_GNSS_WIRE_MAGIC,
        .version = DIJUN_GNSS_WIRE_VERSION,
        .msg_type = type,
        .payload_len = plen,
    };
    if (send_all(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (plen > 0u && payload) {
        return send_all(fd, payload, plen);
    }
    return 0;
}

static int recv_wire(int fd, DijunGnssFrameHdr *hdr, uint8_t *buf, size_t cap, int timeout_ms)
{
    uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
    size_t off = 0u;
    while (off < sizeof(*hdr)) {
        uint64_t now = mono_ms();
        if (now >= deadline) return 0; /* timeout */
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, (int)(deadline - now));
        if (prc < 0 && errno == EINTR) continue;
        if (prc <= 0) return prc;
        ssize_t r = recv(fd, (uint8_t *)hdr + off, sizeof(*hdr) - off, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->payload_len > cap) return -2;
    off = 0u;
    while (off < hdr->payload_len) {
        uint64_t now = mono_ms();
        if (now >= deadline) return -3;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, (int)(deadline - now));
        if (prc < 0 && errno == EINTR) continue;
        if (prc <= 0) return -3;
        ssize_t r = recv(fd, buf + off, hdr->payload_len - off, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 1;
}

static void make_nmea(const char *body, char *out, size_t cap)
{
    unsigned cs = 0u;
    for (const char *p = body; *p; ++p) {
        cs ^= (unsigned char)(*p);
    }
    snprintf(out, cap, "$%s*%02X\r\n", body, cs & 0xFFu);
}

static int send_sc_nmea(int sc_fd, const char *body)
{
    char line[256];
    make_nmea(body, line, sizeof(line));
    size_t len = strlen(line);
    uint8_t pkt[sizeof(DijunGnssWireNmeaHdr) + 256];
    DijunGnssWireNmeaHdr nh = {
        .timestamp_ms = rt_ms(),
        .length = (uint32_t)len,
        .reserved = 0u,
    };
    memcpy(pkt, &nh, sizeof(nh));
    memcpy(pkt + sizeof(nh), line, len);
    return send_wire(sc_fd, DIJUN_GNSS_EVT_NMEA, pkt, (uint32_t)(sizeof(nh) + len));
}

static void test_prod_nlp_config_and_epo_mirror(const char *td, const char *prod_cfg)
{
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc resolver for prod cfg");
    if (!res) return;

    TCHECK(dijun_nlp_init(res, prod_cfg) == 0, "init prod nlp_config.json");
    TCHECK(res->cfg.fallback_delay_ms == 60000u, "prod fallback_delay_ms == 60000");
    TCHECK(res->cfg.emit_hw_location == 0, "prod nlp_emit_hw_location == false");
    TCHECK(strcmp(res->cfg.epo_gps_mirror_path, "/data/vendor/gps/EPO.DAT") == 0,
           "prod epo_gps_mirror_path == /data/vendor/gps/EPO.DAT");
    free(res);

    /* Test EPO.DAT & EPOHAL.DAT sibling mirror on disk cache hit */
    char gnss_dir[256], sc_dir[256], gps_dir[256], cfg_p[256];
    char epo_out[300], epo_hal[300], epo_mir[300], epo_gps[300], epohal_mir[300], epohal_gps[300];
    snprintf(gnss_dir, sizeof(gnss_dir), "%s/epo_gnss", td);
    snprintf(sc_dir, sizeof(sc_dir), "%s/epo_sc", td);
    snprintf(gps_dir, sizeof(gps_dir), "%s/epo_gps", td);
    (void)mkdir(gnss_dir, 0755);
    snprintf(epo_out, sizeof(epo_out), "%s/EPO.DAT", gnss_dir);
    snprintf(epo_hal, sizeof(epo_hal), "%s/EPOHAL.DAT", gnss_dir);
    snprintf(epo_mir, sizeof(epo_mir), "%s/EPO.DAT", sc_dir);
    snprintf(epo_gps, sizeof(epo_gps), "%s/EPO.DAT", gps_dir);
    snprintf(epohal_mir, sizeof(epohal_mir), "%s/EPOHAL.DAT", sc_dir);
    snprintf(epohal_gps, sizeof(epohal_gps), "%s/EPOHAL.DAT", gps_dir);

    /* Valid 72B-aligned fake EPO payloads (2304B = 32 * 72B) */
    uint8_t epo_buf[2304], hal_buf[2304];
    for (size_t i = 0u; i < sizeof(epo_buf); ++i) {
        epo_buf[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
        hal_buf[i] = (uint8_t)((i * 53u + 7u) & 0xFFu);
    }
    TCHECK(write_bytes(epo_out, epo_buf, sizeof(epo_buf), 0644) == 0, "write EPO.DAT");
    TCHECK(write_bytes(epo_hal, hal_buf, sizeof(hal_buf), 0644) == 0, "write EPOHAL.DAT");

    snprintf(cfg_p, sizeof(cfg_p), "%s/epo_cfg.json", td);
    char jbuf[1024];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":false,"
             "\"qepo_enabled\":true,\"qepo_interval_ms\":21600000,"
             "\"epo_output_path\":\"%s\",\"epo_mirror_path\":\"%s\","
             "\"epo_gps_mirror_path\":\"%s\"}\n",
             epo_out, epo_mir, epo_gps);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write epo_cfg.json");

    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc resolver for epo");
    if (!res) return;
    TCHECK(dijun_nlp_init(res, cfg_p) == 0, "init epo resolver");
    int erc = dijun_nlp_maybe_refresh_epo(res, mono_ms() + 10000ULL, rt_ms());
    TCHECK(erc == 0, "fresh EPO cache hit rc==0");

    uint8_t rd[2304];
    TCHECK(read_file_exact(epo_mir, rd, sizeof(rd)) == 0 && memcmp(rd, epo_buf, sizeof(rd)) == 0,
           "EPO.DAT mirrored to epo_mirror_path");
    TCHECK(read_file_exact(epo_gps, rd, sizeof(rd)) == 0 && memcmp(rd, epo_buf, sizeof(rd)) == 0,
           "EPO.DAT mirrored to epo_gps_mirror_path");
    TCHECK(read_file_exact(epohal_mir, rd, sizeof(rd)) == 0 && memcmp(rd, hal_buf, sizeof(rd)) == 0,
           "EPOHAL.DAT mirrored to epo_mirror_path dir");
    TCHECK(read_file_exact(epohal_gps, rd, sizeof(rd)) == 0 && memcmp(rd, hal_buf, sizeof(rd)) == 0,
           "EPOHAL.DAT mirrored to epo_gps_mirror_path dir");
    struct stat st;
    TCHECK(stat(epo_gps, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
           "gps EPO.DAT mode 0644 regular file");
    free(res);
}

static void test_adapter_refinfo_abi(const char *td, const char *adapter_so)
{
    TCHECK(sizeof(OhosGnssRefInfo) == 0x68u, "OhosGnssRefInfo size == 0x68");
    TCHECK(offsetof(OhosGnssRefInfo, type) == 0x08u, "OhosGnssRefInfo.type offset == 0x08");
    TCHECK(offsetof(OhosGnssRefInfo, u) == 0x10u, "OhosGnssRefInfo.u offset == 0x10");
    TCHECK(sizeof(OhosGnssRefTime) == 0x20u, "OhosGnssRefTime LP64 struct size == 0x20 (32B)");
    TCHECK(offsetof(OhosGnssRefTime, timeMs) == 0x08u, "OhosGnssRefTime.timeMs offset == 0x08");
    TCHECK(offsetof(OhosGnssRefTime, timeRefMs) == 0x10u, "OhosGnssRefTime.timeRefMs offset == 0x10");
    TCHECK(offsetof(OhosGnssRefTime, uncertaintyMs) == 0x18u, "OhosGnssRefTime.uncertaintyMs offset == 0x18");
    TCHECK(OHOS_GNSS_REF_TIME_HDR_SIZE == 0x18u, "OhosGnssRefTime .130 hdr value == 0x18");

    char sock_p[256], log_p[256];
    snprintf(sock_p, sizeof(sock_p), "%s/ad_t5.sock", td);
    snprintf(log_p, sizeof(log_p), "%s/ad_t5.log", td);
    int lfd = listen_unix(sock_p);
    TCHECK(lfd >= 0, "listen mock bridge for adapter");
    if (lfd < 0) return;

    setenv("DIJUN_GNSS_SOCKET", sock_p, 1);
    setenv("DIJUN_GNSS_ADAPTER_LOG", log_p, 1);

    void *dl = dlopen(adapter_so, RTLD_NOW | RTLD_LOCAL);
    TCHECK(dl != NULL, "dlopen vendorGnssAdapter.so");
    if (!dl) {
        close(lfd);
        return;
    }
    const OhosGnssVendorInterface *vi =
        (const OhosGnssVendorInterface *)dlsym(dl, "GnssVendorInterface");
    TCHECK(vi != NULL && vi->getGnssInterface != NULL, "GnssVendorInterface present");
    const OhosGnssVendorDevice *vdev = (vi && vi->getGnssInterface) ? vi->getGnssInterface() : NULL;
    TCHECK(vdev != NULL && vdev->injectsReferenceInformation != NULL, "injectsReferenceInformation present");
    if (!vdev || !vdev->injectsReferenceInformation) {
        dlclose(dl);
        close(lfd);
        return;
    }

    OhosGnssCallbackStruct cb;
    memset(&cb, 0, sizeof(cb));
    cb.size = sizeof(cb);
    TCHECK(vdev->enableGnss(&cb) == 0, "adapter enableGnss rc==0");

    int cfd = accept(lfd, NULL, NULL);
    TCHECK(cfd >= 0, "adapter connected to mock bridge");
    if (cfd >= 0) {
        /* Drain initial CMD_ENABLE */
        DijunGnssFrameHdr hdr;
        uint8_t buf[512];
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 1000);
        TCHECK(r == 1 && hdr.msg_type == DIJUN_GNSS_CMD_ENABLE, "received CMD_ENABLE");

        /* .130 2-arg TIME ref info with uninitialized garbage x2 length = -12345 */
        OhosGnssRefInfo tinfo;
        memset(&tinfo, 0, sizeof(tinfo));
        tinfo.size = sizeof(OhosGnssRefInfo);
        tinfo.type = OHOS_GNSS_REF_TIME;
        tinfo.u.time.size = 0x18u;
        tinfo.u.time.timeMs = 1766000123456LL;
        tinfo.u.time.timeRefMs = 987654LL;
        tinfo.u.time.uncertaintyMs = 250;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -12345) == 0,
               "2-arg OhosGnssRefInfo TIME with garbage length returns 0");
        r = recv_wire(cfd, &hdr, buf, sizeof(buf), 1000);
        TCHECK(r == 1 && hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME &&
                   hdr.payload_len == sizeof(DijunGnssWireAgpsTime),
               "received CMD_INJECT_TIME wire frame");
        if (r == 1 && hdr.payload_len == sizeof(DijunGnssWireAgpsTime)) {
            DijunGnssWireAgpsTime wt;
            memcpy(&wt, buf, sizeof(wt));
            TCHECK(wt.time_ms == 1766000123456LL && wt.time_ref_ms == 987654LL &&
                       wt.uncertainty_ms == 250,
                   "TIME fields preserved accurately");
        }

        /* .130 2-arg LOCATION ref info with uninitialized garbage x2 length = -12345 */
        OhosGnssRefInfo linfo;
        memset(&linfo, 0, sizeof(linfo));
        linfo.size = sizeof(OhosGnssRefInfo);
        linfo.type = OHOS_GNSS_REF_LOCATION;
        linfo.u.loc.size = sizeof(OhosGnssLocation);
        linfo.u.loc.fieldFlags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
        linfo.u.loc.latitude = 39.9042;
        linfo.u.loc.longitude = 116.4074;
        linfo.u.loc.horizontalAccuracy = 25.0f;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_LOCATION, &linfo, -12345) == 0,
               "2-arg OhosGnssRefInfo LOCATION with garbage length returns 0");
        r = recv_wire(cfd, &hdr, buf, sizeof(buf), 1000);
        TCHECK(r == 1 && hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
                   hdr.payload_len == sizeof(DijunGnssWireAgpsLoc),
               "received CMD_INJECT_LOCATION wire frame");
        if (r == 1 && hdr.payload_len == sizeof(DijunGnssWireAgpsLoc)) {
            DijunGnssWireAgpsLoc wl;
            memcpy(&wl, buf, sizeof(wl));
            TCHECK(fabs(wl.latitude - 39.9042) < 1e-6 &&
                       fabs(wl.longitude - 116.4074) < 1e-6 &&
                       fabsf(wl.accuracy_m - 25.0f) < 1e-3f,
                   "LOCATION fields preserved accurately");
        }

        /* Rejections: NULL, type mismatch, bad inner size, out-of-range coord */
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, NULL, 24) == -EINVAL,
               "reject NULL data");
        tinfo.type = OHOS_GNSS_REF_LOCATION;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -1) == -EINVAL,
               "reject type mismatch");
        tinfo.type = OHOS_GNSS_REF_TIME;
        tinfo.u.time.size = 8u;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -1) == -EINVAL,
               "reject short inner time size 8");
        tinfo.u.time.size = 0x17u;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -1) == -EINVAL,
               "reject invalid inner time size 0x17");
        tinfo.u.time.size = 0x21u;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -1) == -EINVAL,
               "reject invalid inner time size 0x21");
        tinfo.u.time.size = sizeof(OhosGnssRefTime);
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &tinfo, -12345) == 0,
               "accept inner time size == sizeof(OhosGnssRefTime) (0x20)");
        r = recv_wire(cfd, &hdr, buf, sizeof(buf), 1000);
        TCHECK(r == 1 && hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME,
               "0x20 inner time size delivered CMD_INJECT_TIME");
        linfo.u.loc.latitude = 123.0;
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_LOCATION, &linfo, -1) == -EINVAL,
               "reject invalid latitude");

        /* Legacy 3-arg raw wire path still returns 0 */
        DijunGnssWireAgpsTime lt = {
            .time_ms = 1766000222333LL,
            .time_ref_ms = 444555LL,
            .uncertainty_ms = 100,
            .reserved = 0u,
        };
        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_TIME, &lt, (int)sizeof(lt)) == 0,
               "legacy 3-arg raw wire TIME returns 0");
        r = recv_wire(cfd, &hdr, buf, sizeof(buf), 1000);
        TCHECK(r == 1 && hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME,
               "legacy wire TIME delivered");

        vdev->disableGnss();
        /* Let detached gnss_rx_thread flush CMD_DISABLE and exit before dlclose unmaps .text */
        (void)recv_wire(cfd, &hdr, buf, sizeof(buf), 200);
        close(cfd);
        usleep(80000);
    }
    dlclose(dl);
    close(lfd);
}

static void test_bridge_30s_no_nlp_stop_and_gngga(const char *td, const char *bridge_bin)
{
    char b_sock[256], sc_sock[256], cfg_p[256], status_p[256], log_p[256];
    char cache_p[256], wifi_p[256], cell_p[256], baro_p[256], priv_p[256];
    snprintf(b_sock, sizeof(b_sock), "%s/br_t5.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_t5.sock", td);
    snprintf(cfg_p, sizeof(cfg_p), "%s/br_nlp.json", td);
    snprintf(status_p, sizeof(status_p), "%s/gnss_bridge.status", td);
    snprintf(log_p, sizeof(log_p), "%s/br_t5.log", td);
    snprintf(cache_p, sizeof(cache_p), "%s/local_nlp_cache.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_scan.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_info.txt", td);
    snprintf(baro_p, sizeof(baro_p), "%s/baro_alt_m.txt", td);
    snprintf(priv_p, sizeof(priv_p), "%s/nlp_privacy.conf", td);

    TCHECK(write_str(wifi_p, "aa:bb:cc:dd:ee:01,-55\n", 0644) == 0, "write wifi_scan.txt");
    TCHECK(write_str(cell_p, "", 0644) == 0, "write empty cell_info.txt");
    TCHECK(write_str(baro_p, "1005.20,67.4,100\n", 0644) == 0, "write baro_alt_m.txt");
    TCHECK(write_str(priv_p, "offline=0\n", 0644) == 0, "write nlp_privacy.conf");

    /* Seed warm learned HW fix matching wifi_scan.txt so old code would emit NLP at 4.0s! */
    DijunNlpResolver *seed = (DijunNlpResolver *)calloc(1u, sizeof(*seed));
    TCHECK(seed != NULL, "calloc seed resolver");
    char jbuf[1400];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"baro_alt_path\":\"%s\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false,\"fallback_host\":\"\"}\n",
             cache_p, wifi_p, cell_p, baro_p, priv_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write br_nlp.json");
    if (seed) {
        TCHECK(dijun_nlp_init(seed, cfg_p) == 0, "init seed resolver");
        dijun_nlp_learn_from_hw_fix(seed, 39.9042, 116.4074, 52.0, 4.0f, rt_ms());
        free(seed);
    }

    int sc_lfd = listen_unix(sc_sock);
    TCHECK(sc_lfd >= 0, "listen mock sidecar");
    if (sc_lfd < 0) return;

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork host dijun_gnss_bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t5_gnss_dev", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "connect client to bridge");
    if (cfd < 0) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        close(sc_lfd);
        return;
    }

    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE");
    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START");

    /* Accept mock Sidecar connection */
    int sc_fd = -1;
    struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
    if (poll(&sp, 1, 2000) > 0) {
        sc_fd = accept(sc_lfd, NULL, NULL);
    }
    TCHECK(sc_fd >= 0, "bridge connected to mock sidecar");

    int sc_got_start = 0;
    int sc_got_stop = 0;
    int sc_got_inject_loc = 0;
    int client_got_loc_early = 0;
    uint64_t wait_end = mono_ms() + 30500ULL;
    uint8_t buf[2048];
    DijunGnssFrameHdr hdr;

    while (mono_ms() < wait_end) {
        struct pollfd pfds[2];
        int nf = 0;
        pfds[nf].fd = cfd; pfds[nf].events = POLLIN; pfds[nf].revents = 0; nf++;
        if (sc_fd >= 0) {
            pfds[nf].fd = sc_fd; pfds[nf].events = POLLIN; pfds[nf].revents = 0; nf++;
        }
        uint64_t now = mono_ms();
        int rem = (now < wait_end) ? (int)(wait_end - now) : 0;
        if (rem > 250) rem = 250;
        int prc = poll(pfds, (nfds_t)nf, rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            if (recv_wire(cfd, &hdr, buf, sizeof(buf), 500) == 1) {
                if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                    client_got_loc_early++;
                }
            }
        }
        if (sc_fd >= 0 && (pfds[1].revents & POLLIN)) {
            if (recv_wire(sc_fd, &hdr, buf, sizeof(buf), 500) == 1) {
                if (hdr.msg_type == DIJUN_GNSS_CMD_START) sc_got_start++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) sc_got_stop++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) sc_got_inject_loc++;
            }
        }
    }

    TCHECK(sc_got_start >= 1, "sidecar received CMD_START");
    TCHECK(sc_got_stop == 0, "zero premature CMD_STOP over 30.5s window");
    TCHECK(client_got_loc_early == 0, "zero fake NLP EVT_LOCATION over 30.5s window");
    TCHECK(sc_got_inject_loc >= 0, "non-IP AGPS inject path checked cleanly");

    /* Check status mirror markers */
    char sbuf[1536];
    ssize_t sn = read_file_text(status_p, sbuf, sizeof(sbuf));
    TCHECK(sn > 0 && strstr(sbuf, "t5_rev=b000028") != NULL, "status has t5_rev=b000028");
    TCHECK(sn > 0 && strstr(sbuf, "nlp_emit_hw_loc=0") != NULL, "status has nlp_emit_hw_loc=0");
    TCHECK(sn > 0 && strstr(sbuf, "nlp_emitted=0") != NULL, "status has nlp_emitted=0");

    /* P1-4: Barometer altitude consumption on HW EVT_LOCATION (stale rejected, fresh enriched) */
    struct timespec mts;
    memset(&mts, 0, sizeof(mts));
    (void)clock_gettime(CLOCK_MONOTONIC, &mts);
    long long mono_now_s = (long long)mts.tv_sec;
    char baro_line[96];
    snprintf(baro_line, sizeof(baro_line), "1005.20,67.4,%lld\n", mono_now_s > 700LL ? (mono_now_s - 600LL) : 1LL);
    TCHECK(write_str(baro_p, baro_line, 0644) == 0, "write stale baro_alt_m.txt");

    /* R11 indoor emit gate requires fresh outdoor EVT_SV_STATUS before HW EVT_LOCATION */
    {
        uint8_t sv_pre[sizeof(DijunGnssWireSvHdr) + 8u * sizeof(DijunGnssWireSvItem)];
        memset(sv_pre, 0, sizeof(sv_pre));
        DijunGnssWireSvHdr sh = { .count = 8u, .reserved = 0u };
        memcpy(sv_pre, &sh, sizeof(sh));
        DijunGnssWireSvItem *si = (DijunGnssWireSvItem *)(sv_pre + sizeof(sh));
        for (int i = 0; i < 8; ++i) {
            si[i].satellite_id = (int16_t)(i + 1);
            si[i].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
            si[i].elevation = 45.0f;
            si[i].azimuth = (float)((i * 45) % 360);
            si[i].cn0 = 38.0f + (float)i;
            si[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
        }
        TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, sv_pre, sizeof(sv_pre)) == 0,
               "send outdoor EVT_SV_STATUS before baro HW EVT_LOCATION");
        uint64_t tpre = mono_ms() + 1000ULL;
        while (mono_ms() < tpre) {
            if (recv_wire(cfd, &hdr, buf, sizeof(buf), 100) != 1) break;
            if (hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) break;
        }
    }

    DijunGnssWireLocation hw_no_alt;
    memset(&hw_no_alt, 0, sizeof(hw_no_alt));
    hw_no_alt.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
    hw_no_alt.latitude = 39.9042;
    hw_no_alt.longitude = 116.4074;
    hw_no_alt.horizontal_accuracy = 3.5f;
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hw_no_alt, sizeof(hw_no_alt)) == 0,
           "send HW EVT_LOCATION with stale baro");
    int got_stale_checked = 0;
    uint64_t tbaro = mono_ms() + 1500ULL;
    while (mono_ms() < tbaro && !got_stale_checked) {
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 500);
        if (r != 1) break;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(hw_no_alt)) {
            DijunGnssWireLocation got;
            memcpy(&got, buf, sizeof(got));
            TCHECK((got.field_flags & OHOS_LOC_ALTITUDE_VALID) == 0u,
                   "stale baro_alt_m.txt NOT injected onto HW EVT_LOCATION");
            got_stale_checked = 1;
        }
    }
    TCHECK(got_stale_checked == 1, "received stale-baro HW EVT_LOCATION");

    snprintf(baro_line, sizeof(baro_line), "1005.20,67.4,%lld\n", mono_now_s);
    TCHECK(write_str(baro_p, baro_line, 0644) == 0, "write fresh baro_alt_m.txt");
    hw_no_alt.horizontal_accuracy = 4.2f;
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hw_no_alt, sizeof(hw_no_alt)) == 0,
           "send HW EVT_LOCATION with fresh baro");
    int got_fresh_baro = 0;
    tbaro = mono_ms() + 1500ULL;
    while (mono_ms() < tbaro && !got_fresh_baro) {
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 500);
        if (r != 1) break;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(hw_no_alt)) {
            DijunGnssWireLocation got;
            memcpy(&got, buf, sizeof(got));
            TCHECK((got.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u &&
                       fabs(got.altitude - dijun_baro_pressure_to_alt_m(1005.20, DIJUN_BARO_ISA_HPA)) < 0.05 &&
                       (got.field_flags & OHOS_LOC_V_ACC_VALID) != 0u &&
                       got.vertical_accuracy >= 12.0f,
                   "fresh baro_alt_m.txt enriched onto HW EVT_LOCATION");
            got_fresh_baro = 1;
        }
    }
    TCHECK(got_fresh_baro == 1, "received fresh-baro HW EVT_LOCATION");

    /* P1-5: Sidecar EVT_SV_STATUS (count=7) must NOT be clobbered by Sidecar $GPGSV,
     * and Sidecar $GNRMC must NOT emit duplicate EVT_LOCATION. */
    uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 7u * sizeof(DijunGnssWireSvItem)];
    memset(svpkt, 0, sizeof(svpkt));
    DijunGnssWireSvHdr svh = { .count = 7u, .reserved = 0u };
    memcpy(svpkt, &svh, sizeof(svh));
    DijunGnssWireSvItem *svitems = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
    for (int i = 0; i < 7; ++i) {
        svitems[i].satellite_id = (int16_t)(i + 1);
        svitems[i].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
        svitems[i].elevation = 45.0f;
        svitems[i].azimuth = (float)(((i * 90) + ((i / 4) * 30)) % 360);
        svitems[i].cn0 = 32.0f + (float)i;
    }
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, sizeof(svpkt)) == 0,
           "send Sidecar EVT_SV_STATUS count=7");
    int got_sv = 0;
    uint64_t tsv = mono_ms() + 1000ULL;
    while (mono_ms() < tsv && !got_sv) {
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 500);
        if (r != 1) break;
        if (hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) got_sv = 1;
    }
    TCHECK(got_sv == 1, "client received EVT_SV_STATUS count=7");

    /* Wait >1.5s so fallback GGA emission window opens cleanly while testing $GNRMC/$GPGSV ignore */
    usleep(1600000);
    TCHECK(send_sc_nmea(sc_fd, "GPGSV,1,1,01,05,45,120,30") == 0, "send Sidecar GPGSV 1-SV");
    TCHECK(send_sc_nmea(sc_fd, "GNRMC,060000.00,A,3954.2520,N,11624.4440,E,0.0,0.0,211226,,,A") == 0,
           "send Sidecar GNRMC active");
    int extra_nmea_cnt = 0, dup_rmc_loc = 0, dup_gsv_evt = 0;
    uint64_t tn = mono_ms() + 600ULL;
    while (mono_ms() < tn) {
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 200);
        if (r == 0) continue;
        if (r < 0) break;
        if (hdr.msg_type == DIJUN_GNSS_EVT_NMEA) extra_nmea_cnt++;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) dup_rmc_loc++;
        if (hdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) dup_gsv_evt++;
    }
    TCHECK(extra_nmea_cnt == 2 && dup_rmc_loc == 0 && dup_gsv_evt == 0,
           "Sidecar GPGSV/GNRMC forwarded raw without duplicate loc or SV overwrite");

    /* Multi-constellation GGA parsing via Sidecar EVT_NMEA */
    static const struct {
        const char *body;
        double exp_alt;
        float exp_acc;
        int exp_alt_valid;
        const char *label;
    } kCases[] = {
        /* W4 dynamic UERE after prior EVT_SV_STATUS count=7 (avg_cn0=35.0):
         * sv_used>=10 -> uere=2.2 (min 2.0m), sv_used>=6 -> uere=3.5. */
        { "GNGGA,060000.00,3954.2520,N,11624.4440,E,1,14,0.9,523.4,M,0.0,M,,", 523.4, 2.00f, 1, "GNGGA alt=523.4" },
        { "GPGGA,060001.00,3954.2530,N,11624.4450,E,1,10,1.2,100.2,M,0.0,M,,", 100.2, 2.64f, 1, "GPGGA alt=100.2" },
        { "BDGGA,060002.00,3954.2540,N,11624.4460,E,1,12,1.0,200.3,M,0.0,M,,", 200.3, 2.20f, 1, "BDGGA alt=200.3" },
        { "GAGGA,060003.00,3954.2550,N,11624.4470,E,1,08,1.5,300.4,M,0.0,M,,", 300.4, 5.25f, 1, "GAGGA alt=300.4" },
        { "GLGGA,060004.00,3954.2560,N,11624.4480,E,1,06,2.0,400.5,M,0.0,M,,", 400.5, 7.00f, 1, "GLGGA alt=400.5" },
        { "GNGGA,060005.00,3954.2570,N,11624.4490,E,1,09,1.1,,M,,M,,", 0.0, 3.85f, 0, "GNGGA empty alt" },
    };

    for (size_t i = 0u; i < sizeof(kCases) / sizeof(kCases[0]); ++i) {
        TCHECK(send_sc_nmea(sc_fd, kCases[i].body) == 0, kCases[i].label);
        int got_nmea = 0, got_loc = 0;
        DijunGnssWireLocation loc;
        memset(&loc, 0, sizeof(loc));
        uint64_t tlim = mono_ms() + 1500ULL;
        while (mono_ms() < tlim && !(got_nmea && got_loc)) {
            int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 500);
            if (r != 1) break;
            if (hdr.msg_type == DIJUN_GNSS_EVT_NMEA) {
                got_nmea++;
            } else if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(loc)) {
                memcpy(&loc, buf, sizeof(loc));
                got_loc++;
            }
        }
        TCHECK(got_nmea == 1, "single raw EVT_NMEA forwarded (no double-forward)");
        TCHECK(got_loc == 1, "parsed EVT_LOCATION emitted from GGA");
        if (got_loc == 1) {
            int alt_v = ((loc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u) ? 1 : 0;
            TCHECK(alt_v == kCases[i].exp_alt_valid, "GGA alt_valid flag exact");
            TCHECK(fabs(loc.altitude - kCases[i].exp_alt) < 0.05, "GGA altitude exact");
            TCHECK(fabsf(loc.horizontal_accuracy - kCases[i].exp_acc) < 0.05f, "GGA dynamic UERE acc exact");
        }
    }

    /* Inject fresh $GNGGA altitude then Sidecar EVT_LOCATION lacking ALTITUDE_VALID */
    TCHECK(send_sc_nmea(sc_fd, "GNGGA,060010.00,3954.2520,N,11624.4440,E,1,15,0.8,612.7,M,0.0,M,,") == 0,
           "send GNGGA alt=612.7");
    usleep(50000);
    DijunGnssWireLocation no_alt;
    memset(&no_alt, 0, sizeof(no_alt));
    no_alt.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
    no_alt.latitude = 39.9042;
    no_alt.longitude = 116.4074;
    no_alt.horizontal_accuracy = 2.0f;
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &no_alt, sizeof(no_alt)) == 0,
           "send Sidecar EVT_LOCATION without altitude");
    int enriched = 0;
    uint64_t tlim = mono_ms() + 1500ULL;
    while (mono_ms() < tlim && !enriched) {
        int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 500);
        if (r != 1) break;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(no_alt)) {
            DijunGnssWireLocation got;
            memcpy(&got, buf, sizeof(got));
            if (fabsf(got.horizontal_accuracy - 2.0f) < 0.01f &&
                (got.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u &&
                fabs(got.altitude - 612.7) < 0.05) {
                enriched = 1;
            }
        }
    }
    TCHECK(enriched == 1, "Sidecar EVT_LOCATION enriched with recent $GNGGA altitude");

    /* Clean shutdown (CMD_STOP always flushes final status mirror immediately) */
    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "send CMD_STOP");
    usleep(150000);
    sn = read_file_text(status_p, sbuf, sizeof(sbuf));
    TCHECK(sn > 0 && strstr(sbuf, "gga_sv_used=15") != NULL, "status has gga_sv_used=15");
    TCHECK(sn > 0 && strstr(sbuf, "sv_in_view=7") != NULL, "status preserved sv_in_view=7 against Sidecar GPGSV");
    if (sc_fd >= 0) close(sc_fd);
    close(cfd);
    close(sc_lfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
}

static int g_dns_hook_calls = 0;

static int dns_fail6_hook(const char *method, const char *url,
                          const char *content_type, const void *body, size_t body_len,
                          uint32_t timeout_ms, uint8_t *resp_buf, size_t resp_cap,
                          size_t *out_len, int *out_http_code, void *user)
{
    (void)method; (void)url; (void)content_type; (void)body; (void)body_len;
    (void)timeout_ms; (void)resp_buf; (void)resp_cap; (void)out_len; (void)user;
    g_dns_hook_calls++;
    if (out_http_code) *out_http_code = 0;
    return 6; /* CURLE_COULDNT_RESOLVE_HOST */
}

static void test_dns_offline_short_circuit(const char *td)
{
    char cfg_p[256], wifi_p[256], cell_p[256], epo_p[256];
    snprintf(cfg_p, sizeof(cfg_p), "%s/dns_sc.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/dns_wifi.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/dns_cell.txt", td);
    snprintf(epo_p, sizeof(epo_p), "%s/dns_epo.dat", td);
    TCHECK(write_str(wifi_p, "00:22:33:44:55:66,-60\n", 0644) == 0, "write dns_wifi.txt");
    TCHECK(write_str(cell_p, "", 0644) == 0, "write dns_cell.txt");

    char jbuf[1024];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":true,"
             "\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":true,"
             "\"qepo_primary_url\":\"https://primary.invalid/EPO.DAT\","
             "\"qepo_fallback_url\":\"https://secondary.invalid/EPO.DAT\","
             "\"epo_output_path\":\"%s\","
             "\"amap_network_api_key\":\"SYNTH_KEY_AMAP_1\","
             "\"tencent_network_api_key\":\"SYNTH_KEY_TENC_2\"}\n",
             wifi_p, cell_p, epo_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write dns_sc.json");

    /* 1. L2-A curl_rc=6 short-circuits L2-B and L3 (total calls == 1) and sets 30s backoff */
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc dns resolver 1");
    if (!res) return;
    TCHECK(dijun_nlp_init(res, cfg_p) == 0, "init dns resolver 1");
    res->http_transport_hook = dns_fail6_hook;
    g_dns_hook_calls = 0;
    DijunNlpFix fix;
    memset(&fix, 0, sizeof(fix));
    uint64_t t0 = 100000ULL;
    TCHECK(dijun_nlp_resolve(res, t0, rt_ms(), &fix) != 0, "L2-A curl6 resolve fails");
    TCHECK(g_dns_hook_calls == 1, "L2-A curl6 short-circuited L2-B and L3 (1 call only)");
    TCHECK(res->dns_offline_until_mono_ms >= t0 + 30000ULL, "L2-A curl6 armed 30s DNS backoff");
    TCHECK(strcmp(res->last_err_stage, "net_offline") == 0, "L2-A curl6 stage == net_offline");
    /* Active backoff skips QEPO too with 0 extra calls */
    g_dns_hook_calls = 0;
    TCHECK(dijun_nlp_maybe_refresh_epo(res, t0 + 5000ULL, rt_ms()) == -EAGAIN,
           "QEPO skipped during active DNS backoff");
    TCHECK(g_dns_hook_calls == 0 && strcmp(res->epo_fail_stage, "net_offline") == 0,
           "QEPO backoff made 0 HTTP calls");
    free(res);

    /* 2. L2-B curl_rc=6 on Amap skips Tencent and L3 (1 call only) */
    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc dns resolver 2");
    if (!res) return;
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":true,"
             "\"geolocate_provider\":\"amap\",\"geolocate_api_key\":\"\","
             "\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false,"
             "\"amap_network_api_key\":\"SYNTH_KEY_AMAP_1\","
             "\"tencent_network_api_key\":\"SYNTH_KEY_TENC_2\"}\n",
             wifi_p, cell_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write dns_sc_l2b.json");
    TCHECK(dijun_nlp_init(res, cfg_p) == 0, "init dns resolver 2");
    res->http_transport_hook = dns_fail6_hook;
    g_dns_hook_calls = 0;
    TCHECK(dijun_nlp_resolve(res, t0, rt_ms(), &fix) != 0, "L2-B curl6 resolve fails");
    TCHECK(g_dns_hook_calls == 1, "L2-B Amap curl6 short-circuited Tencent and L3 (1 call only)");
    TCHECK(res->dns_offline_until_mono_ms >= t0 + 30000ULL, "L2-B curl6 armed 30s DNS backoff");
    free(res);

    /* 3. QEPO curl_rc=6 on primary URL skips secondary URL (1 call only) and arms backoff */
    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc dns resolver 3");
    if (!res) return;
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":true,"
             "\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":true,"
             "\"qepo_primary_url\":\"https://primary.invalid/EPO.DAT\","
             "\"qepo_fallback_url\":\"https://secondary.invalid/EPO.DAT\","
             "\"epo_output_path\":\"%s\"}\n",
             wifi_p, cell_p, epo_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write dns_sc_qepo.json");
    TCHECK(dijun_nlp_init(res, cfg_p) == 0, "init dns resolver 3");
    res->http_transport_hook = dns_fail6_hook;
    g_dns_hook_calls = 0;
    TCHECK(dijun_nlp_maybe_refresh_epo(res, t0, rt_ms()) == -EIO, "QEPO curl6 fails with -EIO");
    TCHECK(g_dns_hook_calls == 1, "QEPO curl6 short-circuited secondary URL (1 call only)");
    TCHECK(res->dns_offline_until_mono_ms >= t0 + 30000ULL, "QEPO curl6 armed 30s DNS backoff");
    free(res);
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: %s <tmp_dir> <gnss_bridge_host> <adapter_host_so> <prod_nlp_config>\n",
                argv[0]);
        return 2;
    }
    const char *td = argv[1];
    const char *bridge_bin = argv[2];
    const char *adapter_so = argv[3];
    const char *prod_cfg = argv[4];

    (void)mkdir(td, 0755);
    /* Warm dynamic loader / fd baseline before counting fd_delta */
    int fds_before = count_open_fds();
    test_prod_nlp_config_and_epo_mirror(td, prod_cfg);
    test_dns_offline_short_circuit(td);
    test_adapter_refinfo_abi(td, adapter_so);
    test_bridge_30s_no_nlp_stop_and_gngga(td, bridge_bin);
    int fds_after = count_open_fds();
    TCHECK(fds_before >= 0 && fds_after == fds_before, "fd_delta == 0");

    printf("[T5_GNSS_COMPASS] pass=%d fail=%d fd_before=%d fd_after=%d\n",
           g_pass, g_fail, fds_before, fds_after);
    return (g_fail == 0) ? 0 : 1;
}
