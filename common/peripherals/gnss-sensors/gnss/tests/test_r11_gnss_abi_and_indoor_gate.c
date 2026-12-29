/* SPDX-License-Identifier: Apache-2.0
 * test_r11_gnss_abi_and_indoor_gate.c -- R11 Track 1 (NEW-AQ) GNSS ABI & Indoor Gate Suite
 *
 * Verifies:
 *   T1: Compile-time + runtime byte-exact .130 OhosGnssLocation & OhosGnssRefInfo offsets
 *       (+0x28 speed, +0x2c bearing, +0x30 horizontalAccuracy, +0x34..+0x50 adjacent fields).
 *   T2: Live dlopen(vendorGnssAdapter.so) raw-byte layout verification in BOTH directions
 *       (EVT_LOCATION -> raw bytes at +0x28/+0x2c/+0x30, and raw 104B OhosGnssRefInfo -> CMD_INJECT_LOCATION).
 *   T3: White-box bridge_hw_emit_gate_eval_at (Tier 1 open-sky, Tier 2 urban canyon stability,
 *       indoor multipath suppression, CN0 freshness, jump/time-regression resets) and
 *       bridge_last_fix_outdoor_quality_ok_at / bridge_maybe_persist_last_fix_gated.
 *   T4: White-box Sidecar GGA fallback (parse_nmea_line_ex) indoor multipath emit suppression.
 *   T5: Live forked dijun_gnss_bridge E2E: indoor cn0_peak=35.8 suppressed (0 EVT_LOCATION,
 *       indoor_emit_suppressed>=4, 0 gnss_last_fix.bin), urban canyon 3-epoch pass, open-sky
 *       instant pass + 0600 gnss_last_fix.bin persistence, cross-session STOP->START stale CN0 block.
 *   T6: Global fd_delta == 0.
 *
 * Args: <tmp_dir> <host_dijun_gnss_bridge_bin> <host_vendorGnssAdapter_so>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_GNSS_BRIDGE_NO_MAIN 1
#include "../dijun_gnss_bridge.c"

#include <dlfcn.h>
#include <dirent.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            atomic_fetch_add(&g_pass, 1);                                              \
        } else {                                                                       \
            atomic_fetch_add(&g_fail, 1);                                              \
            fprintf(stderr, "[R11_GNSS_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                              \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[512];
                snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                rm_tree(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int write_text_file(const char *p, const char *s, mode_t mode)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    (void)fchmod(fd, mode);
    close(fd);
    return (w == (ssize_t)n) ? 0 : -1;
}

static ssize_t read_text_file(const char *p, char *out, size_t cap)
{
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    out[n] = '\0';
    return n;
}

static int listen_unix_sock(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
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

static int connect_unix_retry(const char *path, int max_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)max_ms;
    while (monotonic_ms() < dl) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        snprintf(su.sun_path, sizeof(su.sun_path), "%s", path);
        if (connect(fd, (const struct sockaddr *)&su, sizeof(su)) == 0) {
            return fd;
        }
        close(fd);
        usleep(20000);
    }
    return -1;
}

static int recv_wire(int fd, DijunGnssFrameHdr *hdr, uint8_t *pay, size_t cap, int timeout_ms)
{
    if (recv_exact(fd, hdr, sizeof(*hdr), timeout_ms) != 0) return 0;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->payload_len > cap) return -1;
    if (hdr->payload_len > 0u) {
        if (recv_exact(fd, pay, hdr->payload_len, timeout_ms) != 0) return -1;
    }
    return 1;
}

static void drain_fd_frames(int fd, int wait_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)wait_ms;
    while (monotonic_ms() < dl) {
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        if (recv_wire(fd, &hdr, pay, sizeof(pay), 40) != 1) break;
    }
}

static void send_sv_array(int sc_fd, const float *cn0s, uint32_t total_sv, uint32_t used_sv)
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
           "send EVT_SV_STATUS");
}

/* ==================== T1: Static + Runtime ABI Offsets ==================== */

static void test_t1_abi_offsets(void)
{
    TCHECK(sizeof(OhosGnssLocation) == 0x58u, "T1: sizeof(OhosGnssLocation) == 0x58");
    TCHECK(offsetof(OhosGnssLocation, size) == 0x00u, "T1: +0x00 size");
    TCHECK(offsetof(OhosGnssLocation, fieldFlags) == 0x08u, "T1: +0x08 fieldFlags");
    TCHECK(offsetof(OhosGnssLocation, latitude) == 0x10u, "T1: +0x10 latitude");
    TCHECK(offsetof(OhosGnssLocation, longitude) == 0x18u, "T1: +0x18 longitude");
    TCHECK(offsetof(OhosGnssLocation, altitude) == 0x20u, "T1: +0x20 altitude");
    TCHECK(offsetof(OhosGnssLocation, speed) == 0x28u, "T1: +0x28 speed (.130 LocationInfo +0x20)");
    TCHECK(offsetof(OhosGnssLocation, bearing) == 0x2cu, "T1: +0x2c bearing (.130 LocationInfo +0x24)");
    TCHECK(offsetof(OhosGnssLocation, horizontalAccuracy) == 0x30u,
           "T1: +0x30 horizontalAccuracy (.130 LocationInfo +0x28)");
    TCHECK(offsetof(OhosGnssLocation, verticalAccuracy) == 0x34u, "T1: +0x34 verticalAccuracy");
    TCHECK(offsetof(OhosGnssLocation, speedAccuracy) == 0x38u, "T1: +0x38 speedAccuracy");
    TCHECK(offsetof(OhosGnssLocation, bearingAccuracy) == 0x3cu, "T1: +0x3c bearingAccuracy");
    TCHECK(offsetof(OhosGnssLocation, timeForFix) == 0x40u, "T1: +0x40 timeForFix");
    TCHECK(offsetof(OhosGnssLocation, timeSinceBoot) == 0x48u, "T1: +0x48 timeSinceBoot");
    TCHECK(offsetof(OhosGnssLocation, timeUncertainty) == 0x50u, "T1: +0x50 timeUncertainty");
    TCHECK(sizeof(OhosGnssRefInfo) == 0x68u, "T1: sizeof(OhosGnssRefInfo) == 0x68");
    TCHECK(offsetof(OhosGnssRefInfo, u.loc.speed) == 0x38u, "T1: RefInfo.u.loc.speed == 0x38");
    TCHECK(offsetof(OhosGnssRefInfo, u.loc.bearing) == 0x3cu, "T1: RefInfo.u.loc.bearing == 0x3c");
    TCHECK(offsetof(OhosGnssRefInfo, u.loc.horizontalAccuracy) == 0x40u,
           "T1: RefInfo.u.loc.horizontalAccuracy == 0x40");
}

/* ==================== T2: Live vendorGnssAdapter.so Raw-Byte ABI Test ==================== */

static pthread_mutex_t g_ad_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_ad_cv = PTHREAD_COND_INITIALIZER;
static int             g_ad_loc_cnt = 0;
static uint8_t         g_ad_raw_locs[4][0x58];

static void ad_location_cb(OhosGnssLocation *loc)
{
    if (!loc) return;
    pthread_mutex_lock(&g_ad_mu);
    if (g_ad_loc_cnt < 4) {
        memcpy(g_ad_raw_locs[g_ad_loc_cnt], loc, 0x58u);
    }
    g_ad_loc_cnt++;
    pthread_cond_broadcast(&g_ad_cv);
    pthread_mutex_unlock(&g_ad_mu);
}

static float read_f32_le(const uint8_t *raw, size_t off)
{
    float v = 0.0f;
    memcpy(&v, raw + off, sizeof(v));
    return v;
}

static double read_f64_le(const uint8_t *raw, size_t off)
{
    double v = 0.0;
    memcpy(&v, raw + off, sizeof(v));
    return v;
}

static void write_u64_le(uint8_t *raw, size_t off, uint64_t v)
{
    memcpy(raw + off, &v, sizeof(v));
}

static void write_u32_le(uint8_t *raw, size_t off, uint32_t v)
{
    memcpy(raw + off, &v, sizeof(v));
}

static void write_f32_le(uint8_t *raw, size_t off, float v)
{
    memcpy(raw + off, &v, sizeof(v));
}

static void write_f64_le(uint8_t *raw, size_t off, double v)
{
    memcpy(raw + off, &v, sizeof(v));
}

static void test_t2_adapter_raw_byte_abi(const char *tmp_dir, const char *adapter_so)
{
    char sock_p[256], log_p[256];
    snprintf(sock_p, sizeof(sock_p), "%s/t2_ad.sock", tmp_dir);
    snprintf(log_p, sizeof(log_p), "%s/t2_ad.log", tmp_dir);
    int lfd = listen_unix_sock(sock_p);
    TCHECK(lfd >= 0, "T2: listen mock bridge sock");
    if (lfd < 0) return;

    setenv("DIJUN_GNSS_SOCKET", sock_p, 1);
    setenv("DIJUN_GNSS_ADAPTER_LOG", log_p, 1);

    void *dl = dlopen(adapter_so, RTLD_NOW | RTLD_LOCAL);
    TCHECK(dl != NULL, "T2: dlopen vendorGnssAdapter.so");
    if (!dl) {
        close(lfd);
        return;
    }

    const OhosGnssVendorInterface *vi =
        (const OhosGnssVendorInterface *)dlsym(dl, "GnssVendorInterface");
    const OhosGnssVendorDevice *vdev = (vi && vi->getGnssInterface) ? vi->getGnssInterface() : NULL;
    TCHECK(vdev != NULL && vdev->enableGnss != NULL && vdev->injectsReferenceInformation != NULL,
           "T2: GnssVendorInterface symbols resolved");
    if (!vdev) {
        dlclose(dl);
        close(lfd);
        return;
    }

    pthread_mutex_lock(&g_ad_mu);
    g_ad_loc_cnt = 0;
    memset(g_ad_raw_locs, 0, sizeof(g_ad_raw_locs));
    pthread_mutex_unlock(&g_ad_mu);

    OhosGnssCallbackStruct cb;
    memset(&cb, 0, sizeof(cb));
    cb.size = sizeof(cb);
    cb.locationUpdate = ad_location_cb;
    TCHECK(vdev->enableGnss(&cb) == 0, "T2: enableGnss rc==0");

    struct pollfd ap = { .fd = lfd, .events = POLLIN, .revents = 0 };
    int cfd = (poll(&ap, 1, 2000) > 0) ? accept4(lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
    TCHECK(cfd >= 0, "T2: adapter connected to mock bridge");
    if (cfd >= 0) {
        DijunGnssFrameHdr hdr;
        uint8_t buf[512];
        TCHECK(recv_wire(cfd, &hdr, buf, sizeof(buf), 1000) == 1 &&
                   hdr.msg_type == DIJUN_GNSS_CMD_ENABLE,
               "T2: received CMD_ENABLE");

        /* Outgoing #1: Distinct non-zero speed, bearing, hAcc, vAcc, sAcc, bAcc */
        DijunGnssWireLocation w1;
        memset(&w1, 0, sizeof(w1));
        w1.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID |
                         OHOS_LOC_SPEED_VALID | OHOS_LOC_BEARING_VALID |
                         OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID |
                         OHOS_LOC_S_ACC_VALID | OHOS_LOC_B_ACC_VALID;
        w1.latitude            = 30.123456;
        w1.longitude           = 120.654321;
        w1.altitude            = 48.5;
        w1.speed               = 12.34f;
        w1.bearing             = 215.5f;
        w1.horizontal_accuracy = 15.61f;
        w1.vertical_accuracy   = 22.0f;
        w1.speed_accuracy      = 0.45f;
        w1.bearing_accuracy    = 3.25f;
        w1.time_for_fix        = 1767000123456LL;
        w1.time_since_boot     = 987654321000LL;
        w1.time_uncertainty    = 5000000ULL;
        TCHECK(send_frame(cfd, DIJUN_GNSS_EVT_LOCATION, &w1, sizeof(w1)) == 0,
               "T2: send EVT_LOCATION #1");

        /* Outgoing #2: Exact live-forensics indoor bug shape (speed=0, bearing=0, hAcc=15.61) */
        DijunGnssWireLocation w2 = w1;
        w2.speed               = 0.0f;
        w2.bearing             = 0.0f;
        w2.horizontal_accuracy = 15.61f;
        TCHECK(send_frame(cfd, DIJUN_GNSS_EVT_LOCATION, &w2, sizeof(w2)) == 0,
               "T2: send EVT_LOCATION #2");

        uint64_t dl_ms = monotonic_ms() + 2000ULL;
        pthread_mutex_lock(&g_ad_mu);
        while (g_ad_loc_cnt < 2 && monotonic_ms() < dl_ms) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 50000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&g_ad_cv, &g_ad_mu, &ts);
        }
        int got_cnt = g_ad_loc_cnt;
        uint8_t r1[0x58], r2[0x58];
        memcpy(r1, g_ad_raw_locs[0], 0x58u);
        memcpy(r2, g_ad_raw_locs[1], 0x58u);
        pthread_mutex_unlock(&g_ad_mu);

        TCHECK(got_cnt == 2, "T2: received 2 raw OhosGnssLocation callbacks");
        if (got_cnt >= 2) {
            /* Verify raw byte offsets independent of header field order! */
            TCHECK(fabs(read_f64_le(r1, 0x10) - 30.123456) < 1e-6, "T2: raw +0x10 lat");
            TCHECK(fabs(read_f64_le(r1, 0x18) - 120.654321) < 1e-6, "T2: raw +0x18 lon");
            TCHECK(fabs(read_f64_le(r1, 0x20) - 48.5) < 1e-6, "T2: raw +0x20 alt");
            TCHECK(fabsf(read_f32_le(r1, 0x28) - 12.34f) < 1e-3f,
                   "T2: raw +0x28 == speed (12.34, NOT hAcc 15.61)");
            TCHECK(fabsf(read_f32_le(r1, 0x2c) - 215.5f) < 1e-3f,
                   "T2: raw +0x2c == bearing (215.5, NOT speed 12.34)");
            TCHECK(fabsf(read_f32_le(r1, 0x30) - 15.61f) < 1e-3f,
                   "T2: raw +0x30 == horizontalAccuracy (15.61, NOT bearing 215.5)");
            TCHECK(fabsf(read_f32_le(r1, 0x34) - 22.0f) < 1e-3f, "T2: raw +0x34 vAcc");
            TCHECK(fabsf(read_f32_le(r1, 0x38) - 0.45f) < 1e-3f, "T2: raw +0x38 sAcc");
            TCHECK(fabsf(read_f32_le(r1, 0x3c) - 3.25f) < 1e-3f, "T2: raw +0x3c bAcc");

            TCHECK(fabsf(read_f32_le(r2, 0x28) - 0.0f) < 1e-6f &&
                       fabsf(read_f32_le(r2, 0x2c) - 0.0f) < 1e-6f &&
                       fabsf(read_f32_le(r2, 0x30) - 15.61f) < 1e-3f,
                   "T2: live bug shape (speed=0, bearing=0, hAcc=15.61) lands at exact .130 offsets");
        }

        /* Incoming raw 104-byte OhosGnssRefInfo constructed strictly by .130 byte offsets:
         *   +0x00 outer size = 0x68
         *   +0x08 type       = OHOS_GNSS_REF_LOCATION (2)
         *   +0x10 loc.size   = 0x58
         *   +0x18 fieldFlags = LAT_LON | H_ACC
         *   +0x20 lat        = 35.123456
         *   +0x28 lon        = 108.654321
         *   +0x38 speed      = 99.0f   (old buggy header read this as hAcc!)
         *   +0x3c bearing    = 180.0f
         *   +0x40 hAcc       = 27.5f   (exact .130 horizontalAccuracy offset!) */
        uint8_t raw_ref[0x68];
        memset(raw_ref, 0, sizeof(raw_ref));
        write_u64_le(raw_ref, 0x00, 0x68ULL);
        write_u32_le(raw_ref, 0x08, (uint32_t)OHOS_GNSS_REF_LOCATION);
        write_u64_le(raw_ref, 0x10, 0x58ULL);
        write_u32_le(raw_ref, 0x18, OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID);
        write_f64_le(raw_ref, 0x20, 35.123456);
        write_f64_le(raw_ref, 0x28, 108.654321);
        write_f32_le(raw_ref, 0x38, 99.0f);
        write_f32_le(raw_ref, 0x3c, 180.0f);
        write_f32_le(raw_ref, 0x40, 27.5f);

        TCHECK(vdev->injectsReferenceInformation(OHOS_GNSS_REF_LOCATION, raw_ref, -12345) == 0,
               "T2: injectsReferenceInformation raw .130 RefInfo rc==0");
        TCHECK(recv_wire(cfd, &hdr, buf, sizeof(buf), 1000) == 1 &&
                   hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
                   hdr.payload_len == sizeof(DijunGnssWireAgpsLoc),
               "T2: received CMD_INJECT_LOCATION from raw .130 RefInfo");
        if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
            hdr.payload_len == sizeof(DijunGnssWireAgpsLoc)) {
            DijunGnssWireAgpsLoc wl;
            memcpy(&wl, buf, sizeof(wl));
            TCHECK(fabs(wl.latitude - 35.123456) < 1e-6 &&
                       fabs(wl.longitude - 108.654321) < 1e-6 &&
                       fabsf(wl.accuracy_m - 27.5f) < 1e-3f,
                   "T2: RefInfo read hAcc from +0x40 (27.5m, NOT +0x38 speed 99.0m)");
        }

        (void)vdev->disableGnss();
        close(cfd);
        /* dijun_disable_gnss() stops its detached worker asynchronously; let it exit before dlclose */
        usleep(80000);
    }
    close(lfd);
    dlclose(dl);
    unsetenv("DIJUN_GNSS_SOCKET");
    unsetenv("DIJUN_GNSS_ADAPTER_LOG");
}

/* ==================== T3: White-Box Emit Gate & Last-Fix Gate ==================== */

static void test_t3_whitebox_emit_and_last_fix_gates(const char *tmp_dir)
{
    DijunHwEmitGateState g;
    bridge_hw_emit_gate_reset(&g);
    uint64_t t = 50000ULL;

    /* Missing / stale CN0 -> fail-closed */
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 5.0f, 10u, 42.0f, 36.0f, 0ULL, 4u, 90.0f, NULL, t) == 0,
           "T3: cn0_mono_ms==0 rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 5.0f, 10u, 42.0f, 36.0f, t - 5001ULL, 4u, 90.0f, NULL, t) == 0,
           "T3: stale CN0 (5001ms > 5000ms) rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 5.0f, 10u, 42.0f, 36.0f, t - 5000ULL, 4u, 90.0f, NULL, t) == 1,
           "T3: exact fresh CN0 boundary (5000ms) allowed");

    /* Live indoor multipath (cn0_peak=35.8, top4=33.5, avg=25.0, sv=9, acc=6.7m/15.61m) -> ALWAYS suppressed */
    bridge_hw_emit_gate_reset(&g);
    for (int ep = 0; ep < 5; ++ep) {
        t += 1000ULL;
        TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000000 + (double)ep * 0.000005, 120.0,
                                           6.7f, 9u, 33.5f, 25.0f, t, 4u, 90.0f, NULL, t) == 0,
               "T3: indoor multipath (top4=33.5 avg=25.0 acc=6.7m) suppressed");
    }
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 15.61f, 9u, 35.8f, 25.5f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: indoor multipath (top4=35.8 avg=25.5 acc=15.61m) suppressed");

    /* Single-dimension Tier 1 negative boundaries */
    bridge_hw_emit_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 5.0f, 3u, 42.0f, 36.0f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: sv_used=3 < 4 rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 10.0f, 5u, 35.9f, 28.0f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: top4=35.9 with sv=5 (<6 canyon) rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 10.0f, 5u, 36.0f, 27.9f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: avg=27.9 with sv=5 (<6 canyon) rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 40.1f, 10u, 42.0f, 36.0f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: hAcc=40.1m > 40.0m rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, NAN, 10u, 42.0f, 36.0f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: NaN hAcc rejected");

    /* Tier 1 open-sky exact boundary: instant pass on epoch 1! */
    bridge_hw_emit_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.0, 120.0, 40.0f, 4u, 36.0f, 28.0f, t, 4u, 90.0f, NULL, t) == 1,
           "T3: Tier 1 open-sky exact boundary (sv=4 top4=36.0 avg=28.0 acc=40.0m) instant pass");

    /* Tier 2 urban canyon / tree canopy exact boundary: 3 stable epochs (<15m jump) */
    bridge_hw_emit_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000000, 120.0, 25.0f, 6u, 34.0f, 26.0f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 1u,
           "T3: Tier 2 canyon ep1 blocked (streak=1)");
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000020, 120.0, 25.0f, 6u, 34.0f, 26.0f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 2u,
           "T3: Tier 2 canyon ep2 (~2.2m) blocked (streak=2)");
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000040, 120.0, 25.0f, 6u, 34.0f, 26.0f, t, 4u, 90.0f, NULL, t) == 1 &&
               g.stable_epochs == 3u,
           "T3: Tier 2 canyon ep3 (~2.2m) passes (streak=3)");

    /* Tier 2 multipath jump >= 15.0m resets streak back to 1 */
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000220, 120.0, 20.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 1u,
           "T3: Tier 2 canyon >=15m jump (~20m) resets streak to 1");
    /* Same-ms replay resets completely */
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000225, 120.0, 20.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 0u,
           "T3: Tier 2 canyon same-ms replay resets streak to 0");
    /* >5000ms gap resets streak to 1 */
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000230, 120.0, 20.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 1u, "T3: canyon gap setup ep1");
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000235, 120.0, 20.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 2u, "T3: canyon gap setup ep2");
    t += 5001ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000240, 120.0, 20.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 1u,
           "T3: Tier 2 canyon >5000ms gap resets streak to 1");
    /* Tier 2 negative single-dimension checks */
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000245, 120.0, 25.1f, 8u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: Tier 2 canyon hAcc=25.1m > 25.0m rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000245, 120.0, 18.0f, 8u, 33.9f, 26.5f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: Tier 2 canyon top4=33.9 < 34.0 rejected");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.000245, 120.0, 18.0f, 8u, 34.5f, 25.9f, t, 4u, 90.0f, NULL, t) == 0,
           "T3: Tier 2 canyon avg=25.9 < 26.0 rejected");

    /* Smooth Open-Sky -> Urban Canyon transition preserves navigation without glitch */
    bridge_hw_emit_gate_reset(&g);
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.001000, 120.0, 5.0f, 10u, 41.0f, 34.0f, t, 4u, 90.0f, NULL, t) == 1,
           "T3: transition start open-sky pass");
    t += 1000ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.001020, 120.0, 18.0f, 7u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 1,
           "T3: smooth open-sky -> urban canyon stays allowed when <15m step");

    /* Sub-100ms same-epoch bursts (e.g. $GNGGA + EVT_LOCATION 5ms apart) MUST NOT inflate
     * Tier 2 stable_epochs, while a multipath jump >= 15m even at +5ms MUST reset streak! */
    bridge_hw_emit_gate_reset(&g);
    t += 1000ULL;
    uint64_t burst_base = t;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002000, 120.0, 15.0f, 6u, 34.5f, 26.5f, burst_base, 4u, 90.0f, NULL, burst_base) == 0 &&
               g.stable_epochs == 1u,
           "T3-burst: Tier 2 ep1 starts at streak=1");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002001, 120.0, 15.0f, 6u, 34.5f, 26.5f, burst_base, 4u, 90.0f, NULL, burst_base + 5ULL) == 0 &&
               g.stable_epochs == 1u && g.prev_mono_ms == burst_base,
           "T3-burst: +5ms same-epoch duplicate MUST NOT inflate stable_epochs or slide prev_mono_ms");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002002, 120.0, 15.0f, 6u, 34.5f, 26.5f, burst_base, 4u, 90.0f, NULL, burst_base + 40ULL) == 0 &&
               g.stable_epochs == 1u && g.prev_mono_ms == burst_base,
           "T3-burst: +40ms same-epoch burst MUST NOT inflate stable_epochs");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002003, 120.0, 15.0f, 6u, 34.5f, 26.5f, burst_base, 4u, 90.0f, NULL, burst_base + 99ULL) == 0 &&
               g.stable_epochs == 1u && g.prev_mono_ms == burst_base,
           "T3-burst: +99ms (<100ms) MUST NOT inflate stable_epochs");
    t = burst_base + 100ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002005, 120.0, 15.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 0 &&
               g.stable_epochs == 2u,
           "T3-burst: exact +100ms advances streak to 2");
    t += 100ULL;
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002010, 120.0, 15.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t) == 1 &&
               g.stable_epochs == 3u,
           "T3-burst: second +100ms advances streak to 3 and passes");
    TCHECK(bridge_hw_emit_gate_eval_at(&g, 30.002250, 120.0, 15.0f, 6u, 34.5f, 26.5f, t, 4u, 90.0f, NULL, t + 5ULL) == 0 &&
               g.stable_epochs == 1u,
           "T3-burst: >=15m jump even at +5ms MUST immediately break Tier 2 streak back to 1");

    /* gnss_last_fix.bin persistence quality gate */
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(6.7f, 9u, 35.8f, 25.8f, t, 4u, 90.0f, t) == 0,
           "T3: last_fix rejects indoor cn0_peak=35.8 multipath");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(15.0f, 7u, 34.5f, 26.5f, t, 4u, 90.0f, t) == 0,
           "T3: last_fix rejects canyon top4=34.5 < 36.0");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(5.0f, 8u, 42.0f, 36.0f, 0ULL, 4u, 90.0f, t) == 0,
           "T3: last_fix rejects missing CN0");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(5.0f, 8u, 42.0f, 36.0f, t - 5001ULL, 4u, 90.0f, t) == 0,
           "T3: last_fix rejects stale CN0 (5001ms)");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(NAN, 8u, 42.0f, 36.0f, t, 4u, 90.0f, t) == 0 &&
               bridge_last_fix_outdoor_quality_ok_at(0.0f, 8u, 42.0f, 36.0f, t, 4u, 90.0f, t) == 0 &&
               bridge_last_fix_outdoor_quality_ok_at(30.1f, 8u, 42.0f, 36.0f, t, 4u, 90.0f, t) == 0 &&
               bridge_last_fix_outdoor_quality_ok_at(5.0f, 3u, 42.0f, 36.0f, t, 4u, 90.0f, t) == 0,
           "T3: last_fix rejects NaN/0/>30m hAcc and sv<4");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(30.0f, 4u, 36.0f, 28.0f, t, 4u, 90.0f, t) == 1,
           "T3: last_fix allows exact outdoor boundary (sv=4 top4=36 avg=28 acc=30m)");

    char lf_p[256];
    snprintf(lf_p, sizeof(lf_p), "%s/t3_last_fix.bin", tmp_dir);
    (void)unlink(lf_p);
    setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
    LastFixPersistState ps;
    memset(&ps, 0, sizeof(ps));
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_ALTITUDE_VALID;
    loc.latitude = 30.001; loc.longitude = 120.001; loc.altitude = 45.0; loc.horizontal_accuracy = 6.7f;
    bridge_maybe_persist_last_fix_gated(&ps, 0, &loc, 6.7f, 9u, 35.8f, 25.8f, t, 4u, 90.0f, realtime_ms(), t);
    struct stat st;
    TCHECK(lstat(lf_p, &st) != 0, "T3: indoor multipath did NOT create gnss_last_fix.bin");

    loc.horizontal_accuracy = 4.5f;
    bridge_maybe_persist_last_fix_gated(&ps, 0, &loc, 4.5f, 8u, 42.0f, 36.0f, t, 4u, 90.0f, realtime_ms(), t + 1000ULL);
    TCHECK(lstat(lf_p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600,
           "T3: clean outdoor fix created 0600 gnss_last_fix.bin");
    unsetenv("DIJUN_GNSS_LAST_FIX_PATH");
}

/* ==================== T4: White-Box GGA Fallback Indoor Gate ==================== */

static void test_t4_gga_fallback_indoor_gate(void)
{
    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "T4: socketpair");
    if (sp[0] < 0) return;

    NmeaState st;
    memset(&st, 0, sizeof(st));
    uint64_t now = monotonic_ms();
    const char *gga_body = "GNGGA,120000.00,3000.0600,N,12000.0600,E,1,09,1.2,40.0,M,0.0,M,,";
    uint8_t csum = 0u;
    for (const char *p = gga_body; *p; ++p) csum ^= (uint8_t)*p;
    char gga[160];
    snprintf(gga, sizeof(gga), "$%s*%02X", gga_body, (unsigned)csum);

    /* Indoor low CN0 -> GGA fallback MUST NOT emit EVT_LOCATION */
    DijunGnssWireSvItem sv_in[9];
    memset(sv_in, 0, sizeof(sv_in));
    for (int i = 0; i < 9; ++i) {
        sv_in[i].satellite_id = (int16_t)(i + 1);
        sv_in[i].cn0 = (i < 4) ? 34.0f : 22.0f;
        sv_in[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
    }
    update_sv_cn0_stats_at(&st, sv_in, 9u, now);
    st.sv_used_status = 9u;
    st.hw_sv_used = 9u;
    parse_nmea_line_ex(&st, gga, -1, sp[0], 1, 1);

    DijunGnssFrameHdr hdr;
    uint8_t pay[512];
    TCHECK(recv_wire(sp[1], &hdr, pay, sizeof(pay), 80) == 0,
           "T4: indoor GGA fallback suppressed (0 EVT_LOCATION)");
    TCHECK(st.indoor_emit_suppressed == 1u && st.hw_emitted_count == 0u,
           "T4: indoor GGA fallback incremented indoor_emit_suppressed=1");
    TCHECK(st.last_hw_fix_ms == 0ULL && st.last_gga_fix_ms > 0ULL,
           "T4: suppressed indoor GGA MUST NOT refresh last_hw_fix_ms (prevents NLP starvation)");
    TCHECK(st.last_emitted_boot_ns == 0LL,
           "T4: suppressed indoor GGA MUST NOT mutate last_emitted_boot_ns");

    /* Sidecar GGA with evt_client_fd==-1 (telemetry-only parse) must also NOT refresh last_hw_fix_ms
     * or mutate last_emitted_boot_ns */
    parse_nmea_line_ex(&st, gga, -1, -1, 1, 1);
    TCHECK(st.last_hw_fix_ms == 0ULL && st.last_emitted_boot_ns == 0LL,
           "T4: evt_client_fd==-1 GGA parse MUST NOT refresh last_hw_fix_ms or last_emitted_boot_ns");

    /* Outdoor CN0 -> GGA fallback emits EVT_LOCATION immediately */
    DijunGnssWireSvItem sv_out[9];
    memset(sv_out, 0, sizeof(sv_out));
    for (int i = 0; i < 9; ++i) {
        sv_out[i].satellite_id = (int16_t)(i + 1);
        sv_out[i].elevation = 45.0f;
        sv_out[i].azimuth = (float)((i * 40) % 360);
        sv_out[i].cn0 = 40.0f + (float)(i % 5);
        sv_out[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
    }
    update_sv_cn0_stats_at(&st, sv_out, 9u, monotonic_ms());
    st.sv_used_status = 9u;
    st.hw_sv_used = 9u;
    parse_nmea_line_ex(&st, gga, -1, sp[0], 1, 1);
    TCHECK(recv_wire(sp[1], &hdr, pay, sizeof(pay), 200) == 1 &&
               hdr.msg_type == DIJUN_GNSS_EVT_LOCATION,
           "T4: outdoor GGA fallback emitted EVT_LOCATION");
    TCHECK(st.hw_emitted_count == 1u && st.last_hw_fix_ms > 0ULL && st.last_emitted_boot_ns > 0LL,
           "T4: outdoor GGA incremented hw_emitted_count=1 and updated last_hw_fix_ms & last_emitted_boot_ns");

    close(sp[0]);
    close(sp[1]);
}

/* ==================== T5: Live Forked dijun_gnss_bridge E2E ==================== */

static int count_substr(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    int cnt = 0;
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

static int wait_session_status(int cfd, uint16_t want_status, int timeout_ms)
{
    uint64_t dl = monotonic_ms() + (uint64_t)timeout_ms;
    while (monotonic_ms() < dl) {
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        int r = recv_wire(cfd, &hdr, pay, sizeof(pay), 100);
        if (r != 1) continue;
        if (hdr.msg_type == DIJUN_GNSS_EVT_STATUS &&
            hdr.payload_len >= sizeof(DijunGnssWireStatus)) {
            DijunGnssWireStatus ws;
            memcpy(&ws, pay, sizeof(ws));
            if (ws.status == want_status) return 1;
        }
    }
    return 0;
}

static int send_nmea_and_wait(int sc_fd, int cfd,
                              const char *nmea_body, int expect_fwd,
                              DijunGnssWireLocation *out_rx)
{
    (void)expect_fwd;
    uint8_t cs = 0u;
    for (const char *p = nmea_body; *p; ++p) cs ^= (uint8_t)*p;
    char line[200];
    int llen = snprintf(line, sizeof(line), "$%s*%02X", nmea_body, (unsigned)cs);
    if (llen <= 0 || (size_t)llen >= sizeof(line)) return -1;
    uint8_t pkt[sizeof(DijunGnssWireNmeaHdr) + sizeof(line)];
    DijunGnssWireNmeaHdr nh = {
        .timestamp_ms = realtime_ms(),
        .length       = (uint32_t)llen,
        .reserved     = 0u,
    };
    memcpy(pkt, &nh, sizeof(nh));
    memcpy(pkt + sizeof(nh), line, (size_t)llen);
    if (send_frame(sc_fd, DIJUN_GNSS_EVT_NMEA, pkt, (uint32_t)(sizeof(nh) + (size_t)llen)) != 0) {
        return -1;
    }

    /* Bridge emits EVT_LOCATION (if allowed), persists last_fix, sets hw_fix_ok, logs FIRST_3D_FIX,
     * flushes status mirror, and THEN forwards EVT_NMEA to client_fd. Waiting for EVT_NMEA acts as
     * a deterministic completion barrier with zero race against disk fsync. */
    int got_loc = 0;
    int got_nmea = 0;
    uint64_t dl = monotonic_ms() + 3000ULL;
    while (monotonic_ms() < dl && !got_nmea) {
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        int r = recv_wire(cfd, &hdr, pay, sizeof(pay), 100);
        if (r != 1) continue;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
            hdr.payload_len >= sizeof(DijunGnssWireLocation)) {
            if (out_rx) memcpy(out_rx, pay, sizeof(*out_rx));
            got_loc = 1;
        } else if (hdr.msg_type == DIJUN_GNSS_EVT_NMEA) {
            got_nmea = 1;
        }
    }
    usleep(25000);
    return got_nmea ? got_loc : -1;
}

static int send_loc_and_wait(int sc_fd, int cfd,
                             double lat, double lon, float hacc,
                             float speed, float bearing, int expect_fwd,
                             DijunGnssWireLocation *out_rx)
{
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID |
                      OHOS_LOC_H_ACC_VALID | OHOS_LOC_SPEED_VALID | OHOS_LOC_BEARING_VALID;
    loc.latitude            = lat;
    loc.longitude           = lon;
    loc.altitude            = 42.0;
    loc.speed               = speed;
    loc.bearing             = bearing;
    loc.horizontal_accuracy = hacc;
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    if (send_frame(sc_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc)) != 0) return -1;

    int got = 0;
    uint64_t dl = monotonic_ms() + (expect_fwd ? 1000ULL : 150ULL);
    while (monotonic_ms() < dl) {
        DijunGnssFrameHdr hdr;
        uint8_t pay[4096];
        int r = recv_wire(cfd, &hdr, pay, sizeof(pay), 40);
        if (r != 1) continue;
        if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
            hdr.payload_len >= sizeof(DijunGnssWireLocation)) {
            if (out_rx) memcpy(out_rx, pay, sizeof(*out_rx));
            got = 1;
            break;
        }
    }
    usleep(25000); /* ensure strictly increasing monotonic_ms */
    return got;
}

static void test_t5_live_bridge_e2e(const char *tmp_dir, const char *bridge_bin)
{
    char dir[256], br_s[280], sc_s[280], st_p[280], lg_p[280], lf_p[280], cfg_p[280], priv_p[280], net_p[280];
    snprintf(dir, sizeof(dir), "%s/t5_e2e", tmp_dir);
    (void)mkdir(dir, 0700);
    snprintf(br_s, sizeof(br_s), "%s/br.sock", dir);
    snprintf(sc_s, sizeof(sc_s), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/bridge.status", dir);
    snprintf(lg_p, sizeof(lg_p), "%s/bridge.log", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/gnss_last_fix.bin", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    (void)unlink(lf_p);

    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T5: write priv");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T5: write net");
    char jcfg[1024];
    snprintf(jcfg, sizeof(jcfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":false,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s/l1.json\",\"wifi_scan_path\":\"%s/wifi.txt\","
             "\"cell_info_path\":\"%s/cell.txt\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false}\n",
             dir, dir, dir, priv_p);
    TCHECK(write_text_file(cfg_p, jcfg, 0644) == 0, "T5: write nlp cfg");

    int sc_lfd = listen_unix_sock(sc_s);
    TCHECK(sc_lfd >= 0, "T5: listen mock sidecar");
    if (sc_lfd < 0) return;

    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", lg_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", br_s,
              "--sidecar-sock", sc_s,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              "--max-sessions", "1",
              (char *)NULL);
        _exit(127);
    }
    TCHECK(pid > 0, "T5: fork bridge_bin");

    int cfd = connect_unix_retry(br_s, 3000);
    TCHECK(cfd >= 0, "T5: connect bridge_bin");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5: CMD_ENABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5: CMD_START");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        int msc_fd = (poll(&sp, 1, 3000) > 0) ? accept4(sc_lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
        TCHECK(msc_fd >= 0, "T5: bridge connected to mock sidecar");
        if (msc_fd >= 0) {
            drain_fd_frames(msc_fd, 80);

            /* Phase 1a: Sidecar indoor 3D $GNGGA fallback BEFORE any EVT_LOCATION:
             * Send a non-GGA $GNGSA first so nmea_rx_lines==2 and <2000ms since mirror flush,
             * then send indoor 3D $GNGGA -> MUST be suppressed with hw_fix_ok=0, hw_emitted=0,
             * indoor_emit_suppressed=1 flushed immediately, and ZERO MILESTONE=FIRST_3D_FIX! */
            const float indoor_cn0[9] = {
                35.8f, 35.0f, 34.4f, 34.0f, 22.0f, 20.0f, 19.0f, 16.0f, 16.0f
            };
            send_sv_array(msc_fd, indoor_cn0, 9u, 9u);
            drain_fd_frames(cfd, 80);

            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGSA,A,3,01,02,03,04,05,06,07,08,09,,,,1.8,1.2,1.3",
                                      0, NULL) == 0,
                   "T5-P1a: non-GGA $GNGSA emits 0 EVT_LOCATION");
            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGGA,120000.00,3000.0060,N,12000.0060,E,1,09,1.2,42.0,M,0.0,M,,",
                                      0, NULL) == 0,
                   "T5-P1a: Sidecar indoor 3D $GNGGA fallback suppressed (0 EVT_LOCATION)");

            struct stat lfst;
            TCHECK(lstat(lf_p, &lfst) != 0,
                   "T5-P1a: suppressed Sidecar indoor $GNGGA MUST NOT persist gnss_last_fix.bin");

            char stbuf[2048] = {0};
            char lgbuf[32768] = {0};
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "indoor_emit_suppressed=1") != NULL &&
                       strstr(stbuf, "hw_emitted=0 ") != NULL &&
                       strstr(stbuf, "hw_fix_ok=0 ") != NULL &&
                       strstr(stbuf, "hw_handoff_cnt=0 ") != NULL &&
                       strstr(stbuf, "handoff_state=hw_locked_sv4") == NULL,
                   "T5-P1a: suppressed Sidecar indoor $GNGGA immediately flushes indoor_emit_suppressed=1 hw_emitted=0 hw_fix_ok=0 hw_handoff_cnt=0");
            TCHECK(read_text_file(lg_p, lgbuf, sizeof(lgbuf)) > 0 &&
                       strstr(lgbuf, "MILESTONE=FIRST_3D_FIX") == NULL,
                   "T5-P1a: suppressed Sidecar indoor 3D $GNGGA MUST NOT emit MILESTONE=FIRST_3D_FIX");

            /* Phase 1b: Live indoor multipath EVT_LOCATION (cn0_peak=35.8, top4=34.8, avg=25.8, sv=9, acc=6.7/15.61m)
             * MUST suppress all 4 frames AND MUST NOT persist gnss_last_fix.bin! */
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000100, 120.000100, 6.7f, 0.0f, 0.0f, 0, NULL) == 0,
                   "T5-P1: indoor multipath ep1 (acc=6.7m, cn0_peak=35.8) suppressed");
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000105, 120.000100, 15.61f, 0.0f, 0.0f, 0, NULL) == 0,
                   "T5-P1: indoor multipath ep2 (acc=15.61m, cn0_peak=35.8) suppressed");
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000110, 120.000100, 6.7f, 0.0f, 0.0f, 0, NULL) == 0,
                   "T5-P1: indoor multipath ep3 suppressed");
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000115, 120.000100, 6.7f, 0.0f, 0.0f, 0, NULL) == 0,
                   "T5-P1: indoor multipath ep4 suppressed");

            TCHECK(lstat(lf_p, &lfst) != 0,
                   "T5-P1: indoor multipath MUST NOT persist gnss_last_fix.bin");

            memset(stbuf, 0, sizeof(stbuf));
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "indoor_emit_suppressed=5") != NULL &&
                       strstr(stbuf, "hw_emitted=0 ") != NULL &&
                       strstr(stbuf, "hw_fix_ok=0 ") != NULL &&
                       strstr(stbuf, "hw_handoff_cnt=0 ") != NULL &&
                       strstr(stbuf, "handoff_state=hw_locked_sv4") == NULL &&
                       strstr(stbuf, "lat=") == NULL && strstr(stbuf, "lon=") == NULL,
                   "T5-P1: status mirror reports indoor_emit_suppressed=5 hw_emitted=0 hw_fix_ok=0 hw_handoff_cnt=0 non-locked zero PII");

            /* Phase 2: Urban canyon (6 SVs, top4=34.5, avg=26.5, acc=18.0m):
             * ep1 & ep2 suppressed; ep3 passes; gnss_last_fix.bin still NOT persisted */
            const float canyon_mid[6] = { 35.0f, 34.8f, 34.2f, 34.0f, 20.5f, 20.5f }; /* top4=34.5, avg=26.5 */
            send_sv_array(msc_fd, canyon_mid, 6u, 6u);
            drain_fd_frames(cfd, 80);

            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000500, 120.000500, 18.0f, 1.2f, 90.0f, 0, NULL) == 0,
                   "T5-P2: urban canyon ep1 suppressed");
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000520, 120.000500, 18.0f, 1.2f, 90.0f, 0, NULL) == 0,
                   "T5-P2: urban canyon ep2 suppressed");
            DijunGnssWireLocation rx_can;
            memset(&rx_can, 0, sizeof(rx_can));
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.000540, 120.000500, 18.0f, 1.2f, 90.0f, 1, &rx_can) == 1,
                   "T5-P2: urban canyon ep3 stable fix passes");
            TCHECK(lstat(lf_p, &lfst) != 0,
                   "T5-P2: urban canyon (top4=34.5 < 36.0) still does NOT persist gnss_last_fix.bin");

            /* Phase 3: Open-sky outdoor (8 SVs, top4=42.5, avg=36.0, acc=4.5m):
             * instant pass on ep1 + exact field values + persists 0600 gnss_last_fix.bin! */
            const float open_cn0[8] = { 44.0f, 43.0f, 42.0f, 41.0f, 32.0f, 30.0f, 28.0f, 28.0f }; /* top4=42.5, avg=36.0 */
            send_sv_array(msc_fd, open_cn0, 8u, 8u);
            drain_fd_frames(cfd, 80);

            DijunGnssWireLocation rx_open;
            memset(&rx_open, 0, sizeof(rx_open));
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.002000, 120.002000, 4.5f, 8.75f, 142.5f, 1, &rx_open) == 1,
                   "T5-P3: open-sky outdoor passes immediately on ep1");
            TCHECK(fabsf(rx_open.speed - 8.75f) < 1e-3f &&
                       fabsf(rx_open.bearing - 142.5f) < 1e-3f &&
                       fabsf(rx_open.horizontal_accuracy - 4.5f) < 1e-3f,
                   "T5-P3: bridge preserved speed/bearing/hAcc cleanly");
            TCHECK(lstat(lf_p, &lfst) == 0 && S_ISREG(lfst.st_mode) && (lfst.st_mode & 0777) == 0600,
                   "T5-P3: open-sky 3D fix persisted 0600 gnss_last_fix.bin");

            /* Phase 4: Cross-session STOP -> START clears CN0 & prior GGA hAcc ->
             * (a) no-SV fix MUST be suppressed;
             * (b) even after outdoor SV, unflagged hAcc (OHOS_LOC_H_ACC_VALID=0 with residual 5.0f)
             *     without a fresh same-session GGA MUST fall back to 50.0m and be suppressed! */
            const char *gga_s1_body = "GNGGA,120000.00,3000.1200,N,12000.1200,E,1,08,1.0,42.0,M,0.0,M,,";
            uint8_t s1_cs = 0u;
            for (const char *p = gga_s1_body; *p; ++p) s1_cs ^= (uint8_t)*p;
            char gga_s1[160];
            int s1_len = snprintf(gga_s1, sizeof(gga_s1), "$%s*%02X", gga_s1_body, (unsigned)s1_cs);
            uint8_t s1_npkt[sizeof(DijunGnssWireNmeaHdr) + 160u];
            DijunGnssWireNmeaHdr s1_nh = { .timestamp_ms = realtime_ms(), .length = (uint32_t)s1_len, .reserved = 0u };
            memcpy(s1_npkt, &s1_nh, sizeof(s1_nh));
            memcpy(s1_npkt + sizeof(s1_nh), gga_s1, (size_t)s1_len);
            (void)send_frame(msc_fd, DIJUN_GNSS_EVT_NMEA, s1_npkt, (uint32_t)(sizeof(s1_nh) + (size_t)s1_len));
            drain_fd_frames(cfd, 60);

            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T5-P4: CMD_STOP");
            drain_fd_frames(msc_fd, 60);
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5-P4: CMD_START");
            drain_fd_frames(msc_fd, 60);
            drain_fd_frames(cfd, 60);
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.002100, 120.002100, 4.0f, 0.0f, 0.0f, 0, NULL) == 0,
                   "T5-P4: cross-session stale CN0 suppressed (0 EVT_LOCATION)");

            send_sv_array(msc_fd, open_cn0, 8u, 8u);
            drain_fd_frames(cfd, 80);
            {
                DijunGnssWireLocation unflagged;
                memset(&unflagged, 0, sizeof(unflagged));
                unflagged.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID; /* NO OHOS_LOC_H_ACC_VALID! */
                unflagged.latitude = 30.002200;
                unflagged.longitude = 120.002200;
                unflagged.altitude = 42.0;
                unflagged.horizontal_accuracy = 5.0f; /* unflagged residual MUST NOT bypass emit gate */
                unflagged.time_for_fix = realtime_ms();
                unflagged.time_since_boot = monotonic_ns();
                TCHECK(send_frame(msc_fd, DIJUN_GNSS_EVT_LOCATION, &unflagged, sizeof(unflagged)) == 0,
                       "T5-P4b: send unflagged-hAcc fix without same-session GGA");
                int got_unflagged = 0;
                uint64_t udl = monotonic_ms() + 180ULL;
                while (monotonic_ms() < udl) {
                    DijunGnssFrameHdr hdr;
                    uint8_t pay[4096];
                    if (recv_wire(cfd, &hdr, pay, sizeof(pay), 40) == 1 &&
                        hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                        got_unflagged = 1;
                        break;
                    }
                }
                TCHECK(got_unflagged == 0,
                       "T5-P4b: unflagged hAcc without fresh session GGA fell back to 50m and was suppressed");
            }

            /* Phase 5: Cross-session last_sidecar_loc_ms reset + Sidecar indoor/outdoor $GNGGA fallback.
             * Phase 4b just processed EVT_LOCATION (<300ms ago). STOP->START MUST reset
             * last_sidecar_loc_ms=0 so the next session's $GNGGA fallback is evaluated immediately:
             * (a) indoor 3D $GNGGA increments indoor_emit_suppressed, keeps hw_fix_ok=0 & hw_emitted=2,
             *     and does NOT fire MILESTONE=FIRST_3D_FIX;
             * (b) subsequent outdoor 3D $GNGGA in a fresh session after a suppressed indoor $GNGGA
             *     STILL emits EVT_LOCATION and fires MILESTONE=FIRST_3D_FIX! */
            memset(lgbuf, 0, sizeof(lgbuf));
            int first3d_before = (read_text_file(lg_p, lgbuf, sizeof(lgbuf)) > 0)
                                     ? count_substr(lgbuf, "MILESTONE=FIRST_3D_FIX")
                                     : -1;
            TCHECK(first3d_before == 1, "T5-P5: exactly 1 prior FIRST_3D_FIX from Phase 2");

            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T5-P5a: CMD_STOP");
            TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_END, 2000) == 1,
                   "T5-P5a: CMD_STOP ack SESSION_END");
            drain_fd_frames(msc_fd, 40);
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5-P5a: CMD_START");
            TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_BEGIN, 2000) == 1,
                   "T5-P5a: CMD_START ack SESSION_BEGIN");
            drain_fd_frames(msc_fd, 40);

            send_sv_array(msc_fd, indoor_cn0, 9u, 9u);
            drain_fd_frames(cfd, 60);
            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGGA,120100.00,3000.1300,N,12000.1300,E,1,09,1.2,43.0,M,0.0,M,,",
                                      0, NULL) == 0,
                   "T5-P5a: post-STOP/START Sidecar indoor 3D $GNGGA suppressed immediately (<1500ms after EVT_LOCATION)");
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T5-P5a: CMD_STOP to flush mirror");
            TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_END, 2000) == 1,
                   "T5-P5a: CMD_STOP flush ack SESSION_END");
            drain_fd_frames(msc_fd, 40);

            memset(stbuf, 0, sizeof(stbuf));
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "indoor_emit_suppressed=10") != NULL &&
                       strstr(stbuf, "hw_emitted=2 ") != NULL &&
                       strstr(stbuf, "hw_fix_ok=0 ") != NULL,
                   "T5-P5a: last_sidecar_loc_ms reset enabled GGA gate (suppressed=10 hw_emitted=2 hw_fix_ok=0)");
            memset(lgbuf, 0, sizeof(lgbuf));
            TCHECK(read_text_file(lg_p, lgbuf, sizeof(lgbuf)) > 0 &&
                       count_substr(lgbuf, "MILESTONE=FIRST_3D_FIX") == first3d_before,
                   "T5-P5a: suppressed indoor $GNGGA emitted 0 new MILESTONE=FIRST_3D_FIX");

            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5-P5b: CMD_START");
            TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_BEGIN, 2000) == 1,
                   "T5-P5b: CMD_START ack SESSION_BEGIN");
            drain_fd_frames(msc_fd, 40);
            send_sv_array(msc_fd, indoor_cn0, 9u, 9u);
            drain_fd_frames(cfd, 60);
            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGGA,120200.00,3000.1400,N,12000.1400,E,1,09,1.2,44.0,M,0.0,M,,",
                                      0, NULL) == 0,
                   "T5-P5b: indoor 3D $GNGGA suppressed before outdoor recovery");
            send_sv_array(msc_fd, open_cn0, 8u, 8u);
            drain_fd_frames(cfd, 60);
            DijunGnssWireLocation rx_nmea_open;
            memset(&rx_nmea_open, 0, sizeof(rx_nmea_open));
            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGGA,120201.00,3000.1500,N,12000.1500,E,1,08,1.0,45.0,M,0.0,M,,",
                                      1, &rx_nmea_open) == 1,
                   "T5-P5b: outdoor 3D $GNGGA passes after suppressed indoor $GNGGA");
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T5-P5b: CMD_STOP to flush mirror");
            TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_END, 2000) == 1,
                   "T5-P5b: CMD_STOP flush ack SESSION_END");
            drain_fd_frames(msc_fd, 40);
            memset(stbuf, 0, sizeof(stbuf));
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "indoor_emit_suppressed=11") != NULL &&
                       strstr(stbuf, "hw_emitted=3 ") != NULL &&
                       strstr(stbuf, "hw_fix_ok=1 ") != NULL,
                   "T5-P5b: outdoor 3D $GNGGA set hw_emitted=3 hw_fix_ok=1");
            memset(lgbuf, 0, sizeof(lgbuf));
            TCHECK(read_text_file(lg_p, lgbuf, sizeof(lgbuf)) > 0 &&
                       count_substr(lgbuf, "MILESTONE=FIRST_3D_FIX") == first3d_before + 1,
                   "T5-P5b: outdoor 3D $GNGGA emitted FIRST_3D_FIX (not poisoned by prior suppressed indoor GGA)");

            close(msc_fd);
        }
        (void)send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
        (void)send_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
        close(cfd);
    }

    int wst = 0;
    uint64_t wdl = monotonic_ms() + 2000ULL;
    while (waitpid(pid, &wst, WNOHANG) == 0 && monotonic_ms() < wdl) {
        usleep(20000);
    }
    if (waitpid(pid, &wst, WNOHANG) == 0) {
        kill(pid, SIGTERM);
        (void)waitpid(pid, &wst, 0);
    }
    close(sc_lfd);
}

/* ==================== T5b: Handoff Unlock Under Suppressed Multipath & Reconnect Clean State ==================== */

static void test_t5b_handoff_unlock_and_reconnect_e2e(const char *tmp_dir, const char *bridge_bin)
{
    char dir[256], br_s[280], sc_s[280], st_p[280], lg_p[280], lf_p[280], cfg_p[280], priv_p[280], net_p[280];
    snprintf(dir, sizeof(dir), "%s/t5b_e2e", tmp_dir);
    (void)mkdir(dir, 0700);
    snprintf(br_s, sizeof(br_s), "%s/br.sock", dir);
    snprintf(sc_s, sizeof(sc_s), "%s/sc.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/bridge.status", dir);
    snprintf(lg_p, sizeof(lg_p), "%s/bridge.log", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/gnss_last_fix.bin", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);

    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T5b: write priv");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T5b: write net");
    char jcfg[1024];
    snprintf(jcfg, sizeof(jcfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":false,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s/l1.json\",\"wifi_scan_path\":\"%s/wifi.txt\","
             "\"cell_info_path\":\"%s/cell.txt\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false}\n",
             dir, dir, dir, priv_p);
    TCHECK(write_text_file(cfg_p, jcfg, 0644) == 0, "T5b: write nlp cfg");

    int sc_lfd = listen_unix_sock(sc_s);
    TCHECK(sc_lfd >= 0, "T5b: listen mock sidecar");
    if (sc_lfd < 0) return;

    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", lg_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_BARO_ALT_PATH", "/nonexistent_r11_baro_path", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", br_s,
              "--sidecar-sock", sc_s,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              "--max-sessions", "1",
              (char *)NULL);
        _exit(127);
    }
    TCHECK(pid > 0, "T5b: fork bridge_bin");

    int cfd = connect_unix_retry(br_s, 3000);
    TCHECK(cfd >= 0, "T5b: connect bridge_bin");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T5b: CMD_ENABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T5b: CMD_START");
        TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_BEGIN, 2000) == 1,
               "T5b: SESSION_BEGIN");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        int msc_fd = (poll(&sp, 1, 3000) > 0) ? accept4(sc_lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
        TCHECK(msc_fd >= 0, "T5b: bridge connected to mock sidecar #1");
        if (msc_fd >= 0) {
            drain_fd_frames(msc_fd, 80);

            /* Part A: Lock hw_locked_sv4 outdoors, then move to high-multipath window where
             * EVT_SV_STATUS still reports sv_emit_cn0_ok=1 (6 SVs, top4=34.5, avg=26.5) while
             * EVT_LOCATION has multipath hAcc=55m (suppressed!) for >5.2s.
             * EVT_SV_STATUS MUST NOT keep wiping low_sv_since_ms=0 and deadlocking hw_locked_sv4! */
            const float open_cn0[8] = { 44.0f, 43.0f, 42.0f, 41.0f, 33.0f, 31.0f, 30.0f, 29.0f };
            const float canyon_cn0[6] = { 35.0f, 34.8f, 34.2f, 34.0f, 20.5f, 20.5f };
            send_sv_array(msc_fd, open_cn0, 8u, 8u);
            drain_fd_frames(cfd, 60);
            TCHECK(send_loc_and_wait(msc_fd, cfd, 30.010000, 120.010000, 5.0f, 1.0f, 45.0f, 1, NULL) == 1,
                   "T5b-A: outdoor fix locks hw_locked_sv4");

            char stbuf[2048] = {0};
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "handoff_state=hw_locked_sv4") != NULL,
                   "T5b-A: confirmed handoff_state=hw_locked_sv4");

            int leaked_loc = 0;
            uint64_t end_ms = monotonic_ms() + 5600ULL;
            while (monotonic_ms() < end_ms) {
                send_sv_array(msc_fd, canyon_cn0, 6u, 6u);
                drain_fd_frames(cfd, 40);
                if (send_loc_and_wait(msc_fd, cfd, 30.010100, 120.010100, 55.0f, 0.0f, 0.0f, 0, NULL) != 0) {
                    leaked_loc++;
                }
                usleep(250000);
            }
            TCHECK(leaked_loc == 0, "T5b-A: 0 multipath hAcc=55m fixes leaked during 5.6s window");
            memset(stbuf, 0, sizeof(stbuf));
            TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                       strstr(stbuf, "handoff_state=hw_tracking_low_sv") != NULL,
                   "T5b-A: hw_locked_sv4 unlocked to hw_tracking_low_sv despite sv_emit_cn0_ok=1");

            /* Part B: Send 3D $GNGGA (alt=88.5m), then drop Sidecar connection and reconnect within <2s:
             * 1) Post-reconnect $GNGGA WITHOUT fresh SV_STATUS MUST be suppressed (need_nmea_loc=1,
             *    sv_cn0_mono_ms=0);
             * 2) Post-reconnect 2D EVT_LOCATION (ALTITUDE_VALID=0) after outdoor SV MUST NOT backfill
             *    stale 88.5m altitude from the dead pre-disconnect Sidecar session! */
            TCHECK(send_nmea_and_wait(msc_fd, cfd,
                                      "GNGGA,121000.00,3000.6000,N,12000.6000,E,1,08,1.0,88.5,M,0.0,M,,",
                                      0, NULL) >= 0,
                   "T5b-B: pre-drop 3D $GNGGA processed");
            close(msc_fd);
            msc_fd = -1;

            int msc_fd2 = (poll(&sp, 1, 3000) > 0) ? accept4(sc_lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
            TCHECK(msc_fd2 >= 0, "T5b-B: bridge reconnected to mock sidecar #2");
            if (msc_fd2 >= 0) {
                drain_fd_frames(msc_fd2, 80);
                drain_fd_frames(cfd, 60);

                TCHECK(send_nmea_and_wait(msc_fd2, cfd,
                                          "GNGGA,121002.00,3000.6100,N,12000.6100,E,1,08,1.0,45.0,M,0.0,M,,",
                                          0, NULL) == 0,
                       "T5b-B: post-reconnect GGA-only without fresh SV_STATUS suppressed");

                /* Reconnect again so even that GGA's alt cannot linger, then test 2D EVT_LOCATION */
                close(msc_fd2);
                int msc_fd3 = (poll(&sp, 1, 3000) > 0) ? accept4(sc_lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
                TCHECK(msc_fd3 >= 0, "T5b-B: bridge reconnected to mock sidecar #3");
                if (msc_fd3 >= 0) {
                    drain_fd_frames(msc_fd3, 80);
                    send_sv_array(msc_fd3, open_cn0, 8u, 8u);
                    drain_fd_frames(cfd, 60);

                    DijunGnssWireLocation loc2d;
                    memset(&loc2d, 0, sizeof(loc2d));
                    loc2d.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID; /* NO ALTITUDE_VALID */
                    loc2d.latitude = 30.011000;
                    loc2d.longitude = 120.011000;
                    loc2d.horizontal_accuracy = 5.0f;
                    loc2d.time_for_fix = realtime_ms();
                    loc2d.time_since_boot = monotonic_ns();
                    TCHECK(send_frame(msc_fd3, DIJUN_GNSS_EVT_LOCATION, &loc2d, sizeof(loc2d)) == 0,
                           "T5b-B: send post-reconnect 2D EVT_LOCATION");
                    DijunGnssWireLocation rx2d;
                    memset(&rx2d, 0, sizeof(rx2d));
                    int got2d = 0;
                    uint64_t dl2 = monotonic_ms() + 1000ULL;
                    while (monotonic_ms() < dl2) {
                        DijunGnssFrameHdr hdr;
                        uint8_t pay[4096];
                        if (recv_wire(cfd, &hdr, pay, sizeof(pay), 50) == 1 &&
                            hdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                            hdr.payload_len >= sizeof(rx2d)) {
                            memcpy(&rx2d, pay, sizeof(rx2d));
                            got2d = 1;
                            break;
                        }
                    }
                    TCHECK(got2d == 1, "T5b-B: post-reconnect outdoor 2D EVT_LOCATION forwarded");
                    TCHECK((rx2d.field_flags & OHOS_LOC_ALTITUDE_VALID) == 0u,
                           "T5b-B: drop_sidecar_conn cleared stale has_gga_alt (no dead-session 88.5m/45.0m backfill)");
                    close(msc_fd3);
                }
            }
        }
        (void)send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
        (void)send_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
        close(cfd);
    }

    int wst = 0;
    uint64_t wdl = monotonic_ms() + 2000ULL;
    while (waitpid(pid, &wst, WNOHANG) == 0 && monotonic_ms() < wdl) {
        usleep(20000);
    }
    if (waitpid(pid, &wst, WNOHANG) == 0) {
        kill(pid, SIGTERM);
        (void)waitpid(pid, &wst, 0);
    }
    close(sc_lfd);
}

/* ==================== T7: R12 Sky 4-Quadrant Azimuth Gate & Window Multipath E2E ==================== */

typedef struct {
    int        lfd;
    int        reply_loc;
    double     anchor_lat;
    double     anchor_lon;
    float      anchor_acc;
    atomic_int stop;
    atomic_int loc_req_cnt;
    atomic_int feed_cnt;
} MockLocEngCtx;

static void *mock_loc_eng_thread(void *arg)
{
    MockLocEngCtx *cx = (MockLocEngCtx *)arg;
    while (!atomic_load(&cx->stop)) {
        struct pollfd p = { .fd = cx->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&p, 1, 50);
        if (pr <= 0) continue;
        int fd = accept4(cx->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) continue;
        uint8_t rh[4];
        if (recv_exact(fd, rh, 4u, 300) == 0) {
            uint32_t rlen = (uint32_t)rh[0] | ((uint32_t)rh[1] << 8) |
                            ((uint32_t)rh[2] << 16) | ((uint32_t)rh[3] << 24);
            if (rlen > 0u && rlen < 4096u) {
                char req[4096];
                if (recv_exact(fd, req, rlen, 300) == 0) {
                    req[rlen] = '\0';
                    char rsp[512];
                    int n = 0;
                    if (strstr(req, "hw.gnssFeed") != NULL) {
                        atomic_fetch_add(&cx->feed_cnt, 1);
                        n = snprintf(rsp, sizeof(rsp), "{\"ok\":true,\"learned_aps\":2}");
                    } else {
                        atomic_fetch_add(&cx->loc_req_cnt, 1);
                        if (cx->reply_loc) {
                            n = snprintf(rsp, sizeof(rsp),
                                         "{\"ok\":true,\"result\":{\"latitude\":%.6f,\"longitude\":%.6f,"
                                         "\"accuracy\":%.1f,\"provider\":\"gd\",\"source\":\"1\"}}",
                                         cx->anchor_lat, cx->anchor_lon, (double)cx->anchor_acc);
                        } else {
                            n = snprintf(rsp, sizeof(rsp),
                                         "{\"ok\":false,\"code\":3301100,\"stage\":\"no_aps_cells\"}");
                        }
                    }
                    if (n > 0 && (size_t)n < sizeof(rsp)) {
                        uint32_t wl = (uint32_t)n;
                        uint8_t wh[4] = {
                            (uint8_t)(wl & 0xFFu), (uint8_t)((wl >> 8) & 0xFFu),
                            (uint8_t)((wl >> 16) & 0xFFu), (uint8_t)((wl >> 24) & 0xFFu)
                        };
                        (void)send(fd, wh, 4u, MSG_NOSIGNAL);
                        (void)send(fd, rsp, (size_t)n, MSG_NOSIGNAL);
                    }
                }
            }
        }
        close(fd);
    }
    return NULL;
}

static void send_sv_array_geom(int sc_fd, uint32_t count, const float *cn0s,
                               const float *elevs, const float *azs, const uint8_t *used)
{
    uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 32u * sizeof(DijunGnssWireSvItem)];
    memset(svpkt, 0, sizeof(svpkt));
    uint32_t n = (count <= 32u) ? count : 32u;
    DijunGnssWireSvHdr svh = { .count = n, .reserved = 0u };
    memcpy(svpkt, &svh, sizeof(svh));
    DijunGnssWireSvItem *items = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
    for (uint32_t i = 0u; i < n; ++i) {
        items[i].satellite_id = (int16_t)(i + 1u);
        items[i].constellation_type = OHOS_GNSS_CONSTELLATION_BEIDOU;
        items[i].cn0 = cn0s[i];
        items[i].elevation = elevs[i];
        items[i].azimuth = azs[i];
        items[i].additional_info = OHOS_SV_INFO_EPHEMERIS_EXIST |
                                   ((!used || used[i]) ? OHOS_SV_INFO_USED_IN_FIX : 0u);
    }
    size_t plen = sizeof(svh) + (size_t)n * sizeof(DijunGnssWireSvItem);
    TCHECK(send_frame(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, (uint32_t)plen) == 0,
           "T7: send EVT_SV_STATUS with geom");
}

static void run_t7_bridge_case_ex(const char *tmp_dir, const char *bridge_bin, const char *tag,
                                  int reply_loc, float anchor_acc, double gnss_lat,
                                  int expect_suppress, int run_open_sky_recovery)
{
    char dir[256], br_s[280], sc_s[280], eng_s[280], st_p[280], lg_p[280], lf_p[280], cfg_p[280], priv_p[280], net_p[280];
    snprintf(dir, sizeof(dir), "%s/t7_%s", tmp_dir, tag);
    (void)mkdir(dir, 0700);
    snprintf(br_s, sizeof(br_s), "%s/br.sock", dir);
    snprintf(sc_s, sizeof(sc_s), "%s/sc.sock", dir);
    snprintf(eng_s, sizeof(eng_s), "%s/eng.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/bridge.status", dir);
    snprintf(lg_p, sizeof(lg_p), "%s/bridge.log", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/gnss_last_fix.bin", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    (void)unlink(lf_p);

    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T7: write priv");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T7: write net");
    char jcfg[1024];
    snprintf(jcfg, sizeof(jcfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":false,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s/l1.json\",\"wifi_scan_path\":\"%s/wifi.txt\","
             "\"cell_info_path\":\"%s/cell.txt\",\"privacy_conf_path\":\"%s\","
             "\"active_scan_enabled\":false,\"qepo_enabled\":false}\n",
             dir, dir, dir, priv_p);
    TCHECK(write_text_file(cfg_p, jcfg, 0644) == 0, "T7: write nlp cfg");

    int sc_lfd = listen_unix_sock(sc_s);
    int eng_lfd = listen_unix_sock(eng_s);
    TCHECK(sc_lfd >= 0 && eng_lfd >= 0, "T7: listen mock sidecar & loc_engine");
    if (sc_lfd < 0 || eng_lfd < 0) {
        if (sc_lfd >= 0) close(sc_lfd);
        if (eng_lfd >= 0) close(eng_lfd);
        return;
    }

    MockLocEngCtx ecx;
    memset(&ecx, 0, sizeof(ecx));
    ecx.lfd = eng_lfd;
    ecx.reply_loc = reply_loc;
    ecx.anchor_lat = 30.000000;
    ecx.anchor_lon = 120.000000;
    ecx.anchor_acc = anchor_acc;
    atomic_init(&ecx.stop, 0);
    atomic_init(&ecx.loc_req_cnt, 0);
    atomic_init(&ecx.feed_cnt, 0);
    pthread_t eth;
    int eth_ok = (pthread_create(&eth, NULL, mock_loc_eng_thread, &ecx) == 0);
    TCHECK(eth_ok, "T7: start mock loc_engine thread");

    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", lg_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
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
    TCHECK(pid > 0, "T7: fork bridge");

    int cfd = connect_unix_retry(br_s, 3000);
    TCHECK(cfd >= 0, "T7: connect bridge");
    if (cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T7: CMD_ENABLE");
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T7: CMD_START");
        TCHECK(wait_session_status(cfd, OHOS_GNSS_STATUS_SESSION_BEGIN, 2000) == 1, "T7: SESSION_BEGIN");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        int msc_fd = (poll(&sp, 1, 3000) > 0) ? accept4(sc_lfd, NULL, NULL, SOCK_CLOEXEC) : -1;
        TCHECK(msc_fd >= 0, "T7: mock sidecar accepted");
        /* Wait for NLP worker to fetch the synthetic indoor anchor from mock loc_engine */
        uint64_t adl = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < adl && atomic_load(&ecx.loc_req_cnt) < 1) {
            usleep(20000);
        }
        usleep(120000);
        if (msc_fd >= 0) {
            drain_fd_frames(msc_fd, 60);
            /* Window multipath: 17 SVs, CN0=44.4 dB-Hz, elev=35 deg, az=10..160 (2 quads, wrap gap=210 deg) */
            float w_cn0[17], w_el[17], w_az[17];
            for (int i = 0; i < 17; ++i) {
                w_cn0[i] = 44.4f;
                w_el[i] = 35.0f;
                w_az[i] = 10.0f + (float)i * (150.0f / 16.0f);
            }
            send_sv_array_geom(msc_fd, 17u, w_cn0, w_el, w_az, NULL);
            drain_fd_frames(cfd, 80);

            struct stat lfst;
            char stbuf[2560] = {0};
            if (reply_loc && expect_suppress) {
                /* High-confidence indoor anchor (<=35m) deviating >max(55m,1.5*acc):
                 * ALL 4 window 44.4dB-Hz / 5.0m frames MUST be suppressed! */
                for (int ep = 0; ep < 4; ++ep) {
                    TCHECK(send_loc_and_wait(msc_fd, cfd, gnss_lat, 120.000000, 5.0f, 0.0f, 0.0f, 0, NULL) == 0,
                           "T7A: window 17-SV 44.4dB-Hz/5.0m MUST be suppressed on high-conf anchor");
                }
                double gga_min = (gnss_lat - 30.0) * 60.0;
                char gga_buf[128];
                snprintf(gga_buf, sizeof(gga_buf),
                         "GNGGA,121427.00,30%07.4f,N,12000.0000,E,1,17,0.8,42.0,M,0.0,M,,", gga_min);
                TCHECK(send_nmea_and_wait(msc_fd, cfd, gga_buf, 0, NULL) == 0,
                       "T7A: window Sidecar $GNGGA fallback suppressed on high-conf anchor");
                TCHECK(lstat(lf_p, &lfst) != 0, "T7A: window multipath wrote 0 gnss_last_fix.bin");
                TCHECK(atomic_load(&ecx.feed_cnt) == 0, "T7A: window multipath triggered 0 hw.gnssFeed");
                TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                           strstr(stbuf, "az_quads=2") != NULL &&
                           strstr(stbuf, "max_az_gap_deg=210.0") != NULL &&
                           strstr(stbuf, "half_sky_suppressed=4") != NULL &&
                           strstr(stbuf, "hw_emitted=0 ") != NULL &&
                           strstr(stbuf, "hw_fix_ok=0 ") != NULL &&
                           strstr(stbuf, "hw_handoff_cnt=0 ") != NULL &&
                           strstr(stbuf, "lat=") == NULL && strstr(stbuf, "lon=") == NULL,
                       "T7A: status reports az_quads=2 max_az_gap_deg=210.0 half_sky_suppressed=4 hw_emitted=0 zero PII");
            } else {
                /* Missing OR drifted (>35m) anchor: emitted ONLY with hAcc inflated >= 45.0m (NEVER 5.0m!),
                 * 0 gnss_last_fix.bin, 0 hw.gnssFeed, 0 hw_fix_ok, 0 hw_locked_sv4! */
                for (int ep = 0; ep < 4; ++ep) {
                    DijunGnssWireLocation rx;
                    memset(&rx, 0, sizeof(rx));
                    TCHECK(send_loc_and_wait(msc_fd, cfd, gnss_lat, 120.000000, 5.0f, 0.0f, 0.0f, 1, &rx) == 1 &&
                               rx.horizontal_accuracy >= 45.0f,
                           "T7B/T7D: half-sky without high-conf anchor inflates hAcc >= 45.0m (never fakes 5.0m)");
                }
                TCHECK(lstat(lf_p, &lfst) != 0, "T7B/T7D: half-sky wrote 0 gnss_last_fix.bin");
                TCHECK(atomic_load(&ecx.feed_cnt) == 0, "T7B/T7D: half-sky triggered 0 hw.gnssFeed");
                TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                           strstr(stbuf, "az_quads=2") != NULL &&
                           strstr(stbuf, "max_az_gap_deg=210.0") != NULL &&
                           strstr(stbuf, "half_sky_inflated=4") != NULL &&
                           strstr(stbuf, "half_sky_suppressed=0") != NULL &&
                           strstr(stbuf, "hw_fix_ok=0 ") != NULL &&
                           strstr(stbuf, "hw_handoff_cnt=0 ") != NULL,
                       "T7B/T7D: status reports az_quads=2 max_az_gap_deg=210.0 half_sky_inflated=4 half_sky_suppressed=0 hw_fix_ok=0");
            }

            if (run_open_sky_recovery) {
                /* True open sky crossing 350..10 deg wrap boundary (4 quads, max gap = 60.0 deg) */
                const float o_az[8]  = { 350.0f, 10.0f, 40.0f, 100.0f, 140.0f, 200.0f, 250.0f, 310.0f };
                const float o_el[8]  = { 45.0f, 50.0f, 55.0f, 60.0f, 48.0f, 52.0f, 44.0f, 38.0f };
                const float o_cn0[8] = { 42.0f, 43.0f, 41.0f, 42.0f, 40.0f, 39.0f, 41.0f, 40.0f };
                send_sv_array_geom(msc_fd, 8u, o_cn0, o_el, o_az, NULL);
                drain_fd_frames(cfd, 80);

                DijunGnssWireLocation rx_o;
                memset(&rx_o, 0, sizeof(rx_o));
                TCHECK(send_loc_and_wait(msc_fd, cfd, 30.002000, 120.002000, 4.5f, 3.0f, 120.0f, 1, &rx_o) == 1 &&
                           fabsf(rx_o.horizontal_accuracy - 4.5f) < 1e-3f,
                       "T7C: 4-quadrant wrap-around (350..10 deg) open sky passes instantly with hAcc=4.5m");
                TCHECK(lstat(lf_p, &lfst) == 0 && (lfst.st_mode & 0777) == 0600,
                       "T7C: open-sky wrap-around persists 0600 gnss_last_fix.bin");
                usleep(120000);
                TCHECK(send_loc_and_wait(msc_fd, cfd, 30.002005, 120.002000, 4.5f, 3.0f, 120.0f, 1, NULL) == 1,
                       "T7C: open-sky ep2");
                usleep(120000);
                TCHECK(send_loc_and_wait(msc_fd, cfd, 30.002010, 120.002000, 4.5f, 3.0f, 120.0f, 1, NULL) == 1,
                       "T7C: open-sky ep3");
                uint64_t fdl = monotonic_ms() + 1500ULL;
                while (monotonic_ms() < fdl && atomic_load(&ecx.feed_cnt) < 1) {
                    usleep(20000);
                }
                TCHECK(atomic_load(&ecx.feed_cnt) >= 1,
                       "T7C: open-sky 3 stable epochs trigger hw.gnssFeed");
                memset(stbuf, 0, sizeof(stbuf));
                TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
                           strstr(stbuf, "az_quads=4") != NULL &&
                           strstr(stbuf, "max_az_gap_deg=60.0") != NULL,
                       "T7C: status reports az_quads=4 max_az_gap_deg=60.0");
            }
            close(msc_fd);
        }
        (void)send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
        (void)send_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
        close(cfd);
    }

    int wst = 0;
    uint64_t wdl = monotonic_ms() + 2000ULL;
    while (waitpid(pid, &wst, WNOHANG) == 0 && monotonic_ms() < wdl) {
        usleep(20000);
    }
    if (waitpid(pid, &wst, WNOHANG) == 0) {
        kill(pid, SIGTERM);
        (void)waitpid(pid, &wst, 0);
    }
    atomic_store(&ecx.stop, 1);
    if (eth_ok) (void)pthread_join(eth, NULL);
    close(eng_lfd);
    close(sc_lfd);
}

static void test_t7_r12_sky_geometry_gate_and_window_multipath_e2e(const char *tmp_dir, const char *bridge_bin)
{
    /* 1. White-box azimuth wrap-around & quad calculation */
    DijunSvSkyGeom gm;
    DijunGnssWireSvItem sv_wrap[4];
    memset(sv_wrap, 0, sizeof(sv_wrap));
    const float w_az[4] = { 350.0f, 10.0f, 100.0f, 220.0f };
    for (int i = 0; i < 4; ++i) {
        sv_wrap[i].cn0 = 40.0f;
        sv_wrap[i].elevation = 40.0f;
        sv_wrap[i].azimuth = w_az[i];
        sv_wrap[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
    }
    bridge_compute_sv_sky_geom(sv_wrap, 4u, &gm);
    TCHECK(gm.az_quads == 4u && fabsf(gm.max_az_gap_deg - 130.0f) < 0.01f &&
               bridge_sky_is_open(gm.az_quads, gm.max_az_gap_deg) == 1 &&
               bridge_sky_is_half(gm.az_quads, gm.max_az_gap_deg) == 0,
           "T7: 350..10..100..220 wrap-around yields 4 quads, gap=130.0, open sky");

    /* 2. Window multipath 17 SVs, 44.4 dB-Hz, az=10..160 (2 quads, gap=210 deg) */
    DijunGnssWireSvItem sv_win[17];
    memset(sv_win, 0, sizeof(sv_win));
    for (int i = 0; i < 17; ++i) {
        sv_win[i].cn0 = 44.4f;
        sv_win[i].elevation = 35.0f;
        sv_win[i].azimuth = 10.0f + (float)i * (150.0f / 16.0f);
        sv_win[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
    }
    bridge_compute_sv_sky_geom(sv_win, 17u, &gm);
    TCHECK(gm.az_quads == 2u && fabsf(gm.max_az_gap_deg - 210.0f) < 0.01f &&
               bridge_sky_is_half(gm.az_quads, gm.max_az_gap_deg) == 1,
           "T7: window 17-SV yields 2 quads, gap=210.0, half sky");

    /* 3. Missing / zero-elev / placeholder az=0 conservative degradation */
    DijunGnssWireSvItem sv_zero[8];
    memset(sv_zero, 0, sizeof(sv_zero));
    for (int i = 0; i < 8; ++i) {
        sv_zero[i].cn0 = 42.0f;
        sv_zero[i].additional_info = OHOS_SV_INFO_USED_IN_FIX;
    }
    bridge_compute_sv_sky_geom(sv_zero, 8u, &gm);
    TCHECK(gm.az_quads == 0u && fabsf(gm.max_az_gap_deg - 360.0f) < 0.01f &&
               bridge_sky_is_half(gm.az_quads, gm.max_az_gap_deg) == 1,
           "T7: zero elevation/azimuth conservatively degrades to half sky");

    for (int i = 0; i < 8; ++i) {
        sv_zero[i].elevation = 45.0f;
        sv_zero[i].azimuth = 0.0f;
    }
    bridge_compute_sv_sky_geom(sv_zero, 8u, &gm);
    TCHECK(gm.az_quads == 1u && fabsf(gm.max_az_gap_deg - 360.0f) < 0.01f &&
               bridge_sky_is_half(gm.az_quads, gm.max_az_gap_deg) == 1,
           "T7: placeholder all-zero azimuth degrades to half sky");

    /* 4. used_in_fix priority prevents non-used SVs from masking half-sky fix geometry */
    DijunGnssWireSvItem sv_prio[7];
    memset(sv_prio, 0, sizeof(sv_prio));
    const float p_az[7] = { 10.0f, 45.0f, 80.0f, 115.0f, 150.0f, 210.0f, 300.0f };
    for (int i = 0; i < 7; ++i) {
        sv_prio[i].cn0 = 42.0f;
        sv_prio[i].elevation = 40.0f;
        sv_prio[i].azimuth = p_az[i];
        sv_prio[i].additional_info = (i < 5) ? OHOS_SV_INFO_USED_IN_FIX : 0u;
    }
    bridge_compute_sv_sky_geom(sv_prio, 7u, &gm);
    TCHECK(gm.used_only == 1 && gm.az_quads == 2u && fabsf(gm.max_az_gap_deg - 220.0f) < 0.01f,
           "T7: used_in_fix SVs prioritized over non-used SVs");
    for (int i = 0; i < 7; ++i) sv_prio[i].additional_info = 0u;
    bridge_compute_sv_sky_geom(sv_prio, 7u, &gm);
    TCHECK(gm.used_only == 0 && gm.az_quads == 4u && fabsf(gm.max_az_gap_deg - 90.0f) < 0.01f,
           "T7: falls back to tracked strong SVs when no used_in_fix flags present");

    /* 5. White-box emit/last_fix/hw_feed gates on b47 anchor-confidence + distance formula:
     *    Suppress ONLY when anchor.acc_m <= 35.0f AND d_anchor > fmax(55.0, 1.5 * anchor.acc_m). */
    DijunHwEmitGateState eg;
    DijunHwFeedGateState fg;
    DijunIndoorAnchor ia;
    DijunNlpFix nf;
    uint64_t t = 90000ULL;
    memset(&nf, 0, sizeof(nf));
    nf.source = DIJUN_NLP_SRC_API;
    nf.latitude = 30.000000;
    nf.longitude = 120.000000;

    /* b47 / r12 live drifted anchor cases: acc=48.1m and acc=100.0m, +104.2m deviation (~0.000937 deg lat) */
    nf.accuracy_m = 48.1f;
    bridge_build_indoor_anchor(1, &nf, t, t, &ia);
    TCHECK(ia.valid == 0, "T7-b47: drifted NLP anchor acc=48.1m (>35m) rejected");
    bridge_hw_emit_gate_reset(&eg);
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000937, 120.000000, 5.0f, 46u, 42.2f, 36.0f,
                                       t, 2u, 210.0f, &ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: r12 acc=48.1m + 104m dev MUST return HALF_SKY_INFLATED");

    /* Even if caller hands raw anchor struct with acc=48.1m or 100.0m directly, gate still rejects it */
    DijunIndoorAnchor raw_ia = { .valid = 1, .lat = 30.000000, .lon = 120.000000, .acc_m = 48.1f, .mono_ms = t };
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000937, 120.000000, 5.0f, 46u, 42.2f, 36.0f,
                                       t, 2u, 210.0f, &raw_ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: raw anchor acc=48.1m + 104m dev bypassed by gate -> HALF_SKY_INFLATED");
    raw_ia.acc_m = 100.0f;
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000937, 120.000000, 5.0f, 46u, 42.2f, 36.0f,
                                       t, 2u, 210.0f, &raw_ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: raw anchor acc=100.0m + 104m dev -> HALF_SKY_INFLATED");
    raw_ia.acc_m = 35.1f;
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000937, 120.000000, 5.0f, 46u, 42.2f, 36.0f,
                                       t, 2u, 210.0f, &raw_ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: anchor acc=35.1m (>35.0m) + 104m dev -> HALF_SKY_INFLATED");

    nf.source = DIJUN_NLP_SRC_IP;
    nf.accuracy_m = 5000.0f;
    bridge_build_indoor_anchor(1, &nf, t, t, &ia);
    TCHECK(ia.valid == 0, "T7: IP fallback anchor rejected");

    /* High-confidence anchor acc=20.0m + 80.0m dev (~0.000720 deg lat) -> DROP_HALF_SKY */
    nf.source = DIJUN_NLP_SRC_API;
    nf.accuracy_m = 20.0f;
    bridge_build_indoor_anchor(1, &nf, t, t, &ia);
    TCHECK(ia.valid == 1, "T7-b47: high-conf API Wi-Fi anchor acc=20.0m accepted");
    bridge_hw_emit_gate_reset(&eg);
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000720, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                       t, 2u, 210.0f, &ia, t) == DIJUN_GNSS_EMIT_DROP_HALF_SKY,
           "T7-b47: high-conf acc=20m + 80m dev (>55m) MUST be suppressed");

    /* High-confidence anchor acc=30.0m + 40.0m dev (~0.000360 deg lat) -> HALF_SKY_INFLATED (no false kill) */
    nf.accuracy_m = 30.0f;
    bridge_build_indoor_anchor(1, &nf, t, t, &ia);
    TCHECK(ia.valid == 1, "T7-b47: high-conf anchor acc=30.0m accepted");
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000360, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                       t, 2u, 210.0f, &ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: high-conf acc=30m + 40m dev (<=55m) MUST NOT be suppressed");

    /* Exact acc=35.0m boundary: 54m (~0.000486) INFLATED, 56m (~0.000504) DROP */
    nf.accuracy_m = 35.0f;
    bridge_build_indoor_anchor(1, &nf, t, t, &ia);
    TCHECK(ia.valid == 1, "T7-b47: exact acc=35.0m anchor accepted");
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000486, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                       t, 2u, 210.0f, &ia, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7-b47: acc=35m + 54m dev (<=55m) -> HALF_SKY_INFLATED");
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000504, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                       t, 2u, 210.0f, &ia, t) == DIJUN_GNSS_EMIT_DROP_HALF_SKY,
           "T7-b47: acc=35m + 56m dev (>55m) -> DROP_HALF_SKY");

    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.000500, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                       t, 2u, 210.0f, NULL, t) == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED,
           "T7: half-sky without anchor returns INFLATED");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(5.0f, 17u, 44.4f, 44.4f, t, 2u, 210.0f, t) == 0,
           "T7: last_fix blocks half-sky 17-SV 44.4dB-Hz/5.0m");
    bridge_hw_feed_gate_reset(&fg);
    for (int ep = 0; ep < 4; ++ep) {
        TCHECK(bridge_hw_feed_gate_eval_geom_at(&fg, 30.000500, 120.000000, 5.0f, 17u, 44.4f, 44.4f,
                                               t + (uint64_t)ep * 1000ULL, 2u, 210.0f,
                                               t + (uint64_t)ep * 1000ULL) == 0 &&
                   fg.stable_epochs == 0u,
               "T7: hw_feed blocks half-sky");
    }

    /* Transition band (3 quads, gap=180.0): NOT instant Tier 1, passes Tier 2 on ep3, blocks last_fix/hw_feed */
    bridge_hw_emit_gate_reset(&eg);
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.001000, 120.000000, 12.0f, 8u, 40.0f, 34.0f,
                                       t, 3u, 180.0f, NULL, t) == DIJUN_GNSS_EMIT_DROP_INDOOR,
           "T7: canyon band (gap=180.0) ep1 blocked");
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.001005, 120.000000, 12.0f, 8u, 40.0f, 34.0f,
                                       t + 1000ULL, 3u, 180.0f, NULL, t + 1000ULL) == DIJUN_GNSS_EMIT_DROP_INDOOR,
           "T7: canyon band (gap=180.0) ep2 blocked");
    TCHECK(bridge_hw_emit_gate_eval_at(&eg, 30.001010, 120.000000, 12.0f, 8u, 40.0f, 34.0f,
                                       t + 2000ULL, 3u, 180.0f, NULL, t + 2000ULL) == DIJUN_GNSS_EMIT_ALLOW,
           "T7: canyon band (gap=180.0) ep3 allowed");
    TCHECK(bridge_last_fix_outdoor_quality_ok_at(5.0f, 8u, 42.0f, 36.0f, t, 3u, 180.0f, t) == 0,
           "T7: last_fix requires <=165.0 gap (blocks 180.0)");
    TCHECK(bridge_hw_feed_gate_eval_geom_at(&fg, 30.001010, 120.000000, 5.0f, 8u, 42.0f, 36.0f,
                                            t, 3u, 180.0f, t) == 0,
           "T7: hw_feed requires <=165.0 gap (blocks 180.0)");

    /* 6. Live forked E2E:
     *    - T7A: high-conf anchor (acc=20m) + 80m dev -> suppressed (0 gnss_last_fix.bin, 0 hw_feed)
     *    - T7D: r12 drifted anchor (acc=48.1m) + 104m dev -> INFLATED >=45m (0 last_fix, 0 hw_feed)
     *    - T7B/T7C: no anchor inflate >=45m + open-sky wrap recovery */
    run_t7_bridge_case_ex(tmp_dir, bridge_bin, "anchor_suppress", 1, 20.0f, 30.000720, 1, 0);
    run_t7_bridge_case_ex(tmp_dir, bridge_bin, "drifted_r12_inflate", 1, 48.1f, 30.000937, 0, 0);
    run_t7_bridge_case_ex(tmp_dir, bridge_bin, "inflate_and_open", 0, 69.7f, 30.000500, 0, 1);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <tmp_dir> <host_bridge_bin> <host_adapter_so>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *tmp_dir    = argv[1];
    const char *bridge_bin = argv[2];
    const char *adapter_so = argv[3];
    (void)mkdir(tmp_dir, 0700);
    int fd_before = count_open_fds();

    test_t1_abi_offsets();
    test_t2_adapter_raw_byte_abi(tmp_dir, adapter_so);
    test_t3_whitebox_emit_and_last_fix_gates(tmp_dir);
    test_t4_gga_fallback_indoor_gate();
    test_t5_live_bridge_e2e(tmp_dir, bridge_bin);
    test_t5b_handoff_unlock_and_reconnect_e2e(tmp_dir, bridge_bin);
    test_t7_r12_sky_geometry_gate_and_window_multipath_e2e(tmp_dir, bridge_bin);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "T6: global fd_delta == 0");

    rm_tree(tmp_dir);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[R11_GNSS_SUMMARY] pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0) ? 0 : 1;
}
