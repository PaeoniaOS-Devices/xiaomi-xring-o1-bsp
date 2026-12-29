/* SPDX-License-Identifier: Apache-2.0
 * test_w4_gnss_precision_and_arb.c - Wave W4 GNSS Precision & Arbitration Matrix
 * Covers:
 *   UT-3: Urban Canyon Multipath (missing HDOP -> 8.0, low CN0 dynamic UERE,
 *         no fake USED_IN_FIX, RMC never emits standalone fix, GSA epoch reset,
 *         last_fix rejects 3-SV 380m overwrite of clean 3m fix, AGPS acc clamp
 *         [120,1000] & rejects 0m/50000m, Sidecar 0m backfill & 650m drop)
 *   UT-4: Open-Sky Outdoor (16 SVs incl QZSS L1+L5, sv_tracked_cnt & l5_tracked_cnt,
 *         hAcc in [1.5,3.0]m, QNH baro altitude <8m vs ISA ~150m,
 *         CMD_START strictly before CMD_INJECT_LOCATION + agps_ready gate,
 *         cold-start & reconnect replay regression checks, agps_profiles_conf2.xml)
 * Args: <tmp_dir> <host_dijun_gnss_bridge_bin> <agps_profiles_conf2_xml>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_GNSS_BRIDGE_NO_MAIN
#include "../dijun_gnss_bridge.c"
#undef DIJUN_GNSS_BRIDGE_NO_MAIN
#include "../../../../location-stack/engine/dijun_location_engine.h"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[W4_GNSS_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n - 1;
}

static void write_file_mode(const char *path, mode_t mode, const char *txt) {
    (void)unlink(path);
    mode_t old = umask((mode_t)(0777 & ~mode));
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    umask(old);
    TCHECK(fd >= 0, "write open");
    if (fd >= 0) {
        size_t l = strlen(txt);
        TCHECK(write(fd, txt, l) == (ssize_t)l, "write data");
        close(fd);
    }
}

static char *read_all_file(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    char *buf = (char *)calloc(1, 131072U);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0U;
    for (;;) {
        ssize_t r = read(fd, buf + off, 131071U - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    return buf;
}

static int make_nmea(const char *body, char *out, size_t cap) {
    unsigned char cs = 0U;
    for (const char *p = body; *p; ++p) cs ^= (unsigned char)*p;
    return snprintf(out, cap, "$%s*%02X", body, (unsigned)cs);
}

static int make_unix_listener(const char *path) {
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_retry(const char *path, int tries) {
    for (int i = 0; i < tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int accept_retry(int lfd, int tries) {
    for (int i = 0; i < tries; ++i) {
        struct pollfd pfd = { lfd, POLLIN, 0 };
        if (poll(&pfd, 1, 25) > 0) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd >= 0) return cfd;
        }
    }
    return -1;
}

static int recv_wire(int fd, DijunGnssFrameHdr *hdr, uint8_t *buf, size_t cap, int tmo_ms) {
    uint64_t end = monotonic_ms() + (uint64_t)tmo_ms;
    size_t got = 0U;
    uint8_t *hp = (uint8_t *)hdr;
    while (got < sizeof(*hdr)) {
        uint64_t now = monotonic_ms();
        if (now >= end) return 0;
        struct pollfd pfd = { fd, POLLIN, 0 };
        if (poll(&pfd, 1, (int)(end - now)) <= 0) return 0;
        ssize_t r = recv(fd, hp + got, sizeof(*hdr) - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    if (hdr->payload_len > cap) return -1;
    got = 0U;
    while (got < hdr->payload_len) {
        uint64_t now = monotonic_ms();
        if (now >= end) return 0;
        struct pollfd pfd = { fd, POLLIN, 0 };
        if (poll(&pfd, 1, (int)(end - now)) <= 0) return 0;
        ssize_t r = recv(fd, buf + got, hdr->payload_len - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 1;
}

typedef struct {
    int  mfd;
    int  sfd;
    char slave_path[128];
} TestAgnssPty;

static int test_agnss_pty_open(TestAgnssPty *p) {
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

static void test_agnss_pty_close(TestAgnssPty *p) {
    if (!p) return;
    if (p->sfd >= 0) { close(p->sfd); p->sfd = -1; }
    if (p->mfd >= 0) { close(p->mfd); p->mfd = -1; }
}

static int test_agnss_send_agps_ready(TestAgnssPty *p) {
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
    uint64_t end = monotonic_ms() + 1500ULL;
    while (got < 12u) {
        uint64_t now = monotonic_ms();
        if (now >= end) return -1;
        struct pollfd pfd = { p->mfd, POLLIN, 0 };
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

/* ==================== UT-3: Unit Tests (Urban Canyon & Sanitization) ==================== */
static void test_ut3_unit_precision_and_last_fix(const char *td) {
    NmeaState st;
    memset(&st, 0, sizeof(st));
    char line[256];

    /* 1. Missing HDOP -> conservative 8.0 (never 1.0 -> 2.5m!) */
    make_nmea("GNGGA,060000.00,3954.2520,N,11624.4440,E,1,05,,48.0,M,0.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(st.loc.horizontal_accuracy >= 50.0f, "UT3 missing HDOP never fakes 2.5m");

    /* 2. sv_used=5, cn0=21, hdop=2.2 -> uere=6.5 -> hAcc >= 14m */
    memset(&st, 0, sizeof(st));
    make_nmea("GPGSA,A,3,01,02,03,04,05,,,,,,,,2.2,2.2,1.0", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GPGSV,1,1,06,01,40,120,21,02,42,150,21,03,35,200,21,04,50,250,21,1", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GNGGA,060001.00,3954.2520,N,11624.4440,E,1,05,2.2,48.0,M,0.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(st.loc.horizontal_accuracy >= 14.0f, "UT3 weak sv=5 cn0=21 calibrated >=14m");

    /* 3. $GNGSV cn0=30 NOT in GSA -> USED_IN_FIX strictly 0 */
    memset(&st, 0, sizeof(st));
    make_nmea("GPGSA,A,3,01,02,03,04,,,,,,,,,2.0,2.0,1.0", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GPGSV,1,1,01,99,50,120,30,1", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(st.sv_count == 1U && (st.svs[0].additional_info & OHOS_SV_INFO_USED_IN_FIX) == 0U,
           "UT3 cn0=30 non-GSA SV does NOT fake USED_IN_FIX");

    /* 4. $GNRMC alone MUST NOT refresh last_hw_fix_ms */
    memset(&st, 0, sizeof(st));
    make_nmea("GNRMC,060002.00,A,3954.2520,N,11624.4440,E,5.0,90.0,251226,,,A", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(st.last_hw_fix_ms == 0ULL && !st.has_loc, "UT3 RMC alone never updates last_hw_fix_ms");

    /* 5. $GNGSA epoch reset clears stale PRN from previous epoch */
    memset(&st, 0, sizeof(st));
    make_nmea("GPGSA,A,3,07,08,09,10,,,,,,,,,2.0,2.0,1.0", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GNGGA,060003.00,3954.2520,N,11624.4440,E,1,04,2.0,48.0,M,0.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GPGSA,A,3,11,12,13,14,,,,,,,,,2.0,2.0,1.0", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(!sv_is_used(&st, 7) && sv_is_used(&st, 11), "UT3 GSA resets stale PRNs across epoch");

    /* 6. last_fix persistence: outdoor 3m 4-SV MUST NOT be overwritten by 3-SV 380m or 4-SV 380m */
    char lf_p[256];
    snprintf(lf_p, sizeof(lf_p), "%s/w4_last_fix.bin", td);
    setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
    LastFixPersistState ps;
    memset(&ps, 0, sizeof(ps));
    int64_t now_utc = 1797500000000LL;
    DijunGnssWireLocation clean_loc;
    memset(&clean_loc, 0, sizeof(clean_loc));
    clean_loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_ALTITUDE_VALID | OHOS_LOC_H_ACC_VALID;
    clean_loc.latitude = 39.908823; clean_loc.longitude = 116.397470;
    clean_loc.altitude = 48.0; clean_loc.horizontal_accuracy = 3.0f;
    clean_loc.time_for_fix = now_utc;
    bridge_maybe_persist_last_fix(&ps, 0, &clean_loc, 12u, now_utc, 10000ULL);
    TCHECK(ps.has_saved == 1 && fabsf(ps.last_acc_m - 3.0f) < 0.1f, "UT3 clean 3m fix persisted");

    DijunGnssWireLocation bad_loc = clean_loc;
    bad_loc.latitude = 39.910000; bad_loc.horizontal_accuracy = 380.0f;
    bad_loc.time_for_fix = now_utc + 65000LL;
    bridge_maybe_persist_last_fix(&ps, 0, &bad_loc, 3u, now_utc + 65000LL, 75000ULL);
    bridge_maybe_persist_last_fix(&ps, 0, &bad_loc, 4u, now_utc + 65000LL, 75000ULL);
    DijunGnssLastFixRec loaded;
    TCHECK(bridge_last_fix_load_verified(lf_p, now_utc + 70000LL, &loaded) == 0 &&
               fabsf(loaded.accuracy_m - 3.0f) < 0.1f && loaded.sv_used == 12u,
           "UT3 last_fix strictly preserves clean 3m fix against 3-SV/380m overwrite");
    unsetenv("DIJUN_GNSS_LAST_FIX_PATH");

    /* 7. bridge_sanitize_agps_loc_acc gates */
    float a = 0.0f;
    TCHECK(bridge_sanitize_agps_loc_acc(15.0f, 0, 0ULL, &a) == 0 && a == 120.0f, "UT3 NLP 15m -> 120m");
    TCHECK(bridge_sanitize_agps_loc_acc(100.0f, 0, 0ULL, &a) == 0 && a == 250.0f, "UT3 NLP 100m -> 250m");
    TCHECK(bridge_sanitize_agps_loc_acc(1500.0f, 0, 0ULL, &a) < 0, "UT3 NLP 1500m rejected");
    TCHECK(bridge_sanitize_agps_loc_acc(0.0f, 2, 0ULL, &a) == 0 && a == 150.0f, "UT3 FW 0m -> 150m");
    TCHECK(bridge_sanitize_agps_loc_acc(50000.0f, 2, 0ULL, &a) < 0, "UT3 FW 50000m rejected");
    TCHECK(bridge_sanitize_agps_loc_acc(5.0f, 1, 60000ULL, &a) == 0 && a == 185.0f, "UT3 last_fix 60s -> 185m");
}

/* ==================== UT-4: Open-Sky QZSS, L5, QNH & Start Order E2E ==================== */
static void test_ut4_open_sky_and_e2e_order(const char *td, const char *bridge_bin, const char *agps_xml) {
    /* 1. Verify agps_profiles_conf2.xml keeps B1C & QZSS disabled (R6 T800 mnld baseline) */
    char *xml = read_all_file(agps_xml);
    TCHECK(xml != NULL &&
               strstr(xml, "a_qzss_enable = \"false\"") != NULL &&
               strstr(xml, "a_b1c_enable = \"false\"") != NULL &&
               strstr(xml, "a_qzss_enable = \"true\"") == NULL &&
               strstr(xml, "a_b1c_enable = \"true\"") == NULL,
           "UT4 agps_profiles_conf2.xml keeps a_qzss_enable & a_b1c_enable false");
    free(xml);

    /* 2. Open-sky 16 SVs incl QZSS L1+L5 + avg_cn0=41 + hdop=0.7 -> [1.5, 3.0]m */
    NmeaState st;
    memset(&st, 0, sizeof(st));
    char line[256];
    make_nmea("GPGSV,1,1,04,01,60,100,41,02,55,150,41,03,50,200,41,04,65,250,41,1", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GPGSV,1,1,04,01,60,100,41,02,55,150,41,03,50,200,41,04,65,250,41,7", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GBGSV,1,1,04,19,70,210,41,20,62,240,41,21,58,270,41,22,64,300,41,1", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GQGSV,1,1,02,193,72,180,41,194,68,175,41,1", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GQGSV,1,1,02,193,72,180,41,194,68,175,41,7", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    make_nmea("GNGGA,060010.00,3954.2520,N,11624.4440,E,1,16,0.7,48.0,M,0.0,M,,", line, sizeof(line));
    parse_nmea_line_ex(&st, line, -1, -1, 1, 0);
    TCHECK(st.sv_tracked_cnt == 16u, "UT4 sv_tracked_cnt == 16");
    TCHECK(st.l5_tracked_cnt == 6u, "UT4 l5_tracked_cnt == 6 (GPS L5 + QZSS L5)");
    TCHECK(st.loc.horizontal_accuracy >= 1.5f && st.loc.horizontal_accuracy <= 3.0f,
           "UT4 open-sky hAcc in [1.5, 3.0]m");
    int found_qzss = 0;
    for (uint32_t i = 0u; i < st.sv_count; ++i) {
        if (st.svs[i].constellation_type == OHOS_GNSS_CONSTELLATION_QZSS &&
            fabsf(st.svs[i].carrier_frequency - DIJUN_GNSS_FREQ_GPS_L5_HZ) < 1.0f) {
            found_qzss = 1;
        }
    }
    TCHECK(found_qzss == 1, "UT4 $GQGSV mapped to OHOS_GNSS_CONSTELLATION_QZSS L5");

    /* 3. E2E Bridge: CMD_START strictly BEFORE CMD_INJECT_LOCATION & gated on agps_ready_cnt > 0
     *    + QNH baro + 0m/650m filter */
    char dir[192], sc_sock[240], b_sock[240], st_p[240], log_p[240], lf_p[240];
    char baro_p[240], qnh_p[240], cfg_p[240], net_p[240], ready_p[240];
    snprintf(dir, sizeof(dir), "%s/ut4_e2e", td);
    (void)mkdir(dir, 0700);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(b_sock, sizeof(b_sock), "%s/br.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/last_fix.bin", dir);
    snprintf(baro_p, sizeof(baro_p), "%s/baro.txt", dir);
    snprintf(qnh_p, sizeof(qnh_p), "%s/qnh.json", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready.txt", dir);

    struct timespec mts, rts;
    clock_gettime(CLOCK_MONOTONIC, &mts);
    clock_gettime(CLOCK_REALTIME, &rts);
    /* True MSL = ~42m when QNH = 1000 hPa & measured pressure = 995 hPa (ISA 1013.25 gives ~153m!) */
    char btxt[128], qtxt[256];
    snprintf(btxt, sizeof(btxt), "995.00,153.2,%lld\n", (long long)mts.tv_sec);
    snprintf(qtxt, sizeof(qtxt),
             "{\"qnh_hpa\":1000.0,\"ref_msl_m\":42.0,\"ref_hpa\":995.0,"
             "\"utc_s\":%lld,\"v_acc_m\":5.0,\"sv_used\":10,\"samples\":5}\n",
             (long long)rts.tv_sec);
    write_file_mode(baro_p, 0644, btxt);
    write_file_mode(qnh_p, 0600, qtxt);
    write_file_mode(net_p, 0644, "1\n");
    write_file_mode(ready_p, 0644, "ready=1\n");
    write_file_mode(cfg_p, 0600,
                    "{\"enabled\":true,\"offline_privacy_mode\":false,\"qepo_enabled\":false,"
                    "\"inject_agps_ref_loc\":true,\"nlp_emit_hw_location\":false,"
                    "\"allow_container_assist\":false}\n");

    /* Seed valid last_fix.bin (30s old, 4m acc) -> must NOT inject before CMD_START or agps_ready */
    DijunGnssLastFixRec seed;
    memset(&seed, 0, sizeof(seed));
    seed.flags = DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT;
    seed.utc_ms = (int64_t)rts.tv_sec * 1000LL - 30000LL;
    seed.latitude = 39.908823; seed.longitude = 116.397470;
    seed.altitude_m = 45.0; seed.accuracy_m = 4.0f; seed.sv_used = 12u;
    TCHECK(bridge_last_fix_save_atomic(lf_p, &seed) == 0, "UT4 seed last_fix.bin");

    TestAgnssPty apty;
    TCHECK(test_agnss_pty_open(&apty) == 0, "UT4 open mock AGNSS PTY");

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "UT4 sc_lfd");
    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_BARO_ALT_PATH", baro_p, 1);
        setenv("DIJUN_BARO_QNH_PATH", qnh_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_w4_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "UT4 bridge E2E connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "UT4 send CMD_START");
        int inj_seq = -1, start_seq = -1, seq = 0, premature_inj = 0;
        float inj_acc = 0.0f;
        DijunGnssFrameHdr hdr;
        uint8_t buf[2048];
        uint64_t end = monotonic_ms() + 500ULL;
        while (monotonic_ms() < end) {
            if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 100) != 1) continue;
            seq++;
            if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) {
                premature_inj++;
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_START && start_seq < 0) {
                start_seq = seq;
            }
        }
        TCHECK(start_seq > 0 && premature_inj == 0,
               "UT4 agps_ready_cnt==0: CMD_START sent and ZERO premature INJECT_LOCATION");
        TCHECK(test_agnss_send_agps_ready(&apty) == 0, "UT4 send AGPS_READY over mock PTY");

        end = monotonic_ms() + 1500ULL;
        while (monotonic_ms() < end && inj_seq < 0) {
            if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 200) != 1) continue;
            seq++;
            if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION && hdr.payload_len >= sizeof(DijunGnssWireAgpsLoc)) {
                DijunGnssWireAgpsLoc il;
                memcpy(&il, buf, sizeof(il));
                inj_seq = seq;
                inj_acc = il.accuracy_m;
            }
        }
        TCHECK(start_seq > 0 && inj_seq > start_seq,
               "UT4 CMD_INJECT_LOCATION sent STRICTLY AFTER CMD_START and agps_ready");
        TCHECK(inj_acc >= 100.0f && inj_acc <= 1000.0f,
               "UT4 injected last_fix accuracy clamped in [100,1000]m");

        /* Provide realistic outdoor SV_STATUS (8 used SVs, CN0 38..45) + GGA (HDOP=4.0, empty alt)
         * so bridge has fresh outdoor CN0 and honest HDOP-derived hAcc (~14m in [10,40]m) for 0m backfill
         * while leaving altitude unset for QNH barometric enrichment. Drain these setup frames first. */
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
            TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, sizeof(svpkt)) == 0,
                   "UT4 send outdoor SV_STATUS");
            const char *gga_body = "GNGGA,120000.00,3954.5294,N,11623.8482,E,1,08,4.0,,M,,M,,";
            uint8_t csum = 0u;
            for (const char *p = gga_body; *p; ++p) csum ^= (uint8_t)*p;
            char gga[160];
            int gn = snprintf(gga, sizeof(gga), "$%s*%02X", gga_body, (unsigned)csum);
            uint8_t npkt[sizeof(DijunGnssWireNmeaHdr) + 160u];
            DijunGnssWireNmeaHdr nh = { .timestamp_ms = 0LL, .length = (uint32_t)gn, .reserved = 0u };
            memcpy(npkt, &nh, sizeof(nh));
            memcpy(npkt + sizeof(nh), gga, (size_t)gn);
            TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_NMEA, npkt, (uint32_t)(sizeof(nh) + (size_t)gn)) == 0,
                   "UT4 send outdoor GGA (HDOP=4.0, no alt)");
            uint64_t drain_end = monotonic_ms() + 200ULL;
            while (monotonic_ms() < drain_end) {
                if (recv_wire(cfd, &hdr, buf, sizeof(buf), 50) != 1) break;
            }
        }

        /* Inject multipath 650m outlier (must drop) and 0m fix without altitude (backfilled + QNH!) */
        DijunGnssWireLocation outlier;
        memset(&outlier, 0, sizeof(outlier));
        outlier.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
        outlier.latitude = 39.908823; outlier.longitude = 116.397470; outlier.horizontal_accuracy = 650.0f;
        TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_LOCATION, &outlier, sizeof(outlier)) == 0, "UT4 send 650m outlier");

        DijunGnssWireLocation no_acc_alt;
        memset(&no_acc_alt, 0, sizeof(no_acc_alt));
        no_acc_alt.field_flags = OHOS_LOC_LAT_LON_VALID;
        no_acc_alt.latitude = 39.908823; no_acc_alt.longitude = 116.397470; no_acc_alt.horizontal_accuracy = 0.0f;
        TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_LOCATION, &no_acc_alt, sizeof(no_acc_alt)) == 0, "UT4 send 0m no-alt fix");

        int got_locs = 0, got_nmea = 0;
        DijunGnssWireLocation rx_loc;
        memset(&rx_loc, 0, sizeof(rx_loc));
        end = monotonic_ms() + 1000ULL;
        while (monotonic_ms() < end && got_locs == 0) {
            if (recv_wire(cfd, &hdr, buf, sizeof(buf), 300) != 1) break;
            if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(rx_loc)) {
                memcpy(&rx_loc, buf, sizeof(rx_loc));
                got_locs++;
            } else if (hdr.msg_type == DIJUN_GNSS_EVT_NMEA) {
                got_nmea++;
            }
        }
        TCHECK(got_locs == 1, "UT4 650m outlier dropped, single sanitized fix delivered");
        TCHECK(got_nmea == 0, "UT4 zero synthetic $GNGGA/$GNRMC NMEA emitted");
        TCHECK(rx_loc.horizontal_accuracy >= 10.0f, "UT4 0m hAcc backfilled honestly (never 0m)");
        double true_msl = dijun_baro_pressure_to_alt_m(995.0, 1000.0);
        TCHECK((rx_loc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0U &&
                   fabs(rx_loc.altitude - true_msl) < 8.0,
               "UT4 QNH baro altitude accurate within <8m (not ~150m ISA error)");

        /* Confirm status mirror exposes sv_tracked_cnt & l5_tracked_cnt */
        usleep(100000);
        char *st_txt = read_all_file(st_p);
        TCHECK(st_txt != NULL &&
                   strstr(st_txt, "sv_tracked_cnt=") != NULL &&
                   strstr(st_txt, "l5_tracked_cnt=") != NULL,
               "UT4 status mirror exposes sv_tracked_cnt & l5_tracked_cnt");
        free(st_txt);
    }
    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int rc = 0;
    (void)waitpid(pid, &rc, 0);
    test_agnss_pty_close(&apty);
}

/* ==================== b000045-r2 P0-3: Cold-Start & Reconnect AGPS Order Regression ==================== */
static void test_b45_r2_cold_and_reconnect_agps_order(const char *td, const char *bridge_bin) {
    char dir[192], sc_sock[240], b_sock[240], st_p[240], log_p[240], lf_p[240];
    char cfg_p[240], net_p[240], ready_p[240];
    snprintf(dir, sizeof(dir), "%s/b45r2_ord", td);
    (void)mkdir(dir, 0700);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(b_sock, sizeof(b_sock), "%s/br.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(lf_p, sizeof(lf_p), "%s/last_fix.bin", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready.txt", dir);

    struct timespec rts;
    clock_gettime(CLOCK_REALTIME, &rts);
    write_file_mode(net_p, 0644, "1\n");
    write_file_mode(ready_p, 0644, "ready=1\n");
    write_file_mode(cfg_p, 0600,
                    "{\"enabled\":true,\"offline_privacy_mode\":false,\"qepo_enabled\":false,"
                    "\"inject_agps_ref_loc\":true,\"nlp_emit_hw_location\":false,"
                    "\"allow_container_assist\":false}\n");

    DijunGnssLastFixRec seed;
    memset(&seed, 0, sizeof(seed));
    seed.flags = DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT;
    seed.utc_ms = (int64_t)rts.tv_sec * 1000LL - 20000LL;
    seed.latitude = 39.908823; seed.longitude = 116.397470;
    seed.altitude_m = 45.0; seed.accuracy_m = 4.0f; seed.sv_used = 12u;
    TCHECK(bridge_last_fix_save_atomic(lf_p, &seed) == 0, "B45R2 seed last_fix.bin");

    TestAgnssPty apty;
    TCHECK(test_agnss_pty_open(&apty) == 0, "B45R2 open mock AGNSS PTY");
    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "B45R2 sc_lfd");

    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_LAST_FIX_PATH", lf_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b45r2_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "B45R2 connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        DijunGnssFrameHdr hdr;
        uint8_t buf[2048];

        /* 1. Cold start with agps_ready_cnt == 0: CMD_START sent, ZERO INJECT_LOCATION */
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "B45R2 send cold CMD_START");
        int cold_start_seq = -1, cold_inj_cnt = 0, seq = 0;
        uint64_t end = monotonic_ms() + 500ULL;
        while (monotonic_ms() < end) {
            if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 100) != 1) continue;
            seq++;
            if (hdr.msg_type == DIJUN_GNSS_CMD_START && cold_start_seq < 0) cold_start_seq = seq;
            if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) cold_inj_cnt++;
        }
        TCHECK(cold_start_seq > 0 && cold_inj_cnt == 0,
               "B45R2 cold start agps_ready_cnt==0: ZERO premature INJECT_LOCATION");

        /* 2. Reconnect replay with agps_ready_cnt == 0: drop sc_cfd, verify ZERO INJECT_LOCATION */
        close(sc_cfd);
        sc_cfd = accept_retry(sc_lfd, 120);
        TCHECK(sc_cfd >= 0, "B45R2 sidecar reconnected (agps_ready==0)");
        if (sc_cfd >= 0) {
            int rec0_start_seq = -1, rec0_inj_cnt = 0;
            seq = 0;
            end = monotonic_ms() + 500ULL;
            while (monotonic_ms() < end) {
                if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 100) != 1) continue;
                seq++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_START && rec0_start_seq < 0) rec0_start_seq = seq;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) rec0_inj_cnt++;
            }
            TCHECK(rec0_start_seq > 0 && rec0_inj_cnt == 0,
                   "B45R2 reconnect replay agps_ready_cnt==0: CMD_START replayed, ZERO premature INJECT_LOCATION");

            /* 3. Verify deferred log & agps_ready_cnt==0 status */
            char *lg = read_all_file(log_p);
            char *st_txt = read_all_file(st_p);
            TCHECK(lg != NULL && strstr(lg, "agps-ref-deferred") != NULL,
                   "B45R2 logged agps-ref-deferred while agps_ready_cnt==0");
            TCHECK(st_txt != NULL && strstr(st_txt, "agps_ready_cnt=0") != NULL &&
                       strstr(st_txt, "agps_ref_injected=0") != NULL,
                   "B45R2 status shows agps_ready_cnt=0 agps_ref_injected=0");
            free(lg);
            free(st_txt);

            /* 4. Now signal AGPS_READY over mock PTY -> deferred injection arrives after CMD_START */
            TCHECK(test_agnss_send_agps_ready(&apty) == 0, "B45R2 send AGPS_READY");
            int deferred_inj = 0;
            end = monotonic_ms() + 1200ULL;
            while (monotonic_ms() < end && !deferred_inj) {
                if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 200) != 1) continue;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) deferred_inj++;
            }
            TCHECK(deferred_inj == 1, "B45R2 deferred INJECT_LOCATION fires after AGPS_READY");

            /* 5. Cold start Session 2 with agps_ready_cnt >= 1: CMD_START strictly before INJECT_LOCATION */
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "B45R2 send CMD_STOP");
            usleep(100000);
            while (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 50) == 1) {}
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "B45R2 send cold CMD_START #2");
            int c2_start = -1, c2_inj = -1;
            seq = 0;
            end = monotonic_ms() + 1200ULL;
            while (monotonic_ms() < end && c2_inj < 0) {
                if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 200) != 1) continue;
                seq++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_START && c2_start < 0) c2_start = seq;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION && c2_inj < 0) c2_inj = seq;
            }
            TCHECK(c2_start > 0 && c2_inj > c2_start,
                   "B45R2 cold start #2 (agps_ready>=1): CMD_START strictly BEFORE INJECT_LOCATION");

            /* 6. Reconnect replay with agps_ready_cnt >= 1 and fresh session_agps_ref_injected==0:
             *    CMD_STOP -> remove seed -> CMD_START (still 0 injected) -> restore seed -> drop sc_cfd! */
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "B45R2 send CMD_STOP #2");
            usleep(100000);
            (void)unlink(lf_p);
            while (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 50) == 1) {}
            TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "B45R2 send CMD_START #3 (no last_fix)");
            int c3_start = -1, c3_inj = 0;
            end = monotonic_ms() + 300ULL;
            while (monotonic_ms() < end) {
                if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 100) != 1) continue;
                if (hdr.msg_type == DIJUN_GNSS_CMD_START && c3_start < 0) c3_start = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) c3_inj++;
            }
            TCHECK(c3_start == 1 && c3_inj == 0, "B45R2 CMD_START #3 has session_agps_ref_injected==0");
            TCHECK(bridge_last_fix_save_atomic(lf_p, &seed) == 0, "B45R2 restore last_fix.bin before reconnect");
            close(sc_cfd);
            sc_cfd = accept_retry(sc_lfd, 120);
            TCHECK(sc_cfd >= 0, "B45R2 sidecar reconnected (agps_ready>=1)");
            if (sc_cfd >= 0) {
                int r2_start = -1, r2_inj = -1;
                seq = 0;
                end = monotonic_ms() + 1200ULL;
                while (monotonic_ms() < end && r2_inj < 0) {
                    if (recv_wire(sc_cfd, &hdr, buf, sizeof(buf), 200) != 1) continue;
                    seq++;
                    if (hdr.msg_type == DIJUN_GNSS_CMD_START && r2_start < 0) r2_start = seq;
                    if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION && r2_inj < 0) r2_inj = seq;
                }
                TCHECK(r2_start > 0 && r2_inj > r2_start,
                       "B45R2 reconnect replay (agps_ready>=1): CMD_START strictly BEFORE INJECT_LOCATION");
            }
        }
    }

    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int rc = 0;
    (void)waitpid(pid, &rc, 0);
    test_agnss_pty_close(&apty);
}

/* ==================== R2 P1-1: Deep-Indoor Silent 5s HW-Lock Release ==================== */
static void test_r2_p1_1_deep_indoor_unlock_without_loc(const char *td, const char *bridge_bin) {
    char dir[192], sc_sock[240], b_sock[240], st_p[240], log_p[240], cfg_p[240], net_p[240];
    snprintf(dir, sizeof(dir), "%s/r2_p11", td);
    (void)mkdir(dir, 0700);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(b_sock, sizeof(b_sock), "%s/br.sock", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.txt", dir);
    write_file_mode(net_p, 0644, "0\n");
    write_file_mode(cfg_p, 0600,
                    "{\"enabled\":false,\"offline_privacy_mode\":true,\"qepo_enabled\":false,"
                    "\"inject_agps_ref_loc\":false,\"nlp_emit_hw_location\":false,"
                    "\"allow_container_assist\":false}\n");

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "R2 P1-1 sc_lfd");
    pid_t pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_w4_p11_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "R2 P1-1 bridge connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "R2 P1-1 send CMD_START");
        usleep(100000);

        /* Step 1: 8 used SVs + valid EVT_LOCATION -> locks handoff_state=hw_locked_sv4 */
        uint8_t sv8[sizeof(DijunGnssWireSvHdr) + 8u * sizeof(DijunGnssWireSvItem)];
        memset(sv8, 0, sizeof(sv8));
        DijunGnssWireSvHdr h8 = { .count = 8u, .reserved = 0u };
        memcpy(sv8, &h8, sizeof(h8));
        for (uint32_t i = 0u; i < 8u; ++i) {
            DijunGnssWireSvItem it;
            memset(&it, 0, sizeof(it));
            it.satellite_id = (int16_t)(i + 1u);
            it.constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
            it.cn0 = 38.0f;
            it.elevation = 50.0f;
            it.azimuth = (float)(i * 40u);
            it.additional_info = OHOS_SV_INFO_USED_IN_FIX;
            memcpy(sv8 + sizeof(h8) + i * sizeof(it), &it, sizeof(it));
        }
        TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_SV_STATUS, sv8, sizeof(sv8)) == 0,
               "R2 P1-1 send 8 used SVs");
        DijunGnssWireLocation loc;
        memset(&loc, 0, sizeof(loc));
        loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
        loc.latitude = 39.908823;
        loc.longitude = 116.397470;
        loc.horizontal_accuracy = 5.0f;
        TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc)) == 0,
               "R2 P1-1 send initial fix to lock hw_locked_sv4");

        int locked = 0;
        for (int ms = 0; ms < 1500; ms += 50) {
            char *st = read_all_file(st_p);
            if (st && strstr(st, "handoff_state=hw_locked_sv4") != NULL) { locked = 1; free(st); break; }
            free(st);
            usleep(50000);
        }
        TCHECK(locked == 1, "R2 P1-1 entered hw_locked_sv4");

        /* Step 2: send a single EVT_SV_STATUS(count=0) and STOP sending EVT_LOCATION or any frame! */
        DijunGnssWireSvHdr h0 = { .count = 0u, .reserved = 0u };
        TCHECK(send_frame(sc_cfd, DIJUN_GNSS_EVT_SV_STATUS, &h0, sizeof(h0)) == 0,
               "R2 P1-1 send SV_STATUS count=0 then go completely silent");

        usleep(1500000);
        char *st_mid = read_all_file(st_p);
        TCHECK(st_mid != NULL && strstr(st_mid, "handoff_state=hw_locked_sv4") != NULL,
               "R2 P1-1 still locked at 1.5s (<5s hysteresis)");
        free(st_mid);

        /* Step 3: bridge must self-wake at 5s deadline via poll_timeout_ms and unlock! */
        int unlocked = 0;
        for (int ms = 0; ms < 5500; ms += 100) {
            char *st = read_all_file(st_p);
            if (st && strstr(st, "handoff_state=hw_tracking_low_sv") != NULL) {
                unlocked = 1;
                free(st);
                break;
            }
            free(st);
            usleep(100000);
        }
        TCHECK(unlocked == 1, "R2 P1-1 released hw_locked_sv4 after 5s with zero EVT_LOCATION");
        char *lg = read_all_file(log_p);
        TCHECK(lg != NULL && strstr(lg, "hw-handoff-unlock via=periodic_tick") != NULL,
               "R2 P1-1 unlocked via periodic_tick wake deadline");
        free(lg);
    }

    if (cfd >= 0) close(cfd);
    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    (void)kill(pid, SIGTERM);
    int rc = 0;
    (void)waitpid(pid, &rc, 0);
}

/* ==================== b000046-r4 P1: Atomic wifi_scan.txt Mirror ==================== */
static void test_r4_wifi_scan_atomic_mirror(const char *tmp_dir) {
    char d[256];
    snprintf(d, sizeof(d), "%s/r4_wscan_%d", tmp_dir, (int)getpid());
    (void)mkdir(d, 0700);
    char wpath[320], real_tgt[320], sym_dir[320], sym_path[320];
    snprintf(wpath, sizeof(wpath), "%s/wifi_scan.txt", d);
    snprintf(real_tgt, sizeof(real_tgt), "%s/real_target.txt", d);
    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_dir", d);
    snprintf(sym_path, sizeof(sym_path), "%s/wifi_scan.txt", sym_dir);

    /* Build 22 inputs: valid APs, lowercase/hyphen dup with stronger RSSI, zero/bcast, bad RSSI/freq */
    DijunNlpWifiAp in[22];
    memset(in, 0, sizeof(in));
    int idx = 0;
    for (int i = 0; i < 18; ++i) {
        snprintf(in[idx].bssid, sizeof(in[idx].bssid), "00:00:5e:00:53:%02x", (unsigned)i);
        in[idx].rssi_dbm = -90 + i; /* strongest = -73 at i=17, weakest = -90 at i=0 */
        in[idx].freq_mhz = (i % 2 == 0) ? 5180 : 2412;
        idx++;
    }
    /* Duplicate of i=0 with hyphenated uppercase and stronger RSSI (-41) + invalid freq clamped to 0 */
    snprintf(in[idx].bssid, sizeof(in[idx].bssid), "00-00-5E-00-53-00");
    in[idx].rssi_dbm = -41;
    in[idx].freq_mhz = 9999;
    idx++;
    /* Zero MAC (rejected) */
    snprintf(in[idx].bssid, sizeof(in[idx].bssid), "00:00:00:00:00:00");
    in[idx].rssi_dbm = -30;
    in[idx].freq_mhz = 5180;
    idx++;
    /* Broadcast MAC (rejected) */
    snprintf(in[idx].bssid, sizeof(in[idx].bssid), "FF:FF:FF:FF:FF:FF");
    in[idx].rssi_dbm = -30;
    in[idx].freq_mhz = 5180;
    idx++;
    /* Out-of-range RSSI (rejected) */
    snprintf(in[idx].bssid, sizeof(in[idx].bssid), "00:00:5E:00:53:FE");
    in[idx].rssi_dbm = -120;
    in[idx].freq_mhz = 5180;
    idx++;

    int64_t now_ms = 1798342800000LL;
    mode_t old_um = umask(0022);
    /* ttl_s=999 must be clamped to <=60s */
    int rc = dijun_gnss_write_wifi_scan_atomic(wpath, in, (uint32_t)idx, now_ms, 999u);
    umask(old_um);
    TCHECK(rc == 0, "R4 wifi_scan atomic write succeeded");

    struct stat st;
    TCHECK(lstat(wpath, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0640,
           "R4 wifi_scan file is regular mode 0640");

    /* Verify zero leftover tmp files */
    int tmp_left = 0;
    DIR *dp = opendir(d);
    TCHECK(dp != NULL, "R4 opendir check");
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strstr(de->d_name, ".tmp.") != NULL) tmp_left++;
        }
        closedir(dp);
    }
    TCHECK(tmp_left == 0, "R4 zero leftover temp files after atomic rename");

    char *raw = read_all_file(wpath);
    TCHECK(raw != NULL && strstr(raw, "ttl_s=60 count=16\n") != NULL,
           "R4 header clamps ttl_s=60 and caps count=16");
    if (raw) {
        dijun_loc_ap_t parsed[DIJUN_LOC_MAX_APS];
        uint32_t pn = dijun_loc_parse_wifi_scan_fresh(raw, strlen(raw), now_ms + 5000LL,
                                                      DIJUN_LOC_WIFI_SCAN_MAX_AGE_MS,
                                                      parsed, 0U, DIJUN_LOC_MAX_APS);
        TCHECK(pn == 16U, "R4 round-trip fresh parse returns exactly 16 APs");
        TCHECK(pn > 0U && strcmp(parsed[0].bssid, "00:00:5E:00:53:00") == 0 &&
               parsed[0].rssi_dbm == -41 && parsed[0].freq_mhz == 5180,
               "R4 dedup kept strongest RSSI (-41) and valid freq (5180) first");
        /* Reject stale >60s */
        uint32_t ps = dijun_loc_parse_wifi_scan_fresh(raw, strlen(raw), now_ms + 61000LL,
                                                      DIJUN_LOC_WIFI_SCAN_MAX_AGE_MS,
                                                      parsed, 0U, DIJUN_LOC_MAX_APS);
        TCHECK(ps == 0U, "R4 round-trip rejects snapshot aged >60s");
        /* Verify zero/broadcast/bad RSSI excluded */
        TCHECK(strstr(raw, "00:00:00:00:00:00") == NULL &&
               strstr(raw, "FF:FF:FF:FF:FF:FF") == NULL &&
               strstr(raw, "00:00:5E:00:53:FE") == NULL,
               "R4 invalid BSSIDs/RSSI excluded");
        free(raw);
    }

    /* Symlink target rejected with -ELOOP and target contents untouched */
    write_file_mode(real_tgt, 0640, "KEEP_SENTINEL\n");
    (void)unlink(wpath);
    TCHECK(symlink(real_tgt, wpath) == 0, "R4 create target symlink");
    TCHECK(dijun_gnss_write_wifi_scan_atomic(wpath, in, 2u, now_ms, 60u) == -ELOOP,
           "R4 target symlink rejected (-ELOOP)");
    char *sent = read_all_file(real_tgt);
    TCHECK(sent != NULL && strcmp(sent, "KEEP_SENTINEL\n") == 0,
           "R4 symlink target untouched");
    free(sent);
    (void)unlink(wpath);

    /* Symlink parent dir rejected with -ELOOP */
    char real_sub[320];
    snprintf(real_sub, sizeof(real_sub), "%s/real_sub", d);
    (void)mkdir(real_sub, 0700);
    TCHECK(symlink(real_sub, sym_dir) == 0, "R4 create dir symlink");
    TCHECK(dijun_gnss_write_wifi_scan_atomic(sym_path, in, 2u, now_ms, 60u) == -ELOOP,
           "R4 parent dir symlink rejected (-ELOOP)");
    (void)unlink(sym_dir);

    /* Directory target rejected with -EISDIR */
    TCHECK(dijun_gnss_write_wifi_scan_atomic(real_sub, in, 2u, now_ms, 60u) == -EISDIR,
           "R4 directory target rejected (-EISDIR)");

    /* Active scan mirror callback wiring + privacy/uid/rc guards */
    DijunNlpResolver nlp;
    memset(&nlp, 0, sizeof(nlp));
    dijun_nlp_set_active_scan_mirror(&nlp, bridge_on_active_scan_mirror, NULL);
    TCHECK(nlp.active_scan_mirror_fn == bridge_on_active_scan_mirror,
           "R4 mirror callback registered on DijunNlpResolver");
    bridge_on_active_scan_mirror(wpath, in, 2u, 1, now_ms, NULL);
    TCHECK(access(wpath, F_OK) != 0, "R4 callback skips when act_rc > 0 or non-root");
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <tmp_dir> <host_bridge_bin> <agps_profiles_conf2_xml>\n", argv[0]);
        return 2;
    }
    int fd0 = count_open_fds();
    test_ut3_unit_precision_and_last_fix(argv[1]);
    test_ut4_open_sky_and_e2e_order(argv[1], argv[2], argv[3]);
    test_b45_r2_cold_and_reconnect_agps_order(argv[1], argv[2]);
    test_r2_p1_1_deep_indoor_unlock_without_loc(argv[1], argv[2]);
    test_r4_wifi_scan_atomic_mirror(argv[1]);
    int fd1 = count_open_fds();
    TCHECK(fd0 >= 0 && fd1 == fd0, "W4 GNSS global fd_delta == 0");
    printf("test_w4_gnss_precision_and_arb: pass=%d fail=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail));
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
