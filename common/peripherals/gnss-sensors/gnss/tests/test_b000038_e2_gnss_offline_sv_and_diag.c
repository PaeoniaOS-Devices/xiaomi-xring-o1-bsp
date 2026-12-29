/* SPDX-License-Identifier: Apache-2.0
 * test_b000038_e2_gnss_offline_sv_and_diag.c
 *
 * Regression test suite for b000038 Track E2 (P0-4 offline GNSS indoor 0-SV root-cause fixes):
 *   U1. Offline INJECT_TIME(105) uncertainty_ms == 10000 ms (vs 500 ms online) across both
 *       dijun_gnss_bridge (CMD_START / reconnect) and dijun_gnss_sidecar_runner (301 REQUEST_UTC_TIME).
 *   U2. F5 screen_brightness synced BEFORE CMD_START reaches Sidecar/T800 SAP, plus brightness==0
 *       cross-check against sibling actual_brightness gated by card0-DSI-1/dpms != "Off".
 *   U3. OS4 gps.default.so +5.0 dB-Hz antenna calibration bias on MTK_MNL2HAL_GPS_SV(103) strictly
 *       when c_n0_dbhz > 0.0f (0.0f / negative / NaN / Inf clamped to 0.0f, zero fake signal).
 *   U4. Non-destructive observability in gnss_bridge.status: sv_rx_cnt, sv_peak, cn0_peak,
 *       meas_sv_max, gsv_sv_peak (read-only GSV peek without mutating sv_in_view), last_sess_s,
 *       screen_on, time_unc_ms.
 *   Global fd_delta == 0, zero PII, 3-mode (Normal / ASan+UBSan+LSan / TSan) clean.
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

#define DIJUN_GNSS_BRIDGE_NO_MAIN 1
#include "dijun_gnss_bridge.c"
#include "dijun_mtk_mnl_proto.h"

static _Atomic int g_pass = 0;
static _Atomic int g_fail = 0;

#define TCHECK(cond, msg) do {                                        \
    if (cond) {                                                       \
        atomic_fetch_add(&g_pass, 1);                                 \
    } else {                                                          \
        atomic_fetch_add(&g_fail, 1);                                 \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
    }                                                                 \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void rm_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) { (void)unlink(path); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[512];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) rm_tree(sub);
        else (void)unlink(sub);
    }
    closedir(d);
    (void)rmdir(path);
}

static int write_text_file(const char *path, const char *s, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t wn = write(fd, s, len);
    close(fd);
    return (wn == (ssize_t)len) ? 0 : -1;
}

static ssize_t read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

static void format_nmea_with_cs(const char *body, char *out, size_t cap)
{
    uint8_t x = 0u;
    for (const char *p = body; *p; ++p) x ^= (uint8_t)*p;
    snprintf(out, cap, "$%s*%02X", body, (unsigned)x);
}

static int send_gnss_frame(int fd, uint16_t msg_type, const void *pay, uint32_t plen)
{
    DijunGnssFrameHdr hdr = {
        .magic = DIJUN_GNSS_WIRE_MAGIC,
        .version = DIJUN_GNSS_WIRE_VERSION,
        .msg_type = msg_type,
        .payload_len = plen,
        .reserved = 0u,
    };
    if (send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) return -1;
    if (plen > 0u && pay) {
        if (send(fd, pay, plen, MSG_NOSIGNAL) != (ssize_t)plen) return -1;
    }
    return 0;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    uint64_t end = monotonic_ms() + (uint64_t)timeout_ms;
    while (got < len) {
        uint64_t now = monotonic_ms();
        int rem = (now < end) ? (int)(end - now) : 0;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem);
        if (pr <= 0) return -1;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int recv_gnss_frame(int fd, DijunGnssFrameHdr *hdr, uint8_t *pay, size_t cap, int timeout_ms)
{
    if (recv_exact_to(fd, hdr, sizeof(*hdr), timeout_ms) != 0) return -1;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->payload_len > cap) return -1;
    if (hdr->payload_len > 0u && recv_exact_to(fd, pay, hdr->payload_len, timeout_ms) != 0) return -1;
    return 0;
}

static int connect_unix_retry(const char *path, int tries)
{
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

static int bind_abstract_dgram_test(const char *name)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(name);
    if (nlen == 0u || nlen + 1u >= sizeof(addr.sun_path)) { close(fd); return -1; }
    memcpy(addr.sun_path + 1, name, nlen);
    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_abstract_dgram_test(const char *name, const void *buf, size_t len)
{
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(name);
    if (nlen == 0u || nlen + 1u >= sizeof(addr.sun_path)) { close(fd); return -1; }
    memcpy(addr.sun_path + 1, name, nlen);
    ssize_t sn = sendto(fd, buf, len, 0, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    close(fd);
    return (sn == (ssize_t)len) ? 0 : -1;
}

static int recv_hal2mnl_cmd(int fd, int32_t *out_cmd, uint8_t *buf, size_t cap,
                            size_t *out_len, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, timeout_ms) <= 0) return -1;
    ssize_t n = recv(fd, buf, cap, 0);
    if (n < 8) return -1;
    size_t off = 0u;
    int32_t ver = 0, cmd = 0;
    if (mtk_get_int(buf, (size_t)n, &off, &ver) != 0 ||
        mtk_get_int(buf, (size_t)n, &off, &cmd) != 0) {
        return -1;
    }
    *out_cmd = cmd;
    *out_len = (size_t)n;
    return 0;
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_f64(uint8_t *p, double v)
{
    uint64_t u = 0ULL;
    memcpy(&u, &v, sizeof(u));
    for (size_t i = 0; i < 8u; ++i) p[i] = (uint8_t)((u >> (i * 8u)) & 0xFFu);
}

static void wr_f32(uint8_t *p, float v)
{
    uint32_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    wr_le32(p, u);
}

static void test_t1_unit_cn0_gsv_and_screen_probe(const char *tmp_dir)
{
    /* U3: mtk_calibrate_sv_cn0_dbhz exact OS4 parity & zero-fake-signal guard */
    TCHECK(mtk_calibrate_sv_cn0_dbhz(0.0f) == 0.0f, "U3: 0.0f stays 0.0f (no fake signal)");
    TCHECK(mtk_calibrate_sv_cn0_dbhz(-0.1f) == 0.0f, "U3: negative stays 0.0f");
    TCHECK(mtk_calibrate_sv_cn0_dbhz(-99.0f) == 0.0f, "U3: large negative stays 0.0f");
    TCHECK(mtk_calibrate_sv_cn0_dbhz(NAN) == 0.0f, "U3: NaN sanitized to 0.0f");
    TCHECK(mtk_calibrate_sv_cn0_dbhz(INFINITY) == 0.0f, "U3: +Inf sanitized to 0.0f");
    TCHECK(mtk_calibrate_sv_cn0_dbhz(-INFINITY) == 0.0f, "U3: -Inf sanitized to 0.0f");
    TCHECK(fabsf(mtk_calibrate_sv_cn0_dbhz(25.0f) - 30.0f) < 1e-5f, "U3: 25.0 -> 30.0 (+5.0 dB-Hz)");
    TCHECK(fabsf(mtk_calibrate_sv_cn0_dbhz(12.5f) - 17.5f) < 1e-5f, "U3: 12.5 -> 17.5 (+5.0 dB-Hz)");

    /* U1: bridge_effective_time_unc_ms offline vs online */
    TCHECK(bridge_effective_time_unc_ms(0, 0) == DIJUN_GNSS_OFFLINE_TIME_UNC_MS,
           "U1: net=0 priv=0 -> 10000 ms");
    TCHECK(bridge_effective_time_unc_ms(1, 1) == DIJUN_GNSS_OFFLINE_TIME_UNC_MS,
           "U1: net=1 priv=1 -> 10000 ms");
    TCHECK(bridge_effective_time_unc_ms(0, 1) == DIJUN_GNSS_ONLINE_TIME_UNC_MS,
           "U1: net=1 priv=0 -> 500 ms");

    /* U4: peek_nmea_gsv_sv_in_view read-only parser */
    char nbuf[256];
    uint32_t svs = 999u;
    format_nmea_with_cs("GPGSV,2,1,08,01,45,120,25,02,30,200,28", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) == 0 && svs == 8u, "U4: GPGSV total_svs=8");
    format_nmea_with_cs("GBGSV,3,2,12,05,60,180,31", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) == 0 && svs == 12u, "U4: GBGSV total_svs=12");
    format_nmea_with_cs("GAGSV,1,1,00", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) == 0 && svs == 0u, "U4: GAGSV total_svs=0");
    format_nmea_with_cs("GNGGA,120000.00,3954.25,N,11624.44,E,1,08,0.8,48.5,M,0.0,M,,", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) != 0, "U4: non-GSV GNGGA ignored");
    TCHECK(peek_nmea_gsv_sv_in_view("$GPGSV,2,1,08*00", &svs) != 0, "U4: bad checksum rejected");
    format_nmea_with_cs("GPGSV,1,2,08", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) != 0, "U4: msg_num > total_msgs rejected");
    format_nmea_with_cs("GPGSV,1,1,250", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) != 0, "U4: total_svs > 128 rejected");
    format_nmea_with_cs("GPGSV,1,1,-3", nbuf, sizeof(nbuf));
    TCHECK(peek_nmea_gsv_sv_in_view(nbuf, &svs) != 0, "U4: negative total_svs rejected");

    /* U2: brightness==0 + sibling actual_brightness + dpms guard */
    char pdir[256], bri_p[280], act_p[280], dpms_p[280], sb_p[280], custom_p[280];
    snprintf(pdir, sizeof(pdir), "%s/panel0", tmp_dir);
    mkdir(pdir, 0700);
    snprintf(bri_p, sizeof(bri_p), "%s/brightness", pdir);
    snprintf(act_p, sizeof(act_p), "%s/actual_brightness", pdir);
    snprintf(dpms_p, sizeof(dpms_p), "%s/dpms", tmp_dir);
    snprintf(sb_p, sizeof(sb_p), "%s/screen_brightness", tmp_dir);
    snprintf(custom_p, sizeof(custom_p), "%s/f5_backlight", tmp_dir);

    TCHECK(write_text_file(bri_p, "0\n", 0644) == 0, "U2: seed brightness=0");
    TCHECK(write_text_file(act_p, "94\n", 0644) == 0, "U2: seed actual_brightness=94");
    TCHECK(write_text_file(dpms_p, "On\n", 0644) == 0, "U2: seed dpms=On");
    TCHECK(write_text_file(sb_p, "0\n", 0664) == 0, "U2: seed screen_brightness=0");
    TCHECK(write_text_file(custom_p, "0\n", 0644) == 0, "U2: seed custom f5_backlight=0");

    struct stat st0, st1;
    TCHECK(stat(sb_p, &st0) == 0, "U2: stat initial screen_brightness");

    setenv("DIJUN_GNSS_DRM_DPMS_PATH", dpms_p, 1);
    setenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH", sb_p, 1);
    unsetenv("DIJUN_GNSS_ACTUAL_BRIGHTNESS_PATH");
    atomic_store_explicit(&g_screen_bri_last_state, -1, memory_order_relaxed);
    atomic_store_explicit(&g_screen_last_probed, -1, memory_order_relaxed);

    /* Case A: brightness=0, actual_brightness=94, dpms=On -> screen_on=1 ("255\n") */
    TCHECK(bridge_probe_screen_on(bri_p) == 1, "U2: brightness=0 + actual=94 + dpms=On -> 1");
    bridge_sync_screen_brightness(bri_p);
    char sbuf[32] = {0};
    TCHECK(read_text_file(sb_p, sbuf, sizeof(sbuf)) > 0 && strcmp(sbuf, "255\n") == 0,
           "U2: screen_brightness updated in-place to 255\\n");
    TCHECK(stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino, "U2: screen_brightness inode preserved");
    TCHECK(atomic_load_explicit(&g_screen_last_probed, memory_order_relaxed) == 1, "U2: g_screen_last_probed==1");

    /* Case B: brightness=0, stale actual_brightness=104, dpms=Off -> screen_on=0 ("0\n") */
    TCHECK(write_text_file(act_p, "104\n", 0644) == 0, "U2: stale actual_brightness=104");
    TCHECK(write_text_file(dpms_p, "Off\n", 0644) == 0, "U2: dpms=Off");
    TCHECK(bridge_probe_screen_on(bri_p) == 0, "U2: stale actual=104 blocked by dpms=Off -> 0");
    bridge_sync_screen_brightness(bri_p);
    TCHECK(read_text_file(sb_p, sbuf, sizeof(sbuf)) > 0 && strcmp(sbuf, "0\n") == 0,
           "U2: screen_brightness flipped back to 0\\n on dpms=Off");
    TCHECK(stat(sb_p, &st1) == 0 && st1.st_ino == st0.st_ino, "U2: inode preserved on 0\\n");

    /* Case C: brightness=0, actual=0, dpms=On -> 0 */
    TCHECK(write_text_file(act_p, "0\n", 0644) == 0, "U2: actual_brightness=0");
    TCHECK(write_text_file(dpms_p, "On\n", 0644) == 0, "U2: dpms=On");
    TCHECK(bridge_probe_screen_on(bri_p) == 0, "U2: brightness=0 actual=0 -> 0");

    /* Case D: brightness=120 overrides dpms=Off (no regression) */
    TCHECK(write_text_file(bri_p, "120\n", 0644) == 0, "U2: brightness=120");
    TCHECK(write_text_file(dpms_p, "Off\n", 0644) == 0, "U2: dpms=Off");
    TCHECK(bridge_probe_screen_on(bri_p) == 1, "U2: brightness=120 -> 1");

    /* Case E: legacy non-'brightness' basename override ignores sibling lookup */
    TCHECK(bridge_probe_screen_on(custom_p) == 0, "U2: custom f5_backlight=0 stays 0");

    unsetenv("DIJUN_GNSS_DRM_DPMS_PATH");
    unsetenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH");
}

static void test_t2_e2e_u1_u2_u3_u4(const char *tmp_dir, const char *bridge_bin, const char *runner_bin)
{
    char dir[256], pdir[280], br_sock[280], sc_sock[280], dns_sock[280];
    char net_p[280], priv_p[280], nlp_p[280], st_p[280], log_p[280], data_dir[280];
    char bri_p[300], act_p[300], dpms_p[280], sb_p[280];
    char hal_name[64], mnl_name[64];

    snprintf(dir, sizeof(dir), "%s/e2e", tmp_dir);
    mkdir(dir, 0700);
    snprintf(pdir, sizeof(pdir), "%s/panel0", dir);
    mkdir(pdir, 0700);
    snprintf(data_dir, sizeof(data_dir), "%s/sc_data", dir);
    mkdir(data_dir, 0700);

    snprintf(br_sock, sizeof(br_sock), "%s/br.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(dns_sock, sizeof(dns_sock), "%s/dns.sock", dir);
    snprintf(net_p, sizeof(net_p), "%s/net.state", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(nlp_p, sizeof(nlp_p), "%s/nlp.json", dir);
    snprintf(st_p, sizeof(st_p), "%s/gnss_bridge.status", dir);
    snprintf(log_p, sizeof(log_p), "%s/gnss_bridge.log", dir);
    snprintf(bri_p, sizeof(bri_p), "%s/brightness", pdir);
    snprintf(act_p, sizeof(act_p), "%s/actual_brightness", pdir);
    snprintf(dpms_p, sizeof(dpms_p), "%s/dpms", dir);
    snprintf(sb_p, sizeof(sb_p), "%s/screen_brightness", dir);
    snprintf(hal_name, sizeof(hal_name), "dijun_e2_hal_%d", (int)getpid());
    snprintf(mnl_name, sizeof(mnl_name), "dijun_e2_mnl_%d", (int)getpid());

    /* Start offline, screen initially OFF */
    TCHECK(write_text_file(net_p, "0\n", 0644) == 0, "E2E: init net=0");
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "E2E: init priv=0");
    TCHECK(write_text_file(bri_p, "0\n", 0644) == 0, "E2E: init brightness=0");
    TCHECK(write_text_file(act_p, "0\n", 0644) == 0, "E2E: init actual_brightness=0");
    TCHECK(write_text_file(dpms_p, "Off\n", 0644) == 0, "E2E: init dpms=Off");
    TCHECK(write_text_file(sb_p, "0\n", 0664) == 0, "E2E: init screen_brightness=0");

    char nlp_cfg[512];
    snprintf(nlp_cfg, sizeof(nlp_cfg),
             "{\"enabled\":false,\"offline_privacy_mode\":false,\"qepo_enabled\":false,"
             "\"nlp_emit_hw_location\":false,\"privacy_conf_path\":\"%s\"}\n",
             priv_p);
    TCHECK(write_text_file(nlp_p, nlp_cfg, 0644) == 0, "E2E: write nlp.json");

    int h2m_fd = bind_abstract_dgram_test(hal_name);
    TCHECK(h2m_fd >= 0, "E2E: bind mock hal2mnl");

    pid_t rpid = fork();
    if (rpid == 0) {
        char *argv_r[] = {
            (char *)runner_bin, "--socket", sc_sock, "--data-dir", data_dir,
            "--hal2mnl", hal_name, "--mnl2hal", mnl_name, "--no-spawn", "--allow-self-uid", NULL
        };
        execv(runner_bin, argv_r);
        _exit(127);
    }
    TCHECK(rpid > 0, "E2E: fork sidecar_runner");

    pid_t bpid = fork();
    if (bpid == 0) {
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", data_dir, 1);
        setenv("DIJUN_GNSS_BACKLIGHT_PATH", bri_p, 1);
        setenv("DIJUN_GNSS_DRM_DPMS_PATH", dpms_p, 1);
        setenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH", sb_p, 1);
        setenv("DIJUN_GNSS_NET_RECHECK_MS", "100", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        char *argv_b[] = {
            (char *)bridge_bin, "--socket", br_sock, "--sidecar-sock", sc_sock,
            "--dnsproxyd-sock", dns_sock, "--loc-engine-sock", "none",
            "--nlp-config", nlp_p, "--allow-self-uid", NULL
        };
        execv(bridge_bin, argv_b);
        _exit(127);
    }
    TCHECK(bpid > 0, "E2E: fork gnss_bridge");

    int cfd = connect_unix_retry(br_sock, 80);
    TCHECK(cfd >= 0, "E2E: connect gnss_bridge");

    /* Send ENABLE while screen OFF */
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "E2E: send ENABLE");
    usleep(120000);
    /* Drain initial ENABLE commands on hal2mnl */
    uint8_t dgram[512];
    int32_t dcmd = 0;
    size_t dlen = 0u;
    while (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 80) == 0) {}

    /* Now wake display via actual_brightness=94 + dpms=On WITHOUT touching brightness (stays 0)
     * so inotify on brightness does NOT fire; CMD_START MUST sync screen_brightness BEFORE GPS_START! */
    TCHECK(write_text_file(act_p, "94\n", 0644) == 0, "E2E: set actual_brightness=94");
    TCHECK(write_text_file(dpms_p, "On\n", 0644) == 0, "E2E: set dpms=On");
    char sb_before[32] = {0};
    TCHECK(read_text_file(sb_p, sb_before, sizeof(sb_before)) > 0 && strcmp(sb_before, "0\n") == 0,
           "E2E: screen_brightness still 0\\n right before CMD_START");

    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "E2E: send offline START");

    int got_105_offline_unc = 0;
    int got_102_with_sb255 = 0;
    uint64_t deadline = monotonic_ms() + 1500ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) != 0) {
            if (got_105_offline_unc && got_102_with_sb255) break;
            continue;
        }
        if (dcmd == MTK_HAL2MNL_INJECT_TIME && dlen == 28u) {
            size_t o = 8u;
            int64_t t_ms = 0, tref_ms = 0;
            int32_t unc = 0;
            if (mtk_get_long(dgram, dlen, &o, &t_ms) == 0 &&
                mtk_get_long(dgram, dlen, &o, &tref_ms) == 0 &&
                mtk_get_int(dgram, dlen, &o, &unc) == 0 &&
                unc == DIJUN_GNSS_OFFLINE_TIME_UNC_MS) {
                got_105_offline_unc = 1;
            }
        } else if (dcmd == MTK_HAL2MNL_GPS_START) {
            char sb_now[32] = {0};
            if (read_text_file(sb_p, sb_now, sizeof(sb_now)) > 0 && strcmp(sb_now, "255\n") == 0) {
                got_102_with_sb255 = 1;
            }
        }
        if (got_105_offline_unc && got_102_with_sb255) break;
    }
    TCHECK(got_105_offline_unc == 1, "E2E U1: offline CMD_START injected INJECT_TIME(unc=10000ms)");
    TCHECK(got_102_with_sb255 == 1, "E2E U2: screen_brightness==255\\n BEFORE hal2mnl GPS_START(102)");

    /* U1 Sidecar 301 REQUEST_UTC_TIME while offline -> MUST reply with unc=10000ms */
    uint8_t m2h_req[16];
    size_t roff = 0u;
    mtk_put_int(m2h_req, sizeof(m2h_req), &roff, 1);
    mtk_put_int(m2h_req, sizeof(m2h_req), &roff, MTK_MNL2HAL_REQUEST_UTC_TIME);
    TCHECK(send_abstract_dgram_test(mnl_name, m2h_req, roff) == 0, "E2E U1: inject mnl2hal 301 offline");
    int got_301_offline_unc = 0;
    deadline = monotonic_ms() + 1000ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) == 0 &&
            dcmd == MTK_HAL2MNL_INJECT_TIME && dlen == 28u) {
            size_t o = 8u; int64_t t1 = 0, t2 = 0; int32_t unc = 0;
            if (mtk_get_long(dgram, dlen, &o, &t1) == 0 &&
                mtk_get_long(dgram, dlen, &o, &t2) == 0 &&
                mtk_get_int(dgram, dlen, &o, &unc) == 0 &&
                unc == DIJUN_GNSS_OFFLINE_TIME_UNC_MS) {
                got_301_offline_unc = 1;
                break;
            }
        }
    }
    TCHECK(got_301_offline_unc == 1, "E2E U1: offline mnl2hal 301 replied INJECT_TIME(unc=10000ms)");

    /* Drain any queued frames on client_fd */
    uint8_t *rxpay = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    TCHECK(rxpay != NULL, "E2E: alloc rxpay");
    DijunGnssFrameHdr rhdr;
    while (recv_gnss_frame(cfd, &rhdr, rxpay, DIJUN_GNSS_MAX_PAYLOAD, 40) == 0) {}

    /* U3: Inject MTK_MNL2HAL_GPS_SV(103) with 4 SVs: 25.0f, 0.0f, -4.0f, NAN */
    MtkGnssSvInfoWire svw;
    memset(&svw, 0, sizeof(svw));
    svw.num_svs = 4;
    svw.sv_list[0].svid = 1; svw.sv_list[0].constellation = OHOS_GNSS_CONSTELLATION_GPS;
    svw.sv_list[0].c_n0_dbhz = 25.0f; svw.sv_list[0].elevation = 50.0f; svw.sv_list[0].azimuth = 110.0f;
    svw.sv_list[0].carrier_frequency = DIJUN_GNSS_FREQ_GPS_L1_HZ; svw.sv_list[0].flags = 0x0Du;

    svw.sv_list[1].svid = 2; svw.sv_list[1].constellation = OHOS_GNSS_CONSTELLATION_GPS;
    svw.sv_list[1].c_n0_dbhz = 0.0f; svw.sv_list[1].elevation = 35.0f; svw.sv_list[1].azimuth = 210.0f;

    svw.sv_list[2].svid = 3; svw.sv_list[2].constellation = OHOS_GNSS_CONSTELLATION_BEIDOU;
    svw.sv_list[2].c_n0_dbhz = -4.0f; svw.sv_list[2].elevation = 20.0f; svw.sv_list[2].azimuth = 300.0f;

    svw.sv_list[3].svid = 4; svw.sv_list[3].constellation = OHOS_GNSS_CONSTELLATION_GALILEO;
    svw.sv_list[3].c_n0_dbhz = NAN; svw.sv_list[3].elevation = NAN; svw.sv_list[3].azimuth = INFINITY;

    uint8_t spkt[sizeof(MtkGnssSvInfoWire) + 32];
    size_t soff = 0u;
    mtk_put_int(spkt, sizeof(spkt), &soff, 1);
    mtk_put_int(spkt, sizeof(spkt), &soff, MTK_MNL2HAL_GPS_SV);
    mtk_put_binary(spkt, sizeof(spkt), &soff, &svw, sizeof(svw));
    TCHECK(send_abstract_dgram_test(mnl_name, spkt, soff) == 0, "E2E U3: send mnl2hal SV(4)");

    int got_sv4 = 0;
    deadline = monotonic_ms() + 1000ULL;
    while (monotonic_ms() < deadline) {
        if (recv_gnss_frame(cfd, &rhdr, rxpay, DIJUN_GNSS_MAX_PAYLOAD, 120) == 0 &&
            rhdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS &&
            rhdr.payload_len >= sizeof(DijunGnssWireSvHdr) + 4u * sizeof(DijunGnssWireSvItem)) {
            DijunGnssWireSvHdr sh;
            DijunGnssWireSvItem items[4];
            memcpy(&sh, rxpay, sizeof(sh));
            memcpy(items, rxpay + sizeof(sh), sizeof(items));
            if (sh.count == 4u &&
                fabsf(items[0].cn0 - 30.0f) < 1e-4f &&
                items[1].cn0 == 0.0f &&
                items[2].cn0 == 0.0f &&
                items[3].cn0 == 0.0f &&
                items[3].elevation == 0.0f &&
                items[3].azimuth == 0.0f) {
                got_sv4 = 1;
                break;
            }
        }
    }
    TCHECK(got_sv4 == 1, "E2E U3: SV(103) applied +5.0 dB-Hz (>0 only) and sanitized 0/neg/NaN");

    /* U4: Inject MTK_MNL2HAL_GNSS_MEASUREMENT(108) with measurement_count=3 */
    uint8_t *mpkt = (uint8_t *)calloc(1, sizeof(MnlGnssDataWire) + 32u);
    TCHECK(mpkt != NULL, "E2E U4: alloc mpkt");
    if (mpkt) {
        uint8_t *mwire = (uint8_t *)calloc(1, sizeof(MnlGnssDataWire));
        TCHECK(mwire != NULL, "E2E U4: alloc mwire");
        if (mwire) {
            uint64_t mcnt = 3ULL;
            memcpy(mwire + 0x00, &mcnt, sizeof(mcnt));
            for (int i = 0; i < 3; ++i) {
                uint8_t *mi = mwire + 0x08 + (size_t)i * sizeof(MnlGnssMeasurementWire);
                wr_le32(mi + 0x00, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ);
                wr_le16(mi + 0x04, (uint16_t)(i + 1));
                mi[0x06] = OHOS_GNSS_CONSTELLATION_GPS;
                wr_f64(mi + 0x28, 22.0 + (double)i);
                wr_f32(mi + 0x58, DIJUN_GNSS_FREQ_GPS_L1_HZ);
            }
            size_t moff = 0u;
            mtk_put_int(mpkt, sizeof(MnlGnssDataWire) + 32u, &moff, 1);
            mtk_put_int(mpkt, sizeof(MnlGnssDataWire) + 32u, &moff, MTK_MNL2HAL_GNSS_MEASUREMENT);
            mtk_put_int(mpkt, sizeof(MnlGnssDataWire) + 32u, &moff, (int32_t)sizeof(MnlGnssDataWire));
            memcpy(mpkt + moff, mwire, sizeof(MnlGnssDataWire));
            moff += sizeof(MnlGnssDataWire);
            TCHECK(send_abstract_dgram_test(mnl_name, mpkt, moff) == 0, "E2E U4: send mnl2hal MEAS(3)");
            free(mwire);
        }
        free(mpkt);
    }

    /* U4: Inject Sidecar NMEA $GPGSV,2,1,09,... -> must set gsv_sv_peak=9 WITHOUT emitting dup EVT_SV_STATUS */
    char gsv_line[128];
    format_nmea_with_cs("GPGSV,2,1,09,01,45,120,25", gsv_line, sizeof(gsv_line));
    uint8_t npkt[256];
    size_t noff = 0u;
    mtk_put_int(npkt, sizeof(npkt), &noff, 1);
    mtk_put_int(npkt, sizeof(npkt), &noff, MTK_MNL2HAL_NMEA);
    mtk_put_long(npkt, sizeof(npkt), &noff, realtime_ms());
    mtk_put_string(npkt, sizeof(npkt), &noff, gsv_line);
    mtk_put_int(npkt, sizeof(npkt), &noff, (int32_t)strlen(gsv_line));
    TCHECK(send_abstract_dgram_test(mnl_name, npkt, noff) == 0, "E2E U4: send mnl2hal GPGSV(09)");

    int dup_sv_from_gsv = 0;
    int got_meas_evt = 0;
    int got_nmea_evt = 0;
    deadline = monotonic_ms() + 400ULL;
    while (monotonic_ms() < deadline) {
        if (recv_gnss_frame(cfd, &rhdr, rxpay, DIJUN_GNSS_MAX_PAYLOAD, 80) == 0) {
            if (rhdr.msg_type == DIJUN_GNSS_EVT_MEASUREMENT) got_meas_evt = 1;
            else if (rhdr.msg_type == DIJUN_GNSS_EVT_NMEA) got_nmea_evt = 1;
            else if (rhdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS) dup_sv_from_gsv++;
        }
    }
    TCHECK(got_meas_evt == 1 && got_nmea_evt == 1 && dup_sv_from_gsv == 0,
           "E2E U4: MEAS+NMEA forwarded and Sidecar GPGSV emitted 0 duplicate EVT_SV_STATUS");

    /* R11 indoor emit gate alignment: supply 4 outdoor used SVs (33.0 + 5.0 = 38.0 dB-Hz)
     * BEFORE sending the E3 3D GGA fix so FIRST_3D_FIX and hw_fix_ok=1 fire legitimately,
     * then send trailing empty SV(0) to verify instantaneous sv_in_view=0 / max_cn0=0.0 with
     * session peaks preserved. */
    memset(&svw, 0, sizeof(svw));
    svw.num_svs = 4;
    for (int i = 0; i < 4; ++i) {
        svw.sv_list[i].svid = (int16_t)(i + 1);
        svw.sv_list[i].constellation = OHOS_GNSS_CONSTELLATION_GPS;
        svw.sv_list[i].c_n0_dbhz = 33.0f; /* +5.0 dB-Hz runner calibration -> 38.0 dB-Hz */
        svw.sv_list[i].elevation = 50.0f;
        svw.sv_list[i].azimuth = (float)(90 * i);
        svw.sv_list[i].carrier_frequency = DIJUN_GNSS_FREQ_GPS_L1_HZ;
        svw.sv_list[i].flags = 0x0Du; /* ephemeris + used_in_fix + carrier_freq */
    }
    soff = 0u;
    mtk_put_int(spkt, sizeof(spkt), &soff, 1);
    mtk_put_int(spkt, sizeof(spkt), &soff, MTK_MNL2HAL_GPS_SV);
    mtk_put_binary(spkt, sizeof(spkt), &soff, &svw, sizeof(svw));
    TCHECK(send_abstract_dgram_test(mnl_name, spkt, soff) == 0, "E2E E3: send outdoor SV(4) before 3D GGA");
    usleep(80000);

    /* Ensure session duration >= 1s then send a 3D GGA fix (with PII coords that MUST NOT leak!) + trailing SV(0) + CMD_STOP */
    {
        char gga_body[128], gga_line[160];
        snprintf(gga_body, sizeof(gga_body), "GNGGA,084950.00,3954.2520,N,11623.8260,E,1,06,1.2,48.5,M,0.0,M,,");
        format_nmea_with_cs(gga_body, gga_line, sizeof(gga_line));
        uint8_t npkt[512];
        size_t noff = 0u;
        mtk_put_int(npkt, sizeof(npkt), &noff, 1);
        mtk_put_int(npkt, sizeof(npkt), &noff, MTK_MNL2HAL_NMEA);
        mtk_put_long(npkt, sizeof(npkt), &noff, realtime_ms());
        mtk_put_string(npkt, sizeof(npkt), &noff, gga_line);
        mtk_put_int(npkt, sizeof(npkt), &noff, (int32_t)strlen(gga_line));
        TCHECK(send_abstract_dgram_test(mnl_name, npkt, noff) == 0, "E3: send 3D GGA fix");
    }
    usleep(80000);

    /* U4: Now send trailing empty SV(0) -> instantaneous sv_in_view=0, peaks preserved! */
    memset(&svw, 0, sizeof(svw));
    svw.num_svs = 0;
    soff = 0u;
    mtk_put_int(spkt, sizeof(spkt), &soff, 1);
    mtk_put_int(spkt, sizeof(spkt), &soff, MTK_MNL2HAL_GPS_SV);
    mtk_put_binary(spkt, sizeof(spkt), &soff, &svw, sizeof(svw));
    TCHECK(send_abstract_dgram_test(mnl_name, spkt, soff) == 0, "E2E U4: send trailing SV(0)");

    usleep(1020000);
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "E2E: send STOP");
    usleep(150000);

    char stbuf[2048] = {0};
    TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0, "E2E U4: read gnss_bridge.status after STOP");
    unsigned int sess_s = 0u;
    const char *psess = strstr(stbuf, "last_sess_s=");
    if (psess) (void)sscanf(psess, "last_sess_s=%u", &sess_s);
    int st_ok = (strstr(stbuf, "sv_in_view=0 ") != NULL &&
                 strstr(stbuf, "max_cn0=0.0 ") != NULL &&
                 strstr(stbuf, "sv_rx_cnt=3 ") != NULL &&
                 strstr(stbuf, "sv_peak=4 ") != NULL &&
                 strstr(stbuf, "cn0_peak=38.0 ") != NULL &&
                 strstr(stbuf, "meas_sv_max=3 ") != NULL &&
                 strstr(stbuf, "gsv_sv_peak=9 ") != NULL &&
                 sess_s >= 1u &&
                 strstr(stbuf, "screen_on=1 ") != NULL &&
                 strstr(stbuf, "time_unc_ms=10000") != NULL);
    if (!st_ok) {
        fprintf(stderr, "E2E_U4_STATUS=%s", stbuf);
    }
    TCHECK(st_ok, "E2E U4: status preserved sv_peak/cn0_peak/meas_sv_max/gsv_sv_peak/sess_s/screen_on/time_unc_ms");

    /* Track E3: verify START, PEAK_SV, FIRST_3D_FIX, STOP milestones in bridge log with ZERO coordinate PII */
    {
        char lbuf[16384] = {0};
        ssize_t ln = read_text_file(log_p, lbuf, sizeof(lbuf));
        int has_start = 0, has_peak = 0, has_fix = 0, has_stop = 0, pii_hit = 0;
        if (ln > 0) {
            char *savep = NULL;
            for (char *line = strtok_r(lbuf, "\n", &savep); line; line = strtok_r(NULL, "\n", &savep)) {
                if (strstr(line, "MILESTONE=START pos_mode=STANDALONE net=0 time_unc_ms=10000 ")) has_start = 1;
                if (strstr(line, "MILESTONE=PEAK_SV pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=4 cn0_peak=30.0 ")) has_peak = 1;
                if (strstr(line, "MILESTONE=FIRST_3D_FIX pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=4 cn0_peak=38.0 ") &&
                    strstr(line, "hw_fix_ok=1 nlp_fix_ok=")) has_fix = 1;
                if (strstr(line, "MILESTONE=STOP pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=4 cn0_peak=38.0 ") &&
                    strstr(line, "hw_fix_ok=1 nlp_fix_ok=")) has_stop = 1;
                if (strstr(line, "MILESTONE=") &&
                    (strstr(line, "3954") || strstr(line, "11623") ||
                     strstr(line, "39.9") || strstr(line, "116.3") ||
                     strstr(line, "48.5") || strstr(line, "lat=") || strstr(line, "lon="))) {
                    pii_hit = 1;
                }
            }
        }
        int e3_ok = (has_start && has_peak && has_fix && has_stop && !pii_hit);
        if (!e3_ok) {
            fprintf(stderr, "E3_CHECK start=%d peak=%d fix=%d stop=%d pii=%d log_len=%zd\n",
                    has_start, has_peak, has_fix, has_stop, pii_hit, ln);
        }
        TCHECK(e3_ok, "E2E E3: START/PEAK_SV/FIRST_3D_FIX/STOP milestones logged with zero lat/lon/alt PII");
    }

    /* Online transition: flip net=1, start a new session -> peaks reset and unc=500ms */
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "E2E U1: flip net=1");
    while (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 40) == 0) {}
    TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "E2E U1: send online START");

    int got_105_online_unc = 0;
    deadline = monotonic_ms() + 1500ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) == 0 &&
            dcmd == MTK_HAL2MNL_INJECT_TIME && dlen == 28u) {
            size_t o = 8u; int64_t t1 = 0, t2 = 0; int32_t unc = 0;
            if (mtk_get_long(dgram, dlen, &o, &t1) == 0 &&
                mtk_get_long(dgram, dlen, &o, &t2) == 0 &&
                mtk_get_int(dgram, dlen, &o, &unc) == 0 &&
                unc == DIJUN_GNSS_ONLINE_TIME_UNC_MS) {
                got_105_online_unc = 1;
                break;
            }
        }
    }
    TCHECK(got_105_online_unc == 1, "E2E U1: online CMD_START injected INJECT_TIME(unc=500ms)");

    /* Sidecar 301 REQUEST_UTC_TIME while online -> MUST reply with unc=500ms */
    TCHECK(send_abstract_dgram_test(mnl_name, m2h_req, roff) == 0, "E2E U1: inject mnl2hal 301 online");
    int got_301_online_unc = 0;
    deadline = monotonic_ms() + 1000ULL;
    while (monotonic_ms() < deadline) {
        if (recv_hal2mnl_cmd(h2m_fd, &dcmd, dgram, sizeof(dgram), &dlen, 100) == 0 &&
            dcmd == MTK_HAL2MNL_INJECT_TIME && dlen == 28u) {
            size_t o = 8u; int64_t t1 = 0, t2 = 0; int32_t unc = 0;
            if (mtk_get_long(dgram, dlen, &o, &t1) == 0 &&
                mtk_get_long(dgram, dlen, &o, &t2) == 0 &&
                mtk_get_int(dgram, dlen, &o, &unc) == 0 &&
                unc == DIJUN_GNSS_ONLINE_TIME_UNC_MS) {
                got_301_online_unc = 1;
                break;
            }
        }
    }
    TCHECK(got_301_online_unc == 1, "E2E U1: online mnl2hal 301 replied INJECT_TIME(unc=500ms)");

    usleep(120000);
    TCHECK(read_text_file(st_p, stbuf, sizeof(stbuf)) > 0 &&
           strstr(stbuf, "pos_mode=MS_BASED ") != NULL &&
           strstr(stbuf, "net_connected=1 ") != NULL &&
           strstr(stbuf, "sv_peak=0 ") != NULL &&
           strstr(stbuf, "cn0_peak=0.0 ") != NULL &&
           strstr(stbuf, "meas_sv_max=0 ") != NULL &&
           strstr(stbuf, "gsv_sv_peak=0 ") != NULL &&
           strstr(stbuf, "time_unc_ms=500") != NULL,
           "E2E U4: new online session reset peaks and reported time_unc_ms=500");

    free(rxpay);
    close(cfd);
    kill(bpid, SIGTERM);
    kill(rpid, SIGTERM);
    int wst = 0;
    (void)waitpid(bpid, &wst, 0);
    (void)waitpid(rpid, &wst, 0);
    close(h2m_fd);
}

static int g_e3_hilog_calls = 0;
static int g_e3_hilog_bad_level = 0;
static int g_e3_hilog_pii_hits = 0;
static char g_e3_hilog_last[256];

static int test_e3_hilog_capture(int type, int level, unsigned int domain,
                                 const char *tag, const char *fmt, ...)
{
    (void)type; (void)domain;
    if (level != 5 || !tag || strcmp(tag, "DIJUN_GNSS") != 0 || !fmt) {
        g_e3_hilog_bad_level++;
    }
    va_list ap;
    va_start(ap, fmt);
    const char *body = va_arg(ap, const char *);
    va_end(ap);
    if (body) {
        snprintf(g_e3_hilog_last, sizeof(g_e3_hilog_last), "%s", body);
        if (strstr(body, "lat=") || strstr(body, "lon=") || strstr(body, "39.9") || strstr(body, "116.4")) {
            g_e3_hilog_pii_hits++;
        }
    }
    g_e3_hilog_calls++;
    return 0;
}

static void test_t3_unit_e3_hilog_milestones(void)
{
    g_e3_hilog_calls = 0;
    g_e3_hilog_bad_level = 0;
    g_e3_hilog_pii_hits = 0;
    g_e3_hilog_last[0] = '\0';
    g_gnss_hilog_test_hook = test_e3_hilog_capture;

    bridge_emit_milestone_warn("START", MTK_GPS_POSITION_MODE_STANDALONE, 0, 10000, 0u, 0.0f, 0u,
                               0, 0, 0, -1, 0u, "privacy_block");
    TCHECK(g_e3_hilog_calls == 1 && g_e3_hilog_bad_level == 0 && g_e3_hilog_pii_hits == 0 &&
           strcmp(g_e3_hilog_last,
                  "MILESTONE=START pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=0 cn0_peak=0.0 last_sess_s=0 "
                  "hw_fix_ok=0 nlp_fix_ok=0 epo_ready=0 epo_rc=-1 epo_bytes=0 epo_stage=privacy_block") == 0,
           "E3 unit START LOG_WARN format exact and zero PII");

    bridge_emit_milestone_warn("PEAK_SV", MTK_GPS_POSITION_MODE_STANDALONE, 0, 10000, 3u, 32.2f, 12u,
                               0, 1, 1, 0, 720u, "disk_cache");
    TCHECK(g_e3_hilog_calls == 2 &&
           strcmp(g_e3_hilog_last,
                  "MILESTONE=PEAK_SV pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=3 cn0_peak=32.2 last_sess_s=12 "
                  "hw_fix_ok=0 nlp_fix_ok=1 epo_ready=1 epo_rc=0 epo_bytes=720 epo_stage=disk_cache") == 0,
           "E3 unit PEAK_SV LOG_WARN format exact");

    bridge_emit_milestone_warn("FIRST_3D_FIX", MTK_GPS_POSITION_MODE_STANDALONE, 0, 10000, 6u, 38.5f, 45u,
                               1, 0, 1, 0, 1440u, "none");
    TCHECK(g_e3_hilog_calls == 3 &&
           strcmp(g_e3_hilog_last,
                  "MILESTONE=FIRST_3D_FIX pos_mode=STANDALONE net=0 time_unc_ms=10000 sv_peak=6 cn0_peak=38.5 last_sess_s=45 "
                  "hw_fix_ok=1 nlp_fix_ok=0 epo_ready=1 epo_rc=0 epo_bytes=1440 epo_stage=none") == 0,
           "E3 unit FIRST_3D_FIX LOG_WARN format exact");

    bridge_emit_milestone_warn("STOP", MTK_GPS_POSITION_MODE_MS_BASED, 1, 500, 6u, NAN, 92u,
                               1, 1, 0, -5, 0u, "net");
    TCHECK(g_e3_hilog_calls == 4 && g_e3_hilog_bad_level == 0 && g_e3_hilog_pii_hits == 0 &&
           strcmp(g_e3_hilog_last,
                  "MILESTONE=STOP pos_mode=MS_BASED net=1 time_unc_ms=500 sv_peak=6 cn0_peak=0.0 last_sess_s=92 "
                  "hw_fix_ok=1 nlp_fix_ok=1 epo_ready=0 epo_rc=-5 epo_bytes=0 epo_stage=net") == 0,
           "E3 unit STOP LOG_WARN sanitizes NaN cn0_peak and zero PII");

    g_gnss_hilog_test_hook = NULL;
}

int main(int argc, char **argv)
{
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

    test_t1_unit_cn0_gsv_and_screen_probe(tmp_dir);
    test_t3_unit_e3_hilog_milestones();
    test_t2_e2e_u1_u2_u3_u4(tmp_dir, bridge_bin, runner_bin);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "global fd_delta == 0");

    rm_tree(tmp_dir);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[TRACK_E2_SUMMARY] pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0) ? 0 : 1;
}
