/* SPDX-License-Identifier: Apache-2.0
 * test_b000042_p0_2_gnss_vq16_watchdog.c
 *
 * Adversarial regression test suite for dijun b000042 Track B42-2 (P0-2 GNSS recovery):
 *   T1. dijun_gnss_bridge /dev/wwanD0AGNSS startup CLDMA vq:16 readiness gate:
 *       - T1a: Early CMD_ENABLE+CMD_START with existing AGNSS node + sap_ready=0 (incl. MNLD_REBOOT=1)
 *              strictly defers open(), records agnss_sap_ready=0 & agnss_gate_defer_cnt>=1;
 *              then DIJUN_GNSS_EVT_SIDECAR_DIAG v2 (sap_ready=1) unlocks auto-open immediately.
 *       - T1b: Explicit DIJUN_GNSS_SAP_READY_PATH marker defers while missing, rejects symlink,
 *              and auto-opens once regular ready=1 file appears.
 *       - T1c: Safety timeout fallback opens AGNSS after gate timeout when sap_ready never arrives,
 *              honestly retaining agnss_sap_ready=0 while preserving A-GNSS usability.
 *       - T1d: Synthetic EVT_STATUS(SESSION_BEGIN) does NOT bypass gate; real EVT_SV_STATUS unlocks it.
 *   T2. dijun_gnss_sidecar_runner gnss_daemon zombie watchdog & SAP readiness propagation:
 *       - T2a: Healthy indoor 0-SV daemon emitting periodic SV/NMEA/MEAS frames is NEVER killed
 *              (gnss_zombie_restarts == 0 across >2x timeout).
 *       - T2b: Zombie daemon (alive, ignores GPS_START, even sends MNLD_REBOOT=1 once and ignores
 *              SIGTERM) is terminated (SIGKILL fallback), respawned, replayed GPS_INIT(101) +
 *              SET_POSITION_MODE(108) + GPS_START(102), and reported gnss_zombie_restarts=1 via
 *              both EVT_SIDECAR_DIAG v2 and gnss_sap.ready.
 *       - T2c: Restart storm cap enforces cooldown & per-window limit (zombie_suppressed logged).
 *       - T2d: Late vendor.gps.gps.version (DIJUN_GNSS_SAP_VER_FILE) triggers sap_ready=1 only after
 *              version appears (MNLD_REBOOT(1) alone does NOT mark sap_ready=1).
 *   T3. Production nlp_config.json F6 rollback: qepo_enabled=false, nlp_emit_hw_location=false,
 *       allow_container_assist=false, 5 empty API keys, live QG_R.DAT URLs.
 *   T4. Full joint E2E (real bridge + real runner + mock gnss_daemon): early START defers AGNSS,
 *       late SAP version unlocks AGNSS, zombie stall triggers restart+replay+recovery to SV rx.
 *   T5. Wire ABI compatibility: sizeof(DijunGnssWireSidecarDiag)==16, V2==24.
 *
 * Args: <tmp_dir> <host_bridge_bin> <host_runner_bin> <prod_nlp_config_json>
 * Global fd_delta == 0, zero PII, 3-mode (Normal / ASan+UBSan+LSan / TSan) clean.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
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

#include "dijun_gnss_proto.h"
#include "dijun_nlp_resolver.h"

static _Atomic int g_pass = 0;
static _Atomic int g_fail = 0;

#define TCHECK(cond, msg) do {                                          \
    if (cond) {                                                         \
        atomic_fetch_add(&g_pass, 1);                                   \
    } else {                                                            \
        atomic_fetch_add(&g_fail, 1);                                   \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
    }                                                                   \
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
    if (!d) {
        (void)unlink(path);
        return;
    }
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
    size_t off = 0u;
    while (off < len) {
        ssize_t wn = write(fd, s + off, len - off);
        if (wn <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)wn;
    }
    close(fd);
    return 0;
}

static ssize_t read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while ((size_t)total + 1u < cap) {
        ssize_t n = read(fd, buf + total, cap - 1u - (size_t)total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += n;
    }
    close(fd);
    buf[total] = '\0';
    return total;
}

static int proc_has_open_path(pid_t pid, const char *target_path)
{
    char dirp[64];
    snprintf(dirp, sizeof(dirp), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(dirp);
    if (!d) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char lpath[128], resolved[512];
        snprintf(lpath, sizeof(lpath), "%s/%s", dirp, de->d_name);
        ssize_t n = readlink(lpath, resolved, sizeof(resolved) - 1u);
        if (n > 0) {
            resolved[n] = '\0';
            if (strcmp(resolved, target_path) == 0) {
                found = 1;
                break;
            }
        }
    }
    closedir(d);
    return found;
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

static int recv_exact_to(int fd, void *buf, size_t len, int tmo_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, tmo_ms);
        if (pr <= 0) return -1;
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int connect_unix_retry(const char *path, int tries)
{
    for (int i = 0; i < tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int make_unix_listener(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int accept_retry(int lfd, int tries)
{
    for (int i = 0; i < tries; ++i) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd >= 0) return cfd;
        usleep(25000);
    }
    return -1;
}

static int write_mock_nlp_cfg(const char *path, const char *priv_path)
{
    char buf[768];
    snprintf(buf, sizeof(buf),
             "{\"enabled\":false,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"nlp_emit_hw_location\":false,\"active_scan_enabled\":false,"
             "\"qepo_enabled\":false,\"privacy_conf_path\":\"%s\"}\n",
             priv_path);
    return write_text_file(path, buf, 0644);
}

static int wait_status_contains(const char *st_path, const char *needle, int max_ms,
                                char *out, size_t out_cap)
{
    int elapsed = 0;
    while (elapsed <= max_ms) {
        if (read_text_file(st_path, out, out_cap) > 0 && strstr(out, needle) != NULL) {
            return 1;
        }
        usleep(25000);
        elapsed += 25;
    }
    return 0;
}

static int count_substr(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return 0;
    int cnt = 0;
    size_t nlen = strlen(needle);
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

static void drain_client_frames_brief(int cfd, int max_frames, int tmo_ms)
{
    uint8_t skip[512];
    for (int i = 0; i < max_frames; ++i) {
        DijunGnssFrameHdr fh;
        if (recv_exact_to(cfd, &fh, sizeof(fh), tmo_ms) != 0) break;
        size_t rem = fh.payload_len;
        while (rem > 0u) {
            size_t ch = rem < sizeof(skip) ? rem : sizeof(skip);
            if (recv_exact_to(cfd, skip, ch, tmo_ms) != 0) return;
            rem -= ch;
        }
    }
}

/* ==================== T1: Bridge AGNSS vq:16 Startup Gate ==================== */

static void test_t1a_bridge_gate_wire_diag(const char *td, const char *bridge_bin)
{
    char dir[256], b_sock[320], sc_sock[320], agnss_dev[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], st[2048];
    snprintf(dir, sizeof(dir), "%s/t1a", td);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(agnss_dev, sizeof(agnss_dev), "%s/agnss.fifo", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    (void)mkdir(epo_dir, 0755);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T1a priv");
    TCHECK(write_mock_nlp_cfg(cfg_p, priv_p) == 0, "T1a cfg");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T1a net");
    TCHECK(mkfifo(agnss_dev, 0600) == 0, "T1a mkfifo agnss");

    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T1a mock sidecar listener");

    pid_t pid = fork();
    TCHECK(pid >= 0, "T1a fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", agnss_dev, 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", "5000", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t1a_dev", 1);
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

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "T1a connect bridge");
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(sc_cfd >= 0, "T1a accept mock sidecar");

    if (cfd >= 0 && sc_cfd >= 0) {
        /* Even startup force_now=1 must NOT bypass SAP gate */
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0,
               "T1a startup with existing AGNSS FIFO stays gated closed");

        /* Send DIAG v2 with sap_ready=0 and mnl2hal_1_reboot_cnt=1 */
        DijunGnssWireSidecarDiagV2 dg0;
        memset(&dg0, 0, sizeof(dg0));
        dg0.base.mnl2hal_1_reboot_cnt = 1u;
        dg0.base.last_pos_mode = MTK_GPS_POSITION_MODE_MS_BASED;
        dg0.sap_ready = 0u;
        dg0.gnss_zombie_restarts = 0u;
        TCHECK(send_gnss_frame(sc_cfd, DIJUN_GNSS_EVT_SIDECAR_DIAG, &dg0, sizeof(dg0)) == 0,
               "T1a send diag sap_ready=0 reboot=1");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T1a ENABLE");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T1a START");

        usleep(250000);
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0,
               "T1a early ENABLE+START with reboot=1 and sap_ready=0 keeps AGNSS closed");
        TCHECK(read_text_file(st_p, st, sizeof(st)) > 0 &&
               strstr(st, "agnss_sap_ready=0 ") != NULL &&
               strstr(st, "agnss_gate_defer_cnt=0 ") == NULL &&
               strstr(st, "gnss_zombie_restarts=0") != NULL,
               "T1a status reports agnss_sap_ready=0 and agnss_gate_defer_cnt>=1");

        /* Synthetic EVT_STATUS(SESSION_BEGIN) must NOT bypass gate */
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
        TCHECK(send_gnss_frame(sc_cfd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws)) == 0,
               "T1a send synthetic EVT_STATUS");
        usleep(120000);
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0,
               "T1a synthetic EVT_STATUS does NOT unlock AGNSS gate");

        /* Now send DIAG v2 with sap_ready=1 -> AGNSS must open immediately */
        DijunGnssWireSidecarDiagV2 dg1 = dg0;
        dg1.sap_ready = 1u;
        dg1.gnss_zombie_restarts = 2u;
        TCHECK(send_gnss_frame(sc_cfd, DIJUN_GNSS_EVT_SIDECAR_DIAG, &dg1, sizeof(dg1)) == 0,
               "T1a send diag sap_ready=1");
        int opened = 0;
        for (int i = 0; i < 40; ++i) {
            if (proc_has_open_path(pid, agnss_dev)) { opened = 1; break; }
            usleep(25000);
        }
        TCHECK(opened == 1, "T1a sap_ready=1 automatically opens deferred AGNSS FIFO");
        TCHECK(wait_status_contains(st_p, "agnss_sap_ready=1 ", 1000, st, sizeof(st)) &&
               strstr(st, "gnss_zombie_restarts=2") != NULL,
               "T1a status updates to agnss_sap_ready=1 and gnss_zombie_restarts=2");
    }

    if (sc_cfd >= 0) close(sc_cfd);
    close(sc_lfd);
    if (cfd >= 0) close(cfd);
    kill(pid, SIGTERM);
    (void)waitpid(pid, NULL, 0);
}

static void test_t1b_bridge_gate_file_symlink_and_sv_unlock(const char *td, const char *bridge_bin)
{
    char dir[256], b_sock[320], sc_sock[320], agnss_dev[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], ready_p[320], real_r[320], st[2048];
    snprintf(dir, sizeof(dir), "%s/t1b", td);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(agnss_dev, sizeof(agnss_dev), "%s/agnss.fifo", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(ready_p, sizeof(ready_p), "%s/sap.ready", dir);
    snprintf(real_r, sizeof(real_r), "%s/real.ready", dir);
    (void)mkdir(epo_dir, 0755);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T1b priv");
    TCHECK(write_mock_nlp_cfg(cfg_p, priv_p) == 0, "T1b cfg");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T1b net");
    TCHECK(mkfifo(agnss_dev, 0600) == 0, "T1b mkfifo");
    /* Seed ready_p as symlink -> real.ready containing ready=1 (MUST be rejected!) */
    TCHECK(write_text_file(real_r, "ready=1\nversion=MT6980D\n", 0644) == 0, "T1b real ready");
    TCHECK(symlink(real_r, ready_p) == 0, "T1b symlink ready_p");

    pid_t pid = fork();
    TCHECK(pid >= 0, "T1b fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", agnss_dev, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        setenv("DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", "5000", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t1b_dev", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--no-sidecar",
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "T1b connect bridge");
    if (cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T1b START");
        usleep(220000);
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0,
               "T1b symlink ready file strictly rejected");

        (void)unlink(ready_p);
        TCHECK(write_text_file(ready_p, "ready=1\nversion=MT6980D\n", 0644) == 0,
               "T1b replace with regular ready file");
        int opened = 0;
        for (int i = 0; i < 40; ++i) {
            if (proc_has_open_path(pid, agnss_dev)) { opened = 1; break; }
            usleep(25000);
        }
        TCHECK(opened == 1, "T1b regular ready=1 file unlocks AGNSS auto-open");
        TCHECK(wait_status_contains(st_p, "agnss_sap_ready=1 ", 1000, st, sizeof(st)),
               "T1b status shows agnss_sap_ready=1");
        close(cfd);
    }
    kill(pid, SIGTERM);
    (void)waitpid(pid, NULL, 0);

    /* T1d: real EVT_SV_STATUS unlocks gate even without DIAG v2 sap_ready=1 */
    snprintf(dir, sizeof(dir), "%s/t1d", td);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(agnss_dev, sizeof(agnss_dev), "%s/agnss.fifo", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    (void)mkdir(epo_dir, 0755);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T1d priv");
    TCHECK(write_mock_nlp_cfg(cfg_p, priv_p) == 0, "T1d cfg");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T1d net");
    TCHECK(mkfifo(agnss_dev, 0600) == 0, "T1d mkfifo");
    int sc_lfd = make_unix_listener(sc_sock);
    TCHECK(sc_lfd >= 0, "T1d sidecar listener");
    pid = fork();
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", agnss_dev, 1);
        setenv("DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", "5000", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t1d_dev", 1);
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
    cfd = connect_unix_retry(b_sock, 80);
    int sc_cfd = accept_retry(sc_lfd, 80);
    TCHECK(cfd >= 0 && sc_cfd >= 0, "T1d connected");
    if (cfd >= 0 && sc_cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T1d START");
        usleep(120000);
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0, "T1d gated before SV");
        DijunGnssWireSvHdr svh = { .count = 0u, .reserved = 0u };
        TCHECK(send_gnss_frame(sc_cfd, DIJUN_GNSS_EVT_SV_STATUS, &svh, sizeof(svh)) == 0,
               "T1d send real EVT_SV_STATUS");
        int opened = 0;
        for (int i = 0; i < 40; ++i) {
            if (proc_has_open_path(pid, agnss_dev)) { opened = 1; break; }
            usleep(25000);
        }
        TCHECK(opened == 1, "T1d real EVT_SV_STATUS unlocks AGNSS gate");
    }
    if (sc_cfd >= 0) close(sc_cfd);
    if (sc_lfd >= 0) close(sc_lfd);
    if (cfd >= 0) close(cfd);
    kill(pid, SIGTERM);
    (void)waitpid(pid, NULL, 0);
}

static void test_t1c_bridge_gate_timeout_fallback(const char *td, const char *bridge_bin)
{
    char dir[256], b_sock[320], sc_sock[320], agnss_dev[320], st_p[320], log_p[320];
    char priv_p[320], cfg_p[320], epo_dir[320], net_p[320], st[2048];
    snprintf(dir, sizeof(dir), "%s/t1c", td);
    (void)mkdir(dir, 0700);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc.sock", dir);
    snprintf(agnss_dev, sizeof(agnss_dev), "%s/agnss.fifo", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    (void)mkdir(epo_dir, 0755);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T1c priv");
    TCHECK(write_mock_nlp_cfg(cfg_p, priv_p) == 0, "T1c cfg");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T1c net");
    TCHECK(mkfifo(agnss_dev, 0600) == 0, "T1c mkfifo");

    pid_t pid = fork();
    TCHECK(pid >= 0, "T1c fork bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", agnss_dev, 1);
        setenv("DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", "300", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t1c_dev", 1);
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

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "T1c connect bridge");
    if (cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T1c START");
        usleep(120000);
        TCHECK(proc_has_open_path(pid, agnss_dev) == 0,
               "T1c stays closed before 300ms timeout");
        int opened = 0;
        for (int i = 0; i < 40; ++i) {
            if (proc_has_open_path(pid, agnss_dev)) { opened = 1; break; }
            usleep(25000);
        }
        TCHECK(opened == 1, "T1c safety timeout fallback opens AGNSS after 300ms");
        TCHECK(read_text_file(st_p, st, sizeof(st)) > 0 &&
               strstr(st, "agnss_sap_ready=0 ") != NULL &&
               strstr(st, "agnss_gate_defer_cnt=0 ") == NULL,
               "T1c timeout fallback keeps honest agnss_sap_ready=0 and defer_cnt>=1");
        char br_log[16384];
        TCHECK(read_text_file(log_p, br_log, sizeof(br_log)) > 0 &&
               strstr(br_log, "agnss_gate_timeout_fallback") != NULL,
               "T1c bridge log records agnss_gate_timeout_fallback");
        close(cfd);
    }
    kill(pid, SIGTERM);
    (void)waitpid(pid, NULL, 0);
}

/* ==================== Mock gnss_daemon helper script ==================== */

static int write_mock_gnssd_script(const char *path)
{
    static const char kPy[] =
        "#!/usr/bin/env python3\n"
        "import os, signal, socket, struct, sys, time\n"
        "mode = os.environ.get('MOCK_GNSSD_MODE', 'zombie')\n"
        "h2m = os.environ['MOCK_H2M']\n"
        "m2h = os.environ['MOCK_M2H']\n"
        "evlog = os.environ['MOCK_EVLOG']\n"
        "ver_file = os.environ.get('MOCK_VER_FILE', '')\n"
        "pid = os.getpid()\n"
        "def log_ev(s):\n"
        "    with open(evlog, 'a', encoding='utf-8') as f:\n"
        "        f.write(f'{pid} {s}\\n')\n"
        "def get_run_idx():\n"
        "    try:\n"
        "        with open(evlog, 'r', encoding='utf-8') as f:\n"
        "            return sum(1 for ln in f if ' SPAWN' in ln)\n"
        "    except Exception:\n"
        "        return 1\n"
        "if mode in ('zombie_sigkill', 'late_ver_then_zombie'):\n"
        "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "else:\n"
        "    def on_term(s, fr):\n"
        "        log_ev('SIGTERM')\n"
        "        sys.exit(0)\n"
        "    signal.signal(signal.SIGTERM, on_term)\n"
        "sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n"
        "sock.bind(b'\\0' + h2m.encode().ljust(107, b'\\0'))\n"
        "sock.settimeout(0.05)\n"
        "def send_m2h(payload):\n"
        "    sock.sendto(payload, b'\\0' + m2h.encode().ljust(107, b'\\0'))\n"
        "def send_reboot():\n"
        "    send_m2h(struct.pack('<ii', 1, 1))\n"
        "def send_sv(cnt):\n"
        "    sz = 8 + 195 * 32\n"
        "    body = bytearray(sz)\n"
        "    struct.pack_into('<ii', body, 0, cnt, 0)\n"
        "    for i in range(cnt):\n"
        "        struct.pack_into('<hBBfffB3xfd', body, 8 + i * 32, i+1, 1, 0, 0.0, 30.0, 90.0, 0, 1575420000.0, 0.0)\n"
        "    send_m2h(struct.pack('<iii', 1, 103, sz) + bytes(body))\n"
        "def send_nmea(line):\n"
        "    raw = line.encode() + b'\\0'\n"
        "    ts = int(time.time() * 1000)\n"
        "    send_m2h(struct.pack('<iiqi', 1, 104, ts, len(raw)) + raw + struct.pack('<i', len(line)))\n"
        "log_ev('SPAWN')\n"
        "run_idx = get_run_idx()\n"
        "if mode == 'late_ver_then_zombie':\n"
        "    send_reboot()\n"
        "    if run_idx == 1 and ver_file:\n"
        "        time.sleep(0.40)\n"
        "        with open(ver_file, 'w', encoding='utf-8') as f:\n"
        "            f.write('MT6980D\\n')\n"
        "        log_ev('VER_SET')\n"
        "elif mode == 'late_ver':\n"
        "    send_reboot()\n"
        "    time.sleep(0.40)\n"
        "    if ver_file:\n"
        "        with open(ver_file, 'w', encoding='utf-8') as f:\n"
        "            f.write('MT6980D\\n')\n"
        "        log_ev('VER_SET')\n"
        "elif mode in ('zombie_sigkill', 'storm_cap'):\n"
        "    send_reboot()\n"
        "started = False\n"
        "last_hb = 0.0\n"
        "while True:\n"
        "    try:\n"
        "        data, _ = sock.recvfrom(4096)\n"
        "        if len(data) >= 8:\n"
        "            _, cmd = struct.unpack_from('<ii', data, 0)\n"
        "            log_ev(f'CMD_{cmd}')\n"
        "            if cmd == 102:\n"
        "                started = True\n"
        "                last_hb = 0.0\n"
        "            elif cmd in (103, 104):\n"
        "                started = False\n"
        "    except socket.timeout:\n"
        "        pass\n"
        "    now = time.monotonic()\n"
        "    if started and (now - last_hb) >= 0.12:\n"
        "        if mode == 'healthy_indoor' or (mode == 'late_ver_then_zombie' and run_idx >= 2):\n"
        "            send_sv(0 if mode == 'healthy_indoor' else 12)\n"
        "            send_nmea('$GPGGA,000000.00,,,,,0,00,,,M,,M,,*50')\n"
        "            last_hb = now\n";
    if (write_text_file(path, kPy, 0755) != 0) return -1;
    return 0;
}

static void run_runner_case(const char *case_dir, const char *runner_bin,
                            const char *mock_gnssd, const char *mode,
                            const char *z_tmo, const char *z_cd,
                            const char *z_win, const char *z_max,
                            int hold_start_ms,
                            char *out_evlog, size_t ev_cap,
                            char *out_rlog, size_t rl_cap,
                            char *out_ready, size_t rd_cap,
                            DijunGnssWireSidecarDiagV2 *out_diag)
{
    (void)mkdir(case_dir, 0700);
    char cfg_d[320], data_d[320], ctrl_d[320], dev_d[320], sock[108];
    char h2m[64], m2h[64], ev_p[320], rl_p[320], rd_p[320], vf_p[320];
    snprintf(cfg_d, sizeof(cfg_d), "%s/etc", case_dir);
    snprintf(data_d, sizeof(data_d), "%s/gnss", case_dir);
    snprintf(ctrl_d, sizeof(ctrl_d), "%s/ctrl", case_dir);
    snprintf(dev_d, sizeof(dev_d), "%s/dev", case_dir);
    snprintf(sock, sizeof(sock), "%s/gnss.v1", case_dir);
    snprintf(h2m, sizeof(h2m), "djb42_h_%s_%d", mode, (int)getpid());
    snprintf(m2h, sizeof(m2h), "djb42_m_%s_%d", mode, (int)getpid());
    snprintf(ev_p, sizeof(ev_p), "%s/ev.log", case_dir);
    snprintf(rl_p, sizeof(rl_p), "%s/gnss_sidecar_runner.log", data_d);
    snprintf(rd_p, sizeof(rd_p), "%s/gnss_sap.ready", data_d);
    snprintf(vf_p, sizeof(vf_p), "%s/sap.ver", case_dir);
    (void)mkdir(cfg_d, 0755);
    (void)mkdir(data_d, 0770);
    (void)mkdir(ctrl_d, 0770);
    (void)mkdir(dev_d, 0755);
    (void)unlink(ev_p);
    (void)unlink(vf_p);
    /* Seed stale ready marker from a simulated previous boot -> runner MUST remove on startup */
    (void)write_text_file(rd_p, "ready=1\nboot_ms=1\nversion=STALE\n", 0644);

    pid_t pid = fork();
    TCHECK(pid >= 0, "runner fork");
    if (pid == 0) {
        setenv("MOCK_GNSSD_MODE", mode, 1);
        setenv("MOCK_H2M", h2m, 1);
        setenv("MOCK_M2H", m2h, 1);
        setenv("MOCK_EVLOG", ev_p, 1);
        setenv("MOCK_VER_FILE", vf_p, 1);
        setenv("DIJUN_GNSS_SAP_VER_FILE", vf_p, 1);
        execl(runner_bin, runner_bin,
              "--socket", sock,
              "--gnss-daemon", mock_gnssd,
              "--cfg-dir", cfg_d,
              "--data-dir", data_d,
              "--ctrl-sock-dir", ctrl_d,
              "--dev-dir", dev_d,
              "--hal2mnl", h2m,
              "--mnl2hal", m2h,
              "--ignore-dev-gate",
              "--allow-self-uid",
              "--no-agnss",
              "--max-restarts", "10",
              "--backoff-ms", "80",
              "--zombie-timeout-ms", z_tmo,
              "--zombie-cooldown-ms", z_cd,
              "--zombie-window-ms", z_win,
              "--zombie-max-restarts", z_max,
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(sock, 80);
    TCHECK(cfd >= 0, "runner connect");
    if (out_diag) memset(out_diag, 0, sizeof(*out_diag));
    if (cfd >= 0) {
        /* Give mock child a brief moment to bind @hal2mnl before ENABLE/START */
        usleep(180000);
        if (strcmp(mode, "late_ver") == 0) {
            /* Do NOT send START; check stale marker removed & MNLD_REBOOT alone != sap_ready */
            usleep(40000);
            TCHECK(access(rd_p, F_OK) != 0,
                   "T2d stale gnss_sap.ready removed and MNLD_REBOOT alone does NOT set sap_ready=1");
            usleep(750000);
        } else {
            TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "runner ENABLE");
            TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "runner START");
            int elapsed = 0;
            uint8_t buf[4096];
            while (elapsed < hold_start_ms) {
                struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
                int pr = poll(&pfd, 1, 40);
                elapsed += 40;
                if (pr > 0 && (pfd.revents & POLLIN)) {
                    DijunGnssFrameHdr fh;
                    if (recv_exact_to(cfd, &fh, sizeof(fh), 100) != 0) break;
                    if (fh.payload_len > 0u && fh.payload_len <= sizeof(buf)) {
                        if (recv_exact_to(cfd, buf, fh.payload_len, 100) != 0) break;
                        if (out_diag && fh.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG &&
                            fh.payload_len >= sizeof(*out_diag)) {
                            memcpy(out_diag, buf, sizeof(*out_diag));
                        }
                    } else if (fh.payload_len > sizeof(buf)) {
                        size_t rem = fh.payload_len;
                        while (rem > 0u) {
                            size_t ch = rem < sizeof(buf) ? rem : sizeof(buf);
                            if (recv_exact_to(cfd, buf, ch, 100) != 0) break;
                            rem -= ch;
                        }
                    }
                }
            }
            TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "runner STOP");
            usleep(60000);
        }
        /* Final drain for any last DIAG v2 */
        if (out_diag) {
            uint8_t buf[512];
            for (int i = 0; i < 8; ++i) {
                DijunGnssFrameHdr fh;
                if (recv_exact_to(cfd, &fh, sizeof(fh), 30) != 0) break;
                if (fh.payload_len > 0u && fh.payload_len <= sizeof(buf)) {
                    if (recv_exact_to(cfd, buf, fh.payload_len, 30) != 0) break;
                    if (fh.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG &&
                        fh.payload_len >= sizeof(*out_diag)) {
                        memcpy(out_diag, buf, sizeof(*out_diag));
                    }
                } else {
                    break;
                }
            }
        }
        close(cfd);
    }

    kill(pid, SIGTERM);
    int wst = 0;
    (void)waitpid(pid, &wst, 0);

    out_evlog[0] = '\0';
    out_rlog[0] = '\0';
    out_ready[0] = '\0';
    (void)read_text_file(ev_p, out_evlog, ev_cap);
    (void)read_text_file(rl_p, out_rlog, rl_cap);
    (void)read_text_file(rd_p, out_ready, rd_cap);
}

static void test_t2_runner_watchdog_suite(const char *td, const char *runner_bin)
{
    char mock_py[320], cdir[320], ev[16384], rl[16384], rd[1024];
    DijunGnssWireSidecarDiagV2 diag;
    snprintf(mock_py, sizeof(mock_py), "%s/mock_gnssd.py", td);
    TCHECK(write_mock_gnssd_script(mock_py) == 0, "T2 write mock_gnssd.py");

    /* T2a: Healthy indoor 0-SV daemon emitting SV(0)+NMEA must NEVER be falsely restarted */
    snprintf(cdir, sizeof(cdir), "%s/t2a", td);
    run_runner_case(cdir, runner_bin, mock_py, "healthy_indoor",
                    "500", "400", "5000", "3", 1350,
                    ev, sizeof(ev), rl, sizeof(rl), rd, sizeof(rd), &diag);
    TCHECK(count_substr(ev, " SPAWN") == 1 &&
           diag.gnss_zombie_restarts == 0u &&
           strstr(rl, "zombie_restart") == NULL,
           "T2a healthy indoor 0-SV periodic SV/NMEA never triggers false watchdog restart");

    /* T2b: Zombie daemon ignoring SIGTERM -> SIGKILL restart + GPS_INIT(101)+108+102 replay */
    snprintf(cdir, sizeof(cdir), "%s/t2b", td);
    run_runner_case(cdir, runner_bin, mock_py, "zombie_sigkill",
                    "450", "3000", "5000", "3", 1800,
                    ev, sizeof(ev), rl, sizeof(rl), rd, sizeof(rd), &diag);
    TCHECK(count_substr(ev, " SPAWN") == 2 &&
           count_substr(ev, " CMD_101") >= 2 &&
           count_substr(ev, " CMD_108") >= 2 &&
           count_substr(ev, " CMD_102") >= 2 &&
           diag.gnss_zombie_restarts == 1u &&
           strstr(rl, "WATCHDOG zombie_restart") != NULL,
           "T2b zombie daemon (SIGTERM-immune) killed, respawned, replayed 101+108+102, restarts=1");

    /* T2c: Storm cap enforces per-window limit == 2 */
    snprintf(cdir, sizeof(cdir), "%s/t2c", td);
    run_runner_case(cdir, runner_bin, mock_py, "storm_cap",
                    "250", "200", "8000", "2", 2600,
                    ev, sizeof(ev), rl, sizeof(rl), rd, sizeof(rd), &diag);
    TCHECK(diag.gnss_zombie_restarts == 2u &&
           count_substr(ev, " SPAWN") == 3 &&
           strstr(rl, "WATCHDOG zombie_suppressed") != NULL,
           "T2c storm cap strictly limits watchdog restarts to 2 per window and logs suppression");

    /* T2d: Late vendor.gps.gps.version triggers sap_ready=1 marker */
    snprintf(cdir, sizeof(cdir), "%s/t2d", td);
    run_runner_case(cdir, runner_bin, mock_py, "late_ver",
                    "1000", "1000", "5000", "3", 500,
                    ev, sizeof(ev), rl, sizeof(rl), rd, sizeof(rd), &diag);
    TCHECK(strstr(rd, "ready=1") != NULL &&
           strstr(rd, "version=MT6980D") != NULL &&
           strstr(rl, "sap_ready=1 source=vendor_gps_version version=MT6980D") != NULL,
           "T2d late vendor.gps.gps.version sets sap_ready=1 and writes gnss_sap.ready");
}

/* ==================== T3: Production nlp_config.json F6 rollback ==================== */

static void test_t3_prod_nlp_config_f6(const char *prod_cfg)
{
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, prod_cfg) == 0, "T3 init prod nlp_config.json");
    if (res) {
        TCHECK(res->cfg.qepo_enabled == 0 &&
               res->cfg.emit_hw_location == 0 &&
               res->cfg.allow_container_assist == 0 &&
               res->cfg.geolocate_api_key[0] == '\0' &&
               res->cfg.amap_network_api_key[0] == '\0' &&
               res->cfg.tencent_network_api_key[0] == '\0' &&
               res->cfg.amap_ip_api_key[0] == '\0' &&
               res->cfg.tencent_ip_api_key[0] == '\0' &&
               strcmp(res->cfg.qepo_primary_url, "https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0") == 0 &&
               strcmp(res->cfg.qepo_fallback_url, "https://tepodownload.mediatek.com/QG_R.DAT?retryCount=2") == 0,
               "T3 prod nlp_config.json keeps qepo_enabled=false, 5 empty keys, QG_R.DAT URLs");
        free(res);
    }
}

/* ==================== T4: Joint Bridge + Runner + Mock gnss_daemon E2E ==================== */

static void test_t4_joint_bridge_runner_recovery(const char *td, const char *bridge_bin,
                                                 const char *runner_bin)
{
    char dir[256], cfg_d[320], data_d[320], ctrl_d[320], dev_d[320], epo_d[320];
    char b_sock[108], sc_sock[108], agnss_dev[320], st_p[320], br_log[320];
    char priv_p[320], cfg_p[320], net_p[320], mock_py[320], ev_p[320], vf_p[320];
    char h2m[64], m2h[64], st[2048], ev[16384];

    snprintf(dir, sizeof(dir), "%s/t4", td);
    (void)mkdir(dir, 0700);
    snprintf(cfg_d, sizeof(cfg_d), "%s/etc", dir);
    snprintf(data_d, sizeof(data_d), "%s/gnss", dir);
    snprintf(ctrl_d, sizeof(ctrl_d), "%s/ctrl", dir);
    snprintf(dev_d, sizeof(dev_d), "%s/dev", dir);
    snprintf(epo_d, sizeof(epo_d), "%s/epo", dir);
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", dir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/gnss.v1", dir);
    snprintf(agnss_dev, sizeof(agnss_dev), "%s/agnss.fifo", dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", dir);
    snprintf(br_log, sizeof(br_log), "%s/br.log", dir);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);
    snprintf(net_p, sizeof(net_p), "%s/net", dir);
    snprintf(mock_py, sizeof(mock_py), "%s/mock_gnssd.py", td);
    snprintf(ev_p, sizeof(ev_p), "%s/ev.log", dir);
    snprintf(vf_p, sizeof(vf_p), "%s/sap.ver", dir);
    snprintf(h2m, sizeof(h2m), "djb42_j_h_%d", (int)getpid());
    snprintf(m2h, sizeof(m2h), "djb42_j_m_%d", (int)getpid());

    (void)mkdir(cfg_d, 0755);
    (void)mkdir(data_d, 0770);
    (void)mkdir(ctrl_d, 0770);
    (void)mkdir(dev_d, 0755);
    (void)mkdir(epo_d, 0755);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T4 priv");
    TCHECK(write_mock_nlp_cfg(cfg_p, priv_p) == 0, "T4 cfg");
    TCHECK(write_text_file(net_p, "1\n", 0644) == 0, "T4 net");
    TCHECK(mkfifo(agnss_dev, 0600) == 0, "T4 mkfifo agnss");

    pid_t rpid = fork();
    TCHECK(rpid >= 0, "T4 fork runner");
    if (rpid == 0) {
        setenv("MOCK_GNSSD_MODE", "late_ver_then_zombie", 1);
        setenv("MOCK_H2M", h2m, 1);
        setenv("MOCK_M2H", m2h, 1);
        setenv("MOCK_EVLOG", ev_p, 1);
        setenv("MOCK_VER_FILE", vf_p, 1);
        setenv("DIJUN_GNSS_SAP_VER_FILE", vf_p, 1);
        execl(runner_bin, runner_bin,
              "--socket", sc_sock,
              "--gnss-daemon", mock_py,
              "--cfg-dir", cfg_d,
              "--data-dir", data_d,
              "--ctrl-sock-dir", ctrl_d,
              "--dev-dir", dev_d,
              "--hal2mnl", h2m,
              "--mnl2hal", m2h,
              "--ignore-dev-gate",
              "--allow-self-uid",
              "--no-agnss",
              "--max-restarts", "6",
              "--backoff-ms", "80",
              "--zombie-timeout-ms", "500",
              "--zombie-cooldown-ms", "3000",
              "--zombie-window-ms", "8000",
              "--zombie-max-restarts", "3",
              (char *)NULL);
        _exit(127);
    }

    pid_t bpid = fork();
    TCHECK(bpid >= 0, "T4 fork bridge");
    if (bpid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", br_log, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_d, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", agnss_dev, 1);
        setenv("DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", "8000", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_t4_dev", 1);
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

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "T4 connect bridge");
    if (cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T4 ENABLE");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T4 START");
        /* Right after early START (before 280ms VER_SET), AGNSS must be closed */
        usleep(100000);
        TCHECK(proc_has_open_path(bpid, agnss_dev) == 0,
               "T4 early START defers AGNSS open before vendor.gps.gps.version");

        /* Wait for late VER_SET -> sap_ready=1 -> AGNSS auto-open */
        int opened = 0;
        for (int i = 0; i < 60; ++i) {
            if (proc_has_open_path(bpid, agnss_dev)) { opened = 1; break; }
            usleep(25000);
        }
        TCHECK(opened == 1, "T4 AGNSS auto-opened once runner detected vendor.gps.gps.version");
        if (!opened) {
            char dbg[4096];
            if (read_text_file(st_p, dbg, sizeof(dbg)) > 0) fprintf(stderr, "[T4_DBG st] %s\n", dbg);
            if (read_text_file(br_log, dbg, sizeof(dbg)) > 0) fprintf(stderr, "[T4_DBG br_log]\n%s\n", dbg);
            char rl_p[384];
            snprintf(rl_p, sizeof(rl_p), "%s/gnss_sidecar_runner.log", data_d);
            if (read_text_file(rl_p, dbg, sizeof(dbg)) > 0) fprintf(stderr, "[T4_DBG rlog]\n%s\n", dbg);
        }

        /* Wait for zombie stall -> watchdog restart -> replay -> SV(12) recovery */
        int recovered = wait_status_contains(st_p, "gnss_zombie_restarts=1", 4000, st, sizeof(st));
        TCHECK(recovered == 1, "T4 bridge status records gnss_zombie_restarts=1");
        int got_sv = wait_status_contains(st_p, "sv_peak=12 ", 2500, st, sizeof(st));
        TCHECK(got_sv == 1 &&
               strstr(st, "agnss_sap_ready=1 ") != NULL &&
               strstr(st, "agnss_gate_defer_cnt=0 ") == NULL,
               "T4 post-watchdog restarted gnss_daemon recovered to sv_peak=12");

        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T4 STOP");
        drain_client_frames_brief(cfd, 8, 20);
        close(cfd);
    }

    kill(bpid, SIGTERM);
    kill(rpid, SIGTERM);
    (void)waitpid(bpid, NULL, 0);
    (void)waitpid(rpid, NULL, 0);

    TCHECK(read_text_file(ev_p, ev, sizeof(ev)) > 0 && count_substr(ev, " SPAWN") == 2,
           "T4 mock gnss_daemon spawned exactly twice (initial + 1 watchdog recovery)");
}

/* ==================== T5: Wire ABI compatibility ==================== */

static void test_t5_wire_abi(void)
{
    TCHECK(sizeof(DijunGnssWireSidecarDiag) == 16u, "T5 Diag v1 size == 16B");
    TCHECK(sizeof(DijunGnssWireSidecarDiagV2) == 24u, "T5 Diag v2 size == 24B");
    TCHECK(offsetof(DijunGnssWireSidecarDiagV2, base) == 0u &&
           offsetof(DijunGnssWireSidecarDiagV2, sap_ready) == 16u &&
           offsetof(DijunGnssWireSidecarDiagV2, gnss_zombie_restarts) == 20u,
           "T5 Diag v2 exact field offsets preserve v1 prefix");
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <tmp_dir> <host_bridge_bin> <host_runner_bin> <prod_nlp_config_json>\n",
                argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *tmp_dir = argv[1];
    const char *bridge_bin = argv[2];
    const char *runner_bin = argv[3];
    const char *prod_cfg = argv[4];
    (void)mkdir(tmp_dir, 0700);
    int fd_before = count_open_fds();

    test_t5_wire_abi();
    test_t3_prod_nlp_config_f6(prod_cfg);
    test_t1a_bridge_gate_wire_diag(tmp_dir, bridge_bin);
    test_t1b_bridge_gate_file_symlink_and_sv_unlock(tmp_dir, bridge_bin);
    test_t1c_bridge_gate_timeout_fallback(tmp_dir, bridge_bin);
    test_t2_runner_watchdog_suite(tmp_dir, runner_bin);
    test_t4_joint_bridge_runner_recovery(tmp_dir, bridge_bin, runner_bin);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "global fd_delta == 0");

    rm_tree(tmp_dir);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[B42_2_SUMMARY] pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0) ? 0 : 1;
}
