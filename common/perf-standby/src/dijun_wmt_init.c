/* SPDX-License-Identifier: Apache-2.0
 * dijun_wmt_init.c - #00-C2 Event-Driven MT6639 WMT/WLAN 6GHz 320MHz Pre-Host Init
 * Target: /vendor/bin/dijun_wmt_init (once: 1, secon: u:r:dijun_wlan_init:s0)
 *
 * Eliminates the unconditional `sleep 3` wait in Step 4 AND the wifi_host/wpa_host
 * stop/start bounce in Step 6b of dijun_m4_coldboot.sh:
 *   1) Event-driven 25ms poll for /dev/wmtWifi & /dev/stpbt (returns immediately when ready).
 *   2) Pushes NVRAM from /mnt/vendor/nvdata/APCFG/APRDEB/WIFI to /dev/wmtWifi.
 *   3) Prepares wpa_supplicant.conf (country=CN or explicit valid override, pmf=1, sae_pwe=2,
 *      preserving saved network={} blocks) and copies hostapd_coex.conf BEFORE wifi_host/wpa_host start.
 *   4) Brings up wlan0 with native CN regdom and applies MT6639 6GHz 320MHz (Sta6gBw=6) with dynamic PS.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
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

#define WMT_PARAMSERVICE_SOCK       "/dev/unix/socket/paramservice"
#define WMT_WIFI_HDI_READY_PARAM    "bootevent.dijun.wifi_hdi.ready"
#define WMT_PARAM_IPC_TIMEOUT_MS    200U
#define WMT_PARAM_MSG_SET_PARAM     0U
#define WMT_PARAM_CONTENT_VALUE     1U
#define WMT_PARAM_NAME_MAX          96U
#define WMT_PARAM_MSG_BASE          112U
#define WMT_PARAM_CONTENT_HDR       4U
#define WMT_PARAM_RESP_MIN          116U
#define WMT_DEFAULT_HDI_SETTLE_MS   100U
#define WMT_MAX_HDI_SETTLE_MS       500U

static void join_w(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || strcmp(root, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 0 && root[rlen - 1] == '/') rlen--;
        snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static __attribute__((unused)) unsigned next_wmt_backoff_ms(unsigned cur_ms)
{
    if (cur_ms < 100u) return 100u;
    if (cur_ms < 250u) return 250u;
    return 500u;
}

static int run_bin(char *const argv[])
{
    struct stat st;
    if (!argv || !argv[0] || stat(argv[0], &st) != 0 || (st.st_mode & 0111) == 0) {
        return -ENOENT;
    }
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void mkdir_p(const char *path, mode_t mode)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0770);
            *p = '/';
        }
    }
    (void)mkdir(tmp, mode);
}

static bool is_valid_alpha2_upper(const char *s)
{
    return s != NULL &&
           s[0] >= 'A' && s[0] <= 'Z' &&
           s[1] >= 'A' && s[1] <= 'Z' &&
           s[2] == '\0';
}

/* Read optional explicit 2-letter uppercase country code override from
 * <root>/data/vendor/dijun/wifi_regdom.conf (accepts "XX" or "regdom=XX").
 * Defaults to native "CN" on missing or malformed input (fail-closed). */
static bool read_wifi_regdom_override(const char *root, char out_cc[3])
{
    out_cc[0] = 'C';
    out_cc[1] = 'N';
    out_cc[2] = '\0';

    char reg_conf[512];
    join_w(reg_conf, sizeof(reg_conf), root, "/data/vendor/dijun/wifi_regdom.conf");
    int rfd = open(reg_conf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (rfd < 0) return false;
    struct stat rst;
    if (fstat(rfd, &rst) != 0 || !S_ISREG(rst.st_mode)) {
        close(rfd);
        return false;
    }
    FILE *rf = fdopen(rfd, "r");
    if (!rf) {
        close(rfd);
        return false;
    }

    bool overridden = false;
    char line[128];
    while (fgets(line, sizeof(line), rf) != NULL) {
        bool truncated = (strchr(line, '\n') == NULL && !feof(rf));
        if (truncated) {
            /* Discard overlong line remainder to prevent split-line comment/token injection */
            int ch;
            while ((ch = fgetc(rf)) != '\n' && ch != EOF) {
            }
            char *hp = line;
            while (*hp == ' ' || *hp == '\t') hp++;
            if (*hp == '#') continue;
            break;
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r') continue;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                           p[len - 1] == ' ' || p[len - 1] == '\t')) {
            p[--len] = '\0';
        }
        if (strncmp(p, "regdom=", 7) == 0) {
            p += 7;
        }
        if (is_valid_alpha2_upper(p)) {
            out_cc[0] = p[0];
            out_cc[1] = p[1];
            out_cc[2] = '\0';
            overridden = true;
        }
        break;
    }
    fclose(rf);
    return overridden;
}

/* Parse Linux /proc/self/status CapEff hex bitmask so dijun_wmt_init never invokes
 * guaranteed-EPERM CAP_CHOWN / CAP_NET_ADMIN calls forbidden by stock system.cil neverallow
 * when launched with caps: [] under u:r:dijun_wlan_init:s0. */
static bool parse_cap_eff_mask(const char *status_buf, uint64_t *out_mask)
{
    if (!status_buf || !out_mask) return false;
    const char *p = status_buf;
    while (*p != '\0') {
        if (strncmp(p, "CapEff:", 7u) == 0) {
            const char *v = p + 7u;
            while (*v == ' ' || *v == '\t') v++;
            if (!isxdigit((unsigned char)*v)) return false;
            errno = 0;
            char *ep = NULL;
            unsigned long long mask = strtoull(v, &ep, 16);
            if (errno != 0 || ep == v) return false;
            *out_mask = (uint64_t)mask;
            return true;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static bool is_restricted_wlan_init_domain(void)
{
    const char *p = "/proc/self/attr/current";
#ifdef DIJUN_WMT_INIT_UNIT_TEST
    const char *tp = getenv("DIJUN_TEST_SELINUX_CURR_PATH");
    if (tp && tp[0]) p = tp;
#endif
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return strncmp(buf, "u:r:dijun_wlan_init:", 20u) == 0;
}

static bool has_effective_cap(unsigned cap_bit)
{
    if (cap_bit >= 64u) return false;
    int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    uint64_t mask = 0u;
    if (!parse_cap_eff_mask(buf, &mask)) return false;
    return ((mask >> cap_bit) & 1ULL) != 0ULL;
}

static bool can_use_wlan_cap(unsigned cap_bit)
{
    /* Stock system.cil:346,652,1654,1813 permanently neverallows CAP_CHOWN and
     * CAP_NET_ADMIN for u:r:dijun_wlan_init:s0; skip redundant syscalls cleanly. */
    if ((cap_bit == 0u || cap_bit == 12u) && is_restricted_wlan_init_domain()) {
        return false;
    }
    return has_effective_cap(cap_bit);
}

static void heal_wpa_supplicant_conf(const char *root, bool chown_live, const char *regdom)
{
    char dir_p[512], conf_p[512], tmp_p[512];
    join_w(dir_p, sizeof(dir_p), root, "/data/service/el1/public/wifi/wpa_supplicant");
    mkdir_p(dir_p, 0770);
    const bool allow_chown = chown_live && can_use_wlan_cap(0u /* CAP_CHOWN */);
    if (allow_chown) (void)chown(dir_p, 1010, 1010);

    snprintf(conf_p, sizeof(conf_p), "%s/wpa_supplicant.conf", dir_p);
    snprintf(tmp_p, sizeof(tmp_p), "%s/wpa_supplicant.conf.00c.tmp", dir_p);

    const char *cc = is_valid_alpha2_upper(regdom) ? regdom : "CN";
    FILE *out = fopen(tmp_p, "we");
    if (!out) return;
    fprintf(out,
            "country=%s\n"
            "ctrl_interface=udp\n"
            "update_config=1\n"
            "pmf=1\n"
            "sae_pwe=2\n"
            "p2p_disabled=0\n"
            "device_type=10-0050F204-5\n"
            "dot11RSNAConfigPMKLifetime=43200\n"
            "bss_max_count=512\n", cc);

    FILE *in = fopen(conf_p, "re");
    if (in) {
        char line[1024];
        bool in_blk = false;
        while (fgets(line, sizeof(line), in) != NULL) {
            if (in_blk) {
                fputs(line, out);
                if (line[0] == '}') in_blk = false;
            } else if (strncmp(line, "network=", 8) == 0 ||
                       strncmp(line, "cred=", 5) == 0 ||
                       strncmp(line, "blob-base64-", 12) == 0) {
                in_blk = true;
                fputs(line, out);
            }
        }
        fclose(in);
    }
    fclose(out);
    (void)chmod(tmp_p, 0660);
    if (allow_chown) (void)chown(tmp_p, 1010, 1010);
    if (rename(tmp_p, conf_p) != 0) (void)unlink(tmp_p);
}

static void copy_hostapd_coex(const char *root, bool chown_live)
{
    char src_p[512], d1[512], d2[512];
    join_w(src_p, sizeof(src_p), root, "/system/etc/wifi/hostapd_coex.conf");
    int sfd = open(src_p, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return;
    unsigned char buf[16384];
    ssize_t n = read(sfd, buf, sizeof(buf));
    close(sfd);
    if (n <= 0) return;

    const bool allow_chown = chown_live && can_use_wlan_cap(0u /* CAP_CHOWN */);
    join_w(d1, sizeof(d1), root, "/data/service/el1/public/wifi/wpa_supplicant/hostapd.conf");
    join_w(d2, sizeof(d2), root, "/data/service/el1/public/wifi/wpa_supplicant/hostapd_coex.conf");
    const char *dsts[2] = { d1, d2 };
    for (int i = 0; i < 2; i++) {
        mode_t old_um = umask(0007);
        int dfd = open(dsts[i], O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0660);
        (void)umask(old_um);
        if (dfd >= 0) {
            (void)!write(dfd, buf, (size_t)n);
            close(dfd);
            if (allow_chown) (void)chown(dsts[i], 1010, 1010);
        }
    }
}

static bool proc_pid_matches_comm(const char *root, pid_t pid, const char *target_comm)
{
    if (pid <= 1 || !target_comm || !target_comm[0]) return false;
    /* Verify directly via /proc/<pid>/comm (O_NOFOLLOW) without kill(pid, 0) to avoid
     * unauthorized cross-domain SELinux process { signull } AVCs. */
    char proc_p[512], cp[600], buf[64];
    join_w(proc_p, sizeof(proc_p), root, "/proc");
    if (snprintf(cp, sizeof(cp), "%s/%ld/comm", proc_p, (long)pid) >= (int)sizeof(cp)) return false;
    int fd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    return strcmp(buf, target_comm) == 0;
}

static __attribute__((unused)) bool proc_comm_alive(const char *root, const char *target_comm)
{
    char proc_p[512];
    join_w(proc_p, sizeof(proc_p), root, "/proc");
    DIR *d = opendir(proc_p);
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char cp[600], buf[64];
        if (snprintf(cp, sizeof(cp), "%s/%s/comm", proc_p, de->d_name) >= (int)sizeof(cp)) continue;
        int fd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (strcmp(buf, target_comm) == 0) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* Single-pass /proc scan locating wifi_host, wpa_host, and wifi_manager_se together
 * (replaces 3 separate opendir("/proc") scans per poll iteration). */
static void scan_wifi_hdi_procs_once(const char *root, pid_t *wh_pid, pid_t *wp_pid, pid_t *wm_pid)
{
    *wh_pid = -1;
    *wp_pid = -1;
    *wm_pid = -1;
    char proc_p[512];
    join_w(proc_p, sizeof(proc_p), root, "/proc");
    DIR *d = opendir(proc_p);
    if (!d) return;
    pid_t self_pid = getpid();
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char *dep = NULL;
        long pid_l = strtol(de->d_name, &dep, 10);
        if (dep == de->d_name || *dep != '\0' || pid_l <= 2L || pid_l > 4194304L) continue;
        pid_t pid = (pid_t)pid_l;
        if (pid == self_pid) continue;
        char cp[600], buf[64];
        if (snprintf(cp, sizeof(cp), "%s/%s/comm", proc_p, de->d_name) >= (int)sizeof(cp)) continue;
        int fd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (*wh_pid <= 1 && strcmp(buf, "wifi_host") == 0) {
            *wh_pid = pid;
        } else if (*wp_pid <= 1 && strcmp(buf, "wpa_host") == 0) {
            *wp_pid = pid;
        } else if (*wm_pid <= 1 && strcmp(buf, "wifi_manager_se") == 0) {
            *wm_pid = pid;
        }
        if (*wh_pid > 1 && *wp_pid > 1 && *wm_pid > 1) {
            break;
        }
    }
    closedir(d);
}

static __attribute__((unused)) void wmt_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
}

static __attribute__((unused)) void wmt_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
    p[2] = (uint8_t)((v >> 16u) & 0xffu);
    p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static __attribute__((unused)) uint32_t wmt_get32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

static __attribute__((unused)) uint64_t wmt_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static __attribute__((unused)) int wmt_poll_fd_deadline(int fd, short events, uint64_t deadline_ms)
{
    for (;;) {
        uint64_t now = wmt_monotonic_ms();
        int rem = (now < deadline_ms) ? (int)(deadline_ms - now) : 0;
        if (rem <= 0) return -ETIMEDOUT;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc > 0) return 0;
        if (rc == 0) return -ETIMEDOUT;
        if (errno != EINTR) return -errno;
    }
}

/* Pure-C OHOS paramservice SET_PARAM client (zero libbegetutil, zero shell/fork).
 * Matches OHOS ParamMessage (112B base + 4B content hdr + 4B-aligned value -> 116B resp). */
static __attribute__((unused)) int wmt_paramservice_set_uds_id(const char *sockpath,
                                                               const char *key,
                                                               const char *val,
                                                               uint32_t msg_id)
{
    if (!sockpath || sockpath[0] != '/' || !key || !val) return -EINVAL;
    if (msg_id == 0u) msg_id = 1u;
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    if (klen == 0u || klen >= WMT_PARAM_NAME_MAX || vlen >= 96u) return -EINVAL;

    size_t need = WMT_PARAM_MSG_BASE + WMT_PARAM_CONTENT_HDR + ((vlen + 1u + 3u) & ~3u);
    uint8_t msg[256];
    uint8_t rsp[256];
    if (need > sizeof(msg)) return -ENAMETOOLONG;
    memset(msg, 0, need);
    memset(rsp, 0, sizeof(rsp));

    wmt_put32(msg + 0u, WMT_PARAM_MSG_SET_PARAM);
    wmt_put32(msg + 4u, (uint32_t)need);
    wmt_put32(msg + 8u, msg_id);
    memcpy(msg + 12u, key, klen);
    msg[WMT_PARAM_MSG_BASE] = (uint8_t)WMT_PARAM_CONTENT_VALUE;
    msg[WMT_PARAM_MSG_BASE + 1u] = 0u;
    wmt_put16(msg + WMT_PARAM_MSG_BASE + 2u, (uint16_t)(vlen + 1u));
    memcpy(msg + WMT_PARAM_MSG_BASE + WMT_PARAM_CONTENT_HDR, val, vlen);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t slen = strlen(sockpath);
    if (slen >= sizeof(sa.sun_path)) return -ENAMETOOLONG;
    memcpy(sa.sun_path, sockpath, slen + 1u);

    uint64_t deadline_ms = wmt_monotonic_ms() + (uint64_t)WMT_PARAM_IPC_TIMEOUT_MS;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    socklen_t salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1u);
    for (;;) {
        if (connect(fd, (const struct sockaddr *)&sa, salen) == 0) break;
        if (errno == EINTR) {
            if (wmt_monotonic_ms() >= deadline_ms) {
                close(fd);
                return -ETIMEDOUT;
            }
            continue;
        }
        if (errno == EINPROGRESS || errno == EAGAIN) {
            int pr = wmt_poll_fd_deadline(fd, POLLOUT, deadline_ms);
            if (pr != 0) {
                close(fd);
                return pr;
            }
            int so_err = 0;
            socklen_t elen = (socklen_t)sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0) {
                int e = -errno;
                close(fd);
                return e;
            }
            if (so_err != 0) {
                close(fd);
                return -so_err;
            }
            break;
        }
        int e = -errno;
        close(fd);
        return e;
    }

    size_t sent = 0u;
    while (sent < need) {
        int pr = wmt_poll_fd_deadline(fd, POLLOUT, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t w = send(fd, msg + sent, need - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
        } else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        } else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            return e;
        }
    }

    size_t got = 0u;
    while (got < WMT_PARAM_RESP_MIN) {
        int pr = wmt_poll_fd_deadline(fd, POLLIN, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t z = recv(fd, rsp + got, sizeof(rsp) - got, 0);
        if (z > 0) {
            got += (size_t)z;
        } else if (z == 0) {
            break;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            int e = -errno;
            close(fd);
            return e;
        }
    }
    close(fd);
    if (got < WMT_PARAM_RESP_MIN) return -EPROTO;
    uint32_t rsp_type = wmt_get32(rsp + 0u);
    uint32_t rsp_id = wmt_get32(rsp + 8u);
    if (rsp_type != WMT_PARAM_MSG_SET_PARAM || rsp_id != msg_id) return -EPROTO;
    uint32_t ret = wmt_get32(rsp + WMT_PARAM_MSG_BASE);
    return (ret == 0u) ? 0 : -EIO;
}

static __attribute__((unused)) int wmt_paramservice_set_uds(const char *sockpath,
                                                            const char *key,
                                                            const char *val)
{
    static uint32_t s_msg_id = 0u;
    uint32_t id = __atomic_add_fetch(&s_msg_id, 1u, __ATOMIC_RELAXED);
    if (id == 0u) id = __atomic_add_fetch(&s_msg_id, 1u, __ATOMIC_RELAXED);
    return wmt_paramservice_set_uds_id(sockpath, key, val, id);
}

/* Zero-CAP_SYS_PTRACE readiness probe #1: confirm MT6639 wlan0 phy80211 exists in sysfs
 * (dijun_wlan_init -> sysfs_net:dir/lnk_file getattr/search ALLOW in b000021 policy.31). */
static __attribute__((unused)) bool wlan0_phy_ready(const char *root)
{
    char p[512];
    struct stat st;
    join_w(p, sizeof(p), root, "/sys/class/net/wlan0/phy80211");
    return stat(p, &st) == 0;
}

/* Zero-CAP_SYS_PTRACE readiness probe #2: count OHOS IPCWorkThread workers (OS_IPC_*)
 * in /proc/<pid>/task/<tid>/comm. Unlike /proc/<pid>/maps (which calls mm_access with
 * PTRACE_MODE_READ_FSCREDS and returns EACCES across UIDs without CAP_SYS_PTRACE),
 * /proc/<pid>/task (0555) and /proc/<pid>/task/<tid>/comm (0644) require zero ptrace
 * capability and are ALLOW for dijun_wlan_init -> wifi_host:{dir,file} in b000021. */
static __attribute__((unused)) unsigned proc_pid_ipc_workers(const char *root, pid_t pid)
{
    if (pid <= 1) return 0u;
    char proc_p[512], task_p[600];
    join_w(proc_p, sizeof(proc_p), root, "/proc");
    if (snprintf(task_p, sizeof(task_p), "%s/%ld/task", proc_p, (long)pid) >= (int)sizeof(task_p)) {
        return 0u;
    }
    DIR *td = opendir(task_p);
    if (!td) return 0u;
    unsigned count = 0u;
    struct dirent *de;
    while ((de = readdir(td)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char cp[680], buf[64];
        if (snprintf(cp, sizeof(cp), "%s/%s/comm", task_p, de->d_name) >= (int)sizeof(cp)) continue;
        int fd = open(cp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1u);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (strncmp(buf, "OS_IPC_", 7u) == 0) {
            count++;
        }
    }
    closedir(td);
    return count;
}

static __attribute__((unused)) int write_ready_sentinel_atomic(const char *root,
                                                               const char *ready_file,
                                                               const char *payload,
                                                               const char **out_state)
{
    const bool live_root = (!root || !root[0] || strcmp(root, "/") == 0);
    char rp[512], tmp_p[560];
    if (!live_root && ready_file[0] == '/') join_w(rp, sizeof(rp), root, ready_file);
    else snprintf(rp, sizeof(rp), "%s", ready_file);

    /* Never attempt direct /dev/ creation from u:r:dijun_wlan_init:s0 (dev_file:dir write DENY). */
    if (live_root && is_restricted_wlan_init_domain() && strncmp(rp, "/dev/", 5u) == 0) {
        if (out_state) *out_state = "delegated_init";
        return 0;
    }

    int fs_fd = -1;
    bool fs_set = false;
    if (live_root && strncmp(rp, "/dev/", 5u) == 0) {
        fs_fd = open("/proc/thread-self/attr/fscreate", O_WRONLY | O_CLOEXEC);
        if (fs_fd >= 0) {
            static const char ctx[] = "u:object_r:dev_file:s0";
            if (write(fs_fd, ctx, sizeof(ctx) - 1u) == (ssize_t)(sizeof(ctx) - 1u)) {
                fs_set = true;
            } else {
                close(fs_fd);
                fs_fd = -1;
            }
        }
    }

    if (snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld", rp, (long)getpid()) >= (int)sizeof(tmp_p)) {
        if (fs_set && fs_fd >= 0) {
            (void)!write(fs_fd, "", 0);
            close(fs_fd);
        }
        if (out_state) *out_state = "path_too_long";
        return -ENAMETOOLONG;
    }

    (void)unlink(tmp_p);
    mode_t old_um = umask(0022);
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    int saved_err = errno;
    (void)umask(old_um);

    if (fs_set && fs_fd >= 0) {
        (void)!write(fs_fd, "", 0);
        close(fs_fd);
    }
    if (fd < 0) {
        if (out_state) *out_state = "open_failed";
        return -saved_err;
    }
    size_t plen = strlen(payload);
    size_t off = 0u;
    int wr_err = 0;
    while (off < plen) {
        ssize_t nw = write(fd, payload + off, plen - off);
        if (nw < 0) {
            if (errno == EINTR) continue;
            wr_err = errno;
            break;
        }
        off += (size_t)nw;
    }
    if (close(fd) != 0 && wr_err == 0) wr_err = errno;
    if (wr_err != 0) {
        (void)unlink(tmp_p);
        if (out_state) *out_state = "write_failed";
        return -wr_err;
    }
    if (rename(tmp_p, rp) != 0) {
        int rerr = errno;
        (void)unlink(tmp_p);
        if (out_state) *out_state = "rename_failed";
        return -rerr;
    }
    if (out_state) *out_state = "written";
    return 0;
}

/* Emit readiness signal ONLY when !timed_out.
 * Under live u:r:dijun_wlan_init:s0 + /dev/ sentinel, sets volatile bootevent.dijun.wifi_hdi.ready=true
 * over /dev/unix/socket/paramservice so init.O1_asic.cfg (u:r:init:s0) deterministically creates
 * /dev/.dijun_wifi_hdi.ready via toybox touch, chmods 0644, and starts wifi_manager_service.
 * On timed_out=true, emits NOTHING (zero false sentinel). */
static __attribute__((unused)) int emit_wifi_hdi_ready(const char *root,
                                                       const char *ready_file,
                                                       const char *param_sock,
                                                       bool timed_out,
                                                       const char *payload,
                                                       const char **out_state)
{
    if (timed_out) {
        if (out_state) *out_state = "skipped_timeout";
        return 0;
    }
    const bool live_root = (!root || !root[0] || strcmp(root, "/") == 0);
    if (live_root && is_restricted_wlan_init_domain() &&
        ready_file && strncmp(ready_file, "/dev/", 5u) == 0) {
        const char *sp = (param_sock && param_sock[0]) ? param_sock : WMT_PARAMSERVICE_SOCK;
        int prc = wmt_paramservice_set_uds(sp, WMT_WIFI_HDI_READY_PARAM, "true");
        if (out_state) *out_state = (prc == 0) ? "param_emitted" : "param_failed";
        return prc;
    }
    return write_ready_sentinel_atomic(root, ready_file, payload, out_state);
}

static __attribute__((unused)) unsigned wait_for_wifi_hdi_ready(const char *root,
                                                                unsigned timeout_ms,
                                                                unsigned settle_ms,
                                                                bool dry_run,
                                                                unsigned *out_full_scans,
                                                                bool *out_wlan0_ready,
                                                                bool *out_ipc_ready,
                                                                bool *out_timed_out)
{
    unsigned w = 0u;
    unsigned poll_ms = 50u; /* Progressive backoff: 50 -> 100 -> 250 -> 500 ms */
    unsigned full_scans = 0u;
    pid_t cached_wh = -1;
    pid_t cached_wp = -1;
    pid_t cached_wm = -1;
    bool scanned_once = false;
    bool had_wm = false;
    bool wlan0_ok = false;
    bool ipc_ready = false;
    bool ready = false;

    for (;;) {
        wlan0_ok = wlan0_phy_ready(root);
        bool wh_ok = (cached_wh > 1) && proc_pid_matches_comm(root, cached_wh, "wifi_host");
        bool wp_ok = (cached_wp > 1) && proc_pid_matches_comm(root, cached_wp, "wpa_host");
        bool wm_alive = (cached_wm > 1) && proc_pid_matches_comm(root, cached_wm, "wifi_manager_se");
        if (!wh_ok) cached_wh = -1;
        if (!wp_ok) cached_wp = -1;
        if (!wm_alive) cached_wm = -1;

        /* Single-pass full /proc scan only on first iteration, missing wifi_host/wpa_host,
         * or right after a previously-seen zombie wifi_manager_se exits (confirm zero dup). */
        if (!scanned_once || !wh_ok || !wp_ok || (had_wm && !wm_alive)) {
            full_scans++;
            scanned_once = true;
            scan_wifi_hdi_procs_once(root, &cached_wh, &cached_wp, &cached_wm);
            wh_ok = (cached_wh > 1);
            wp_ok = (cached_wp > 1);
            wm_alive = (cached_wm > 1);
            had_wm = wm_alive;
        }

        bool wh_ipc = wh_ok && (proc_pid_ipc_workers(root, cached_wh) >= 1u);
        bool wp_ipc = wp_ok && (proc_pid_ipc_workers(root, cached_wp) >= 1u);
        ipc_ready = (wh_ipc && wp_ipc);

        if (wlan0_ok && wh_ok && wp_ok && ipc_ready && !wm_alive) {
            if (!dry_run && settle_ms > 0u && w < timeout_ms) {
                /* Post-IPC settle buffer (>3x measured 28ms DevHostServiceStartService tail
                 * and >16x measured 6ms libchip_controller_chip_interface_service_2.0.z.so load),
                 * followed by strict post-settle liveness re-check. */
                unsigned rem_s = timeout_ms - w;
                unsigned s_step = (rem_s < settle_ms) ? rem_s : settle_ms;
                sleep_ms(s_step);
                w += s_step;
                wlan0_ok = wlan0_phy_ready(root);
                wh_ok = proc_pid_matches_comm(root, cached_wh, "wifi_host");
                wp_ok = proc_pid_matches_comm(root, cached_wp, "wpa_host");
                wh_ipc = wh_ok && (proc_pid_ipc_workers(root, cached_wh) >= 1u);
                wp_ipc = wp_ok && (proc_pid_ipc_workers(root, cached_wp) >= 1u);
                ipc_ready = (wh_ipc && wp_ipc);
                wm_alive = proc_comm_alive(root, "wifi_manager_se");
                if (wlan0_ok && wh_ok && wp_ok && ipc_ready && !wm_alive) {
                    ready = true;
                    break;
                }
                if (!wh_ok) cached_wh = -1;
                if (!wp_ok) cached_wp = -1;
                had_wm = wm_alive;
                if (w >= timeout_ms) break;
                continue;
            }
            ready = true;
            break;
        }
        if (dry_run || w >= timeout_ms) break;
        unsigned rem = timeout_ms - w;
        unsigned step = (rem < poll_ms) ? rem : poll_ms;
        sleep_ms(step);
        w += step;
        poll_ms = next_wmt_backoff_ms(poll_ms);
    }
    if (out_full_scans) *out_full_scans = full_scans;
    if (out_wlan0_ready) *out_wlan0_ready = wlan0_ok;
    if (out_ipc_ready) *out_ipc_ready = ipc_ready;
    if (out_timed_out) *out_timed_out = !ready;
    return w;
}

#ifndef DIJUN_WMT_INIT_UNIT_TEST
int main(int argc, char **argv)
{
    static const char kDefaultHdiSentinel[] = "/dev/.dijun_wifi_hdi.ready";
    const char *root = "/";
    const char *ready_file = kDefaultHdiSentinel;
    const char *param_sock = WMT_PARAMSERVICE_SOCK;
    bool explicit_ready_file = false;
    unsigned timeout_ms = 3000u;
    unsigned settle_ms = WMT_DEFAULT_HDI_SETTLE_MS;
    bool dry_run = false;
    bool wait_wifi_hdi = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) root = argv[++i];
        else if (strncmp(argv[i], "--sysroot=", 10) == 0) root = argv[i] + 10;
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
            explicit_ready_file = true;
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
            explicit_ready_file = true;
        } else if (strcmp(argv[i], "--param-sock") == 0 && i + 1 < argc) {
            param_sock = argv[++i];
        } else if (strncmp(argv[i], "--param-sock=", 13) == 0) {
            param_sock = argv[i] + 13;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            unsigned long tv = strtoul(argv[++i], NULL, 10);
            timeout_ms = (tv > 10000UL) ? 10000u : (unsigned)tv;
        } else if (strcmp(argv[i], "--settle-ms") == 0 && i + 1 < argc) {
            unsigned long sv = strtoul(argv[++i], NULL, 10);
            settle_ms = (sv > (unsigned long)WMT_MAX_HDI_SETTLE_MS) ? WMT_MAX_HDI_SETTLE_MS : (unsigned)sv;
        } else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
        else if (strcmp(argv[i], "--wait-wifi-hdi") == 0) wait_wifi_hdi = true;
    }

    if (wait_wifi_hdi) {
        /* Atom-7 P1-15: Zero-CAP_SYS_PTRACE readiness probe (wlan0 phy80211 + wifi_host &
         * wpa_host alive with OS_IPC_* threads + zero zombie wifi_manager_se + post-IPC settle).
         * Emits bootevent.dijun.wifi_hdi.ready=true (or offline sysroot sentinel) ONLY when
         * !timed_out; NEVER emits a false sentinel on timeout. */
        unsigned full_scans = 0u;
        bool wlan0_ready = false;
        bool ipc_ready = false;
        bool timed_out = false;
        unsigned w = wait_for_wifi_hdi_ready(root, timeout_ms, settle_ms, dry_run,
                                             &full_scans, &wlan0_ready, &ipc_ready, &timed_out);
        const char *sentinel_state = "skipped_timeout";
        char payload[160];
        snprintf(payload, sizeof(payload),
                 "waited_ms=%u proc_scans=%u wlan0_ready=%d ipc_ready=%d\n",
                 w, full_scans, wlan0_ready ? 1 : 0, ipc_ready ? 1 : 0);
        int s_rc = emit_wifi_hdi_ready(root, ready_file, param_sock, timed_out,
                                       payload, &sentinel_state);
        printf("DIJUN_WIFI_POST_START_READY waited_ms=%u proc_scans=%u wlan0_ready=%d ipc_ready=%d timed_out=%d sentinel=%s sentinel_rc=%d\n",
               w, full_scans, wlan0_ready ? 1 : 0, ipc_ready ? 1 : 0,
               timed_out ? 1 : 0, sentinel_state, s_rc);
        return 0;
    }

    const bool live_root = (strcmp(root, "/") == 0);
    char wmt_p[512], stpbt_p[512], btsock_p[512];
    join_w(wmt_p, sizeof(wmt_p), root, "/dev/wmtWifi");
    join_w(stpbt_p, sizeof(stpbt_p), root, "/dev/stpbt");
    join_w(btsock_p, sizeof(btsock_p), root, "/dev/unix/socket/dijun.bt.h4");

    /* Event-driven readiness check with 50->100->250->500ms backoff (ZERO unconditional sleep 3!) */
    unsigned waited_ms = 0u;
    unsigned dev_poll_ms = 50u;
    struct stat st1, st2;
    for (;;) {
        if (stat(wmt_p, &st1) == 0 && stat(stpbt_p, &st2) == 0) break;
        if (dry_run || waited_ms >= timeout_ms) break;
        unsigned rem = timeout_ms - waited_ms;
        unsigned step = (rem < dev_poll_ms) ? rem : dev_poll_ms;
        sleep_ms(step);
        waited_ms += step;
        dev_poll_ms = next_wmt_backoff_ms(dev_poll_ms);
    }

    char regdom[3] = "CN";
    bool has_reg_override = read_wifi_regdom_override(root, regdom);
    heal_wpa_supplicant_conf(root, live_root, regdom);
    copy_hostapd_coex(root, live_root);

    int nvram_rc = 0, wlan_rc = 0, bw320_rc = 0;
    if (!dry_run && live_root) {
        const char *nv_src = "/mnt/vendor/nvdata/APCFG/APRDEB/WIFI";
        struct stat nst;
        if (stat(nv_src, &nst) != 0) nv_src = "/data/local/tmp/nvdata_ro/APCFG/APRDEB/WIFI";
        if (stat(wmt_p, &st1) == 0 && stat(nv_src, &nst) == 0) {
            char *const nv_argv[] = {
                (char *)"/vendor/bin/wmt_nvram_push", (char *)nv_src, (char *)"/dev/wmtWifi", NULL
            };
            nvram_rc = run_bin(nv_argv);
        }
        if (stat(wmt_p, &st1) == 0) {
            const bool allow_net_admin = can_use_wlan_cap(12u /* CAP_NET_ADMIN */);
            const bool allow_chown = can_use_wlan_cap(0u /* CAP_CHOWN */);
            for (int r = 0; r < 3; r++) {
                char *const wl_argv_reg[] = {
                    (char *)"/vendor/bin/dijun_wlan_ctl", (char *)"on", (char *)"--regdom", regdom, NULL
                };
                char *const wl_argv_noreg[] = {
                    (char *)"/vendor/bin/dijun_wlan_ctl", (char *)"on", NULL
                };
                wlan_rc = run_bin(allow_net_admin ? wl_argv_reg : wl_argv_noreg);
                if (wlan_rc == 0 && stat("/sys/class/net/wlan0/phy80211", &nst) == 0) break;
                sleep_ms(250);
            }
            if (wlan_rc == 0 && stat("/sys/class/net/wlan0/phy80211", &nst) == 0) {
                char *const mt_320[] = {
                    (char *)"/vendor/bin/dijun_mt6639_ctl", (char *)"--ifname", (char *)"wlan0",
                    (char *)"apply-6g-320", (char *)"none", NULL
                };
                bw320_rc = run_bin(mt_320);
                /* Mod06: dynamic PS restored (no forced set-ps 0).
                 * Apply explicit wifi_regdom.conf override only when CAP_NET_ADMIN is permitted
                 * (skipped under u:r:dijun_wlan_init:s0 where system.cil neverallows net_admin). */
                if (allow_net_admin && has_reg_override && strcmp(regdom, "CN") != 0) {
                    char *const mt_reg[] = {
                        (char *)"/vendor/bin/dijun_mt6639_ctl", (char *)"--ifname",
                        (char *)"wlan0", (char *)"set-reg", regdom, NULL
                    };
                    (void)run_bin(mt_reg);
                }
            }
            char *const mt_hs[] = {
                (char *)"/vendor/bin/dijun_mt6639_ctl", (char *)"heal-hotspot-conf",
                (char *)"/data/service/el1/public/wifi/hotspot_config.conf", NULL
            };
            (void)run_bin(mt_hs);
            if (allow_chown) {
                (void)chown("/data/service/el1/public/wifi/hotspot_config.conf", 1010, 1010);
            }
            (void)chmod("/data/service/el1/public/wifi/hotspot_config.conf", 0660);
        }
    }

    /* Also wait briefly (up to 1500ms) for dijun.bt.h4 socket so fusion_host starts cleanly */
    unsigned bt_wait = 0u;
    unsigned bt_poll_ms = 50u;
    while (bt_wait < 1500u && stat(btsock_p, &st1) != 0) {
        if (dry_run) break;
        unsigned rem = 1500u - bt_wait;
        unsigned step = (rem < bt_poll_ms) ? rem : bt_poll_ms;
        sleep_ms(step);
        bt_wait += step;
        bt_poll_ms = next_wmt_backoff_ms(bt_poll_ms);
    }

    char out[256];
    int n = snprintf(out, sizeof(out),
                     "waited_ms=%u bt_wait_ms=%u nvram_rc=%d wlan_rc=%d bw320_rc=%d\n",
                     waited_ms, bt_wait, nvram_rc, wlan_rc, bw320_rc);
    /* Pre-host path must NEVER emit /dev/.dijun_wifi_hdi.ready before wifi_host starts
     * and maps chip_interface_service. Only write if caller explicitly specifies a separate path. */
    if (explicit_ready_file && strcmp(ready_file, kDefaultHdiSentinel) != 0) {
        const char *st = NULL;
        (void)write_ready_sentinel_atomic(root, ready_file, out, &st);
    }
    (void)n;
    printf("DIJUN_WMT_INIT_DONE %s", out);
    return 0;
}
#endif
