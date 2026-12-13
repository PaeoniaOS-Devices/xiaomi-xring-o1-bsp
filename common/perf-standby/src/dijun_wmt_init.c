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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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

static void heal_wpa_supplicant_conf(const char *root, bool chown_live, const char *regdom)
{
    char dir_p[512], conf_p[512], tmp_p[512];
    join_w(dir_p, sizeof(dir_p), root, "/data/service/el1/public/wifi/wpa_supplicant");
    mkdir_p(dir_p, 0770);
    if (chown_live) (void)chown(dir_p, 1010, 1010);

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
    if (chown_live) (void)chown(tmp_p, 1010, 1010);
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

    join_w(d1, sizeof(d1), root, "/data/service/el1/public/wifi/wpa_supplicant/hostapd.conf");
    join_w(d2, sizeof(d2), root, "/data/service/el1/public/wifi/wpa_supplicant/hostapd_coex.conf");
    const char *dsts[2] = { d1, d2 };
    for (int i = 0; i < 2; i++) {
        int dfd = open(dsts[i], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0660);
        if (dfd >= 0) {
            (void)!write(dfd, buf, (size_t)n);
            (void)fchmod(dfd, 0660);
            close(dfd);
            if (chown_live) (void)chown(dsts[i], 1010, 1010);
        }
    }
}

static bool proc_comm_alive(const char *root, const char *target_comm)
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
        int fd = open(cp, O_RDONLY | O_CLOEXEC);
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

#ifndef DIJUN_WMT_INIT_UNIT_TEST
int main(int argc, char **argv)
{
    const char *root = "/";
    const char *ready_file = "/data/vendor/dijun/.wlan_ready";
    unsigned timeout_ms = 3000;
    bool dry_run = false;
    bool wait_wifi_hdi = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) root = argv[++i];
        else if (strncmp(argv[i], "--sysroot=", 10) == 0) root = argv[i] + 10;
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) ready_file = argv[++i];
        else if (strncmp(argv[i], "--ready-file=", 13) == 0) ready_file = argv[i] + 13;
        else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc)
            timeout_ms = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
        else if (strcmp(argv[i], "--wait-wifi-hdi") == 0) wait_wifi_hdi = true;
    }

    if (wait_wifi_hdi) {
        /* R15: Wait until wifi_host & wpa_host are alive AND any pre-started zombie
         * wifi_manager_service has exited before init launches clean wifi_manager_service. */
        unsigned w = 0;
        while (w < timeout_ms) {
            bool wh = proc_comm_alive(root, "wifi_host");
            bool wp = proc_comm_alive(root, "wpa_host");
            bool wm = proc_comm_alive(root, "wifi_manager_se");
            if (wh && wp && !wm) break;
            if (dry_run) break;
            sleep_ms(25);
            w += 25;
        }
        printf("DIJUN_WIFI_POST_START_READY waited_ms=%u\n", w);
        return 0;
    }

    const bool live_root = (strcmp(root, "/") == 0);
    char wmt_p[512], stpbt_p[512], btsock_p[512];
    join_w(wmt_p, sizeof(wmt_p), root, "/dev/wmtWifi");
    join_w(stpbt_p, sizeof(stpbt_p), root, "/dev/stpbt");
    join_w(btsock_p, sizeof(btsock_p), root, "/dev/unix/socket/dijun.bt.h4");

    /* Event-driven 25ms readiness check (ZERO unconditional sleep 3!) */
    unsigned waited_ms = 0;
    struct stat st1, st2;
    while (waited_ms <= timeout_ms) {
        if (stat(wmt_p, &st1) == 0 && stat(stpbt_p, &st2) == 0) break;
        if (waited_ms == timeout_ms) break;
        sleep_ms(25);
        waited_ms += 25;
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
            for (int r = 0; r < 3; r++) {
                char *const wl_argv[] = {
                    (char *)"/vendor/bin/dijun_wlan_ctl", (char *)"on", (char *)"--regdom", regdom, NULL
                };
                wlan_rc = run_bin(wl_argv);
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
                 * Apply explicit wifi_regdom.conf override if provided (default is native CN). */
                if (has_reg_override && strcmp(regdom, "CN") != 0) {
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
        }
    }

    /* Also wait briefly (up to 1500ms) for dijun.bt.h4 socket so fusion_host starts cleanly */
    unsigned bt_wait = 0;
    while (bt_wait < 1500 && stat(btsock_p, &st1) != 0) {
        if (dry_run) break;
        sleep_ms(25);
        bt_wait += 25;
    }

    char rp[512], out[256];
    if (!live_root && ready_file[0] == '/') join_w(rp, sizeof(rp), root, ready_file);
    else snprintf(rp, sizeof(rp), "%s", ready_file);
    int fd = open(rp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    int n = snprintf(out, sizeof(out),
                     "waited_ms=%u bt_wait_ms=%u nvram_rc=%d wlan_rc=%d bw320_rc=%d\n",
                     waited_ms, bt_wait, nvram_rc, wlan_rc, bw320_rc);
    if (fd >= 0) {
        if (n > 0) (void)!write(fd, out, (size_t)n);
        (void)fchmod(fd, 0644);
        close(fd);
    }
    printf("DIJUN_WMT_INIT_DONE %s", out);
    return 0;
}
#endif
