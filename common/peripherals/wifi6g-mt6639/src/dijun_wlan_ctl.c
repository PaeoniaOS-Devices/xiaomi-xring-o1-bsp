/* SPDX-License-Identifier: Apache-2.0
 * dijun_wlan_ctl.c - Pure musl MT6639 /dev/wmtWifi interface materializer
 * & nl80211 Wi-Fi 7 (6GHz / 320MHz / EHT) verifier for HarmonyOS NEXT 7.0.
 *
 * Archived into main repo from phase2-mt6639-wireless-20261118/userspace/wifi/dijun_wlan_ctl.c
 * and hardened for Mod06 closure:
 *   1. Under MT6639 CFG_SUPPORT_PERSIST_NETDEV=1, both /sys/class/net/wlan0 and
 *      /sys/class/net/wlan0/phy80211 persist across wmtWifi='0' (gl_init.c:8981).
 *   2. During wmtWifi='1' bringup, RC platform device ce400000.pcie binds ~457ms
 *      BEFORE PCIe EP 0001:01:00.0 binds to wlan_drv_gen4m_eap_6639.
 *   3. sysfs_iface_hw_online() checks <sysfs_net>/<ifname>/phy80211,
 *      <pcie_dev>/driver (when <pcie_dev> exists), AND a bound PCI BDF entry under
 *      <pci_drv> (/sys/bus/pci/drivers/wlan_drv_gen4m_eap_6639) to eliminate both
 *      persistNetdev=1 false-ready and the 457ms RC-before-EP race.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "wifi_caps_v134.h"

#define DIJUN_DEFAULT_PCIE_DEV "/sys/devices/platform/soc/ce400000.pcie"
#define DIJUN_DEFAULT_PCI_DRV  "/sys/bus/pci/drivers/wlan_drv_gen4m_eap_6639"
#define DIJUN_WLAN_MAX_TIMEOUT_MS 60000U

static void sleep_ms(unsigned int ms)
{
    if (ms == 0U) {
        return;
    }
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static int is_hex_char(char c)
{
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* Match Linux sysfs PCI BDF name strictly: DDDD:BB:DD.F (4..8 hex domain, func 0..7).
 * Rejects control files (bind/unbind/module/new_id/remove_id/uevent) and port services
 * like 0001:00:00.0:pcie001. */
static int is_pci_bdf_name(const char *s)
{
    if (!s || !s[0]) {
        return 0;
    }
    size_t i = 0U;
    while (is_hex_char(s[i])) {
        i++;
        if (i > 8U) {
            return 0;
        }
    }
    if (i < 4U || s[i] != ':') {
        return 0;
    }
    i++;
    if (!is_hex_char(s[i]) || !is_hex_char(s[i + 1U]) || s[i + 2U] != ':') {
        return 0;
    }
    i += 3U;
    if (!is_hex_char(s[i]) || !is_hex_char(s[i + 1U]) || s[i + 2U] != '.') {
        return 0;
    }
    i += 3U;
    if (s[i] < '0' || s[i] > '7' || s[i + 1U] != '\0') {
        return 0;
    }
    return 1;
}

static int pci_drv_has_bound_ep(const char *pci_drv)
{
    if (!pci_drv || !pci_drv[0]) {
        return 0;
    }
    DIR *d = opendir(pci_drv);
    if (!d) {
        return 0;
    }
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!is_pci_bdf_name(de->d_name)) {
            continue;
        }
        char ep_path[512];
        int n = snprintf(ep_path, sizeof(ep_path), "%s/%s", pci_drv, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(ep_path)) {
            continue;
        }
        struct stat st;
        if (lstat(ep_path, &st) == 0 && (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode))) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int valid_iface_token(const char *ifname)
{
    if (!ifname || !ifname[0] || strcmp(ifname, ".") == 0 || strcmp(ifname, "..") == 0) {
        return 0;
    }
    size_t len = 0U;
    for (const char *p = ifname; *p; ++p, ++len) {
        unsigned char c = (unsigned char)*p;
        if (c == '/' || c <= 0x20U || c >= 0x7FU || len >= 15U) {
            return 0;
        }
    }
    return 1;
}

static int is_default_pcie_path(const char *path)
{
    if (!path) {
        return 0;
    }
    size_t len = strlen(path);
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }
    size_t def_len = sizeof(DIJUN_DEFAULT_PCIE_DEV) - 1U;
    return (len == def_len && memcmp(path, DIJUN_DEFAULT_PCIE_DEV, def_len) == 0) ? 1 : 0;
}

/* Check <sysfs_root>/<ifname>/phy80211, <pcie_dev>/driver (when <pcie_dev> exists),
 * and PCIe EP binding under <pci_drv> (when explicitly requested or on real ce400000.pcie). */
static int sysfs_iface_hw_online(const char *sysfs_root, const char *ifname,
                                 const char *pcie_dev, const char *pci_drv,
                                 int pci_drv_explicit)
{
    if (!sysfs_root || !sysfs_root[0] || !valid_iface_token(ifname)) {
        return 0;
    }
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s/phy80211", sysfs_root, ifname);
    if (n <= 0 || (size_t)n >= sizeof(path) || access(path, F_OK) != 0) {
        return 0;
    }
    int pcie_exists = (pcie_dev && pcie_dev[0] && access(pcie_dev, F_OK) == 0);
    if (pcie_exists) {
        n = snprintf(path, sizeof(path), "%s/driver", pcie_dev);
        if (n <= 0 || (size_t)n >= sizeof(path) || access(path, F_OK) != 0) {
            return 0;
        }
    }
    int is_default_pcie = is_default_pcie_path(pcie_dev);
    int need_ep = pci_drv_explicit ||
                  (is_default_pcie &&
                   (pcie_exists || (pci_drv && pci_drv[0] && access(pci_drv, F_OK) == 0)));
    if (need_ep && !pci_drv_has_bound_ep(pci_drv)) {
        return 0;
    }
    return 1;
}

static int write_wmt_wifi(const char *wmt_dev, char state_ch)
{
    int fd = -1;
    do {
        fd = open(wmt_dev, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        fprintf(stderr, "[ERR] open(%s) failed: %s\n", wmt_dev, strerror(errno));
        return -errno;
    }
    ssize_t nw = -1;
    do {
        nw = write(fd, &state_ch, 1);
    } while (nw < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (nw != 1) {
        fprintf(stderr, "[ERR] write(%s, '%c') failed: %s\n",
                wmt_dev, state_ch, strerror(nw < 0 ? saved : EIO));
        return nw < 0 ? -saved : -EIO;
    }
    return 0;
}

static int print_caps(const char *ifname)
{
    struct ShengWifiCaps caps;
    int rc = ShengReadWifiCaps(ifname, &caps);
    if (rc != 0) {
        fprintf(stderr, "[WARN] ShengReadWifiCaps(%s) returned %d (%s)\n",
                ifname, rc, strerror(-rc));
        return rc;
    }
    printf("wlan_iface=%s ifindex=%u wiphy=%u records=%u he=%u eht=%u "
           "eht_320mhz_6g=%u ch2g=%u ch5g=%u ch6g=%u mcs_zero_quirk=%u category_mask=%u\n",
           ifname, caps.ifindex, caps.wiphy, caps.records, caps.he, caps.eht,
           caps.eht_320mhz_6g, caps.ch_2g_enabled, caps.ch_5g_enabled,
           caps.ch_6g_enabled, caps.mt6639_mcs_zero_quirk_seen, caps.mask);
    return 0;
}

static int parse_timeout_ms(const char *s, unsigned int *out_ms)
{
    if (!s || s[0] < '0' || s[0] > '9' || !out_ms) {
        return -EINVAL;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -EINVAL;
    }
    if (v > (unsigned long)DIJUN_WLAN_MAX_TIMEOUT_MS) {
        v = (unsigned long)DIJUN_WLAN_MAX_TIMEOUT_MS;
    }
    *out_ms = (unsigned int)v;
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s <on|off|status> [--wmt /dev/wmtWifi] [--ifname wlan0] "
            "[--sysfs-net /sys/class/net] [--pcie-dev %s] [--pci-drv %s] "
            "[--regdom CN] [--timeout-ms 4000]\n",
            prog, DIJUN_DEFAULT_PCIE_DEV, DIJUN_DEFAULT_PCI_DRV);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0) {
        usage(argv[0]);
        return 0;
    }
    const char *wmt_dev = "/dev/wmtWifi";
    const char *ifname = "wlan0";
    const char *sysfs_net = "/sys/class/net";
    const char *env_pcie = getenv("DIJUN_WLAN_PCIE_DEV");
    const char *pcie_dev = (env_pcie && env_pcie[0]) ? env_pcie : DIJUN_DEFAULT_PCIE_DEV;
    const char *env_pci_drv = getenv("DIJUN_WLAN_PCI_DRV");
    int pci_drv_explicit = (env_pci_drv && env_pci_drv[0]) ? 1 : 0;
    const char *pci_drv = pci_drv_explicit ? env_pci_drv : DIJUN_DEFAULT_PCI_DRV;
    const char *regdom = NULL;
    unsigned int timeout_ms = 4000U;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--wmt") == 0 && i + 1 < argc) {
            wmt_dev = argv[++i];
            if (!wmt_dev[0]) {
                fprintf(stderr, "[ERR] Empty --wmt path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--ifname") == 0 && i + 1 < argc) {
            ifname = argv[++i];
        } else if (strcmp(argv[i], "--sysfs-net") == 0 && i + 1 < argc) {
            sysfs_net = argv[++i];
            if (!sysfs_net[0]) {
                fprintf(stderr, "[ERR] Empty --sysfs-net path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--pcie-dev") == 0 && i + 1 < argc) {
            pcie_dev = argv[++i];
            if (!pcie_dev[0]) {
                fprintf(stderr, "[ERR] Empty --pcie-dev path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--pci-drv") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            if (!val[0]) {
                fprintf(stderr, "[ERR] Empty --pci-drv path\n");
                return 2;
            }
            pci_drv = val;
            pci_drv_explicit = 1;
        } else if (strcmp(argv[i], "--regdom") == 0 && i + 1 < argc) {
            regdom = argv[++i];
            if (!regdom[0]) {
                fprintf(stderr, "[ERR] Empty --regdom value\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (parse_timeout_ms(argv[++i], &timeout_ms) != 0) {
                fprintf(stderr, "[ERR] Invalid --timeout-ms value: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "[ERR] Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (strcmp(cmd, "on") == 0) {
        if (!valid_iface_token(ifname)) {
            fprintf(stderr, "[ERR] Invalid --ifname value\n");
            return 2;
        }
        if (!sysfs_iface_hw_online(sysfs_net, ifname, pcie_dev, pci_drv, pci_drv_explicit)) {
            int rc = write_wmt_wifi(wmt_dev, '1');
            if (rc != 0) {
                return 1;
            }
        }
        unsigned int waited = 0U;
        while (!sysfs_iface_hw_online(sysfs_net, ifname, pcie_dev, pci_drv, pci_drv_explicit) &&
               waited < timeout_ms) {
            unsigned int rem = timeout_ms - waited;
            unsigned int step = (rem < 25U) ? rem : 25U;
            sleep_ms(step);
            waited += step;
        }
        if (!sysfs_iface_hw_online(sysfs_net, ifname, pcie_dev, pci_drv, pci_drv_explicit)) {
            fprintf(stderr, "[ERR] %s/%s (phy80211+pcie driver+ep) did not attach within %u ms\n",
                    sysfs_net, ifname, timeout_ms);
            return 1;
        }
        if (regdom && *regdom) {
            int rrc = ShengSetRegDom(regdom);
            if (rrc != 0) {
                fprintf(stderr, "[WARN] ShengSetRegDom(%s) returned %d\n", regdom, rrc);
            }
        }
        (void)print_caps(ifname);
        return 0;
    }

    if (strcmp(cmd, "off") == 0) {
        return write_wmt_wifi(wmt_dev, '0') == 0 ? 0 : 1;
    }

    if (strcmp(cmd, "status") == 0) {
        if (!valid_iface_token(ifname)) {
            fprintf(stderr, "[ERR] Invalid --ifname value\n");
            return 2;
        }
        return print_caps(ifname) == 0 ? 0 : 1;
    }

    usage(argv[0]);
    return 2;
}
