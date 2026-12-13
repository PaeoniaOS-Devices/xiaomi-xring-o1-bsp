/* SPDX-License-Identifier: Apache-2.0
 * wifi_caps_v134.h - Pure musl nl80211 Wi-Fi 7 (HE / EHT / 6GHz / 320MHz)
 * capability and power-save helper interface for dijun (XRING O1 / MT6639).
 *
 * Archived into main repo from phase2/w42 userspace shim lineage (Mod06 WS-A).
 */
#ifndef SHENG_WIFI_CAPS_V134_H
#define SHENG_WIFI_CAPS_V134_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ShengWifiCaps {
    uint32_t ifindex;
    uint32_t wiphy;
    unsigned he;
    unsigned eht;
    unsigned records;
    unsigned mask;
    /* Extended telemetry for MT6639 6GHz / 320MHz verification */
    unsigned ch_2g_enabled;
    unsigned ch_5g_enabled;
    unsigned ch_6g_enabled;
    unsigned eht_320mhz_6g;
    unsigned mt6639_mcs_zero_quirk_seen;
};

/* Test hook for offline host sanitizer unit tests (NULL in production -> real AF_NETLINK) */
typedef struct {
    int      (*open_nl)(void *ctx);
    int      (*send_nl)(void *ctx, int fd, const void *buf, size_t len);
    int      (*recv_nl)(void *ctx, int fd, void *buf, size_t cap);
    void     (*close_nl)(void *ctx, int fd);
    uint32_t (*nametoindex)(void *ctx, const char *ifname);
    void     *ctx;
} ShengNlTransport;

void ShengSetNlTransportForTest(const ShengNlTransport *transport);

int ShengReadWifiCaps(const char *ifname, struct ShengWifiCaps *caps);
int ShengSetPowerSave(const char *ifname, int enable_ps);
int ShengGetPowerSave(const char *ifname, int *ps_enabled_out);
int ShengSetRegDom(const char *alpha2);

#ifdef __cplusplus
}
#endif

#endif /* SHENG_WIFI_CAPS_V134_H */
