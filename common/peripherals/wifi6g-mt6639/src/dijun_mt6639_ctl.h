/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mt6639_ctl.h - Pure static/OHOS-musl AArch64 MT6639 runtime ioctl(0x89F1) + nl80211
 * control & telemetry tool for HarmonyOS NEXT (.115) on Xiaomi 15S Pro (dijun).
 *
 * Track 5 (w49b-t5-wifi320-loc-ril):
 *   - Full-blood 6GHz 320MHz (Sta6gBw=6, 5764.8 Mbps) + 5GHz 160MHz (Sta5gBw=3)
 *   - OS4-aligned RegPwrLmtMin=12, DisallowP2PAcs6G=1, DbdcMode=1, PowerSave=0
 *   - Purged dead SET_6G_PWR_MODE (-95) from startup/hotspot profiles and dead ConcurrentApSta
 *   - Persistent ap0 (NL80211_IFTYPE_AP) materialization via NL80211_CMD_NEW_INTERFACE
 *   - Emergency CN regdom switch (set-reg CN) for 2.4GHz Ch12/13 IoT compatibility
 */
#ifndef DIJUN_MT6639_CTL_H
#define DIJUN_MT6639_CTL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_MT6639_BUILD_TAG "m4-q0a-wifi6g-ap-20261210"
#define DIJUN_MT6639_DEFAULT_AP_IFACE "wlan1"
#define DIJUN_MT6639_HOTSPOT_CONF_PATH "/data/service/el1/public/wifi/hotspot_config.conf"

/* SIOCDEVPRIVATE + 1 handled by wlanDoIOCTL @ 0x141614 -> priv_support_driver_cmd */
#define DIJUN_MT6639_IOCTL_PRIV_CMD    0x89F1UL

/* WEXT IOCTL_GET_DRIVER (SIOCIWFIRSTPRIV + 15) handled via wext_handler_def -> priv_set_driver()
 * with kernel IW_PRIV_GET_BUF_SIZE = 2047 B (4x larger than 0x89F1 PRIV_CMD_SIZE = 512 B). */
#define DIJUN_MT6639_IOCTL_WEXT_DRIVER 0x8BEFUL
#define DIJUN_MT6639_WEXT_SET_MAX      2000U
#define DIJUN_MT6639_WEXT_GET_MAX      2047U

/* Exact 520-byte ABI verified in priv_support_driver_cmd @ 0x1baac4..0x1bacb4
 * (stock & self-built wlan_drv_gen4m_eap_6639.ko both copy 0x208 bytes and reject total_len > 512). */
#define DIJUN_MT6639_PRIV_BUF_LEN 512

/* Enlarged heap receive buffer for show-mld multi-BSS dumps (avoids 512 B truncation & stack bloat). */
#define DIJUN_MT6639_MLD_BUF_LEN  8192U

struct mt6639_priv_driver_cmd {
    char buf[DIJUN_MT6639_PRIV_BUF_LEN];
    int32_t used_len;
    int32_t total_len;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct mt6639_priv_driver_cmd) == 520,
               "mt6639_priv_driver_cmd must be exactly 520 bytes");
_Static_assert(offsetof(struct mt6639_priv_driver_cmd, used_len) == 512,
               "used_len must be at offset 512");
_Static_assert(offsetof(struct mt6639_priv_driver_cmd, total_len) == 516,
               "total_len must be at offset 516");
#endif

/* Exact ENUM_MAX_BANDWIDTH_SETTING from wlan_drv_gen4m_eap_6639.ko .rodata+0xbeaa0 */
enum mt6639_max_bw_setting {
    MT6639_MAX_BW_20MHZ     = 0,
    MT6639_MAX_BW_40MHZ     = 1,
    MT6639_MAX_BW_80MHZ     = 2,
    MT6639_MAX_BW_160MHZ    = 3,
    MT6639_MAX_BW_80_80_MHZ = 4,
    MT6639_MAX_BW_320_1MHZ  = 5,
    MT6639_MAX_BW_320_2MHZ  = 6,
    MT6639_MAX_BW_UNKNOWN   = 7
};

/* Active MLD channel width encoding from show-mld (WIDTH=2 -> 160M, WIDTH=4 -> 320-1, WIDTH=5 -> 320-2) */
enum mt6639_chan_width {
    MT6639_CW_20_OR_40MHZ = 0,
    MT6639_CW_80MHZ       = 1,
    MT6639_CW_160MHZ      = 2,
    MT6639_CW_80P80MHZ    = 3,
    MT6639_CW_320_1MHZ    = 4,
    MT6639_CW_320_2MHZ    = 5,
    MT6639_CW_UNKNOWN     = 255
};

struct mt6639_mld_summary {
    int valid;
    int primary_channel;
    int width_code;
    int s1;
    int s2;
    char raw[DIJUN_MT6639_MLD_BUF_LEN];
};

struct mt6639_nl_caps {
    uint32_t ifindex;
    uint32_t wiphy;
    uint32_t records;
    uint32_t he;
    uint32_t eht;
    uint32_t static_eht_320mhz_6g;
    uint32_t ch_2g_enabled;
    uint32_t ch_5g_enabled;
    uint32_t ch_6g_enabled;
    uint32_t mt6639_mcs_zero_quirk;
    uint32_t iface_freq_mhz;
    uint32_t iface_chan_width;
    uint32_t iface_center_freq1;
};

struct mt6639_nl_station {
    int connected;
    int32_t signal_dbm;
    uint32_t tx_bitrate_100kbps;
    uint32_t rx_bitrate_100kbps;
    uint32_t tx_packets;
    uint32_t rx_packets;
    uint32_t tx_retries;
    uint32_t tx_failed;
    uint32_t rx_drop_misc;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
};

/* Pluggable transport for offline ASan+UBSan+LSan & TSan host testing */
struct mt6639_transport {
    void *ctx;
    int (*priv_ioctl)(void *ctx, const char *ifname, struct mt6639_priv_driver_cmd *cmd);
    uint32_t (*nametoindex)(void *ctx, const char *ifname);
    int (*open_nl)(void *ctx);
    void (*close_nl)(void *ctx, int fd);
    int (*send_nl)(void *ctx, int fd, const void *buf, size_t len);
    int (*recv_nl)(void *ctx, int fd, void *buf, size_t cap);
    int (*wext_driver_ioctl)(void *ctx,
                             const char *ifname,
                             const char *cmd_str,
                             char *resp_buf,
                             size_t resp_cap,
                             size_t *out_len);
    /* Optional M4-P0-3 capability/domain probe hook for offline mock testing.
     * NULL keeps existing mock transport behavior; non-NULL returns 1 if
     * best-effort nl80211 CAP_NET_ADMIN ops (e.g. REQ_SET_REG) are allowed,
     * 0 to skip without issuing guaranteed-EPERM/neverallow netlink calls. */
    int (*can_nl_net_admin)(void *ctx);
};

/* M4-P0-3: Zero-escalation domain/capability guards for nl80211 CAP_NET_ADMIN & CAP_CHOWN ops.
 * Stock system.cil neverallows CAP_NET_ADMIN (bit 12) and CAP_CHOWN (bit 0) for
 * u:r:dijun_wlan_init:s0; skipping redundant best-effort netlink/chown calls eliminates
 * Day-0 Enforcing=1 AVCs without affecting wifi_host or wlan_drv_gen4m_eap_6639.ko 6GHz 320MHz. */
int mt6639_parse_cap_eff_hex(const char *status_buf, uint64_t *out_mask);
int mt6639_is_restricted_wlan_init_domain(const char *attr_path);
int mt6639_has_effective_cap(const char *status_path, unsigned cap_bit);
int mt6639_has_effective_net_admin(const char *status_path);
int mt6639_can_use_wlan_cap(const char *attr_path, const char *status_path, unsigned cap_bit);
int mt6639_can_nl_set_regdom(const char *attr_path, const char *status_path);

/* Convert human BW token ("160", "320", "320-1", "320-2", "80", "40", "20", "0".."6") */
int mt6639_parse_bw_arg(const char *arg, int *bw_enum_out);
const char *mt6639_bw_enum_name(int bw_enum);
const char *mt6639_cw_code_name(int cw_code);
const char *mt6639_nl_chan_width_name(uint32_t nl_cw);

/* Parse numeric value from GET_CFG reply (e.g. "Sta6gBw = 0x3" or "3" or "0x6") */
int mt6639_parse_cfg_reply_int(const char *reply, long *val_out);

/* Parse CHANNEL/WIDTH/S1/S2 from show-mld output */
int mt6639_parse_mld_summary(const char *raw, struct mt6639_mld_summary *out);

/* Core ioctl(0x89F1) operations (transport == NULL uses real kernel ioctl) */
int mt6639_exec_priv_cmd(const struct mt6639_transport *tr,
                         const char *ifname,
                         const char *cmd_str,
                         char *resp_out,
                         size_t resp_cap,
                         int32_t *used_len_out);

/* Execute driver command over WEXT IOCTL_GET_DRIVER (0x8BEF, 2047 B kernel reply buffer). */
int mt6639_exec_wext_driver_cmd(const struct mt6639_transport *tr,
                                const char *ifname,
                                const char *cmd_str,
                                char *resp_out,
                                size_t resp_cap,
                                size_t *out_len);

int mt6639_get_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   char *resp_out,
                   size_t resp_cap,
                   long *parsed_val_out);

int mt6639_set_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   const char *val,
                   char *resp_out,
                   size_t resp_cap);

int mt6639_reload_cfg(const struct mt6639_transport *tr,
                      const char *ifname,
                      char *resp_out,
                      size_t resp_cap);

int mt6639_lock_6g_bw(const struct mt6639_transport *tr,
                      const char *ifname,
                      int bw_enum,
                      long *readback_out,
                      char *resp_out,
                      size_t resp_cap);

int mt6639_show_mld(const struct mt6639_transport *tr,
                    const char *ifname,
                    unsigned int idx,
                    struct mt6639_mld_summary *out);

int mt6639_set_6g_pwr_mode(const struct mt6639_transport *tr,
                           const char *ifname,
                           unsigned int mode,
                           char *resp_out,
                           size_t resp_cap);

/* Track 5: Full-blood 6GHz 320MHz + 5GHz 160MHz OS4-aligned runtime profile
 * (Sta6gBw=6, Sta5gBw=3, RegPwrLmtMin=12, DisallowP2PAcs6G=1, DbdcMode=1, PowerSave=0,
 *  TWTRequester=0, reload=1, nl80211 CAM + regdom=US; zero SET_6G_PWR_MODE -95!) */
struct mt6639_6g320_result {
    long sta6g_bw_readback;
    long sta5g_bw_readback;
    int applied_steps;
    int ap0_ready;
};

int mt6639_apply_6g_320_profile(const struct mt6639_transport *tr,
                                const char *ifname,
                                const char *ap_ifname,
                                struct mt6639_6g320_result *out);

/* Pure nl80211 operations (zero iw dependency) */
int mt6639_nl_read_caps(const struct mt6639_transport *tr,
                        const char *ifname,
                        struct mt6639_nl_caps *caps_out);

int mt6639_nl_get_station(const struct mt6639_transport *tr,
                          const char *ifname,
                          struct mt6639_nl_station *sta_out);

int mt6639_nl_set_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int enable_ps);

int mt6639_nl_get_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int *ps_enabled_out);

int mt6639_nl_set_regdom(const struct mt6639_transport *tr,
                         const char *alpha2);

int mt6639_nl_get_regdom(const struct mt6639_transport *tr,
                         char alpha2_out[3]);

/* Idempotently create persistent virtual AP interface (default "ap0", NL80211_IFTYPE_AP=3)
 * on the same wiphy as phy_ifname ("wlan0") via NL80211_CMD_NEW_INTERFACE. */
int mt6639_nl_ensure_ap_iface(const struct mt6639_transport *tr,
                              const char *phy_ifname,
                              const char *ap_ifname,
                              uint32_t *ap_ifindex_out);

/* Track 5 Hotspot profiles:
 *   0 = 5GHz standalone default (Ch149 80MHz HE, country_code=US, ieee80211h=0)
 *   1 = 6GHz Wi-Fi 7 EHT optional (160/320MHz, DisallowBand6G=0, ApEHT=1, Sta6gBw=6)
 *   2 = Dual-RF DBDC Concurrent STA+AP (5G/6G wlan0 STA + 2.4GHz Ch6 ap0 HE, DbdcMode=1, zero ConcurrentApSta) */
enum mt6639_hotspot_profile {
    MT6639_HOTSPOT_5G_DEFAULT = 0,
    MT6639_HOTSPOT_6G_EHT     = 1,
    MT6639_HOTSPOT_WIFI_RELAY = 2,
};

struct mt6639_hotspot_result {
    int profile;
    int applied_steps;
    int dual_rf_concurrent;
    int eht_enabled;
    int disallow_band_6g;
    int dbdc_mode;
    int ap_bw_enum;
    int ap_band_2g_coex;
};

int mt6639_parse_hotspot_profile(const char *arg, int *profile_out);
const char *mt6639_hotspot_profile_name(int profile);
int mt6639_apply_hotspot_profile(const struct mt6639_transport *tr,
                                 const char *ifname,
                                 int profile,
                                 struct mt6639_hotspot_result *out);

/* Track 4: Idempotently validate or atomically heal
 * /data/service/el1/public/wifi/hotspot_config.conf so wifi_manager_service
 * never starts with fs.exists() failure or preSharedKey_len == 0, while
 * strictly preserving any user-customized HUKS-encrypted configuration. */
int mt6639_heal_hotspot_config(const char *conf_path,
                               const char *default_ssid,
                               const char *default_psk,
                               int *healed_out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MT6639_CTL_H */
