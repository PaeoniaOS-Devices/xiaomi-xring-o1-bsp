/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mt6639_ctl_main.c - CLI entrypoint for MT6639 zero-rmmod runtime control.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dijun_mt6639_ctl.h"

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "dijun_mt6639_ctl (%s) - Zero-rmmod MT6639 ioctl(0x89F1) + nl80211 tool\n"
            "Usage: %s [--ifname wlan0] <command> [args...]\n"
            "Commands:\n"
            "  status                       Dump live GET_CFG + show-mld + nl80211 station/ps/regdom\n"
            "  apply-6g-320 [wlan1|none]    Apply full-blood 6GHz 320MHz (Sta6gBw=6) + 5GHz 160MHz\n"
            "  ensure-ap [wlan1]            Create concurrent virtual AP interface via nl80211\n"
            "  heal-hotspot-conf [path]     Validate or atomically heal hotspot_config.conf (zero psk_len=0)\n"
            "  get-cfg <key>                Query driver RAM config via ioctl(0x89F1) GET_CFG\n"
            "  set-cfg <key> <val>          Update driver RAM config + FW via SET_CFG\n"
            "  reload-cfg                   Live reload /vendor/firmware/wifi.cfg via SET_CFG reload 1\n"
            "  lock-6g-bw <160|320|80|...>  Set Sta6gBw (160->3, 320-1->5, 320->6) + verify GET_CFG\n"
            "  show-mld [idx]               Dump MLD link table (default idx=255) & decode WIDTH\n"
            "  stat                         Dump driver STAT counters\n"
            "  sta-stats                    Dump driver GET_STA_STATISTICS counters\n"
            "  nvram-status                 Query SUPPORT_NVRAM calibration status\n"
            "  hotspot-profile <5g|6g-eht|relay|coex2g> Configure AP/dual-RF hotspot profile + reload\n"
            "  set-ps <0|1>                 Set nl80211 power save (0=CAM off, 1=on)\n"
            "  get-ps                       Query nl80211 power save state\n"
            "  set-reg <US|CN|...>          Set regulatory domain via NL80211_CMD_REQ_SET_REG\n"
            "  get-reg                      Query active regulatory domain alpha2\n"
            "  raw <driver_cmd...>          Send raw string over MT6639 ioctl(0x89F1)\n"
            "  --version                    Print build tag\n",
            DIJUN_MT6639_BUILD_TAG, prog);
}

static int cmd_status(const char *ifname)
{
    struct mt6639_nl_caps caps;
    struct mt6639_nl_station sta;
    char reg_cc[3] = "--";
    int ps = -1;
    long sta6g_bw = -1, sta5g_bw = -1, ps_cfg = -1, dis_6g = -1, twt_req = -1, rx_ba = -1;
    char resp[DIJUN_MT6639_PRIV_BUF_LEN];

    printf("build_tag=%s ifname=%s\n", DIJUN_MT6639_BUILD_TAG, ifname);

    int rc_caps = mt6639_nl_read_caps(NULL, ifname, &caps);
    if (rc_caps == 0) {
        printf("nl80211_wiphy: ifindex=%u wiphy=%u he=%u eht=%u "
               "static_eht_320mhz_6g=%u ch2g=%u ch5g=%u ch6g=%u mcs_zero_quirk=%u\n",
               caps.ifindex, caps.wiphy, caps.he, caps.eht,
               caps.static_eht_320mhz_6g, caps.ch_2g_enabled,
               caps.ch_5g_enabled, caps.ch_6g_enabled, caps.mt6639_mcs_zero_quirk);
        printf("nl80211_iface: freq_mhz=%u chan_width=%u(%s) center_freq1=%u\n",
               caps.iface_freq_mhz, caps.iface_chan_width,
               mt6639_nl_chan_width_name(caps.iface_chan_width),
               caps.iface_center_freq1);
    } else {
        printf("nl80211_wiphy: err=%d(%s)\n", rc_caps, strerror(-rc_caps));
    }

    if (mt6639_nl_get_regdom(NULL, reg_cc) == 0) {
        printf("nl80211_regdom: country=%s\n", reg_cc);
    } else {
        printf("nl80211_regdom: country=UNKNOWN\n");
    }

    if (mt6639_nl_get_power_save(NULL, ifname, &ps) == 0) {
        printf("nl80211_ps: enabled=%d (%s)\n", ps, ps ? "PS_ON" : "CAM_OFF");
    } else {
        printf("nl80211_ps: enabled=UNKNOWN\n");
    }

    if (mt6639_nl_get_station(NULL, ifname, &sta) == 0 && sta.connected) {
        printf("nl80211_station: connected=1 signal_dbm=%d "
               "tx_mbps=%u.%u rx_mbps=%u.%u tx_pkts=%u rx_pkts=%u "
               "tx_retries=%u tx_failed=%u rx_drop=%u tx_bytes=%llu rx_bytes=%llu\n",
               sta.signal_dbm,
               sta.tx_bitrate_100kbps / 10U, sta.tx_bitrate_100kbps % 10U,
               sta.rx_bitrate_100kbps / 10U, sta.rx_bitrate_100kbps % 10U,
               sta.tx_packets, sta.rx_packets, sta.tx_retries, sta.tx_failed,
               sta.rx_drop_misc,
               (unsigned long long)sta.tx_bytes, (unsigned long long)sta.rx_bytes);
    } else {
        printf("nl80211_station: connected=0\n");
    }

    if (mt6639_get_cfg(NULL, ifname, "Sta6gBw", resp, sizeof(resp), &sta6g_bw) == 0) {
        printf("driver_cfg: Sta6gBw=%ld(%s) raw=[%s]\n",
               sta6g_bw, mt6639_bw_enum_name((int)sta6g_bw), resp);
    } else {
        printf("driver_cfg: Sta6gBw=ERR\n");
    }
    if (mt6639_get_cfg(NULL, ifname, "Sta5gBw", resp, sizeof(resp), &sta5g_bw) == 0) {
        printf("driver_cfg: Sta5gBw=%ld(%s)\n", sta5g_bw, mt6639_bw_enum_name((int)sta5g_bw));
    }
    if (mt6639_get_cfg(NULL, ifname, "PowerSave", resp, sizeof(resp), &ps_cfg) == 0) {
        printf("driver_cfg: PowerSave=%ld\n", ps_cfg);
    }
    if (mt6639_get_cfg(NULL, ifname, "DisallowBand6G", resp, sizeof(resp), &dis_6g) == 0) {
        printf("driver_cfg: DisallowBand6G=%ld\n", dis_6g);
    }
    if (mt6639_get_cfg(NULL, ifname, "TWTRequester", resp, sizeof(resp), &twt_req) == 0) {
        printf("driver_cfg: TWTRequester=%ld\n", twt_req);
    }
    if (mt6639_get_cfg(NULL, ifname, "RxEhtBaSize", resp, sizeof(resp), &rx_ba) == 0) {
        printf("driver_cfg: RxEhtBaSize=%ld\n", rx_ba);
    }

    struct mt6639_mld_summary *mld = (struct mt6639_mld_summary *)calloc(1U, sizeof(*mld));
    if (mld && mt6639_show_mld(NULL, ifname, 255U, mld) == 0) {
        printf("driver_mld: valid=%d ch=%d width=%d(%s) s1=%d s2=%d\n",
               mld->valid, mld->primary_channel, mld->width_code,
               mt6639_cw_code_name(mld->width_code), mld->s1, mld->s2);
    } else {
        printf("driver_mld: err\n");
    }
    free(mld);

    if (mt6639_exec_priv_cmd(NULL, ifname, "SUPPORT_NVRAM", resp, sizeof(resp), NULL) == 0) {
        printf("driver_nvram: %s\n", resp);
    }
    return (rc_caps == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *ifname = "wlan0";
    int idx = 1;

    while (idx < argc) {
        if (strcmp(argv[idx], "--ifname") == 0 && idx + 1 < argc) {
            ifname = argv[idx + 1];
            idx += 2;
        } else if (strcmp(argv[idx], "-h") == 0 || strcmp(argv[idx], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[idx], "--version") == 0) {
            printf("%s\n", DIJUN_MT6639_BUILD_TAG);
            return 0;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    const char *cmd = argv[idx++];
    char resp[DIJUN_MT6639_PRIV_BUF_LEN];
    resp[0] = '\0';

    if (strcmp(cmd, "status") == 0) {
        return cmd_status(ifname);
    }
    if (strcmp(cmd, "apply-6g-320") == 0) {
        const char *ap_if = (idx < argc) ? argv[idx] : "none";
        struct mt6639_6g320_result r320;
        int rc = mt6639_apply_6g_320_profile(NULL, ifname, ap_if, &r320);
        if (rc != 0) {
            fprintf(stderr, "ERROR: apply-6g-320 failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("APPLY_6G_320 ok Sta6gBw=%ld Sta5gBw=%ld steps=%d ap_ready=%d\n",
               r320.sta6g_bw_readback, r320.sta5g_bw_readback,
               r320.applied_steps, r320.ap0_ready);
        return 0;
    }
    if (strcmp(cmd, "ensure-ap") == 0) {
        const char *ap_if = (idx < argc) ? argv[idx] : DIJUN_MT6639_DEFAULT_AP_IFACE;
        uint32_t ap_idx = 0;
        int rc = mt6639_nl_ensure_ap_iface(NULL, ifname, ap_if, &ap_idx);
        if (rc != 0) {
            fprintf(stderr, "ERROR: ensure-ap %s (phy=%s) failed: %d (%s)\n",
                    ap_if, ifname, rc, strerror(-rc));
            return 1;
        }
        printf("ENSURE_AP ok ap_ifname=%s ifindex=%u\n", ap_if, ap_idx);
        return 0;
    }
    if (strcmp(cmd, "heal-hotspot-conf") == 0) {
        const char *conf_p = (idx < argc) ? argv[idx] : DIJUN_MT6639_HOTSPOT_CONF_PATH;
        int healed = 0;
        int rc = mt6639_heal_hotspot_config(conf_p, NULL, NULL, &healed);
        if (rc != 0) {
            fprintf(stderr, "ERROR: heal-hotspot-conf %s failed: %d (%s)\n",
                    conf_p, rc, strerror(-rc));
            return 1;
        }
        printf("HEAL_HOTSPOT_CONF ok path=%s healed=%d\n", conf_p, healed);
        return 0;
    }
    if (strcmp(cmd, "get-cfg") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: get-cfg requires <key>\n");
            return 2;
        }
        long val = -1;
        int rc = mt6639_get_cfg(NULL, ifname, argv[idx], resp, sizeof(resp), &val);
        if (rc != 0) {
            fprintf(stderr, "ERROR: get-cfg %s failed: %d (%s)\n", argv[idx], rc, strerror(-rc));
            return 1;
        }
        printf("GET_CFG key=%s parsed=%ld raw=%s\n", argv[idx], val, resp);
        return 0;
    }
    if (strcmp(cmd, "set-cfg") == 0) {
        if (idx + 1 >= argc) {
            fprintf(stderr, "ERROR: set-cfg requires <key> <val>\n");
            return 2;
        }
        int rc = mt6639_set_cfg(NULL, ifname, argv[idx], argv[idx + 1], resp, sizeof(resp));
        if (rc != 0) {
            fprintf(stderr, "ERROR: set-cfg %s %s failed: %d (%s)\n",
                    argv[idx], argv[idx + 1], rc, strerror(-rc));
            return 1;
        }
        printf("SET_CFG key=%s val=%s reply=%s\n", argv[idx], argv[idx + 1], resp);
        return 0;
    }
    if (strcmp(cmd, "reload-cfg") == 0) {
        int rc = mt6639_reload_cfg(NULL, ifname, resp, sizeof(resp));
        if (rc != 0) {
            fprintf(stderr, "ERROR: reload-cfg failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("RELOAD_CFG ok reply=%s\n", resp);
        return 0;
    }
    if (strcmp(cmd, "lock-6g-bw") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: lock-6g-bw requires <160|320|320-1|320-2|80|40|20>\n");
            return 2;
        }
        int bw = -1;
        if (mt6639_parse_bw_arg(argv[idx], &bw) != 0) {
            fprintf(stderr, "ERROR: unsupported bandwidth token: %s\n", argv[idx]);
            return 2;
        }
        long rb = -1;
        int rc = mt6639_lock_6g_bw(NULL, ifname, bw, &rb, resp, sizeof(resp));
        if (rc != 0) {
            fprintf(stderr, "ERROR: lock-6g-bw %s(enum=%d) failed: %d (%s) readback=%ld\n",
                    argv[idx], bw, rc, strerror(-rc), rb);
            return 1;
        }
        printf("LOCK_6G_BW ok req=%s enum=%d(%s) readback=%ld\n",
               argv[idx], bw, mt6639_bw_enum_name(bw), rb);
        return 0;
    }
    if (strcmp(cmd, "show-mld") == 0) {
        unsigned int mld_idx = 255U;
        if (idx < argc) {
            unsigned long v = strtoul(argv[idx], NULL, 0);
            if (v > 255UL) {
                fprintf(stderr, "ERROR: show-mld idx out of range 0..255\n");
                return 2;
            }
            mld_idx = (unsigned int)v;
        }
        struct mt6639_mld_summary *mld = (struct mt6639_mld_summary *)calloc(1U, sizeof(*mld));
        if (!mld) {
            fprintf(stderr, "ERROR: show-mld %u failed: out of memory\n", mld_idx);
            return 1;
        }
        int rc = mt6639_show_mld(NULL, ifname, mld_idx, mld);
        if (rc != 0) {
            fprintf(stderr, "ERROR: show-mld %u failed: %d (%s)\n", mld_idx, rc, strerror(-rc));
            free(mld);
            return 1;
        }
        printf("SHOW_MLD valid=%d ch=%d width=%d(%s) s1=%d s2=%d\n%s\n",
               mld->valid, mld->primary_channel, mld->width_code,
               mt6639_cw_code_name(mld->width_code), mld->s1, mld->s2, mld->raw);
        free(mld);
        return 0;
    }
    if (strcmp(cmd, "stat") == 0) {
        int rc = mt6639_exec_priv_cmd(NULL, ifname, "STAT", resp, sizeof(resp), NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: STAT failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("%s\n", resp);
        return 0;
    }
    if (strcmp(cmd, "sta-stats") == 0) {
        int rc = mt6639_exec_priv_cmd(NULL, ifname, "GET_STA_STATISTICS", resp, sizeof(resp), NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: GET_STA_STATISTICS failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("%s\n", resp);
        return 0;
    }
    if (strcmp(cmd, "nvram-status") == 0) {
        int rc = mt6639_exec_priv_cmd(NULL, ifname, "SUPPORT_NVRAM", resp, sizeof(resp), NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: SUPPORT_NVRAM failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("SUPPORT_NVRAM=%s\n", resp);
        return 0;
    }
    if (strcmp(cmd, "set-6g-pwr-mode") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: set-6g-pwr-mode requires <0..3>\n");
            return 2;
        }
        unsigned long mode = strtoul(argv[idx], NULL, 0);
        int rc = mt6639_set_6g_pwr_mode(NULL, ifname, (unsigned int)mode, resp, sizeof(resp));
        if (rc != 0) {
            fprintf(stderr, "ERROR: set-6g-pwr-mode failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("SET_6G_PWR_MODE mode=%lu reply=%s\n", mode, resp);
        return 0;
    }
    if (strcmp(cmd, "hotspot-profile") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: hotspot-profile requires <5g|6g-eht|relay|coex2g>\n");
            return 2;
        }
        int profile = -1;
        if (mt6639_parse_hotspot_profile(argv[idx], &profile) != 0) {
            fprintf(stderr, "ERROR: unknown hotspot profile: %s\n", argv[idx]);
            return 2;
        }
        struct mt6639_hotspot_result hres;
        int rc = mt6639_apply_hotspot_profile(NULL, ifname, profile, &hres);
        if (rc != 0) {
            fprintf(stderr, "ERROR: hotspot-profile %s failed: %d (%s)\n",
                    argv[idx], rc, strerror(-rc));
            return 1;
        }
        printf("HOTSPOT_PROFILE ok profile=%s steps=%d dual_rf=%d eht=%d bw=%s dbdc=%d dis6g=%d coex2g=%d\n",
               mt6639_hotspot_profile_name(hres.profile), hres.applied_steps,
               hres.dual_rf_concurrent, hres.eht_enabled,
               mt6639_bw_enum_name(hres.ap_bw_enum), hres.dbdc_mode,
               hres.disallow_band_6g, hres.ap_band_2g_coex);
        return 0;
    }
    if (strcmp(cmd, "set-ps") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: set-ps requires <0|1>\n");
            return 2;
        }
        int en = (strcmp(argv[idx], "0") == 0 || strcmp(argv[idx], "off") == 0) ? 0 : 1;
        int rc = mt6639_nl_set_power_save(NULL, ifname, en);
        if (rc != 0) {
            fprintf(stderr, "ERROR: set-ps %d failed: %d (%s)\n", en, rc, strerror(-rc));
            return 1;
        }
        printf("SET_PS ok enabled=%d\n", en);
        return 0;
    }
    if (strcmp(cmd, "get-ps") == 0) {
        int ps = -1;
        int rc = mt6639_nl_get_power_save(NULL, ifname, &ps);
        if (rc != 0) {
            fprintf(stderr, "ERROR: get-ps failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("GET_PS enabled=%d (%s)\n", ps, ps ? "PS_ON" : "CAM_OFF");
        return 0;
    }
    if (strcmp(cmd, "set-reg") == 0 || strcmp(cmd, "--regdom") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: set-reg requires <CC>\n");
            return 2;
        }
        int rc = mt6639_nl_set_regdom(NULL, argv[idx]);
        if (rc != 0) {
            fprintf(stderr, "ERROR: set-reg %s failed: %d (%s)\n", argv[idx], rc, strerror(-rc));
            return 1;
        }
        printf("SET_REG ok country=%s\n", argv[idx]);
        return 0;
    }
    if (strcmp(cmd, "get-reg") == 0) {
        char cc[3] = { 0, 0, 0 };
        int rc = mt6639_nl_get_regdom(NULL, cc);
        if (rc != 0) {
            fprintf(stderr, "ERROR: get-reg failed: %d (%s)\n", rc, strerror(-rc));
            return 1;
        }
        printf("GET_REG country=%s\n", cc);
        return 0;
    }
    if (strcmp(cmd, "raw") == 0) {
        if (idx >= argc) {
            fprintf(stderr, "ERROR: raw requires at least one argument\n");
            return 2;
        }
        char joined[DIJUN_MT6639_PRIV_BUF_LEN];
        size_t pos = 0;
        for (int i = idx; i < argc; ++i) {
            size_t alen = strlen(argv[i]);
            if (pos + alen + (i > idx ? 1U : 0U) >= sizeof(joined)) {
                fprintf(stderr, "ERROR: raw command exceeds 511 bytes\n");
                return 2;
            }
            if (i > idx) {
                joined[pos++] = ' ';
            }
            memcpy(joined + pos, argv[i], alen);
            pos += alen;
        }
        joined[pos] = '\0';
        int rc = mt6639_exec_priv_cmd(NULL, ifname, joined, resp, sizeof(resp), NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: raw [%s] failed: %d (%s)\n", joined, rc, strerror(-rc));
            return 1;
        }
        printf("%s\n", resp);
        return 0;
    }

    fprintf(stderr, "ERROR: unknown command: %s\n", cmd);
    print_usage(argv[0]);
    return 2;
}
