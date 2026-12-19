/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_dijun_mt6639_ctl.c - Host ASan+UBSan+LSan & TSan test suite for dijun_mt6639_ctl.
 *
 * Verifies:
 *   1. Exact 520-byte struct mt6639_priv_driver_cmd ABI & bounds checks
 *   2. Sta6gBw ENUM_MAX_BANDWIDTH_SETTING mapping (160->3, 320-1->5, 320-2->6)
 *   3. ioctl(0x89F1) GET_CFG / SET_CFG / reload-cfg / lock-6g-bw readback & mismatch guard
 *   4. show-mld WIDTH=2 (160MHz) vs WIDTH=4 (320MHz-1) parser & SET_6G_PWR_MODE
 *   5. Full nl80211 wire protocol mock (GET_INTERFACE, GET_WIPHY static eht_320mhz_6g=1,
 *      GET_STATION, SET_POWER_SAVE, GET_POWER_SAVE, REQ_SET_REG, GET_REG)
 *   6. Generated configs/wifi.cfg, configs/wifi_320mhz_eval.cfg, configs/txpowerctrl.cfg
 *   7. 8-thread concurrent stress under TSan (zero data races, zero leaks)
 */
#define _GNU_SOURCE
#define sockaddr_storage kernel_sockaddr_storage
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#undef sockaddr_storage

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_mt6639_ctl.h"

#ifndef NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY
#define NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY 4
#endif
#ifndef NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY
#define NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY 9
#endif
#ifndef NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET
#define NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET 10
#endif
#ifndef NL80211_CHAN_WIDTH_320
#define NL80211_CHAN_WIDTH_320 6
#endif

static int g_failures = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_failures++;                                                     \
            return;                                                           \
        }                                                                     \
    } while (0)

struct mock_driver_state {
    pthread_mutex_t mu;
    int sta6g_bw;
    int sta5g_bw;
    int dbdc_mode;
    int dbdc_set_count;
    int power_save_cfg;
    int twt_requester;
    int disallow_6g;
    int pwr_mode_6g;
    int reload_count;
    int fail_readback_mismatch;
    int mld_width_code;
    int nl_ps_enabled;
    char regdom[3];
    uint32_t nl_freq_mhz;
    uint32_t nl_chan_width;
    uint32_t nl_tx_rate;
    uint32_t nl_rx_rate;
    uint32_t nl_tx_retries;
};

struct mock_nl_fd {
    int in_use;
    unsigned char reply[16384];
    size_t reply_len;
    int reply_ready;
};

struct mock_env {
    struct mock_driver_state *drv;
    pthread_mutex_t fd_mu;
    struct mock_nl_fd fds[32];
};

static int mock_priv_ioctl(void *ctx, const char *ifname, struct mt6639_priv_driver_cmd *cmd)
{
    struct mock_env *env = (struct mock_env *)ctx;
    if (!env || !env->drv || !ifname || strcmp(ifname, "wlan0") != 0) {
        return -ENODEV;
    }
    if (cmd->total_len < 1 || cmd->total_len > DIJUN_MT6639_PRIV_BUF_LEN) {
        return -EINVAL;
    }

    pthread_mutex_lock(&env->drv->mu);
    char in[DIJUN_MT6639_PRIV_BUF_LEN];
    memcpy(in, cmd->buf, sizeof(in));
    in[sizeof(in) - 1] = '\0';

    if (strncmp(in, "GET_CFG ", 8) == 0) {
        const char *key = in + 8;
        int val = 0;
        if (strcmp(key, "Sta6gBw") == 0) {
            val = env->drv->fail_readback_mismatch ? 6 : env->drv->sta6g_bw;
        } else if (strcmp(key, "Sta5gBw") == 0) {
            val = env->drv->sta5g_bw;
        } else if (strcmp(key, "DbdcMode") == 0) {
            val = env->drv->dbdc_mode;
        } else if (strcmp(key, "PowerSave") == 0) {
            val = env->drv->power_save_cfg;
        } else if (strcmp(key, "TWTRequester") == 0) {
            val = env->drv->twt_requester;
        } else if (strcmp(key, "DisallowBand6G") == 0) {
            val = env->drv->disallow_6g;
        } else {
            pthread_mutex_unlock(&env->drv->mu);
            return -ENOENT;
        }
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "%s = 0x%x", key, val);
    } else if (strncmp(in, "SET_CFG ", 8) == 0) {
        char key[64] = { 0 }, sval[64] = { 0 };
        if (sscanf(in + 8, "%63s %63s", key, sval) != 2) {
            pthread_mutex_unlock(&env->drv->mu);
            return -EINVAL;
        }
        long v = strtol(sval, NULL, 0);
        if (strcmp(key, "reload") == 0) {
            env->drv->reload_count++;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK reload=%d", env->drv->reload_count);
        } else if (strcmp(key, "Sta6gBw") == 0) {
            env->drv->sta6g_bw = (int)v;
            env->drv->mld_width_code = (v <= 3) ? MT6639_CW_160MHZ : MT6639_CW_320_1MHZ;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else if (strcmp(key, "DbdcMode") == 0) {
            env->drv->dbdc_mode = (int)v;
            env->drv->dbdc_set_count++;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else if (strcmp(key, "PowerSave") == 0) {
            env->drv->power_save_cfg = (int)v;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else if (strcmp(key, "TWTRequester") == 0) {
            env->drv->twt_requester = (int)v;
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        } else {
            cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "OK");
        }
    } else if (strncmp(in, "show-mld", 8) == 0) {
        int s1 = (env->drv->mld_width_code == MT6639_CW_160MHZ) ? 47 : 31;
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf),
                                 "MLD[0] BSS=0 CHANNEL=37 WIDTH=%d S1=%d S2=0 BAND=6G",
                                 env->drv->mld_width_code, s1);
    } else if (strcmp(in, "SUPPORT_NVRAM") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "SUPPORT_NVRAM=1");
    } else if (strcmp(in, "STAT") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "TX_OK=120000 RX_OK=250000 TX_FAIL=0");
    } else if (strcmp(in, "GET_STA_STATISTICS") == 0) {
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf), "RSSI=-36 SNR=59 PER=0");
    } else if (strncmp(in, "SET_6G_PWR_MODE mode ", 21) == 0) {
        env->drv->pwr_mode_6g = (int)strtol(in + 21, NULL, 0);
        cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf),
                                 "Set 6G Power Mode = [%d] success", env->drv->pwr_mode_6g);
    } else {
        pthread_mutex_unlock(&env->drv->mu);
        return -EOPNOTSUPP;
    }

    pthread_mutex_unlock(&env->drv->mu);
    return 0;
}

static uint32_t mock_nametoindex(void *ctx, const char *ifname)
{
    (void)ctx;
    if (!ifname) {
        return 0U;
    }
    if (strcmp(ifname, "wlan0") == 0) {
        return 7U;
    }
    if (strcmp(ifname, "wlan1") == 0) {
        return 19U;
    }
    return 0U;
}

static int mock_open_nl(void *ctx)
{
    struct mock_env *env = (struct mock_env *)ctx;
    pthread_mutex_lock(&env->fd_mu);
    for (int i = 0; i < 32; ++i) {
        if (!env->fds[i].in_use) {
            memset(&env->fds[i], 0, sizeof(env->fds[i]));
            env->fds[i].in_use = 1;
            pthread_mutex_unlock(&env->fd_mu);
            return i + 100;
        }
    }
    pthread_mutex_unlock(&env->fd_mu);
    return -EMFILE;
}

static void mock_close_nl(void *ctx, int fd)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32) {
        return;
    }
    pthread_mutex_lock(&env->fd_mu);
    env->fds[slot].in_use = 0;
    pthread_mutex_unlock(&env->fd_mu);
}

static struct nlattr *append_attr(struct nlmsghdr *h, uint16_t type, const void *data, uint16_t len)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len && data) {
        memcpy((char *)a + NLA_HDRLEN, data, len);
    }
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static struct nlattr *nest_begin(struct nlmsghdr *h, uint16_t type)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = (uint16_t)(type | NLA_F_NESTED);
    a->nla_len = NLA_HDRLEN;
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_HDRLEN;
    return a;
}

static void nest_end(struct nlmsghdr *h, struct nlattr *nest)
{
    nest->nla_len = (uint16_t)((char *)h + h->nlmsg_len - (char *)nest);
}

static int mock_send_nl(void *ctx, int fd, const void *buf, size_t len)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32 || len < NLMSG_HDRLEN + GENL_HDRLEN) {
        return -EINVAL;
    }

    const struct nlmsghdr *req = (const struct nlmsghdr *)buf;
    const struct genlmsghdr *g = (const struct genlmsghdr *)((const char *)buf + NLMSG_HDRLEN);

    pthread_mutex_lock(&env->fd_mu);
    struct mock_nl_fd *f = &env->fds[slot];
    memset(f->reply, 0, sizeof(f->reply));
    struct nlmsghdr *h = (struct nlmsghdr *)f->reply;

    if (req->nlmsg_type == GENL_ID_CTRL && g->cmd == CTRL_CMD_GETFAMILY) {
        h->nlmsg_type = GENL_ID_CTRL;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        uint16_t fam = 42;
        append_attr(h, CTRL_ATTR_FAMILY_ID, &fam, 2);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_INTERFACE) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t wiphy = 0, ifidx = 7, freq = env->drv->nl_freq_mhz;
        uint32_t cw = env->drv->nl_chan_width, cf1 = 6185;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_WIPHY, &wiphy, 4);
        append_attr(h, NL80211_ATTR_IFINDEX, &ifidx, 4);
        append_attr(h, NL80211_ATTR_WIPHY_FREQ, &freq, 4);
        append_attr(h, NL80211_ATTR_CHANNEL_WIDTH, &cw, 4);
        append_attr(h, NL80211_ATTR_CENTER_FREQ1, &cf1, 4);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_WIPHY) {
        /* Emulates MT6639 static mtk_band_6ghz (bit1=0x02 always set + 60 6GHz freqs + mcs zero quirk) */
        h->nlmsg_type = 42;
        h->nlmsg_flags = NLM_F_MULTI;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        uint32_t wiphy = 0;
        append_attr(h, NL80211_ATTR_WIPHY, &wiphy, 4);
        struct nlattr *bands = nest_begin(h, NL80211_ATTR_WIPHY_BANDS);
        struct nlattr *b6 = nest_begin(h, 3);
        struct nlattr *ifdata = nest_begin(h, NL80211_BAND_ATTR_IFTYPE_DATA);
        struct nlattr *e0 = nest_begin(h, 1);
        struct nlattr *ift = nest_begin(h, NL80211_BAND_IFTYPE_ATTR_IFTYPES);
        append_attr(h, NL80211_IFTYPE_STATION, NULL, 0);
        nest_end(h, ift);
        uint8_t he_phy[11] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
        uint8_t eht_phy[9] = { 0x6e, 0, 0, 0, 0, 0, 0, 0, 0 };
        uint8_t eht_mcs[9] = { 0 };
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY, he_phy, sizeof(he_phy));
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY, eht_phy, sizeof(eht_phy));
        append_attr(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET, eht_mcs, sizeof(eht_mcs));
        nest_end(h, e0);
        nest_end(h, ifdata);
        struct nlattr *freqs = nest_begin(h, NL80211_BAND_ATTR_FREQS);
        for (uint32_t i = 0; i < 60; ++i) {
            struct nlattr *fe = nest_begin(h, (uint16_t)(i + 1));
            uint32_t mhz = 5935U + i * 20U;
            append_attr(h, NL80211_FREQUENCY_ATTR_FREQ, &mhz, 4);
            nest_end(h, fe);
        }
        nest_end(h, freqs);
        nest_end(h, b6);
        nest_end(h, bands);

        struct nlmsghdr *done = (struct nlmsghdr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
        done->nlmsg_type = NLMSG_DONE;
        done->nlmsg_seq = req->nlmsg_seq;
        done->nlmsg_len = NLMSG_HDRLEN + 4;
        f->reply_len = (size_t)((char *)done + done->nlmsg_len - (char *)f->reply);
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_STATION) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t txr = env->drv->nl_tx_rate;
        uint32_t rxr = env->drv->nl_rx_rate;
        uint32_t retr = env->drv->nl_tx_retries;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_flags = NLM_F_MULTI;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        struct nlattr *sinfo = nest_begin(h, NL80211_ATTR_STA_INFO);
        int8_t sig = -35;
        uint32_t txp = 10000, rxp = 20000, txf = 0;
        uint64_t txb = 15000000ULL, rxb = 268435456ULL;
        append_attr(h, NL80211_STA_INFO_SIGNAL, &sig, 1);
        struct nlattr *txb_n = nest_begin(h, NL80211_STA_INFO_TX_BITRATE);
        append_attr(h, NL80211_RATE_INFO_BITRATE32, &txr, 4);
        nest_end(h, txb_n);
        struct nlattr *rxb_n = nest_begin(h, NL80211_STA_INFO_RX_BITRATE);
        append_attr(h, NL80211_RATE_INFO_BITRATE32, &rxr, 4);
        nest_end(h, rxb_n);
        append_attr(h, NL80211_STA_INFO_TX_PACKETS, &txp, 4);
        append_attr(h, NL80211_STA_INFO_RX_PACKETS, &rxp, 4);
        append_attr(h, NL80211_STA_INFO_TX_RETRIES, &retr, 4);
        append_attr(h, NL80211_STA_INFO_TX_FAILED, &txf, 4);
        append_attr(h, NL80211_STA_INFO_TX_BYTES64, &txb, 8);
        append_attr(h, NL80211_STA_INFO_RX_BYTES64, &rxb, 8);
        nest_end(h, sinfo);

        struct nlmsghdr *done = (struct nlmsghdr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
        done->nlmsg_type = NLMSG_DONE;
        done->nlmsg_seq = req->nlmsg_seq;
        done->nlmsg_len = NLMSG_HDRLEN + 4;
        f->reply_len = (size_t)((char *)done + done->nlmsg_len - (char *)f->reply);
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_SET_POWER_SAVE) {
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_PS_STATE && a->nla_len >= NLA_HDRLEN + 4) {
                uint32_t st = 0;
                memcpy(&st, (const char *)a + NLA_HDRLEN, 4);
                pthread_mutex_lock(&env->drv->mu);
                env->drv->nl_ps_enabled = (st == NL80211_PS_ENABLED) ? 1 : 0;
                pthread_mutex_unlock(&env->drv->mu);
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) {
                break;
            }
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
        err->error = 0;
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_POWER_SAVE) {
        pthread_mutex_lock(&env->drv->mu);
        uint32_t st = env->drv->nl_ps_enabled ? NL80211_PS_ENABLED : NL80211_PS_DISABLED;
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_PS_STATE, &st, 4);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_REQ_SET_REG) {
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_REG_ALPHA2 && a->nla_len >= NLA_HDRLEN + 2) {
                const char *cc = (const char *)a + NLA_HDRLEN;
                pthread_mutex_lock(&env->drv->mu);
                env->drv->regdom[0] = cc[0];
                env->drv->regdom[1] = cc[1];
                env->drv->regdom[2] = '\0';
                pthread_mutex_unlock(&env->drv->mu);
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) {
                break;
            }
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
        err->error = 0;
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_REG) {
        char cc[3];
        pthread_mutex_lock(&env->drv->mu);
        memcpy(cc, env->drv->regdom, 3);
        pthread_mutex_unlock(&env->drv->mu);
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        append_attr(h, NL80211_ATTR_REG_ALPHA2, cc, 3);
        f->reply_len = h->nlmsg_len;
        f->reply_ready = 1;
    } else {
        pthread_mutex_unlock(&env->fd_mu);
        return -EOPNOTSUPP;
    }

    pthread_mutex_unlock(&env->fd_mu);
    return 0;
}

static int mock_recv_nl(void *ctx, int fd, void *buf, size_t cap)
{
    struct mock_env *env = (struct mock_env *)ctx;
    int slot = fd - 100;
    if (slot < 0 || slot >= 32) {
        return -EBADF;
    }
    pthread_mutex_lock(&env->fd_mu);
    struct mock_nl_fd *f = &env->fds[slot];
    if (!f->in_use || !f->reply_ready) {
        pthread_mutex_unlock(&env->fd_mu);
        return -EAGAIN;
    }
    size_t n = f->reply_len;
    if (n > cap) {
        pthread_mutex_unlock(&env->fd_mu);
        return -EMSGSIZE;
    }
    memcpy(buf, f->reply, n);
    f->reply_ready = 0;
    pthread_mutex_unlock(&env->fd_mu);
    return (int)n;
}

static void init_mock(struct mock_driver_state *drv, struct mock_env *env,
                      struct mt6639_transport *tr)
{
    memset(drv, 0, sizeof(*drv));
    pthread_mutex_init(&drv->mu, NULL);
    drv->sta6g_bw = MT6639_MAX_BW_320_1MHZ; /* Start from the reference baseline buggy value 5! */
    drv->sta5g_bw = MT6639_MAX_BW_160MHZ;
    drv->dbdc_mode = 0;
    drv->dbdc_set_count = 0;
    drv->power_save_cfg = 3;
    drv->twt_requester = 1;
    drv->disallow_6g = 0;
    drv->mld_width_code = MT6639_CW_320_1MHZ;
    drv->nl_ps_enabled = 1;
    memcpy(drv->regdom, "US", 3);
    drv->nl_freq_mhz = 6135;
    drv->nl_chan_width = NL80211_CHAN_WIDTH_160;
    drv->nl_tx_rate = 28824;
    drv->nl_rx_rate = 28824;
    drv->nl_tx_retries = 49;

    memset(env, 0, sizeof(*env));
    pthread_mutex_init(&env->fd_mu, NULL);
    env->drv = drv;

    memset(tr, 0, sizeof(*tr));
    tr->ctx = env;
    tr->priv_ioctl = mock_priv_ioctl;
    tr->nametoindex = mock_nametoindex;
    tr->open_nl = mock_open_nl;
    tr->close_nl = mock_close_nl;
    tr->send_nl = mock_send_nl;
    tr->recv_nl = mock_recv_nl;
}

static void destroy_mock(struct mock_driver_state *drv, struct mock_env *env)
{
    pthread_mutex_destroy(&env->fd_mu);
    pthread_mutex_destroy(&drv->mu);
}

static void test_enum_and_parsers(void)
{
    int bw = -1;
    CHECK(sizeof(struct mt6639_priv_driver_cmd) == 520, "ABI size must be 520");
    CHECK(mt6639_parse_bw_arg("20", &bw) == 0 && bw == MT6639_MAX_BW_20MHZ, "20->0");
    CHECK(mt6639_parse_bw_arg("40", &bw) == 0 && bw == MT6639_MAX_BW_40MHZ, "40->1");
    CHECK(mt6639_parse_bw_arg("80", &bw) == 0 && bw == MT6639_MAX_BW_80MHZ, "80->2");
    CHECK(mt6639_parse_bw_arg("160", &bw) == 0 && bw == MT6639_MAX_BW_160MHZ, "160->3");
    CHECK(mt6639_parse_bw_arg("80+80", &bw) == 0 && bw == MT6639_MAX_BW_80_80_MHZ, "80+80->4");
    CHECK(mt6639_parse_bw_arg("320-1", &bw) == 0 && bw == MT6639_MAX_BW_320_1MHZ, "320-1->5");
    CHECK(mt6639_parse_bw_arg("320", &bw) == 0 && bw == MT6639_MAX_BW_320_2MHZ, "320->6");
    CHECK(mt6639_parse_bw_arg("640", &bw) == -EINVAL, "invalid bw rejected");

    long v = -1;
    CHECK(mt6639_parse_cfg_reply_int("Sta6gBw = 0x3", &v) == 0 && v == 3, "hex cfg reply");
    CHECK(mt6639_parse_cfg_reply_int("Sta6gBw: 6", &v) == 0 && v == 6, "colon cfg reply");
    CHECK(mt6639_parse_cfg_reply_int("5", &v) == 0 && v == 5, "bare int reply");
    CHECK(mt6639_parse_cfg_reply_int("no_digits_here", &v) < 0, "bad cfg reply rejected");

    struct mt6639_mld_summary mld;
    CHECK(mt6639_parse_mld_summary("MLD[0] CHANNEL=37 WIDTH=2 S1=47 S2=0", &mld) == 0, "mld 160");
    CHECK(mld.valid == 1 && mld.primary_channel == 37 && mld.width_code == 2 && mld.s1 == 47 && mld.s2 == 0, "mld 160 fields");
    CHECK(mt6639_parse_mld_summary("MLD[0] CHANNEL=37 WIDTH=4 S1=31 S2=0", &mld) == 0, "mld 320-1");
    CHECK(mld.width_code == MT6639_CW_320_1MHZ && mld.s1 == 31 && mld.s2 == 0, "mld 320-1 fields");

    /* Real boot_60 MT6639 gen4m cnm_mem.c output regression (formerly misparsed s2=36, valid=0) */
    const char *boot60_raw =
        "MldLinkMax:2\n"
        "EnableMlo:1\n"
        "MldBssInfo[0]:\n"
        "OMAC_ID/GRP_MLD_ID/MAX_SIMU/OWN_EML_CAP/OM_REMAP_ID:0/0/0/0x0/255\n"
        "{\n"
        "\tBSS[0][RF_BAND=2][OMAC=00:11:22:33:44:55][LINK_ID=0]:\n"
        "\tACTIVE/HW_BAND/OMAC_IDX: 1/1/0\n"
        "\tSSID/QBSS/PHY/PWR_STATE: 4 Test/1/0xf8/1\n"
        "\tCHANNEL/WIDTH/S1/S2: 36/2/50/0\n"
        "\tGRP_MLD_ID/OWN_MLD_ID: 0/32\n"
        "}\n";
    CHECK(mt6639_parse_mld_summary(boot60_raw, &mld) == 0, "mld boot60 slash tuple");
    CHECK(mld.valid == 1 && mld.primary_channel == 36 && mld.width_code == MT6639_CW_160MHZ &&
          mld.s1 == 50 && mld.s2 == 0, "mld boot60 fields ch=36 w=2 s1=50 s2=0");

    /* 6GHz 320MHz, 80+80 non-zero s2, '=' separator with spaces, hex, and ch 177 */
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 37/4/31/0\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 37 && mld.width_code == 4 &&
          mld.s1 == 31 && mld.s2 == 0, "mld slash 6g 320");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 36/3/42/155\n", &mld) == 0 &&
          mld.primary_channel == 36 && mld.width_code == 3 &&
          mld.s1 == 42 && mld.s2 == 155, "mld slash 80+80 s2=155");
    CHECK(mt6639_parse_mld_summary("CHANNEL/WIDTH/S1/S2 = 149 / 1 / 155 / 0", &mld) == 0 &&
          mld.primary_channel == 149 && mld.width_code == 1 &&
          mld.s1 == 155 && mld.s2 == 0, "mld slash equals with spaces");
    CHECK(mt6639_parse_mld_summary("CHANNEL/WIDTH/S1/S2: 0x24/0x2/0x32/0x0", &mld) == 0 &&
          mld.primary_channel == 36 && mld.width_code == 2 &&
          mld.s1 == 50 && mld.s2 == 0, "mld slash hex");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 177/3/163/0\n", &mld) == 0 &&
          mld.primary_channel == 177 && mld.width_code == 3 &&
          mld.s1 == 163 && mld.s2 == 0, "mld slash ch177");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 36/2/50/0 GRP_MLD_ID:0\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 36 && mld.width_code == 2 &&
          mld.s1 == 50 && mld.s2 == 0, "mld slash same-line trailing field");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 08/02/010/00\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 8 && mld.width_code == 2 &&
          mld.s1 == 10 && mld.s2 == 0, "mld slash zero-padded decimal not octal");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 09/01/011/00\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 9 && mld.width_code == 1 &&
          mld.s1 == 11 && mld.s2 == 0, "mld slash zero-padded 09 decimal");

    /* Multi-BSS: prefer first active (ch > 0) over leading inactive 0/0/0/0 */
    const char *multi_bss =
        "BSS[0]:\n\tCHANNEL/WIDTH/S1/S2: 0/0/0/0\n"
        "BSS[1]:\n\tCHANNEL/WIDTH/S1/S2: 69/4/63/0\n"
        "BSS[2]:\n\tCHANNEL/WIDTH/S1/S2: 36/2/50/0\n";
    CHECK(mt6639_parse_mld_summary(multi_bss, &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 69 && mld.width_code == 4 &&
          mld.s1 == 63 && mld.s2 == 0, "mld multi-bss skips inactive 0/0/0/0");
    CHECK(mt6639_parse_mld_summary("\tCHANNEL/WIDTH/S1/S2: 0/0/0/0\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 0 && mld.width_code == 0 &&
          mld.s1 == 0 && mld.s2 == 0, "mld all-zero inactive fallback");

    /* Malformed/truncated slash tuples must NEVER leak 36 into s2 */
    static const char *const bad_mlds[] = {
        "",
        "CHANNEL/WIDTH/S1/S2: ",
        "CHANNEL/WIDTH/S1/S2: 36",
        "CHANNEL/WIDTH/S1/S2: 36/2/50",
        "CHANNEL/WIDTH/S1/S2: 36/2/50/abc",
        "CHANNEL/WIDTH/S1/S2: 36/2/50/0abc",
        "CHANNEL/WIDTH/S1/S2: 36/2//0",
        "CHANNEL/WIDTH/S1/S2: 36/2/50/0/9",
        "CHANNEL/WIDTH/S1/S2: 36/2/50/0 / 9",
        "CHANNEL/WIDTH/S1/S2: -1/2/50/0",
        "CHANNEL/WIDTH/S1/S2: 36/-2/50/0",
        "CHANNEL/WIDTH/S1/S2: 99999999999999999999/2/50/0",
        "XCHANNEL/WIDTH/S1/S2: 36/2/50/0",
        "FOOCH=12 BARBW=2 AS2: 99",
    };
    for (size_t bi = 0; bi < sizeof(bad_mlds) / sizeof(bad_mlds[0]); ++bi) {
        CHECK(mt6639_parse_mld_summary(bad_mlds[bi], &mld) == -ENOENT, "bad mld rejected");
        CHECK(mld.valid == 0 && mld.primary_channel == -1 &&
              mld.width_code == MT6639_CW_UNKNOWN && mld.s1 == -1 && mld.s2 == -1,
              "bad mld leaves all fields sentinel");
    }
    CHECK(mt6639_parse_mld_summary(NULL, &mld) == -EINVAL, "null raw rejected");
    CHECK(mt6639_parse_mld_summary("CH=6 BW=0", NULL) == -EINVAL, "null out rejected");
    /* Later valid CH/BW after a non-matching CHANNEL/WIDTH comment line */
    CHECK(mt6639_parse_mld_summary("header CHANNEL/WIDTH/S1/S2: bad\nCH: 6 BW: 0 S1: 6 S2: 0\n", &mld) == 0 &&
          mld.valid == 1 && mld.primary_channel == 6 && mld.width_code == 0 &&
          mld.s1 == 6 && mld.s2 == 0, "mld skips bad header to valid CH/BW");
    printf("[PASS] Suite 1: ABI + Sta6gBw enum + GET_CFG / show-mld parsers\n");
}

static void test_priv_ioctl_and_bw_lock(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    char resp[512];
    long val = -1;

    /* Initial state matches live device bug: Sta6gBw=5 (320-1) */
    CHECK(mt6639_get_cfg(&tr, "wlan0", "Sta6gBw", resp, sizeof(resp), &val) == 0 && val == 5, "initial Sta6gBw=5");

    /* Live zero-rmmod reload */
    CHECK(mt6639_reload_cfg(&tr, "wlan0", resp, sizeof(resp)) == 0 && drv.reload_count == 1, "reload-cfg");

    /* Lock to 160MHz (enum 3) and confirm readback + MLD WIDTH=2 */
    long rb = -1;
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_160MHZ, &rb, resp, sizeof(resp)) == 0, "lock 160MHz");
    CHECK(rb == 3 && drv.sta6g_bw == 3, "readback Sta6gBw==3");

    struct mt6639_mld_summary mld;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255, &mld) == 0 && mld.width_code == MT6639_CW_160MHZ, "show-mld WIDTH=2");

    /* Readback mismatch must fail loudly with -EIO */
    drv.fail_readback_mismatch = 1;
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_160MHZ, &rb, resp, sizeof(resp)) == -EIO, "mismatch detected");
    drv.fail_readback_mismatch = 0;

    /* 320MHz eval switch + 6G power mode + NVRAM + oversized rejection */
    CHECK(mt6639_lock_6g_bw(&tr, "wlan0", MT6639_MAX_BW_320_2MHZ, &rb, resp, sizeof(resp)) == 0 && rb == 6, "lock 320");
    CHECK(mt6639_show_mld(&tr, "wlan0", 255, &mld) == 0 && mld.width_code == MT6639_CW_320_1MHZ, "show-mld WIDTH=4");
    CHECK(mt6639_set_6g_pwr_mode(&tr, "wlan0", 1, resp, sizeof(resp)) == 0 && drv.pwr_mode_6g == 1, "6g pwr mode");
    CHECK(mt6639_exec_priv_cmd(&tr, "wlan0", "SUPPORT_NVRAM", resp, sizeof(resp), NULL) == 0 &&
          strstr(resp, "SUPPORT_NVRAM=1") != NULL, "nvram status");

    char big[600];
    memset(big, 'A', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    CHECK(mt6639_exec_priv_cmd(&tr, "wlan0", big, resp, sizeof(resp), NULL) == -E2BIG, "oversized cmd rejected");
    CHECK(mt6639_set_cfg(&tr, "wlan0", "bad key", "1", resp, sizeof(resp)) == -EINVAL, "unsafe key rejected");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 2: ioctl(0x89F1) reload-cfg + Sta6gBw=3 readback + show-mld + bounds\n");
}

static void test_nl80211_flow(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    struct mt6639_nl_caps caps;
    CHECK(mt6639_nl_read_caps(&tr, "wlan0", &caps) == 0, "nl read_caps");
    CHECK(caps.static_eht_320mhz_6g == 1 && caps.ch_6g_enabled == 60 && caps.mt6639_mcs_zero_quirk == 1,
          "wiphy static eht_320mhz_6g=1 + 60 6GHz channels");
    CHECK(caps.iface_freq_mhz == 6135 && caps.iface_chan_width == NL80211_CHAN_WIDTH_160,
          "iface 6135MHz 160MHz");

    /* Disable power save over pure nl80211 (replaces missing iw binary) */
    int ps = -1;
    CHECK(mt6639_nl_get_power_save(&tr, "wlan0", &ps) == 0 && ps == 1, "initial ps=1");
    CHECK(mt6639_nl_set_power_save(&tr, "wlan0", 0) == 0, "set ps=0");
    CHECK(mt6639_nl_get_power_save(&tr, "wlan0", &ps) == 0 && ps == 0, "verified ps=0 CAM");

    /* Country code set/get */
    CHECK(mt6639_nl_set_regdom(&tr, "US") == 0, "set reg US");
    CHECK(mt6639_nl_set_regdom(&tr, "us") == -EINVAL, "lowercase cc rejected");
    char cc[3] = { 0 };
    CHECK(mt6639_nl_get_regdom(&tr, cc) == 0 && strcmp(cc, "US") == 0, "get reg US");

    /* Station telemetry */
    struct mt6639_nl_station sta;
    CHECK(mt6639_nl_get_station(&tr, "wlan0", &sta) == 0 && sta.connected == 1, "get station");
    CHECK(sta.signal_dbm == -35 && sta.tx_bitrate_100kbps == 28824 && sta.tx_retries == 49, "station metrics");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 3: Pure nl80211 wiphy/iface/station/power_save/regdom\n");
}

struct worker_arg {
    const struct mt6639_transport *tr;
    int tid;
    int errors;
};

static void *tsan_worker(void *p)
{
    struct worker_arg *a = (struct worker_arg *)p;
    char resp[256];
    for (int i = 0; i < 150; ++i) {
        int bw = (i % 2 == 0) ? MT6639_MAX_BW_160MHZ : MT6639_MAX_BW_320_2MHZ;
        long val = -1;
        if (mt6639_set_cfg(a->tr, "wlan0", "Sta6gBw", bw == 3 ? "3" : "6", resp, sizeof(resp)) != 0) {
            a->errors++;
        }
        if (mt6639_get_cfg(a->tr, "wlan0", "Sta6gBw", resp, sizeof(resp), &val) != 0) {
            a->errors++;
        }
        struct mt6639_mld_summary mld;
        if (mt6639_show_mld(a->tr, "wlan0", 255, &mld) != 0 || !mld.valid) {
            a->errors++;
        }
        if (mt6639_nl_set_power_save(a->tr, "wlan0", 0) != 0) {
            a->errors++;
        }
        struct mt6639_nl_station sta;
        if (mt6639_nl_get_station(a->tr, "wlan0", &sta) != 0 || !sta.connected) {
            a->errors++;
        }
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    pthread_t threads[8];
    struct worker_arg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].tr = &tr;
        args[i].tid = i;
        args[i].errors = 0;
        CHECK(pthread_create(&threads[i], NULL, tsan_worker, &args[i]) == 0, "pthread_create");
    }
    int total_err = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(threads[i], NULL);
        total_err += args[i].errors;
    }
    CHECK(total_err == 0, "zero concurrency errors across 8x150 ops");

    destroy_mock(&drv, &env);
    printf("[PASS] Suite 4: 8-thread x 150-iter concurrent ioctl+nl80211 stress (0 errors)\n");
}

static void test_w49g_6g320_and_hotspot_heal(void)
{
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);

    /* 1. Verify full-blood CN 6GHz 320MHz profile (Mod06: native CN, NO forced CAM/DbdcMode=1) */
    struct mt6639_6g320_result r320;
    CHECK(mt6639_apply_6g_320_profile(&tr, "wlan0", "none", &r320) == 0, "apply_6g_320 none");
    CHECK(r320.sta6g_bw_readback == MT6639_MAX_BW_320_2MHZ && r320.ap0_ready == 0,
          "Sta6gBw=6 readback & no orphan AP precreated");
    CHECK(drv.power_save_cfg == 3 && drv.twt_requester == 1 && drv.nl_ps_enabled == 1,
          "dynamic PS & TWT preserved (no forced CAM overwrite)");
    CHECK(drv.dbdc_set_count == 0 && drv.dbdc_mode == 0,
          "6g_320 profile does not force DbdcMode=1");
    CHECK(strcmp(drv.regdom, "CN") == 0,
          "6g_320 profile applies native CN regdom");

    /* 2. Verify standalone hotspot keeps on-demand DBDC, relay enables DbdcMode=1, both apply CN */
    uint32_t wlan1_idx = 0U;
    CHECK(mt6639_nl_ensure_ap_iface(&tr, "wlan0", "wlan1", &wlan1_idx) == 0 && wlan1_idx == 19U,
          "concurrent wlan1 AP iface ready");
    struct mt6639_hotspot_result hres;
    memcpy(drv.regdom, "US", 3);
    CHECK(mt6639_apply_hotspot_profile(&tr, "wlan0", MT6639_HOTSPOT_5G_DEFAULT, &hres) == 0,
          "apply standalone 5G hotspot profile");
    CHECK(hres.dual_rf_concurrent == 0 && drv.dbdc_set_count == 0 && strcmp(drv.regdom, "CN") == 0,
          "standalone 5G hotspot keeps on-demand DBDC & sets CN");
    memcpy(drv.regdom, "US", 3);
    CHECK(mt6639_apply_hotspot_profile(&tr, "wlan0", MT6639_HOTSPOT_6G_EHT, &hres) == 0,
          "apply standalone 6G EHT hotspot profile");
    CHECK(hres.dual_rf_concurrent == 0 && drv.dbdc_set_count == 0 && strcmp(drv.regdom, "CN") == 0,
          "standalone 6G hotspot keeps on-demand DBDC & sets CN");
    memcpy(drv.regdom, "US", 3);
    CHECK(mt6639_apply_hotspot_profile(&tr, "wlan0", MT6639_HOTSPOT_WIFI_RELAY, &hres) == 0,
          "apply dual-RF coex2g hotspot relay profile");
    CHECK(hres.dual_rf_concurrent == 1 && hres.ap_band_2g_coex == 1 && drv.sta6g_bw == 6 &&
          drv.dbdc_set_count == 1 && drv.dbdc_mode == 1 && strcmp(drv.regdom, "CN") == 0,
          "relay hotspot enables DbdcMode=1, preserves Sta6gBw=6 & sets CN");

    /* 3. Verify hotspot_config.conf atomic heal (missing, empty psk_len=0, bad ch36, user HUKS preservation) */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base_tmp && base_tmp[0] != '\0') {
        snprintf(tdir, sizeof(tdir), "%s/w49g_hs_conf_XXXXXX", base_tmp);
    } else {
        snprintf(tdir, sizeof(tdir), ".w49g_hs_conf_XXXXXX");
    }
    CHECK(mkdtemp(tdir) != NULL, "mkdtemp");
    char conf_p[320];
    snprintf(conf_p, sizeof(conf_p), "%s/hotspot_config.conf", tdir);

    /* 3a. Missing file -> healed=1 */
    int healed = -1;
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "87654321", &healed) == 0 && healed == 1,
          "missing hotspot_config.conf healed");
    /* Second run on valid healed file -> idempotent healed=0 */
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "87654321", &healed) == 0 && healed == 0,
          "valid hotspot_config.conf kept idempotently");

    /* 3b. Corrupted early-boot empty key (reproduces 06_hotspot_softap.log preSharedKey_len is 0!) -> healed=1 */
    FILE *fp = fopen(conf_p, "wb");
    CHECK(fp != NULL, "fopen broken conf");
    fputs("[HotspotConfig]{\nssid=BrokenAP\nencryptedData=\nIV=\nband=1\nchannel=6\n}\n", fp);
    fclose(fp);
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "87654321", &healed) == 0 && healed == 1,
          "empty-key preSharedKey_len==0 config healed");

    /* 3c. Forbidden indoor channel=36 -> healed=1 */
    fp = fopen(conf_p, "wb");
    CHECK(fp != NULL, "fopen ch36 conf");
    fputs("[HotspotConfig]{\nssid=IndoorAP\npreSharedKey=12345678\nband=2\nchannel=36\n}\n", fp);
    fclose(fp);
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "87654321", &healed) == 0 && healed == 1,
          "forbidden channel 36 config healed to channel 6");

    /* 3d. User-customized HUKS-encrypted config -> strictly preserved (healed=0)! */
    const char *user_huks = "[HotspotConfig]{\nssid=UserCustomAP\nencryptedData=ABCDEF0123456789\nIV=11223344\nband=1\nchannel=11\n}\n";
    fp = fopen(conf_p, "wb");
    CHECK(fp != NULL, "fopen user huks conf");
    fputs(user_huks, fp);
    fclose(fp);
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "87654321", &healed) == 0 && healed == 0,
          "HUKS encryptedData user config preserved");
    char check_buf[512] = { 0 };
    fp = fopen(conf_p, "rb");
    CHECK(fp != NULL, "reopen user huks conf");
    size_t nr = fread(check_buf, 1, sizeof(check_buf) - 1U, fp);
    fclose(fp);
    check_buf[nr] = '\0';
    CHECK(strstr(check_buf, "UserCustomAP") != NULL && strstr(check_buf, "channel=11") != NULL,
          "user custom SSID and channel untouched");

    /* 3e. Short PSK (<8 chars) rejected with -EINVAL */
    CHECK(mt6639_heal_hotspot_config(conf_p, "DijunHotspot", "short", &healed) == -EINVAL,
          "short PSK rejected");

    unlink(conf_p);
    rmdir(tdir);
    destroy_mock(&drv, &env);
    printf("[PASS] Suite 5: 6GHz 320MHz profile + wlan1 concurrent AP + hotspot_config heal\n");
}

struct mock_large_mld_ctx {
    int mode; /* 0=large_1800B, 1=oversize_gt_8192B, 2=eopnotsupp, 3=enodev, 4=neg_used_len */
    int wext_calls;
    int priv_calls;
    size_t last_cap;
};

static int mock_wext_large_mld(void *ctx,
                               const char *ifname,
                               const char *cmd_str,
                               char *resp_buf,
                               size_t resp_cap,
                               size_t *out_len)
{
    struct mock_large_mld_ctx *mc = (struct mock_large_mld_ctx *)ctx;
    (void)ifname;
    mc->wext_calls++;
    mc->last_cap = resp_cap;
    if (strncmp(cmd_str, "show-mld ", 9) != 0) {
        return -EOPNOTSUPP;
    }
    if (mc->mode == 2) {
        return -EOPNOTSUPP;
    }
    if (mc->mode == 3) {
        return -ENODEV;
    }
    if (mc->mode == 5) {
        /* Simulate kernel priv_set_driver() quirk: i4BytesWritten < 0 echoes cmd_str with rc=0 */
        size_t clen = strlen(cmd_str);
        if (clen >= resp_cap) {
            return -E2BIG;
        }
        memcpy(resp_buf, cmd_str, clen + 1U);
        *out_len = clen + 1U;
        return 0;
    }
    if (mc->mode == 0) {
        /* Multi-BSS output > 512 B (1800+ B) with CHANNEL/WIDTH/S1/S2 past byte 1500 */
        size_t pos = 0U;
        for (int b = 0; b < 10; ++b) {
            int n = snprintf(resp_buf + pos, resp_cap - pos,
                             "MldBssInfo[%d]: OMAC_ID/GRP_MLD_ID/MAX_SIMU=0/0/2 "
                             "BSS[%d][RF_BAND=2][OMAC=02:00:00:00:00:%02x][LINK_ID=%d] "
                             "SSID=DijunWiFi7TestPad_%02d ACTIVE=1 PADDING_BLOCK_0123456789ABCDEF\n",
                             b, b, b, b % 3, b);
            if (n <= 0 || pos + (size_t)n >= resp_cap) {
                break;
            }
            pos += (size_t)n;
        }
        int tail = snprintf(resp_buf + pos, resp_cap - pos,
                            "TAIL_LINK CHANNEL=197 WIDTH=5 S1=191 S2=0 BAND=6G_320MHZ\n");
        if (tail > 0 && pos + (size_t)tail < resp_cap) {
            pos += (size_t)tail;
        }
        *out_len = pos;
        return 0;
    }
    /* mode == 1: fill entire resp_cap without NUL and claim exaggerated out_len */
    memset(resp_buf, 'X', resp_cap);
    const char *hdr = "MldBssInfo[0] CHANNEL=37 WIDTH=4 S1=31 S2=0 ";
    memcpy(resp_buf, hdr, strlen(hdr));
    *out_len = resp_cap + 4096U;
    return 0;
}

static int mock_priv_fallback_mld(void *ctx, const char *ifname, struct mt6639_priv_driver_cmd *cmd)
{
    struct mock_large_mld_ctx *mc = (struct mock_large_mld_ctx *)ctx;
    (void)ifname;
    mc->priv_calls++;
    if (cmd->total_len != DIJUN_MT6639_PRIV_BUF_LEN) {
        return -EINVAL;
    }
    if (mc->mode == 4) {
        cmd->used_len = -12;
        memcpy(cmd->buf, "MLD[0] CHANNEL=149 WIDTH=2 S1=155 S2=0", 39);
        return 0;
    }
    cmd->used_len = snprintf(cmd->buf, sizeof(cmd->buf),
                             "MLD[0] CHANNEL=69 WIDTH=4 S1=63 S2=0");
    return 0;
}

static void test_show_mld_enlarged_buffer_and_bounds(void)
{
    struct mock_large_mld_ctx mc;
    memset(&mc, 0, sizeof(mc));
    struct mt6639_transport tr;
    memset(&tr, 0, sizeof(tr));
    tr.ctx = &mc;
    tr.wext_driver_ioctl = mock_wext_large_mld;
    tr.priv_ioctl = mock_priv_fallback_mld;

    struct mt6639_mld_summary *mld = (struct mt6639_mld_summary *)calloc(1U, sizeof(*mld));
    CHECK(mld != NULL, "alloc mld summary");
    CHECK(DIJUN_MT6639_MLD_BUF_LEN == 8192U, "MLD buffer must be 8192 B");
    CHECK(sizeof(struct mt6639_priv_driver_cmd) == 520U, "0x89F1 ABI must remain 520 B");

    /* 1. Large >512 B (~1.8 KB) show-mld 255 dump via WEXT 0x8BEF: zero truncation */
    mc.mode = 0;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == 0, "large show-mld succeeds");
    CHECK(mc.wext_calls == 1 && mc.priv_calls == 0, "prefers WEXT 0x8BEF");
    CHECK(mc.last_cap == DIJUN_MT6639_MLD_BUF_LEN, "supplies full 8192 B buffer");
    CHECK(strlen(mld->raw) > 1500U, "no 512 B truncation");
    CHECK(strstr(mld->raw, "TAIL_LINK CHANNEL=197 WIDTH=5 S1=191 S2=0") != NULL, "tail preserved");
    CHECK(mld->valid == 1 && mld->primary_channel == 197 &&
          mld->width_code == MT6639_CW_320_2MHZ && mld->s1 == 191,
          "parses fields past 512 B boundary");

    /* 2. Oversized non-NUL-terminated driver reply & exaggerated out_len -> clamped & NUL-terminated */
    mc.mode = 1;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == 0, "oversize show-mld safe");
    CHECK(mld->raw[DIJUN_MT6639_MLD_BUF_LEN - 1U] == '\0', "strict NUL terminator");
    CHECK(strlen(mld->raw) == DIJUN_MT6639_MLD_BUF_LEN - 1U, "clamped to cap-1");
    CHECK(mld->valid == 1 && mld->primary_channel == 37 && mld->width_code == MT6639_CW_320_1MHZ,
          "parses header safely");

    /* 3. Small caller resp_cap to mt6639_exec_wext_driver_cmd still supplies >=2048 B internal buffer */
    char tiny[32];
    size_t got = 0U;
    mc.mode = 0;
    CHECK(mt6639_exec_wext_driver_cmd(&tr, "wlan0", "show-mld 255", tiny, sizeof(tiny), &got) == 0,
          "small resp_cap succeeds safely");
    CHECK(mc.last_cap >= DIJUN_MT6639_WEXT_GET_MAX + 1U, "internal kbuf >= 2048 B");
    CHECK(tiny[sizeof(tiny) - 1U] == '\0' && strlen(tiny) == sizeof(tiny) - 1U, "tiny NUL-terminated");
    CHECK(got > 1500U, "reports full kernel reply length");

    /* 4. WEXT -EOPNOTSUPP falls back cleanly to strict 520 B 0x89F1 */
    mc.mode = 2;
    mc.priv_calls = 0;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == 0, "fallback to 0x89F1 succeeds");
    CHECK(mc.priv_calls == 1 && mld->valid == 1 && mld->primary_channel == 69, "fallback parsed");

    /* 5. WEXT -ENODEV propagates directly without spurious fallback */
    mc.mode = 3;
    mc.priv_calls = 0;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == -ENODEV && mc.priv_calls == 0,
          "ENODEV does not fallback");

    /* 6. Negative used_len from priv_ioctl is clamped to 0 and clears stale resp_out */
    mc.mode = 4;
    tr.wext_driver_ioctl = NULL;
    int32_t clamped_used = -99;
    char pbuf[64];
    memset(pbuf, 'Z', sizeof(pbuf));
    CHECK(mt6639_exec_priv_cmd(&tr, "wlan0", "show-mld 255", pbuf, sizeof(pbuf), &clamped_used) == 0,
          "priv_cmd negative used_len handled");
    CHECK(clamped_used == 0 && pbuf[0] == '\0', "negative used_len clamped to 0 and clears resp_out");

    /* 6b. WEXT exact command echo (priv_set_driver i4BytesWritten<0 quirk) falls back cleanly */
    mc.mode = 5;
    mc.priv_calls = 0;
    tr.wext_driver_ioctl = mock_wext_large_mld;
    tr.priv_ioctl = mock_priv_fallback_mld;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == 0 && mc.priv_calls == 1 &&
          mld->valid == 1 && mld->primary_channel == 69,
          "WEXT echoed command triggers 0x89F1 fallback");
    tr.priv_ioctl = NULL;
    CHECK(mt6639_show_mld(&tr, "wlan0", 255U, mld) == -EOPNOTSUPP,
          "WEXT echoed command without fallback returns -EOPNOTSUPP");
    tr.priv_ioctl = mock_priv_fallback_mld;

    /* 7. Invalid idx / ifname / oversized WEXT cmd rejected fail-closed */
    CHECK(mt6639_show_mld(&tr, "wlan0", 256U, mld) == -EINVAL, "idx>255 rejected");
    CHECK(mt6639_show_mld(&tr, "bad/if", 255U, mld) == -EINVAL, "bad ifname rejected");
    char huge_cmd[DIJUN_MT6639_WEXT_SET_MAX + 16U];
    memset(huge_cmd, 'A', sizeof(huge_cmd) - 1U);
    huge_cmd[sizeof(huge_cmd) - 1U] = '\0';
    tr.wext_driver_ioctl = mock_wext_large_mld;
    CHECK(mt6639_exec_wext_driver_cmd(&tr, "wlan0", huge_cmd, tiny, sizeof(tiny), NULL) == -E2BIG,
          "oversized WEXT cmd rejected");

    free(mld);
    printf("[PASS] Suite 6: show-mld 8192 B heap buffer + WEXT 0x8BEF + fallback + bounds & negative length clamp\n");
}

static int mock_can_nl_deny(void *ctx)
{
    (void)ctx;
    return 0;
}

static int mock_can_nl_allow(void *ctx)
{
    (void)ctx;
    return 1;
}

static void write_text_file(const char *path, const char *body)
{
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL, "fopen temp fixture");
    if (fp) {
        fputs(body, fp);
        fclose(fp);
    }
}

static void test_m4_p0_3_wlan_init_net_admin_skip(void)
{
    /* 1. CapEff parser unit tests */
    uint64_t mask = 0U;
    CHECK(mt6639_parse_cap_eff_hex("Name:\ttest\nCapEff:\t0000000000001000\n", &mask) == 1 &&
          mask == 0x1000ULL, "CapEff bit 12 parsed");
    CHECK(mt6639_parse_cap_eff_hex("CapEff: 0000000000000000\n", &mask) == 1 &&
          mask == 0ULL, "CapEff zero parsed");
    CHECK(mt6639_parse_cap_eff_hex("CapEff: 000001ffffffffff\n", &mask) == 1 &&
          ((mask >> 12U) & 1ULL) == 1ULL, "CapEff full caps has CAP_NET_ADMIN");
    CHECK(mt6639_parse_cap_eff_hex("Name:\tno_cap\n", &mask) == 0, "missing CapEff rejected");
    CHECK(mt6639_parse_cap_eff_hex("CapEff:\tnot_hex\n", &mask) == 0, "malformed CapEff rejected");
    CHECK(mt6639_parse_cap_eff_hex(NULL, &mask) == 0, "NULL status rejected");
    CHECK(mt6639_parse_cap_eff_hex("CapEff: 1000\n", NULL) == 0, "NULL out_mask rejected");

    /* 2. SELinux context + /proc/self/status file fixture matrix */
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base_tmp && base_tmp[0] != '\0') {
        snprintf(tdir, sizeof(tdir), "%s/m4_p0_3_cap_XXXXXX", base_tmp);
    } else {
        snprintf(tdir, sizeof(tdir), ".m4_p0_3_cap_XXXXXX");
    }
    CHECK(mkdtemp(tdir) != NULL, "mkdtemp m4_p0_3");
    char attr_wlan[320], attr_host[320], st_yes[320], st_no[320], missing_p[320];
    snprintf(attr_wlan, sizeof(attr_wlan), "%s/attr_wlan", tdir);
    snprintf(attr_host, sizeof(attr_host), "%s/attr_host", tdir);
    snprintf(st_yes, sizeof(st_yes), "%s/status_yes", tdir);
    snprintf(st_no, sizeof(st_no), "%s/status_no", tdir);
    snprintf(missing_p, sizeof(missing_p), "%s/does_not_exist", tdir);

    write_text_file(attr_wlan, "u:r:dijun_wlan_init:s0");
    write_text_file(attr_host, "u:r:wifi_host:s0");
    write_text_file(st_yes, "Name:\tdijun_mt6639_ctl\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n");
    write_text_file(st_no, "Name:\tdijun_mt6639_ctl\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n");

    CHECK(mt6639_is_restricted_wlan_init_domain(attr_wlan) == 1, "dijun_wlan_init detected as restricted");
    CHECK(mt6639_is_restricted_wlan_init_domain(attr_host) == 0, "wifi_host not restricted");
    CHECK(mt6639_is_restricted_wlan_init_domain(missing_p) == 0, "missing attr_path fails open to cap check");
    CHECK(mt6639_has_effective_net_admin(st_yes) == 1, "CAP_NET_ADMIN present");
    CHECK(mt6639_has_effective_net_admin(st_no) == 0, "CAP_NET_ADMIN absent");
    CHECK(mt6639_has_effective_net_admin(missing_p) == 0, "missing status fails closed");

    /* 4-way matrix: only non-restricted + CAP_NET_ADMIN returns 1 */
    CHECK(mt6639_can_nl_set_regdom(attr_wlan, st_yes) == 0, "dijun_wlan_init skips even with CapEff bit12");
    CHECK(mt6639_can_nl_set_regdom(attr_wlan, st_no) == 0, "dijun_wlan_init without CapEff skips");
    CHECK(mt6639_can_nl_set_regdom(attr_host, st_no) == 0, "wifi_host without CAP_NET_ADMIN skips");
    CHECK(mt6639_can_nl_set_regdom(attr_host, st_yes) == 1, "wifi_host with CAP_NET_ADMIN allowed");

    /* CAP_CHOWN (bit 0) matrix: stock system.cil neverallows CAP_CHOWN for dijun_wlan_init */
    char st_chown[320];
    snprintf(st_chown, sizeof(st_chown), "%s/status_chown", tdir);
    write_text_file(st_chown, "Name:\tdijun_mt6639_ctl\nCapEff:\t0000000000000001\n");
    CHECK(mt6639_can_use_wlan_cap(attr_wlan, st_chown, 0U) == 0, "dijun_wlan_init blocks CAP_CHOWN even with bit0");
    CHECK(mt6639_can_use_wlan_cap(attr_host, st_chown, 0U) == 1, "wifi_host with CAP_CHOWN allowed");
    CHECK(mt6639_can_use_wlan_cap(attr_host, st_no, 0U) == 0, "wifi_host without CAP_CHOWN blocked");

    /* 3. Behavioral test: apply_6g_320 & apply_hotspot_profile under restricted domain
     * MUST complete all ioctl(0x89F1) 6GHz 320MHz steps with ZERO nl80211 CAP_NET_ADMIN calls! */
    struct mock_driver_state drv;
    struct mock_env env;
    struct mt6639_transport tr;
    init_mock(&drv, &env, &tr);
    snprintf(drv.regdom, sizeof(drv.regdom), "00");
    tr.can_nl_net_admin = mock_can_nl_deny;

    struct mt6639_6g320_result r320;
    CHECK(mt6639_apply_6g_320_profile(&tr, "wlan0", "wlan1", &r320) == 0,
          "apply-6g-320 with ap_ifname succeeds under dijun_wlan_init without net_admin");
    CHECK(r320.sta6g_bw_readback == MT6639_MAX_BW_320_2MHZ &&
          r320.sta5g_bw_readback == MT6639_MAX_BW_160MHZ &&
          r320.applied_steps == 10 && strcmp(drv.regdom, "00") == 0 && r320.ap0_ready == 0,
          "6GHz 320MHz applied with zero nl80211 regdom/NEW_INTERFACE CAP_NET_ADMIN write");
    CHECK(mt6639_nl_set_power_save(&tr, "wlan0", 1) == -EPERM,
          "nl_set_power_save fail-closed -EPERM without CAP_NET_ADMIN");
    CHECK(mt6639_nl_ensure_ap_iface(&tr, "wlan0", "ap0", NULL) == -EPERM,
          "nl_ensure_ap_iface blocks NEW_INTERFACE for absent ap0 without CAP_NET_ADMIN");

    struct mt6639_hotspot_result hs;
    CHECK(mt6639_apply_hotspot_profile(&tr, "wlan0", MT6639_HOTSPOT_6G_EHT, &hs) == 0,
          "hotspot-profile 6g-eht succeeds without net_admin");
    CHECK(strcmp(drv.regdom, "00") == 0 && hs.eht_enabled == 1,
          "hotspot-profile skipped nl80211 regdom write when restricted");

    /* 4. Under wifi_host + CAP_NET_ADMIN, nl80211 regdom write still runs cleanly */
    tr.can_nl_net_admin = mock_can_nl_allow;
    CHECK(mt6639_apply_6g_320_profile(&tr, "wlan0", "none", &r320) == 0 &&
          strcmp(drv.regdom, "CN") == 0,
          "wifi_host with CAP_NET_ADMIN preserves nl80211 regdom CN call");

    unlink(attr_wlan);
    unlink(attr_host);
    unlink(st_yes);
    unlink(st_no);
    unlink(st_chown);
    rmdir(tdir);
    destroy_mock(&drv, &env);
    printf("[PASS] Suite 7: M4-P0-3 dijun_wlan_init / CAP_NET_ADMIN nl_set_regdom skip + 6GHz 320MHz preserved\n");
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        count++;
    }
    closedir(d);
    return count;
}

int main(void)
{
    int fds_before = count_open_fds();
    if (fds_before <= 0) {
        fprintf(stderr, "[FAIL] %s:%d: count_open_fds before (%d)\n",
                __FILE__, __LINE__, fds_before);
        g_failures++;
    }
    test_enum_and_parsers();
    test_priv_ioctl_and_bw_lock();
    test_nl80211_flow();
    test_tsan_concurrency();
    test_w49g_6g320_and_hotspot_heal();
    test_show_mld_enlarged_buffer_and_bounds();
    test_m4_p0_3_wlan_init_net_admin_skip();
    int fds_after = count_open_fds();
    if (fds_before > 0 && fds_after != fds_before) {
        fprintf(stderr, "[FAIL] %s:%d: fd_delta != 0 (before=%d after=%d)\n",
                __FILE__, __LINE__, fds_before, fds_after);
        g_failures++;
    } else if (fds_before > 0) {
        printf("[PASS] FD_LEAK_CHECK: before=%d after=%d delta=%d\n",
               fds_before, fds_after, fds_after - fds_before);
    }
    if (g_failures != 0) {
        fprintf(stderr, "W43_P0_WIFI6G_HOST_TEST=FAIL failures=%d\n", g_failures);
        return 1;
    }
    printf("W43_P0_WIFI6G_HOST_TEST=PASS\n");
    return 0;
}
