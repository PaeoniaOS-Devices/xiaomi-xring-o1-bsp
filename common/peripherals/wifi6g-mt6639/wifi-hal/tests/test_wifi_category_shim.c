/* SPDX-License-Identifier: Apache-2.0
 * test_wifi_category_shim.c - 3-mode host unit test suite (Normal / ASan+UBSan+LSan / TSan)
 * for libsheng_wifi_category_v134.so (dijun_wifi_category_shim.c + wifi_caps_v134.c).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define sockaddr_storage kernel_sockaddr_storage
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#undef sockaddr_storage

#include <dirent.h>
#include <errno.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "wifi_caps_v134.h"

/* Cross-check fixed UAPI constants embedded in wifi_caps_v134.c against real kernel headers */
_Static_assert(NETLINK_GENERIC == 16, "NETLINK_GENERIC");
_Static_assert(NLM_F_DUMP_INTR == 0x10, "NLM_F_DUMP_INTR");
_Static_assert(NL80211_CMD_GET_WIPHY == 1, "CMD_GET_WIPHY");
_Static_assert(NL80211_CMD_GET_INTERFACE == 5, "CMD_GET_INTERFACE");
_Static_assert(NL80211_CMD_REQ_SET_REG == 27, "CMD_REQ_SET_REG");
_Static_assert(NL80211_CMD_SET_POWER_SAVE == 61, "CMD_SET_POWER_SAVE");
_Static_assert(NL80211_CMD_GET_POWER_SAVE == 62, "CMD_GET_POWER_SAVE");
_Static_assert(NL80211_ATTR_WIPHY == 1, "ATTR_WIPHY");
_Static_assert(NL80211_ATTR_IFINDEX == 3, "ATTR_IFINDEX");
_Static_assert(NL80211_ATTR_WIPHY_BANDS == 22, "ATTR_WIPHY_BANDS");
_Static_assert(NL80211_ATTR_REG_ALPHA2 == 33, "ATTR_REG_ALPHA2");
_Static_assert(NL80211_ATTR_PS_STATE == 93, "ATTR_PS_STATE");
_Static_assert(NL80211_ATTR_SPLIT_WIPHY_DUMP == 174, "ATTR_SPLIT_WIPHY_DUMP");
_Static_assert(NL80211_IFTYPE_STATION == 2, "IFTYPE_STATION");
_Static_assert(NL80211_BAND_ATTR_FREQS == 1, "BAND_ATTR_FREQS");
_Static_assert(NL80211_BAND_ATTR_IFTYPE_DATA == 9, "BAND_ATTR_IFTYPE_DATA");
_Static_assert(NL80211_BAND_IFTYPE_ATTR_IFTYPES == 1, "IFTYPE_ATTR_IFTYPES");
_Static_assert(NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY == 3, "IFTYPE_ATTR_HE_CAP_PHY");
_Static_assert(NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC == 8, "IFTYPE_ATTR_EHT_CAP_MAC");
_Static_assert(NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY == 9, "IFTYPE_ATTR_EHT_CAP_PHY");
_Static_assert(NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET == 10, "IFTYPE_ATTR_EHT_CAP_MCS_SET");
_Static_assert(NL80211_PS_DISABLED == 0 && NL80211_PS_ENABLED == 1, "PS states");

#define HISI_PRIV_CMD 0x89f1UL
#define HISI_PM_CMD   0x8bfdUL

struct TestPrivCmd {
    unsigned char *buf;
    uint32_t       size;
    uint32_t       len;
};

struct TestIwPoint {
    char    *pointer;
    uint16_t length;
    uint16_t flags;
};

struct TestIwreq {
    char               ifname[IFNAMSIZ];
    struct TestIwPoint data;
};

static int g_failures = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

struct MockSlot {
    int in_use;
    unsigned char reply[16384];
    size_t reply_len;
    int ready;
};

struct MockNl {
    pthread_mutex_t mu;
    int has_he;
    int has_eht;
    int fail_get_wiphy;
    int eof_get_wiphy;
    int corrupt_get_wiphy;
    int fail_get_ps;
    int fail_set_ps;
    int ps_enabled;
    int ps_enabled_wlan1;
    int set_ps_calls;
    int last_set_ps;
    int support_vendor_reg;
    int vendor_reg_rc;
    int vendor_reg_calls;
    int req_set_reg_calls;
    int req_set_reg_rc;
    int prepend_ooo_once;
    int ooo_on_req_set;
    int fam_err_override;
    uint32_t last_vendor_ifidx;
    uint32_t last_vendor_oui;
    uint32_t last_vendor_subcmd;
    uint16_t last_vendor_data_type;
    uint8_t last_vendor_data[8];
    size_t last_vendor_data_len;
    char regdom[3];
    int open_fds;
    struct MockSlot slots[64];
};

static int count_open_proc_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static uint32_t mock_nametoindex(void *ctx, const char *ifname)
{
    (void)ctx;
    if (ifname && strcmp(ifname, "wlan0") == 0) return 7U;
    if (ifname && strcmp(ifname, "wlan1") == 0) return 8U;
    return 0U;
}

static int mock_open(void *ctx)
{
    struct MockNl *m = (struct MockNl *)ctx;
    pthread_mutex_lock(&m->mu);
    for (int i = 0; i < 64; ++i) {
        if (!m->slots[i].in_use) {
            memset(&m->slots[i], 0, sizeof(m->slots[i]));
            m->slots[i].in_use = 1;
            m->open_fds++;
            pthread_mutex_unlock(&m->mu);
            return 200 + i;
        }
    }
    pthread_mutex_unlock(&m->mu);
    return -EMFILE;
}

static void mock_close(void *ctx, int fd)
{
    struct MockNl *m = (struct MockNl *)ctx;
    int idx = fd - 200;
    if (idx < 0 || idx >= 64) return;
    pthread_mutex_lock(&m->mu);
    if (m->slots[idx].in_use) {
        m->slots[idx].in_use = 0;
        m->open_fds--;
    }
    pthread_mutex_unlock(&m->mu);
}

static struct nlattr *add_a(struct nlmsghdr *h, uint16_t type, const void *data, uint16_t len)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len && data) memcpy((char *)a + NLA_HDRLEN, data, len);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static struct nlattr *nest_b(struct nlmsghdr *h, uint16_t type)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = (uint16_t)(type | NLA_F_NESTED);
    a->nla_len = NLA_HDRLEN;
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_HDRLEN;
    return a;
}

static void nest_e(struct nlmsghdr *h, struct nlattr *n)
{
    n->nla_len = (uint16_t)((char *)h + h->nlmsg_len - (char *)n);
}

static int mock_send(void *ctx, int fd, const void *buf, size_t len)
{
    struct MockNl *m = (struct MockNl *)ctx;
    int idx = fd - 200;
    if (idx < 0 || idx >= 64 || len < NLMSG_HDRLEN + GENL_HDRLEN) return -EINVAL;

    const struct nlmsghdr *req = (const struct nlmsghdr *)buf;
    const struct genlmsghdr *g = (const struct genlmsghdr *)((const char *)buf + NLMSG_HDRLEN);

    pthread_mutex_lock(&m->mu);
    struct MockSlot *s = &m->slots[idx];
    memset(s->reply, 0, sizeof(s->reply));
    struct nlmsghdr *h = (struct nlmsghdr *)s->reply;

    if (req->nlmsg_type == GENL_ID_CTRL && g->cmd == CTRL_CMD_GETFAMILY) {
        if (m->fam_err_override != 0) {
            h->nlmsg_type = NLMSG_ERROR;
            h->nlmsg_seq = req->nlmsg_seq;
            h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
            struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
            e->error = m->fam_err_override;
            s->reply_len = h->nlmsg_len;
            s->ready = 1;
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
        uint16_t fam = 42;
        h->nlmsg_type = GENL_ID_CTRL;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        add_a(h, CTRL_ATTR_FAMILY_ID, &fam, 2);
        s->reply_len = h->nlmsg_len;
        s->ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_INTERFACE) {
        uint32_t wiphy = 0, ifidx = 7;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_IFINDEX && a->nla_len >= NLA_HDRLEN + 4) {
                memcpy(&ifidx, p + NLA_HDRLEN, 4);
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) break;
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = 42;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        add_a(h, NL80211_ATTR_WIPHY, &wiphy, 4);
        add_a(h, NL80211_ATTR_IFINDEX, &ifidx, 4);
        s->reply_len = h->nlmsg_len;
        s->ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_WIPHY) {
        if (m->eof_get_wiphy) {
            s->reply_len = 0;
            s->ready = 1;
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
        if (m->corrupt_get_wiphy) {
            h->nlmsg_type = 42;
            h->nlmsg_seq = req->nlmsg_seq;
            h->nlmsg_len = 4; /* invalid < NLMSG_HDRLEN (16) */
            s->reply_len = NLMSG_HDRLEN;
            s->ready = 1;
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
        if (m->fail_get_wiphy) {
            h->nlmsg_type = NLMSG_ERROR;
            h->nlmsg_seq = req->nlmsg_seq;
            h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
            struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
            e->error = -ENODEV;
            s->reply_len = h->nlmsg_len;
            s->ready = 1;
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
        uint32_t wiphy = 0;
        h->nlmsg_type = 42;
        h->nlmsg_flags = NLM_F_MULTI;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
        add_a(h, NL80211_ATTR_WIPHY, &wiphy, 4);

        struct nlattr *bands = nest_b(h, NL80211_ATTR_WIPHY_BANDS);

        /* Band 2G (13 ch incl. ch12/13) */
        struct nlattr *b2 = nest_b(h, 0);
        struct nlattr *f2 = nest_b(h, NL80211_BAND_ATTR_FREQS);
        for (uint32_t i = 0; i < 13; ++i) {
            struct nlattr *fe = nest_b(h, (uint16_t)(i + 1));
            uint32_t mhz = 2412U + i * 5U;
            add_a(h, NL80211_FREQUENCY_ATTR_FREQ, &mhz, 4);
            nest_e(h, fe);
        }
        nest_e(h, f2);
        nest_e(h, b2);

        /* Band 5G (incl. UNII-4 5845/5865/5885) */
        struct nlattr *b5 = nest_b(h, 1);
        struct nlattr *f5 = nest_b(h, NL80211_BAND_ATTR_FREQS);
        const uint32_t ch5[] = { 5180, 5500, 5825, 5845, 5865, 5885 };
        for (uint32_t i = 0; i < 6; ++i) {
            struct nlattr *fe = nest_b(h, (uint16_t)(i + 1));
            add_a(h, NL80211_FREQUENCY_ATTR_FREQ, &ch5[i], 4);
            nest_e(h, fe);
        }
        nest_e(h, f5);
        nest_e(h, b5);

        /* Band 6G (60 ch + HE/EHT + MT6639 zero MCS quirk) */
        struct nlattr *b6 = nest_b(h, 3);
        struct nlattr *ifd = nest_b(h, NL80211_BAND_ATTR_IFTYPE_DATA);
        struct nlattr *e0 = nest_b(h, 1);
        struct nlattr *ift = nest_b(h, NL80211_BAND_IFTYPE_ATTR_IFTYPES);
        add_a(h, NL80211_IFTYPE_STATION, NULL, 0);
        nest_e(h, ift);
        if (m->has_he) {
            uint8_t he_phy[11] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
            add_a(h, NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY, he_phy, sizeof(he_phy));
        }
        if (m->has_eht) {
            uint8_t eht_phy[9] = { 0x6e, 0, 0, 0, 0, 0, 0, 0, 0 };
            uint8_t eht_mcs[9] = { 0 };
            add_a(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY, eht_phy, sizeof(eht_phy));
            add_a(h, NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET, eht_mcs, sizeof(eht_mcs));
        }
        nest_e(h, e0);
        nest_e(h, ifd);
        struct nlattr *f6 = nest_b(h, NL80211_BAND_ATTR_FREQS);
        for (uint32_t i = 0; i < 60; ++i) {
            struct nlattr *fe = nest_b(h, (uint16_t)(i + 1));
            uint32_t mhz = 5935U + i * 20U;
            add_a(h, NL80211_FREQUENCY_ATTR_FREQ, &mhz, 4);
            nest_e(h, fe);
        }
        nest_e(h, f6);
        nest_e(h, b6);
        nest_e(h, bands);

        struct nlmsghdr *done = (struct nlmsghdr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
        done->nlmsg_type = NLMSG_DONE;
        done->nlmsg_seq = req->nlmsg_seq;
        done->nlmsg_len = NLMSG_HDRLEN + 4;
        s->reply_len = (size_t)((char *)done + done->nlmsg_len - (char *)s->reply);
        s->ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_SET_POWER_SAVE) {
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
        if (m->fail_set_ps) {
            e->error = -EIO;
        } else {
            const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
            int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            uint32_t ifidx = 7U;
            int has_st = 0;
            uint32_t st = 0U;
            while (left >= (int)NLA_HDRLEN) {
                const struct nlattr *a = (const struct nlattr *)p;
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_IFINDEX && a->nla_len >= NLA_HDRLEN + 4) {
                    memcpy(&ifidx, p + NLA_HDRLEN, 4);
                } else if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_PS_STATE && a->nla_len >= NLA_HDRLEN + 4) {
                    memcpy(&st, p + NLA_HDRLEN, 4);
                    has_st = 1;
                }
                int adv = (int)NLA_ALIGN(a->nla_len);
                if (adv <= 0 || adv > left) break;
                p += adv;
                left -= adv;
            }
            if (has_st) {
                int en = (st == NL80211_PS_ENABLED) ? 1 : 0;
                if (ifidx == 8U) {
                    m->ps_enabled_wlan1 = en;
                } else {
                    m->ps_enabled = en;
                }
                m->last_set_ps = en;
                m->set_ps_calls++;
            }
            e->error = 0;
        }
        s->reply_len = h->nlmsg_len;
        s->ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_GET_POWER_SAVE) {
        if (m->fail_get_ps) {
            h->nlmsg_type = NLMSG_ERROR;
            h->nlmsg_seq = req->nlmsg_seq;
            h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
            struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
            e->error = -EOPNOTSUPP;
            s->reply_len = h->nlmsg_len;
            s->ready = 1;
        } else {
            uint32_t ifidx = 7U;
            const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
            int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            while (left >= (int)NLA_HDRLEN) {
                const struct nlattr *a = (const struct nlattr *)p;
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_IFINDEX && a->nla_len >= NLA_HDRLEN + 4) {
                    memcpy(&ifidx, p + NLA_HDRLEN, 4);
                }
                int adv = (int)NLA_ALIGN(a->nla_len);
                if (adv <= 0 || adv > left) break;
                p += adv;
                left -= adv;
            }
            int cur_ps = (ifidx == 8U) ? m->ps_enabled_wlan1 : m->ps_enabled;
            uint32_t st = cur_ps ? NL80211_PS_ENABLED : NL80211_PS_DISABLED;
            h->nlmsg_type = 42;
            h->nlmsg_seq = req->nlmsg_seq;
            h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
            add_a(h, NL80211_ATTR_PS_STATE, &st, 4);
            s->reply_len = h->nlmsg_len;
            s->ready = 1;
        }
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_VENDOR && m->support_vendor_reg) {
        m->vendor_reg_calls++;
        m->last_vendor_ifidx = 0U;
        m->last_vendor_oui = 0U;
        m->last_vendor_subcmd = 0U;
        m->last_vendor_data_type = 0U;
        m->last_vendor_data_len = 0U;
        memset(m->last_vendor_data, 0, sizeof(m->last_vendor_data));
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            uint16_t t = (uint16_t)(a->nla_type & NLA_TYPE_MASK);
            if (t == NL80211_ATTR_IFINDEX && a->nla_len >= NLA_HDRLEN + 4) {
                memcpy(&m->last_vendor_ifidx, p + NLA_HDRLEN, 4);
            } else if (t == NL80211_ATTR_VENDOR_ID && a->nla_len >= NLA_HDRLEN + 4) {
                memcpy(&m->last_vendor_oui, p + NLA_HDRLEN, 4);
            } else if (t == NL80211_ATTR_VENDOR_SUBCMD && a->nla_len >= NLA_HDRLEN + 4) {
                memcpy(&m->last_vendor_subcmd, p + NLA_HDRLEN, 4);
            } else if (t == NL80211_ATTR_VENDOR_DATA && a->nla_len >= NLA_HDRLEN) {
                size_t vl = (size_t)a->nla_len - NLA_HDRLEN;
                m->last_vendor_data_type = a->nla_type;
                m->last_vendor_data_len = vl;
                if (vl <= sizeof(m->last_vendor_data)) {
                    memcpy(m->last_vendor_data, p + NLA_HDRLEN, vl);
                    if (vl >= 7U && m->vendor_reg_rc == 0) {
                        m->regdom[0] = (char)m->last_vendor_data[4];
                        m->regdom[1] = (char)m->last_vendor_data[5];
                        m->regdom[2] = '\0';
                    }
                }
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) break;
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
        e->error = m->vendor_reg_rc;
        s->reply_len = h->nlmsg_len;
        s->ready = 1;
    } else if (req->nlmsg_type == 42 && g->cmd == NL80211_CMD_REQ_SET_REG) {
        m->req_set_reg_calls++;
        const char *p = (const char *)req + NLMSG_HDRLEN + GENL_HDRLEN;
        int left = (int)req->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        while (left >= (int)NLA_HDRLEN) {
            const struct nlattr *a = (const struct nlattr *)p;
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_REG_ALPHA2 && a->nla_len >= NLA_HDRLEN + 2) {
                m->regdom[0] = p[NLA_HDRLEN];
                m->regdom[1] = p[NLA_HDRLEN + 1];
                m->regdom[2] = '\0';
            }
            int adv = (int)NLA_ALIGN(a->nla_len);
            if (adv <= 0 || adv > left) break;
            p += adv;
            left -= adv;
        }
        h->nlmsg_type = NLMSG_ERROR;
        h->nlmsg_seq = req->nlmsg_seq;
        h->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);
        e->error = m->req_set_reg_rc;
        s->reply_len = h->nlmsg_len;
        s->ready = 1;
        if (m->ooo_on_req_set > 0) {
            m->prepend_ooo_once = m->ooo_on_req_set;
        }
    } else {
        pthread_mutex_unlock(&m->mu);
        return -EOPNOTSUPP;
    }

    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int mock_recv(void *ctx, int fd, void *buf, size_t cap)
{
    struct MockNl *m = (struct MockNl *)ctx;
    int idx = fd - 200;
    if (idx < 0 || idx >= 64) return -EBADF;
    pthread_mutex_lock(&m->mu);
    struct MockSlot *s = &m->slots[idx];
    if (!s->in_use || !s->ready) {
        pthread_mutex_unlock(&m->mu);
        return -EAGAIN;
    }
    if (m->prepend_ooo_once > 0 && s->ready) {
        m->prepend_ooo_once--;
        if (cap < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
            pthread_mutex_unlock(&m->mu);
            return -EMSGSIZE;
        }
        memset(buf, 0, NLMSG_HDRLEN + sizeof(struct nlmsgerr));
        struct nlmsghdr *oh = (struct nlmsghdr *)buf;
        oh->nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
        oh->nlmsg_type = NLMSG_ERROR;
        oh->nlmsg_seq = 9999U;
        struct nlmsgerr *oe = (struct nlmsgerr *)NLMSG_DATA(oh);
        oe->error = -EIO;
        pthread_mutex_unlock(&m->mu);
        return (int)oh->nlmsg_len;
    }
    size_t n = s->reply_len;
    if (n > cap) {
        pthread_mutex_unlock(&m->mu);
        return -EMSGSIZE;
    }
    memcpy(buf, s->reply, n);
    s->ready = 0;
    pthread_mutex_unlock(&m->mu);
    return (int)n;
}

static void init_mock(struct MockNl *m)
{
    memset(m, 0, sizeof(*m));
    pthread_mutex_init(&m->mu, NULL);
    m->has_he = 1;
    m->has_eht = 1;
    m->ps_enabled = 1;
    m->ps_enabled_wlan1 = 1;
    memcpy(m->regdom, "CN", 3);
    ShengNlTransport tr = {
        .open_nl = mock_open,
        .send_nl = mock_send,
        .recv_nl = mock_recv,
        .close_nl = mock_close,
        .nametoindex = mock_nametoindex,
        .ctx = m,
    };
    ShengSetNlTransportForTest(&tr);
}

static int call_priv(const char *ifname, const char *cmd, uint32_t size, uint32_t len, uint32_t *out_u32)
{
    unsigned char buf[128];
    memset(buf, 0, sizeof(buf));
    if (cmd) {
        size_t sl = strlen(cmd);
        if (sl >= sizeof(buf)) sl = sizeof(buf) - 1;
        memcpy(buf, cmd, sl);
    }
    struct TestPrivCmd priv = { .buf = buf, .size = size, .len = len };
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    if (ifname) {
        size_t il = strlen(ifname);
        if (il > IFNAMSIZ) il = IFNAMSIZ;
        memcpy(ifr.ifr_name, ifname, il);
    }
    ifr.ifr_data = (char *)&priv;
    int rc = ioctl(-1, HISI_PRIV_CMD, &ifr);
    if (rc == 0 && out_u32) {
        memcpy(out_u32, buf, sizeof(*out_u32));
    }
    return rc;
}

static int call_pm(const char *ifname, const char *cmd, uint16_t length, char *out_buf, size_t out_cap)
{
    char buf[64];
    memset(buf, 0, sizeof(buf));
    if (cmd) {
        size_t sl = strlen(cmd);
        if (sl >= sizeof(buf)) sl = sizeof(buf) - 1;
        memcpy(buf, cmd, sl);
    }
    struct TestIwreq wrq;
    memset(&wrq, 0, sizeof(wrq));
    if (ifname) {
        size_t il = strlen(ifname);
        if (il > IFNAMSIZ) il = IFNAMSIZ;
        memcpy(wrq.ifname, ifname, il);
    }
    wrq.data.pointer = buf;
    wrq.data.length = length;
    int rc = ioctl(-1, HISI_PM_CMD, &wrq);
    if (rc == 0 && out_buf && out_cap > 0) {
        size_t cp = (size_t)length < out_cap - 1 ? (size_t)length : out_cap - 1;
        memcpy(out_buf, buf, cp);
        out_buf[cp] = '\0';
    }
    return rc;
}

/* Matches libwifi_hal_hw_stock.z.so::ParsePowerMode (0x11934..0x11ce8) */
static int stock_parse_power_mode(const char *reply)
{
    if (strstr(reply, "sleep") != NULL) return 0;
    if (strstr(reply, "third") != NULL) return 1;
    if (strstr(reply, "init") != NULL) return 2;
    return -1;
}

static void test_category_and_mlo_cap(struct MockNl *m)
{
    struct ShengWifiCaps caps;
    EXPECT(ShengReadWifiCaps("wlan0", &caps) == 0, "ShengReadWifiCaps ok");
    EXPECT(caps.mask == 7U && caps.he == 1U && caps.eht == 1U, "mask=7 (HE|EHT)");
    EXPECT(caps.ch_2g_enabled == 13U, "2G 13 channels (incl. ch12/13)");
    EXPECT(caps.ch_5g_enabled == 6U, "5G incl. UNII-4 5845/5865/5885");
    EXPECT(caps.ch_6g_enabled == 60U, "6G 60 channels");
    EXPECT(caps.eht_320mhz_6g == 1U && caps.mt6639_mcs_zero_quirk_seen == 1U, "320MHz + zero MCS quirk");

    uint32_t val = 0;
    errno = ENOENT;
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 64, &val) == 0 && val == 7U, "CMD_WIFI_CATEGORY len=64 -> 7");
    EXPECT(errno == ENOENT, "errno preserved on intercepted ioctl");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 17, &val) == 0 && val == 7U, "CMD_WIFI_CATEGORY len=17 -> 7");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY_EXTRA", 64, 24, &val) != 0, "prefix mismatch rejected");

    /* MLO bit 7 auto-detection & A/B env toggle */
    unsetenv("DIJUN_WIFI_MLO_CAP");
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0, "feat auto EHT");
    EXPECT(val == 0x022000BBU, "auto + EHT -> 0x022000BB (MLO bit 7 ON)");
    EXPECT((val & 0x00000800U) == 0U, "Hi110x LP scan bit 11 == 0");

    /* Non-EHT (Wi-Fi 6 only) -> 0x0220003B */
    m->has_eht = 0;
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 64, &val) == 0 && val == 3U, "HE-only -> 3");
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0 && val == 0x0220003BU,
           "auto + non-EHT -> 0x0220003B");

    /* EHT without HE rejected as EOPNOTSUPP */
    m->has_he = 0;
    m->has_eht = 1;
    EXPECT(ShengReadWifiCaps("wlan0", &caps) == -EOPNOTSUPP, "EHT without HE rejected");
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0 && val == 0x0220003BU,
           "auto + probe error -> fail-closed 0x0220003B");

    /* Explicit env overrides */
    m->has_he = 1;
    m->has_eht = 1;
    setenv("DIJUN_WIFI_MLO_CAP", "0", 1);
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0 && val == 0x0220003BU,
           "DIJUN_WIFI_MLO_CAP=0 -> 0x0220003B");
    m->fail_get_wiphy = 1;
    setenv("DIJUN_WIFI_MLO_CAP", "1", 1);
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0 && val == 0x022000BBU,
           "DIJUN_WIFI_MLO_CAP=1 -> 0x022000BB");
    unsetenv("DIJUN_WIFI_MLO_CAP");
    EXPECT(call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &val) == 0 && val == 0x0220003BU,
           "auto + get_wiphy failure -> fail-closed 0x0220003B");
    m->fail_get_wiphy = 0;
    EXPECT(m->open_fds == 0, "no leaked mock netlink fds");
    printf("[PASS] Suite 1: CMD_WIFI_CATEGORY + 0x022000BB MLO bit 7 auto/env A/B\n");
}

static void test_power_mode_and_allow_ps(struct MockNl *m)
{
    char rep[32];

    /* Default (DIJUN_WIFI_ALLOW_PS unset): dynamic PS ALLOWED */
    unsetenv("DIJUN_WIFI_ALLOW_PS");
    EXPECT(call_pm("wlan0", "pow_mode sleep", 15, NULL, 0) == 0 && m->ps_enabled == 1, "sleep -> ps=1");
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0, "get_pow_mode after sleep");
    EXPECT(strcmp(rep, "sleep") == 0 && stock_parse_power_mode(rep) == 0, "get_pow_mode -> sleep (0)");

    EXPECT(call_pm("wlan0", "pow_mode third", 15, NULL, 0) == 0 && m->ps_enabled == 1, "third -> ps=1");
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0, "get_pow_mode after third");
    EXPECT(strcmp(rep, "third") == 0 && stock_parse_power_mode(rep) == 1, "get_pow_mode -> third (1)");

    EXPECT(call_pm("wlan0", "pow_mode init", 14, NULL, 0) == 0 && m->ps_enabled == 0, "init -> ps=0");
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0, "get_pow_mode after init");
    EXPECT(strcmp(rep, "init") == 0 && stock_parse_power_mode(rep) == 2, "get_pow_mode -> init (2)");

    /* External kernel PS toggle reflected truthfully by get_pow_mode */
    EXPECT(call_pm("wlan0", "pow_mode sleep", 15, NULL, 0) == 0 && m->ps_enabled == 1, "re-enter sleep");
    m->ps_enabled = 0;
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "init") == 0,
           "external ps=0 reported as init (2)");
    m->ps_enabled = 1;
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "sleep") == 0,
           "external ps=1 + cached sleep reported as sleep (0)");

    /* GET_POWER_SAVE failure falls back cleanly to cached mode (never empty string) */
    m->fail_get_ps = 1;
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "sleep") == 0,
           "get_pow_mode fallback to cached sleep");
    m->fail_get_ps = 0;

    /* SET_POWER_SAVE failure must not corrupt cached mode */
    m->fail_set_ps = 1;
    EXPECT(call_pm("wlan0", "pow_mode init", 14, NULL, 0) == 0, "set_pm fail still returns 0 to HAL");
    m->fail_set_ps = 0;
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "sleep") == 0,
           "cached sleep preserved on set_ps error");

    /* Explicit DIJUN_WIFI_ALLOW_PS=1 allows dynamic PS */
    setenv("DIJUN_WIFI_ALLOW_PS", "1", 1);
    EXPECT(call_pm("wlan0", "pow_mode third", 15, NULL, 0) == 0 && m->ps_enabled == 1, "ALLOW_PS=1 third->ps=1");

    /* Explicit DIJUN_WIFI_ALLOW_PS=0 forces CAM escape hatch */
    setenv("DIJUN_WIFI_ALLOW_PS", "0", 1);
    EXPECT(call_pm("wlan0", "pow_mode sleep", 15, NULL, 0) == 0 && m->ps_enabled == 0, "ALLOW_PS=0 sleep->ps=0");
    EXPECT(call_pm("wlan0", "pow_mode third", 15, NULL, 0) == 0 && m->ps_enabled == 0, "ALLOW_PS=0 third->ps=0");
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "init") == 0,
           "ALLOW_PS=0 get_pow_mode -> init (2)");
    unsetenv("DIJUN_WIFI_ALLOW_PS");

    /* Per-interface cache isolation: wlan1 init must not clobber wlan0 cached sleep */
    EXPECT(call_pm("wlan0", "pow_mode sleep", 15, NULL, 0) == 0 && m->ps_enabled == 1, "wlan0 sleep");
    EXPECT(call_pm("wlan1", "pow_mode init", 14, NULL, 0) == 0 && m->ps_enabled_wlan1 == 0, "wlan1 init");
    EXPECT(call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "sleep") == 0,
           "wlan0 cached sleep isolated from wlan1 init");
    EXPECT(call_pm("wlan1", "get_pow_mode", 13, rep, sizeof(rep)) == 0 && strcmp(rep, "init") == 0,
           "wlan1 reports init");

    /* Exact token boundary check */
    EXPECT(call_pm("wlan0", "pow_mode sleepy", 16, NULL, 0) != 0, "pow_mode sleepy rejected");
    EXPECT(call_pm("wlan0", "pow_mode third2", 16, NULL, 0) != 0, "pow_mode third2 rejected");
    EXPECT(call_pm("wlan0", "pow_mode initx", 15, NULL, 0) != 0, "pow_mode initx rejected");
    EXPECT(call_pm("wlan0", "get_pow_mode_x", 15, NULL, 0) != 0, "get_pow_mode_x rejected");

    /* ShengSetRegDom strict alpha2 validation + fallback to REQ_SET_REG */
    EXPECT(ShengSetRegDom("CN") == 0 && strcmp(m->regdom, "CN") == 0, "ShengSetRegDom CN");
    EXPECT(ShengSetRegDom("cn") == -EINVAL, "lowercase rejected");
    EXPECT(ShengSetRegDom("C1") == -EINVAL, "digit rejected");
    EXPECT(ShengSetRegDom("CHN") == -EINVAL, "3-char rejected");
    EXPECT(ShengSetRegDom("") == -EINVAL, "empty rejected");
    EXPECT(ShengSetRegDom(NULL) == -EINVAL, "NULL rejected");

    /* ShengSetRegDom MT6639 NL80211_CMD_VENDOR primary path wire verification */
    m->support_vendor_reg = 1;
    m->vendor_reg_rc = 0;
    m->vendor_reg_calls = 0;
    m->req_set_reg_calls = 0;
    EXPECT(ShengSetRegDom("JP") == 0 && strcmp(m->regdom, "JP") == 0, "ShengSetRegDom vendor JP ok");
    EXPECT(m->vendor_reg_calls == 1 && m->req_set_reg_calls == 0, "vendor primary skipped REQ_SET_REG");
    EXPECT(m->last_vendor_ifidx == 7U && m->last_vendor_oui == 0x001A11U && m->last_vendor_subcmd == 6U,
           "vendor ifidx/OUI/subcmd exact match");
    EXPECT(m->last_vendor_data_type == (uint16_t)(NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED) &&
           m->last_vendor_data_len == 8U &&
           m->last_vendor_data[0] == 7U && m->last_vendor_data[1] == 0U &&
           m->last_vendor_data[2] == 8U && m->last_vendor_data[3] == 0U &&
           m->last_vendor_data[4] == 'J' && m->last_vendor_data[5] == 'P' &&
           m->last_vendor_data[6] == 0U && m->last_vendor_data[7] == 0U,
           "vendor inner nlattr nla_len=7 + 1B zero pad exact match");
    m->vendor_reg_rc = -EALREADY;
    EXPECT(ShengSetRegDom("CN") == 0 && m->req_set_reg_calls == 0, "vendor -EALREADY succeeds");
    m->vendor_reg_rc = -EOPNOTSUPP;
    EXPECT(ShengSetRegDom("CN") == 0 && m->req_set_reg_calls == 1 && strcmp(m->regdom, "CN") == 0,
           "vendor -EOPNOTSUPP falls back to REQ_SET_REG");
    /* Positive corrupt NLMSG_ERROR(+1) must NEVER be misread as ACK success (0) */
    m->vendor_reg_rc = 1;
    m->req_set_reg_rc = 1;
    EXPECT(ShengSetRegDom("CN") == -EPROTO, "positive NLMSG_ERROR(+1) rejected as -EPROTO");
    /* Fallback REQ_SET_REG skips out-of-order stale frame and accepts -EALREADY / -EINPROGRESS */
    m->vendor_reg_rc = -EOPNOTSUPP;
    m->req_set_reg_rc = 0;
    m->prepend_ooo_once = 2;
    m->ooo_on_req_set = 2;
    EXPECT(ShengSetRegDom("CN") == 0, "GETFAMILY and fallback REQ_SET_REG skip preceding OOO frames");
    EXPECT(m->prepend_ooo_once == 0, "fallback REQ_SET_REG OOO frames actually consumed");
    m->ooo_on_req_set = 0;
    m->req_set_reg_rc = -EALREADY;
    EXPECT(ShengSetRegDom("CN") == 0, "fallback REQ_SET_REG -EALREADY succeeds");
    m->req_set_reg_rc = -EINPROGRESS;
    EXPECT(ShengSetRegDom("CN") == 0, "fallback REQ_SET_REG -EINPROGRESS succeeds");
    /* Positive corrupt NLMSG_ERROR(+42) on GETFAMILY must return -EPROTO, never +42 */
    m->fam_err_override = 42;
    EXPECT(ShengSetRegDom("CN") == -EPROTO, "GETFAMILY positive error(+42) -> -EPROTO");
    m->fam_err_override = 0;
    m->req_set_reg_rc = 0;
    m->vendor_reg_rc = 0;
    m->support_vendor_reg = 0;
    EXPECT(m->open_fds == 0, "no leaked mock fds");
    printf("[PASS] Suite 2: DIJUN_WIFI_ALLOW_PS + pow_mode sleep/third/init + get_pow_mode + regdom\n");
}

static void test_edge_and_bounds(struct MockNl *m)
{
    uint32_t val = 0;
    EXPECT(ioctl(-1, HISI_PRIV_CMD, NULL) == -1, "NULL arg 0x89f1 safe");
    EXPECT(ioctl(-1, HISI_PM_CMD, NULL) == -1, "NULL arg 0x8bfd safe");
    EXPECT(call_priv("", "CMD_WIFI_CATEGORY", 64, 64, &val) == -1, "empty ifname 0x89f1 rejected");
    EXPECT(call_priv("0123456789ABCDEF", "CMD_WIFI_CATEGORY", 64, 64, &val) == -1, "unterminated ifname rejected");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 16, 16, &val) == -1, "short priv.size < 32 rejected");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 0, &val) == -1, "priv.len == 0 rejected");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 65, &val) == -1, "priv.len > priv.size rejected");
    EXPECT(call_priv("wlan0", "CMD_WIFI_CATEGORY", 70000, 64, &val) == -1, "priv.size > 65536 rejected");

    struct TestPrivCmd null_buf_priv = { .buf = NULL, .size = 64, .len = 18 };
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "wlan0");
    ifr.ifr_data = (char *)&null_buf_priv;
    EXPECT(ioctl(-1, HISI_PRIV_CMD, &ifr) == -1, "NULL priv.buf rejected");
    ifr.ifr_data = NULL;
    EXPECT(ioctl(-1, HISI_PRIV_CMD, &ifr) == -1, "NULL ifr_data rejected");

    struct TestIwreq wrq;
    memset(&wrq, 0, sizeof(wrq));
    strcpy(wrq.ifname, "wlan0");
    wrq.data.pointer = NULL;
    wrq.data.length = 13;
    EXPECT(ioctl(-1, HISI_PM_CMD, &wrq) == -1, "NULL wrq.data.pointer rejected");
    EXPECT(call_pm("wlan0", "get_pow_mode", 0, NULL, 0) == -1, "wrq.data.length == 0 rejected");
    EXPECT(call_pm("wlan0", "get_pow_mode", 4, NULL, 0) == -1, "short wrq.data.length == 4 rejected");
    EXPECT(call_pm("wlan0", "get_pow_mode", 300, NULL, 0) == -1, "wrq.data.length > 256 rejected");
    EXPECT(call_pm("", "pow_mode sleep", 15, NULL, 0) == -1, "empty ifname 0x8bfd rejected");
    EXPECT(call_pm("0123456789ABCDEF", "pow_mode sleep", 15, NULL, 0) == -1, "unterminated ifname 0x8bfd rejected");

    EXPECT(ShengReadWifiCaps(NULL, NULL) == -EINVAL, "NULL caps args");
    EXPECT(ShengSetPowerSave(NULL, 1) == -EINVAL, "NULL set_ps args");
    EXPECT(ShengGetPowerSave("wlan0", NULL) == -EINVAL, "NULL get_ps out");
    EXPECT(ShengReadWifiCaps("nonexistent0", &(struct ShengWifiCaps){0}) == -ENODEV, "unknown iface -ENODEV");

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define TEST_UNDER_SANITIZER 1
#endif
#endif
#if !defined(TEST_UNDER_SANITIZER) && (defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__))
#define TEST_UNDER_SANITIZER 1
#endif
#if !defined(TEST_UNDER_SANITIZER)
    /* Non-sanitizer production safe_copy path: PROT_NONE pointer must return -1 without SIGSEGV */
    void *bad_page = mmap(NULL, 4096U, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_page != MAP_FAILED) {
        EXPECT(ioctl(-1, HISI_PRIV_CMD, bad_page) == -1, "PROT_NONE arg 0x89f1 fail-closed no crash");
        EXPECT(ioctl(-1, HISI_PM_CMD, bad_page) == -1, "PROT_NONE arg 0x8bfd fail-closed no crash");
        munmap(bad_page, 4096U);
    }
#endif

    /* EOF (recv_nl == 0) and corrupt nlmsg_len < 16 must fail-closed with -EPROTO immediately */
    struct ShengWifiCaps bad_caps;
    m->eof_get_wiphy = 1;
    EXPECT(ShengReadWifiCaps("wlan0", &bad_caps) == -EPROTO, "GET_WIPHY EOF returns -EPROTO without timeout spin");
    m->eof_get_wiphy = 0;
    m->corrupt_get_wiphy = 1;
    EXPECT(ShengReadWifiCaps("wlan0", &bad_caps) == -EPROTO, "GET_WIPHY corrupt nlmsg_len returns -EPROTO");
    m->corrupt_get_wiphy = 0;

    EXPECT(m->open_fds == 0, "no leaked mock fds after negative cases");
    printf("[PASS] Suite 3: NULL / short buffer / oversized / unterminated ifname bounds\n");
}

struct WorkerArg {
    int tid;
    int errors;
};

static void *concurrency_worker(void *p)
{
    struct WorkerArg *a = (struct WorkerArg *)p;
    for (int i = 0; i < 200; ++i) {
        uint32_t v = 0;
        if (call_priv("wlan0", "CMD_WIFI_CATEGORY", 64, 64, &v) != 0 || v != 7U) {
            a->errors++;
        }
        if (call_priv("wlan0", "GET_WIFI_PRIV_FEATURE_CAPABILITY", 64, 64, &v) != 0 || v != 0x022000BBU) {
            a->errors++;
        }
        const char *pm = (i % 3 == 0) ? "pow_mode sleep" : ((i % 3 == 1) ? "pow_mode third" : "pow_mode init");
        if (call_pm("wlan0", pm, (uint16_t)(strlen(pm) + 1U), NULL, 0) != 0) {
            a->errors++;
        }
        char rep[16];
        if (call_pm("wlan0", "get_pow_mode", 13, rep, sizeof(rep)) != 0 || stock_parse_power_mode(rep) < 0) {
            a->errors++;
        }
    }
    return NULL;
}

static void test_concurrency_and_log_cap(struct MockNl *m, const char *log_path)
{
    unsetenv("DIJUN_WIFI_ALLOW_PS");
    unsetenv("DIJUN_WIFI_MLO_CAP");
    m->has_he = 1;
    m->has_eht = 1;
    m->fail_get_wiphy = 0;
    m->fail_get_ps = 0;
    m->fail_set_ps = 0;

    pthread_t th[8];
    struct WorkerArg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].tid = i;
        args[i].errors = 0;
        EXPECT(pthread_create(&th[i], NULL, concurrency_worker, &args[i]) == 0, "pthread_create");
    }
    int tot_err = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
        tot_err += args[i].errors;
    }
    EXPECT(tot_err == 0, "8x200 concurrent ioctls zero errors");
    EXPECT(m->open_fds == 0, "zero leaked mock netlink fds under concurrency");

    FILE *fp = fopen(log_path, "r");
    EXPECT(fp != NULL, "diagnostic log created");
    int lines = 0;
    char lbuf[512];
    while (fgets(lbuf, sizeof(lbuf), fp) != NULL) lines++;
    fclose(fp);
    EXPECT(lines > 0 && lines <= 24, "diagnostic log strictly bounded <= 24 lines");
    printf("[PASS] Suite 4: 8-thread x 200-iter TSan stress + log cap (%d <= 24 lines)\n", lines);
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base && base[0] != '\0') {
        snprintf(tdir, sizeof(tdir), "%s/wifi_cat_shim_XXXXXX", base);
    } else {
        snprintf(tdir, sizeof(tdir), ".wifi_cat_shim_XXXXXX");
    }
    if (!mkdtemp(tdir)) {
        perror("mkdtemp");
        return 1;
    }
    char log_path[320];
    snprintf(log_path, sizeof(log_path), "%s/shim.log", tdir);
    setenv("DIJUN_WIFI_SHIM_LOG", log_path, 1);

    int fd_before = count_open_proc_fds();

    struct MockNl m;
    init_mock(&m);
    test_category_and_mlo_cap(&m);
    test_power_mode_and_allow_ps(&m);
    test_edge_and_bounds(&m);
    test_concurrency_and_log_cap(&m, log_path);
    ShengSetNlTransportForTest(NULL);
    pthread_mutex_destroy(&m.mu);

    int fd_after = count_open_proc_fds();
    unlink(log_path);
    rmdir(tdir);

    if (fd_before < 0 || fd_after != fd_before) {
        fprintf(stderr, "[FAIL] fd leak detected: before=%d after=%d delta=%d\n",
                fd_before, fd_after, fd_after - fd_before);
        g_failures++;
    } else {
        printf("[PASS] Suite 5: fd_delta=0 (before=%d after=%d)\n", fd_before, fd_after);
    }

    if (g_failures != 0) {
        fprintf(stderr, "WIFI_CATEGORY_SHIM_TEST=FAIL failures=%d\n", g_failures);
        return 1;
    }
    printf("WIFI_CATEGORY_SHIM_TEST=PASS\n");
    return 0;
}
