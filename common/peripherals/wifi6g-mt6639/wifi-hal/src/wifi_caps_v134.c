/* SPDX-License-Identifier: Apache-2.0
 * wifi_caps_v134.c - Pure musl nl80211 Wi-Fi 7 (HE / EHT / 6GHz / 320MHz)
 * capability & power-save helper for dijun MT6639 on HarmonyOS NEXT 7.0 + Linux 6.18.
 *
 * Archived & hardened for Mod06 WS-A:
 *   1. Explicit MT6639 Band 4 (6GHz) zero EHT_CAP_MCS_SET quirk tolerance
 *   2. 2.4GHz / 5GHz (incl. UNII-4 up to 5895 MHz) / 6GHz enabled channel & 320MHz telemetry
 *   3. NL80211_CMD_SET_POWER_SAVE / GET_POWER_SAVE / REQ_SET_REG helpers
 *   4. Thread-safe pluggable ShengNlTransport snapshot under mutex (TSan clean)
 *   5. Fixed Linux UAPI netlink/genl/nl80211 ABI definitions with _Static_assert
 *   6. Index-based netlink attribute iteration (zero past-the-end pointer UB)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "wifi_caps_v134.h"

#include <errno.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Fixed Linux ABI uapi/linux/{netlink,genetlink,nl80211}.h constants
 * (verified against Linux 6.18 UAPI headers and static-asserted in host unit tests). */
#define CAPS_NETLINK_GENERIC                      16
#define CAPS_NLM_F_REQUEST                        0x0001U
#define CAPS_NLM_F_MULTI                          0x0002U
#define CAPS_NLM_F_ACK                            0x0004U
#define CAPS_NLM_F_DUMP_INTR                      0x0010U
#define CAPS_NLM_F_DUMP                           0x0300U
#define CAPS_NLMSG_ERROR                          0x0002U
#define CAPS_NLMSG_DONE                           0x0003U
#define CAPS_GENL_ID_CTRL                         0x0010U
#define CAPS_CTRL_CMD_GETFAMILY                   3U
#define CAPS_CTRL_ATTR_FAMILY_ID                  1U
#define CAPS_CTRL_ATTR_FAMILY_NAME                2U
#define CAPS_NLA_TYPE_MASK                        0x3FFFU

#define CAPS_NL80211_CMD_GET_WIPHY                1U
#define CAPS_NL80211_CMD_GET_INTERFACE            5U
#define CAPS_NL80211_CMD_REQ_SET_REG              27U
#define CAPS_NL80211_CMD_SET_POWER_SAVE           61U
#define CAPS_NL80211_CMD_GET_POWER_SAVE           62U
#define CAPS_NL80211_CMD_VENDOR                   103U
#define CAPS_NL80211_ATTR_VENDOR_ID               195U
#define CAPS_NL80211_ATTR_VENDOR_SUBCMD           196U
#define CAPS_NL80211_ATTR_VENDOR_DATA             197U
#define CAPS_NLA_F_NESTED                         0x8000U
#define CAPS_MTK_GOOGLE_OUI                       0x001A11U
#define CAPS_MTK_SUBCMD_SET_COUNTRY_CODE          6U
#define CAPS_MTK_ATTR_COUNTRY_CODE                8U

#define CAPS_NL80211_ATTR_WIPHY                   1U
#define CAPS_NL80211_ATTR_IFINDEX                 3U
#define CAPS_NL80211_ATTR_WIPHY_BANDS             22U
#define CAPS_NL80211_ATTR_REG_ALPHA2              33U
#define CAPS_NL80211_ATTR_PS_STATE                93U
#define CAPS_NL80211_ATTR_SPLIT_WIPHY_DUMP        174U

#define CAPS_NL80211_IFTYPE_STATION               2U
#define CAPS_NL80211_BAND_ATTR_FREQS              1U
#define CAPS_NL80211_BAND_ATTR_IFTYPE_DATA        9U
#define CAPS_NL80211_BAND_IFTYPE_ATTR_IFTYPES     1U
#define CAPS_NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY  3U
#define CAPS_NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MAC 8U
#define CAPS_NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY 9U
#define CAPS_NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS 10U

#define CAPS_NL80211_FREQUENCY_ATTR_FREQ          1U
#define CAPS_NL80211_FREQUENCY_ATTR_DISABLED      2U

#define CAPS_NL80211_PS_DISABLED                  0U
#define CAPS_NL80211_PS_ENABLED                   1U

struct caps_sockaddr_nl {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};

struct caps_nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};

struct caps_nlmsgerr {
    int32_t              error;
    struct caps_nlmsghdr msg;
};

struct caps_genlmsghdr {
    uint8_t  cmd;
    uint8_t  version;
    uint16_t reserved;
};

struct caps_nlattr {
    uint16_t nla_len;
    uint16_t nla_type;
};

_Static_assert(sizeof(struct caps_sockaddr_nl) == 12, "sockaddr_nl ABI == 12B");
_Static_assert(sizeof(struct caps_nlmsghdr) == 16, "nlmsghdr ABI == 16B");
_Static_assert(sizeof(struct caps_nlmsgerr) == 20, "nlmsgerr ABI == 20B");
_Static_assert(sizeof(struct caps_genlmsghdr) == 4, "genlmsghdr ABI == 4B");
_Static_assert(sizeof(struct caps_nlattr) == 4, "nlattr ABI == 4B");

#define CAPS_NLMSG_HDRLEN  ((size_t)sizeof(struct caps_nlmsghdr))
#define CAPS_GENL_HDRLEN   ((size_t)sizeof(struct caps_genlmsghdr))
#define CAPS_NLA_HDRLEN    ((size_t)sizeof(struct caps_nlattr))

static inline size_t caps_align4(size_t len)
{
    return (len + 3U) & ~3U;
}

static pthread_mutex_t g_transport_mu = PTHREAD_MUTEX_INITIALIZER;
static ShengNlTransport g_test_transport;
static int g_has_test_transport = 0;

static int snapshot_transport(ShengNlTransport *out)
{
    int has = 0;
    pthread_mutex_lock(&g_transport_mu);
    has = g_has_test_transport;
    if (has && out != NULL) {
        *out = g_test_transport;
    }
    pthread_mutex_unlock(&g_transport_mu);
    return has;
}

__attribute__((visibility("default")))
void ShengSetNlTransportForTest(const ShengNlTransport *transport)
{
    pthread_mutex_lock(&g_transport_mu);
    if (transport != NULL) {
        g_test_transport = *transport;
        g_has_test_transport = 1;
    } else {
        memset(&g_test_transport, 0, sizeof(g_test_transport));
        g_has_test_transport = 0;
    }
    pthread_mutex_unlock(&g_transport_mu);
}

struct Query {
    int              fd;
    int              family;
    uint32_t         seq;
    int64_t          deadline;
    int              has_tr;
    ShengNlTransport tr;
};

static int64_t millis(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint32_t read_u32_unaligned(const uint8_t *p)
{
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint16_t read_u16_unaligned(const uint8_t *p)
{
    uint16_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static int add_attr(uint8_t *buf, size_t buf_cap, uint16_t type,
                    const void *value, size_t size)
{
    struct caps_nlmsghdr h;
    memcpy(&h, buf, sizeof(h));
    size_t cur = caps_align4((size_t)h.nlmsg_len);
    size_t raw_len = CAPS_NLA_HDRLEN + size;
    if (raw_len > 0xFFFFU) {
        return -EINVAL;
    }
    size_t aligned_len = caps_align4(raw_len);
    if (cur > buf_cap || aligned_len > buf_cap - cur) {
        return -ENOSPC;
    }
    struct caps_nlattr a;
    a.nla_len = (uint16_t)raw_len;
    a.nla_type = type;
    memset(buf + cur, 0, aligned_len);
    memcpy(buf + cur, &a, sizeof(a));
    if (size > 0U && value != NULL) {
        memcpy(buf + cur + CAPS_NLA_HDRLEN, value, size);
    }
    h.nlmsg_len = (uint32_t)(cur + aligned_len);
    memcpy(buf, &h, sizeof(h));
    return 0;
}

static uint32_t resolve_ifindex(const char *ifname, const ShengNlTransport *tr, int has_tr)
{
    if (has_tr && tr->nametoindex != NULL) {
        return tr->nametoindex(tr->ctx, ifname);
    }
    return if_nametoindex(ifname);
}

static int open_query(struct Query *q)
{
    memset(q, 0, sizeof(*q));
    q->fd = -1;
    q->deadline = millis() + 1500;
    q->has_tr = snapshot_transport(&q->tr);
    if (q->has_tr && q->tr.open_nl != NULL) {
        q->fd = q->tr.open_nl(q->tr.ctx);
        return q->fd < 0 ? q->fd : 0;
    }
    q->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, CAPS_NETLINK_GENERIC);
    if (q->fd < 0) {
        return -errno;
    }
    struct caps_sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 350000;
    if (bind(q->fd, (struct sockaddr *)&local, sizeof(local)) != 0 ||
        setsockopt(q->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        int err = -errno;
        close(q->fd);
        q->fd = -1;
        return err;
    }
    return 0;
}

static void close_query(struct Query *q)
{
    if (q->fd < 0) {
        return;
    }
    if (q->has_tr && q->tr.close_nl != NULL) {
        q->tr.close_nl(q->tr.ctx, q->fd);
    } else {
        close(q->fd);
    }
    q->fd = -1;
}

static int send_query_msg(struct Query *q, const void *buf, size_t len)
{
    if (q->has_tr && q->tr.send_nl != NULL) {
        return q->tr.send_nl(q->tr.ctx, q->fd, buf, len);
    }
    struct caps_sockaddr_nl peer;
    memset(&peer, 0, sizeof(peer));
    peer.nl_family = AF_NETLINK;
    for (;;) {
        ssize_t sn = sendto(q->fd, buf, len, 0, (struct sockaddr *)&peer, sizeof(peer));
        if (sn >= 0) {
            return ((size_t)sn == len) ? 0 : -EIO;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

static int send_request(struct Query *q, uint16_t type, uint8_t cmd, uint16_t flags,
                        uint16_t attr1, const void *val1, size_t size1,
                        uint16_t attr2, const void *val2, size_t size2,
                        int split)
{
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct caps_nlmsghdr h;
    struct caps_genlmsghdr g;
    memset(&h, 0, sizeof(h));
    memset(&g, 0, sizeof(g));
    h.nlmsg_len = (uint32_t)(CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN);
    h.nlmsg_type = type;
    h.nlmsg_flags = (uint16_t)(CAPS_NLM_F_REQUEST | flags);
    h.nlmsg_seq = ++q->seq;
    g.cmd = cmd;
    g.version = 1U;
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + CAPS_NLMSG_HDRLEN, &g, sizeof(g));

    if (attr1 > 0U) {
        int rc = add_attr(buf, sizeof(buf), attr1, val1, size1);
        if (rc != 0) {
            return rc;
        }
    }
    if (attr2 > 0U) {
        int rc = add_attr(buf, sizeof(buf), attr2, val2, size2);
        if (rc != 0) {
            return rc;
        }
    }
    if (split) {
        int rc = add_attr(buf, sizeof(buf), CAPS_NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0U);
        if (rc != 0) {
            return rc;
        }
    }
    memcpy(&h, buf, sizeof(h));
    return send_query_msg(q, buf, (size_t)h.nlmsg_len);
}

static int receive_msg(struct Query *q, uint8_t *buf, size_t cap)
{
    for (;;) {
        if (millis() >= q->deadline) {
            return -ETIMEDOUT;
        }
        if (q->has_tr && q->tr.recv_nl != NULL) {
            int rn = q->tr.recv_nl(q->tr.ctx, q->fd, buf, cap);
            if (rn == 0 || (rn > 0 && (size_t)rn > cap)) {
                return -EPROTO;
            }
            return rn;
        }
        struct caps_sockaddr_nl peer;
        memset(&peer, 0, sizeof(peer));
        struct iovec iov = { buf, cap };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &peer;
        msg.msg_namelen = sizeof(peer);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t n = recvmsg(q->fd, &msg, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0 || (msg.msg_flags & MSG_TRUNC) != 0 || peer.nl_pid != 0U) {
            return -EPROTO;
        }
        return (int)n;
    }
}

static int next_attr(const uint8_t *base, size_t total, size_t *off,
                     uint16_t *type_out, const uint8_t **data_out, size_t *len_out)
{
    if (*off + CAPS_NLA_HDRLEN > total) {
        return 0;
    }
    struct caps_nlattr a;
    memcpy(&a, base + *off, sizeof(a));
    if (a.nla_len < CAPS_NLA_HDRLEN || (size_t)a.nla_len > total - *off) {
        return 0;
    }
    *type_out = (uint16_t)(a.nla_type & CAPS_NLA_TYPE_MASK);
    *data_out = base + *off + CAPS_NLA_HDRLEN;
    *len_out = (size_t)a.nla_len - CAPS_NLA_HDRLEN;
    size_t step = caps_align4((size_t)a.nla_len);
    *off = (step <= total - *off) ? (*off + step) : total;
    return 1;
}

static int error_message(const uint8_t *msg_ptr, const struct caps_nlmsghdr *h, int allow_zero_ack)
{
    if (h->nlmsg_type != CAPS_NLMSG_ERROR) {
        return 0;
    }
    if ((size_t)h->nlmsg_len < CAPS_NLMSG_HDRLEN + sizeof(struct caps_nlmsgerr)) {
        return -EPROTO;
    }
    struct caps_nlmsgerr e;
    memcpy(&e, msg_ptr + CAPS_NLMSG_HDRLEN, sizeof(e));
    if (e.error == 0) {
        return allow_zero_ack ? 1 : -EPROTO;
    }
    return (e.error < 0) ? (int)e.error : -EPROTO;
}

static int wait_ack_frames(struct Query *q, uint8_t *buf, size_t cap)
{
    for (unsigned frame = 0U; frame < 8U; ++frame) {
        int n = receive_msg(q, buf, cap);
        if (n < 0) {
            return n;
        }
        size_t total = (size_t)n;
        if (total < CAPS_NLMSG_HDRLEN) {
            return -EPROTO;
        }
        size_t off = 0U;
        while (off + CAPS_NLMSG_HDRLEN <= total) {
            struct caps_nlmsghdr h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.nlmsg_len < CAPS_NLMSG_HDRLEN || (size_t)h.nlmsg_len > total - off) {
                return -EPROTO;
            }
            size_t step = caps_align4((size_t)h.nlmsg_len);
            if (h.nlmsg_seq == q->seq) {
                int er = error_message(buf + off, &h, 1);
                if (er == 1) {
                    return 0;
                }
                if (er < 0) {
                    return er;
                }
            }
            if (step > total - off) {
                break;
            }
            off += step;
        }
    }
    return -EPROTO;
}

static int resolve_nl80211_family(struct Query *q, uint8_t *buf, size_t cap)
{
    int rc = send_request(q, CAPS_GENL_ID_CTRL, CAPS_CTRL_CMD_GETFAMILY, 0U,
                          CAPS_CTRL_ATTR_FAMILY_NAME, "nl80211", 8U,
                          0U, NULL, 0U, 0);
    if (rc != 0) {
        return rc;
    }
    for (unsigned frame = 0U; frame < 8U; ++frame) {
        int n = receive_msg(q, buf, cap);
        if (n < 0) {
            return n;
        }
        size_t total = (size_t)n;
        if (total < CAPS_NLMSG_HDRLEN) {
            return -EPROTO;
        }
        int saw_expected = 0;
        size_t off = 0U;
        while (off + CAPS_NLMSG_HDRLEN <= total) {
            struct caps_nlmsghdr h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.nlmsg_len < CAPS_NLMSG_HDRLEN || (size_t)h.nlmsg_len > total - off) {
                return -EPROTO;
            }
            if (h.nlmsg_seq == q->seq) {
                saw_expected = 1;
                rc = error_message(buf + off, &h, 0);
                if (rc != 0) {
                    return rc;
                }
                if (h.nlmsg_type == CAPS_GENL_ID_CTRL &&
                    (size_t)h.nlmsg_len >= CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN) {
                    const uint8_t *ap = buf + off + CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN;
                    size_t al = (size_t)h.nlmsg_len - CAPS_NLMSG_HDRLEN - CAPS_GENL_HDRLEN;
                    size_t aoff = 0U;
                    uint16_t at = 0U;
                    const uint8_t *ad = NULL;
                    size_t adl = 0U;
                    while (next_attr(ap, al, &aoff, &at, &ad, &adl)) {
                        if (at == CAPS_CTRL_ATTR_FAMILY_ID && adl == 2U) {
                            uint16_t fid = read_u16_unaligned(ad);
                            if (fid > 0U) {
                                q->family = (int)fid;
                            }
                        }
                    }
                }
            }
            size_t step = caps_align4((size_t)h.nlmsg_len);
            if (step > total - off) {
                break;
            }
            off += step;
        }
        if (q->family > 0) {
            return 0;
        }
        if (saw_expected) {
            return -ENOENT;
        }
    }
    return -ENOENT;
}

static void parse_freqs(const uint8_t *data, size_t len, struct ShengWifiCaps *caps)
{
    size_t off = 0U;
    uint16_t ft = 0U;
    const uint8_t *fd = NULL;
    size_t fl = 0U;
    while (next_attr(data, len, &off, &ft, &fd, &fl)) {
        uint32_t mhz = 0U;
        int disabled = 0;
        size_t ioff = 0U;
        uint16_t it = 0U;
        const uint8_t *id = NULL;
        size_t il = 0U;
        while (next_attr(fd, fl, &ioff, &it, &id, &il)) {
            if (it == CAPS_NL80211_FREQUENCY_ATTR_FREQ && il == 4U) {
                mhz = read_u32_unaligned(id);
            } else if (it == CAPS_NL80211_FREQUENCY_ATTR_DISABLED) {
                disabled = 1;
            }
        }
        if (!disabled && mhz > 0U) {
            if (mhz >= 2412U && mhz <= 2484U) {
                caps->ch_2g_enabled++;
            } else if (mhz >= 5170U && mhz <= 5895U) {
                caps->ch_5g_enabled++;
            } else if (mhz >= 5925U && mhz <= 7125U) {
                caps->ch_6g_enabled++;
            }
        }
    }
}

static void parse_iftype_entry(const uint8_t *data, size_t len, struct ShengWifiCaps *caps)
{
    int station = 0;
    int he = 0;
    int eht = 0;
    int eht_320 = 0;
    int mcs_all_zero = 0;

    size_t off = 0U;
    uint16_t at = 0U;
    const uint8_t *ad = NULL;
    size_t al = 0U;
    while (next_attr(data, len, &off, &at, &ad, &al)) {
        if (at == CAPS_NL80211_BAND_IFTYPE_ATTR_IFTYPES) {
            size_t toff = 0U;
            uint16_t tt = 0U;
            const uint8_t *td = NULL;
            size_t tl = 0U;
            while (next_attr(ad, al, &toff, &tt, &td, &tl)) {
                if (tt == CAPS_NL80211_IFTYPE_STATION) {
                    station = 1;
                }
            }
        } else if (at == CAPS_NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY && al >= 11U) {
            he = 1;
        } else if (at == CAPS_NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY && (al == 8U || al == 9U)) {
            /* IEEE 802.11be EHT PHY Capabilities byte 0 bit 1 = Support for 320MHz in 6GHz */
            eht = 1;
            if ((ad[0] & 0x02U) != 0U) {
                eht_320 = 1;
            }
        } else if (at == CAPS_NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS && al > 0U) {
            /* MT6639 Band 4 (6GHz) static quirk: EHT_CAP_MCS_SET may be all-zero while EHT_CAP_PHY is valid. */
            int any_nz = 0;
            for (size_t i = 0U; i < al; ++i) {
                if (ad[i] != 0U) {
                    any_nz = 1;
                    break;
                }
            }
            if (!any_nz) {
                mcs_all_zero = 1;
            }
        }
    }
    if (station) {
        caps->records++;
        caps->he |= (unsigned)he;
        caps->eht |= (unsigned)eht;
        caps->eht_320mhz_6g |= (unsigned)eht_320;
        if (eht && mcs_all_zero) {
            caps->mt6639_mcs_zero_quirk_seen = 1U;
        }
    }
}

static void parse_bands(const uint8_t *data, size_t len, struct ShengWifiCaps *caps)
{
    size_t boff = 0U;
    uint16_t bt = 0U;
    const uint8_t *bd = NULL;
    size_t bl = 0U;
    while (next_attr(data, len, &boff, &bt, &bd, &bl)) {
        size_t foff = 0U;
        uint16_t ft = 0U;
        const uint8_t *fd = NULL;
        size_t fl = 0U;
        while (next_attr(bd, bl, &foff, &ft, &fd, &fl)) {
            if (ft == CAPS_NL80211_BAND_ATTR_IFTYPE_DATA) {
                size_t eoff = 0U;
                uint16_t et = 0U;
                const uint8_t *ed = NULL;
                size_t el = 0U;
                while (next_attr(fd, fl, &eoff, &et, &ed, &el)) {
                    parse_iftype_entry(ed, el, caps);
                }
            } else if (ft == CAPS_NL80211_BAND_ATTR_FREQS) {
                parse_freqs(fd, fl, caps);
            }
        }
    }
}

__attribute__((visibility("default")))
int ShengReadWifiCaps(const char *ifname, struct ShengWifiCaps *caps)
{
    if (!ifname || !caps || !*ifname || strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) {
        return -EINVAL;
    }
    memset(caps, 0, sizeof(*caps));

    struct Query q;
    int rc = open_query(&q);
    if (rc != 0) {
        return rc;
    }

    caps->ifindex = resolve_ifindex(ifname, &q.tr, q.has_tr);
    if (caps->ifindex == 0U) {
        close_query(&q);
        return -ENODEV;
    }

    const size_t buf_cap = 65536U;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) {
        close_query(&q);
        return -ENOMEM;
    }

    rc = resolve_nl80211_family(&q, buf, buf_cap);
    if (rc != 0) {
        goto out;
    }

    rc = send_request(&q, (uint16_t)q.family, CAPS_NL80211_CMD_GET_INTERFACE, 0U,
                      CAPS_NL80211_ATTR_IFINDEX, &caps->ifindex, 4U,
                      0U, NULL, 0U, 0);
    if (rc != 0) {
        goto out;
    }

    int n = receive_msg(&q, buf, buf_cap);
    if (n < 0) {
        rc = n;
        goto out;
    }

    int got_phy = 0;
    int got_iface = 0;
    size_t total = (size_t)n;
    size_t off = 0U;
    while (off + CAPS_NLMSG_HDRLEN <= total) {
        struct caps_nlmsghdr h;
        memcpy(&h, buf + off, sizeof(h));
        if (h.nlmsg_len < CAPS_NLMSG_HDRLEN || (size_t)h.nlmsg_len > total - off) {
            break;
        }
        if (h.nlmsg_seq == q.seq) {
            rc = error_message(buf + off, &h, 0);
            if (rc != 0) {
                goto out;
            }
            if (h.nlmsg_type == (uint16_t)q.family &&
                (size_t)h.nlmsg_len >= CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN) {
                const uint8_t *ap = buf + off + CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN;
                size_t al = (size_t)h.nlmsg_len - CAPS_NLMSG_HDRLEN - CAPS_GENL_HDRLEN;
                size_t aoff = 0U;
                uint16_t at = 0U;
                const uint8_t *ad = NULL;
                size_t adl = 0U;
                while (next_attr(ap, al, &aoff, &at, &ad, &adl)) {
                    if (adl == 4U) {
                        if (at == CAPS_NL80211_ATTR_WIPHY) {
                            caps->wiphy = read_u32_unaligned(ad);
                            got_phy = 1;
                        } else if (at == CAPS_NL80211_ATTR_IFINDEX &&
                                   read_u32_unaligned(ad) == caps->ifindex) {
                            got_iface = 1;
                        }
                    }
                }
            }
        }
        size_t step = caps_align4((size_t)h.nlmsg_len);
        if (step > total - off) {
            break;
        }
        off += step;
    }
    if (!got_phy || !got_iface) {
        rc = -EPROTO;
        goto out;
    }

    rc = send_request(&q, (uint16_t)q.family, CAPS_NL80211_CMD_GET_WIPHY, CAPS_NLM_F_DUMP,
                      CAPS_NL80211_ATTR_WIPHY, &caps->wiphy, 4U,
                      0U, NULL, 0U, 1);
    if (rc != 0) {
        goto out;
    }

    int done = 0;
    while (!done) {
        n = receive_msg(&q, buf, buf_cap);
        if (n < 0) {
            rc = n;
            goto out;
        }
        total = (size_t)n;
        off = 0U;
        while (off + CAPS_NLMSG_HDRLEN <= total) {
            struct caps_nlmsghdr h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.nlmsg_len < CAPS_NLMSG_HDRLEN || (size_t)h.nlmsg_len > total - off) {
                rc = -EPROTO;
                goto out;
            }
            if (h.nlmsg_seq == q.seq) {
                rc = error_message(buf + off, &h, 0);
                if (rc != 0) {
                    goto out;
                }
                if ((h.nlmsg_flags & CAPS_NLM_F_DUMP_INTR) != 0U) {
                    rc = -EINTR;
                    goto out;
                }
                if (h.nlmsg_type == CAPS_NLMSG_DONE) {
                    if ((size_t)h.nlmsg_len >= CAPS_NLMSG_HDRLEN + 4U) {
                        int32_t status = 0;
                        memcpy(&status, buf + off + CAPS_NLMSG_HDRLEN, 4U);
                        if (status != 0) {
                            rc = (int)status;
                            goto out;
                        }
                    }
                    done = 1;
                    break;
                }
                if (h.nlmsg_type == (uint16_t)q.family &&
                    (size_t)h.nlmsg_len >= CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN) {
                    const uint8_t *ap = buf + off + CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN;
                    size_t al = (size_t)h.nlmsg_len - CAPS_NLMSG_HDRLEN - CAPS_GENL_HDRLEN;
                    int match = 0;
                    const uint8_t *band_data = NULL;
                    size_t band_len = 0U;
                    size_t aoff = 0U;
                    uint16_t at = 0U;
                    const uint8_t *ad = NULL;
                    size_t adl = 0U;
                    while (next_attr(ap, al, &aoff, &at, &ad, &adl)) {
                        if (at == CAPS_NL80211_ATTR_WIPHY && adl == 4U &&
                            read_u32_unaligned(ad) == caps->wiphy) {
                            match = 1;
                        } else if (at == CAPS_NL80211_ATTR_WIPHY_BANDS) {
                            band_data = ad;
                            band_len = adl;
                        }
                    }
                    if (match && band_data != NULL) {
                        parse_bands(band_data, band_len, caps);
                    }
                }
            }
            size_t step = caps_align4((size_t)h.nlmsg_len);
            if (step > total - off) {
                break;
            }
            off += step;
        }
    }

    if (!caps->records || (caps->eht && !caps->he)) {
        rc = -EOPNOTSUPP;
        goto out;
    }

    /* HarmonyOS NEXT WifiCategory capability bitmask: 1=DEFAULT, 2=WIFI6(HE), 4=WIFI7(EHT) -> 7 */
    caps->mask = 1U | (caps->he ? 2U : 0U) | (caps->eht ? 4U : 0U);
    rc = 0;

out:
    free(buf);
    close_query(&q);
    return rc;
}

__attribute__((visibility("default")))
int ShengSetPowerSave(const char *ifname, int enable_ps)
{
    if (!ifname || !*ifname || strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) {
        return -EINVAL;
    }
    struct Query q;
    int rc = open_query(&q);
    if (rc != 0) {
        return rc;
    }
    uint32_t ifindex = resolve_ifindex(ifname, &q.tr, q.has_tr);
    if (ifindex == 0U) {
        close_query(&q);
        return -ENODEV;
    }
    const size_t buf_cap = 16384U;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) {
        close_query(&q);
        return -ENOMEM;
    }
    rc = resolve_nl80211_family(&q, buf, buf_cap);
    if (rc != 0) {
        goto out;
    }
    uint32_t ps_state = enable_ps ? CAPS_NL80211_PS_ENABLED : CAPS_NL80211_PS_DISABLED;
    rc = send_request(&q, (uint16_t)q.family, CAPS_NL80211_CMD_SET_POWER_SAVE, CAPS_NLM_F_ACK,
                      CAPS_NL80211_ATTR_IFINDEX, &ifindex, 4U,
                      CAPS_NL80211_ATTR_PS_STATE, &ps_state, 4U, 0);
    if (rc != 0) {
        goto out;
    }
    rc = wait_ack_frames(&q, buf, buf_cap);
out:
    free(buf);
    close_query(&q);
    return rc;
}

__attribute__((visibility("default")))
int ShengGetPowerSave(const char *ifname, int *ps_enabled_out)
{
    if (!ifname || !ps_enabled_out || !*ifname || strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) {
        return -EINVAL;
    }
    struct Query q;
    int rc = open_query(&q);
    if (rc != 0) {
        return rc;
    }
    uint32_t ifindex = resolve_ifindex(ifname, &q.tr, q.has_tr);
    if (ifindex == 0U) {
        close_query(&q);
        return -ENODEV;
    }
    const size_t buf_cap = 16384U;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) {
        close_query(&q);
        return -ENOMEM;
    }
    rc = resolve_nl80211_family(&q, buf, buf_cap);
    if (rc != 0) {
        goto out;
    }
    rc = send_request(&q, (uint16_t)q.family, CAPS_NL80211_CMD_GET_POWER_SAVE, 0U,
                      CAPS_NL80211_ATTR_IFINDEX, &ifindex, 4U,
                      0U, NULL, 0U, 0);
    if (rc != 0) {
        goto out;
    }
    int n = receive_msg(&q, buf, buf_cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    size_t total = (size_t)n;
    size_t off = 0U;
    rc = -EPROTO;
    while (off + CAPS_NLMSG_HDRLEN <= total) {
        struct caps_nlmsghdr h;
        memcpy(&h, buf + off, sizeof(h));
        if (h.nlmsg_len < CAPS_NLMSG_HDRLEN || (size_t)h.nlmsg_len > total - off) {
            break;
        }
        if (h.nlmsg_seq == q.seq) {
            int er = error_message(buf + off, &h, 0);
            if (er < 0) {
                rc = er;
                break;
            }
            if (h.nlmsg_type == (uint16_t)q.family &&
                (size_t)h.nlmsg_len >= CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN) {
                const uint8_t *ap = buf + off + CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN;
                size_t al = (size_t)h.nlmsg_len - CAPS_NLMSG_HDRLEN - CAPS_GENL_HDRLEN;
                size_t aoff = 0U;
                uint16_t at = 0U;
                const uint8_t *ad = NULL;
                size_t adl = 0U;
                while (next_attr(ap, al, &aoff, &at, &ad, &adl)) {
                    if (at == CAPS_NL80211_ATTR_PS_STATE && adl == 4U) {
                        *ps_enabled_out = (read_u32_unaligned(ad) == CAPS_NL80211_PS_ENABLED) ? 1 : 0;
                        rc = 0;
                    }
                }
            }
        }
        size_t step = caps_align4((size_t)h.nlmsg_len);
        if (step > total - off) {
            break;
        }
        off += step;
    }
out:
    free(buf);
    close_query(&q);
    return rc;
}

__attribute__((visibility("default")))
int ShengSetRegDom(const char *alpha2)
{
    if (!alpha2 ||
        alpha2[0] < 'A' || alpha2[0] > 'Z' ||
        alpha2[1] < 'A' || alpha2[1] > 'Z' ||
        alpha2[2] != '\0') {
        return -EINVAL;
    }
    struct Query q;
    int rc = open_query(&q);
    if (rc != 0) {
        return rc;
    }
    const size_t buf_cap = 16384U;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) {
        close_query(&q);
        return -ENOMEM;
    }
    rc = resolve_nl80211_family(&q, buf, buf_cap);
    if (rc != 0) {
        goto out;
    }
    char country[3] = { alpha2[0], alpha2[1], '\0' };
    /* Try MT6639 NL80211_CMD_VENDOR (OUI 0x001a11, subcmd 6, attr 8, nla_len=7 + 1B pad) first */
    uint32_t ifidx = resolve_ifindex("wlan0", &q.tr, q.has_tr);
    if (ifidx == 0U) {
        ifidx = resolve_ifindex("wlan1", &q.tr, q.has_tr);
    }
    if (ifidx != 0U) {
        uint8_t vreq[256];
        memset(vreq, 0, sizeof(vreq));
        struct caps_nlmsghdr vh;
        struct caps_genlmsghdr vg;
        memset(&vh, 0, sizeof(vh));
        memset(&vg, 0, sizeof(vg));
        vh.nlmsg_len = (uint32_t)(CAPS_NLMSG_HDRLEN + CAPS_GENL_HDRLEN);
        vh.nlmsg_type = (uint16_t)q.family;
        vh.nlmsg_flags = (uint16_t)(CAPS_NLM_F_REQUEST | CAPS_NLM_F_ACK);
        vh.nlmsg_seq = ++q.seq;
        vg.cmd = CAPS_NL80211_CMD_VENDOR;
        vg.version = 1U;
        memcpy(vreq, &vh, sizeof(vh));
        memcpy(vreq + CAPS_NLMSG_HDRLEN, &vg, sizeof(vg));
        uint32_t oui = CAPS_MTK_GOOGLE_OUI;
        uint32_t subcmd = CAPS_MTK_SUBCMD_SET_COUNTRY_CODE;
        uint8_t vdata[8];
        memset(vdata, 0, sizeof(vdata));
        struct caps_nlattr va;
        va.nla_len = (uint16_t)(CAPS_NLA_HDRLEN + 3U); /* 7 bytes incl. NUL */
        va.nla_type = CAPS_MTK_ATTR_COUNTRY_CODE;
        memcpy(vdata, &va, sizeof(va));
        vdata[CAPS_NLA_HDRLEN + 0U] = (uint8_t)country[0];
        vdata[CAPS_NLA_HDRLEN + 1U] = (uint8_t)country[1];
        if (add_attr(vreq, sizeof(vreq), CAPS_NL80211_ATTR_IFINDEX, &ifidx, sizeof(ifidx)) == 0 &&
            add_attr(vreq, sizeof(vreq), CAPS_NL80211_ATTR_VENDOR_ID, &oui, sizeof(oui)) == 0 &&
            add_attr(vreq, sizeof(vreq), CAPS_NL80211_ATTR_VENDOR_SUBCMD, &subcmd, sizeof(subcmd)) == 0 &&
            add_attr(vreq, sizeof(vreq), (uint16_t)(CAPS_NL80211_ATTR_VENDOR_DATA | CAPS_NLA_F_NESTED),
                     vdata, sizeof(vdata)) == 0) {
            memcpy(&vh, vreq, sizeof(vh));
            if (send_query_msg(&q, vreq, (size_t)vh.nlmsg_len) == 0) {
                int vrc = wait_ack_frames(&q, buf, buf_cap);
                if (vrc == 0 || vrc == -EALREADY) {
                    rc = 0;
                    goto out;
                }
            }
        }
    }
    /* Fallback to global NL80211_CMD_REQ_SET_REG */
    rc = send_request(&q, (uint16_t)q.family, CAPS_NL80211_CMD_REQ_SET_REG, CAPS_NLM_F_ACK,
                      CAPS_NL80211_ATTR_REG_ALPHA2, country, 3U,
                      0U, NULL, 0U, 0);
    if (rc != 0) {
        goto out;
    }
    rc = wait_ack_frames(&q, buf, buf_cap);
    if (rc == -EALREADY || rc == -EINPROGRESS) {
        rc = 0;
    }
out:
    free(buf);
    close_query(&q);
    return rc;
}
