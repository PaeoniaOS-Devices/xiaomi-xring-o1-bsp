/* SPDX-License-Identifier: Apache-2.0
 * dijun_wifi_regdom.c - Standard Linux nl80211 GET_REG / VENDOR SET_COUNTRY_CODE /
 * REQ_SET_REG, Self-Managed Wiphy Band Verification & Cold-Boot Hardware Readiness Wait
 * for Xiaomi 15S Pro (dijun / MT6639 Wi-Fi 7 6GHz 320MHz).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_wifi_regdom.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Fixed Linux ABI uapi/linux/{netlink,genetlink,nl80211}.h definitions (avoids OHOS SDK
 * linux/socket.h vs sys/socket.h sockaddr_storage redefinition while guaranteeing exact kernel ABI). */
#define DIJUN_NETLINK_GENERIC               16
#define DIJUN_NLM_F_REQUEST                 0x01U
#define DIJUN_NLM_F_MULTI                   0x02U
#define DIJUN_NLM_F_ACK                     0x04U
#define DIJUN_NLM_F_DUMP                    0x300U
#define DIJUN_NLMSG_ERROR                   0x02U
#define DIJUN_NLMSG_DONE                    0x03U
#define DIJUN_GENL_ID_CTRL                  0x10U
#define DIJUN_CTRL_CMD_GETFAMILY            3U
#define DIJUN_CTRL_ATTR_FAMILY_ID           1U
#define DIJUN_CTRL_ATTR_FAMILY_NAME         2U
#define DIJUN_NLA_TYPE_MASK                 0x3FFFU
#define DIJUN_NLA_F_NESTED                  0x8000U
#define DIJUN_NL80211_GENL_NAME             "nl80211"
#define DIJUN_NL80211_CMD_GET_WIPHY         1U
#define DIJUN_NL80211_CMD_GET_INTERFACE     5U
#define DIJUN_NL80211_CMD_REQ_SET_REG       27U
#define DIJUN_NL80211_CMD_GET_REG           31U
#define DIJUN_NL80211_CMD_VENDOR            103U
#define DIJUN_NL80211_ATTR_WIPHY            1U
#define DIJUN_NL80211_ATTR_IFINDEX          3U
#define DIJUN_NL80211_ATTR_IFNAME           4U
#define DIJUN_NL80211_ATTR_WIPHY_BANDS      22U
#define DIJUN_NL80211_ATTR_REG_ALPHA2       33U
#define DIJUN_NL80211_ATTR_SPLIT_WIPHY_DUMP 174U
#define DIJUN_NL80211_ATTR_VENDOR_ID        195U
#define DIJUN_NL80211_ATTR_VENDOR_SUBCMD    196U
#define DIJUN_NL80211_ATTR_VENDOR_DATA      197U
#define DIJUN_NL80211_BAND_ATTR_FREQS       1U
#define DIJUN_NL80211_FREQ_ATTR_FREQ        1U
#define DIJUN_NL80211_FREQ_ATTR_DISABLED    2U

#define DIJUN_MTK_GOOGLE_OUI                0x001A11U
#define DIJUN_MTK_WIFI_SUBCMD_SET_COUNTRY   6U
#define DIJUN_MTK_WIFI_ATTR_COUNTRY_CODE    8U

/* Dynamic MSG_PEEK | MSG_TRUNC netlink receive caps (eliminates OS4 122-op GETFAMILY truncation). */
#define DIJUN_NL_FAM_MIN_CAP                16384U
#define DIJUN_NL_REG_MIN_CAP                8192U
#define DIJUN_NL_WIPHY_MIN_CAP              32768U
#define DIJUN_NL_RX_MAX_CAP                 65536U
#define DIJUN_NL_MAX_SKIP_FRAMES            8U
#define DIJUN_NL_MAX_IFACE_DUMP_FRAMES      64U
#define DIJUN_NL_MAX_WIPHY_DUMP_FRAMES      128U

/* XRING O1 MT6639 default sysfs RC device and PCIe EP driver paths */
#define DIJUN_DEFAULT_PCIE_DEV              "/sys/devices/platform/soc/ce400000.pcie"
#define DIJUN_DEFAULT_PCI_DRV               "/sys/bus/pci/drivers/wlan_drv_gen4m_eap_6639"

/* OpenHarmony HiLog constants (resolved lazily via dlopen so DT_NEEDED stays strictly libc.so) */
#define DIJUN_HILOG_TYPE_CORE               3
#define DIJUN_HILOG_LEVEL_INFO              4
#define DIJUN_HILOG_LEVEL_WARN              5
#define DIJUN_HILOG_LEVEL_ERROR             6
#define DIJUN_HILOG_DOMAIN_WIFI             0xD001560U
#define DIJUN_HILOG_TAG_REGDOM              "DijunWifiRegdom"

struct dijun_sockaddr_nl {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};

struct dijun_nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};

struct dijun_nlmsgerr {
    int32_t               error;
    struct dijun_nlmsghdr msg;
};

struct dijun_nlattr {
    uint16_t nla_len;
    uint16_t nla_type;
};

struct dijun_genlmsghdr {
    uint8_t  cmd;
    uint8_t  version;
    uint16_t reserved;
};

_Static_assert(sizeof(struct dijun_sockaddr_nl) == 12, "sockaddr_nl ABI == 12B");
_Static_assert(sizeof(struct dijun_nlmsghdr) == 16, "nlmsghdr ABI == 16B");
_Static_assert(sizeof(struct dijun_nlmsgerr) == 20, "nlmsgerr ABI == 20B");
_Static_assert(sizeof(struct dijun_nlattr) == 4, "nlattr ABI == 4B");
_Static_assert(sizeof(struct dijun_genlmsghdr) == 4, "genlmsghdr ABI == 4B");
_Static_assert((DIJUN_NL80211_ATTR_VENDOR_DATA | DIJUN_NLA_F_NESTED) == 0x80C5U,
               "NL80211_ATTR_VENDOR_DATA|NLA_F_NESTED == 0x80C5");

struct dijun_nl_req {
    struct dijun_nlmsghdr   nlh;
    struct dijun_genlmsghdr genl;
    uint8_t                 attrs[256];
};

struct linux_nl_ctx {
    const char *preferred_ifname;
    int         family_errno;
    uint32_t    ifindex;
    char        ifname[16];
};

typedef int (*dijun_hilog_print_fn_t)(int type, int level, unsigned int domain,
                                      const char *tag, const char *fmt, ...);

static pthread_once_t g_hilog_once = PTHREAD_ONCE_INIT;
static void *g_hilog_handle = NULL;
static dijun_hilog_print_fn_t g_hilog_print = NULL;

/* Every placeholder MUST carry {public} so OHOS Release HiLog never redacts to <private>. */
static const char kRegdomLogFmt[] =
    "SetCountryCode if=%{public}s ifidx=%{public}u cur=%{public}s tgt=%{public}s "
    "fam_rc=%{public}d vrc=%{public}d nl_rc=%{public}d ch5=%{public}u ch6=%{public}u "
    "act=%{public}d rc=%{public}d";

static const char kRegdomLogWarn6gFmt[] =
    "SetCountryCode WARN 6g_ch=0 if=%{public}s ifidx=%{public}u cur=%{public}s tgt=%{public}s "
    "fam_rc=%{public}d vrc=%{public}d nl_rc=%{public}d ch5=%{public}u ch6=%{public}u "
    "act=%{public}d rc=%{public}d";

static const char kRegdomLogErr6gFmt[] =
    "SetCountryCode ERROR 6g_ch=0 if=%{public}s ifidx=%{public}u cur=%{public}s tgt=%{public}s "
    "fam_rc=%{public}d vrc=%{public}d nl_rc=%{public}d ch5=%{public}u ch6=%{public}u "
    "act=%{public}d rc=%{public}d";

static void resolve_hilog_once(void) {
    void *hdl = dlopen("libhilog.so", RTLD_LAZY | RTLD_LOCAL);
    if (hdl != NULL) {
        void *sym = dlsym(hdl, "HiLogPrint");
        if (sym != NULL) {
            g_hilog_handle = hdl;
            g_hilog_print = (dijun_hilog_print_fn_t)sym;
            return;
        }
        dlclose(hdl);
    }
    void *def_sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
    if (def_sym != NULL) {
        g_hilog_print = (dijun_hilog_print_fn_t)def_sym;
    }
}

static void sanitize_log_token(const char *src, char *dst, size_t cap, const char *fallback) {
    if (!dst || cap == 0U) {
        return;
    }
    if (!src || src[0] == '\0') {
        snprintf(dst, cap, "%s", fallback);
        return;
    }
    size_t out_i = 0U;
    for (size_t i = 0U; src[i] != '\0' && out_i + 1U < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x21U && c <= 0x7EU) {
            dst[out_i++] = (char)c;
        }
    }
    if (out_i == 0U) {
        snprintf(dst, cap, "%s", fallback);
        return;
    }
    dst[out_i] = '\0';
}

static void log_regdom_result(const dijun_regdom_result_t *res, bool warn_6g_zero) {
    if (!res) {
        return;
    }
    (void)pthread_once(&g_hilog_once, resolve_hilog_once);
    dijun_hilog_print_fn_t fn = g_hilog_print;
    if (!fn) {
        (void)g_hilog_handle;
        return;
    }

    char if_s[16];
    char cur_s[4];
    char tgt_s[4];
    sanitize_log_token(res->ifname, if_s, sizeof(if_s), "-");
    sanitize_log_token(res->observed_before, cur_s, sizeof(cur_s), "--");
    sanitize_log_token(res->requested, tgt_s, sizeof(tgt_s), "--");

    int level = DIJUN_HILOG_LEVEL_INFO;
    const char *fmt = kRegdomLogFmt;
    if (res->wifi_rc != DIJUN_WIFI_SUCCESS) {
        level = DIJUN_HILOG_LEVEL_ERROR;
        if (warn_6g_zero) {
            fmt = kRegdomLogErr6gFmt;
        }
    } else if (warn_6g_zero) {
        level = DIJUN_HILOG_LEVEL_WARN;
        fmt = kRegdomLogWarn6gFmt;
    }

    (void)fn(DIJUN_HILOG_TYPE_CORE, level, DIJUN_HILOG_DOMAIN_WIFI, DIJUN_HILOG_TAG_REGDOM,
             fmt,
             if_s,
             (unsigned int)res->ifindex,
             cur_s,
             tgt_s,
             res->family_errno,
             res->vendor_errno,
             res->nl_errno,
             (unsigned int)res->verified_5g_channels,
             (unsigned int)res->verified_6g_channels,
             (int)res->action,
             res->wifi_rc);
}

static uint32_t g_nl_seq = 0U;

static uint32_t nl_next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_nl_seq, 1U, __ATOMIC_RELAXED);
    if (s == 0U) {
        s = __atomic_add_fetch(&g_nl_seq, 1U, __ATOMIC_RELAXED);
    }
    return s;
}

static inline uint32_t nl_align4(uint32_t len) {
    return (len + 3U) & ~3U;
}

static int nl_append_attr(struct dijun_nl_req *req, uint16_t type,
                          const void *data, uint16_t len) {
    uint32_t attr_tot = nl_align4((uint32_t)sizeof(struct dijun_nlattr) + (uint32_t)len);
    uint32_t used = req->nlh.nlmsg_len - (uint32_t)sizeof(struct dijun_nlmsghdr) -
                    (uint32_t)sizeof(struct dijun_genlmsghdr);
    if (used + attr_tot > sizeof(req->attrs)) {
        return -ENOSPC;
    }
    struct dijun_nlattr *nla = (struct dijun_nlattr *)(req->attrs + used);
    memset(nla, 0, attr_tot);
    nla->nla_len = (uint16_t)(sizeof(struct dijun_nlattr) + len);
    nla->nla_type = type;
    if (len > 0U && data != NULL) {
        memcpy((uint8_t *)nla + sizeof(struct dijun_nlattr), data, len);
    }
    req->nlh.nlmsg_len += attr_tot;
    return 0;
}

static int nl_open_genl_socket(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, DIJUN_NETLINK_GENERIC);
    if (fd < 0) return -errno;

    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct dijun_sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int nl_sendto_retry(int fd, const void *buf, size_t len) {
    struct dijun_sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    for (;;) {
        ssize_t sn = sendto(fd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        if (sn >= 0) {
            return ((size_t)sn == len) ? 0 : -EIO;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

static ssize_t nl_recv_retry(int fd, void *buf, size_t len, int flags) {
    for (;;) {
        ssize_t rn = recv(fd, buf, len, flags);
        if (rn >= 0) {
            return rn;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

/* Dynamically size heap receive buffer via MSG_PEEK | MSG_TRUNC using a non-NULL 1B dummy
 * buffer (avoids UBSan nonnull violation). Drains oversized (> max_cap) frames and returns
 * -EMSGSIZE so callers never silently parse truncated Netlink payloads. */
static int nl_recv_alloc(int fd, size_t min_cap, size_t max_cap,
                         uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len || min_cap == 0U || min_cap > max_cap) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0U;

    uint8_t dummy = 0U;
    ssize_t peek = nl_recv_retry(fd, &dummy, 1U, MSG_PEEK | MSG_TRUNC);
    if (peek < 0) {
        return (int)peek;
    }
    if (peek == 0) {
        /* Drain empty 0-byte datagram so subsequent reads on the same fd do not stick on EOF/EPROTO. */
        (void)nl_recv_retry(fd, &dummy, 1U, MSG_DONTWAIT | MSG_TRUNC);
        return -EPROTO;
    }
    if ((size_t)peek > max_cap) {
        (void)nl_recv_retry(fd, &dummy, 1U, MSG_DONTWAIT | MSG_TRUNC);
        return -EMSGSIZE;
    }

    size_t cap = (size_t)peek;
    if (cap < min_cap) {
        cap = min_cap;
    }
    if (cap > max_cap) {
        cap = max_cap;
    }

    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        (void)nl_recv_retry(fd, &dummy, 1U, MSG_DONTWAIT | MSG_TRUNC);
        return -ENOMEM;
    }

    ssize_t rlen = nl_recv_retry(fd, buf, cap, MSG_TRUNC);
    if (rlen < 0) {
        free(buf);
        return (int)rlen;
    }
    if (rlen == 0) {
        free(buf);
        return -EPROTO;
    }
    if ((size_t)rlen > cap) {
        free(buf);
        return -EMSGSIZE;
    }

    *out_buf = buf;
    *out_len = (size_t)rlen;
    return 0;
}

static int nl_resolve_nl80211_family(int fd, uint16_t *out_family_id) {
    if (!out_family_id) {
        return -EINVAL;
    }
    uint32_t expected_seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = DIJUN_GENL_ID_CTRL;
    req.nlh.nlmsg_flags = DIJUN_NLM_F_REQUEST;
    req.nlh.nlmsg_seq = expected_seq;
    req.genl.cmd = DIJUN_CTRL_CMD_GETFAMILY;
    req.genl.version = 1U;

    const char name[] = DIJUN_NL80211_GENL_NAME;
    if (nl_append_attr(&req, DIJUN_CTRL_ATTR_FAMILY_NAME, name, (uint16_t)sizeof(name)) != 0) {
        return -EINVAL;
    }

    int rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) {
        return rc;
    }

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_FAM_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) {
            return rc;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            return -EMSGSIZE;
        }

        bool saw_expected = false;
        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                free(rx);
                return -EMSGSIZE;
            }
            size_t step = (size_t)nl_align4(nlh.nlmsg_len);
            if (nlh.nlmsg_seq != expected_seq) {
                if (step > rlen - off) break;
                off += step;
                continue;
            }
            saw_expected = true;
            if (nlh.nlmsg_type == DIJUN_NLMSG_ERROR) {
                if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)) {
                    free(rx);
                    return -EMSGSIZE;
                }
                struct dijun_nlmsgerr ne;
                memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                if (ne.error != 0) {
                    free(rx);
                    return (ne.error < 0) ? (int)ne.error : -EPROTO;
                }
            }
            if (nlh.nlmsg_type == DIJUN_GENL_ID_CTRL &&
                nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr)) {
                size_t aoff = off + sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + sizeof(struct dijun_nlattr) <= aend) {
                    struct dijun_nlattr nla;
                    memcpy(&nla, rx + aoff, sizeof(nla));
                    if (nla.nla_len < sizeof(struct dijun_nlattr) ||
                        (size_t)nla.nla_len > aend - aoff) {
                        break;
                    }
                    if ((nla.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_CTRL_ATTR_FAMILY_ID &&
                        nla.nla_len >= sizeof(struct dijun_nlattr) + sizeof(uint16_t)) {
                        uint16_t fid = 0U;
                        memcpy(&fid, rx + aoff + sizeof(struct dijun_nlattr), sizeof(fid));
                        if (fid != 0U) {
                            *out_family_id = fid;
                            free(rx);
                            return 0;
                        }
                    }
                    size_t astep = (size_t)nl_align4(nla.nla_len);
                    if (astep > aend - aoff) break;
                    aoff += astep;
                }
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
        if (saw_expected) {
            return -ENOENT;
        }
    }
    return -ENOENT;
}

static int nl_wait_ack(int fd, uint32_t expected_seq) {
    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        int rc = nl_recv_alloc(fd, DIJUN_NL_REG_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) {
            return rc;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            return -EMSGSIZE;
        }

        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                free(rx);
                return -EMSGSIZE;
            }
            size_t step = (size_t)nl_align4(nlh.nlmsg_len);
            if (nlh.nlmsg_seq != expected_seq) {
                if (step > rlen - off) break;
                off += step;
                continue;
            }
            if (nlh.nlmsg_type == DIJUN_NLMSG_ERROR) {
                if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)) {
                    free(rx);
                    return -EMSGSIZE;
                }
                struct dijun_nlmsgerr ne;
                memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                free(rx);
                return (ne.error <= 0) ? (int)ne.error : -EPROTO;
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
    }
    return -EPROTO;
}

/* Dynamically resolve active wiphy index & ifindex via NL80211_CMD_GET_INTERFACE dump.
 * Optional preferred_ifname gets priority 4; default priority is wlan0(3) > wlan1(2) > ap* / wlan*(1). */
static int nl_discover_active_wlan(int fd, uint16_t fid, const char *preferred_ifname,
                                   uint32_t *out_wiphy, uint32_t *out_ifindex,
                                   char out_ifname[16]) {
    if (out_wiphy) *out_wiphy = 0U;
    if (out_ifindex) *out_ifindex = 0U;
    if (out_ifname) out_ifname[0] = '\0';

    uint32_t expected_seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = (uint16_t)(DIJUN_NLM_F_REQUEST | DIJUN_NLM_F_DUMP);
    req.nlh.nlmsg_seq = expected_seq;
    req.genl.cmd = DIJUN_NL80211_CMD_GET_INTERFACE;
    req.genl.version = 1U;

    int rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) {
        return rc;
    }

    bool done = false;
    bool found_any = false;
    uint32_t best_wiphy = 0U;
    uint32_t best_ifidx = 0U;
    char best_ifname[16];
    memset(best_ifname, 0, sizeof(best_ifname));
    int best_prio = -1;
    unsigned skipped = 0U;
    int err_rc = 0;

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_IFACE_DUMP_FRAMES && !done; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_REG_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) {
            err_rc = rc;
            break;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            return -EMSGSIZE;
        }

        bool saw_expected = false;
        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                free(rx);
                return -EMSGSIZE;
            }
            size_t step = (size_t)nl_align4(nlh.nlmsg_len);
            if (nlh.nlmsg_seq != expected_seq) {
                if (step > rlen - off) break;
                off += step;
                continue;
            }
            saw_expected = true;
            if (nlh.nlmsg_type == DIJUN_NLMSG_DONE) {
                if (nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(int32_t)) {
                    int32_t done_err = 0;
                    memcpy(&done_err, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(done_err));
                    if (done_err != 0) {
                        err_rc = (done_err < 0) ? (int)done_err : -EPROTO;
                    }
                }
                done = true;
                break;
            }
            if (nlh.nlmsg_type == DIJUN_NLMSG_ERROR) {
                if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)) {
                    err_rc = -EMSGSIZE;
                } else {
                    struct dijun_nlmsgerr ne;
                    memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                    if (ne.error != 0) {
                        err_rc = (ne.error < 0) ? (int)ne.error : -EPROTO;
                    }
                }
                done = true;
                break;
            }
            if (nlh.nlmsg_type == fid &&
                nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr)) {
                uint32_t widx = 0U;
                uint32_t ifidx = 0U;
                bool has_w = false;
                bool has_i = false;
                char ifname[32];
                memset(ifname, 0, sizeof(ifname));

                size_t aoff = off + sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + sizeof(struct dijun_nlattr) <= aend) {
                    struct dijun_nlattr nla;
                    memcpy(&nla, rx + aoff, sizeof(nla));
                    if (nla.nla_len < sizeof(struct dijun_nlattr) ||
                        (size_t)nla.nla_len > aend - aoff) {
                        break;
                    }
                    uint16_t t = (uint16_t)(nla.nla_type & DIJUN_NLA_TYPE_MASK);
                    const uint8_t *val = rx + aoff + sizeof(struct dijun_nlattr);
                    uint16_t vlen = (uint16_t)(nla.nla_len - sizeof(struct dijun_nlattr));
                    if (t == DIJUN_NL80211_ATTR_WIPHY && vlen >= sizeof(uint32_t)) {
                        memcpy(&widx, val, sizeof(widx));
                        has_w = true;
                    } else if (t == DIJUN_NL80211_ATTR_IFINDEX && vlen >= sizeof(uint32_t)) {
                        memcpy(&ifidx, val, sizeof(ifidx));
                        has_i = true;
                    } else if (t == DIJUN_NL80211_ATTR_IFNAME && vlen > 0U) {
                        size_t cp = vlen < sizeof(ifname) - 1U ? vlen : sizeof(ifname) - 1U;
                        memcpy(ifname, val, cp);
                        ifname[cp] = '\0';
                    }
                    size_t astep = (size_t)nl_align4(nla.nla_len);
                    if (astep > aend - aoff) break;
                    aoff += astep;
                }
                if (has_w && has_i && ifidx != 0U) {
                    int prio = 0;
                    if (preferred_ifname && preferred_ifname[0] != '\0' &&
                        strcmp(ifname, preferred_ifname) == 0) {
                        prio = 4;
                    } else if (strcmp(ifname, "wlan0") == 0) {
                        prio = 3;
                    } else if (strcmp(ifname, "wlan1") == 0) {
                        prio = 2;
                    } else if (strncmp(ifname, "ap", 2) == 0 || strncmp(ifname, "wlan", 4) == 0) {
                        prio = 1;
                    }
                    if (prio > best_prio) {
                        best_prio = prio;
                        best_wiphy = widx;
                        best_ifidx = ifidx;
                        snprintf(best_ifname, sizeof(best_ifname), "%s", ifname);
                        found_any = true;
                    }
                }
            }
            if ((nlh.nlmsg_flags & DIJUN_NLM_F_MULTI) == 0U) {
                done = true;
                break;
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
        if (!done && !saw_expected) {
            skipped++;
            if (skipped >= DIJUN_NL_MAX_SKIP_FRAMES) {
                err_rc = -ENOENT;
                break;
            }
        }
    }

    if (err_rc < 0) {
        return err_rc;
    }
    if (!found_any) {
        return -ENODEV;
    }
    if (out_wiphy) *out_wiphy = best_wiphy;
    if (out_ifindex) *out_ifindex = best_ifidx;
    if (out_ifname) memcpy(out_ifname, best_ifname, sizeof(best_ifname));
    return 0;
}

/* Exact MT6639 gl_vendor.c::mtk_cfg80211_vendor_set_country_code inner nlattr layout
 * (NLA_STRING: nla_len = 4 + 3 = 7 bytes incl. NUL + 1B zero pad, type = 8
 * WIFI_ATTRIBUTE_COUNTRY_CODE, matched to live-verified vendor_b:/bin/dijun_wlan_ctl). */
int dijun_wifi_build_mtk_vendor_reg_payload(const char alpha2[3], uint8_t out_vdata[8],
                                            uint16_t *out_nla_len) {
    if (!alpha2 || !out_vdata) return -EINVAL;
    char norm[3];
    if (!dijun_wifi_validate_alpha2(alpha2, norm)) return -EINVAL;
    memset(out_vdata, 0, 8U);
    struct dijun_nlattr va;
    va.nla_len = (uint16_t)(sizeof(struct dijun_nlattr) + 3U); /* 7 bytes: hdr(4) + "CC\0"(3) */
    va.nla_type = DIJUN_MTK_WIFI_ATTR_COUNTRY_CODE;
    memcpy(out_vdata, &va, sizeof(va));
    out_vdata[sizeof(struct dijun_nlattr) + 0U] = (uint8_t)norm[0];
    out_vdata[sizeof(struct dijun_nlattr) + 1U] = (uint8_t)norm[1];
    out_vdata[sizeof(struct dijun_nlattr) + 2U] = 0U;
    if (out_nla_len) *out_nla_len = va.nla_len;
    return 0;
}

static int nl_query_reg_once(int fd, uint16_t fid, uint32_t seq,
                             bool with_wiphy, uint32_t wiphy_idx, char out_alpha2[3]) {
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = DIJUN_NLM_F_REQUEST;
    req.nlh.nlmsg_seq = seq;
    req.genl.cmd = DIJUN_NL80211_CMD_GET_REG;
    req.genl.version = 1U;

    if (with_wiphy) {
        if (nl_append_attr(&req, DIJUN_NL80211_ATTR_WIPHY, &wiphy_idx, sizeof(wiphy_idx)) != 0) {
            return -EINVAL;
        }
    }

    int rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) return rc;

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_REG_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) return rc;
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            return -EMSGSIZE;
        }

        bool saw_expected = false;
        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                free(rx);
                return -EMSGSIZE;
            }
            size_t step = (size_t)nl_align4(nlh.nlmsg_len);
            if (nlh.nlmsg_seq != seq) {
                if (step > rlen - off) break;
                off += step;
                continue;
            }
            saw_expected = true;
            if (nlh.nlmsg_type == DIJUN_NLMSG_ERROR) {
                if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)) {
                    free(rx);
                    return -EMSGSIZE;
                }
                struct dijun_nlmsgerr ne;
                memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                if (ne.error != 0) {
                    free(rx);
                    return (ne.error < 0) ? (int)ne.error : -EPROTO;
                }
            }
            if (nlh.nlmsg_type == fid &&
                nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr)) {
                size_t aoff = off + sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + sizeof(struct dijun_nlattr) <= aend) {
                    struct dijun_nlattr nla;
                    memcpy(&nla, rx + aoff, sizeof(nla));
                    if (nla.nla_len < sizeof(struct dijun_nlattr) ||
                        (size_t)nla.nla_len > aend - aoff) {
                        break;
                    }
                    if ((nla.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_NL80211_ATTR_REG_ALPHA2 &&
                        nla.nla_len >= sizeof(struct dijun_nlattr) + 2U) {
                        const char *cc = (const char *)(rx + aoff + sizeof(struct dijun_nlattr));
                        out_alpha2[0] = cc[0];
                        out_alpha2[1] = cc[1];
                        out_alpha2[2] = '\0';
                        free(rx);
                        return 0;
                    }
                    size_t astep = (size_t)nl_align4(nla.nla_len);
                    if (astep > aend - aoff) break;
                    aoff += astep;
                }
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
        if (saw_expected) {
            return -ENOENT;
        }
    }
    return -ENOENT;
}

static int linux_nl80211_vendor_set_country_code(void *user_ctx, const char alpha2[3]) {
    struct linux_nl_ctx *lctx = (struct linux_nl_ctx *)user_ctx;
    const char *pref = lctx ? lctx->preferred_ifname : NULL;

    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (lctx) lctx->family_errno = rc;
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t wiphy_idx = 0U;
    uint32_t ifindex = 0U;
    char disc_if[16];
    memset(disc_if, 0, sizeof(disc_if));
    rc = nl_discover_active_wlan(fd, fid, pref, &wiphy_idx, &ifindex, disc_if);
    if (rc < 0 || ifindex == 0U) {
        close(fd);
        return (rc < 0) ? rc : -ENODEV;
    }
    if (lctx) {
        lctx->ifindex = ifindex;
        if (disc_if[0] != '\0') {
            memcpy(lctx->ifname, disc_if, sizeof(lctx->ifname));
        }
    }

    uint32_t seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = (uint16_t)(DIJUN_NLM_F_REQUEST | DIJUN_NLM_F_ACK);
    req.nlh.nlmsg_seq = seq;
    req.genl.cmd = DIJUN_NL80211_CMD_VENDOR;
    req.genl.version = 1U;

    uint32_t oui = DIJUN_MTK_GOOGLE_OUI;
    uint32_t subcmd = DIJUN_MTK_WIFI_SUBCMD_SET_COUNTRY;
    uint8_t vdata[8];
    if (dijun_wifi_build_mtk_vendor_reg_payload(alpha2, vdata, NULL) != 0) {
        close(fd);
        return -EINVAL;
    }

    if (nl_append_attr(&req, DIJUN_NL80211_ATTR_IFINDEX, &ifindex, sizeof(ifindex)) != 0 ||
        nl_append_attr(&req, DIJUN_NL80211_ATTR_VENDOR_ID, &oui, sizeof(oui)) != 0 ||
        nl_append_attr(&req, DIJUN_NL80211_ATTR_VENDOR_SUBCMD, &subcmd, sizeof(subcmd)) != 0 ||
        nl_append_attr(&req, (uint16_t)(DIJUN_NL80211_ATTR_VENDOR_DATA | DIJUN_NLA_F_NESTED),
                       vdata, (uint16_t)sizeof(vdata)) != 0) {
        close(fd);
        return -EINVAL;
    }

    rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc == 0) {
        rc = nl_wait_ack(fd, seq);
    }
    close(fd);
    return rc;
}

static int linux_nl80211_get_reg(void *user_ctx, char out_alpha2[3]) {
    struct linux_nl_ctx *lctx = (struct linux_nl_ctx *)user_ctx;
    const char *pref = lctx ? lctx->preferred_ifname : NULL;

    out_alpha2[0] = '\0';
    out_alpha2[1] = '\0';
    out_alpha2[2] = '\0';

    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (lctx) lctx->family_errno = rc;
    if (rc < 0) {
        close(fd);
        return rc;
    }

    /* 1. Dynamically discover active wiphy/ifindex (preferring caller iface) and query wiphy regdom. */
    uint32_t wiphy_idx = 0U;
    uint32_t ifindex = 0U;
    char disc_if[16];
    memset(disc_if, 0, sizeof(disc_if));
    if (nl_discover_active_wlan(fd, fid, pref, &wiphy_idx, &ifindex, disc_if) == 0 && lctx) {
        lctx->ifindex = ifindex;
        if (disc_if[0] != '\0') {
            memcpy(lctx->ifname, disc_if, sizeof(lctx->ifname));
        }
    }

    char wiphy_cc[3] = { 0, 0, 0 };
    if (nl_query_reg_once(fd, fid, nl_next_seq(), true, wiphy_idx, wiphy_cc) == 0 &&
        !(wiphy_cc[0] == '0' && wiphy_cc[1] == '0')) {
        memcpy(out_alpha2, wiphy_cc, 3U);
        close(fd);
        return 0;
    }

    /* 2. Fallback to kernel global regulatory domain */
    rc = nl_query_reg_once(fd, fid, nl_next_seq(), false, 0U, out_alpha2);
    close(fd);
    return rc;
}

static int linux_nl80211_req_set_reg(void *user_ctx, const char alpha2[3]) {
    struct linux_nl_ctx *lctx = (struct linux_nl_ctx *)user_ctx;

    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (lctx) lctx->family_errno = rc;
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = (uint16_t)(DIJUN_NLM_F_REQUEST | DIJUN_NLM_F_ACK);
    req.nlh.nlmsg_seq = seq;
    req.genl.cmd = DIJUN_NL80211_CMD_REQ_SET_REG;
    req.genl.version = 1U;

    char payload[3] = { alpha2[0], alpha2[1], '\0' };
    if (nl_append_attr(&req, DIJUN_NL80211_ATTR_REG_ALPHA2, payload, 3U) != 0) {
        close(fd);
        return -EINVAL;
    }

    rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc == 0) {
        rc = nl_wait_ack(fd, seq);
    }
    close(fd);
    return rc;
}

static void count_enabled_freqs_in_bands(const uint8_t *base, size_t len,
                                         uint32_t *ch5g, uint32_t *ch6g) {
    size_t boff = 0U;
    while (boff + sizeof(struct dijun_nlattr) <= len) {
        struct dijun_nlattr band;
        memcpy(&band, base + boff, sizeof(band));
        if (band.nla_len < sizeof(struct dijun_nlattr) || (size_t)band.nla_len > len - boff) break;
        size_t foff = boff + sizeof(struct dijun_nlattr);
        size_t fend = boff + (size_t)band.nla_len;
        while (foff + sizeof(struct dijun_nlattr) <= fend) {
            struct dijun_nlattr field;
            memcpy(&field, base + foff, sizeof(field));
            if (field.nla_len < sizeof(struct dijun_nlattr) ||
                (size_t)field.nla_len > fend - foff) break;
            if ((field.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_NL80211_BAND_ATTR_FREQS) {
                size_t eoff = foff + sizeof(struct dijun_nlattr);
                size_t eend = foff + (size_t)field.nla_len;
                while (eoff + sizeof(struct dijun_nlattr) <= eend) {
                    struct dijun_nlattr fe;
                    memcpy(&fe, base + eoff, sizeof(fe));
                    if (fe.nla_len < sizeof(struct dijun_nlattr) ||
                        (size_t)fe.nla_len > eend - eoff) break;
                    uint32_t mhz = 0U;
                    bool disabled = false;
                    size_t ioff = eoff + sizeof(struct dijun_nlattr);
                    size_t iend = eoff + (size_t)fe.nla_len;
                    while (ioff + sizeof(struct dijun_nlattr) <= iend) {
                        struct dijun_nlattr fa;
                        memcpy(&fa, base + ioff, sizeof(fa));
                        if (fa.nla_len < sizeof(struct dijun_nlattr) ||
                            (size_t)fa.nla_len > iend - ioff) break;
                        uint16_t ft = (uint16_t)(fa.nla_type & DIJUN_NLA_TYPE_MASK);
                        if (ft == DIJUN_NL80211_FREQ_ATTR_FREQ &&
                            fa.nla_len >= sizeof(struct dijun_nlattr) + sizeof(uint32_t)) {
                            memcpy(&mhz, base + ioff + sizeof(struct dijun_nlattr), sizeof(mhz));
                        } else if (ft == DIJUN_NL80211_FREQ_ATTR_DISABLED) {
                            disabled = true;
                        }
                        size_t istep = (size_t)nl_align4(fa.nla_len);
                        if (istep > iend - ioff) break;
                        ioff += istep;
                    }
                    if (!disabled && mhz > 0U) {
                        if (mhz >= 5170U && mhz <= 5895U) {
                            (*ch5g)++;
                        } else if (mhz >= 5925U && mhz <= 7125U) {
                            (*ch6g)++;
                        }
                    }
                    size_t estep = (size_t)nl_align4(fe.nla_len);
                    if (estep > eend - eoff) break;
                    eoff += estep;
                }
            }
            size_t fstep = (size_t)nl_align4(field.nla_len);
            if (fstep > fend - foff) break;
            foff += fstep;
        }
        size_t bstep = (size_t)nl_align4(band.nla_len);
        if (bstep > len - boff) break;
        boff += bstep;
    }
}

static int linux_nl80211_verify_hw_bands_ready(void *user_ctx,
                                               uint32_t *out_5g_ch,
                                               uint32_t *out_6g_ch) {
    struct linux_nl_ctx *lctx = (struct linux_nl_ctx *)user_ctx;
    const char *pref = lctx ? lctx->preferred_ifname : NULL;

    if (out_5g_ch) *out_5g_ch = 0U;
    if (out_6g_ch) *out_6g_ch = 0U;

    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (lctx) lctx->family_errno = rc;
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t wiphy_idx = 0U;
    uint32_t ifindex = 0U;
    char disc_if[16];
    memset(disc_if, 0, sizeof(disc_if));
    if (nl_discover_active_wlan(fd, fid, pref, &wiphy_idx, &ifindex, disc_if) == 0 &&
        lctx && lctx->ifindex == 0U) {
        lctx->ifindex = ifindex;
        if (disc_if[0] != '\0') {
            memcpy(lctx->ifname, disc_if, sizeof(lctx->ifname));
        }
    }

    uint32_t expected_seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = (uint16_t)(DIJUN_NLM_F_REQUEST | DIJUN_NLM_F_DUMP);
    req.nlh.nlmsg_seq = expected_seq;
    req.genl.cmd = DIJUN_NL80211_CMD_GET_WIPHY;
    req.genl.version = 1U;

    (void)nl_append_attr(&req, DIJUN_NL80211_ATTR_WIPHY, &wiphy_idx, sizeof(wiphy_idx));
    (void)nl_append_attr(&req, DIJUN_NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0U);

    rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t ch5g = 0U;
    uint32_t ch6g = 0U;
    bool done = false;
    unsigned skipped = 0U;
    rc = 0;

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_WIPHY_DUMP_FRAMES && !done; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        int rrc = nl_recv_alloc(fd, DIJUN_NL_WIPHY_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rrc < 0) {
            rc = rrc;
            break;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            rc = -EMSGSIZE;
            break;
        }

        bool saw_expected = false;
        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                rc = -EMSGSIZE;
                done = true;
                break;
            }
            size_t step = (size_t)nl_align4(nlh.nlmsg_len);
            if (nlh.nlmsg_seq != expected_seq) {
                if (step > rlen - off) break;
                off += step;
                continue;
            }
            saw_expected = true;
            if (nlh.nlmsg_type == DIJUN_NLMSG_DONE) {
                if (nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(int32_t)) {
                    int32_t done_err = 0;
                    memcpy(&done_err, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(done_err));
                    if (done_err != 0) {
                        rc = (done_err < 0) ? (int)done_err : -EPROTO;
                    }
                }
                done = true;
                break;
            }
            if (nlh.nlmsg_type == DIJUN_NLMSG_ERROR) {
                if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)) {
                    rc = -EMSGSIZE;
                } else {
                    struct dijun_nlmsgerr ne;
                    memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                    rc = (ne.error <= 0) ? (int)ne.error : -EPROTO;
                }
                done = true;
                break;
            }
            if (nlh.nlmsg_type == fid &&
                nlh.nlmsg_len >= sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr)) {
                size_t aoff = off + sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + sizeof(struct dijun_nlattr) <= aend) {
                    struct dijun_nlattr nla;
                    memcpy(&nla, rx + aoff, sizeof(nla));
                    if (nla.nla_len < sizeof(struct dijun_nlattr) ||
                        (size_t)nla.nla_len > aend - aoff) {
                        break;
                    }
                    if ((nla.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_NL80211_ATTR_WIPHY_BANDS &&
                        nla.nla_len > sizeof(struct dijun_nlattr)) {
                        count_enabled_freqs_in_bands(
                            rx + aoff + sizeof(struct dijun_nlattr),
                            (size_t)(nla.nla_len - sizeof(struct dijun_nlattr)),
                            &ch5g, &ch6g);
                    }
                    size_t astep = (size_t)nl_align4(nla.nla_len);
                    if (astep > aend - aoff) break;
                    aoff += astep;
                }
            }
            if ((nlh.nlmsg_flags & DIJUN_NLM_F_MULTI) == 0U) {
                done = true;
                break;
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
        if (!done && !saw_expected) {
            skipped++;
            if (skipped >= DIJUN_NL_MAX_SKIP_FRAMES) {
                rc = -ENOENT;
                break;
            }
        }
    }
    if (!done && rc == 0) {
        rc = -EMSGSIZE;
    }

    close(fd);
    if (out_5g_ch) *out_5g_ch = ch5g;
    if (out_6g_ch) *out_6g_ch = ch6g;
    return rc;
}

bool dijun_wifi_validate_alpha2(const char *code, char out[3]) {
    if (!code || !out) return false;
    if (code[0] == '\0' || code[1] == '\0' || code[2] != '\0') return false;
    char c0 = code[0];
    char c1 = code[1];
    if (c0 >= 'a' && c0 <= 'z') c0 = (char)(c0 - ('a' - 'A'));
    if (c1 >= 'a' && c1 <= 'z') c1 = (char)(c1 - ('a' - 'A'));
    if (c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z') return false;
    out[0] = c0;
    out[1] = c1;
    out[2] = '\0';
    return true;
}

dijun_regdom_action_t dijun_wifi_regdom_decide(const char *target_alpha2,
                                               const char *current_alpha2) {
    char tgt[3];
    if (!dijun_wifi_validate_alpha2(target_alpha2, tgt)) {
        return DIJUN_REG_ACTION_INVALID;
    }
    char cur[3];
    if (current_alpha2 && dijun_wifi_validate_alpha2(current_alpha2, cur)) {
        if (cur[0] == tgt[0] && cur[1] == tgt[1]) {
            return DIJUN_REG_ACTION_IDEMPOTENT_OK;
        }
    }
    return DIJUN_REG_ACTION_NL80211_SET_REG;
}

static void sync_linux_ctx_to_result(const struct linux_nl_ctx *lctx, bool use_linux,
                                     dijun_regdom_result_t *res) {
    if (!use_linux || !lctx || !res) {
        return;
    }
    res->family_errno = lctx->family_errno;
    res->ifindex = lctx->ifindex;
    if (lctx->ifname[0] != '\0') {
        memcpy(res->ifname, lctx->ifname, sizeof(res->ifname));
        res->ifname[sizeof(res->ifname) - 1U] = '\0';
    }
}

int dijun_wifi_set_country_code_for_iface(const char *ifname,
                                          const char *country_code,
                                          const dijun_regdom_ops_t *ops,
                                          dijun_regdom_result_t *out_res) {
    dijun_regdom_result_t res;
    memset(&res, 0, sizeof(res));
    if (ifname && ifname[0] != '\0') {
        snprintf(res.ifname, sizeof(res.ifname), "%s", ifname);
    }

    char tgt[3];
    if (!dijun_wifi_validate_alpha2(country_code, tgt)) {
        res.action = DIJUN_REG_ACTION_INVALID;
        res.wifi_rc = DIJUN_WIFI_ERROR_INVALID_ARGS;
        res.nl_errno = -EINVAL;
        log_regdom_result(&res, false);
        if (out_res) *out_res = res;
        return res.wifi_rc;
    }
    memcpy(res.requested, tgt, 3U);

    struct linux_nl_ctx lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.preferred_ifname = (ifname && ifname[0] != '\0') ? ifname : NULL;

    bool use_linux = (ops == NULL);
    dijun_regdom_ops_t def_ops = {
        .get_reg_alpha2 = linux_nl80211_get_reg,
        .req_set_reg = linux_nl80211_req_set_reg,
        .verify_hw_bands_ready = linux_nl80211_verify_hw_bands_ready,
        .user_ctx = &lctx,
        .vendor_set_country_code = linux_nl80211_vendor_set_country_code,
    };
    const dijun_regdom_ops_t *eff = use_linux ? &def_ops : ops;

    char cur[3] = { 0, 0, 0 };
    if (eff->get_reg_alpha2 && eff->get_reg_alpha2(eff->user_ctx, cur) == 0) {
        cur[2] = '\0';
        memcpy(res.observed_before, cur, 3U);
    }

    res.action = dijun_wifi_regdom_decide(tgt, cur);
    if (res.action == DIJUN_REG_ACTION_IDEMPOTENT_OK) {
        res.wifi_rc = DIJUN_WIFI_SUCCESS;
        res.nl_errno = 0;
        sync_linux_ctx_to_result(&lctx, use_linux, &res);
        log_regdom_result(&res, false);
        if (out_res) *out_res = res;
        return DIJUN_WIFI_SUCCESS;
    }

    /* Step 1 (MT6639 REGULATORY_WIPHY_SELF_MANAGED primary path): NL80211_CMD_VENDOR
     * SET_COUNTRY_CODE (OUI 0x001A11, subcmd 6, attr 8, NLA_F_NESTED 0x80C5, nla_len=7 + 1B pad). */
    if (eff->vendor_set_country_code) {
        int vrc = eff->vendor_set_country_code(eff->user_ctx, tgt);
        res.vendor_errno = vrc;
        if (vrc == 0 || vrc == -EALREADY) {
            res.action = DIJUN_REG_ACTION_VENDOR_SET_REG;
            res.nl_errno = vrc;
            res.wifi_rc = DIJUN_WIFI_SUCCESS;
            sync_linux_ctx_to_result(&lctx, use_linux, &res);
            log_regdom_result(&res, false);
            if (out_res) *out_res = res;
            return DIJUN_WIFI_SUCCESS;
        }
    } else {
        res.vendor_errno = -ENOSYS;
    }

    /* Step 2: Standard global NL80211_CMD_REQ_SET_REG fallback. */
    int nl_rc = eff->req_set_reg ? eff->req_set_reg(eff->user_ctx, tgt) : -ENOSYS;
    res.nl_errno = nl_rc;
    bool warn_6g_zero = false;
    if (nl_rc == 0 || nl_rc == -EALREADY || nl_rc == -EINPROGRESS) {
        res.action = DIJUN_REG_ACTION_NL80211_SET_REG;
        res.wifi_rc = DIJUN_WIFI_SUCCESS;
    } else if (eff->verify_hw_bands_ready) {
        /* Step 3: Both vendor and global REQ_SET_REG returned non-zero; verify real hardware
         * 5GHz & 6GHz bands via NL80211_CMD_GET_WIPHY.
         *   - ch5 > 0 && ch6 > 0 -> 0 (SELF_MANAGED_OK, INFO)
         *   - ch5 > 0 && ch6 == 0:
         *       * CN (e.g. stock .ko / cn_6ghz_ext=0 rollback) -> 0 (SELF_MANAGED_OK) + WARN 6g_ch=0
         *       * non-CN (e.g. US FCC 6GHz) -> Fail-Closed -10 (NOT_AVAILABLE) + ERROR 6g_ch=0
         *         to preserve zero-downgrade 6GHz 320MHz and existing test_wifi_hal_w49g contract
         *   - ch5 == 0 or probe error -> Fail-Closed -10 (DIJUN_WIFI_ERROR_NOT_AVAILABLE) */
        uint32_t ch5 = 0U;
        uint32_t ch6 = 0U;
        int brc = eff->verify_hw_bands_ready(eff->user_ctx, &ch5, &ch6);
        res.verified_5g_channels = ch5;
        res.verified_6g_channels = ch6;
        bool is_cn = (tgt[0] == 'C' && tgt[1] == 'N');
        if (brc == 0 && ch5 > 0U && ch6 > 0U) {
            res.action = DIJUN_REG_ACTION_SELF_MANAGED_OK;
            res.wifi_rc = DIJUN_WIFI_SUCCESS;
        } else if (brc == 0 && ch5 > 0U && ch6 == 0U) {
            warn_6g_zero = true;
            if (is_cn) {
                res.action = DIJUN_REG_ACTION_SELF_MANAGED_OK;
                res.wifi_rc = DIJUN_WIFI_SUCCESS;
            } else {
                res.wifi_rc = DIJUN_WIFI_ERROR_NOT_AVAILABLE;
            }
        } else {
            res.wifi_rc = DIJUN_WIFI_ERROR_NOT_AVAILABLE;
        }
    } else if (nl_rc == -EINVAL) {
        res.wifi_rc = DIJUN_WIFI_ERROR_INVALID_ARGS;
    } else if (nl_rc == -EBUSY) {
        res.wifi_rc = DIJUN_WIFI_ERROR_BUSY;
    } else if (nl_rc == -EOPNOTSUPP) {
        res.wifi_rc = DIJUN_WIFI_ERROR_NOT_SUPPORTED;
    } else {
        res.wifi_rc = DIJUN_WIFI_ERROR_NOT_AVAILABLE;
    }

    sync_linux_ctx_to_result(&lctx, use_linux, &res);
    log_regdom_result(&res, warn_6g_zero);
    if (out_res) *out_res = res;
    return res.wifi_rc;
}

int dijun_wifi_set_country_code_ext(const char *country_code,
                                    const dijun_regdom_ops_t *ops,
                                    dijun_regdom_result_t *out_res) {
    return dijun_wifi_set_country_code_for_iface(NULL, country_code, ops, out_res);
}

static bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* Strictly match Linux sysfs PCI BDF symlink name DDDD:BB:DD.F (4..8 hex domain, func 0..7). */
static bool is_pci_bdf_name(const char *s) {
    if (!s || !s[0]) return false;
    size_t i = 0U;
    while (is_hex_digit(s[i])) {
        i++;
        if (i > 8U) return false;
    }
    if (i < 4U || s[i] != ':') return false;
    i++;
    if (!is_hex_digit(s[i]) || !is_hex_digit(s[i + 1U]) || s[i + 2U] != ':') return false;
    i += 3U;
    if (!is_hex_digit(s[i]) || !is_hex_digit(s[i + 1U]) || s[i + 2U] != '.') return false;
    i += 3U;
    return (s[i] >= '0' && s[i] <= '7' && s[i + 1U] == '\0');
}

static bool pci_drv_has_bound_ep(const char *pci_drv) {
    if (!pci_drv || !pci_drv[0]) return false;
    DIR *d = opendir(pci_drv);
    if (!d) return false;
    bool found = false;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (!is_pci_bdf_name(de->d_name)) continue;
        char ep_path[512];
        int n = snprintf(ep_path, sizeof(ep_path), "%s/%s", pci_drv, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(ep_path)) continue;
        struct stat st;
        if (lstat(ep_path, &st) == 0 && (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode))) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static bool is_default_pcie_path(const char *path) {
    if (!path) return false;
    size_t len = strlen(path);
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }
    size_t def_len = sizeof(DIJUN_DEFAULT_PCIE_DEV) - 1U;
    return (len == def_len && memcmp(path, DIJUN_DEFAULT_PCIE_DEV, def_len) == 0);
}

static int default_check_node(void *user_ctx, const char *path) {
    const char *wmt_ref = (const char *)user_ctx;
    if (!path || !path[0]) {
        return -EINVAL;
    }
    if (access(path, F_OK) != 0) {
        return -errno;
    }
    /* For wlan readiness check (not /dev/wmtWifi), also require XRING O1 MT6639 PCIe
     * RC driver binding AND PCIe EP driver binding (persistNetdev=1 + 457ms RC-before-EP safe). */
    if (wmt_ref && strcmp(path, wmt_ref) != 0) {
        const char *env_pcie = getenv("DIJUN_WIFI_PCIE_DEV");
        const char *pcie_dev = (env_pcie && env_pcie[0]) ? env_pcie : DIJUN_DEFAULT_PCIE_DEV;
        const char *env_pci_drv = getenv("DIJUN_WIFI_PCI_DRV");
        bool pci_drv_explicit = (env_pci_drv && env_pci_drv[0]);
        const char *pci_drv = pci_drv_explicit ? env_pci_drv : DIJUN_DEFAULT_PCI_DRV;

        bool pcie_exists = (access(pcie_dev, F_OK) == 0);
        if (pcie_exists) {
            char drv[512];
            int n = snprintf(drv, sizeof(drv), "%s/driver", pcie_dev);
            if (n <= 0 || (size_t)n >= sizeof(drv) || access(drv, F_OK) != 0) {
                return -ENODEV;
            }
        }
        bool is_default_pcie = is_default_pcie_path(pcie_dev);
        bool need_ep = pci_drv_explicit ||
                       (is_default_pcie && (pcie_exists || access(pci_drv, F_OK) == 0));
        if (need_ep && !pci_drv_has_bound_ep(pci_drv)) {
            return -ENODEV;
        }
    }
    return 0;
}

static int default_power_on_wmt(void *user_ctx, const char *wmt_path) {
    (void)user_ctx;
    if (!wmt_path || !wmt_path[0]) {
        return -EINVAL;
    }
    int fd = -1;
    do {
        fd = open(wmt_path, O_WRONLY | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return -errno;
    }
    const char one = '1';
    ssize_t wr = -1;
    do {
        wr = write(fd, &one, 1U);
    } while (wr < 0 && errno == EINTR);
    int saved_err = (wr == 1) ? 0 : (wr < 0 ? -errno : -EIO);
    close(fd);
    return saved_err;
}

static void default_sleep_ms(void *user_ctx, uint32_t ms) {
    (void)user_ctx;
    if (ms == 0U) {
        return;
    }
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

static uint32_t parse_wait_max_ms_env(void) {
    const char *env = getenv("DIJUN_WIFI_WAIT_MAX_MS");
    if (!env || env[0] < '0' || env[0] > '9') {
        return DIJUN_WIFI_WAIT_DEFAULT_MAX_MS;
    }
    char *end = NULL;
    errno = 0;
    unsigned long val = strtoul(env, &end, 10);
    if (errno != 0 || end == env || *end != '\0') {
        return DIJUN_WIFI_WAIT_DEFAULT_MAX_MS;
    }
    if (val > (unsigned long)DIJUN_WIFI_WAIT_HARD_MAX_MS) {
        return DIJUN_WIFI_WAIT_HARD_MAX_MS;
    }
    return (uint32_t)val;
}

int dijun_wifi_wait_hw_ready_ext(const dijun_wifi_hw_wait_ops_t *ops,
                                 dijun_wifi_hw_wait_result_t *out_res) {
    dijun_wifi_hw_wait_result_t res;
    memset(&res, 0, sizeof(res));

    const char *env_wmt = getenv("DIJUN_WIFI_WMT_PATH");
    const char *env_wlan = getenv("DIJUN_WIFI_WLAN_SYSFS_PATH");
    const char *def_wmt = (env_wmt && env_wmt[0]) ? env_wmt : "/dev/wmtWifi";
    dijun_wifi_hw_wait_ops_t def_ops = {
        .check_node = default_check_node,
        .power_on_wmt = default_power_on_wmt,
        .sleep_ms = default_sleep_ms,
        .wmt_path = def_wmt,
        .wlan_sysfs_path = (env_wlan && env_wlan[0]) ? env_wlan : "/sys/class/net/wlan0/phy80211",
        .max_wait_ms = parse_wait_max_ms_env(),
        .user_ctx = (void *)def_wmt,
    };
    const dijun_wifi_hw_wait_ops_t *eff = ops ? ops : &def_ops;
    const char *wmt_path = (eff->wmt_path && eff->wmt_path[0]) ? eff->wmt_path : "/dev/wmtWifi";
    const char *wlan_path = (eff->wlan_sysfs_path && eff->wlan_sysfs_path[0])
                                ? eff->wlan_sysfs_path
                                : "/sys/class/net/wlan0/phy80211";
    uint32_t max_ms = eff->max_wait_ms;
    if (max_ms > DIJUN_WIFI_WAIT_HARD_MAX_MS) {
        max_ms = DIJUN_WIFI_WAIT_HARD_MAX_MS;
    }

    uint32_t step_ms = DIJUN_WIFI_WAIT_INITIAL_STEP_MS;
    if (step_ms == 0U) {
        step_ms = 25U;
    }

    for (;;) {
        res.attempts++;
        int wmt_rc = eff->check_node ? eff->check_node(eff->user_ctx, wmt_path) : -ENOSYS;
        int wlan_rc = eff->check_node ? eff->check_node(eff->user_ctx, wlan_path) : -ENOSYS;
        res.wmt_ready = (wmt_rc == 0);
        res.wlan_ready = (wlan_rc == 0);

        if (res.wlan_ready && (res.wmt_ready || res.waited_ms >= 100U || max_ms == 0U)) {
            res.wifi_rc = DIJUN_WIFI_SUCCESS;
            if (out_res) *out_res = res;
            return DIJUN_WIFI_SUCCESS;
        }

        if (res.wmt_ready && !res.wlan_ready && !res.wmt_power_written && eff->power_on_wmt) {
            if (eff->power_on_wmt(eff->user_ctx, wmt_path) == 0) {
                res.wmt_power_written = true;
            }
        }

        if (res.waited_ms >= max_ms) {
            res.wifi_rc = res.wlan_ready ? DIJUN_WIFI_SUCCESS : DIJUN_WIFI_ERROR_TIMED_OUT;
            if (out_res) *out_res = res;
            return res.wifi_rc;
        }

        uint32_t rem_ms = max_ms - res.waited_ms;
        uint32_t sleep_dur = (step_ms < rem_ms) ? step_ms : rem_ms;
        if (eff->sleep_ms) {
            eff->sleep_ms(eff->user_ctx, sleep_dur);
        }
        res.waited_ms += sleep_dur;
        if (step_ms < DIJUN_WIFI_WAIT_MAX_STEP_MS) {
            uint32_t doubled = step_ms * 2U;
            step_ms = (doubled <= DIJUN_WIFI_WAIT_MAX_STEP_MS) ? doubled : DIJUN_WIFI_WAIT_MAX_STEP_MS;
        }
    }
}
