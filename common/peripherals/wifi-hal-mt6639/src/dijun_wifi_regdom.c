/* SPDX-License-Identifier: Apache-2.0
 * dijun_wifi_regdom.c - Standard Linux nl80211 GET_REG / REQ_SET_REG implementation
 * for Xiaomi 15S Pro (dijun / MT6639 Wi-Fi 7 6GHz 320MHz).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_wifi_regdom.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* Fixed Linux ABI uapi/linux/{netlink,genetlink,nl80211}.h definitions (avoids OHOS SDK
 * linux/socket.h vs sys/socket.h sockaddr_storage redefinition while guaranteeing exact kernel ABI). */
#define DIJUN_NETLINK_GENERIC         16
#define DIJUN_NLM_F_REQUEST           0x01U
#define DIJUN_NLM_F_ACK               0x04U
#define DIJUN_NLMSG_ERROR             0x02U
#define DIJUN_GENL_ID_CTRL            0x10U
#define DIJUN_CTRL_CMD_GETFAMILY      3U
#define DIJUN_CTRL_ATTR_FAMILY_ID     1U
#define DIJUN_CTRL_ATTR_FAMILY_NAME   2U
#define DIJUN_NLA_TYPE_MASK           0x3FFFU
#define DIJUN_NL80211_GENL_NAME       "nl80211"
#define DIJUN_NL80211_CMD_REQ_SET_REG 27U
#define DIJUN_NL80211_CMD_GET_REG     31U
#define DIJUN_NL80211_ATTR_REG_ALPHA2 33U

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

struct dijun_nl_req {
    struct dijun_nlmsghdr   nlh;
    struct dijun_genlmsghdr genl;
    uint8_t                 attrs[256];
};

static inline uint32_t nl_align4(uint32_t len) {
    return (len + 3U) & ~3U;
}

static int nl_append_attr(struct dijun_nl_req *req, uint16_t type,
                          const void *data, uint16_t len) {
    uint32_t attr_tot = nl_align4((uint32_t)sizeof(struct dijun_nlattr) + (uint32_t)len);
    uint32_t used = req->nlh.nlmsg_len - (uint32_t)sizeof(struct dijun_nlmsghdr) - (uint32_t)sizeof(struct dijun_genlmsghdr);
    if (used + attr_tot > sizeof(req->attrs)) {
        return -ENOSPC;
    }
    struct dijun_nlattr *nla = (struct dijun_nlattr *)(req->attrs + used);
    memset(nla, 0, attr_tot);
    nla->nla_len = (uint16_t)(sizeof(struct dijun_nlattr) + len);
    nla->nla_type = type;
    if (len > 0 && data != NULL) {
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

#define DIJUN_NL_FAM_MIN_CAP          16384U
#define DIJUN_NL_REG_MIN_CAP          8192U
#define DIJUN_NL_RX_MAX_CAP           65536U
#define DIJUN_NL_MAX_SKIP_FRAMES      8U

static uint32_t g_nl_seq = 0U;

static uint32_t nl_next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_nl_seq, 1U, __ATOMIC_RELAXED);
    if (s == 0U) {
        s = __atomic_add_fetch(&g_nl_seq, 1U, __ATOMIC_RELAXED);
    }
    return s;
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
        if (errno == EINTR) continue;
        return -errno;
    }
}

static ssize_t nl_recv_retry(int fd, void *buf, size_t len, int flags) {
    for (;;) {
        ssize_t rn = recv(fd, buf, len, flags);
        if (rn >= 0) return rn;
        if (errno == EINTR) continue;
        return -errno;
    }
}

/* Dynamic MSG_PEEK | MSG_TRUNC heap receive (synced with wifi6g-mt6639 to fix rx[2048] truncation). */
static int nl_recv_alloc(int fd, size_t min_cap, size_t max_cap,
                         uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len || min_cap == 0U || min_cap > max_cap) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0U;

    uint8_t dummy = 0U;
    ssize_t peek = nl_recv_retry(fd, &dummy, 1U, MSG_PEEK | MSG_TRUNC);
    if (peek < 0) return (int)peek;
    if (peek == 0) {
        (void)nl_recv_retry(fd, &dummy, 1U, MSG_DONTWAIT | MSG_TRUNC);
        return -EPROTO;
    }
    if ((size_t)peek > max_cap) {
        (void)nl_recv_retry(fd, &dummy, 1U, MSG_DONTWAIT | MSG_TRUNC);
        return -EMSGSIZE;
    }

    size_t cap = (size_t)peek;
    if (cap < min_cap) cap = min_cap;
    if (cap > max_cap) cap = max_cap;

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
    if (!out_family_id) return -EINVAL;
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
    if (rc < 0) return rc;

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_FAM_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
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
                        (size_t)nla.nla_len > aend - aoff) break;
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
        if (saw_expected) return -ENOENT;
    }
    return -ENOENT;
}

static int linux_nl80211_get_reg(void *user_ctx, char out_alpha2[3]) {
    (void)user_ctx;
    out_alpha2[0] = '\0';
    out_alpha2[1] = '\0';
    out_alpha2[2] = '\0';

    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t expected_seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = DIJUN_NLM_F_REQUEST;
    req.nlh.nlmsg_seq = expected_seq;
    req.genl.cmd = DIJUN_NL80211_CMD_GET_REG;
    req.genl.version = 1U;

    rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_REG_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) {
            close(fd);
            return rc;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            close(fd);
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
                close(fd);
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
                    close(fd);
                    return -EMSGSIZE;
                }
                struct dijun_nlmsgerr ne;
                memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                if (ne.error != 0) {
                    free(rx);
                    close(fd);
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
                        (size_t)nla.nla_len > aend - aoff) break;
                    if ((nla.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_NL80211_ATTR_REG_ALPHA2 &&
                        nla.nla_len >= sizeof(struct dijun_nlattr) + 2U) {
                        const char *cc = (const char *)(rx + aoff + sizeof(struct dijun_nlattr));
                        out_alpha2[0] = cc[0];
                        out_alpha2[1] = cc[1];
                        out_alpha2[2] = '\0';
                        free(rx);
                        close(fd);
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
            close(fd);
            return -ENOENT;
        }
    }
    close(fd);
    return -ENOENT;
}

static int linux_nl80211_req_set_reg(void *user_ctx, const char alpha2[3]) {
    (void)user_ctx;
    int fd = nl_open_genl_socket();
    if (fd < 0) return fd;

    uint16_t fid = 0U;
    int rc = nl_resolve_nl80211_family(fd, &fid);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    uint32_t expected_seq = nl_next_seq();
    struct dijun_nl_req req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr));
    req.nlh.nlmsg_type = fid;
    req.nlh.nlmsg_flags = DIJUN_NLM_F_REQUEST | DIJUN_NLM_F_ACK;
    req.nlh.nlmsg_seq = expected_seq;
    req.genl.cmd = DIJUN_NL80211_CMD_REQ_SET_REG;
    req.genl.version = 1U;

    char payload[3] = { alpha2[0], alpha2[1], '\0' };
    if (nl_append_attr(&req, DIJUN_NL80211_ATTR_REG_ALPHA2, payload, 3U) != 0) {
        close(fd);
        return -EINVAL;
    }

    rc = nl_sendto_retry(fd, &req, req.nlh.nlmsg_len);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    for (unsigned frame = 0U; frame < DIJUN_NL_MAX_SKIP_FRAMES; ++frame) {
        uint8_t *rx = NULL;
        size_t rlen = 0U;
        rc = nl_recv_alloc(fd, DIJUN_NL_REG_MIN_CAP, DIJUN_NL_RX_MAX_CAP, &rx, &rlen);
        if (rc < 0) {
            close(fd);
            return rc;
        }
        if (rlen < sizeof(struct dijun_nlmsghdr)) {
            free(rx);
            close(fd);
            return -EMSGSIZE;
        }

        size_t off = 0U;
        while (off + sizeof(struct dijun_nlmsghdr) <= rlen) {
            struct dijun_nlmsghdr nlh;
            memcpy(&nlh, rx + off, sizeof(nlh));
            if (nlh.nlmsg_len < sizeof(struct dijun_nlmsghdr) ||
                (size_t)nlh.nlmsg_len > rlen - off) {
                free(rx);
                close(fd);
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
                    close(fd);
                    return -EMSGSIZE;
                }
                struct dijun_nlmsgerr ne;
                memcpy(&ne, rx + off + sizeof(struct dijun_nlmsghdr), sizeof(ne));
                free(rx);
                close(fd);
                return (ne.error <= 0) ? (int)ne.error : -EPROTO;
            }
            if (step > rlen - off) break;
            off += step;
        }
        free(rx);
    }
    close(fd);
    return -EPROTO;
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

int dijun_wifi_set_country_code_ext(const char *country_code,
                                    const dijun_regdom_ops_t *ops,
                                    dijun_regdom_result_t *out_res) {
    dijun_regdom_result_t res;
    memset(&res, 0, sizeof(res));

    char tgt[3];
    if (!dijun_wifi_validate_alpha2(country_code, tgt)) {
        res.action = DIJUN_REG_ACTION_INVALID;
        res.wifi_rc = DIJUN_WIFI_ERROR_INVALID_ARGS;
        res.nl_errno = -EINVAL;
        if (out_res) *out_res = res;
        return res.wifi_rc;
    }
    memcpy(res.requested, tgt, 3U);

    dijun_regdom_ops_t def_ops = {
        .get_reg_alpha2 = linux_nl80211_get_reg,
        .req_set_reg = linux_nl80211_req_set_reg,
        .user_ctx = NULL,
    };
    const dijun_regdom_ops_t *eff = ops ? ops : &def_ops;

    char cur[3] = { 0, 0, 0 };
    if (eff->get_reg_alpha2 && eff->get_reg_alpha2(eff->user_ctx, cur) == 0) {
        memcpy(res.observed_before, cur, 3U);
    }

    res.action = dijun_wifi_regdom_decide(tgt, cur);
    if (res.action == DIJUN_REG_ACTION_IDEMPOTENT_OK) {
        res.wifi_rc = DIJUN_WIFI_SUCCESS;
        res.nl_errno = 0;
        if (out_res) *out_res = res;
        return DIJUN_WIFI_SUCCESS;
    }

    int nl_rc = eff->req_set_reg ? eff->req_set_reg(eff->user_ctx, tgt) : -ENOSYS;
    res.nl_errno = nl_rc;
    if (nl_rc == 0 || nl_rc == -EALREADY) {
        res.wifi_rc = DIJUN_WIFI_SUCCESS;
    } else if (nl_rc == -EINVAL) {
        res.wifi_rc = DIJUN_WIFI_ERROR_INVALID_ARGS;
    } else if (nl_rc == -EBUSY) {
        res.wifi_rc = DIJUN_WIFI_ERROR_BUSY;
    } else if (nl_rc == -EOPNOTSUPP) {
        res.wifi_rc = DIJUN_WIFI_ERROR_NOT_SUPPORTED;
    } else {
        res.wifi_rc = DIJUN_WIFI_ERROR_UNKNOWN;
    }

    if (out_res) *out_res = res;
    return res.wifi_rc;
}
