/* SPDX-License-Identifier: Apache-2.0 */
/*
 * net_sla_nl.c - Byte-exact Generic Netlink encoders/decoders for Xiaomi mi_net
 * kernel modules (miicmpfilter, minet, miwillp) plus slm (/proc/sla) adapter
 * and real non-blocking NETLINK_GENERIC default transport.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <errno.h>
#include <sys/socket.h>
#if defined(__OHOS__)
/* OHOS sysroot mixes musl sys/socket.h with bionic linux/socket.h (dup sockaddr_storage) */
#ifndef _UAPI_LINUX_SOCKET_H
#define _UAPI_LINUX_SOCKET_H
#define _K_SS_MAXSIZE 128
typedef unsigned short __kernel_sa_family_t;
#endif
#endif
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NL_RX_MAX_BYTES 4096U
#define NL_TIMEOUT_MS   500

static inline uint32_t nl_align4(uint32_t n)
{
    return (n + 3U) & ~3U;
}

static int nl_init_hdr(uint8_t *buf, size_t cap, uint16_t type, uint16_t flags,
                       uint32_t seq, uint32_t pid, uint8_t cmd, uint8_t version,
                       size_t *off_out)
{
    if (!buf || !off_out) {
        return -EINVAL;
    }
    const size_t base = NLMSG_HDRLEN + GENL_HDRLEN;
    if (cap < base) {
        return -ENOSPC;
    }
    memset(buf, 0, base);

    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)base;
    nlh.nlmsg_type = type;
    nlh.nlmsg_flags = flags;
    nlh.nlmsg_seq = seq;
    nlh.nlmsg_pid = pid;
    memcpy(buf, &nlh, sizeof(nlh));

    struct genlmsghdr gh;
    memset(&gh, 0, sizeof(gh));
    gh.cmd = cmd;
    gh.version = version;
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));

    *off_out = base;
    return 0;
}

static int nl_put_attr(uint8_t *buf, size_t cap, size_t *off,
                       uint16_t attr_type, const void *data, size_t data_len)
{
    if (!buf || !off || (data_len > 0 && !data)) {
        return -EINVAL;
    }
    if (data_len > (size_t)UINT16_MAX - NLA_HDRLEN) {
        return -EMSGSIZE;
    }
    uint32_t raw_len = (uint32_t)(NLA_HDRLEN + data_len);
    uint32_t aligned = nl_align4(raw_len);
    if (*off > cap || aligned > cap - *off) {
        return -ENOSPC;
    }
    if (*off + aligned > (size_t)UINT32_MAX) {
        return -EMSGSIZE;
    }
    memset(buf + *off, 0, aligned);
    struct nlattr nla;
    nla.nla_len = (uint16_t)raw_len;
    nla.nla_type = attr_type;
    memcpy(buf + *off, &nla, sizeof(nla));
    if (data_len > 0) {
        memcpy(buf + *off + NLA_HDRLEN, data, data_len);
    }
    *off += aligned;

    uint32_t total = (uint32_t)(*off);
    memcpy(buf, &total, sizeof(total)); /* nlmsghdr.nlmsg_len is at offset 0 */
    return 0;
}

static int nl_put_str_nul(uint8_t *buf, size_t cap, size_t *off,
                          uint16_t attr_type, const char *s, size_t max_buf)
{
    if (!s) {
        return -EINVAL;
    }
    size_t slen = strnlen(s, max_buf);
    if (slen == 0 || slen >= max_buf) {
        return -EINVAL;
    }
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return -EINVAL;
        }
    }
    return nl_put_attr(buf, cap, off, attr_type, s, slen + 1U);
}

static int nl_validate_genl_frame(const uint8_t *buf, size_t len,
                                  struct nlmsghdr *nlh_out,
                                  struct genlmsghdr *gh_out,
                                  const uint8_t **attrs_out,
                                  size_t *attrs_len_out)
{
    if (!buf || !nlh_out || !gh_out || !attrs_out || !attrs_len_out) {
        return -EINVAL;
    }
    if (len < NLMSG_HDRLEN) {
        return -EPROTO;
    }
    struct nlmsghdr nlh;
    memcpy(&nlh, buf, sizeof(nlh));
    if (nlh.nlmsg_len < NLMSG_HDRLEN || nlh.nlmsg_len > len) {
        return -EPROTO;
    }
    if (nlh.nlmsg_type == NLMSG_ERROR) {
        if (nlh.nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
            return -EPROTO;
        }
        struct nlmsgerr ne;
        memcpy(&ne, buf + NLMSG_HDRLEN, sizeof(ne));
        return (ne.error < 0) ? ne.error : (ne.error > 0 ? -ne.error : -EIO);
    }
    if (nlh.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
        return -EPROTO;
    }
    struct genlmsghdr gh;
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));

    *nlh_out = nlh;
    *gh_out = gh;
    *attrs_out = buf + NLMSG_HDRLEN + GENL_HDRLEN;
    *attrs_len_out = nlh.nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
    return 0;
}

static bool has_ctrl_chars(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

int dijun_sla_encode_genl_getfamily(uint32_t seq, uint32_t pid,
                                    const char *family_name,
                                    uint8_t *buf, size_t cap, size_t *len_out)
{
    if (!family_name || !buf || !len_out) {
        return -EINVAL;
    }
    *len_out = 0;
    size_t off = 0;
    int rc = nl_init_hdr(buf, cap, GENL_ID_CTRL,
                         NLM_F_REQUEST | NLM_F_ACK, seq, pid,
                         CTRL_CMD_GETFAMILY, 1, &off);
    if (rc < 0) {
        return rc;
    }
    rc = nl_put_str_nul(buf, cap, &off, CTRL_ATTR_FAMILY_NAME,
                        family_name, GENL_NAMSIZ);
    if (rc < 0) {
        return rc;
    }
    *len_out = off;
    return 0;
}

int dijun_sla_decode_genl_getfamily_resp(const uint8_t *buf, size_t len,
                                         uint16_t *family_id_out)
{
    if (!buf || !family_id_out) {
        return -EINVAL;
    }
    *family_id_out = 0;
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    int rc = nl_validate_genl_frame(buf, len, &nlh, &gh, &attrs, &attrs_len);
    if (rc < 0) {
        return rc;
    }
    if (nlh.nlmsg_type != GENL_ID_CTRL || gh.cmd != CTRL_CMD_NEWFAMILY) {
        return -EPROTO;
    }

    size_t off = 0;
    bool found = false;
    uint16_t fam_id = 0;
    while (off < attrs_len) {
        if (attrs_len - off < NLA_HDRLEN) {
            return -EPROTO;
        }
        struct nlattr nla;
        memcpy(&nla, attrs + off, sizeof(nla));
        if (nla.nla_len < NLA_HDRLEN || nla.nla_len > attrs_len - off) {
            return -EPROTO;
        }
        size_t pay_len = nla.nla_len - NLA_HDRLEN;
        uint16_t atype = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);
        if (atype == CTRL_ATTR_FAMILY_ID) {
            if (pay_len != sizeof(uint16_t) || found) {
                return -EPROTO;
            }
            memcpy(&fam_id, attrs + off + NLA_HDRLEN, sizeof(fam_id));
            found = true;
        }
        uint32_t step = nl_align4(nla.nla_len);
        if (step > attrs_len - off) {
            break;
        }
        off += step;
    }
    if (!found || fam_id < GENL_MIN_ID) {
        return -ENOENT;
    }
    *family_id_out = fam_id;
    return 0;
}

int dijun_sla_encode_miicmp_toggle(uint16_t family_id, uint32_t seq, uint32_t pid,
                                   bool enable,
                                   uint8_t *buf, size_t cap, size_t *len_out)
{
    if (family_id < GENL_MIN_ID || !buf || !len_out) {
        return -EINVAL;
    }
    *len_out = 0;
    size_t off = 0;
    uint8_t cmd = enable ? (uint8_t)DIJUN_MIICMP_EVENT_OPEN
                         : (uint8_t)DIJUN_MIICMP_EVENT_CLOSE;
    int rc = nl_init_hdr(buf, cap, family_id, NLM_F_REQUEST | NLM_F_ACK,
                         seq, pid, cmd, (uint8_t)DIJUN_MIICMP_GENL_VERSION, &off);
    if (rc < 0) {
        return rc;
    }
    *len_out = off;
    return 0;
}

int dijun_sla_decode_miicmp_event(const uint8_t *buf, size_t len,
                                  dijun_sla_miicmp_event_t *evt_out)
{
    if (!buf || !evt_out) {
        return -EINVAL;
    }
    memset(evt_out, 0, sizeof(*evt_out));
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    int rc = nl_validate_genl_frame(buf, len, &nlh, &gh, &attrs, &attrs_len);
    if (rc < 0) {
        return rc;
    }
    if (gh.cmd != DIJUN_MIICMP_EVENT_ICMP_UNREACH) {
        return -EPROTO;
    }

    uint32_t seen = 0;
    size_t off = 0;
    while (off < attrs_len) {
        if (attrs_len - off < NLA_HDRLEN) {
            return -EPROTO;
        }
        struct nlattr nla;
        memcpy(&nla, attrs + off, sizeof(nla));
        if (nla.nla_len < NLA_HDRLEN || nla.nla_len > attrs_len - off) {
            return -EPROTO;
        }
        const uint8_t *pay = attrs + off + NLA_HDRLEN;
        size_t pay_len = nla.nla_len - NLA_HDRLEN;
        uint16_t atype = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);

        if (atype == DIJUN_MIICMP_ATTR_PORT) {
            if (pay_len != sizeof(uint16_t) || (seen & (1U << 1))) {
                return -EPROTO;
            }
            memcpy(&evt_out->port, pay, sizeof(evt_out->port));
            seen |= (1U << 1);
        } else if (atype == DIJUN_MIICMP_ATTR_IP) {
            /* Kernel miicmpfilter_nl.c writes strlen(ip) without trailing NUL */
            if (pay_len == 0 || pay_len > DIJUN_MIICMP_IP_MAX_LEN || (seen & (1U << 2))) {
                return -EPROTO;
            }
            size_t slen = strnlen((const char *)pay, pay_len);
            if (slen == 0 || slen >= DIJUN_MIICMP_IP_MAX_LEN ||
                (slen != pay_len && !(slen + 1U == pay_len && pay[slen] == '\0')) ||
                has_ctrl_chars((const char *)pay, slen)) {
                return -EPROTO;
            }
            memcpy(evt_out->ip, pay, slen);
            evt_out->ip[slen] = '\0';
            seen |= (1U << 2);
        } else if (atype == DIJUN_MIICMP_ATTR_INTERFACE) {
            if (pay_len == 0 || pay_len > DIJUN_MIICMP_IFACE_MAX_LEN || (seen & (1U << 3))) {
                return -EPROTO;
            }
            size_t slen = strnlen((const char *)pay, pay_len);
            if (slen == 0 || slen >= DIJUN_MIICMP_IFACE_MAX_LEN ||
                (slen != pay_len && !(slen + 1U == pay_len && pay[slen] == '\0')) ||
                has_ctrl_chars((const char *)pay, slen)) {
                return -EPROTO;
            }
            memcpy(evt_out->iface, pay, slen);
            evt_out->iface[slen] = '\0';
            if (dijun_sla_validate_ifname(evt_out->iface) < 0) {
                return -EPROTO;
            }
            seen |= (1U << 3);
        }
        uint32_t step = nl_align4(nla.nla_len);
        if (step > attrs_len - off) {
            break;
        }
        off += step;
    }

    if ((seen & ((1U << 1) | (1U << 2) | (1U << 3))) != ((1U << 1) | (1U << 2) | (1U << 3))) {
        return -EPROTO;
    }
    return 0;
}

int dijun_sla_encode_minet_set_app(uint16_t family_id, uint32_t seq, uint32_t pid,
                                   bool embedded_in_miwill, uint16_t opt,
                                   const uint32_t *uids, uint32_t uid_cnt,
                                   uint8_t *buf, size_t cap, size_t *len_out)
{
    if (family_id < GENL_MIN_ID || !buf || !len_out) {
        return -EINVAL;
    }
    *len_out = 0;
    if (opt == DIJUN_MINET_OPT_ADD || opt == DIJUN_MINET_OPT_DEL) {
        if (!uids || uid_cnt == 0 || uid_cnt > DIJUN_NET_SLA_MAX_GAME_UIDS) {
            return -EINVAL;
        }
        for (uint32_t i = 0; i < uid_cnt; i++) {
            if (uids[i] == 0 || uids[i] == UINT32_MAX) {
                return -EINVAL;
            }
        }
    } else if (opt == DIJUN_MINET_OPT_CLEAR) {
        if (uid_cnt != 0) {
            return -EINVAL;
        }
    } else {
        return -EINVAL;
    }

    size_t pay_len = sizeof(dijun_minet_set_app_hdr_t) + (size_t)uid_cnt * sizeof(uint32_t);
    uint8_t pay[sizeof(dijun_minet_set_app_hdr_t) + DIJUN_NET_SLA_MAX_GAME_UIDS * sizeof(uint32_t)];
    dijun_minet_set_app_hdr_t hdr;
    hdr.type = (uint16_t)DIJUN_MINET_NL_SET_APP;
    hdr.opt = opt;
    hdr.cnt = uid_cnt;
    memcpy(pay, &hdr, sizeof(hdr));
    if (uid_cnt > 0) {
        memcpy(pay + sizeof(hdr), uids, (size_t)uid_cnt * sizeof(uint32_t));
    }

    uint8_t cmd = embedded_in_miwill ? (uint8_t)DIJUN_MIWILL_CMD_MINET_SET
                                     : (uint8_t)DIJUN_MINET_CMD_SET;
    uint16_t attr = embedded_in_miwill ? (uint16_t)DIJUN_MIWILL_ATTR_MINET_COMMON
                                       : (uint16_t)DIJUN_MINET_ATTR_COMMON;
    uint8_t ver = embedded_in_miwill ? (uint8_t)DIJUN_MIWILL_GENL_VERSION
                                     : (uint8_t)DIJUN_MINET_GENL_VERSION;
    size_t off = 0;
    int rc = nl_init_hdr(buf, cap, family_id, NLM_F_REQUEST | NLM_F_ACK,
                         seq, pid, cmd, ver, &off);
    if (rc < 0) {
        return rc;
    }
    rc = nl_put_attr(buf, cap, &off, attr, pay, pay_len);
    if (rc < 0) {
        return rc;
    }
    *len_out = off;
    return 0;
}

int dijun_sla_decode_minet_notify(const uint8_t *buf, size_t len,
                                  dijun_sla_minet_event_t *evt_out)
{
    if (!buf || !evt_out) {
        return -EINVAL;
    }
    memset(evt_out, 0, sizeof(*evt_out));
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    int rc = nl_validate_genl_frame(buf, len, &nlh, &gh, &attrs, &attrs_len);
    if (rc < 0) {
        return rc;
    }
    uint16_t expected_attr = 0;
    if (gh.cmd == DIJUN_MINET_CMD_NOTIFY) {
        expected_attr = (uint16_t)DIJUN_MINET_ATTR_COMMON;
    } else if (gh.cmd == DIJUN_MIWILL_CMD_NOTIFY) {
        expected_attr = (uint16_t)DIJUN_MIWILL_ATTR_MINET_COMMON;
    } else {
        return -EPROTO;
    }

    size_t off = 0;
    bool found = false;
    while (off < attrs_len) {
        if (attrs_len - off < NLA_HDRLEN) {
            return -EPROTO;
        }
        struct nlattr nla;
        memcpy(&nla, attrs + off, sizeof(nla));
        if (nla.nla_len < NLA_HDRLEN || nla.nla_len > attrs_len - off) {
            return -EPROTO;
        }
        uint16_t atype = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);
        if (atype == expected_attr) {
            if (found) {
                return -EPROTO;
            }
            const uint8_t *pay = attrs + off + NLA_HDRLEN;
            size_t pay_len = nla.nla_len - NLA_HDRLEN;
            if (pay_len < sizeof(dijun_minet_notify_flow_hdr_t)) {
                return -EPROTO;
            }
            dijun_minet_notify_flow_hdr_t nf;
            memcpy(&nf, pay, sizeof(nf));
            if (nf.type != DIJUN_MINET_NL_NOTIFY_APP_FLOW) {
                return -EPROTO;
            }
            size_t max_entries = (pay_len - sizeof(nf)) / sizeof(dijun_minet_app_flow_info_t);
            if ((size_t)nf.cnt > max_entries) {
                return -EPROTO;
            }
            evt_out->uid = nf.uid;
            evt_out->cnt = nf.cnt;
            for (uint16_t i = 0; i < nf.cnt; i++) {
                dijun_minet_app_flow_info_t afi;
                memcpy(&afi, pay + sizeof(nf) + (size_t)i * sizeof(afi), sizeof(afi));
                evt_out->total_in_pkt += afi.stat.in_pkt;
                evt_out->total_out_pkt += afi.stat.out_pkt;
                evt_out->total_in_bytes = dijun_sla_sat_add_u64(
                    evt_out->total_in_bytes, (uint64_t)afi.stat.in_len);
                evt_out->total_out_bytes = dijun_sla_sat_add_u64(
                    evt_out->total_out_bytes, (uint64_t)afi.stat.out_len);
            }
            found = true;
            break;
        }
        uint32_t step = nl_align4(nla.nla_len);
        if (step > attrs_len - off) {
            break;
        }
        off += step;
    }
    return found ? 0 : -EPROTO;
}

int dijun_sla_encode_miwill_options_set(uint16_t family_id, uint32_t seq, uint32_t pid,
                                        const dijun_sla_miwill_options_t *opts,
                                        uint8_t *buf, size_t cap, size_t *len_out)
{
    if (family_id < GENL_MIN_ID || !opts || !buf || !len_out) {
        return -EINVAL;
    }
    *len_out = 0;
    if (dijun_sla_validate_ifname(opts->miw_iface) < 0) {
        return -EINVAL;
    }
    if (opts->enable != 0 && opts->enable != 1 && opts->enable != DIJUN_MIWILL_ENABLE_UNSET) {
        return -EINVAL;
    }
    size_t mode_len = strnlen(opts->mode, sizeof(opts->mode));
    if (mode_len >= sizeof(opts->mode)) {
        return -EINVAL;
    }
    if (mode_len > 0 &&
        strcmp(opts->mode, DIJUN_MIWILL_MODE_REDUDANCY) != 0 &&
        strcmp(opts->mode, DIJUN_MIWILL_MODE_RANDOM) != 0) {
        return -EINVAL;
    }
    size_t p5_len = strnlen(opts->port_5g, sizeof(opts->port_5g));
    size_t p24_len = strnlen(opts->port_24g, sizeof(opts->port_24g));
    if (p5_len >= sizeof(opts->port_5g) || p24_len >= sizeof(opts->port_24g)) {
        return -EINVAL;
    }
    if (p5_len > 0 && dijun_sla_validate_ifname(opts->port_5g) < 0) {
        return -EINVAL;
    }
    if (p24_len > 0 && dijun_sla_validate_ifname(opts->port_24g) < 0) {
        return -EINVAL;
    }
    if (opts->has_gw_addr > 1U) {
        return -EINVAL;
    }
    /*
     * Kernel miwill_core.c:547-550 invokes miwill_option_gw_addr_set() whenever
     * port_5g != NULL, and line 458-463 executes memcpy(..., ptr, ETH_ALEN) with
     * NO NULL check. Enforce strict bidirectional binding + valid unicast 6B MAC.
     */
    if ((p5_len > 0) != (opts->has_gw_addr != 0U)) {
        return -EINVAL;
    }
    if (opts->has_gw_addr && dijun_sla_validate_gw_mac(opts->gw_addr) < 0) {
        return -EINVAL;
    }

    size_t off = 0;
    int rc = nl_init_hdr(buf, cap, family_id, NLM_F_REQUEST | NLM_F_ACK,
                         seq, pid, (uint8_t)DIJUN_MIWILL_CMD_OPTIONS_SET,
                         (uint8_t)DIJUN_MIWILL_GENL_VERSION, &off);
    if (rc < 0) {
        return rc;
    }
    rc = nl_put_str_nul(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_MIW,
                        opts->miw_iface, sizeof(opts->miw_iface));
    if (rc < 0) {
        return rc;
    }
    if (opts->enable != DIJUN_MIWILL_ENABLE_UNSET) {
        rc = nl_put_attr(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_ENABLE,
                         &opts->enable, sizeof(opts->enable));
        if (rc < 0) {
            return rc;
        }
    }
    if (mode_len > 0) {
        rc = nl_put_str_nul(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_MODE,
                            opts->mode, sizeof(opts->mode));
        if (rc < 0) {
            return rc;
        }
    }
    if (opts->has_gw_addr) {
        rc = nl_put_attr(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_GW_ADDR,
                         opts->gw_addr, DIJUN_MIWILL_ETH_ALEN);
        if (rc < 0) {
            return rc;
        }
    }
    if (p5_len > 0) {
        rc = nl_put_str_nul(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_PORT_5G,
                            opts->port_5g, sizeof(opts->port_5g));
        if (rc < 0) {
            return rc;
        }
    }
    if (p24_len > 0) {
        rc = nl_put_str_nul(buf, cap, &off, DIJUN_MIWILL_ATTR_OPTION_PORT_24G,
                            opts->port_24g, sizeof(opts->port_24g));
        if (rc < 0) {
            return rc;
        }
    }
    *len_out = off;
    return 0;
}

int dijun_sla_decode_miwill_event(const uint8_t *buf, size_t len,
                                  dijun_sla_miwill_event_t *evt_out)
{
    if (!buf || !evt_out) {
        return -EINVAL;
    }
    memset(evt_out, 0, sizeof(*evt_out));
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    int rc = nl_validate_genl_frame(buf, len, &nlh, &gh, &attrs, &attrs_len);
    if (rc < 0) {
        return rc;
    }
    if (gh.cmd != DIJUN_MIWILL_CMD_NOTIFY) {
        return -EPROTO;
    }

    size_t off = 0;
    while (off < attrs_len) {
        if (attrs_len - off < NLA_HDRLEN) {
            return -EPROTO;
        }
        struct nlattr nla;
        memcpy(&nla, attrs + off, sizeof(nla));
        if (nla.nla_len < NLA_HDRLEN || nla.nla_len > attrs_len - off) {
            return -EPROTO;
        }
        const uint8_t *pay = attrs + off + NLA_HDRLEN;
        size_t pay_len = nla.nla_len - NLA_HDRLEN;
        uint16_t atype = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);
        if (atype == DIJUN_MIWILL_ATTR_IP) {
            if (pay_len != sizeof(uint32_t) || evt_out->has_ip) {
                return -EPROTO;
            }
            memcpy(&evt_out->gw_ipv4_be, pay, sizeof(uint32_t));
            evt_out->has_ip = 1;
        } else if (atype == DIJUN_MIWILL_ATTR_RESET) {
            if (pay_len != sizeof(uint8_t) || evt_out->has_reset) {
                return -EPROTO;
            }
            evt_out->reset_reason = pay[0];
            if (evt_out->reset_reason != DIJUN_MIWILL_RESET_TIMEOUT &&
                evt_out->reset_reason != DIJUN_MIWILL_RESET_PEER) {
                return -EPROTO;
            }
            evt_out->has_reset = 1;
        }
        uint32_t step = nl_align4(nla.nla_len);
        if (step > attrs_len - off) {
            break;
        }
        off += step;
    }
    return (evt_out->has_ip || evt_out->has_reset) ? 0 : -EPROTO;
}

int dijun_sla_encode_sla_config_cmd(const char *key, const char *val,
                                    char *out, size_t cap, size_t *len_out)
{
    if (!key || !out || !len_out || cap == 0) {
        return -EINVAL;
    }
    *len_out = 0;
    size_t klen = strnlen(key, 64);
    if (klen == 0 || klen >= 64 || has_ctrl_chars(key, klen)) {
        return -EINVAL;
    }
    if (!val) {
        if (strcmp(key, "hash_print") != 0 && strcmp(key, "hash_clear") != 0) {
            return -EINVAL;
        }
        if (klen >= cap || klen >= DIJUN_SLA_CONFIG_CMD_MAX) {
            return -ENOSPC;
        }
        memcpy(out, key, klen);
        out[klen] = '\0';
        *len_out = klen;
        return 0;
    }
    size_t vlen = strnlen(val, DIJUN_SLA_CONFIG_CMD_MAX);
    if (vlen == 0 || vlen >= DIJUN_SLA_CONFIG_CMD_MAX || has_ctrl_chars(val, vlen)) {
        return -EINVAL;
    }
    if (strcmp(key, "iface") == 0 && dijun_sla_validate_ifname(val) < 0) {
        return -EINVAL;
    }
    /* Match slm/stats.c accepted prefixes strictly */
    if (strcmp(key, "enable") != 0 && strcmp(key, "rate_on") != 0 &&
        strcmp(key, "ports") != 0 && strcmp(key, "reset_traffic") != 0 &&
        strcmp(key, "max_size") != 0 && strcmp(key, "limit_time") != 0 &&
        strcmp(key, "iface") != 0 && strcmp(key, "voip_enable") != 0 &&
        strcmp(key, "voip_uid") != 0) {
        return -EINVAL;
    }
    size_t need = klen + 1U + vlen;
    if (need >= cap || need >= DIJUN_SLA_CONFIG_CMD_MAX) {
        return -ENOSPC;
    }
    int n = snprintf(out, cap, "%s=%s", key, val);
    if (n < 0 || (size_t)n != need) {
        return -EIO;
    }
    *len_out = (size_t)n;
    return 0;
}

int dijun_sla_parse_sla_stats_header(const uint8_t *buf, size_t len,
                                     uint32_t *total_out, uint32_t *cur_idx_out)
{
    if (!buf || !total_out || !cur_idx_out) {
        return -EINVAL;
    }
    if (len < 16U) {
        return -EPROTO;
    }
    uint32_t magic = 0, total = 0, cur_idx = 0;
    memcpy(&magic, buf + 0, 4);
    memcpy(&total, buf + 4, 4);
    memcpy(&cur_idx, buf + 8, 4);
    if (magic != DIJUN_SLA_STATS_MAGIC) {
        return -EPROTO;
    }
    if (total > DIJUN_SLA_ENTRY_TOTAL || cur_idx >= DIJUN_SLA_ENTRY_TOTAL) {
        return -ERANGE;
    }
    *total_out = total;
    *cur_idx_out = cur_idx;
    return 0;
}

/* =========================================================================
 * Default real AF_NETLINK (NETLINK_GENERIC) + /proc/sla transport
 * ========================================================================= */
static int default_genl_transact(void *ctx, uint16_t family_id,
                                 const uint8_t *req_buf, size_t req_len,
                                 uint8_t *resp_buf, size_t resp_cap,
                                 size_t *resp_len_out)
{
    (void)ctx;
    (void)family_id;
    if (!req_buf || req_len < NLMSG_HDRLEN || !resp_len_out ||
        (resp_cap > 0 && !resp_buf)) {
        return -EINVAL;
    }
    *resp_len_out = 0;

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -errno;
    }

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }

    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;
    ssize_t sent = sendto(fd, req_buf, req_len, 0,
                          (struct sockaddr *)&kernel, sizeof(kernel));
    if (sent < 0 || (size_t)sent != req_len) {
        int err = (sent < 0) ? -errno : -EIO;
        dijun_sla_close_fd(&fd);
        return err;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, NL_TIMEOUT_MS);
    if (pr <= 0) {
        int err = (pr == 0) ? -ETIMEDOUT : -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }

    uint8_t rx[NL_RX_MAX_BYTES];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    if (n < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }
    dijun_sla_close_fd(&fd);

    if ((size_t)n < NLMSG_HDRLEN) {
        return -EPROTO;
    }
    struct nlmsghdr nlh;
    memcpy(&nlh, rx, sizeof(nlh));
    if (nlh.nlmsg_type == NLMSG_ERROR) {
        if ((size_t)n < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
            return -EPROTO;
        }
        struct nlmsgerr ne;
        memcpy(&ne, rx + NLMSG_HDRLEN, sizeof(ne));
        return (ne.error == 0) ? 0 : (ne.error < 0 ? ne.error : -ne.error);
    }
    if ((size_t)n > resp_cap) {
        return -ENOSPC;
    }
    if (resp_buf && n > 0) {
        memcpy(resp_buf, rx, (size_t)n);
    }
    *resp_len_out = (size_t)n;
    return 0;
}

static int default_genl_resolve(void *ctx, const char *family_name, uint16_t *family_id_out)
{
    uint8_t req[256];
    size_t req_len = 0;
    int rc = dijun_sla_encode_genl_getfamily(1U, 0U, family_name, req, sizeof(req), &req_len);
    if (rc < 0) {
        return rc;
    }
    uint8_t resp[NL_RX_MAX_BYTES];
    size_t resp_len = 0;
    rc = default_genl_transact(ctx, GENL_ID_CTRL, req, req_len, resp, sizeof(resp), &resp_len);
    if (rc < 0) {
        return rc;
    }
    return dijun_sla_decode_genl_getfamily_resp(resp, resp_len, family_id_out);
}

static int default_sla_write(void *ctx, const char *proc_dir, const char *cmd, size_t cmd_len)
{
    (void)ctx;
    if (!proc_dir || !cmd || cmd_len == 0 || cmd_len >= DIJUN_SLA_CONFIG_CMD_MAX) {
        return -EINVAL;
    }
    if (strcmp(proc_dir, DIJUN_SLA_DEFAULT_PROC_DIR) != 0) {
        return -EPERM;
    }
    char path[DIJUN_NET_SLA_MAX_PATH];
    int n = snprintf(path, sizeof(path), "%s/config", proc_dir);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -ENAMETOOLONG;
    }
    return dijun_sla_write_file_safe(path, true, (const uint8_t *)cmd, cmd_len);
}

static int default_sla_read_u64(void *ctx, const char *proc_dir, const char *leaf, uint64_t *val_out)
{
    (void)ctx;
    if (!proc_dir || !leaf || !val_out) {
        return -EINVAL;
    }
    if (strcmp(proc_dir, DIJUN_SLA_DEFAULT_PROC_DIR) != 0) {
        return -EPERM;
    }
    size_t llen = strnlen(leaf, DIJUN_SLA_IF_NAME_LEN + 8);
    if (llen == 0 || llen >= DIJUN_SLA_IF_NAME_LEN + 8 ||
        strchr(leaf, '/') != NULL || has_ctrl_chars(leaf, llen)) {
        return -EINVAL;
    }
    char path[DIJUN_NET_SLA_MAX_PATH];
    int n = snprintf(path, sizeof(path), "%s/%s", proc_dir, leaf);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -ENAMETOOLONG;
    }
    uint8_t buf[64];
    size_t got = 0;
    int rc = dijun_sla_read_file_safe(path, true, buf, sizeof(buf) - 1U, &got);
    if (rc < 0) {
        return rc;
    }
    buf[got] = '\0';
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull((const char *)buf, &endp, 10);
    if (errno != 0 || endp == (char *)buf || (*endp != '\0' && *endp != '\n')) {
        return -EPROTO;
    }
    *val_out = (uint64_t)v;
    return 0;
}

static int parse_mcgrp_id(const uint8_t *buf, size_t len, const char *target_grp,
                          uint32_t *grp_id_out)
{
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    const uint8_t *attrs = NULL;
    size_t attrs_len = 0;
    int rc = nl_validate_genl_frame(buf, len, &nlh, &gh, &attrs, &attrs_len);
    if (rc < 0) {
        return rc;
    }
    if (nlh.nlmsg_type != GENL_ID_CTRL || gh.cmd != CTRL_CMD_NEWFAMILY) {
        return -EPROTO;
    }
    size_t tlen = strnlen(target_grp, GENL_NAMSIZ);
    if (tlen == 0 || tlen >= GENL_NAMSIZ) {
        return -EINVAL;
    }

    size_t off = 0;
    while (off < attrs_len) {
        if (attrs_len - off < NLA_HDRLEN) {
            return -EPROTO;
        }
        struct nlattr nla;
        memcpy(&nla, attrs + off, sizeof(nla));
        if (nla.nla_len < NLA_HDRLEN || nla.nla_len > attrs_len - off) {
            return -EPROTO;
        }
        uint16_t atype = (uint16_t)(nla.nla_type & NLA_TYPE_MASK);
        if (atype == CTRL_ATTR_MCAST_GROUPS) {
            const uint8_t *grps = attrs + off + NLA_HDRLEN;
            size_t grps_len = nla.nla_len - NLA_HDRLEN;
            size_t goff = 0;
            while (goff < grps_len) {
                if (grps_len - goff < NLA_HDRLEN) {
                    return -EPROTO;
                }
                struct nlattr gnla;
                memcpy(&gnla, grps + goff, sizeof(gnla));
                if (gnla.nla_len < NLA_HDRLEN || gnla.nla_len > grps_len - goff) {
                    return -EPROTO;
                }
                const uint8_t *ent = grps + goff + NLA_HDRLEN;
                size_t ent_len = gnla.nla_len - NLA_HDRLEN;
                size_t eoff = 0;
                bool name_match = false;
                bool has_id = false;
                uint32_t gid = 0;
                while (eoff < ent_len) {
                    if (ent_len - eoff < NLA_HDRLEN) {
                        return -EPROTO;
                    }
                    struct nlattr enla;
                    memcpy(&enla, ent + eoff, sizeof(enla));
                    if (enla.nla_len < NLA_HDRLEN || enla.nla_len > ent_len - eoff) {
                        return -EPROTO;
                    }
                    uint16_t etype = (uint16_t)(enla.nla_type & NLA_TYPE_MASK);
                    const uint8_t *epay = ent + eoff + NLA_HDRLEN;
                    size_t epay_len = enla.nla_len - NLA_HDRLEN;
                    if (etype == CTRL_ATTR_MCAST_GRP_NAME) {
                        size_t slen = strnlen((const char *)epay, epay_len);
                        if (slen == tlen && memcmp(epay, target_grp, tlen) == 0) {
                            name_match = true;
                        }
                    } else if (etype == CTRL_ATTR_MCAST_GRP_ID && epay_len == sizeof(uint32_t)) {
                        memcpy(&gid, epay, sizeof(gid));
                        has_id = true;
                    }
                    uint32_t estep = nl_align4(enla.nla_len);
                    if (estep > ent_len - eoff) break;
                    eoff += estep;
                }
                if (name_match && has_id) {
                    *grp_id_out = gid;
                    return 0;
                }
                uint32_t gstep = nl_align4(gnla.nla_len);
                if (gstep > grps_len - goff) break;
                goff += gstep;
            }
        }
        uint32_t step = nl_align4(nla.nla_len);
        if (step > attrs_len - off) break;
        off += step;
    }
    return -ENOENT;
}

int dijun_sla_nl_open_mcgrp_listener(const char *family_name, const char *mcgrp_name)
{
    if (!family_name || !mcgrp_name) {
        return -EINVAL;
    }
    uint8_t req[256];
    size_t req_len = 0;
    int rc = dijun_sla_encode_genl_getfamily(1U, 0U, family_name, req, sizeof(req), &req_len);
    if (rc < 0) {
        return rc;
    }
    uint8_t resp[NL_RX_MAX_BYTES];
    size_t resp_len = 0;
    rc = default_genl_transact(NULL, GENL_ID_CTRL, req, req_len, resp, sizeof(resp), &resp_len);
    if (rc < 0) {
        return rc;
    }
    uint32_t grp_id = 0;
    rc = parse_mcgrp_id(resp, resp_len, mcgrp_name, &grp_id);
    if (rc < 0) {
        return rc;
    }

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -errno;
    }
    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }
#ifndef NETLINK_ADD_MEMBERSHIP
#define NETLINK_ADD_MEMBERSHIP 1
#endif
    if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp_id, sizeof(grp_id)) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }
    return fd;
}

int dijun_sla_nl_default_transport(dijun_sla_nl_transport_t *out_tp)
{
    if (!out_tp) {
        return -EINVAL;
    }
    out_tp->ctx = NULL;
    out_tp->genl_resolve = default_genl_resolve;
    out_tp->genl_transact = default_genl_transact;
    out_tp->sla_write = default_sla_write;
    out_tp->sla_read_u64 = default_sla_read_u64;
    return 0;
}

static int validate_tp_nl(const dijun_sla_nl_transport_t *tp)
{
    if (!tp || !tp->genl_resolve || !tp->genl_transact) {
        return -EINVAL;
    }
    return 0;
}

int dijun_sla_send_miicmp_toggle(const dijun_sla_nl_transport_t *tp, bool enable)
{
    int rc = validate_tp_nl(tp);
    if (rc < 0) {
        return rc;
    }
    uint16_t fam_id = 0;
    rc = tp->genl_resolve(tp->ctx, DIJUN_MIICMP_GENL_NAME, &fam_id);
    if (rc < 0) {
        return rc;
    }
    uint8_t req[128];
    size_t req_len = 0;
    rc = dijun_sla_encode_miicmp_toggle(fam_id, 2U, 0U, enable, req, sizeof(req), &req_len);
    if (rc < 0) {
        return rc;
    }
    uint8_t resp[256];
    size_t resp_len = 0;
    return tp->genl_transact(tp->ctx, fam_id, req, req_len, resp, sizeof(resp), &resp_len);
}

int dijun_sla_send_minet_set_app(const dijun_sla_nl_transport_t *tp,
                                 bool embedded_in_miwill, uint16_t opt,
                                 const uint32_t *uids, uint32_t uid_cnt)
{
    int rc = validate_tp_nl(tp);
    if (rc < 0) {
        return rc;
    }
    const char *fam = embedded_in_miwill ? DIJUN_MIWILL_GENL_NAME : DIJUN_MINET_GENL_NAME;
    uint16_t fam_id = 0;
    rc = tp->genl_resolve(tp->ctx, fam, &fam_id);
    if (rc < 0) {
        return rc;
    }
    uint8_t req[512];
    size_t req_len = 0;
    rc = dijun_sla_encode_minet_set_app(fam_id, 3U, 0U, embedded_in_miwill,
                                        opt, uids, uid_cnt, req, sizeof(req), &req_len);
    if (rc < 0) {
        return rc;
    }
    uint8_t resp[256];
    size_t resp_len = 0;
    return tp->genl_transact(tp->ctx, fam_id, req, req_len, resp, sizeof(resp), &resp_len);
}

int dijun_sla_send_miwill_options(const dijun_sla_nl_transport_t *tp,
                                  const dijun_sla_miwill_options_t *opts)
{
    int rc = validate_tp_nl(tp);
    if (rc < 0 || !opts) {
        return (rc < 0) ? rc : -EINVAL;
    }
    uint16_t fam_id = 0;
    rc = tp->genl_resolve(tp->ctx, DIJUN_MIWILL_GENL_NAME, &fam_id);
    if (rc < 0) {
        return rc;
    }
    uint8_t req[512];
    size_t req_len = 0;
    rc = dijun_sla_encode_miwill_options_set(fam_id, 4U, 0U, opts,
                                             req, sizeof(req), &req_len);
    if (rc < 0) {
        return rc;
    }
    uint8_t resp[256];
    size_t resp_len = 0;
    return tp->genl_transact(tp->ctx, fam_id, req, req_len, resp, sizeof(resp), &resp_len);
}

int dijun_sla_send_sla_cmd(const dijun_sla_nl_transport_t *tp,
                           const char *proc_dir, const char *cmd)
{
    if (!tp || !tp->sla_write || !proc_dir || !cmd) {
        return -EINVAL;
    }
    size_t len = strnlen(cmd, DIJUN_SLA_CONFIG_CMD_MAX);
    if (len == 0 || len >= DIJUN_SLA_CONFIG_CMD_MAX || has_ctrl_chars(cmd, len)) {
        return -EINVAL;
    }
    return tp->sla_write(tp->ctx, proc_dir, cmd, len);
}

int dijun_sla_read_sla_total_bytes(const dijun_sla_nl_transport_t *tp,
                                   const char *proc_dir, const char *iface,
                                   uint64_t *bytes_out)
{
    if (!tp || !tp->sla_read_u64 || !proc_dir || !iface || !bytes_out) {
        return -EINVAL;
    }
    if (dijun_sla_validate_ifname(iface) < 0) {
        return -EINVAL;
    }
    char leaf[DIJUN_SLA_IF_NAME_LEN + 8];
    int n = snprintf(leaf, sizeof(leaf), "%s_stats", iface);
    if (n < 0 || (size_t)n >= sizeof(leaf)) {
        return -ENAMETOOLONG;
    }
    return tp->sla_read_u64(tp->ctx, proc_dir, leaf, bytes_out);
}
