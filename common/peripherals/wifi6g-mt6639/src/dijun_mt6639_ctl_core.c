/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_mt6639_ctl_core.c - Core ioctl(0x89F1) + nl80211 engine for MT6639 on dijun.
 *
 * Strictly zero abort(), zero fchmod(), zero __emutls, zero /dev/dri/card0,
 * zero /dev/rpmb0, zero external subprocesses. All state is passed per-call
 * (fully reentrant & TSan-clean under multi-threaded concurrency).
 */
#define _GNU_SOURCE
#define sockaddr_storage kernel_sockaddr_storage
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#undef sockaddr_storage

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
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

static int is_valid_ifname(const char *ifname)
{
    if (!ifname || !*ifname) {
        return 0;
    }
    size_t len = strnlen(ifname, IFNAMSIZ);
    if (len == 0 || len >= IFNAMSIZ) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)ifname[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return 0;
        }
    }
    return 1;
}

static int is_safe_token(const char *s, size_t max_len)
{
    if (!s || !*s) {
        return 0;
    }
    size_t n = 0;
    for (; s[n] != '\0'; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (n >= max_len || c < 0x21U || c > 0x7EU) {
            return 0;
        }
    }
    return 1;
}

int mt6639_parse_cap_eff_hex(const char *status_buf, uint64_t *out_mask)
{
    if (!status_buf || !out_mask) {
        return 0;
    }
    const char *p = status_buf;
    while (*p != '\0') {
        if (strncmp(p, "CapEff:", 7U) == 0) {
            const char *v = p + 7U;
            while (*v == ' ' || *v == '\t') {
                v++;
            }
            if (!isxdigit((unsigned char)*v)) {
                return 0;
            }
            errno = 0;
            char *ep = NULL;
            unsigned long long mask = strtoull(v, &ep, 16);
            if (errno != 0 || ep == v) {
                return 0;
            }
            *out_mask = (uint64_t)mask;
            return 1;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return 0;
}

int mt6639_is_restricted_wlan_init_domain(const char *attr_path)
{
    const char *p = (attr_path && attr_path[0] != '\0') ? attr_path : "/proc/self/attr/current";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[128];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1U);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    return (strncmp(buf, "u:r:dijun_wlan_init:", 20U) == 0) ? 1 : 0;
}

int mt6639_has_effective_cap(const char *status_path, unsigned cap_bit)
{
    if (cap_bit >= 64U) {
        return 0;
    }
    const char *p = (status_path && status_path[0] != '\0') ? status_path : "/proc/self/status";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[4096];
    ssize_t total = 0;
    while (total < (ssize_t)(sizeof(buf) - 1U)) {
        ssize_t n = read(fd, buf + total, (sizeof(buf) - 1U) - (size_t)total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return 0;
        }
        if (n == 0) {
            break;
        }
        total += n;
    }
    close(fd);
    if (total <= 0) {
        return 0;
    }
    buf[total] = '\0';
    uint64_t mask = 0U;
    if (!mt6639_parse_cap_eff_hex(buf, &mask)) {
        return 0;
    }
    return (((mask >> cap_bit) & 1ULL) != 0ULL) ? 1 : 0;
}

int mt6639_has_effective_net_admin(const char *status_path)
{
    /* Linux CAP_NET_ADMIN == bit 12 */
    return mt6639_has_effective_cap(status_path, 12U);
}

int mt6639_can_use_wlan_cap(const char *attr_path, const char *status_path, unsigned cap_bit)
{
    if ((cap_bit == 0U || cap_bit == 12U) && mt6639_is_restricted_wlan_init_domain(attr_path)) {
        return 0;
    }
    return mt6639_has_effective_cap(status_path, cap_bit);
}

int mt6639_can_nl_set_regdom(const char *attr_path, const char *status_path)
{
    return mt6639_can_use_wlan_cap(attr_path, status_path, 12U);
}

static int mt6639_best_effort_nl_regdom_allowed(const struct mt6639_transport *tr)
{
    if (tr != NULL) {
        if (tr->can_nl_net_admin != NULL) {
            return tr->can_nl_net_admin(tr->ctx) != 0 ? 1 : 0;
        }
        return 1;
    }
    return mt6639_can_nl_set_regdom(NULL, NULL);
}

int mt6639_parse_bw_arg(const char *arg, int *bw_enum_out)
{
    if (!arg || !*arg || !bw_enum_out) {
        return -EINVAL;
    }
    if (strcmp(arg, "20") == 0 || strcmp(arg, "20mhz") == 0 || strcmp(arg, "0") == 0) {
        *bw_enum_out = MT6639_MAX_BW_20MHZ;
        return 0;
    }
    if (strcmp(arg, "40") == 0 || strcmp(arg, "40mhz") == 0 || strcmp(arg, "1") == 0) {
        *bw_enum_out = MT6639_MAX_BW_40MHZ;
        return 0;
    }
    if (strcmp(arg, "80") == 0 || strcmp(arg, "80mhz") == 0 || strcmp(arg, "2") == 0) {
        *bw_enum_out = MT6639_MAX_BW_80MHZ;
        return 0;
    }
    if (strcmp(arg, "160") == 0 || strcmp(arg, "160mhz") == 0 || strcmp(arg, "3") == 0) {
        *bw_enum_out = MT6639_MAX_BW_160MHZ;
        return 0;
    }
    if (strcmp(arg, "80+80") == 0 || strcmp(arg, "80p80") == 0 || strcmp(arg, "4") == 0) {
        *bw_enum_out = MT6639_MAX_BW_80_80_MHZ;
        return 0;
    }
    if (strcmp(arg, "320-1") == 0 || strcmp(arg, "320_1") == 0 || strcmp(arg, "5") == 0) {
        *bw_enum_out = MT6639_MAX_BW_320_1MHZ;
        return 0;
    }
    if (strcmp(arg, "320") == 0 || strcmp(arg, "320mhz") == 0 ||
        strcmp(arg, "320-2") == 0 || strcmp(arg, "320_2") == 0 || strcmp(arg, "6") == 0) {
        *bw_enum_out = MT6639_MAX_BW_320_2MHZ;
        return 0;
    }
    return -EINVAL;
}

const char *mt6639_bw_enum_name(int bw_enum)
{
    switch (bw_enum) {
    case MT6639_MAX_BW_20MHZ:     return "MAX_BW_20MHZ";
    case MT6639_MAX_BW_40MHZ:     return "MAX_BW_40MHZ";
    case MT6639_MAX_BW_80MHZ:     return "MAX_BW_80MHZ";
    case MT6639_MAX_BW_160MHZ:    return "MAX_BW_160MHZ";
    case MT6639_MAX_BW_80_80_MHZ: return "MAX_BW_80_80_MHZ";
    case MT6639_MAX_BW_320_1MHZ:  return "MAX_BW_320_1MHZ";
    case MT6639_MAX_BW_320_2MHZ:  return "MAX_BW_320_2MHZ";
    default:                      return "MAX_BW_UNKNOWN";
    }
}

const char *mt6639_cw_code_name(int cw_code)
{
    switch (cw_code) {
    case MT6639_CW_20_OR_40MHZ: return "CW_20_OR_40MHZ";
    case MT6639_CW_80MHZ:       return "CW_80MHZ";
    case MT6639_CW_160MHZ:      return "CW_160MHZ";
    case MT6639_CW_80P80MHZ:    return "CW_80P80MHZ";
    case MT6639_CW_320_1MHZ:    return "CW_320_1MHZ";
    case MT6639_CW_320_2MHZ:    return "CW_320_2MHZ";
    default:                    return "CW_UNKNOWN";
    }
}

const char *mt6639_nl_chan_width_name(uint32_t nl_cw)
{
    switch (nl_cw) {
    case NL80211_CHAN_WIDTH_20_NOHT: return "20MHz-NOHT";
    case NL80211_CHAN_WIDTH_20:      return "20MHz";
    case NL80211_CHAN_WIDTH_40:      return "40MHz";
    case NL80211_CHAN_WIDTH_80:      return "80MHz";
    case NL80211_CHAN_WIDTH_80P80:   return "80+80MHz";
    case NL80211_CHAN_WIDTH_160:     return "160MHz";
    case NL80211_CHAN_WIDTH_320:     return "320MHz";
    default:                         return "unknown";
    }
}

int mt6639_parse_cfg_reply_int(const char *reply, long *val_out)
{
    if (!reply || !val_out) {
        return -EINVAL;
    }
    const char *p = reply;
    const char *eq = strrchr(reply, '=');
    if (eq) {
        p = eq + 1;
    } else {
        const char *colon = strrchr(reply, ':');
        if (colon) {
            p = colon + 1;
        }
    }
    while (*p && (isspace((unsigned char)*p) || *p == '[' || *p == '(')) {
        ++p;
    }
    if (!*p) {
        return -ENOENT;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(p, &end, 0);
    if (errno != 0 || end == p) {
        return -EINVAL;
    }
    *val_out = v;
    return 0;
}

static int is_mld_ident_char(unsigned char c)
{
    return isalnum(c) || c == '_';
}

static int parse_mld_int_token(const char *p, const char **end_out, int *val_out)
{
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (!*p) {
        return -ENOENT;
    }
    const char *num = p;
    if (*num == '+' || *num == '-') {
        ++num;
    }
    int base = (num[0] == '0' && (num[1] == 'x' || num[1] == 'X')) ? 16 : 10;
    char *end = NULL;
    errno = 0;
    long v = strtol(p, &end, base);
    if (errno != 0 || end == p || v < (long)INT_MIN || v > (long)INT_MAX) {
        return -EINVAL;
    }
    if (*end && is_mld_ident_char((unsigned char)*end)) {
        return -EINVAL;
    }
    *val_out = (int)v;
    *end_out = end;
    return 0;
}

static int parse_slash_mld_tuple(const char *raw, int *ch_out, int *w_out, int *s1_out, int *s2_out)
{
    static const char k_hdr[] = "CHANNEL/WIDTH/S1/S2";
    const size_t hlen = sizeof(k_hdr) - 1U;
    int have_fallback = 0;
    int fb[4] = { -1, MT6639_CW_UNKNOWN, -1, -1 };

    const char *scan = raw;
    const char *pos = NULL;
    while ((pos = strstr(scan, k_hdr)) != NULL) {
        scan = pos + 1;
        if (pos > raw && (is_mld_ident_char((unsigned char)pos[-1]) || pos[-1] == '/')) {
            continue;
        }
        const char *p = pos + hlen;
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p != ':' && *p != '=') {
            continue;
        }
        ++p;

        int vals[4] = { 0, 0, 0, 0 };
        int ok = 1;
        for (int i = 0; i < 4; ++i) {
            const char *end = NULL;
            if (parse_mld_int_token(p, &end, &vals[i]) != 0 || vals[i] < 0) {
                ok = 0;
                break;
            }
            p = end;
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (i < 3) {
                if (*p != '/') {
                    ok = 0;
                    break;
                }
                ++p;
            } else {
                if (*p == '/') {
                    ok = 0;
                    break;
                }
            }
        }
        if (!ok) {
            continue;
        }
        if (vals[0] > 0) {
            *ch_out = vals[0];
            *w_out = vals[1];
            *s1_out = vals[2];
            *s2_out = vals[3];
            return 0;
        }
        if (!have_fallback) {
            for (int i = 0; i < 4; ++i) {
                fb[i] = vals[i];
            }
            have_fallback = 1;
        }
    }

    if (have_fallback) {
        *ch_out = fb[0];
        *w_out = fb[1];
        *s1_out = fb[2];
        *s2_out = fb[3];
        return 0;
    }
    return -ENOENT;
}

static int find_labeled_int(const char *text, const char *label, int *out_val)
{
    const size_t llen = strlen(label);
    const char *scan = text;
    const char *pos = NULL;
    while ((pos = strstr(scan, label)) != NULL) {
        scan = pos + 1;
        if (pos > text && (is_mld_ident_char((unsigned char)pos[-1]) || pos[-1] == '/')) {
            continue;
        }
        const char *p = pos + llen;
        if (!(*p == ' ' || *p == '\t' || *p == '=' || *p == ':' || *p == '[')) {
            continue;
        }
        while (*p && (*p == ' ' || *p == '\t' || *p == '=' || *p == ':' || *p == '[')) {
            ++p;
        }
        const char *end = NULL;
        int val = 0;
        if (parse_mld_int_token(p, &end, &val) != 0) {
            continue;
        }
        while (*end == ' ' || *end == '\t') {
            ++end;
        }
        if (*end == '/') {
            continue;
        }
        *out_val = val;
        return 0;
    }
    return -ENOENT;
}

int mt6639_parse_mld_summary(const char *raw, struct mt6639_mld_summary *out)
{
    if (!raw || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->primary_channel = -1;
    out->width_code = MT6639_CW_UNKNOWN;
    out->s1 = -1;
    out->s2 = -1;
    size_t copy_len = strnlen(raw, sizeof(out->raw) - 1U);
    memcpy(out->raw, raw, copy_len);
    out->raw[copy_len] = '\0';

    /* MT6639 gen4m native format (cnm_mem.c): "\tCHANNEL/WIDTH/S1/S2: %u/%u/%u/%u\n" */
    int ch = -1;
    int width = MT6639_CW_UNKNOWN;
    int s1 = -1;
    int s2 = -1;
    if (parse_slash_mld_tuple(raw, &ch, &width, &s1, &s2) == 0) {
        out->primary_channel = ch;
        out->width_code = width;
        out->s1 = s1;
        out->s2 = s2;
        out->valid = 1;
        return 0;
    }

    int got_ch = (find_labeled_int(raw, "CHANNEL", &out->primary_channel) == 0 ||
                  find_labeled_int(raw, "CH", &out->primary_channel) == 0);
    int got_w  = (find_labeled_int(raw, "WIDTH", &out->width_code) == 0 ||
                  find_labeled_int(raw, "BW", &out->width_code) == 0);

    if (got_ch || got_w) {
        (void)find_labeled_int(raw, "S1", &out->s1);
        (void)find_labeled_int(raw, "S2", &out->s2);
        out->valid = 1;
        return 0;
    }
    return -ENOENT;
}

int mt6639_exec_priv_cmd(const struct mt6639_transport *tr,
                         const char *ifname,
                         const char *cmd_str,
                         char *resp_out,
                         size_t resp_cap,
                         int32_t *used_len_out)
{
    if (!is_valid_ifname(ifname) || !cmd_str || !*cmd_str) {
        return -EINVAL;
    }
    size_t cmd_len = strnlen(cmd_str, DIJUN_MT6639_PRIV_BUF_LEN);
    if (cmd_len == 0 || cmd_len >= DIJUN_MT6639_PRIV_BUF_LEN) {
        return -E2BIG;
    }

    struct mt6639_priv_driver_cmd pcmd;
    memset(&pcmd, 0, sizeof(pcmd));
    memcpy(pcmd.buf, cmd_str, cmd_len);
    pcmd.buf[cmd_len] = '\0';
    pcmd.used_len = (int32_t)cmd_len;
    pcmd.total_len = DIJUN_MT6639_PRIV_BUF_LEN;

    int rc = 0;
    if (tr && tr->priv_ioctl) {
        rc = tr->priv_ioctl(tr->ctx, ifname, &pcmd);
    } else {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        size_t iflen = strlen(ifname);
        memcpy(ifr.ifr_name, ifname, iflen);
        ifr.ifr_name[iflen] = '\0';
        ifr.ifr_data = (char *)&pcmd;
        if (ioctl(fd, DIJUN_MT6639_IOCTL_PRIV_CMD, &ifr) != 0) {
            rc = -errno;
        }
        close(fd);
    }

    if (rc != 0) {
        return rc;
    }

    pcmd.buf[DIJUN_MT6639_PRIV_BUF_LEN - 1] = '\0';
    const int neg_used = (pcmd.used_len < 0);
    int32_t safe_used = pcmd.used_len;
    if (safe_used < 0) {
        safe_used = 0;
    } else if (safe_used > DIJUN_MT6639_PRIV_BUF_LEN) {
        safe_used = DIJUN_MT6639_PRIV_BUF_LEN;
    }
    if (used_len_out) {
        *used_len_out = safe_used;
    }
    if (resp_out && resp_cap > 0) {
        if (neg_used) {
            resp_out[0] = '\0';
        } else {
            size_t max_scan = DIJUN_MT6639_PRIV_BUF_LEN - 1U;
            size_t out_len = strnlen(pcmd.buf, max_scan);
            if (out_len >= resp_cap) {
                out_len = resp_cap - 1U;
            }
            memcpy(resp_out, pcmd.buf, out_len);
            resp_out[out_len] = '\0';
        }
    }
    return 0;
}

/* Exact Linux 64-bit struct iwreq layout for iw_point (matches <linux/wireless.h>). */
struct mt6639_iw_point {
    void *pointer;
    uint16_t length;
    uint16_t flags;
    uint32_t pad;
};

struct mt6639_iwreq_point {
    char ifname_buf[IFNAMSIZ];
    struct mt6639_iw_point data;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(IFNAMSIZ == 16, "IFNAMSIZ must be 16");
_Static_assert(offsetof(struct mt6639_iwreq_point, data) == 16,
               "iwreq.u.data must be at offset 16");
_Static_assert(offsetof(struct mt6639_iwreq_point, data.length) == 16 + sizeof(void *),
               "iw_point.length offset mismatch");
_Static_assert(offsetof(struct mt6639_iwreq_point, data.flags) == 16 + sizeof(void *) + 2,
               "iw_point.flags offset mismatch");
_Static_assert(sizeof(struct mt6639_iwreq_point) == (sizeof(void *) == 8U ? 32U : 28U),
               "iwreq_point exact size mismatch against Linux struct iwreq");
#endif

int mt6639_exec_wext_driver_cmd(const struct mt6639_transport *tr,
                                const char *ifname,
                                const char *cmd_str,
                                char *resp_out,
                                size_t resp_cap,
                                size_t *out_len)
{
    if (!is_valid_ifname(ifname) || !cmd_str || !*cmd_str) {
        return -EINVAL;
    }
    if (!resp_out && resp_cap > 0U) {
        return -EINVAL;
    }
    size_t cmd_len = strnlen(cmd_str, DIJUN_MT6639_WEXT_SET_MAX);
    if (cmd_len == 0U || (cmd_len + 1U) >= DIJUN_MT6639_WEXT_SET_MAX) {
        return -E2BIG;
    }

    /* Always supply at least IW_PRIV_GET_BUF_SIZE + 1 bytes so kernel copy_to_user
     * (up to 2047 B) never overruns a smaller caller buffer. */
    size_t kbuf_cap = DIJUN_MT6639_WEXT_GET_MAX + 1U;
    if (resp_cap > kbuf_cap) {
        kbuf_cap = resp_cap;
    }
    if (kbuf_cap > DIJUN_MT6639_MLD_BUF_LEN) {
        kbuf_cap = DIJUN_MT6639_MLD_BUF_LEN;
    }
    char *kbuf = (char *)calloc(1U, kbuf_cap);
    if (!kbuf) {
        return -ENOMEM;
    }

    int rc = 0;
    size_t got_len = 0U;
    if (tr && tr->wext_driver_ioctl) {
        rc = tr->wext_driver_ioctl(tr->ctx, ifname, cmd_str, kbuf, kbuf_cap, &got_len);
    } else if (tr) {
        free(kbuf);
        return -EOPNOTSUPP;
    } else {
        memcpy(kbuf, cmd_str, cmd_len);
        kbuf[cmd_len] = '\0';

        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            rc = -errno;
            free(kbuf);
            return rc;
        }
        struct mt6639_iwreq_point wrq;
        memset(&wrq, 0, sizeof(wrq));
        size_t iflen = strlen(ifname);
        memcpy(wrq.ifname_buf, ifname, iflen);
        wrq.ifname_buf[iflen] = '\0';
        wrq.data.pointer = kbuf;
        wrq.data.length = (uint16_t)(cmd_len + 1U);
        wrq.data.flags = 0U;
        if (ioctl(fd, (unsigned long)(unsigned int)DIJUN_MT6639_IOCTL_WEXT_DRIVER, &wrq) != 0) {
            rc = -errno;
        } else {
            got_len = (size_t)wrq.data.length;
        }
        close(fd);
    }

    if (rc != 0) {
        free(kbuf);
        return rc;
    }

    if (got_len >= kbuf_cap) {
        got_len = kbuf_cap - 1U;
    }
    kbuf[got_len] = '\0';
    size_t actual_len = strnlen(kbuf, got_len);

    if (out_len) {
        *out_len = actual_len;
    }
    if (resp_out && resp_cap > 0U) {
        size_t copy_len = actual_len;
        if (copy_len >= resp_cap) {
            copy_len = resp_cap - 1U;
        }
        memcpy(resp_out, kbuf, copy_len);
        resp_out[copy_len] = '\0';
    }
    free(kbuf);
    return 0;
}

int mt6639_get_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   char *resp_out,
                   size_t resp_cap,
                   long *parsed_val_out)
{
    if (!is_safe_token(key, 64)) {
        return -EINVAL;
    }
    char cmd[128];
    int n = snprintf(cmd, sizeof(cmd), "GET_CFG %s", key);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    char local_resp[DIJUN_MT6639_PRIV_BUF_LEN];
    int rc = mt6639_exec_priv_cmd(tr, ifname, cmd, local_resp, sizeof(local_resp), NULL);
    if (rc != 0) {
        return rc;
    }
    if (resp_out && resp_cap > 0) {
        size_t len = strnlen(local_resp, sizeof(local_resp) - 1U);
        if (len >= resp_cap) {
            len = resp_cap - 1U;
        }
        memcpy(resp_out, local_resp, len);
        resp_out[len] = '\0';
    }
    if (parsed_val_out) {
        (void)mt6639_parse_cfg_reply_int(local_resp, parsed_val_out);
    }
    return 0;
}

int mt6639_set_cfg(const struct mt6639_transport *tr,
                   const char *ifname,
                   const char *key,
                   const char *val,
                   char *resp_out,
                   size_t resp_cap)
{
    if (!is_safe_token(key, 64) || !is_safe_token(val, 64)) {
        return -EINVAL;
    }
    char cmd[192];
    int n = snprintf(cmd, sizeof(cmd), "SET_CFG %s %s", key, val);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    return mt6639_exec_priv_cmd(tr, ifname, cmd, resp_out, resp_cap, NULL);
}

int mt6639_reload_cfg(const struct mt6639_transport *tr,
                      const char *ifname,
                      char *resp_out,
                      size_t resp_cap)
{
    /* Verified in wlanoidSetKeyCfg @ 0x326a8..0x3273c: SET_CFG reload <any> triggers live reload */
    return mt6639_set_cfg(tr, ifname, "reload", "1", resp_out, resp_cap);
}

int mt6639_lock_6g_bw(const struct mt6639_transport *tr,
                      const char *ifname,
                      int bw_enum,
                      long *readback_out,
                      char *resp_out,
                      size_t resp_cap)
{
    if (bw_enum < MT6639_MAX_BW_20MHZ || bw_enum > MT6639_MAX_BW_320_2MHZ) {
        return -EINVAL;
    }
    char val_str[16];
    int n = snprintf(val_str, sizeof(val_str), "%d", bw_enum);
    if (n <= 0 || (size_t)n >= sizeof(val_str)) {
        return -EINVAL;
    }
    int rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", val_str, resp_out, resp_cap);
    if (rc != 0) {
        return rc;
    }
    long rb = -1;
    char rb_buf[DIJUN_MT6639_PRIV_BUF_LEN];
    rc = mt6639_get_cfg(tr, ifname, "Sta6gBw", rb_buf, sizeof(rb_buf), &rb);
    if (rc != 0) {
        return rc;
    }
    if (readback_out) {
        *readback_out = rb;
    }
    if (rb != (long)bw_enum) {
        return -EIO;
    }
    return 0;
}

int mt6639_show_mld(const struct mt6639_transport *tr,
                    const char *ifname,
                    unsigned int idx,
                    struct mt6639_mld_summary *out)
{
    if (!out || idx > 255U || !is_valid_ifname(ifname)) {
        return -EINVAL;
    }
    char cmd[64];
    int n = snprintf(cmd, sizeof(cmd), "show-mld %u", idx);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    /* Heap-allocate 8192 B buffer to prevent 512 B truncation and avoid stack bloat.
     * Prefer WEXT IOCTL_GET_DRIVER (0x8BEF -> priv_set_driver, i4TotalLen=2047 B) so
     * stock/unpatched gen4m mldDump() does not underflow (512 - 524 = -12) into vsnprintf WARN;
     * fall back to strict 520 B SIOCDEVPRIVATE+1 (0x89F1) only if WEXT is unsupported. */
    char *raw = (char *)calloc(1U, DIJUN_MT6639_MLD_BUF_LEN);
    if (!raw) {
        return -ENOMEM;
    }
    int rc = -EOPNOTSUPP;
    if (!tr || tr->wext_driver_ioctl != NULL) {
        rc = mt6639_exec_wext_driver_cmd(tr, ifname, cmd, raw, DIJUN_MT6639_MLD_BUF_LEN, NULL);
        /* Kernel priv_set_driver() (gl_wext_priv.c:3126-3137) returns 0 and leaves data.length
         * untouched when priv_driver_cmds() returns < 0, echoing the raw command string back.
         * Real mldDump() output never equals the exact input command "show-mld <idx>". */
        if (rc == 0 && strcmp(raw, cmd) == 0) {
            rc = -EOPNOTSUPP;
        }
        if (rc == -EOPNOTSUPP || rc == -ENOTTY || rc == -E2BIG) {
            if (!tr || tr->priv_ioctl != NULL) {
                memset(raw, 0, DIJUN_MT6639_MLD_BUF_LEN);
                rc = mt6639_exec_priv_cmd(tr, ifname, cmd, raw, DIJUN_MT6639_MLD_BUF_LEN, NULL);
            }
        }
    } else {
        rc = mt6639_exec_priv_cmd(tr, ifname, cmd, raw, DIJUN_MT6639_MLD_BUF_LEN, NULL);
    }
    if (rc != 0) {
        free(raw);
        return rc;
    }
    raw[DIJUN_MT6639_MLD_BUF_LEN - 1U] = '\0';
    (void)mt6639_parse_mld_summary(raw, out);
    free(raw);
    return 0;
}

int mt6639_set_6g_pwr_mode(const struct mt6639_transport *tr,
                           const char *ifname,
                           unsigned int mode,
                           char *resp_out,
                           size_t resp_cap)
{
    /* Legacy diagnostic helper only: never called by startup/runtime profiles because
     * active wlan_drv_gen4m_6989.ko returns -EOPNOTSUPP (-95). */
    if (mode > 3U) {
        return -EINVAL;
    }
    char cmd[64];
    int n = snprintf(cmd, sizeof(cmd), "SET_6G_PWR_MODE mode %u", mode);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return -E2BIG;
    }
    return mt6639_exec_priv_cmd(tr, ifname, cmd, resp_out, resp_cap, NULL);
}

int mt6639_parse_hotspot_profile(const char *arg, int *profile_out)
{
    if (!arg || !*arg || !profile_out) {
        return -EINVAL;
    }
    if (strcmp(arg, "5g") == 0 || strcmp(arg, "5ghz") == 0 || strcmp(arg, "default") == 0) {
        *profile_out = MT6639_HOTSPOT_5G_DEFAULT;
        return 0;
    }
    if (strcmp(arg, "6g") == 0 || strcmp(arg, "6g-eht") == 0 || strcmp(arg, "wifi7") == 0) {
        *profile_out = MT6639_HOTSPOT_6G_EHT;
        return 0;
    }
    if (strcmp(arg, "relay") == 0 || strcmp(arg, "bridge") == 0 ||
        strcmp(arg, "dual-rf") == 0 || strcmp(arg, "coex2g") == 0) {
        *profile_out = MT6639_HOTSPOT_WIFI_RELAY;
        return 0;
    }
    return -EINVAL;
}

const char *mt6639_hotspot_profile_name(int profile)
{
    switch (profile) {
    case MT6639_HOTSPOT_5G_DEFAULT: return "5g-default";
    case MT6639_HOTSPOT_6G_EHT:     return "6g-eht";
    case MT6639_HOTSPOT_WIFI_RELAY: return "wifi-relay-2g-coex";
    default:                        return "unknown";
    }
}

int mt6639_apply_hotspot_profile(const struct mt6639_transport *tr,
                                 const char *ifname,
                                 int profile,
                                 struct mt6639_hotspot_result *out)
{
    if (!is_valid_ifname(ifname) || !out) {
        return -EINVAL;
    }
    if (profile < MT6639_HOTSPOT_5G_DEFAULT || profile > MT6639_HOTSPOT_WIFI_RELAY) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->profile = profile;
    out->disallow_band_6g = -1;
    out->dbdc_mode = -1;

    /* Ensure concurrent wlan1 (IFTYPE_AP) exists via nl80211 when CAP_NET_ADMIN is permitted */
    if (mt6639_best_effort_nl_regdom_allowed(tr)) {
        (void)mt6639_nl_ensure_ap_iface(tr, ifname, DIJUN_MT6639_DEFAULT_AP_IFACE, NULL);
    }

    char resp[DIJUN_MT6639_PRIV_BUF_LEN];
    int rc = 0;

    if (profile == MT6639_HOTSPOT_5G_DEFAULT) {
        /* Standalone 5GHz Ch149 80MHz HE SoftAP + preserve full-blood Sta6gBw=6 & Sta5gBw=3 (on-demand DBDC) */
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta5gBw", "3", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 0;
        out->eht_enabled = 0;
        out->ap_bw_enum = MT6639_MAX_BW_80MHZ;
        out->ap_band_2g_coex = 0;
    } else if (profile == MT6639_HOTSPOT_6G_EHT) {
        rc = mt6639_set_cfg(tr, ifname, "DisallowBand6G", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 0;
        out->eht_enabled = 1;
        out->ap_bw_enum = MT6639_MAX_BW_320_2MHZ;
        out->ap_band_2g_coex = 0;
    } else {
        /* Dual-RF DBDC Concurrent STA+AP relay: 5G/6G wlan0 STA + 2.4GHz Ch6 wlan1 HE
         * (Enable DbdcMode=1 only on explicit concurrent relay profile.) */
        rc = mt6639_set_cfg(tr, ifname, "DbdcMode", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "ApEHT", "0", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "DisallowP2PAcs6G", "1", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta6gBw", "6", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        rc = mt6639_set_cfg(tr, ifname, "Sta5gBw", "3", resp, sizeof(resp));
        if (rc != 0) return rc;
        out->applied_steps++;
        out->dual_rf_concurrent = 1;
        out->eht_enabled = 0;
        out->ap_bw_enum = MT6639_MAX_BW_40MHZ;
        out->ap_band_2g_coex = 1;
    }

    rc = mt6639_reload_cfg(tr, ifname, resp, sizeof(resp));
    if (rc != 0) return rc;
    out->applied_steps++;

    if (mt6639_best_effort_nl_regdom_allowed(tr)) {
        (void)mt6639_nl_set_regdom(tr, "CN");
    }

    long rb = -1;
    if (mt6639_get_cfg(tr, ifname, "DisallowBand6G", resp, sizeof(resp), &rb) == 0) {
        out->disallow_band_6g = (int)rb;
    }
    if (mt6639_get_cfg(tr, ifname, "DbdcMode", resp, sizeof(resp), &rb) == 0) {
        out->dbdc_mode = (int)rb;
    }
    return 0;
}

int mt6639_apply_6g_320_profile(const struct mt6639_transport *tr,
                                const char *ifname,
                                const char *ap_ifname,
                                struct mt6639_6g320_result *out)
{
    if (!is_valid_ifname(ifname)) {
        return -EINVAL;
    }
    struct mt6639_6g320_result local_res;
    memset(&local_res, 0, sizeof(local_res));
    local_res.sta6g_bw_readback = -1;
    local_res.sta5g_bw_readback = -1;

    static const struct {
        const char *k;
        const char *v;
    } k_pairs[] = {
        { "DisallowBand6G",   "0"  },
        { "DisallowAcs6G",    "0"  },
        { "DisallowP2PAcs6G", "1"  },
        { "RegPwrLmtEn",      "1"  },
        { "RegPwrLmtMin",     "12" },
        { "StaEHT",           "1"  },
        { "ApEHT",            "0"  },
        { "Sta6gBw",          "6"  },
        { "Sta5gBw",          "3"  },
    };

    char resp[DIJUN_MT6639_PRIV_BUF_LEN];
    for (size_t i = 0; i < sizeof(k_pairs) / sizeof(k_pairs[0]); ++i) {
        int rc = mt6639_set_cfg(tr, ifname, k_pairs[i].k, k_pairs[i].v, resp, sizeof(resp));
        if (rc != 0) {
            return rc;
        }
        local_res.applied_steps++;
    }

    int rc = mt6639_reload_cfg(tr, ifname, resp, sizeof(resp));
    if (rc != 0) {
        return rc;
    }
    local_res.applied_steps++;

    rc = mt6639_get_cfg(tr, ifname, "Sta6gBw", resp, sizeof(resp), &local_res.sta6g_bw_readback);
    if (rc != 0) {
        return rc;
    }
    if (local_res.sta6g_bw_readback != MT6639_MAX_BW_320_2MHZ) {
        return -EIO;
    }
    (void)mt6639_get_cfg(tr, ifname, "Sta5gBw", resp, sizeof(resp), &local_res.sta5g_bw_readback);

    if (mt6639_best_effort_nl_regdom_allowed(tr)) {
        (void)mt6639_nl_set_regdom(tr, "CN");
    }

    if (ap_ifname && *ap_ifname && strcmp(ap_ifname, "none") != 0 &&
        mt6639_best_effort_nl_regdom_allowed(tr)) {
        if (mt6639_nl_ensure_ap_iface(tr, ifname, ap_ifname, NULL) == 0) {
            local_res.ap0_ready = 1;
        }
    }

    if (out) {
        *out = local_res;
    }
    return 0;
}

/* ==================== Pure nl80211 Engine (Zero iw Dependency) ==================== */

struct nl_query {
    const struct mt6639_transport *tr;
    int fd;
    int family;
    uint32_t seq;
    int64_t deadline;
};

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int nla_payload_len(const struct nlattr *a)
{
    return (int)a->nla_len - (int)NLA_HDRLEN;
}

static const void *nla_payload(const struct nlattr *a)
{
    return (const char *)a + NLA_HDRLEN;
}

#define NL_ATTRS(a, ptr, left)                                                \
    for (const struct nlattr *a = (const struct nlattr *)(ptr);               \
         (left) >= (int)NLA_HDRLEN && a->nla_len >= NLA_HDRLEN &&             \
         (int)a->nla_len <= (left);                                           \
         (left) -= (int)NLA_ALIGN(a->nla_len),                                \
         a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len)))

static uint32_t attr_u32(const struct nlattr *a)
{
    uint32_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static uint16_t attr_u16(const struct nlattr *a)
{
    uint16_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static uint64_t attr_u64(const struct nlattr *a)
{
    uint64_t v = 0;
    memcpy(&v, nla_payload(a), sizeof(v));
    return v;
}

static void nl_add_attr(struct nlmsghdr *h, int type, const void *val, unsigned sz)
{
    struct nlattr *a = (struct nlattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->nla_type = (uint16_t)type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + sz);
    if (sz && val) {
        memcpy((char *)a + NLA_HDRLEN, val, sz);
    }
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + NLA_ALIGN(a->nla_len);
}

static uint32_t nl_resolve_ifindex(const struct mt6639_transport *tr, const char *ifname)
{
    if (tr && tr->nametoindex) {
        return tr->nametoindex(tr->ctx, ifname);
    }
    return if_nametoindex(ifname);
}

static int nl_open(struct nl_query *q, const struct mt6639_transport *tr)
{
    memset(q, 0, sizeof(*q));
    q->tr = tr;
    q->fd = -1;
    q->deadline = monotonic_ms() + 1500;
    if (tr && tr->open_nl) {
        q->fd = tr->open_nl(tr->ctx);
        return q->fd < 0 ? q->fd : 0;
    }
    q->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (q->fd < 0) {
        return -errno;
    }
    struct sockaddr_nl local;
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

static void nl_close(struct nl_query *q)
{
    if (q->fd < 0) {
        return;
    }
    if (q->tr && q->tr->close_nl) {
        q->tr->close_nl(q->tr->ctx, q->fd);
    } else {
        close(q->fd);
    }
    q->fd = -1;
}

static int nl_send3(struct nl_query *q, int type, int cmd, int flags,
                    int a1, const void *v1, unsigned s1,
                    int a2, const void *v2, unsigned s2,
                    int a3, const void *v3, unsigned s3,
                    int split)
{
    unsigned char buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    struct genlmsghdr *g = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
    h->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    h->nlmsg_type = (uint16_t)type;
    h->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
    h->nlmsg_seq = ++q->seq;
    g->cmd = (uint8_t)cmd;
    g->version = 1;
    if (a1 > 0) {
        nl_add_attr(h, a1, v1, s1);
    }
    if (a2 > 0) {
        nl_add_attr(h, a2, v2, s2);
    }
    if (a3 > 0) {
        nl_add_attr(h, a3, v3, s3);
    }
    if (split) {
        nl_add_attr(h, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0);
    }
    if (q->tr && q->tr->send_nl) {
        return q->tr->send_nl(q->tr->ctx, q->fd, buf, h->nlmsg_len);
    }
    struct sockaddr_nl peer;
    memset(&peer, 0, sizeof(peer));
    peer.nl_family = AF_NETLINK;
    return sendto(q->fd, buf, h->nlmsg_len, 0,
                  (struct sockaddr *)&peer, sizeof(peer)) < 0 ? -errno : 0;
}

static int nl_send(struct nl_query *q, int type, int cmd, int flags,
                   int a1, const void *v1, unsigned s1,
                   int a2, const void *v2, unsigned s2,
                   int split)
{
    return nl_send3(q, type, cmd, flags, a1, v1, s1, a2, v2, s2, 0, NULL, 0, split);
}

static int nl_recv(struct nl_query *q, unsigned char *buf, size_t cap)
{
    if (monotonic_ms() >= q->deadline) {
        return -ETIMEDOUT;
    }
    if (q->tr && q->tr->recv_nl) {
        return q->tr->recv_nl(q->tr->ctx, q->fd, buf, cap);
    }
    struct sockaddr_nl peer;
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
        return -errno;
    }
    if (n == 0 || (msg.msg_flags & MSG_TRUNC) || peer.nl_pid != 0) {
        return -EPROTO;
    }
    return (int)n;
}

static int nl_error(const struct nlmsghdr *h, int allow_zero_ack)
{
    if (h->nlmsg_type != NLMSG_ERROR) {
        return 0;
    }
    if (h->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
        return -EPROTO;
    }
    const struct nlmsgerr *e = (const struct nlmsgerr *)NLMSG_DATA(h);
    if (e->error == 0) {
        return allow_zero_ack ? 1 : -EPROTO;
    }
    return e->error;
}

static int nl_resolve_family(struct nl_query *q, unsigned char *buf, size_t cap)
{
    int rc = nl_send(q, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0,
                     CTRL_ATTR_FAMILY_NAME, "nl80211", 8, 0, NULL, 0, 0);
    if (rc != 0) {
        return rc;
    }
    int n = nl_recv(q, buf, cap);
    if (n < 0) {
        return n;
    }
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q->seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            return rc;
        }
        if (h->nlmsg_type != GENL_ID_CTRL || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && nla_payload_len(a) == 2) {
                q->family = (int)attr_u16(a);
            }
        }
    }
    return q->family ? 0 : -ENOENT;
}

int mt6639_nl_ensure_ap_iface(const struct mt6639_transport *tr,
                              const char *phy_ifname,
                              const char *ap_ifname,
                              uint32_t *ap_ifindex_out)
{
    if (!is_valid_ifname(phy_ifname) || !is_valid_ifname(ap_ifname)) {
        return -EINVAL;
    }
    if (strcmp(phy_ifname, ap_ifname) == 0) {
        return -EINVAL;
    }

    /* Fast idempotency check: if ap_ifname already exists in kernel, verify or accept it */
    uint32_t existing_idx = nl_resolve_ifindex(tr, ap_ifname);
    if (existing_idx != 0) {
        if (ap_ifindex_out) {
            *ap_ifindex_out = existing_idx;
        }
        return 0;
    }

    uint32_t phy_ifindex = nl_resolve_ifindex(tr, phy_ifname);
    if (!phy_ifindex) {
        return -ENODEV;
    }

    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 8192;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }

    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }

    /* Step 1: Query wiphy index of phy_ifname (e.g. wlan0) */
    rc = nl_send(&q, q.family, NL80211_CMD_GET_INTERFACE, 0,
                 NL80211_ATTR_IFINDEX, &phy_ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    uint32_t wiphy = 0;
    int got_wiphy = 0;
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            goto out;
        }
        if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_WIPHY && nla_payload_len(a) == 4) {
                wiphy = attr_u32(a);
                got_wiphy = 1;
            }
        }
    }
    if (!got_wiphy) {
        rc = -EPROTO;
        goto out;
    }

    /* Step 2: Create virtual AP interface (NL80211_IFTYPE_AP = 3) via NL80211_CMD_NEW_INTERFACE.
     * Requires CAP_NET_ADMIN (GENL_ADMIN_PERM); skip cleanly under restricted dijun_wlan_init. */
    if (!mt6639_best_effort_nl_regdom_allowed(tr)) {
        rc = -EPERM;
        goto out;
    }
    uint32_t iftype_ap = NL80211_IFTYPE_AP;
    unsigned ifname_sz = (unsigned)(strlen(ap_ifname) + 1U);
    rc = nl_send3(&q, q.family, NL80211_CMD_NEW_INTERFACE, NLM_F_ACK,
                  NL80211_ATTR_WIPHY, &wiphy, 4,
                  NL80211_ATTR_IFNAME, ap_ifname, ifname_sz,
                  NL80211_ATTR_IFTYPE, &iftype_ap, 4, 0);
    if (rc != 0) {
        goto out;
    }
    n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    rem = (unsigned int)n;
    uint32_t created_idx = 0;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1 || er == -EEXIST) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_IFINDEX && nla_payload_len(a) == 4) {
                    created_idx = attr_u32(a);
                }
            }
            rc = 0;
        }
    }
    if (rc == 0 && ap_ifindex_out) {
        if (!created_idx) {
            created_idx = nl_resolve_ifindex(tr, ap_ifname);
        }
        *ap_ifindex_out = created_idx;
    }

out:
    free(buf);
    nl_close(&q);
    return rc;
}

static void parse_band_freqs(const struct nlattr *freqs_attr, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(freqs_attr);
    NL_ATTRS(fe, nla_payload(freqs_attr), left) {
        int n = nla_payload_len(fe);
        uint32_t mhz = 0;
        int disabled = 0;
        NL_ATTRS(fa, nla_payload(fe), n) {
            int ftype = fa->nla_type & NLA_TYPE_MASK;
            if (ftype == NL80211_FREQUENCY_ATTR_FREQ && nla_payload_len(fa) == 4) {
                mhz = attr_u32(fa);
            } else if (ftype == NL80211_FREQUENCY_ATTR_DISABLED) {
                disabled = 1;
            }
        }
        if (!disabled && mhz > 0) {
            if (mhz >= 2412 && mhz <= 2484) {
                caps->ch_2g_enabled++;
            } else if (mhz >= 5170 && mhz <= 5895) {
                caps->ch_5g_enabled++;
            } else if (mhz >= 5925 && mhz <= 7125) {
                caps->ch_6g_enabled++;
            }
        }
    }
}

static void parse_iftype_caps(const struct nlattr *entry, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(entry);
    int station = 0, he = 0, eht = 0, eht_320 = 0, mcs_zero = 0;
    NL_ATTRS(a, nla_payload(entry), left) {
        int type = a->nla_type & NLA_TYPE_MASK;
        if (type == NL80211_BAND_IFTYPE_ATTR_IFTYPES) {
            int n = nla_payload_len(a);
            NL_ATTRS(t, nla_payload(a), n) {
                if ((t->nla_type & NLA_TYPE_MASK) == NL80211_IFTYPE_STATION) {
                    station = 1;
                }
            }
        } else if (type == NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY && nla_payload_len(a) >= 11) {
            he = 1;
        } else if (type == NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY &&
                   (nla_payload_len(a) == 8 || nla_payload_len(a) == 9)) {
            const uint8_t *phy = (const uint8_t *)nla_payload(a);
            eht = 1;
            if ((phy[0] & 0x02U) != 0) {
                eht_320 = 1;
            }
        } else if (type == NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET && nla_payload_len(a) > 0) {
            const uint8_t *mcs = (const uint8_t *)nla_payload(a);
            int len = nla_payload_len(a);
            int any_nz = 0;
            for (int i = 0; i < len; ++i) {
                if (mcs[i] != 0) {
                    any_nz = 1;
                    break;
                }
            }
            if (!any_nz) {
                mcs_zero = 1;
            }
        }
    }
    if (station) {
        caps->records++;
        caps->he |= (uint32_t)he;
        caps->eht |= (uint32_t)eht;
        caps->static_eht_320mhz_6g |= (uint32_t)eht_320;
        if (eht && mcs_zero) {
            caps->mt6639_mcs_zero_quirk = 1;
        }
    }
}

static void parse_wiphy_bands(const struct nlattr *bands_attr, struct mt6639_nl_caps *caps)
{
    int left = nla_payload_len(bands_attr);
    NL_ATTRS(band, nla_payload(bands_attr), left) {
        int n = nla_payload_len(band);
        NL_ATTRS(field, nla_payload(band), n) {
            int ftype = field->nla_type & NLA_TYPE_MASK;
            if (ftype == NL80211_BAND_ATTR_IFTYPE_DATA) {
                int m = nla_payload_len(field);
                NL_ATTRS(entry, nla_payload(field), m) {
                    parse_iftype_caps(entry, caps);
                }
            } else if (ftype == NL80211_BAND_ATTR_FREQS) {
                parse_band_freqs(field, caps);
            }
        }
    }
}

int mt6639_nl_read_caps(const struct mt6639_transport *tr,
                        const char *ifname,
                        struct mt6639_nl_caps *caps_out)
{
    if (!is_valid_ifname(ifname) || !caps_out) {
        return -EINVAL;
    }
    memset(caps_out, 0, sizeof(*caps_out));
    caps_out->ifindex = nl_resolve_ifindex(tr, ifname);
    if (!caps_out->ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 65536;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }

    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }

    rc = nl_send(&q, q.family, NL80211_CMD_GET_INTERFACE, 0,
                 NL80211_ATTR_IFINDEX, &caps_out->ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, cap);
    if (n < 0) {
        rc = n;
        goto out;
    }
    int got_phy = 0, got_if = 0;
    unsigned int rem = (unsigned int)n;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        rc = nl_error(h, 0);
        if (rc != 0) {
            goto out;
        }
        if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
            continue;
        }
        int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
        NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
            int type = a->nla_type & NLA_TYPE_MASK;
            if (nla_payload_len(a) == 4) {
                if (type == NL80211_ATTR_WIPHY) {
                    caps_out->wiphy = attr_u32(a);
                    got_phy = 1;
                } else if (type == NL80211_ATTR_IFINDEX && attr_u32(a) == caps_out->ifindex) {
                    got_if = 1;
                } else if (type == NL80211_ATTR_WIPHY_FREQ) {
                    caps_out->iface_freq_mhz = attr_u32(a);
                } else if (type == NL80211_ATTR_CHANNEL_WIDTH) {
                    caps_out->iface_chan_width = attr_u32(a);
                } else if (type == NL80211_ATTR_CENTER_FREQ1) {
                    caps_out->iface_center_freq1 = attr_u32(a);
                }
            }
        }
    }
    if (!got_phy || !got_if) {
        rc = -EPROTO;
        goto out;
    }

    rc = nl_send(&q, q.family, NL80211_CMD_GET_WIPHY, NLM_F_DUMP,
                 NL80211_ATTR_WIPHY, &caps_out->wiphy, 4, 0, NULL, 0, 1);
    if (rc != 0) {
        goto out;
    }

    int done = 0;
    while (!done) {
        n = nl_recv(&q, buf, cap);
        if (n < 0) {
            rc = n;
            goto out;
        }
        rem = (unsigned int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != q.seq) {
                continue;
            }
            rc = nl_error(h, 0);
            if (rc != 0) {
                goto out;
            }
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) {
                rc = -EINTR;
                goto out;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
                continue;
            }
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            int match = 0;
            const struct nlattr *bands = NULL;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                int type = a->nla_type & NLA_TYPE_MASK;
                if (type == NL80211_ATTR_WIPHY && nla_payload_len(a) == 4 &&
                    attr_u32(a) == caps_out->wiphy) {
                    match = 1;
                } else if (type == NL80211_ATTR_WIPHY_BANDS) {
                    bands = a;
                }
            }
            if (match && bands) {
                parse_wiphy_bands(bands, caps_out);
            }
        }
    }
    rc = 0;

out:
    free(buf);
    nl_close(&q);
    return rc;
}

static uint32_t parse_rate_info_100kbps(const struct nlattr *rate_attr)
{
    uint32_t bitrate32 = 0;
    uint16_t bitrate16 = 0;
    int left = nla_payload_len(rate_attr);
    NL_ATTRS(r, nla_payload(rate_attr), left) {
        int type = r->nla_type & NLA_TYPE_MASK;
        if (type == NL80211_RATE_INFO_BITRATE32 && nla_payload_len(r) == 4) {
            bitrate32 = attr_u32(r);
        } else if (type == NL80211_RATE_INFO_BITRATE && nla_payload_len(r) == 2) {
            bitrate16 = attr_u16(r);
        }
    }
    return bitrate32 ? bitrate32 : (uint32_t)bitrate16;
}

int mt6639_nl_get_station(const struct mt6639_transport *tr,
                          const char *ifname,
                          struct mt6639_nl_station *sta_out)
{
    if (!is_valid_ifname(ifname) || !sta_out) {
        return -EINVAL;
    }
    memset(sta_out, 0, sizeof(*sta_out));
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    const size_t cap = 16384;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, cap);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_STATION, NLM_F_DUMP,
                 NL80211_ATTR_IFINDEX, &ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }

    int done = 0;
    while (!done) {
        int n = nl_recv(&q, buf, cap);
        if (n < 0) {
            rc = n;
            goto out;
        }
        unsigned int rem = (unsigned int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != q.seq) {
                continue;
            }
            rc = nl_error(h, 0);
            if (rc != 0) {
                goto out;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (h->nlmsg_type != q.family || h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
                continue;
            }
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) != NL80211_ATTR_STA_INFO) {
                    continue;
                }
                sta_out->connected = 1;
                int sleft = nla_payload_len(a);
                NL_ATTRS(s, nla_payload(a), sleft) {
                    int st = s->nla_type & NLA_TYPE_MASK;
                    int sl = nla_payload_len(s);
                    if (st == NL80211_STA_INFO_SIGNAL && sl == 1) {
                        sta_out->signal_dbm = (int32_t)(*(const int8_t *)nla_payload(s));
                    } else if (st == NL80211_STA_INFO_TX_BITRATE) {
                        sta_out->tx_bitrate_100kbps = parse_rate_info_100kbps(s);
                    } else if (st == NL80211_STA_INFO_RX_BITRATE) {
                        sta_out->rx_bitrate_100kbps = parse_rate_info_100kbps(s);
                    } else if (st == NL80211_STA_INFO_TX_PACKETS && sl == 4) {
                        sta_out->tx_packets = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_PACKETS && sl == 4) {
                        sta_out->rx_packets = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_TX_RETRIES && sl == 4) {
                        sta_out->tx_retries = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_TX_FAILED && sl == 4) {
                        sta_out->tx_failed = attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_DROP_MISC && sl == 8) {
                        sta_out->rx_drop_misc = (uint32_t)attr_u64(s);
                    } else if (st == NL80211_STA_INFO_TX_BYTES64 && sl == 8) {
                        sta_out->tx_bytes = attr_u64(s);
                    } else if (st == NL80211_STA_INFO_RX_BYTES64 && sl == 8) {
                        sta_out->rx_bytes = attr_u64(s);
                    } else if (st == NL80211_STA_INFO_TX_BYTES && sl == 4 && sta_out->tx_bytes == 0) {
                        sta_out->tx_bytes = (uint64_t)attr_u32(s);
                    } else if (st == NL80211_STA_INFO_RX_BYTES && sl == 4 && sta_out->rx_bytes == 0) {
                        sta_out->rx_bytes = (uint64_t)attr_u32(s);
                    }
                }
            }
        }
    }
    rc = 0;

out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_set_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int enable_ps)
{
    if (!is_valid_ifname(ifname)) {
        return -EINVAL;
    }
    if (!mt6639_best_effort_nl_regdom_allowed(tr)) {
        return -EPERM;
    }
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    uint32_t ps_state = enable_ps ? NL80211_PS_ENABLED : NL80211_PS_DISABLED;
    rc = nl_send(&q, q.family, NL80211_CMD_SET_POWER_SAVE, NLM_F_ACK,
                 NL80211_ATTR_IFINDEX, &ifindex, 4,
                 NL80211_ATTR_PS_STATE, &ps_state, 4, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_get_power_save(const struct mt6639_transport *tr,
                             const char *ifname,
                             int *ps_enabled_out)
{
    if (!is_valid_ifname(ifname) || !ps_enabled_out) {
        return -EINVAL;
    }
    uint32_t ifindex = nl_resolve_ifindex(tr, ifname);
    if (!ifindex) {
        return -ENODEV;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_POWER_SAVE, 0,
                 NL80211_ATTR_IFINDEX, &ifindex, 4, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 0);
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_PS_STATE &&
                    nla_payload_len(a) == 4) {
                    *ps_enabled_out = (attr_u32(a) == NL80211_PS_ENABLED) ? 1 : 0;
                    rc = 0;
                }
            }
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_set_regdom(const struct mt6639_transport *tr, const char *alpha2)
{
    if (!alpha2 || !isupper((unsigned char)alpha2[0]) ||
        !isupper((unsigned char)alpha2[1]) || alpha2[2] != '\0') {
        return -EINVAL;
    }
    if (!tr && !mt6639_can_nl_set_regdom(NULL, NULL)) {
        return -EPERM;
    }
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    char cc[3] = { alpha2[0], alpha2[1], '\0' };
    rc = nl_send(&q, q.family, NL80211_CMD_REQ_SET_REG, NLM_F_ACK,
                 NL80211_ATTR_REG_ALPHA2, cc, 3, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -EPROTO;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 1);
        if (er == 1) {
            rc = 0;
            break;
        }
        if (er < 0) {
            rc = er;
            break;
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

int mt6639_nl_get_regdom(const struct mt6639_transport *tr, char alpha2_out[3])
{
    if (!alpha2_out) {
        return -EINVAL;
    }
    alpha2_out[0] = '\0';
    struct nl_query q;
    int rc = nl_open(&q, tr);
    if (rc != 0) {
        return rc;
    }
    unsigned char *buf = (unsigned char *)malloc(8192);
    if (!buf) {
        nl_close(&q);
        return -ENOMEM;
    }
    rc = nl_resolve_family(&q, buf, 8192);
    if (rc != 0) {
        goto out;
    }
    rc = nl_send(&q, q.family, NL80211_CMD_GET_REG, 0, 0, NULL, 0, 0, NULL, 0, 0);
    if (rc != 0) {
        goto out;
    }
    int n = nl_recv(&q, buf, 8192);
    if (n < 0) {
        rc = n;
        goto out;
    }
    unsigned int rem = (unsigned int)n;
    rc = -ENOENT;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
        if (h->nlmsg_seq != q.seq) {
            continue;
        }
        int er = nl_error(h, 0);
        if (er < 0) {
            rc = er;
            break;
        }
        if (h->nlmsg_type == q.family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
            int left = (int)h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
            NL_ATTRS(a, (const char *)NLMSG_DATA(h) + GENL_HDRLEN, left) {
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_REG_ALPHA2 &&
                    nla_payload_len(a) >= 2) {
                    const char *cc = (const char *)nla_payload(a);
                    alpha2_out[0] = cc[0];
                    alpha2_out[1] = cc[1];
                    alpha2_out[2] = '\0';
                    rc = 0;
                }
            }
        }
    }
out:
    free(buf);
    nl_close(&q);
    return rc;
}

static void trim_span(const char *s, size_t len, const char **out_p, size_t *out_n)
{
    size_t b = 0;
    while (b < len && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) {
        ++b;
    }
    size_t e = len;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) {
        --e;
    }
    *out_p = s + b;
    *out_n = e - b;
}

static int inspect_existing_hotspot_conf(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';

    int has_header = 0;
    int has_xml_open = 0;
    int has_xml_close = 0;
    int has_enc = 0;
    int has_iv = 0;
    int has_psk = 0;
    int has_nonempty_psk = 0;
    int bad_channel = 0;
    int bad_sec = 0;
    int sec_type = -1;

    const char *cur = buf;
    while (*cur) {
        const char *nl = strchr(cur, '\n');
        size_t lsz = nl ? (size_t)(nl - cur) : strlen(cur);
        const char *tp = NULL;
        size_t tn = 0;
        trim_span(cur, lsz, &tp, &tn);
        if (tn >= 2U && tp[0] == '[' && tp[tn - 1] == '{') {
            has_header = 1;
        } else if (tn == 15U && memcmp(tp, "<HotspotConfig>", 15U) == 0) {
            has_xml_open = 1;
        } else if (tn == 16U && memcmp(tp, "</HotspotConfig>", 16U) == 0) {
            has_xml_close = 1;
        } else if (tn > 0U && tp[0] != '#') {
            const char *eq = (const char *)memchr(tp, '=', tn);
            if (eq) {
                const char *kp = NULL, *vp = NULL;
                size_t kn = 0, vn = 0;
                trim_span(tp, (size_t)(eq - tp), &kp, &kn);
                trim_span(eq + 1, tn - (size_t)(eq - tp) - 1U, &vp, &vn);
                if (kn == 13U && memcmp(kp, "encryptedData", 13U) == 0 && vn > 0U) {
                    has_enc = 1;
                } else if (kn == 2U && memcmp(kp, "IV", 2U) == 0 && vn > 0U) {
                    has_iv = 1;
                } else if (kn == 12U && memcmp(kp, "preSharedKey", 12U) == 0) {
                    if (vn > 0U) {
                        has_nonempty_psk = 1;
                    }
                    if (vn >= 8U && vn <= 63U) {
                        has_psk = 1;
                    }
                } else if (kn == 7U && memcmp(kp, "channel", 7U) == 0 &&
                           vn == 2U && memcmp(vp, "36", 2U) == 0) {
                    bad_channel = 1;
                } else if (kn == 12U && memcmp(kp, "securityType", 12U) == 0) {
                    /* OpenHarmony 7.0 KeyMgmt (libwifi_hotspot_ability.z.so VerifyConfigValidity):
                     * 0 = NONE (empty PSK), 1 = WPA_PSK (8..63B), 4 = WPA2_PSK (8..63B); legacy 3 rejected. */
                    if (vn == 1U && (vp[0] == '0' || vp[0] == '1' || vp[0] == '4')) {
                        sec_type = (int)(vp[0] - '0');
                    } else {
                        bad_sec = 1;
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        cur = nl + 1;
    }

    if (bad_sec) {
        return 0;
    }
    /* Preserve user HUKS-encrypted configs (including 5GHz channel=36) unconditionally. */
    if (has_header && has_enc && has_iv && sec_type != 0) {
        return 1;
    }
    if (bad_channel || !has_header || !has_xml_open || !has_xml_close) {
        return 0;
    }
    if (sec_type == 0) {
        return has_nonempty_psk ? 0 : 1;
    }
    if (sec_type == 1 || sec_type == 4) {
        return has_psk ? 1 : 0;
    }
    return 0;
}

#ifdef DIJUN_HOST_TEST
typedef int (*mt6639_chown_hook_fn)(const char *path, uid_t uid, gid_t gid);
typedef uid_t (*mt6639_geteuid_hook_fn)(void);
static mt6639_chown_hook_fn g_hotspot_chown_hook = NULL;
static mt6639_geteuid_hook_fn g_hotspot_geteuid_hook = NULL;

void mt6639_set_hotspot_perm_hooks(mt6639_chown_hook_fn chown_cb, mt6639_geteuid_hook_fn euid_cb)
{
    g_hotspot_chown_hook = chown_cb;
    g_hotspot_geteuid_hook = euid_cb;
}
#endif

static void ensure_hotspot_wifi_owner(const char *path)
{
    uid_t eff_uid =
#ifdef DIJUN_HOST_TEST
        g_hotspot_geteuid_hook ? g_hotspot_geteuid_hook() : geteuid();
#else
        geteuid();
#endif
    if (eff_uid != 0U) {
        return;
    }
    struct stat st;
    if (stat(path, &st) == 0 && st.st_uid == (uid_t)1010U && st.st_gid == (gid_t)1010U) {
        return;
    }
#ifdef DIJUN_HOST_TEST
    if (g_hotspot_chown_hook) {
        (void)g_hotspot_chown_hook(path, (uid_t)1010U, (gid_t)1010U);
        return;
    }
#endif
    if (!mt6639_can_use_wlan_cap(NULL, NULL, 0U /* CAP_CHOWN */)) {
        return;
    }
    if (chown(path, (uid_t)1010U, (gid_t)1010U) != 0) {
        /* Best effort when non-root / non-CAP_CHOWN domain runs heal */
    }
}

int mt6639_heal_hotspot_config(const char *conf_path,
                               const char *default_ssid,
                               const char *default_psk,
                               int *healed_out)
{
    if (healed_out) {
        *healed_out = 0;
    }
    const char *path = (conf_path && *conf_path) ? conf_path : DIJUN_MT6639_HOTSPOT_CONF_PATH;
    const char *ssid = (default_ssid && *default_ssid) ? default_ssid : "HotspotAP";
    const char *psk  = (default_psk && *default_psk) ? default_psk : "12345678";

    size_t ssid_len = strlen(ssid);
    size_t psk_len  = strlen(psk);
    if (ssid_len == 0U || ssid_len > 32U || psk_len < 8U || psk_len > 63U) {
        return -EINVAL;
    }
    for (size_t i = 0; i < ssid_len; ++i) {
        if ((unsigned char)ssid[i] < 0x20U || ssid[i] == '\n' || ssid[i] == '\r') {
            return -EINVAL;
        }
    }
    for (size_t i = 0; i < psk_len; ++i) {
        if ((unsigned char)psk[i] < 0x20U || (unsigned char)psk[i] > 0x7EU) {
            return -EINVAL;
        }
    }

    if (inspect_existing_hotspot_conf(path) == 1) {
        /* Repair root:root ownership on already-valid configs so wifi_manager_service (uid 1010) never hits EACCES */
        ensure_hotspot_wifi_owner(path);
        return 0;
    }

    char tmp_path[512];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.w49g.tmp", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }

    char content[1024];
    int cn = snprintf(content, sizeof(content),
                      "[HotspotConfig_0] {\n"
                      "    <HotspotConfig>\n"
                      "    ssid=%s\n"
                      "    preSharedKey=%s\n"
                      "    securityType=4\n"
                      "    band=1\n"
                      "    channel=6\n"
                      "    maxConn=8\n"
                      "    ipAddress=192.168.43.1\n"
                      "    leaseTime=21600\n"
                      "    randomMac=\n"
                      "    passwdDefault=0\n"
                      "    </HotspotConfig>\n"
                      "}\n",
                      ssid, psk);
    if (cn <= 0 || (size_t)cn >= sizeof(content)) {
        return -E2BIG;
    }

    /* Enforce exact 0660 permissions at creation via umask(0007) + open (zero chmod/fchmod). */
    mode_t old_um = umask(0007);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0660);
    umask(old_um);
    if (fd < 0) {
        return -errno;
    }
    ssize_t wr = write(fd, content, (size_t)cn);
    if (wr != (ssize_t)cn) {
        int err = (wr < 0) ? -errno : -EIO;
        close(fd);
        (void)unlink(tmp_path);
        return err;
    }
    (void)fsync(fd);
    close(fd);
    /* Set wifi:wifi (1010:1010) BEFORE atomic rename to eliminate any root:root visibility window. */
    ensure_hotspot_wifi_owner(tmp_path);

    if (rename(tmp_path, path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        return err;
    }
    if (healed_out) {
        *healed_out = 1;
    }
    return 0;
}
