/* SPDX-License-Identifier: Apache-2.0
 * test_mod06_wifi_regdom_closure.c - Comprehensive 3-mode host unit test suite
 * (Normal / ASan+UBSan+LSan / TSan, fd_delta=0) for Mod06 Wi-Fi 7 hotspot closure:
 *   - Real kernel socketpair(AF_UNIX, SOCK_DGRAM) MSG_PEEK | MSG_TRUNC dynamic heap rx
 *     for 2740 / 4096 / 16384 / 32768 / 65536 B GETFAMILY + >65536 B (-EMSGSIZE + drain)
 *   - 2 preceding seq=99 out-of-order frames + 8-frame cap + single-frame multi-nlmsghdr
 *     seq mismatch (proves off += step before continue, zero infinite loop)
 *   - EINTR retry on sendto, MSG_PEEK|MSG_TRUNC, and recv
 *   - nl_discover_active_wlan independent seq + preferred_ifname prio=4
 *   - nl_query_reg_once >4096 B reply + self-managed fallback
 *   - NL80211_CMD_VENDOR exact wire format (OUI 0x001A11, subcmd 6, 0x80C5, nla_len=7 + pad)
 *   - Full state machine branches + HiLogPrint runtime capture + 100% {public} audit
 *   - dijun_wlan_ctl & default_check_node 150ms delayed PCIe EP binding under fake sysfs
 *   - 8-thread TSan concurrency stress + fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ---- Syscall wrapper seam (active ONLY inside this white-box host test) ---- */
static atomic_int g_intercept_netlink = 0;
static atomic_int g_inject_send_eintr = 0;
static atomic_int g_inject_peek_eintr = 0;
static atomic_int g_inject_recv_eintr = 0;
static atomic_int g_inject_recv_oversize = 0;

/* Optional end-to-end mock AF_NETLINK socket responder */
struct E2eNlMock {
    pthread_mutex_t mu;
    int enabled;
    int oversized_family;
    size_t family_size;
    int family_prepend_ooo;
    uint16_t family_id;
    char wiphy_cc[3];
    char global_cc[3];
    int vendor_ack;
    int req_set_ack;
    uint32_t wiphy_ch5;
    uint32_t wiphy_ch6;
    int wiphy_corrupt_mode; /* 0=normal, 1=7xOOO+corrupt8th, 2=DONE(-ENOMEM), 3=trunc NLMSG_ERROR */
    int peer_fd_map[1024];
    int last_vendor_seen;
    uint32_t last_vendor_ifindex;
    uint32_t last_vendor_oui;
    uint32_t last_vendor_subcmd;
    uint16_t last_vendor_outer_type;
    uint8_t last_vendor_data[8];
    uint16_t last_vendor_data_len;
    int last_req_set_seen;
    char last_req_set_cc[3];
    uint32_t seen_seqs[32];
    size_t seen_seq_cnt;
};

static struct E2eNlMock g_e2e;

static int test_socket_wrap(int domain, int type, int protocol);
static int test_bind_wrap(int fd, const struct sockaddr *addr, socklen_t addrlen);
static ssize_t test_sendto_wrap(int fd, const void *buf, size_t len, int flags,
                                const struct sockaddr *dest_addr, socklen_t addrlen);
static ssize_t test_recv_wrap(int fd, void *buf, size_t len, int flags);
static int test_close_wrap(int fd);

#define socket test_socket_wrap
#define bind   test_bind_wrap
#define sendto test_sendto_wrap
#define recv   test_recv_wrap
#define close  test_close_wrap
#include "../src/dijun_wifi_regdom.c"
#undef socket
#undef bind
#undef sendto
#undef recv
#undef close

/* ---- Test assertions ---- */
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            ++g_fail;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            ++n;
        }
    }
    closedir(d);
    return n;
}

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void rm_tree_safe(const char *path) {
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[1024];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(c, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(c);
            (void)rmdir(c);
        } else {
            (void)unlink(c);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

/* ---- HiLog capture hook (also loadable via mock libhilog.so) ---- */
struct LogRec {
    int type;
    int level;
    unsigned int domain;
    char tag[32];
    char fmt[512];
    char rendered[512];
};

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static struct LogRec g_logs[128];
static size_t g_log_cnt = 0U;

static void reset_logs(void) {
    pthread_mutex_lock(&g_log_mu);
    g_log_cnt = 0U;
    memset(g_logs, 0, sizeof(g_logs));
    pthread_mutex_unlock(&g_log_mu);
}

static void strip_public_specifiers(const char *fmt, char *out, size_t cap) {
    size_t oi = 0U;
    for (size_t i = 0U; fmt[i] != '\0' && oi + 1U < cap; ) {
        if (fmt[i] == '%' && strncmp(fmt + i, "%{public}", 9U) == 0) {
            out[oi++] = '%';
            i += 9U;
        } else {
            out[oi++] = fmt[i++];
        }
    }
    out[oi] = '\0';
}

static bool fmt_all_placeholders_public(const char *fmt) {
    for (size_t i = 0U; fmt[i] != '\0'; ++i) {
        if (fmt[i] != '%') continue;
        if (fmt[i + 1U] == '%') {
            i++;
            continue;
        }
        if (strncmp(fmt + i, "%{public}", 9U) != 0) {
            return false;
        }
        i += 8U;
    }
    return true;
}

__attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...) {
    char std_fmt[512];
    strip_public_specifiers(fmt ? fmt : "", std_fmt, sizeof(std_fmt));

    char rendered[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(rendered, sizeof(rendered), std_fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_log_mu);
    if (g_log_cnt < (sizeof(g_logs) / sizeof(g_logs[0]))) {
        struct LogRec *r = &g_logs[g_log_cnt++];
        r->type = type;
        r->level = level;
        r->domain = domain;
        snprintf(r->tag, sizeof(r->tag), "%s", tag ? tag : "");
        snprintf(r->fmt, sizeof(r->fmt), "%s", fmt ? fmt : "");
        snprintf(r->rendered, sizeof(r->rendered), "%s", rendered);
    }
    pthread_mutex_unlock(&g_log_mu);
    return 0;
}

/* ---- Netlink wire builders ---- */
static size_t build_nlattr(uint8_t *dst, uint16_t type, const void *val, uint16_t vlen) {
    uint16_t raw = (uint16_t)(sizeof(struct dijun_nlattr) + vlen);
    size_t aligned = (size_t)nl_align4(raw);
    memset(dst, 0, aligned);
    struct dijun_nlattr a = { .nla_len = raw, .nla_type = type };
    memcpy(dst, &a, sizeof(a));
    if (vlen > 0U && val != NULL) {
        memcpy(dst + sizeof(a), val, vlen);
    }
    return aligned;
}

/* Build a CTRL_CMD_NEWFAMILY reply of exact total_len (multiple of 4, >= 36), placing
 * CTRL_ATTR_FAMILY_ID at the VERY END after realistic CTRL_ATTR_OPS dummy padding so
 * any truncation before total_len loses the family ID! */
static uint8_t *build_getfamily_reply(uint32_t seq, uint16_t fid, size_t total_len) {
    uint8_t *buf = (uint8_t *)calloc(1U, total_len);
    if (!buf) return NULL;
    struct dijun_nlmsghdr h;
    memset(&h, 0, sizeof(h));
    h.nlmsg_len = (uint32_t)total_len;
    h.nlmsg_type = DIJUN_GENL_ID_CTRL;
    h.nlmsg_flags = 0U;
    h.nlmsg_seq = seq;
    struct dijun_genlmsghdr g = { .cmd = 1U, .version = 2U, .reserved = 0U };
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), &g, sizeof(g));

    size_t pos = sizeof(h) + sizeof(g);
    size_t fid_attr_sz = 8U; /* 4B hdr + 2B u16 + 2B pad */
    size_t pad_budget = total_len - pos - fid_attr_sz;
    while (pad_budget >= 4U) {
        size_t chunk = (pad_budget > 1024U) ? 1024U : pad_budget;
        uint16_t plen = (uint16_t)(chunk - sizeof(struct dijun_nlattr));
        struct dijun_nlattr pad_a = { .nla_len = (uint16_t)chunk, .nla_type = 6U /* CTRL_ATTR_OPS */ };
        memcpy(buf + pos, &pad_a, sizeof(pad_a));
        if (plen > 0U) {
            memset(buf + pos + sizeof(pad_a), 0xA5, plen);
        }
        pos += chunk;
        pad_budget -= chunk;
    }
    pos += build_nlattr(buf + pos, DIJUN_CTRL_ATTR_FAMILY_ID, &fid, sizeof(fid));
    (void)pos;
    return buf;
}

static size_t build_iface_msg(uint8_t *buf, uint16_t fid, uint32_t seq, uint16_t flags,
                              uint32_t wiphy, uint32_t ifindex, const char *ifname) {
    size_t pos = sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
    pos += build_nlattr(buf + pos, DIJUN_NL80211_ATTR_WIPHY, &wiphy, sizeof(wiphy));
    pos += build_nlattr(buf + pos, DIJUN_NL80211_ATTR_IFINDEX, &ifindex, sizeof(ifindex));
    if (ifname) {
        pos += build_nlattr(buf + pos, DIJUN_NL80211_ATTR_IFNAME, ifname,
                            (uint16_t)(strlen(ifname) + 1U));
    }
    struct dijun_nlmsghdr h = {
        .nlmsg_len = (uint32_t)pos,
        .nlmsg_type = fid,
        .nlmsg_flags = flags,
        .nlmsg_seq = seq,
        .nlmsg_pid = 0U,
    };
    struct dijun_genlmsghdr g = { .cmd = 7U, .version = 1U, .reserved = 0U };
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), &g, sizeof(g));
    return pos;
}

static size_t build_done_msg(uint8_t *buf, uint32_t seq) {
    struct dijun_nlmsghdr h = {
        .nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + 4U),
        .nlmsg_type = DIJUN_NLMSG_DONE,
        .nlmsg_flags = DIJUN_NLM_F_MULTI,
        .nlmsg_seq = seq,
        .nlmsg_pid = 0U,
    };
    memset(buf, 0, h.nlmsg_len);
    memcpy(buf, &h, sizeof(h));
    return h.nlmsg_len;
}

static size_t build_err_msg(uint8_t *buf, uint32_t seq, int32_t err) {
    struct dijun_nlmsghdr h = {
        .nlmsg_len = (uint32_t)(sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_nlmsgerr)),
        .nlmsg_type = DIJUN_NLMSG_ERROR,
        .nlmsg_flags = 0U,
        .nlmsg_seq = seq,
        .nlmsg_pid = 0U,
    };
    struct dijun_nlmsgerr ne;
    memset(&ne, 0, sizeof(ne));
    ne.error = err;
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), &ne, sizeof(ne));
    return h.nlmsg_len;
}

static uint8_t *build_reg_reply(uint16_t fid, uint32_t seq, const char cc[2], size_t total_len) {
    uint8_t *buf = (uint8_t *)calloc(1U, total_len);
    if (!buf) return NULL;
    struct dijun_nlmsghdr h = {
        .nlmsg_len = (uint32_t)total_len,
        .nlmsg_type = fid,
        .nlmsg_flags = 0U,
        .nlmsg_seq = seq,
        .nlmsg_pid = 0U,
    };
    struct dijun_genlmsghdr g = { .cmd = DIJUN_NL80211_CMD_GET_REG, .version = 1U, .reserved = 0U };
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), &g, sizeof(g));
    size_t pos = sizeof(h) + sizeof(g);
    size_t cc_sz = 8U; /* 4B hdr + "CC\0"(3) + 1B pad */
    size_t pad_budget = total_len - pos - cc_sz;
    while (pad_budget >= 4U) {
        size_t chunk = (pad_budget > 1024U) ? 1024U : pad_budget;
        struct dijun_nlattr pa = { .nla_len = (uint16_t)chunk, .nla_type = 34U /* REG_RULES */ };
        memcpy(buf + pos, &pa, sizeof(pa));
        pos += chunk;
        pad_budget -= chunk;
    }
    char cbuf[3] = { cc[0], cc[1], '\0' };
    (void)build_nlattr(buf + pos, DIJUN_NL80211_ATTR_REG_ALPHA2, cbuf, 3U);
    return buf;
}

static size_t build_wiphy_bands_msg(uint8_t *buf, uint16_t fid, uint32_t seq,
                                    uint32_t ch5_en, uint32_t ch5_dis,
                                    uint32_t ch6_en, uint32_t ch6_dis) {
    size_t pos = sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr);
    size_t bands_off = pos;
    pos += sizeof(struct dijun_nlattr);

    /* Band 5G */
    size_t b5_off = pos;
    pos += sizeof(struct dijun_nlattr);
    size_t f5_off = pos;
    pos += sizeof(struct dijun_nlattr);
    for (uint32_t i = 0U; i < ch5_en + ch5_dis; ++i) {
        size_t fe_off = pos;
        pos += sizeof(struct dijun_nlattr);
        uint32_t mhz = (i == ch5_en - 1U && ch5_en > 0U) ? 5885U : (5180U + i * 20U);
        pos += build_nlattr(buf + pos, DIJUN_NL80211_FREQ_ATTR_FREQ, &mhz, sizeof(mhz));
        if (i >= ch5_en) {
            pos += build_nlattr(buf + pos, DIJUN_NL80211_FREQ_ATTR_DISABLED, NULL, 0U);
        }
        struct dijun_nlattr fe = { .nla_len = (uint16_t)(pos - fe_off), .nla_type = (uint16_t)(i + 1U) };
        memcpy(buf + fe_off, &fe, sizeof(fe));
    }
    struct dijun_nlattr f5 = { .nla_len = (uint16_t)(pos - f5_off), .nla_type = DIJUN_NL80211_BAND_ATTR_FREQS };
    memcpy(buf + f5_off, &f5, sizeof(f5));
    struct dijun_nlattr b5 = { .nla_len = (uint16_t)(pos - b5_off), .nla_type = 1U };
    memcpy(buf + b5_off, &b5, sizeof(b5));

    /* Band 6G */
    size_t b6_off = pos;
    pos += sizeof(struct dijun_nlattr);
    size_t f6_off = pos;
    pos += sizeof(struct dijun_nlattr);
    for (uint32_t i = 0U; i < ch6_en + ch6_dis; ++i) {
        size_t fe_off = pos;
        pos += sizeof(struct dijun_nlattr);
        uint32_t mhz = 5935U + i * 20U;
        pos += build_nlattr(buf + pos, DIJUN_NL80211_FREQ_ATTR_FREQ, &mhz, sizeof(mhz));
        if (i >= ch6_en) {
            pos += build_nlattr(buf + pos, DIJUN_NL80211_FREQ_ATTR_DISABLED, NULL, 0U);
        }
        struct dijun_nlattr fe = { .nla_len = (uint16_t)(pos - fe_off), .nla_type = (uint16_t)(i + 1U) };
        memcpy(buf + fe_off, &fe, sizeof(fe));
    }
    struct dijun_nlattr f6 = { .nla_len = (uint16_t)(pos - f6_off), .nla_type = DIJUN_NL80211_BAND_ATTR_FREQS };
    memcpy(buf + f6_off, &f6, sizeof(f6));
    struct dijun_nlattr b6 = { .nla_len = (uint16_t)(pos - b6_off), .nla_type = 3U };
    memcpy(buf + b6_off, &b6, sizeof(b6));

    struct dijun_nlattr bands = { .nla_len = (uint16_t)(pos - bands_off), .nla_type = DIJUN_NL80211_ATTR_WIPHY_BANDS };
    memcpy(buf + bands_off, &bands, sizeof(bands));

    struct dijun_nlmsghdr h = {
        .nlmsg_len = (uint32_t)pos,
        .nlmsg_type = fid,
        .nlmsg_flags = DIJUN_NLM_F_MULTI,
        .nlmsg_seq = seq,
        .nlmsg_pid = 0U,
    };
    struct dijun_genlmsghdr g = { .cmd = 3U, .version = 1U, .reserved = 0U };
    memcpy(buf, &h, sizeof(h));
    memcpy(buf + sizeof(h), &g, sizeof(g));
    return pos;
}

static int make_dgram_pair(int sv[2]) {
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) != 0) return -1;
    int bsz = 262144;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return 0;
}

static void e2e_respond(int peer_fd, const uint8_t *req, size_t len) {
    if (len < sizeof(struct dijun_nlmsghdr) + sizeof(struct dijun_genlmsghdr)) return;
    struct dijun_nlmsghdr nlh;
    struct dijun_genlmsghdr genl;
    memcpy(&nlh, req, sizeof(nlh));
    memcpy(&genl, req + sizeof(nlh), sizeof(genl));

    pthread_mutex_lock(&g_e2e.mu);
    if (g_e2e.seen_seq_cnt < 32U) {
        g_e2e.seen_seqs[g_e2e.seen_seq_cnt++] = nlh.nlmsg_seq;
    }
    if (nlh.nlmsg_type == DIJUN_GENL_ID_CTRL && genl.cmd == DIJUN_CTRL_CMD_GETFAMILY) {
        if (g_e2e.family_prepend_ooo > 0) {
            for (int i = 0; i < g_e2e.family_prepend_ooo; ++i) {
                uint8_t *ooo = build_getfamily_reply(99U, 77U, 64U);
                if (ooo) {
                    (void)send(peer_fd, ooo, 64U, 0);
                    free(ooo);
                }
            }
        }
        size_t sz = g_e2e.oversized_family ? 70000U : (g_e2e.family_size ? g_e2e.family_size : 2740U);
        uint8_t *rep = build_getfamily_reply(nlh.nlmsg_seq, g_e2e.family_id, sz);
        if (rep) {
            (void)send(peer_fd, rep, sz, 0);
            free(rep);
        }
    } else if (nlh.nlmsg_type == g_e2e.family_id && genl.cmd == DIJUN_NL80211_CMD_GET_INTERFACE) {
        uint8_t frame[1024];
        size_t pos = 0U;
        pos += build_iface_msg(frame + pos, g_e2e.family_id, 99U, DIJUN_NLM_F_MULTI, 9U, 99U, "bogus0");
        pos += build_iface_msg(frame + pos, g_e2e.family_id, nlh.nlmsg_seq, DIJUN_NLM_F_MULTI, 2U, 14U, "wlan0");
        pos += build_iface_msg(frame + pos, g_e2e.family_id, nlh.nlmsg_seq, DIJUN_NLM_F_MULTI, 2U, 27U, "wlan1");
        pos += build_done_msg(frame + pos, nlh.nlmsg_seq);
        (void)send(peer_fd, frame, pos, 0);
    } else if (nlh.nlmsg_type == g_e2e.family_id && genl.cmd == DIJUN_NL80211_CMD_GET_REG) {
        bool has_wiphy = (nlh.nlmsg_len > sizeof(nlh) + sizeof(genl));
        const char *cc = has_wiphy ? g_e2e.wiphy_cc : g_e2e.global_cc;
        if (cc[0] != '\0') {
            uint8_t *rep = build_reg_reply(g_e2e.family_id, nlh.nlmsg_seq, cc, 4608U);
            if (rep) {
                (void)send(peer_fd, rep, 4608U, 0);
                free(rep);
            }
        } else {
            uint8_t errb[64];
            size_t el = build_err_msg(errb, nlh.nlmsg_seq, -ENOENT);
            (void)send(peer_fd, errb, el, 0);
        }
    } else if (nlh.nlmsg_type == g_e2e.family_id && genl.cmd == DIJUN_NL80211_CMD_VENDOR) {
        g_e2e.last_vendor_seen = 1;
        size_t aoff = sizeof(nlh) + sizeof(genl);
        while (aoff + sizeof(struct dijun_nlattr) <= nlh.nlmsg_len) {
            struct dijun_nlattr a;
            memcpy(&a, req + aoff, sizeof(a));
            if (a.nla_len < sizeof(a) || aoff + a.nla_len > nlh.nlmsg_len) break;
            uint16_t t = (uint16_t)(a.nla_type & DIJUN_NLA_TYPE_MASK);
            const uint8_t *v = req + aoff + sizeof(a);
            uint16_t vl = (uint16_t)(a.nla_len - sizeof(a));
            if (t == DIJUN_NL80211_ATTR_IFINDEX && vl == 4U) memcpy(&g_e2e.last_vendor_ifindex, v, 4U);
            else if (t == DIJUN_NL80211_ATTR_VENDOR_ID && vl == 4U) memcpy(&g_e2e.last_vendor_oui, v, 4U);
            else if (t == DIJUN_NL80211_ATTR_VENDOR_SUBCMD && vl == 4U) memcpy(&g_e2e.last_vendor_subcmd, v, 4U);
            else if (t == DIJUN_NL80211_ATTR_VENDOR_DATA && vl <= 8U) {
                g_e2e.last_vendor_outer_type = a.nla_type;
                g_e2e.last_vendor_data_len = vl;
                memcpy(g_e2e.last_vendor_data, v, vl);
            }
            aoff += nl_align4(a.nla_len);
        }
        /* Prepend a seq=99 noise message inside the same datagram before the matching ACK */
        uint8_t ackb[128];
        size_t pos = 0U;
        pos += build_err_msg(ackb + pos, 99U, -EIO);
        pos += build_err_msg(ackb + pos, nlh.nlmsg_seq, g_e2e.vendor_ack);
        (void)send(peer_fd, ackb, pos, 0);
    } else if (nlh.nlmsg_type == g_e2e.family_id && genl.cmd == DIJUN_NL80211_CMD_REQ_SET_REG) {
        g_e2e.last_req_set_seen = 1;
        size_t aoff = sizeof(nlh) + sizeof(genl);
        while (aoff + sizeof(struct dijun_nlattr) <= nlh.nlmsg_len) {
            struct dijun_nlattr a;
            memcpy(&a, req + aoff, sizeof(a));
            if (a.nla_len < sizeof(a) || aoff + a.nla_len > nlh.nlmsg_len) break;
            if ((a.nla_type & DIJUN_NLA_TYPE_MASK) == DIJUN_NL80211_ATTR_REG_ALPHA2 && a.nla_len >= 6U) {
                g_e2e.last_req_set_cc[0] = (char)req[aoff + 4U];
                g_e2e.last_req_set_cc[1] = (char)req[aoff + 5U];
                g_e2e.last_req_set_cc[2] = '\0';
            }
            aoff += nl_align4(a.nla_len);
        }
        uint8_t ackb[64];
        size_t pos = build_err_msg(ackb, nlh.nlmsg_seq, g_e2e.req_set_ack);
        (void)send(peer_fd, ackb, pos, 0);
    } else if (nlh.nlmsg_type == g_e2e.family_id && genl.cmd == DIJUN_NL80211_CMD_GET_WIPHY) {
        if (g_e2e.wiphy_corrupt_mode == 1) {
            uint8_t tmpb[32];
            memset(tmpb, 0, sizeof(tmpb));
            struct dijun_nlmsghdr o = { 20U, g_e2e.family_id, DIJUN_NLM_F_MULTI, 99U, 0U };
            memcpy(tmpb, &o, sizeof(o));
            for (int k = 0; k < 7; ++k) (void)send(peer_fd, tmpb, 20U, 0);
            struct dijun_nlmsghdr bad = { 8U, g_e2e.family_id, DIJUN_NLM_F_MULTI, nlh.nlmsg_seq, 0U };
            memcpy(tmpb, &bad, sizeof(bad));
            (void)send(peer_fd, tmpb, 16U, 0);
        } else if (g_e2e.wiphy_corrupt_mode == 2) {
            uint8_t db[32];
            size_t dl = build_done_msg(db, nlh.nlmsg_seq);
            int32_t derr = -ENOMEM;
            memcpy(db + sizeof(struct dijun_nlmsghdr), &derr, sizeof(derr));
            (void)send(peer_fd, db, dl, 0);
        } else if (g_e2e.wiphy_corrupt_mode == 3) {
            uint8_t te[20];
            memset(te, 0, sizeof(te));
            struct dijun_nlmsghdr eh = { 20U, DIJUN_NLMSG_ERROR, DIJUN_NLM_F_MULTI, nlh.nlmsg_seq, 0U };
            memcpy(te, &eh, sizeof(eh));
            (void)send(peer_fd, te, sizeof(te), 0);
        } else {
            uint8_t *wb = (uint8_t *)calloc(1U, 16384U);
            if (wb) {
                size_t pos = build_wiphy_bands_msg(wb, g_e2e.family_id, nlh.nlmsg_seq,
                                                   g_e2e.wiphy_ch5, 2U, g_e2e.wiphy_ch6, 3U);
                (void)send(peer_fd, wb, pos, 0);
                uint8_t db[32];
                size_t dl = build_done_msg(db, nlh.nlmsg_seq);
                (void)send(peer_fd, db, dl, 0);
                free(wb);
            }
        }
    }
    pthread_mutex_unlock(&g_e2e.mu);
}

static int test_socket_wrap(int domain, int type, int protocol) {
    if (atomic_load(&g_intercept_netlink) && domain == AF_NETLINK) {
        int sv[2];
        if (make_dgram_pair(sv) != 0) return -1;
        pthread_mutex_lock(&g_e2e.mu);
        if (sv[0] >= 0 && sv[0] < 1024) {
            g_e2e.peer_fd_map[sv[0]] = sv[1];
        } else {
            close(sv[0]);
            close(sv[1]);
            pthread_mutex_unlock(&g_e2e.mu);
            errno = EMFILE;
            return -1;
        }
        pthread_mutex_unlock(&g_e2e.mu);
        return sv[0];
    }
    return socket(domain, type, protocol);
}

static int test_bind_wrap(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (atomic_load(&g_intercept_netlink) && fd >= 0 && fd < 1024) {
        pthread_mutex_lock(&g_e2e.mu);
        int peer = g_e2e.peer_fd_map[fd];
        pthread_mutex_unlock(&g_e2e.mu);
        if (peer >= 0) return 0;
    }
    return bind(fd, addr, addrlen);
}

static ssize_t test_sendto_wrap(int fd, const void *buf, size_t len, int flags,
                                const struct sockaddr *dest_addr, socklen_t addrlen) {
    int left = atomic_load(&g_inject_send_eintr);
    if (left > 0 && atomic_compare_exchange_strong(&g_inject_send_eintr, &left, left - 1)) {
        errno = EINTR;
        return -1;
    }
    sa_family_t dst_fam = 0;
    if (dest_addr && addrlen >= (socklen_t)sizeof(dst_fam)) {
        memcpy(&dst_fam, dest_addr, sizeof(dst_fam));
    }
    if (dst_fam == AF_NETLINK) {
        /* Check if fd is an AF_UNIX test socketpair */
        int peer = -1;
        if (atomic_load(&g_intercept_netlink) && fd >= 0 && fd < 1024) {
            pthread_mutex_lock(&g_e2e.mu);
            peer = g_e2e.peer_fd_map[fd];
            pthread_mutex_unlock(&g_e2e.mu);
        }
        if (peer >= 0) {
            ssize_t sn = send(fd, buf, len, flags);
            if (sn > 0) {
                uint8_t rbuf[512];
                ssize_t rn = recv(peer, rbuf, sizeof(rbuf), MSG_DONTWAIT);
                if (rn > 0) e2e_respond(peer, rbuf, (size_t)rn);
            }
            return sn;
        }
        /* Direct socketpair test without e2e auto-responder */
        return send(fd, buf, len, flags);
    }
    return sendto(fd, buf, len, flags, dest_addr, addrlen);
}

static ssize_t test_recv_wrap(int fd, void *buf, size_t len, int flags) {
    if ((flags & (MSG_PEEK | MSG_TRUNC)) == (MSG_PEEK | MSG_TRUNC)) {
        int left = atomic_load(&g_inject_peek_eintr);
        if (left > 0 && atomic_compare_exchange_strong(&g_inject_peek_eintr, &left, left - 1)) {
            errno = EINTR;
            return -1;
        }
    } else {
        int left = atomic_load(&g_inject_recv_eintr);
        if (left > 0 && atomic_compare_exchange_strong(&g_inject_recv_eintr, &left, left - 1)) {
            errno = EINTR;
            return -1;
        }
    }
    ssize_t rn = recv(fd, buf, len, flags);
    if ((flags & MSG_PEEK) == 0 && (flags & MSG_TRUNC) != 0 && rn > 0) {
        int ov = atomic_load(&g_inject_recv_oversize);
        if (ov > 0 && atomic_compare_exchange_strong(&g_inject_recv_oversize, &ov, ov - 1)) {
            return (ssize_t)(len + 64U);
        }
    }
    return rn;
}

static int test_close_wrap(int fd) {
    if (fd >= 0 && fd < 1024) {
        pthread_mutex_lock(&g_e2e.mu);
        int peer = g_e2e.peer_fd_map[fd];
        g_e2e.peer_fd_map[fd] = -1;
        pthread_mutex_unlock(&g_e2e.mu);
        if (peer >= 0) close(peer);
    }
    return close(fd);
}

/* ---- Suite 1: GETFAMILY dynamic MSG_PEEK | MSG_TRUNC + OOO + anti-infinite-loop ---- */
static void test_suite1_getfamily_dynamic_rx(void) {
    int sv[2];
    CHECK(make_dgram_pair(sv) == 0, "socketpair for suite1");

    const size_t sizes[] = { 2740U, 4096U, 16384U, 32768U, 65536U };
    for (size_t i = 0U; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        size_t sz = sizes[i];
        uint32_t next_s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        if (next_s == 0U) next_s = 1U;
        uint8_t *rep = build_getfamily_reply(next_s, (uint16_t)(30U + i), sz);
        CHECK(rep != NULL, "alloc reply %zu", sz);
        ssize_t wn = send(sv[1], rep, sz, 0);
        free(rep);
        CHECK(wn == (ssize_t)sz, "kernel accepted %zuB AF_UNIX dgram (wn=%zd errno=%d)", sz, wn, errno);

        uint16_t fid = 0U;
        int rc = nl_resolve_nl80211_family(sv[0], &fid);
        uint8_t drain[256];
        (void)recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT);
        CHECK(rc == 0 && fid == (uint16_t)(30U + i),
              "GETFAMILY %zuB resolved fid=%u (rc=%d)", sz, (unsigned)fid, rc);
    }

    /* Oversized > 65536 B (65540 B & 70000 B) -> -EMSGSIZE AND drained cleanly! */
    const size_t big_sizes[] = { 65540U, 70000U };
    for (size_t i = 0U; i < 2U; ++i) {
        size_t bsz = big_sizes[i];
        uint32_t s1 = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t *big = build_getfamily_reply(s1, 44U, bsz);
        CHECK(big != NULL && send(sv[1], big, bsz, 0) == (ssize_t)bsz, "send oversized %zuB", bsz);
        free(big);
        uint16_t fid = 0U;
        int rc = nl_resolve_nl80211_family(sv[0], &fid);
        uint8_t drain[256];
        (void)recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT);
        CHECK(rc == -EMSGSIZE, "GETFAMILY %zuB returns -EMSGSIZE (got %d)", bsz, rc);

        /* Immediately verify queue was drained by sending a valid 2740B reply next */
        uint32_t s2 = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t *ok = build_getfamily_reply(s2, 55U, 2740U);
        CHECK(ok != NULL && send(sv[1], ok, 2740U, 0) == 2740, "send follow-up 2740B");
        free(ok);
        rc = nl_resolve_nl80211_family(sv[0], &fid);
        (void)recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT);
        CHECK(rc == 0 && fid == 55U, "oversized datagram was drained before follow-up (rc=%d fid=%u)", rc, fid);
    }

    /* 2 preceding seq=99 out-of-order frames + single-frame multi-nlmsghdr (seq=99, seq=100, seq=expected) */
    {
        uint32_t s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        for (int k = 0; k < 2; ++k) {
            uint8_t *ooo = build_getfamily_reply(99U, 88U, 64U);
            CHECK(send(sv[1], ooo, 64U, 0) == 64, "send OOO frame %d", k);
            free(ooo);
        }
        size_t m1 = 36U, m2 = 44U, m3 = 2740U;
        uint8_t *combo = (uint8_t *)calloc(1U, m1 + m2 + m3);
        uint8_t *p1 = build_getfamily_reply(99U, 11U, m1);
        uint8_t *p2 = build_getfamily_reply(100U, 12U, m2);
        uint8_t *p3 = build_getfamily_reply(s, 34U, m3);
        memcpy(combo, p1, m1);
        memcpy(combo + m1, p2, m2);
        memcpy(combo + m1 + m2, p3, m3);
        free(p1); free(p2); free(p3);
        CHECK(send(sv[1], combo, m1 + m2 + m3, 0) == (ssize_t)(m1 + m2 + m3), "send multi-nlmsghdr");
        free(combo);

        /* Also inject EINTR on sendto, peek, and recv simultaneously! */
        atomic_store(&g_inject_send_eintr, 2);
        atomic_store(&g_inject_peek_eintr, 2);
        atomic_store(&g_inject_recv_eintr, 2);

        uint16_t fid = 0U;
        int rc = nl_resolve_nl80211_family(sv[0], &fid);
        uint8_t drain[256];
        (void)recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT);
        CHECK(rc == 0 && fid == 34U,
              "2x seq=99 OOO + multi-nlmsghdr + EINTR resolved fid=34 without infinite loop (rc=%d fid=%u)",
              rc, fid);
        CHECK(atomic_load(&g_inject_send_eintr) == 0 &&
              atomic_load(&g_inject_peek_eintr) == 0 &&
              atomic_load(&g_inject_recv_eintr) == 0,
              "all injected EINTR retries exercised");
    }

    /* 8 consecutive seq=99 frames -> bounded exit returning -ENOENT */
    {
        for (int k = 0; k < 8; ++k) {
            uint8_t *ooo = build_getfamily_reply(99U, 77U, 40U);
            CHECK(send(sv[1], ooo, 40U, 0) == 40, "send OOO flood %d", k);
            free(ooo);
        }
        uint16_t fid = 0U;
        int rc = nl_resolve_nl80211_family(sv[0], &fid);
        uint8_t drain[256];
        (void)recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT);
        CHECK(rc == -ENOENT, "8x seq=99 frames bounded exit -ENOENT (got %d)", rc);
    }

    /* Corrupt headers: rlen=4 (<16), nlmsg_len=0, nlmsg_len=8 (<16), nlmsg_len > rlen -> -EMSGSIZE */
    {
        uint8_t tiny[4] = { 1, 2, 3, 4 };
        CHECK(send(sv[1], tiny, sizeof(tiny), 0) == 4, "send tiny 4B");
        uint16_t fid = 0U;
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "rlen<16 -> -EMSGSIZE");

        struct dijun_nlmsghdr bad = { .nlmsg_len = 0U, .nlmsg_type = DIJUN_GENL_ID_CTRL, .nlmsg_seq = 99U };
        CHECK(send(sv[1], &bad, sizeof(bad), 0) == (ssize_t)sizeof(bad), "send len=0");
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "nlmsg_len=0 -> -EMSGSIZE");

        bad.nlmsg_len = 8U;
        CHECK(send(sv[1], &bad, sizeof(bad), 0) == (ssize_t)sizeof(bad), "send len=8");
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "nlmsg_len=8 -> -EMSGSIZE");

        bad.nlmsg_len = 200U;
        CHECK(send(sv[1], &bad, sizeof(bad), 0) == (ssize_t)sizeof(bad), "send truncated len=200 in 16B");
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "nlmsg_len>rlen -> -EMSGSIZE");

        /* NLMSG_ERROR negative errno */
        uint32_t s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t errb[64];
        size_t el = build_err_msg(errb, s, -ENOENT);
        CHECK(send(sv[1], errb, el, 0) == (ssize_t)el, "send NLMSG_ERROR");
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -ENOENT, "NLMSG_ERROR -ENOENT propagated");

        /* Unpadded final seq=99 frame (nlmsg_len=17, rlen=17) -> safe step break without OOB */
        uint32_t s2 = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t unpad[17];
        memset(unpad, 0, sizeof(unpad));
        struct dijun_nlmsghdr uh = { .nlmsg_len = 17U, .nlmsg_type = DIJUN_GENL_ID_CTRL, .nlmsg_seq = 99U };
        memcpy(unpad, &uh, sizeof(uh));
        CHECK(send(sv[1], unpad, sizeof(unpad), 0) == 17, "send unpadded 17B OOO");
        uint8_t *ok = build_getfamily_reply(s2, 42U, 64U);
        CHECK(send(sv[1], ok, 64U, 0) == 64, "send valid after unpadded");
        free(ok);
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == 0 && fid == 42U, "unpadded OOO skipped cleanly");

        /* Drain peer requests */
        uint8_t d[256];
        while (recv(sv[1], d, sizeof(d), MSG_DONTWAIT) > 0) {}
    }

    /* Zero-byte datagram (EOF) -> -EPROTO AND drained so next GETFAMILY succeeds on same fd! */
    {
        CHECK(send(sv[1], "", 0U, 0) == 0, "send 0-byte dgram");
        uint16_t fid = 0U;
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EPROTO, "0-byte dgram -> -EPROTO");
        uint8_t d[256];
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);

        uint32_t sf = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t *ok = build_getfamily_reply(sf, 47U, 2740U);
        CHECK(ok != NULL && send(sv[1], ok, 2740U, 0) == 2740, "send 2740B after 0-byte dgram");
        free(ok);
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == 0 && fid == 47U,
              "0-byte dgram drained cleanly before follow-up GETFAMILY (fid=%u)", (unsigned)fid);
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);
    }

    /* CTRL_ATTR_FAMILY_ID == 0 rejected -> -ENOENT */
    {
        uint32_t s0 = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t *z = build_getfamily_reply(s0, 0U, 64U);
        CHECK(z != NULL && send(sv[1], z, 64U, 0) == 64, "send fid=0 reply");
        free(z);
        uint16_t fid = 99U;
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -ENOENT && fid == 99U,
              "fid==0 rejected with -ENOENT without clobbering out_family_id");
        uint8_t d[256];
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);
    }

    /* Truncated NLMSG_ERROR (nlmsg_len=20 < 36) returns -EMSGSIZE immediately without 1s timeout */
    {
        uint8_t te[20];
        memset(te, 0, sizeof(te));
        struct dijun_nlmsghdr eh = { .nlmsg_len = 20U, .nlmsg_type = DIJUN_NLMSG_ERROR, .nlmsg_seq = 701U };
        memcpy(te, &eh, sizeof(eh));
        CHECK(send(sv[1], te, sizeof(te), 0) == 20, "send trunc NLMSG_ERROR for wait_ack");
        int64_t t0 = mono_ms();
        int arc = nl_wait_ack(sv[0], 701U);
        int64_t adt = mono_ms() - t0;
        CHECK(arc == -EMSGSIZE && adt < 200, "nl_wait_ack trunc NLMSG_ERROR immediate -EMSGSIZE (rc=%d dt=%lldms)", arc, (long long)adt);

        uint32_t se = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        eh.nlmsg_seq = se;
        memcpy(te, &eh, sizeof(eh));
        CHECK(send(sv[1], te, sizeof(te), 0) == 20, "send trunc NLMSG_ERROR for GETFAMILY");
        uint16_t fid = 0U;
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "GETFAMILY trunc NLMSG_ERROR -> -EMSGSIZE");
        uint8_t d[256];
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);

        /* Positive ne.error > 0 normalized to -EPROTO */
        uint8_t pe[64];
        size_t pel = build_err_msg(pe, 702U, 1);
        CHECK(send(sv[1], pe, pel, 0) == (ssize_t)pel, "send positive NLMSG_ERROR(+1)");
        CHECK(nl_wait_ack(sv[0], 702U) == -EPROTO, "nl_wait_ack positive error -> -EPROTO");

        uint32_t sp = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        pel = build_err_msg(pe, sp, 42);
        CHECK(send(sv[1], pe, pel, 0) == (ssize_t)pel, "send positive GETFAMILY error(+42)");
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EPROTO, "GETFAMILY positive error -> -EPROTO");
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);

        /* Vendor data reply frame arriving before NLMSG_ERROR(0) ACK -> skipped cleanly, returns 0 */
        uint8_t vrep[32];
        memset(vrep, 0, sizeof(vrep));
        struct dijun_nlmsghdr vh = { .nlmsg_len = 20U, .nlmsg_type = 34U, .nlmsg_seq = 703U };
        memcpy(vrep, &vh, sizeof(vh));
        CHECK(send(sv[1], vrep, 20U, 0) == 20, "send vendor data frame before ACK");
        pel = build_err_msg(pe, 703U, 0);
        CHECK(send(sv[1], pe, pel, 0) == (ssize_t)pel, "send vendor ACK(0)");
        CHECK(nl_wait_ack(sv[0], 703U) == 0, "nl_wait_ack skips preceding vendor data frame -> 0");

        /* Secondary recv(..., MSG_TRUNC) returning > cap -> -EMSGSIZE without leak */
        uint32_t so = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t *ok2 = build_getfamily_reply(so, 48U, 2740U);
        CHECK(ok2 != NULL && send(sv[1], ok2, 2740U, 0) == 2740, "send 2740B for recv-oversize check");
        free(ok2);
        atomic_store(&g_inject_recv_oversize, 1);
        CHECK(nl_resolve_nl80211_family(sv[0], &fid) == -EMSGSIZE, "secondary recv > cap -> -EMSGSIZE");
        CHECK(atomic_load(&g_inject_recv_oversize) == 0, "recv-oversize injection exercised");
        (void)recv(sv[1], d, sizeof(d), MSG_DONTWAIT);
    }

    /* nl_discover_active_wlan: ifindex==0 skipped (does not shadow valid iface) & mid-dump NLMSG_ERROR fails closed */
    {
        uint32_t s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        uint8_t fb[512];
        size_t pos = 0U;
        pos += build_iface_msg(fb + pos, 34U, s, DIJUN_NLM_F_MULTI, 1U, 0U, "p2p0");
        pos += build_iface_msg(fb + pos, 34U, s, DIJUN_NLM_F_MULTI, 1U, 9U, "p2p1");
        pos += build_done_msg(fb + pos, s);
        CHECK(send(sv[1], fb, pos, 0) == (ssize_t)pos, "send ifindex=0 + ifindex=9 dump");
        uint32_t widx = 0U, ifidx = 0U;
        char gname[16];
        int drc = nl_discover_active_wlan(sv[0], 34U, NULL, &widx, &ifidx, gname);
        CHECK(drc == 0 && ifidx == 9U && strcmp(gname, "p2p1") == 0,
              "ifindex==0 ignored, picked p2p1 idx=9 (rc=%d idx=%u name=%s)", drc, ifidx, gname);

        s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        pos = 0U;
        pos += build_iface_msg(fb + pos, 34U, s, DIJUN_NLM_F_MULTI, 1U, 5U, "p2p0");
        pos += build_err_msg(fb + pos, s, -ENOMEM);
        CHECK(send(sv[1], fb, pos, 0) == (ssize_t)pos, "send mid-dump NLMSG_ERROR(-ENOMEM)");
        CHECK(nl_discover_active_wlan(sv[0], 34U, "wlan1", &widx, &ifidx, gname) == -ENOMEM,
              "mid-dump NLMSG_ERROR fails closed with -ENOMEM instead of partial p2p0");

        s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        pos = 0U;
        pos += build_iface_msg(fb + pos, 34U, s, DIJUN_NLM_F_MULTI, 1U, 5U, "p2p0");
        struct dijun_nlmsghdr te = { .nlmsg_len = 20U, .nlmsg_type = DIJUN_NLMSG_ERROR, .nlmsg_seq = s };
        memset(fb + pos, 0, 20U);
        memcpy(fb + pos, &te, sizeof(te));
        pos += 20U;
        CHECK(send(sv[1], fb, pos, 0) == (ssize_t)pos, "send mid-dump trunc NLMSG_ERROR");
        CHECK(nl_discover_active_wlan(sv[0], 34U, "wlan1", &widx, &ifidx, gname) == -EMSGSIZE,
              "mid-dump trunc NLMSG_ERROR fails closed with -EMSGSIZE");

        uint8_t d[256];
        while (recv(sv[1], d, sizeof(d), MSG_DONTWAIT) > 0) {}
    }

    /* parse_wait_max_ms_env rejects negative / leading-space / signed values */
    {
        const char *bad_env[] = { "-1", " -5", "+100", " 100", "12x", "" };
        for (size_t i = 0U; i < sizeof(bad_env) / sizeof(bad_env[0]); ++i) {
            setenv("DIJUN_WIFI_WAIT_MAX_MS", bad_env[i], 1);
            CHECK(parse_wait_max_ms_env() == DIJUN_WIFI_WAIT_DEFAULT_MAX_MS,
                  "bad DIJUN_WIFI_WAIT_MAX_MS='%s' falls back to default 8000", bad_env[i]);
        }
        setenv("DIJUN_WIFI_WAIT_MAX_MS", "99999", 1);
        CHECK(parse_wait_max_ms_env() == DIJUN_WIFI_WAIT_HARD_MAX_MS, "99999 clamped to 15000");
        unsetenv("DIJUN_WIFI_WAIT_MAX_MS");
        CHECK(is_default_pcie_path("/sys/devices/platform/soc/ce400000.pcie/"),
              "is_default_pcie_path accepts trailing slash");
        CHECK(!is_default_pcie_path("/sys/devices/platform/soc/ce400000.pcie2"),
              "is_default_pcie_path rejects distinct sibling");
    }

    close(sv[0]);
    close(sv[1]);
    printf("[PASS] Suite 1: GETFAMILY dynamic MSG_PEEK|MSG_TRUNC (2740..65536B, >65536B drain, OOO, multi-msg, EINTR)\n");
}

/* ---- Suite 2: nl_discover_active_wlan + end-to-end wire verification ---- */
static void test_suite2_wire_e2e(void) {
    /* 2a. nl_discover_active_wlan priority matrix */
    int sv[2];
    CHECK(make_dgram_pair(sv) == 0, "socketpair for suite2");
    const char *prefs[] = { NULL, "wlan1", "ap0", "wlan0", "wlan9" };
    const uint32_t exp_idx[] = { 14U, 27U, 28U, 14U, 14U };
    const char *exp_name[] = { "wlan0", "wlan1", "ap0", "wlan0", "wlan0" };
    uint32_t prev_seq = 0U;

    for (size_t i = 0U; i < 5U; ++i) {
        uint32_t s = __atomic_load_n(&g_nl_seq, __ATOMIC_RELAXED) + 1U;
        /* Send 2 OOO frames first, then a 2-frame split dump */
        uint8_t ooo[128];
        size_t ol = build_iface_msg(ooo, 34U, 99U, DIJUN_NLM_F_MULTI, 8U, 88U, "wlan1");
        CHECK(send(sv[1], ooo, ol, 0) == (ssize_t)ol, "send OOO iface");

        uint8_t f1[512], f2[512];
        size_t p1 = 0U, p2 = 0U;
        p1 += build_iface_msg(f1 + p1, 34U, 99U, DIJUN_NLM_F_MULTI, 8U, 89U, "wlan0");
        p1 += build_iface_msg(f1 + p1, 34U, s, DIJUN_NLM_F_MULTI, 1U, 19U, "p2p0");
        p1 += build_iface_msg(f1 + p1, 34U, s, DIJUN_NLM_F_MULTI, 1U, 28U, "ap0");
        p2 += build_iface_msg(f2 + p2, 34U, s, DIJUN_NLM_F_MULTI, 1U, 27U, "wlan1");
        p2 += build_iface_msg(f2 + p2, 34U, s, DIJUN_NLM_F_MULTI, 1U, 14U, "wlan0");
        p2 += build_done_msg(f2 + p2, s);
        CHECK(send(sv[1], f1, p1, 0) == (ssize_t)p1, "send iface f1");
        CHECK(send(sv[1], f2, p2, 0) == (ssize_t)p2, "send iface f2");

        atomic_store(&g_inject_recv_eintr, 1);
        uint32_t widx = 0U, ifidx = 0U;
        char got_name[16];
        int rc = nl_discover_active_wlan(sv[0], 34U, prefs[i], &widx, &ifidx, got_name);
        uint8_t reqb[128];
        ssize_t rn = recv(sv[1], reqb, sizeof(reqb), MSG_DONTWAIT);
        CHECK(rn >= (ssize_t)sizeof(struct dijun_nlmsghdr), "got GET_INTERFACE req");
        struct dijun_nlmsghdr rh;
        memcpy(&rh, reqb, sizeof(rh));
        CHECK(rh.nlmsg_seq > prev_seq, "independent incrementing seq (%u > %u)", rh.nlmsg_seq, prev_seq);
        prev_seq = rh.nlmsg_seq;
        CHECK(rc == 0 && widx == 1U && ifidx == exp_idx[i] && strcmp(got_name, exp_name[i]) == 0,
              "pref=%s -> got if=%s idx=%u (want %s/%u)",
              prefs[i] ? prefs[i] : "NULL", got_name, ifidx, exp_name[i], exp_idx[i]);
    }
    close(sv[0]);
    close(sv[1]);

    /* 2b. Full end-to-end dijun_wifi_set_country_code_for_iface("wlan1", "cn", NULL, &res) */
    pthread_mutex_lock(&g_e2e.mu);
    g_e2e.enabled = 1;
    g_e2e.oversized_family = 0;
    g_e2e.family_size = 2740U;
    g_e2e.family_prepend_ooo = 2;
    g_e2e.family_id = 34U;
    memcpy(g_e2e.wiphy_cc, "US", 3U);
    memcpy(g_e2e.global_cc, "00", 3U);
    g_e2e.vendor_ack = 0;
    g_e2e.req_set_ack = -EPERM;
    g_e2e.wiphy_ch5 = 17U;
    g_e2e.wiphy_ch6 = 60U;
    g_e2e.last_vendor_seen = 0;
    g_e2e.last_req_set_seen = 0;
    g_e2e.seen_seq_cnt = 0U;
    pthread_mutex_unlock(&g_e2e.mu);

    atomic_store(&g_intercept_netlink, 1);
    reset_logs();
    dijun_regdom_result_t res;
    int rc = dijun_wifi_set_country_code_for_iface("wlan1", "cn", NULL, &res);
    CHECK(rc == DIJUN_WIFI_SUCCESS &&
          res.action == DIJUN_REG_ACTION_VENDOR_SET_REG &&
          res.family_errno == 0 && res.vendor_errno == 0 && res.nl_errno == 0 &&
          res.ifindex == 27U && strcmp(res.ifname, "wlan1") == 0 &&
          strcmp(res.observed_before, "US") == 0 && strcmp(res.requested, "CN") == 0,
          "E2E wlan1 CN via 2740B GETFAMILY + 2x OOO + VENDOR succeeded (rc=%d act=%d if=%s idx=%u)",
          rc, (int)res.action, res.ifname, res.ifindex);
    CHECK(g_e2e.last_vendor_seen == 1 && g_e2e.last_req_set_seen == 0 &&
          g_e2e.last_vendor_ifindex == 27U &&
          g_e2e.last_vendor_oui == 0x001A11U &&
          g_e2e.last_vendor_subcmd == 6U &&
          g_e2e.last_vendor_outer_type == 0x80C5U &&
          g_e2e.last_vendor_data_len == 8U &&
          g_e2e.last_vendor_data[0] == 7U && g_e2e.last_vendor_data[1] == 0U &&
          g_e2e.last_vendor_data[2] == 8U && g_e2e.last_vendor_data[3] == 0U &&
          g_e2e.last_vendor_data[4] == 'C' && g_e2e.last_vendor_data[5] == 'N' &&
          g_e2e.last_vendor_data[6] == 0U && g_e2e.last_vendor_data[7] == 0U,
          "E2E CMD_VENDOR exact wire format matched (ifidx=%u oui=0x%x sub=%u outer=0x%x)",
          g_e2e.last_vendor_ifindex, g_e2e.last_vendor_oui,
          g_e2e.last_vendor_subcmd, g_e2e.last_vendor_outer_type);
    /* Verify every seq issued during E2E was strictly increasing */
    CHECK(g_e2e.seen_seq_cnt >= 5U, "E2E issued >=5 netlink requests (%zu)", g_e2e.seen_seq_cnt);
    for (size_t i = 1U; i < g_e2e.seen_seq_cnt; ++i) {
        CHECK(g_e2e.seen_seqs[i] > g_e2e.seen_seqs[i - 1U],
              "strictly increasing seq[%zu]=%u > %u", i, g_e2e.seen_seqs[i], g_e2e.seen_seqs[i - 1U]);
    }

    /* 2c. E2E both VENDOR (-EOPNOTSUPP) and REQ_SET_REG (-EPERM) fail -> GET_WIPHY counts 17 5G + 60 6G */
    g_e2e.vendor_ack = -EOPNOTSUPP;
    g_e2e.req_set_ack = -EPERM;
    g_e2e.last_req_set_seen = 0;
    rc = dijun_wifi_set_country_code_for_iface("wlan1", "CN", NULL, &res);
    CHECK(rc == DIJUN_WIFI_SUCCESS &&
          res.action == DIJUN_REG_ACTION_SELF_MANAGED_OK &&
          res.vendor_errno == -EOPNOTSUPP && res.nl_errno == -EPERM &&
          res.family_errno == 0 &&
          res.verified_5g_channels == 17U && res.verified_6g_channels == 60U &&
          g_e2e.last_req_set_seen == 1 && strcmp(g_e2e.last_req_set_cc, "CN") == 0,
          "E2E self-managed GET_WIPHY fallback counted 5G=%u 6G=%u (rc=%d)",
          res.verified_5g_channels, res.verified_6g_channels, rc);

    /* 2d. E2E oversized GETFAMILY (>65536B) -> family_errno == -EMSGSIZE, Fail-Closed -10 */
    g_e2e.oversized_family = 1;
    g_e2e.family_prepend_ooo = 0;
    rc = dijun_wifi_set_country_code_for_iface("wlan1", "CN", NULL, &res);
    CHECK(rc == DIJUN_WIFI_ERROR_NOT_AVAILABLE &&
          res.family_errno == -EMSGSIZE &&
          res.vendor_errno == -EMSGSIZE &&
          res.nl_errno == -EMSGSIZE,
          "E2E oversized GETFAMILY reports family_errno=-EMSGSIZE & Fail-Closed -10 (rc=%d fam=%d)",
          rc, res.family_errno);

    /* 2e. E2E GET_WIPHY corrupt/error paths: 8th-frame -EMSGSIZE preserved, DONE(-ENOMEM), trunc NLMSG_ERROR */
    g_e2e.oversized_family = 0;
    {
        uint32_t c5 = 0U, c6 = 0U;
        g_e2e.wiphy_corrupt_mode = 1;
        CHECK(linux_nl80211_verify_hw_bands_ready(NULL, &c5, &c6) == -EMSGSIZE,
              "GET_WIPHY 7xOOO + 8th corrupt frame preserves -EMSGSIZE (not clobbered to -ENOENT)");
        g_e2e.wiphy_corrupt_mode = 2;
        CHECK(linux_nl80211_verify_hw_bands_ready(NULL, &c5, &c6) == -ENOMEM,
              "GET_WIPHY NLMSG_DONE(-ENOMEM) propagated as -ENOMEM");
        g_e2e.wiphy_corrupt_mode = 3;
        int64_t wt0 = mono_ms();
        int wrc3 = linux_nl80211_verify_hw_bands_ready(NULL, &c5, &c6);
        int64_t wdt3 = mono_ms() - wt0;
        CHECK(wrc3 == -EMSGSIZE && wdt3 < 200,
              "GET_WIPHY trunc NLMSG_ERROR immediate -EMSGSIZE (rc=%d dt=%lldms)", wrc3, (long long)wdt3);
        g_e2e.wiphy_corrupt_mode = 0;
    }

    atomic_store(&g_intercept_netlink, 0);
    printf("[PASS] Suite 2: nl_discover_active_wlan prio=4 + full E2E wire verification (2740B/VENDOR/WIPHY/EMSGSIZE)\n");
}

/* ---- Suite 3: All state machine branches + HiLogPrint {public} audit ---- */
struct MockOps {
    char cur[3];
    int vrc;
    int nl_rc;
    int verify_rc;
    uint32_t ch5;
    uint32_t ch6;
};

static int mo_get(void *ctx, char out[3]) {
    struct MockOps *m = (struct MockOps *)ctx;
    if (!m->cur[0]) return -ENOENT;
    memcpy(out, m->cur, 3U);
    return 0;
}
static int mo_vendor(void *ctx, const char cc[3]) {
    (void)cc;
    return ((struct MockOps *)ctx)->vrc;
}
static int mo_req(void *ctx, const char cc[3]) {
    (void)cc;
    return ((struct MockOps *)ctx)->nl_rc;
}
static int mo_verify(void *ctx, uint32_t *o5, uint32_t *o6) {
    struct MockOps *m = (struct MockOps *)ctx;
    *o5 = m->ch5;
    *o6 = m->ch6;
    return m->verify_rc;
}

static void test_suite3_state_machine_and_hilog_public(void) {
    reset_logs();
    struct MockOps m;
    dijun_regdom_ops_t ops = {
        .get_reg_alpha2 = mo_get,
        .req_set_reg = mo_req,
        .verify_hw_bands_ready = mo_verify,
        .user_ctx = &m,
        .vendor_set_country_code = mo_vendor,
    };
    dijun_regdom_result_t res;

    /* Invalid alpha2 cases -> -4 (ERROR level 6) */
    const char *bad[] = { NULL, "", "C", "CHN", "00", "1A", "C$" };
    for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        CHECK(dijun_wifi_set_country_code_for_iface("wlan1", bad[i], &ops, &res) == -4 &&
              res.action == DIJUN_REG_ACTION_INVALID,
              "invalid alpha2[%zu] -> -4", i);
    }

    /* cur == tgt -> 0 (IDEMPOTENT_OK, INFO level 4) */
    memset(&m, 0, sizeof(m));
    memcpy(m.cur, "CN", 3U);
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "cn", &ops, &res) == 0 &&
          res.action == DIJUN_REG_ACTION_IDEMPOTENT_OK && strcmp(res.ifname, "wlan1") == 0,
          "cur==tgt -> 0 IDEMPOTENT_OK");

    /* VENDOR == 0 and -EALREADY -> 0 (VENDOR_SET_REG, INFO) */
    memcpy(m.cur, "00", 3U);
    m.vrc = 0; m.nl_rc = -EPERM;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan0", "CN", &ops, &res) == 0 &&
          res.action == DIJUN_REG_ACTION_VENDOR_SET_REG && res.vendor_errno == 0,
          "vrc=0 -> 0");
    m.vrc = -EALREADY;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan0", "CN", &ops, &res) == 0 &&
          res.action == DIJUN_REG_ACTION_VENDOR_SET_REG && res.vendor_errno == -EALREADY,
          "vrc=-EALREADY -> 0");

    /* REQ_SET_REG == 0 / -EALREADY / -EINPROGRESS -> 0 (NL80211_SET_REG, INFO) */
    m.vrc = -EOPNOTSUPP;
    const int ok_nl[] = { 0, -EALREADY, -EINPROGRESS };
    for (size_t i = 0U; i < 3U; ++i) {
        m.nl_rc = ok_nl[i];
        CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == 0 &&
              res.action == DIJUN_REG_ACTION_NL80211_SET_REG &&
              res.vendor_errno == -EOPNOTSUPP && res.nl_errno == ok_nl[i],
              "nl_rc=%d -> 0", ok_nl[i]);
    }

    /* Both non-zero (even -EBUSY / -ENOENT / -EPERM) -> verify_hw_bands_ready */
    m.vrc = -EOPNOTSUPP;
    m.nl_rc = -EBUSY;
    m.verify_rc = 0;
    m.ch5 = 17U; m.ch6 = 60U;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == 0 &&
          res.action == DIJUN_REG_ACTION_SELF_MANAGED_OK,
          "ch5>0 && ch6>0 -> 0 SELF_MANAGED_OK");

    /* CN ch5>0 && ch6==0 -> 0 + WARN (level 5) + "6g_ch=0" */
    size_t idx_warn_cn = g_log_cnt;
    m.ch5 = 9U; m.ch6 = 0U;
    m.nl_rc = -EPERM;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == 0 &&
          res.action == DIJUN_REG_ACTION_SELF_MANAGED_OK &&
          res.verified_5g_channels == 9U && res.verified_6g_channels == 0U,
          "CN ch5>0 && ch6==0 -> 0 SELF_MANAGED_OK");
    CHECK(g_log_cnt > idx_warn_cn &&
          g_logs[idx_warn_cn].level == 5 &&
          strstr(g_logs[idx_warn_cn].rendered, "WARN 6g_ch=0") != NULL,
          "CN ch6==0 logged at WARN(5) with 6g_ch=0");

    /* US ch5>0 && ch6==0 -> Fail-Closed -10 + ERROR(6) + "6g_ch=0" (preserves zero-downgrade 6GHz) */
    size_t idx_err_us = g_log_cnt;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan0", "US", &ops, &res) == -10,
          "US ch5>0 && ch6==0 -> -10 Fail-Closed");
    CHECK(g_log_cnt > idx_err_us && g_logs[idx_err_us].level == 6 &&
          strstr(g_logs[idx_err_us].rendered, "ERROR 6g_ch=0") != NULL &&
          strstr(g_logs[idx_err_us].rendered, "WARN 6g_ch=0") == NULL,
          "US ch6==0 logged at ERROR(6) with ERROR 6g_ch=0 (not contradictory WARN)");

    /* ch5 == 0 -> Fail-Closed -10 (ERROR 6) */
    m.ch5 = 0U; m.ch6 = 0U;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == -10,
          "ch5==0 -> -10 Fail-Closed");

    /* verify_hw_bands_ready returns negative -> Fail-Closed -10 */
    m.ch5 = 17U; m.ch6 = 60U; m.verify_rc = -ENODEV;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == -10,
          "verify_rc=-ENODEV -> -10 Fail-Closed");

    /* verify_hw_bands_ready == NULL fallback error mapping */
    dijun_regdom_ops_t min_ops = {
        .get_reg_alpha2 = mo_get,
        .req_set_reg = mo_req,
        .verify_hw_bands_ready = NULL,
        .user_ctx = &m,
        .vendor_set_country_code = NULL,
    };
    m.nl_rc = -EINVAL;
    CHECK(dijun_wifi_set_country_code_ext("CN", &min_ops, &res) == -4 && res.vendor_errno == -ENOSYS,
          "no-verify -EINVAL -> -4, vendor_errno=-ENOSYS");
    m.nl_rc = -EBUSY;
    CHECK(dijun_wifi_set_country_code_ext("CN", &min_ops, &res) == -9, "no-verify -EBUSY -> -9");
    m.nl_rc = -EOPNOTSUPP;
    CHECK(dijun_wifi_set_country_code_ext("CN", &min_ops, &res) == -3, "no-verify -EOPNOTSUPP -> -3");
    m.nl_rc = -EIO;
    CHECK(dijun_wifi_set_country_code_ext("CN", &min_ops, &res) == -10, "no-verify -EIO -> -10");

    /* Non-printable garbage in observed_before sanitized cleanly */
    m.cur[0] = '\x01'; m.cur[1] = '\x7f'; m.cur[2] = '\0';
    m.vrc = 0;
    CHECK(dijun_wifi_set_country_code_for_iface("wlan1", "CN", &ops, &res) == 0, "non-printable cur safe");

    /* Audit EVERY captured HiLogPrint call! */
    const char *req_keys[] = {
        "if=", "ifidx=", "cur=", "tgt=", "fam_rc=", "vrc=", "nl_rc=", "ch5=", "ch6=", "act=", "rc="
    };
    CHECK(g_log_cnt >= 20U, "captured >=20 HiLogPrint calls (%zu)", g_log_cnt);
    for (size_t i = 0U; i < g_log_cnt; ++i) {
        CHECK(g_logs[i].type == 3 &&
              g_logs[i].domain == 0xD001560U &&
              strcmp(g_logs[i].tag, "DijunWifiRegdom") == 0 &&
              (g_logs[i].level == 4 || g_logs[i].level == 5 || g_logs[i].level == 6),
              "log[%zu] metadata valid (type=%d lvl=%d dom=0x%x tag=%s)",
              i, g_logs[i].type, g_logs[i].level, g_logs[i].domain, g_logs[i].tag);
        CHECK(fmt_all_placeholders_public(g_logs[i].fmt),
              "log[%zu] 100%% {public} placeholders: %s", i, g_logs[i].fmt);
        for (size_t k = 0U; k < sizeof(req_keys) / sizeof(req_keys[0]); ++k) {
            CHECK(strstr(g_logs[i].rendered, req_keys[k]) != NULL,
                  "log[%zu] missing key %s in: %s", i, req_keys[k], g_logs[i].rendered);
        }
    }
    printf("[PASS] Suite 3: All state machine branches + %zu HiLogPrint calls 100%% {public} & 11/11 keys\n",
           g_log_cnt);
}

/* ---- Suite 4: dijun_wlan_ctl & default_check_node 150ms delayed PCIe EP binding ---- */
struct DelayedEpArg {
    char pci_drv[512];
    char ep_target[512];
    int create_drv_dir;
    unsigned int delay_ms;
};

static void *delayed_ep_thread(void *arg) {
    struct DelayedEpArg *a = (struct DelayedEpArg *)arg;
    struct timespec ts = {
        .tv_sec = (time_t)(a->delay_ms / 1000U),
        .tv_nsec = (long)(a->delay_ms % 1000U) * 1000000L,
    };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
    if (a->create_drv_dir) {
        (void)mkdir(a->pci_drv, 0755);
    }
    char link_p[640];
    snprintf(link_p, sizeof(link_p), "%s/0001:01:00.0", a->pci_drv);
    (void)symlink(a->ep_target, link_p);
    return NULL;
}

static int run_ctl(const char *ctl_bin, char *const argv[], int64_t *out_elapsed_ms) {
    int64_t t0 = mono_ms();
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        execv(ctl_bin, argv);
        _exit(127);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return -1;
    if (out_elapsed_ms) *out_elapsed_ms = mono_ms() - t0;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_suite4_delayed_pcie_ep(const char *ctl_bin, const char *tmp_base) {
    CHECK(ctl_bin && ctl_bin[0] && tmp_base && tmp_base[0], "ctl_bin & tmp_base provided");
    char root[400];
    snprintf(root, sizeof(root), "%s/mod06_ep_XXXXXX", tmp_base);
    CHECK(mkdtemp(root) != NULL, "mkdtemp for suite4");

    char sysnet[440], wlan0[460], phy[480], pcie[460], pcie_drv[480], pci_drv[480], ep_dir[480], wmt[440];
    snprintf(sysnet, sizeof(sysnet), "%s/net", root);
    snprintf(wlan0, sizeof(wlan0), "%s/wlan0", sysnet);
    snprintf(phy, sizeof(phy), "%s/phy80211", wlan0);
    snprintf(pcie, sizeof(pcie), "%s/ce400000.pcie", root);
    snprintf(pcie_drv, sizeof(pcie_drv), "%s/driver", pcie);
    snprintf(pci_drv, sizeof(pci_drv), "%s/wlan_drv_gen4m_eap_6639", root);
    snprintf(ep_dir, sizeof(ep_dir), "%s/ep_real", root);
    snprintf(wmt, sizeof(wmt), "%s/wmtWifi", root);

    CHECK(mkdir(sysnet, 0755) == 0 && mkdir(wlan0, 0755) == 0 &&
          mkdir(phy, 0755) == 0 && mkdir(pcie, 0755) == 0 &&
          mkdir(pcie_drv, 0755) == 0 && mkdir(pci_drv, 0755) == 0 &&
          mkdir(ep_dir, 0755) == 0, "create fake sysfs tree");

    /* Populate pci_drv with realistic non-BDF sysfs entries + invalid BDF + port service */
    const char *noise_files[] = { "bind", "unbind", "module", "uevent", "0001:00:00.0:pcie001", "0001:01:00.8" };
    for (size_t i = 0U; i < sizeof(noise_files) / sizeof(noise_files[0]); ++i) {
        char np[560];
        snprintf(np, sizeof(np), "%s/%s", pci_drv, noise_files[i]);
        FILE *f = fopen(np, "wb");
        if (f) fclose(f);
    }
    FILE *fw = fopen(wmt, "wb");
    if (fw) fclose(fw);

    /* Case 1: RC driver bound, EP NOT bound, regular file named 0001:01:00.0 ignored -> times out rc=1 */
    char fake_reg[560];
    snprintf(fake_reg, sizeof(fake_reg), "%s/0001:01:00.0", pci_drv);
    fw = fopen(fake_reg, "wb");
    if (fw) fclose(fw);
    int64_t dt = 0;
    char *const argv_to[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--pcie-dev", pcie, (char *)"--pci-drv", pci_drv, (char *)"--timeout-ms", (char *)"100", NULL
    };
    int rc = run_ctl(ctl_bin, argv_to, &dt);
    CHECK(rc == 1 && dt >= 80, "RC-only + fake regular file times out rc=1 (rc=%d dt=%lldms)", rc, (long long)dt);
    unlink(fake_reg);

    /* Case 2: 150ms delayed EP symlink under existing pci_drv -> waits >= 120ms, exits 0! */
    fw = fopen(wmt, "wb");
    if (fw) fclose(fw);
    struct DelayedEpArg darg;
    memset(&darg, 0, sizeof(darg));
    snprintf(darg.pci_drv, sizeof(darg.pci_drv), "%s", pci_drv);
    snprintf(darg.ep_target, sizeof(darg.ep_target), "%s", ep_dir);
    darg.create_drv_dir = 0;
    darg.delay_ms = 150U;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, delayed_ep_thread, &darg) == 0, "spawn 150ms EP thread");
    char *const argv_150[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--pcie-dev", pcie, (char *)"--pci-drv", pci_drv, (char *)"--timeout-ms", (char *)"2000", NULL
    };
    rc = run_ctl(ctl_bin, argv_150, &dt);
    pthread_join(th, NULL);
    CHECK(rc == 0 && dt >= 120, "dijun_wlan_ctl waited for 150ms delayed EP (rc=%d dt=%lldms)", rc, (long long)dt);
    /* Verify wmtWifi received '1' because EP wasn't bound initially */
    FILE *fr = fopen(wmt, "rb");
    char ch = '\0';
    size_t nr = fr ? fread(&ch, 1U, 1U, fr) : 0U;
    if (fr) fclose(fr);
    CHECK(nr == 1U && ch == '1', "wrote '1' to wmtWifi while EP unbound");

    /* Case 3: Already bound via env vars -> exits 0 with ZERO redundant write to wmtWifi */
    fw = fopen(wmt, "wb");
    if (fw) fclose(fw);
    setenv("DIJUN_WLAN_PCIE_DEV", pcie, 1);
    setenv("DIJUN_WLAN_PCI_DRV", pci_drv, 1);
    char *const argv_env[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--timeout-ms", (char *)"500", NULL
    };
    rc = run_ctl(ctl_bin, argv_env, &dt);
    unsetenv("DIJUN_WLAN_PCIE_DEV");
    unsetenv("DIJUN_WLAN_PCI_DRV");
    fr = fopen(wmt, "rb");
    ch = '\0';
    nr = fr ? fread(&ch, 1U, 1U, fr) : 0U;
    if (fr) fclose(fr);
    CHECK(rc == 0 && nr == 0U, "env vars already-bound exits 0 without redundant wmtWifi write");

    /* Case 4: pci_drv directory itself absent at t=0, created + EP symlink at t=+150ms */
    char pci_drv2[480];
    snprintf(pci_drv2, sizeof(pci_drv2), "%s/drv_delayed", root);
    memset(&darg, 0, sizeof(darg));
    snprintf(darg.pci_drv, sizeof(darg.pci_drv), "%s", pci_drv2);
    snprintf(darg.ep_target, sizeof(darg.ep_target), "%s", ep_dir);
    darg.create_drv_dir = 1;
    darg.delay_ms = 150U;
    CHECK(pthread_create(&th, NULL, delayed_ep_thread, &darg) == 0, "spawn absent-drv 150ms thread");
    char *const argv_abs[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--pcie-dev", pcie, (char *)"--pci-drv", pci_drv2, (char *)"--timeout-ms", (char *)"2000", NULL
    };
    rc = run_ctl(ctl_bin, argv_abs, &dt);
    pthread_join(th, NULL);
    CHECK(rc == 0 && dt >= 120, "absent pci_drv created at 150ms succeeded (rc=%d dt=%lldms)", rc, (long long)dt);

    /* Case 5: default_check_node / dijun_wifi_wait_hw_ready_ext 150ms delayed EP */
    char pci_drv3[480];
    snprintf(pci_drv3, sizeof(pci_drv3), "%s/drv_hal_delayed", root);
    CHECK(mkdir(pci_drv3, 0755) == 0, "mkdir drv_hal_delayed");
    fw = fopen(wmt, "wb");
    if (fw) fclose(fw);
    setenv("DIJUN_WIFI_WMT_PATH", wmt, 1);
    setenv("DIJUN_WIFI_WLAN_SYSFS_PATH", phy, 1);
    setenv("DIJUN_WIFI_PCIE_DEV", pcie, 1);
    setenv("DIJUN_WIFI_PCI_DRV", pci_drv3, 1);
    setenv("DIJUN_WIFI_WAIT_MAX_MS", "2000", 1);

    memset(&darg, 0, sizeof(darg));
    snprintf(darg.pci_drv, sizeof(darg.pci_drv), "%s", pci_drv3);
    snprintf(darg.ep_target, sizeof(darg.ep_target), "%s", ep_dir);
    darg.create_drv_dir = 0;
    darg.delay_ms = 150U;
    int64_t t0 = mono_ms();
    CHECK(pthread_create(&th, NULL, delayed_ep_thread, &darg) == 0, "spawn HAL 150ms EP thread");
    dijun_wifi_hw_wait_result_t wres;
    int wrc = dijun_wifi_wait_hw_ready_ext(NULL, &wres);
    int64_t wdt = mono_ms() - t0;
    pthread_join(th, NULL);
    unsetenv("DIJUN_WIFI_WMT_PATH");
    unsetenv("DIJUN_WIFI_WLAN_SYSFS_PATH");
    unsetenv("DIJUN_WIFI_PCIE_DEV");
    unsetenv("DIJUN_WIFI_PCI_DRV");
    unsetenv("DIJUN_WIFI_WAIT_MAX_MS");
    CHECK(wrc == DIJUN_WIFI_SUCCESS && wres.wlan_ready && wres.wmt_power_written && wdt >= 120,
          "HAL default_check_node waited for 150ms delayed EP (rc=%d wr=%d dt=%lldms)",
          wrc, wres.wmt_power_written ? 1 : 0, (long long)wdt);

    /* Case 6: Invalid --timeout-ms (incl. leading-space negative), empty paths, and path traversal --ifname rejected WITHOUT writing wmtWifi! */
    char *const argv_help[] = { (char *)ctl_bin, (char *)"--help", NULL };
    CHECK(run_ctl(ctl_bin, argv_help, NULL) == 0, "dijun_wlan_ctl --help returns 0");
    char *const argv_bad_to[] = { (char *)ctl_bin, (char *)"on", (char *)"--timeout-ms", (char *)"-5", NULL };
    CHECK(run_ctl(ctl_bin, argv_bad_to, NULL) == 2, "negative --timeout-ms rejected rc=2");
    char *const argv_bad_to_sp[] = { (char *)ctl_bin, (char *)"on", (char *)"--timeout-ms", (char *)" -5", NULL };
    CHECK(run_ctl(ctl_bin, argv_bad_to_sp, NULL) == 2, "leading-space negative --timeout-ms rejected rc=2");
    char *const argv_bad_to_plus[] = { (char *)ctl_bin, (char *)"on", (char *)"--timeout-ms", (char *)"+50", NULL };
    CHECK(run_ctl(ctl_bin, argv_bad_to_plus, NULL) == 2, "plus-prefixed --timeout-ms rejected rc=2");
    char *const argv_bad_to2[] = { (char *)ctl_bin, (char *)"on", (char *)"--timeout-ms", (char *)"12x", NULL };
    CHECK(run_ctl(ctl_bin, argv_bad_to2, NULL) == 2, "non-numeric --timeout-ms rejected rc=2");
    char *const argv_empty_pcie[] = { (char *)ctl_bin, (char *)"on", (char *)"--pcie-dev", (char *)"", NULL };
    CHECK(run_ctl(ctl_bin, argv_empty_pcie, NULL) == 2, "empty --pcie-dev rejected rc=2");
    char *const argv_empty_drv[] = { (char *)ctl_bin, (char *)"on", (char *)"--pci-drv", (char *)"", NULL };
    CHECK(run_ctl(ctl_bin, argv_empty_drv, NULL) == 2, "empty --pci-drv rejected rc=2");
    fw = fopen(wmt, "wb");
    if (fw) fclose(fw);
    char *const argv_bad_if[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--ifname", (char *)"../wlan0", (char *)"--timeout-ms", (char *)"200", NULL
    };
    int64_t bad_dt = 0;
    CHECK(run_ctl(ctl_bin, argv_bad_if, &bad_dt) == 2 && bad_dt < 120,
          "path-traversal --ifname rejected immediately rc=2 (dt=%lldms)", (long long)bad_dt);
    fr = fopen(wmt, "rb");
    ch = '\0';
    nr = fr ? fread(&ch, 1U, 1U, fr) : 0U;
    if (fr) fclose(fr);
    CHECK(nr == 0U, "path-traversal --ifname did NOT write to wmtWifi (nr=%zu)", nr);
    char *const argv_long_if[] = {
        (char *)ctl_bin, (char *)"on", (char *)"--wmt", wmt, (char *)"--sysfs-net", sysnet,
        (char *)"--ifname", (char *)"0123456789ABCDEF", (char *)"--timeout-ms", (char *)"200", NULL
    };
    CHECK(run_ctl(ctl_bin, argv_long_if, NULL) == 2, "16-char >=IFNAMSIZ --ifname rejected rc=2");

    rm_tree_safe(root);
    printf("[PASS] Suite 4: dijun_wlan_ctl & HAL default_check_node 150ms delayed PCIe EP binding\n");
}

/* ---- Suite 5: 8-thread TSan stress ---- */
static void *tsan_worker(void *arg) {
    atomic_int *errs = (atomic_int *)arg;
    for (int i = 0; i < 120; ++i) {
        struct MockOps m = {
            .cur = "00",
            .vrc = (i % 3 == 0) ? 0 : -EOPNOTSUPP,
            .nl_rc = (i % 3 == 1) ? -EINPROGRESS : -EPERM,
            .verify_rc = 0,
            .ch5 = 17U,
            .ch6 = (i % 2 == 0) ? 60U : 0U,
        };
        dijun_regdom_ops_t ops = {
            .get_reg_alpha2 = mo_get,
            .req_set_reg = mo_req,
            .verify_hw_bands_ready = mo_verify,
            .user_ctx = &m,
            .vendor_set_country_code = mo_vendor,
        };
        dijun_regdom_result_t res;
        const char *ifn = (i % 2 == 0) ? "wlan1" : "wlan0";
        if (dijun_wifi_set_country_code_for_iface(ifn, "CN", &ops, &res) != 0) {
            atomic_fetch_add(errs, 1);
        }
        (void)nl_next_seq();
    }
    return NULL;
}

static void test_suite5_tsan_concurrency(void) {
    atomic_int errs = 0;
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &errs) == 0, "pthread_create %d", i);
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    CHECK(atomic_load(&errs) == 0, "8x120 concurrent regdom + HiLog + nl_next_seq 0 errors");
    printf("[PASS] Suite 5: 8-thread x 120-iter TSan concurrency stress\n");
}

int main(int argc, char **argv) {
    pthread_mutex_init(&g_e2e.mu, NULL);
    for (int i = 0; i < 1024; ++i) g_e2e.peer_fd_map[i] = -1;

    int fd0 = count_open_fds();
    test_suite1_getfamily_dynamic_rx();
    test_suite2_wire_e2e();
    test_suite3_state_machine_and_hilog_public();
    if (argc >= 3) {
        test_suite4_delayed_pcie_ep(argv[1], argv[2]);
    }
    test_suite5_tsan_concurrency();

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK(fd_delta == 0, "fd_delta == 0 (before=%d after=%d)", fd0, fd1);
    printf("MOD06_WIFI_REGDOM_CLOSURE_TEST %s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
