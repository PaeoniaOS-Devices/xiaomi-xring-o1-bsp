/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_net_sla_guard.c - Comprehensive unit, protocol, FSM, concurrency, and
 * adversarial security tests for WaveH4-B9 net-sla-guard.
 * Runs under Normal, ASan+UBSan+LSan, and TSan with zero hardcoded host paths.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        g_failures++; \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt - 1; /* exclude opendir fd itself */
}

static size_t build_raw_genl(uint8_t *buf, size_t cap, uint16_t type,
                             uint8_t cmd, uint8_t ver,
                             const uint8_t *attrs, size_t attrs_len)
{
    size_t total = NLMSG_HDRLEN + GENL_HDRLEN + attrs_len;
    if (total > cap) {
        return 0;
    }
    memset(buf, 0, total);
    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)total;
    nlh.nlmsg_type = type;
    memcpy(buf, &nlh, sizeof(nlh));
    struct genlmsghdr gh;
    memset(&gh, 0, sizeof(gh));
    gh.cmd = cmd;
    gh.version = ver;
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));
    if (attrs_len > 0) {
        memcpy(buf + NLMSG_HDRLEN + GENL_HDRLEN, attrs, attrs_len);
    }
    return total;
}

static size_t append_nla(uint8_t *buf, size_t off, uint16_t type,
                         const void *pay, size_t pay_len)
{
    uint16_t raw = (uint16_t)(NLA_HDRLEN + pay_len);
    uint16_t aligned = (uint16_t)((raw + 3U) & ~3U);
    memset(buf + off, 0, aligned);
    struct nlattr nla = { .nla_len = raw, .nla_type = type };
    memcpy(buf + off, &nla, sizeof(nla));
    if (pay_len > 0) {
        memcpy(buf + off + NLA_HDRLEN, pay, pay_len);
    }
    return off + aligned;
}

/* ---- 1. Byte-exact kernel UAPI codec tests ---- */
static void test_netlink_codecs(void)
{
    uint8_t buf[512];
    size_t len = 0;

    /* GENL_ID_CTRL getfamily */
    CHECK(dijun_sla_encode_genl_getfamily(7, 123, DIJUN_MIICMP_GENL_NAME,
                                          buf, sizeof(buf), &len) == 0);
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    memcpy(&nlh, buf, sizeof(nlh));
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    CHECK(nlh.nlmsg_type == GENL_ID_CTRL);
    CHECK(gh.cmd == CTRL_CMD_GETFAMILY);
    CHECK(nlh.nlmsg_len == len);

    /* CTRL_CMD_NEWFAMILY decode */
    uint8_t attrs[128];
    size_t aoff = 0;
    uint16_t fid = 0x29;
    aoff = append_nla(attrs, aoff, CTRL_ATTR_FAMILY_ID, &fid, sizeof(fid));
    size_t rlen = build_raw_genl(buf, sizeof(buf), GENL_ID_CTRL, CTRL_CMD_NEWFAMILY, 2, attrs, aoff);
    uint16_t parsed_fid = 0;
    CHECK(dijun_sla_decode_genl_getfamily_resp(buf, rlen, &parsed_fid) == 0);
    CHECK(parsed_fid == 0x29);

    /* NLMSG_ERROR(-ENOENT) */
    memset(buf, 0, sizeof(buf));
    nlh.nlmsg_len = NLMSG_HDRLEN + sizeof(struct nlmsgerr);
    nlh.nlmsg_type = NLMSG_ERROR;
    memcpy(buf, &nlh, sizeof(nlh));
    struct nlmsgerr ne;
    memset(&ne, 0, sizeof(ne));
    ne.error = -ENOENT;
    memcpy(buf + NLMSG_HDRLEN, &ne, sizeof(ne));
    CHECK(dijun_sla_decode_genl_getfamily_resp(buf, nlh.nlmsg_len, &parsed_fid) == -ENOENT);

    /* miicmpfilter OPEN / CLOSE */
    CHECK(dijun_sla_encode_miicmp_toggle(0x21, 2, 0, true, buf, sizeof(buf), &len) == 0);
    CHECK(len == NLMSG_HDRLEN + GENL_HDRLEN);
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    CHECK(gh.cmd == DIJUN_MIICMP_EVENT_OPEN && gh.version == DIJUN_MIICMP_GENL_VERSION);
    CHECK(dijun_sla_encode_miicmp_toggle(0x21, 2, 0, false, buf, sizeof(buf), &len) == 0);
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    CHECK(gh.cmd == DIJUN_MIICMP_EVENT_CLOSE);

    /* miicmpfilter event with NON-NUL-terminated IP and INTERFACE (matches kernel strlen) */
    aoff = 0;
    uint16_t port = 5353;
    const char *ip_raw = "192.168.1.100";
    const char *if_raw = "wlan0";
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_PORT, &port, sizeof(port));
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_IP, ip_raw, strlen(ip_raw));
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_INTERFACE, if_raw, strlen(if_raw));
    rlen = build_raw_genl(buf, sizeof(buf), 0x21, DIJUN_MIICMP_EVENT_ICMP_UNREACH, 1, attrs, aoff);
    dijun_sla_miicmp_event_t ievt;
    CHECK(dijun_sla_decode_miicmp_event(buf, rlen, &ievt) == 0);
    CHECK(ievt.port == 5353 && strcmp(ievt.ip, "192.168.1.100") == 0 && strcmp(ievt.iface, "wlan0") == 0);

    /* Reject 16-byte non-NUL IP (cannot NUL-terminate inside char[16]) */
    aoff = 0;
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_PORT, &port, sizeof(port));
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_IP, "1234567890123456", 16);
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_INTERFACE, if_raw, strlen(if_raw));
    rlen = build_raw_genl(buf, sizeof(buf), 0x21, DIJUN_MIICMP_EVENT_ICMP_UNREACH, 1, attrs, aoff);
    CHECK(dijun_sla_decode_miicmp_event(buf, rlen, &ievt) == -EPROTO);

    /* P2-1: Reject embedded NUL + trailing control bytes */
    aoff = 0;
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_PORT, &port, sizeof(port));
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_IP, "1.2.3.4\0\n\rX", 11);
    aoff = append_nla(attrs, aoff, DIJUN_MIICMP_ATTR_INTERFACE, if_raw, strlen(if_raw));
    rlen = build_raw_genl(buf, sizeof(buf), 0x21, DIJUN_MIICMP_EVENT_ICMP_UNREACH, 1, attrs, aoff);
    CHECK(dijun_sla_decode_miicmp_event(buf, rlen, &ievt) == -EPROTO);

    /* minet standalone SET_APP and embedded in miwill */
    uint32_t uids[2] = { 10042U, 10118U };
    CHECK(dijun_sla_encode_minet_set_app(0x22, 3, 0, false, DIJUN_MINET_OPT_ADD,
                                         uids, 2, buf, sizeof(buf), &len) == 0);
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    CHECK(gh.cmd == DIJUN_MINET_CMD_SET);
    struct nlattr nla;
    memcpy(&nla, buf + NLMSG_HDRLEN + GENL_HDRLEN, sizeof(nla));
    CHECK(nla.nla_type == DIJUN_MINET_ATTR_COMMON);
    CHECK(nla.nla_len == NLA_HDRLEN + sizeof(dijun_minet_set_app_hdr_t) + 8U);
    dijun_minet_set_app_hdr_t sah;
    memcpy(&sah, buf + NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN, sizeof(sah));
    CHECK(sah.type == DIJUN_MINET_NL_SET_APP && sah.opt == DIJUN_MINET_OPT_ADD && sah.cnt == 2);

    CHECK(dijun_sla_encode_minet_set_app(0x23, 4, 0, true, DIJUN_MINET_OPT_CLEAR,
                                         NULL, 0, buf, sizeof(buf), &len) == 0);
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    memcpy(&nla, buf + NLMSG_HDRLEN + GENL_HDRLEN, sizeof(nla));
    CHECK(gh.cmd == DIJUN_MIWILL_CMD_MINET_SET && nla.nla_type == DIJUN_MIWILL_ATTR_MINET_COMMON);
    /* Reject invalid game UID 0 / UINT32_MAX */
    uint32_t bad_uid[1] = { 0 };
    CHECK(dijun_sla_encode_minet_set_app(0x22, 3, 0, false, DIJUN_MINET_OPT_ADD,
                                         bad_uid, 1, buf, sizeof(buf), &len) == -EINVAL);
    bad_uid[0] = UINT32_MAX;
    CHECK(dijun_sla_encode_minet_set_app(0x22, 3, 0, false, DIJUN_MINET_OPT_ADD,
                                         bad_uid, 1, buf, sizeof(buf), &len) == -EINVAL);

    /* minet NOTIFY decode (12B hdr + 56B afi) */
    uint8_t nf_pay[12 + 56];
    memset(nf_pay, 0, sizeof(nf_pay));
    dijun_minet_notify_flow_hdr_t nfh = { .type = DIJUN_MINET_NL_NOTIFY_APP_FLOW, .uid = 10042U, .cnt = 1 };
    dijun_minet_app_flow_info_t afi;
    memset(&afi, 0, sizeof(afi));
    afi.id.protocol = 17;
    afi.id.family = AF_INET;
    afi.id.dest_port = 443;
    afi.stat.in_pkt = 10;
    afi.stat.in_len = 1200;
    afi.stat.out_pkt = 7;
    afi.stat.out_len = 500;
    memcpy(nf_pay, &nfh, sizeof(nfh));
    memcpy(nf_pay + 12, &afi, sizeof(afi));
    aoff = append_nla(attrs, 0, DIJUN_MINET_ATTR_COMMON, nf_pay, sizeof(nf_pay));
    rlen = build_raw_genl(buf, sizeof(buf), 0x22, DIJUN_MINET_CMD_NOTIFY, 1, attrs, aoff);
    dijun_sla_minet_event_t mevt;
    CHECK(dijun_sla_decode_minet_notify(buf, rlen, &mevt) == 0);
    CHECK(mevt.uid == 10042U && mevt.cnt == 1 && mevt.total_in_bytes == 1200 && mevt.total_out_bytes == 500);

    /* P1-4: Cross-family cmd/attr mismatch must fail with -EPROTO */
    rlen = build_raw_genl(buf, sizeof(buf), 0x23, DIJUN_MIWILL_CMD_NOTIFY, 1, attrs, aoff);
    CHECK(dijun_sla_decode_minet_notify(buf, rlen, &mevt) == -EPROTO);
    aoff = append_nla(attrs, 0, DIJUN_MIWILL_ATTR_MINET_COMMON, nf_pay, sizeof(nf_pay));
    rlen = build_raw_genl(buf, sizeof(buf), 0x22, DIJUN_MINET_CMD_NOTIFY, 1, attrs, aoff);
    CHECK(dijun_sla_decode_minet_notify(buf, rlen, &mevt) == -EPROTO);
    rlen = build_raw_genl(buf, sizeof(buf), 0x23, DIJUN_MIWILL_CMD_NOTIFY, 1, attrs, aoff);
    CHECK(dijun_sla_decode_minet_notify(buf, rlen, &mevt) == 0 && mevt.uid == 10042U);

    /* P0-1: miwill OPTIONS_SET bidirectional binding between port_5g and valid unicast gw_addr */
    dijun_sla_miwill_options_t mopt;
    memset(&mopt, 0, sizeof(mopt));
    snprintf(mopt.miw_iface, sizeof(mopt.miw_iface), "miw0");
    mopt.enable = 1;
    snprintf(mopt.mode, sizeof(mopt.mode), "redundancy"); /* wrong spelling rejected */
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);

    snprintf(mopt.mode, sizeof(mopt.mode), DIJUN_MIWILL_MODE_REDUDANCY);
    mopt.has_gw_addr = 1;
    uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    memcpy(mopt.gw_addr, mac, 6);
    /* gw_addr without port_5g rejected */
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);

    /* port_5g WITHOUT gw_addr MUST be rejected (prevents miwill_core.c:547 NULL memcpy Panic!) */
    mopt.has_gw_addr = 0;
    snprintf(mopt.port_5g, sizeof(mopt.port_5g), "wlan0");
    snprintf(mopt.port_24g, sizeof(mopt.port_24g), "wlan1");
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);

    /* All-zero, broadcast, and multicast MACs rejected */
    mopt.has_gw_addr = 1;
    uint8_t zero_mac[6] = { 0, 0, 0, 0, 0, 0 };
    uint8_t bcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint8_t mcast_mac[6] = { 0x01, 0x11, 0x22, 0x33, 0x44, 0x55 };
    memcpy(mopt.gw_addr, zero_mac, 6);
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);
    memcpy(mopt.gw_addr, bcast_mac, 6);
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);
    memcpy(mopt.gw_addr, mcast_mac, 6);
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);

    /* Valid unicast 6B MAC + port_5g succeeds */
    memcpy(mopt.gw_addr, mac, 6);
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == 0);

    /* Non-NUL-terminated mode buffer rejected */
    memset(mopt.mode, 'a', sizeof(mopt.mode));
    CHECK(dijun_sla_encode_miwill_options_set(0x23, 5, 0, &mopt, buf, sizeof(buf), &len) == -EINVAL);

    /* miwill NOTIFY decode */
    uint8_t rst = DIJUN_MIWILL_RESET_TIMEOUT;
    uint32_t gw_ip = htonl(0xC0A80101U);
    aoff = append_nla(attrs, 0, DIJUN_MIWILL_ATTR_IP, &gw_ip, 4);
    aoff = append_nla(attrs, aoff, DIJUN_MIWILL_ATTR_RESET, &rst, 1);
    rlen = build_raw_genl(buf, sizeof(buf), 0x23, DIJUN_MIWILL_CMD_NOTIFY, 1, attrs, aoff);
    dijun_sla_miwill_event_t wevt;
    CHECK(dijun_sla_decode_miwill_event(buf, rlen, &wevt) == 0);
    CHECK(wevt.has_ip == 1 && wevt.has_reset == 1 && wevt.reset_reason == DIJUN_MIWILL_RESET_TIMEOUT);

    /* sla config encoder & stats header parser */
    char cmd_out[DIJUN_SLA_CONFIG_CMD_MAX];
    CHECK(dijun_sla_encode_sla_config_cmd("enable", "1", cmd_out, sizeof(cmd_out), &len) == 0);
    CHECK(strcmp(cmd_out, "enable=1") == 0);
    CHECK(dijun_sla_encode_sla_config_cmd("hash_clear", NULL, cmd_out, sizeof(cmd_out), &len) == 0);
    CHECK(strcmp(cmd_out, "hash_clear") == 0);
    CHECK(dijun_sla_encode_sla_config_cmd("enable", "1\nfoo", cmd_out, sizeof(cmd_out), &len) == -EINVAL);
    CHECK(dijun_sla_encode_sla_config_cmd("bad_key", "1", cmd_out, sizeof(cmd_out), &len) == -EINVAL);

    uint8_t sla_hdr[16] = { 0 };
    uint32_t magic = DIJUN_SLA_STATS_MAGIC, tot = 42, cur = 10;
    memcpy(sla_hdr + 0, &magic, 4);
    memcpy(sla_hdr + 4, &tot, 4);
    memcpy(sla_hdr + 8, &cur, 4);
    uint32_t out_tot = 0, out_cur = 0;
    CHECK(dijun_sla_parse_sla_stats_header(sla_hdr, sizeof(sla_hdr), &out_tot, &out_cur) == 0);
    CHECK(out_tot == 42 && out_cur == 10);
    magic = 0xDEADBEEFU;
    memcpy(sla_hdr + 0, &magic, 4);
    CHECK(dijun_sla_parse_sla_stats_header(sla_hdr, sizeof(sla_hdr), &out_tot, &out_cur) == -EPROTO);
}

/* ---- 2. Mock transport & FSM tests ---- */
typedef struct mock_nl_ctx {
    int resolve_err;
    int tx_err;
    int sla_err;
    int miicmp_open_cnt;
    int miicmp_close_cnt;
    int minet_add_cnt;
    int minet_clear_cnt;
    int miwill_on_cnt;
    int miwill_off_cnt;
    int sla_en_cnt;
    int sla_dis_cnt;
    pthread_mutex_t mu;
} mock_nl_ctx_t;

static int mock_resolve(void *ctx, const char *family_name, uint16_t *id_out)
{
    mock_nl_ctx_t *m = (mock_nl_ctx_t *)ctx;
    pthread_mutex_lock(&m->mu);
    int err = m->resolve_err;
    pthread_mutex_unlock(&m->mu);
    if (err < 0) return err;
    if (strcmp(family_name, DIJUN_MIICMP_GENL_NAME) == 0) { *id_out = 0x21; return 0; }
    if (strcmp(family_name, DIJUN_MINET_GENL_NAME) == 0) { *id_out = 0x22; return 0; }
    if (strcmp(family_name, DIJUN_MIWILL_GENL_NAME) == 0) { *id_out = 0x23; return 0; }
    return -ENOENT;
}

static int mock_transact(void *ctx, uint16_t fam_id, const uint8_t *req, size_t req_len,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len_out)
{
    (void)resp;
    (void)resp_cap;
    mock_nl_ctx_t *m = (mock_nl_ctx_t *)ctx;
    *resp_len_out = 0;
    if (req_len < NLMSG_HDRLEN + GENL_HDRLEN) return -EPROTO;
    struct genlmsghdr gh;
    memcpy(&gh, req + NLMSG_HDRLEN, sizeof(gh));

    pthread_mutex_lock(&m->mu);
    int err = m->tx_err;
    if (err == 0) {
        if (fam_id == 0x21) {
            if (gh.cmd == DIJUN_MIICMP_EVENT_OPEN) m->miicmp_open_cnt++;
            else if (gh.cmd == DIJUN_MIICMP_EVENT_CLOSE) m->miicmp_close_cnt++;
        } else if (fam_id == 0x22 && gh.cmd == DIJUN_MINET_CMD_SET) {
            dijun_minet_set_app_hdr_t sah;
            memcpy(&sah, req + NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN, sizeof(sah));
            if (sah.opt == DIJUN_MINET_OPT_ADD) m->minet_add_cnt++;
            else if (sah.opt == DIJUN_MINET_OPT_CLEAR) m->minet_clear_cnt++;
        } else if (fam_id == 0x23 && gh.cmd == DIJUN_MIWILL_CMD_OPTIONS_SET) {
            const uint8_t *ap = req + NLMSG_HDRLEN + GENL_HDRLEN;
            size_t alen = req_len - (NLMSG_HDRLEN + GENL_HDRLEN);
            size_t off = 0;
            while (off + NLA_HDRLEN <= alen) {
                struct nlattr nla;
                memcpy(&nla, ap + off, sizeof(nla));
                if (nla.nla_type == DIJUN_MIWILL_ATTR_OPTION_ENABLE) {
                    if (ap[off + NLA_HDRLEN]) m->miwill_on_cnt++;
                    else m->miwill_off_cnt++;
                }
                off += (nla.nla_len + 3U) & ~3U;
            }
        }
    }
    pthread_mutex_unlock(&m->mu);
    return err;
}

static int mock_sla_write(void *ctx, const char *dir, const char *cmd, size_t len)
{
    (void)dir;
    (void)len;
    mock_nl_ctx_t *m = (mock_nl_ctx_t *)ctx;
    pthread_mutex_lock(&m->mu);
    int err = m->sla_err;
    if (err == 0) {
        if (strcmp(cmd, "enable=1") == 0) m->sla_en_cnt++;
        else if (strcmp(cmd, "enable=0") == 0) m->sla_dis_cnt++;
    }
    pthread_mutex_unlock(&m->mu);
    return err;
}

typedef struct stress_args {
    dijun_sla_fsm_t *fsm;
    int tid;
} stress_args_t;

static void *fsm_stress_worker(void *arg)
{
    stress_args_t *sa = (stress_args_t *)arg;
    for (int i = 0; i < 60; i++) {
        uint64_t t = 1000000ULL + (uint64_t)i * 1000ULL;
        (void)dijun_sla_fsm_set_screen(sa->fsm, (i % 2) == 0, t);
        (void)dijun_sla_fsm_game_add(sa->fsm, 10000U + (uint32_t)(sa->tid % 4), t);
        (void)dijun_sla_fsm_set_dual_link(sa->fsm, (i % 3) == 0, t);
        dijun_sla_miicmp_event_t ie = { .port = 443, .ip = "1.1.1.1", .iface = "wlan0" };
        (void)dijun_sla_fsm_record_miicmp_event(sa->fsm, &ie, t);
        dijun_sla_status_snapshot_t snap;
        (void)dijun_sla_fsm_get_status(sa->fsm, t, &snap);
        (void)dijun_sla_fsm_game_del(sa->fsm, 10000U + (uint32_t)(sa->tid % 4), t);
    }
    return NULL;
}

static void test_fsm_and_clock(void)
{
    /* Saturating arithmetic */
    CHECK(dijun_sla_sat_add_u64(UINT64_MAX - 3ULL, 10ULL) == UINT64_MAX);
    CHECK(dijun_sla_sat_add_u64(100ULL, 200ULL) == 300ULL);
    CHECK(dijun_sla_sat_sub_u64(5ULL, 10ULL) == 0ULL);
    CHECK(dijun_sla_sat_sub_u64(10ULL, 3ULL) == 7ULL);

    mock_nl_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mu, NULL);
    dijun_sla_nl_transport_t tp = {
        .ctx = &mctx,
        .genl_resolve = mock_resolve,
        .genl_transact = mock_transact,
        .sla_write = mock_sla_write,
        .sla_read_u64 = NULL
    };

    dijun_sla_policy_t pol;
    dijun_sla_policy_init_default(&pol);
    /* P1-5: disabled policy rejects fake state transitions */
    dijun_sla_fsm_t *dis_fsm = dijun_sla_fsm_create(&pol, &tp, 1000ULL);
    CHECK(dis_fsm != NULL);
    CHECK(dijun_sla_fsm_set_screen(dis_fsm, false, 2000ULL) == -EOPNOTSUPP);
    dijun_sla_status_snapshot_t st;
    CHECK(dijun_sla_fsm_get_status(dis_fsm, 2000ULL, &st) == 0 && st.state == DIJUN_SLA_STATE_IDLE);
    dijun_sla_fsm_destroy(dis_fsm);

    /* P1-5: policy.game_uids loaded & deduplicated on create; max_wake_events_window enforced */
    pol.enabled = 1;
    pol.game_uids[0] = 10088U;
    pol.game_uids[1] = 10088U;
    pol.game_uids[2] = 10099U;
    pol.game_uid_cnt = 3;
    pol.min_sleep_guard_ms = 500U;
    pol.max_wake_events_window = 2U;

    dijun_sla_fsm_t *fsm = dijun_sla_fsm_create(&pol, &tp, 1000ULL);
    CHECK(fsm != NULL);
    CHECK(dijun_sla_fsm_get_status(fsm, 1000ULL, &st) == 0 && st.active_game_uid_cnt == 2U);

    /* P0-1: dual_link enable WITHOUT gw_addr MUST fail closed (-EINVAL, no kernel call) */
    CHECK(dijun_sla_fsm_set_dual_link(fsm, true, 1500ULL) == -EINVAL);
    CHECK(mctx.miwill_on_cnt == 0);
    CHECK(dijun_sla_fsm_get_status(fsm, 1500ULL, &st) == 0);
    CHECK(st.state == DIJUN_SLA_STATE_DEGRADED && st.dual_link_active == 0 && st.last_miwill_err == -EINVAL);

    /* Configure valid unicast gw_addr, then bright screen game + dedup + dual-link */
    uint8_t valid_gw[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    CHECK(dijun_sla_fsm_set_miwill_gw_addr(fsm, valid_gw, 1800ULL) == 0);
    CHECK(dijun_sla_fsm_game_clear(fsm, 1900ULL) == 0);
    CHECK(dijun_sla_fsm_game_add(fsm, 10042U, 2000ULL) == 0);
    CHECK(dijun_sla_fsm_game_add(fsm, 10042U, 2500ULL) == 0); /* deduped */
    CHECK(dijun_sla_fsm_set_dual_link(fsm, true, 3000ULL) == 0);

    CHECK(dijun_sla_fsm_get_status(fsm, 1500ULL, &st) == 0); /* rollback! */
    CHECK(st.state == DIJUN_SLA_STATE_GAME_BOOST);
    CHECK(st.active_game_uid_cnt == 1);
    CHECK(st.dual_link_active == 1);
    CHECK(st.icmp_guard_active == 0);
    CHECK(st.clock_rollbacks == 1);
    CHECK(st.monotonic_high_water_ns == 3000ULL);

    /* P1-3: transient -ETIMEDOUT on miwill disable must NOT clear dual_link_active */
    mctx.tx_err = -ETIMEDOUT;
    CHECK(dijun_sla_fsm_set_screen(fsm, false, 4000ULL) == -ETIMEDOUT);
    CHECK(dijun_sla_fsm_get_status(fsm, 4500ULL, &st) == 0);
    CHECK(st.state == DIJUN_SLA_STATE_DEGRADED);
    CHECK(st.dual_link_active == 1);
    CHECK(st.last_miwill_err == -ETIMEDOUT);
    mctx.tx_err = 0;

    /* Screen off revokes dual-link, clears minet, disables sla, opens miicmpfilter */
    CHECK(dijun_sla_fsm_set_screen(fsm, false, 10000ULL) == 0);
    CHECK(dijun_sla_fsm_get_status(fsm, 15000ULL, &st) == 0);
    CHECK(st.state == DIJUN_SLA_STATE_SCREEN_OFF_SLEEP);
    CHECK(st.dual_link_active == 0);
    CHECK(st.icmp_guard_active == 1);
    CHECK(st.screen_off_duration_ns == 11000ULL);
    CHECK(mctx.miicmp_open_cnt >= 1 && mctx.miwill_off_cnt >= 1 && mctx.sla_dis_cnt >= 1);

    /* P1-5: wake event threshold alert + early wake counter */
    dijun_sla_miicmp_event_t we = { .port = 5353, .ip = "192.168.1.2", .iface = "wlan0" };
    CHECK(dijun_sla_fsm_record_miicmp_event(fsm, &we, 16000ULL) == 0);
    CHECK(dijun_sla_fsm_record_miicmp_event(fsm, &we, 16100ULL) == 0);
    CHECK(dijun_sla_fsm_record_miicmp_event(fsm, &we, 16200ULL) == 0);
    CHECK(dijun_sla_fsm_set_screen(fsm, true, 16300ULL) == 0);
    CHECK(dijun_sla_fsm_get_status(fsm, 16300ULL, &st) == 0);
    CHECK(st.sleep_wake_alerts == 1ULL && st.early_wake_events == 1ULL);

    /* Missing kernel module -> Fail-Closed DEGRADED with exact errno */
    mctx.resolve_err = -EPROTONOSUPPORT;
    mctx.sla_err = -ENOENT;
    CHECK(dijun_sla_fsm_set_screen(fsm, false, 20000ULL) == -EPROTONOSUPPORT);
    CHECK(dijun_sla_fsm_get_status(fsm, 21000ULL, &st) == 0);
    CHECK(st.state == DIJUN_SLA_STATE_DEGRADED);
    CHECK(st.last_miicmp_err == -EPROTONOSUPPORT);
    CHECK(st.last_minet_err == -EPROTONOSUPPORT);
    CHECK(st.last_miwill_err == -EPROTONOSUPPORT);
    CHECK(st.last_sla_err == -ENOENT);
    CHECK(st.icmp_guard_active == 0);

    /* Real default netlink transport on missing family fails closed */
    dijun_sla_nl_transport_t real_tp;
    CHECK(dijun_sla_nl_default_transport(&real_tp) == 0);
    uint16_t dummy_id = 0;
    int rrc = real_tp.genl_resolve(real_tp.ctx, "dijun_no_such_fam", &dummy_id);
    CHECK(rrc < 0);

    /* Multi-thread TSan stress */
    mctx.resolve_err = 0;
    mctx.sla_err = 0;
    pthread_t th[8];
    stress_args_t args[8];
    for (int i = 0; i < 8; i++) {
        args[i].fsm = fsm;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, fsm_stress_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
    }

    dijun_sla_fsm_destroy(fsm);
    pthread_mutex_destroy(&mctx.mu);
}

/* ---- 3. Path, symlink, FIFO, dir, JSON & NULL-pointer tests ---- */
static void test_path_json_and_nulls(const char *base_dir)
{
    /* NULL & bounds matrix */
    size_t out_len = 99;
    int32_t st = 0;
    CHECK(dijun_sla_read_file_safe(NULL, false, NULL, 0, &out_len) == -EINVAL);
    CHECK(dijun_sla_read_file_safe("/etc/hosts", false, NULL, 16, &out_len) == -EINVAL);
    CHECK(dijun_sla_write_file_safe("/etc/hosts", false, NULL, 4) == -EINVAL);
    CHECK(dijun_sla_uds_client_call("/a/b", DIJUN_SLA_CMD_PING, NULL, 4, 100, &st, NULL, 0, NULL) == -EINVAL);
    CHECK(dijun_sla_uds_client_call("/a/b", DIJUN_SLA_CMD_PING, NULL, 0, 100, &st, NULL, 16, NULL) == -EINVAL);
    CHECK(dijun_sla_uds_encode_frame(1, 0, 1, NULL, 4, (uint8_t[64]){0}, 64, &out_len) == -EINVAL);
    CHECK(dijun_sla_uds_create(NULL, NULL) == NULL);

    /* Path validation matrix */
    CHECK(dijun_sla_validate_path("//bad/path", false) < 0);
    CHECK(dijun_sla_validate_path("/a/./b", false) < 0);
    CHECK(dijun_sla_validate_path("/a/../b", false) < 0);
    CHECK(dijun_sla_validate_path("/a/b/", false) < 0);
    CHECK(dijun_sla_validate_path("rel/path", false) < 0);
    CHECK(dijun_sla_validate_path("/a/b\nc", false) < 0);
    CHECK(dijun_sla_validate_path("/proc/self/fd/0", true) < 0);
    CHECK(dijun_sla_validate_path("/proc/1234/fd/3", true) < 0);
    CHECK(dijun_sla_validate_path("/proc/sla/fd", true) < 0);
    CHECK(dijun_sla_validate_path("/proc/net/dev", true) < 0);
    CHECK(dijun_sla_validate_path("/proc/sla/config", false) < 0);
    CHECK(dijun_sla_validate_path("/proc/sla/config", true) == 0);

    /* Symlink intermediate dir, FIFO non-hang, directory Fail-Closed */
    char real_sub[DIJUN_NET_SLA_MAX_PATH], link_sub[DIJUN_NET_SLA_MAX_PATH];
    char target_file[DIJUN_NET_SLA_MAX_PATH], via_link[DIJUN_NET_SLA_MAX_PATH];
    char fifo_path[DIJUN_NET_SLA_MAX_PATH], leaf_link[DIJUN_NET_SLA_MAX_PATH];
    snprintf(real_sub, sizeof(real_sub), "%s/real", base_dir);
    snprintf(link_sub, sizeof(link_sub), "%s/symdir", base_dir);
    snprintf(target_file, sizeof(target_file), "%s/data.txt", real_sub);
    snprintf(via_link, sizeof(via_link), "%s/data.txt", link_sub);
    snprintf(fifo_path, sizeof(fifo_path), "%s/pipe", base_dir);
    snprintf(leaf_link, sizeof(leaf_link), "%s/leafsym", base_dir);

    CHECK(mkdir(real_sub, 0700) == 0);
    int fd = open(target_file, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    if (fd >= 0) {
        CHECK(write(fd, "ok", 2) == 2);
        close(fd);
    }
    CHECK(symlink(real_sub, link_sub) == 0);
    CHECK(symlink(target_file, leaf_link) == 0);
    CHECK(mkfifo(fifo_path, 0600) == 0);

    uint8_t buf[64];
    CHECK(dijun_sla_read_file_safe(target_file, false, buf, sizeof(buf), &out_len) == 0 && out_len == 2);
    int rc_sym_r = dijun_sla_read_file_safe(via_link, false, buf, sizeof(buf), &out_len);
    CHECK(rc_sym_r == -ELOOP || rc_sym_r == -ENOTDIR);
    CHECK(dijun_sla_read_file_safe(leaf_link, false, buf, sizeof(buf), &out_len) == -ELOOP);
    CHECK(dijun_sla_read_file_safe(real_sub, false, buf, sizeof(buf), &out_len) == -EISDIR);
    CHECK(dijun_sla_read_file_safe(fifo_path, false, buf, sizeof(buf), &out_len) == -EINVAL);
    int rc_sym_w = dijun_sla_write_file_safe(via_link, false, (const uint8_t *)"x", 1);
    CHECK(rc_sym_w == -ELOOP || rc_sym_w == -ENOTDIR);
    CHECK(dijun_sla_write_file_safe(fifo_path, false, (const uint8_t *)"x", 1) < 0);
    int rc_sym_c = dijun_sla_uds_client_call(via_link, DIJUN_SLA_CMD_PING, NULL, 0,
                                             100, &st, NULL, 0, NULL);
    CHECK(rc_sym_c == -ELOOP || rc_sym_c == -ENOTDIR);

    /* JSON parser strictness + P1-1 forbidden sla_proc_dir + gw_addr MAC validation */
    dijun_sla_policy_t pol;
    const char *good_json =
        "{\"enabled\":false,\"miwill_mode\":\"redudancy\",\"gw_addr\":\"00:11:22:33:44:55\","
        "\"game_uids\":[10042],\"sla_ports\":[80,443]}";
    CHECK(dijun_sla_policy_parse_json(good_json, strlen(good_json), &pol) == 0);
    CHECK(pol.game_uid_cnt == 1 && pol.game_uids[0] == 10042U && pol.has_gw_addr == 1U);

    const char *bad_jsons[] = {
        "{\"miwill_mode\":\"redundancy\"}",
        "{\"enabled\":true,\"enabled\":false}",
        "{\"unknown\":1}",
        "{\"game_uids\":[0]}",
        "{\"sla_ports\":[70000]}",
        "{\"port_5g\":\"wlan0\\n\"}",
        "{\"enabled\":false} extra",
        "{\"gw_addr\":\"00:00:00:00:00:00\"}",
        "{\"gw_addr\":\"ff:ff:ff:ff:ff:ff\"}",
        "{\"gw_addr\":\"01:11:22:33:44:55\"}",
        "{\"sla_proc_dir\":\"/dev/tee0\"}",
        "{\"sla_proc_dir\":\"/dev/nxp-nci\"}",
        "{\"sla_proc_dir\":\"/persist\"}",
        "{\"sla_proc_dir\":\"/frp\"}",
        "{\"sla_proc_dir\":\"/sys/devices/system/cpu/cpu0/cpufreq\"}",
        "{\"sla_proc_dir\":\"/sys/class/thermal/cooling_device0\"}",
    };
    for (size_t i = 0; i < sizeof(bad_jsons) / sizeof(bad_jsons[0]); i++) {
        CHECK(dijun_sla_policy_parse_json(bad_jsons[i], strlen(bad_jsons[i]), &pol) < 0);
    }

    /* P1-1: fsm_create & default_sla_write/read refuse non-/proc/sla */
    dijun_sla_policy_init_default(&pol);
    snprintf(pol.sla_proc_dir, sizeof(pol.sla_proc_dir), "%s", real_sub);
    CHECK(dijun_sla_fsm_create(&pol, NULL, 1000ULL) == NULL);
    dijun_sla_nl_transport_t real_tp;
    CHECK(dijun_sla_nl_default_transport(&real_tp) == 0);
    CHECK(real_tp.sla_write(NULL, real_sub, "enable=1", 8) == -EPERM);
    uint64_t dummy_u64 = 0;
    CHECK(real_tp.sla_read_u64(NULL, real_sub, "wlan0_stats", &dummy_u64) == -EPERM);

    /* P1-2: timeout_ms clamp prevents poll(-1) hang */
    CHECK(dijun_sla_clamp_timeout_ms(0U) == 1000U);
    CHECK(dijun_sla_clamp_timeout_ms(0x80000000U) == 60000U);
    CHECK(dijun_sla_clamp_timeout_ms(UINT32_MAX) == 60000U);
    CHECK(dijun_sla_uds_client_call(target_file, DIJUN_SLA_CMD_PING, NULL, 0,
                                    0x80000000U, &st, NULL, 0, NULL) == -EINVAL);
}

/* ---- 4. UDS Slowloris, SIGTERM/stop_pipe <50ms, SO_PEERCRED, perms, fd_delta=0 ---- */
static void *server_thread_fn(void *arg)
{
    dijun_sla_uds_server_t *srv = (dijun_sla_uds_server_t *)arg;
    (void)dijun_sla_uds_run(srv);
    return NULL;
}

static int connect_raw_uds(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void wait_server_ready(const char *sock_path)
{
    for (int i = 0; i < 50; i++) {
        int32_t st = -1;
        uint8_t resp[16];
        size_t rlen = 0;
        if (dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_PING, NULL, 0,
                                      100, &st, resp, sizeof(resp), &rlen) == 0 && st == 0) {
            return;
        }
        usleep(5000);
    }
}

typedef struct race_ctx {
    const dijun_sla_uds_cfg_t *cfg;
    dijun_sla_fsm_t *fsm;
    dijun_sla_uds_server_t *srv;
    pthread_barrier_t *bar;
} race_ctx_t;

static void *create_race_worker(void *arg)
{
    race_ctx_t *rc = (race_ctx_t *)arg;
    pthread_barrier_wait(rc->bar);
    rc->srv = dijun_sla_uds_create(rc->cfg, rc->fsm);
    return NULL;
}

static void test_uds_security_and_slowloris(const char *base_dir)
{
    int fd_before = count_open_fds();
    mock_nl_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mu, NULL);
    dijun_sla_nl_transport_t tp = {
        .ctx = &mctx,
        .genl_resolve = mock_resolve,
        .genl_transact = mock_transact,
        .sla_write = mock_sla_write,
        .sla_read_u64 = NULL
    };

    dijun_sla_policy_t pol;
    dijun_sla_policy_init_default(&pol);
    pol.enabled = 1;

    char sock_path[DIJUN_NET_SLA_MAX_PATH];
    snprintf(sock_path, sizeof(sock_path), "%s/n.sock", base_dir);

    /* Symlink intermediate dir rejected by UDS bind */
    char sym_sock[DIJUN_NET_SLA_MAX_PATH];
    snprintf(sym_sock, sizeof(sym_sock), "%s/symdir/bad.sock", base_dir);
    dijun_sla_fsm_t *fsm = dijun_sla_fsm_create(&pol, &tp, dijun_sla_now_monotonic_ns());
    dijun_sla_uds_cfg_t bad_cfg;
    memset(&bad_cfg, 0, sizeof(bad_cfg));
    snprintf(bad_cfg.sock_path, sizeof(bad_cfg.sock_path), "%s", sym_sock);
    bad_cfg.sock_mode = 0600;
    bad_cfg.admin_uid = geteuid();
    CHECK(dijun_sla_uds_create(&bad_cfg, fsm) == NULL);

    /* Verify exact 0666 mode without global umask() mutation */
    dijun_sla_uds_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sock_path, sizeof(cfg.sock_path), "%s", sock_path);
    cfg.sock_mode = 0666;
    cfg.admin_uid = geteuid();
    cfg.client_idle_timeout_ms = 1500U;
    cfg.max_poll_wait_ms = 50U;
    dijun_sla_uds_server_t *srv = dijun_sla_uds_create(&cfg, fsm);
    CHECK(srv != NULL);
    struct stat sst;
    CHECK(lstat(sock_path, &sst) == 0 && (sst.st_mode & 0777) == 0666);
    dijun_sla_uds_destroy(srv);

    /* Verify exact 0600 mode */
    cfg.sock_mode = 0600;
    srv = dijun_sla_uds_create(&cfg, fsm);
    CHECK(srv != NULL);
    CHECK(lstat(sock_path, &sst) == 0 && (sst.st_mode & 0777) == 0600);

    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0);
    /* P2-2: Ready warmup barrier before timing Slowloris ping latency */
    wait_server_ready(sock_path);

    /* P0-2: verify loser's bind() failure / destroy() never unlinks live winner socket */
    CHECK(dijun_sla_uds_create(&cfg, fsm) == NULL);
    CHECK(lstat(sock_path, &sst) == 0 && S_ISSOCK(sst.st_mode));

    /* 5 Slowloris clients sending valid magic prefix 'A','L','S','N' (held open!) */
    int slow[5];
    for (int i = 0; i < 5; i++) {
        slow[i] = connect_raw_uds(sock_path);
        CHECK(slow[i] >= 0);
        if (slow[i] >= 0) {
            static const uint8_t hdr_part[4] = { 0x41, 0x4C, 0x53, 0x4E };
            CHECK(send(slow[i], hdr_part, sizeof(hdr_part), MSG_NOSIGNAL) == 4);
        }
    }

    /* Ping latency under 5 Slowloris clients MUST be < 20ms */
    uint64_t t0 = dijun_sla_now_monotonic_ns();
    int32_t status = -1;
    uint8_t resp[256];
    size_t rlen = 0;
    CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_PING, NULL, 0,
                                    500, &status, resp, sizeof(resp), &rlen) == 0);
    uint64_t t1 = dijun_sla_now_monotonic_ns();
    uint64_t ping_ms = (t1 - t0) / 1000000ULL;
    int under_strace = (getenv("DIJUN_UNDER_STRACE") != NULL);
    fprintf(stderr, "[METRIC] slowloris5_ping_ms=%llu\n", (unsigned long long)ping_ms);
    CHECK(status == 0 && rlen == 4 && memcmp(resp, "PONG", 4) == 0);
    if (!under_strace) {
        CHECK(ping_ms < 20ULL);
    }

    /* Client call against a queued partial frame + immediate stop_pipe < 50ms, 0 bytes post-stop */
    uint64_t s0 = dijun_sla_now_monotonic_ns();
    CHECK(dijun_sla_uds_request_stop(srv) == 0);
    pthread_join(sth, NULL);
    uint64_t s1 = dijun_sla_now_monotonic_ns();
    uint64_t stop_ms = (s1 - s0) / 1000000ULL;
    fprintf(stderr, "[METRIC] stop_pipe_exit_ms=%llu\n", (unsigned long long)stop_ms);
    if (!under_strace) {
        CHECK(stop_ms < 50ULL);
    }

    /* Ensure zero bytes returned on all 5 Slowloris sockets after stop */
    for (int i = 0; i < 5; i++) {
        if (slow[i] >= 0) {
            struct pollfd p = { .fd = slow[i], .events = POLLIN, .revents = 0 };
            uint8_t junk[16];
            int pr = poll(&p, 1, 10);
            if (pr > 0) {
                ssize_t n = recv(slow[i], junk, sizeof(junk), MSG_DONTWAIT);
                CHECK(n == 0); /* EOF only, zero response bytes */
            }
            close(slow[i]);
        }
    }
    dijun_sla_uds_destroy(srv);

    /* SO_PEERCRED: simulate unprivileged caller when admin_uid != geteuid() */
    if (geteuid() != 0) {
        cfg.admin_uid = geteuid() + 1000U;
        srv = dijun_sla_uds_create(&cfg, fsm);
        CHECK(srv != NULL);
        CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0);

        /* Unprivileged PING and STATUS allowed */
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_PING, NULL, 0,
                                        500, &status, resp, sizeof(resp), &rlen) == 0);
        CHECK(status == 0);
        /* P0-3: single non-privileged UID capped at 4 slots (16 attempts cannot exhaust pool) */
        int flood[16];
        for (int i = 0; i < 16; i++) {
            flood[i] = connect_raw_uds(sock_path);
            if (flood[i] >= 0) {
                static const uint8_t hdr_part[4] = { 0x41, 0x4C, 0x53, 0x4E };
                (void)send(flood[i], hdr_part, sizeof(hdr_part), MSG_NOSIGNAL);
            }
        }
        usleep(20000);
        int alive = 0;
        for (int i = 0; i < 16; i++) {
            if (flood[i] >= 0) {
                uint8_t jb = 0;
                ssize_t rn = recv(flood[i], &jb, 1, MSG_DONTWAIT);
                if (rn < 0 && errno == EAGAIN) alive++;
                close(flood[i]);
            }
        }
        CHECK(alive <= 4);
        dijun_sla_status_snapshot_t snap;
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_STATUS, NULL, 0,
                                        500, &status, (uint8_t *)&snap, sizeof(snap), &rlen) == 0);
        CHECK(status == 0 && rlen == sizeof(snap));

        /* Privileged commands MUST return -EACCES (even with 0 payload spoofing root) */
        uint8_t z1 = 0;
        uint8_t z4[4] = { 0, 0, 0, 0 };
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_SET_SCREEN, &z1, 1,
                                        500, &status, NULL, 0, NULL) == 0 && status == -EACCES);
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_GAME_ADD, z4, 4,
                                        500, &status, NULL, 0, NULL) == 0 && status == -EACCES);
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_SET_DUAL_LINK, &z1, 1,
                                        500, &status, NULL, 0, NULL) == 0 && status == -EACCES);
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_RESET, NULL, 0,
                                        500, &status, NULL, 0, NULL) == 0 && status == -EACCES);
        CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_SHUTDOWN, NULL, 0,
                                        500, &status, NULL, 0, NULL) == 0 && status == -EACCES);

        CHECK(dijun_sla_uds_request_stop(srv) == 0);
        pthread_join(sth, NULL);
        dijun_sla_uds_destroy(srv);
    }

    /* P0-2: 100-round 2-thread concurrent dijun_sla_uds_create() race */
    int both_won = 0, vanished = 0, one_won = 0;
    for (int r = 0; r < 100; r++) {
        char rpath[DIJUN_NET_SLA_MAX_PATH];
        snprintf(rpath, sizeof(rpath), "%s/race_%d.sock", base_dir, r);
        dijun_sla_uds_cfg_t rcfg = cfg;
        snprintf(rcfg.sock_path, sizeof(rcfg.sock_path), "%s", rpath);
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, 2);
        race_ctx_t w0 = { .cfg = &rcfg, .fsm = fsm, .srv = NULL, .bar = &bar };
        race_ctx_t w1 = { .cfg = &rcfg, .fsm = fsm, .srv = NULL, .bar = &bar };
        pthread_t t_a, t_b;
        CHECK(pthread_create(&t_a, NULL, create_race_worker, &w0) == 0);
        CHECK(pthread_create(&t_b, NULL, create_race_worker, &w1) == 0);
        pthread_join(t_a, NULL);
        pthread_join(t_b, NULL);
        pthread_barrier_destroy(&bar);

        if (w0.srv && w1.srv) {
            both_won++;
        } else if (w0.srv || w1.srv) {
            one_won++;
            struct stat rs;
            if (lstat(rpath, &rs) != 0 || !S_ISSOCK(rs.st_mode)) {
                vanished++;
            }
        }
        dijun_sla_uds_destroy(w0.srv);
        dijun_sla_uds_destroy(w1.srv);
    }
    fprintf(stderr, "[METRIC] race100 one_won=%d both_won=%d vanished=%d\n",
            one_won, both_won, vanished);
    CHECK(both_won == 0 && vanished == 0 && one_won == 100);

    /* P1-6: Attached Netlink multicast listener updates FSM counters inside poll() */
    int sp[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0);
    srv = dijun_sla_uds_create(&cfg, fsm);
    CHECK(srv != NULL);
    CHECK(dijun_sla_uds_attach_nl_fd(srv, sp[0], DIJUN_SLA_NL_LISTEN_MIICMP) == 0);
    CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0);
    wait_server_ready(sock_path);
    uint8_t mc_buf[256], mc_attrs[128];
    size_t mc_aoff = 0;
    uint16_t mc_port = 5353;
    mc_aoff = append_nla(mc_attrs, mc_aoff, DIJUN_MIICMP_ATTR_PORT, &mc_port, 2);
    mc_aoff = append_nla(mc_attrs, mc_aoff, DIJUN_MIICMP_ATTR_IP, "10.0.0.1", 8);
    mc_aoff = append_nla(mc_attrs, mc_aoff, DIJUN_MIICMP_ATTR_INTERFACE, "wlan0", 5);
    size_t mc_len = build_raw_genl(mc_buf, sizeof(mc_buf), 0x21,
                                   DIJUN_MIICMP_EVENT_ICMP_UNREACH, 1, mc_attrs, mc_aoff);
    CHECK(send(sp[1], mc_buf, mc_len, MSG_NOSIGNAL) == (ssize_t)mc_len);
    usleep(15000);
    dijun_sla_status_snapshot_t mc_st;
    CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_STATUS, NULL, 0,
                                    500, &status, (uint8_t *)&mc_st, sizeof(mc_st), &rlen) == 0);
    CHECK(status == 0 && mc_st.icmp_unreach_events >= 1ULL);
    CHECK(dijun_sla_uds_request_stop(srv) == 0);
    pthread_join(sth, NULL);
    dijun_sla_uds_destroy(srv); /* closes sp[0] */
    close(sp[1]);

    /* Privileged caller SHUTDOWN test */
    cfg.admin_uid = geteuid();
    srv = dijun_sla_uds_create(&cfg, fsm);
    CHECK(srv != NULL);
    CHECK(pthread_create(&sth, NULL, server_thread_fn, srv) == 0);
    uint8_t sc_off = 0;
    CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_SET_SCREEN, &sc_off, 1,
                                    500, &status, NULL, 0, NULL) == 0 && status == 0);
    CHECK(dijun_sla_uds_client_call(sock_path, DIJUN_SLA_CMD_SHUTDOWN, NULL, 0,
                                    500, &status, NULL, 0, NULL) == 0 && status == 0);
    pthread_join(sth, NULL);
    dijun_sla_uds_destroy(srv);

    dijun_sla_fsm_destroy(fsm);
    pthread_mutex_destroy(&mctx.mu);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    fprintf(stderr, "[METRIC] fd_before=%d fd_after=%d fd_delta=%d\n", fd_before, fd_after, fd_delta);
    CHECK(fd_delta == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <temp_test_dir>\n", argv[0]);
        return 2;
    }
    const char *base_dir = argv[1];
    test_netlink_codecs();
    test_fsm_and_clock();
    test_path_json_and_nulls(base_dir);
    test_uds_security_and_slowloris(base_dir);
    if (g_failures != 0) {
        fprintf(stderr, "TEST_NET_SLA_GUARD=FAIL failures=%d\n", g_failures);
        return 1;
    }
    printf("TEST_NET_SLA_GUARD=PASS\n");
    return 0;
}
