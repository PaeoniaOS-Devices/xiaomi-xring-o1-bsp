/* SPDX-License-Identifier: Apache-2.0
 * test_bt_finder_beacon.c - Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan) test suite
 * for Wave H2-B B-8 MT6639 powered-off BLE finder beacon controller.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bt_finder_beacon.h"

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static uint64_t mono_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void *stop_race_worker(void *arg)
{
    dijun_btf_ctx_t *c = (dijun_btf_ctx_t *)arg;
    for (int i = 0; i < 10; ++i) {
        dijun_btf_server_request_stop(c);
    }
    return NULL;
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

/* Log capture buffer for zero plaintext secret leak check */
typedef struct {
    pthread_mutex_t lock;
    char buf[32768];
    size_t len;
} log_cap_t;

static void cap_log_fn(void *ctx, const char *line)
{
    log_cap_t *c = (log_cap_t *)ctx;
    if (!c || !line) return;
    pthread_mutex_lock(&c->lock);
    size_t n = strlen(line);
    if (c->len + n + 2U < sizeof(c->buf)) {
        memcpy(c->buf + c->len, line, n);
        c->len += n;
        c->buf[c->len++] = '\n';
        c->buf[c->len] = '\0';
    }
    pthread_mutex_unlock(&c->lock);
}

typedef struct {
    pthread_mutex_t lock;
    uint64_t now_ms;
} mock_clock_t;

static uint64_t mock_clock_now(void *ctx)
{
    mock_clock_t *m = (mock_clock_t *)ctx;
    pthread_mutex_lock(&m->lock);
    uint64_t v = m->now_ms;
    pthread_mutex_unlock(&m->lock);
    return v;
}

typedef struct {
    pthread_mutex_t lock;
    int fail_on_call; /* 0 = never fail, >0 = fail on Nth exchange */
    int return_status; /* HCI ACK status byte */
    int send_bad_opcode;
    int send_short_evt;
    int call_count;
    int set_params_seen;
    int load_eid_seen;
    int commit_seen;
    int clear_seen;
    uint16_t expected_opcode;
    uint8_t sub_set_params;
    uint8_t sub_load_eid;
    uint8_t sub_commit;
    uint8_t sub_clear;
} mock_hci_t;

static int mock_hci_exchange(void *ctx,
                             const uint8_t *cmd,
                             size_t cmd_len,
                             uint8_t *evt_buf,
                             size_t evt_cap,
                             size_t *evt_len_out,
                             uint32_t timeout_ms)
{
    (void)timeout_ms;
    mock_hci_t *h = (mock_hci_t *)ctx;
    pthread_mutex_lock(&h->lock);
    h->call_count++;
    int call_no = h->call_count;
    if (cmd_len < 5U || cmd[0] != 0x01U || evt_cap < 7U) {
        pthread_mutex_unlock(&h->lock);
        return DIJUN_BTF_ERR_BADMSG;
    }
    uint16_t op = (uint16_t)cmd[1] | ((uint16_t)cmd[2] << 8);
    uint8_t sub = cmd[4];
    if (sub == h->sub_set_params) h->set_params_seen++;
    else if (sub == h->sub_load_eid) h->load_eid_seen++;
    else if (sub == h->sub_commit) h->commit_seen++;
    else if (sub == h->sub_clear) h->clear_seen++;

    if (h->fail_on_call > 0 && call_no == h->fail_on_call) {
        pthread_mutex_unlock(&h->lock);
        return DIJUN_BTF_ERR_TIMEDOUT;
    }
    if (h->send_short_evt) {
        evt_buf[0] = 0x04U; evt_buf[1] = 0x0eU; evt_buf[2] = 0x02U;
        *evt_len_out = 3U;
        pthread_mutex_unlock(&h->lock);
        return 0;
    }
    uint16_t ack_op = h->send_bad_opcode ? (uint16_t)(op ^ 1U) : op;
    evt_buf[0] = 0x04U;
    evt_buf[1] = 0x0eU;
    evt_buf[2] = 0x04U;
    evt_buf[3] = 0x01U;
    evt_buf[4] = (uint8_t)(ack_op & 0xffU);
    evt_buf[5] = (uint8_t)((ack_op >> 8) & 0xffU);
    evt_buf[6] = (uint8_t)h->return_status;
    *evt_len_out = 7U;
    pthread_mutex_unlock(&h->lock);
    return 0;
}

typedef struct {
    uid_t uid;
    pid_t pid;
} mock_cred_t;

static int mock_get_peercred(void *ctx, int cfd, dijun_btf_peer_cred_t *out)
{
    (void)cfd;
    mock_cred_t *c = (mock_cred_t *)ctx;
    out->uid = c->uid;
    out->pid = c->pid;
    out->gid = c->uid;
    return 0;
}

typedef struct {
    unsigned long req;
    uint8_t buf[256];
    uint8_t mode_val;
} rec_stpbt_ioctl_t;

typedef struct {
    int open_cnt;
    int close_cnt;
    int ioctl_cnt;
    int fail_open_errno;
    int fail_ioctl_at;
    int last_fd;
    rec_stpbt_ioctl_t recs[16];
} mock_stpbt_t;

static int mock_stpbt_open(void *uc, const char *path, int flags)
{
    (void)path; (void)flags;
    mock_stpbt_t *m = (mock_stpbt_t *)uc;
    if (m->fail_open_errno != 0) {
        return m->fail_open_errno;
    }
    m->open_cnt++;
    m->last_fd = 42;
    return m->last_fd;
}

static int mock_stpbt_ioctl(void *uc, int fd, unsigned long req, void *arg)
{
    mock_stpbt_t *m = (mock_stpbt_t *)uc;
    if (fd != m->last_fd) {
        return -EBADF;
    }
    m->ioctl_cnt++;
    if (m->ioctl_cnt <= 16) {
        rec_stpbt_ioctl_t *r = &m->recs[m->ioctl_cnt - 1];
        memset(r, 0, sizeof(*r));
        r->req = req;
        if (req == DIJUN_BTF_MT6639_IOCTL_INTTRX && arg) {
            memcpy(r->buf, arg, 256U);
        } else if (req == DIJUN_BTF_MT6639_IOCTL_FINDER_MODE && arg) {
            r->mode_val = *(const uint8_t *)arg;
        }
    }
    if (m->fail_ioctl_at > 0 && m->ioctl_cnt == m->fail_ioctl_at) {
        return -EIO;
    }
    return 0;
}

static int mock_stpbt_close(void *uc, int fd)
{
    mock_stpbt_t *m = (mock_stpbt_t *)uc;
    if (fd != m->last_fd) {
        return -EBADF;
    }
    m->close_cnt++;
    m->last_fd = -1;
    return 0;
}

static int bytes_all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0U; i < n; ++i) {
        if (p[i] != 0U) return 0;
    }
    return 1;
}

static void init_synthetic_verified_profile(dijun_btf_hci_profile_t *p)
{
    memset(p, 0, sizeof(*p));
    p->opcode = 0xfe77U; /* Strictly synthetic test-only opcode (not real MT6639 firmware) */
    p->subcmd_set_params = 0x01U;
    p->subcmd_load_eid   = 0x02U;
    p->subcmd_commit     = 0x03U;
    p->subcmd_clear      = 0x04U;
    p->subcmd_query      = 0x05U;
    p->verified_from_binary = 1U;
    snprintf(p->provenance, sizeof(p->provenance), "HOST_UNIT_TEST_SYNTHETIC_ONLY");
}

static void make_valid_slot(dijun_btf_slot_t *s, uint32_t seq, uint8_t seed, uint8_t plen)
{
    memset(s, 0, sizeof(*s));
    s->seq_index = seq;
    s->sealed = 1U;
    s->payload_len = plen;
    s->digest_len = DIJUN_BTF_DIGEST_LEN;
    for (uint8_t i = 0U; i < plen; ++i) {
        s->payload[i] = (uint8_t)(0x41U + ((seed + i * 7U) & 0x3fU));
    }
    (void)dijun_btf_compute_slot_digest(seq, 1U, s->payload, plen, s->digest);
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out, int upper)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    for (size_t i = 0U; i < n; ++i) {
        out[i * 2U]      = digits[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = digits[in[i] & 0x0fU];
    }
    out[n * 2U] = '\0';
}

static int buf_contains_secret(const char *hay, size_t hay_len, const dijun_btf_slot_t *slot)
{
    char hex_lo[DIJUN_BTF_EID_MAX_LEN * 2U + 1U];
    char hex_hi[DIJUN_BTF_EID_MAX_LEN * 2U + 1U];
    bytes_to_hex(slot->payload, slot->payload_len, hex_lo, 0);
    bytes_to_hex(slot->payload, slot->payload_len, hex_hi, 1);
    if (strstr(hay, hex_lo) != NULL || strstr(hay, hex_hi) != NULL) return 1;
    /* Also check first 8 hex chars (4 bytes) prefix leak */
    hex_lo[8] = '\0'; hex_hi[8] = '\0';
    if (strstr(hay, hex_lo) != NULL || strstr(hay, hex_hi) != NULL) return 1;
    /* Raw bytes */
    if (hay_len >= 6U) {
        for (size_t i = 0U; i + 6U <= hay_len; ++i) {
            if (memcmp(hay + i, slot->payload, 6U) == 0) return 1;
        }
    }
    return 0;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

typedef struct {
    dijun_btf_ctx_t *ctx;
} srv_arg_t;

static void *srv_thread_fn(void *arg)
{
    srv_arg_t *sa = (srv_arg_t *)arg;
    (void)dijun_btf_server_run(sa->ctx);
    return NULL;
}

typedef struct {
    dijun_btf_ctx_t *ctx;
    int tid;
    dijun_btf_slot_t slot;
} stress_arg_t;

static void *stress_worker(void *arg)
{
    stress_arg_t *wa = (stress_arg_t *)arg;
    dijun_btf_status_t st;
    dijun_btf_audit_entry_t aud[DIJUN_BTF_AUDIT_CAP];
    size_t acnt = 0U;
    for (int i = 0; i < 60; ++i) {
        (void)dijun_btf_get_status(wa->ctx, &st);
        (void)dijun_btf_get_audit(wa->ctx, aud, DIJUN_BTF_AUDIT_CAP, &acnt);
        if ((wa->tid + i) % 3 == 0) {
            (void)dijun_btf_load_slots(wa->ctx, &wa->slot, 1U, DIJUN_BTF_UID_SYSTEM);
        } else if ((wa->tid + i) % 5 == 0) {
            (void)dijun_btf_commit_pre_shutdown(wa->ctx, 50U, DIJUN_BTF_UID_SYSTEM);
        } else if ((wa->tid + i) % 7 == 0) {
            (void)dijun_btf_revoke(wa->ctx, DIJUN_BTF_UID_SYSTEM);
        } else {
            char rsp[1024];
            size_t rlen = 0U;
            static const char kReq[] = "{\"op\":\"status\"}";
            (void)dijun_btf_handle_json(wa->ctx, kReq, sizeof(kReq) - 1U,
                                        DIJUN_BTF_UID_SYSTEM, 1234, rsp, sizeof(rsp), &rlen, NULL);
        }
    }
    return NULL;
}

static int send_raw_frame(const char *sock_path, const uint8_t *raw, size_t raw_len)
{
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    if (raw_len > 0U) {
        (void)send(fd, raw, raw_len, MSG_NOSIGNAL);
    }
    uint8_t sink[256];
    (void)recv(fd, sink, sizeof(sink), 0);
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] == '\0') {
        fprintf(stderr, "usage: test_bt_finder_beacon <tmpdir> [policy_json]\n");
        return 2;
    }
    const char *tmpdir = argv[1];
    const char *repo_policy = (argc > 2) ? argv[2] : "bsp/peripherals/bt-finder-beacon/configs/bt_finder_beacon_policy.json";

    int fd_start = count_open_fds();
    CHECK(fd_start >= 0, "count_open_fds baseline");

    /* --- T1: Default state & policy file load --- */
    dijun_btf_policy_t pol;
    CHECK(dijun_btf_load_policy_file(repo_policy, &pol) == DIJUN_BTF_OK, "load repo default policy");
    CHECK(pol.enabled == 0U, "repo default enabled=false");
    CHECK(pol.hci_profile.verified_from_binary == 1U, "repo MT6639 profile verified");
    CHECK(pol.hci_profile.transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL, "repo transport MT6639");
    CHECK(pol.hci_profile.opcode == DIJUN_BTF_MT6639_OPCODE, "repo opcode 0xFD64");
    CHECK(pol.hci_profile.adv_disable_opcode == DIJUN_BTF_BLE_EXT_ADV_EN_OPCODE, "repo adv_disable 0x2039");
    CHECK(pol.hci_profile.subcmd_clear == 0U && pol.hci_profile.subcmd_query == 0U, "no fabricated clear/query");
    CHECK(pol.hci_profile.adv_header_len == 8U, "repo adv header 8B");

    log_cap_t logcap;
    memset(&logcap, 0, sizeof(logcap));
    pthread_mutex_init(&logcap.lock, NULL);

    mock_clock_t mclk;
    memset(&mclk, 0, sizeof(mclk));
    pthread_mutex_init(&mclk.lock, NULL);
    mclk.now_ms = 10000ULL;
    dijun_btf_clock_ops_t clk_ops = { .now_ms = mock_clock_now, .user_ctx = &mclk };

    dijun_btf_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.clock_ops = &clk_ops;
    cfg.log_fn = cap_log_fn;
    cfg.log_ctx = &logcap;

    dijun_btf_ctx_t *ctx = dijun_btf_create(&cfg, &pol);
    CHECK(ctx != NULL, "create default disabled ctx");
    dijun_btf_status_t st;
    CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK, "get_status");
    CHECK(st.state == DIJUN_BTF_STATE_DISABLED, "default state DISABLED");
    CHECK(st.staged_slot_count == 0U, "default staged_slots == 0");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_STATE,
          "commit refused while disabled");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "zero secrets in default ctx");
    dijun_btf_destroy(ctx);

    /* --- T2: Policy JSON hostile rejection --- */
    const char *bad_policies[] = {
        "{\"enabled\":true,\"enabled\":false}",
        "{\"unknown_key\":1}",
        "{\"enabled\":false",
        "{\"enabled\":false} trailing",
        "{\"forbid_persist_frp\":false}",
        "{\"forbid_anco\":false}",
        "{\"unlocked_bl_fail_closed\":false}",
        "{\"rotation_period_sec\":59}",
        "{\"rotation_period_sec\":86401}",
        "{\"rotation_period_sec\":0}",
        "{\"tx_power_dbm\":-21}",
        "{\"tx_power_dbm\":11}",
        "{\"adv_interval_ms\":99}",
        "{\"adv_interval_ms\":10001}",
        "{\"allowed_uids\":[]}",
        "{\"allowed_uids\":[4294967295]}",
        "{\"hci_profile\":{\"verified_from_binary\":false,\"opcode\":\"0xFE77\"}}",
        "{\"hci_profile\":{\"verified_from_binary\":true,\"opcode\":\"0x0C03\",\"subcmd_set_params\":1,\"subcmd_load_eid\":2,\"subcmd_commit\":3,\"subcmd_clear\":4,\"subcmd_query\":5,\"provenance\":\"x\"}}",
        "{\"hci_profile\":{\"verified_from_binary\":true,\"opcode\":\"0xFC72\",\"subcmd_set_params\":1,\"subcmd_load_eid\":2,\"subcmd_commit\":3,\"subcmd_clear\":4,\"subcmd_query\":5,\"provenance\":\"x\"}}",
        "{\"hci_profile\":{\"verified_from_binary\":true,\"transport_mode\":\"mt6639_stpbt_ioctl\",\"opcode\":\"0xFD64\",\"adv_disable_opcode\":\"0x2039\",\"subcmd_set_params\":4,\"subcmd_load_eid\":5,\"subcmd_set_header\":6,\"subcmd_commit\":1,\"subcmd_clear\":9,\"subcmd_query\":0,\"adv_header_hex\":\"0201061816aafe40\",\"provenance\":\"x\"}}",
        "{\"hci_profile\":{\"verified_from_binary\":true,\"transport_mode\":\"mt6639_stpbt_ioctl\",\"opcode\":\"0xFD64\",\"adv_disable_opcode\":\"0x2039\",\"subcmd_set_params\":4,\"subcmd_load_eid\":5,\"subcmd_set_header\":6,\"subcmd_commit\":1,\"subcmd_clear\":0,\"subcmd_query\":8,\"adv_header_hex\":\"0201061816aafe40\",\"provenance\":\"x\"}}",
        "{\"hci_profile\":{\"verified_from_binary\":true,\"transport_mode\":\"bogus\",\"opcode\":\"0xFD64\",\"provenance\":\"x\"}}",
    };
    for (size_t i = 0U; i < sizeof(bad_policies) / sizeof(bad_policies[0]); ++i) {
        dijun_btf_policy_t bp;
        CHECK(dijun_btf_parse_policy_json(bad_policies[i], strlen(bad_policies[i]), &bp) != DIJUN_BTF_OK,
              "reject hostile policy json");
    }
    const char nul_pol[] = "{\"enabled\":false}\0";
    CHECK(dijun_btf_parse_policy_json(nul_pol, sizeof(nul_pol), &pol) == DIJUN_BTF_ERR_BADMSG,
          "reject embedded NUL in policy JSON");

    /* --- T3: persist / frp / Unlocked-BL Fail-Closed path guardrail --- */
    const char *bad_paths[] = {
        "/dev/block/by-name/persist",
        "/dev/block/by-name/frp",
        "/dev/block/platform/e1a40000.dwc_ufs/by-name/PERSIST",
        "/dev/block/by-name/persist_a",
        "/dev/block/by-name/frp_bak",
        "/mnt/vendor/persist/bt_finder",
        "/persist/data",
        "/data/../mnt/vendor/persist/x",
        "/data//frp",
        "/data/frp.img",
        "/dev/rpmb0",
        "/dev/tee0",
        "/dev/nxp-nci",
        "/dev/block/by-name/xloader_a",
        "/dev/block/by-name/boot_logo_b",
        "/repo/WORKFLOW-STATE.md",
        "/anco/data/finder",
        "/data/vendor/mi_persist/x",
        "/mnt/vendor/nvpersist/x",
        "/data/frp2/x",
        "/proc/self/fd/3",
        "/proc/123/root/data",
        "relative/path.json",
        "/data/bad\nname",
        "",
        NULL,
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        CHECK(dijun_btf_validate_safe_path(bad_paths[i], 1) == DIJUN_BTF_ERR_PERM,
              "block forbidden persist/frp/redline path");
    }
    char overlong[DIJUN_BTF_MAX_PATH_BYTES + 16U];
    memset(overlong, 'a', sizeof(overlong) - 1U);
    overlong[0] = '/';
    overlong[sizeof(overlong) - 1U] = '\0';
    CHECK(dijun_btf_validate_safe_path(overlong, 1) == DIJUN_BTF_ERR_PERM, "reject overlong path");

    /* --- T4: HCI profile validation & frame codec --- */
    dijun_btf_hci_profile_t unv;
    dijun_btf_hci_profile_init_unverified(&unv);
    uint8_t hframe[DIJUN_BTF_MAX_HCI_FRAME_LEN];
    size_t hlen = 0U;
    CHECK(dijun_btf_build_hci_cmd(&unv, DIJUN_BTF_HCI_OP_COMMIT, NULL, 0U, hframe, &hlen)
          == DIJUN_BTF_ERR_BACKEND_UNCFG, "unverified profile returns -ENOTSUP");

    dijun_btf_hci_profile_t prof;
    init_synthetic_verified_profile(&prof);
    CHECK(dijun_btf_validate_hci_profile(&prof) == DIJUN_BTF_OK, "synthetic profile valid");
    prof.opcode = 0xfd53U; CHECK(dijun_btf_validate_hci_profile(&prof) == DIJUN_BTF_ERR_PERM, "reject Google VSC");
    prof.opcode = 0xfd61U; CHECK(dijun_btf_validate_hci_profile(&prof) == DIJUN_BTF_ERR_PERM, "reject Huawei 0xFD61");
    prof.opcode = 0xfc6fU; CHECK(dijun_btf_validate_hci_profile(&prof) == DIJUN_BTF_ERR_PERM, "reject MTK WMT 0xFC6F");
    prof.opcode = 0xfe77U; prof.subcmd_commit = prof.subcmd_clear;
    CHECK(dijun_btf_validate_hci_profile(&prof) == DIJUN_BTF_ERR_INVAL, "reject dup subcmds");

    init_synthetic_verified_profile(&prof);
    uint8_t ack_cc[7] = { 0x04U, 0x0eU, 0x04U, 0x01U, 0x77U, 0xfeU, 0x00U };
    uint8_t ack_cs[7] = { 0x04U, 0x0fU, 0x04U, 0x00U, 0x01U, 0x77U, 0xfeU };
    uint8_t ack_st = 0xffU;
    CHECK(dijun_btf_parse_hci_ack(ack_cc, sizeof(ack_cc), 0xfe77U, &ack_st) == 0 && ack_st == 0U, "parse CC ack");
    CHECK(dijun_btf_parse_hci_ack(ack_cs, sizeof(ack_cs), 0xfe77U, &ack_st) == 0 && ack_st == 0U, "parse CS ack");
    CHECK(dijun_btf_parse_hci_ack(ack_cc, 6U, 0xfe77U, &ack_st) == DIJUN_BTF_ERR_BADMSG, "reject truncated ack");
    CHECK(dijun_btf_parse_hci_ack(ack_cc, sizeof(ack_cc), 0xfe78U, &ack_st) == DIJUN_BTF_ERR_BADMSG, "reject wrong op");

    /* --- T5 & T6 & T9: Full lifecycle, malformed slots, zeroization & zero leak --- */
    mock_hci_t mhci;
    memset(&mhci, 0, sizeof(mhci));
    pthread_mutex_init(&mhci.lock, NULL);
    mhci.expected_opcode = prof.opcode;
    mhci.sub_set_params = prof.subcmd_set_params;
    mhci.sub_load_eid   = prof.subcmd_load_eid;
    mhci.sub_commit     = prof.subcmd_commit;
    mhci.sub_clear      = prof.subcmd_clear;
    dijun_btf_hci_ops_t hci_ops = { .exchange_cmd = mock_hci_exchange, .user_ctx = &mhci };

    dijun_btf_policy_t pol_unv;
    dijun_btf_policy_init_default(&pol_unv);
    pol_unv.enabled = 1U;
    cfg.hci_ops = &hci_ops;
    ctx = dijun_btf_create(&cfg, &pol_unv);
    CHECK(ctx != NULL, "create enabled unverified ctx");
    dijun_btf_slot_t slot0, slot1;
    make_valid_slot(&slot0, 0U, 11U, 20U);
    make_valid_slot(&slot1, 1U, 29U, 32U);
    dijun_btf_slot_t pair[2] = { slot0, slot1 };
    CHECK(dijun_btf_load_slots(ctx, pair, 2U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "load valid slots");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) > 0U, "slots staged in RAM before commit");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 15U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_BACKEND_UNCFG,
          "unverified backend refuses commit (-ENOTSUP)");
    CHECK(dijun_btf_revoke(ctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "revoke wipes RAM");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "zero secrets after revoke");
    dijun_btf_destroy(ctx);

    dijun_btf_policy_t pol_v;
    dijun_btf_policy_init_default(&pol_v);
    pol_v.enabled = 1U;
    pol_v.hci_profile = prof;
    ctx = dijun_btf_create(&cfg, &pol_v);
    CHECK(ctx != NULL, "create verified ctx");

    /* Malformed slot tests */
    dijun_btf_slot_t bad = slot0;
    bad.payload_len = 19U;
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE, "reject 19B EID");
    bad = slot0; bad.payload_len = 33U;
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE, "reject 33B EID");
    bad = slot0; bad.sealed = 0U;
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_PERM, "reject unsealed slot");
    bad = slot0; bad.digest[0] ^= 1U;
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_BADMSG, "reject tampered digest");
    bad = slot0; memset(bad.payload, 0, bad.payload_len);
    (void)dijun_btf_compute_slot_digest(0U, 1U, bad.payload, bad.payload_len, bad.digest);
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_BADMSG, "reject all-zero EID");
    bad = slot0; memset(bad.payload, 0xff, bad.payload_len);
    (void)dijun_btf_compute_slot_digest(0U, 1U, bad.payload, bad.payload_len, bad.digest);
    CHECK(dijun_btf_load_slots(ctx, &bad, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_BADMSG, "reject all-FF EID");
    dijun_btf_slot_t dup_pair[2] = { slot0, slot0 };
    CHECK(dijun_btf_load_slots(ctx, dup_pair, 2U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_INVAL, "reject dup seq");
    CHECK(dijun_btf_load_slots(ctx, pair, DIJUN_BTF_MAX_SLOTS + 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE,
          "reject >32 slots");

    /* Valid full commit + immediate RAM erase + double-commit block */
    CHECK(dijun_btf_load_slots(ctx, pair, 2U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "load pair");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 101U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE, "reject batt > 100");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 2U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE, "reject batt < reserve (2<3)");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 3U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "commit at batt == reserve ok");
    CHECK(mhci.set_params_seen == 1 && mhci.load_eid_seen == 2 && mhci.commit_seen == 1, "HCI seq verified");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "RAM wiped immediately after commit");
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_STATE, "reject double commit");
    /* P1-2: ARMED_SHUTDOWN rejects configure(enabled=false) to prevent skipping HCI_OP_CLEAR */
    {
        dijun_btf_policy_t pol_dis = pol_v;
        pol_dis.enabled = 0U;
        CHECK(dijun_btf_configure(ctx, &pol_dis, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_STATE,
              "reject configure(enabled=false) while ARMED_SHUTDOWN");
        CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK &&
              st.state == DIJUN_BTF_STATE_ARMED_SHUTDOWN &&
              st.committed_slot_count == 2U, "ARMED state intact after rejected disable");
    }
    CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK && st.state == DIJUN_BTF_STATE_ARMED_SHUTDOWN, "ARMED state");
    CHECK(st.committed_slot_count == 2U && st.staged_slot_count == 0U, "committed=2 staged=0");
    CHECK(dijun_btf_boot_clear(ctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "boot_clear ok");
    CHECK(mhci.clear_seen == 1, "controller clear sent");
    CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK && st.state == DIJUN_BTF_STATE_REVOKED, "REVOKED state");

    /* Controller timeout mid-commit -> FAULT_FAIL_CLOSED + secret wipe + clear */
    CHECK(dijun_btf_configure(ctx, &pol_v, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "re-enable after revoke");
    CHECK(dijun_btf_load_slots(ctx, &slot0, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "reload slot0");
    pthread_mutex_lock(&mhci.lock);
    mhci.call_count = 0;
    mhci.fail_on_call = 2; /* fail on LOAD_EID */
    pthread_mutex_unlock(&mhci.lock);
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 40U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_TIMEDOUT,
          "mid-commit timeout returns error");
    CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK && st.state == DIJUN_BTF_STATE_FAULT_FAIL_CLOSED,
          "state FAULT_FAIL_CLOSED on HCI error");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "RAM wiped on commit fault");
    pthread_mutex_lock(&mhci.lock);
    mhci.fail_on_call = 0;
    pthread_mutex_unlock(&mhci.lock);
    CHECK(dijun_btf_boot_clear(ctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "boot_clear recovers fault");

    /* --- T7: Saturation arithmetic & monotonic clock rollback --- */
    CHECK(dijun_btf_sat_add_u64(UINT64_MAX - 5ULL, 100ULL) == UINT64_MAX, "sat_add clamp");
    CHECK(dijun_btf_sat_mul_u64(UINT64_MAX / 2ULL + 10ULL, 4ULL) == UINT64_MAX, "sat_mul clamp");
    CHECK(dijun_btf_configure(ctx, &pol_v, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "re-config before rollback");
    CHECK(dijun_btf_load_slots(ctx, &slot0, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "stage slot0 before rollback");
    pthread_mutex_lock(&mclk.lock);
    mclk.now_ms = 5000ULL; /* backwards from 10000 */
    pthread_mutex_unlock(&mclk.lock);
    CHECK(dijun_btf_commit_pre_shutdown(ctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_CLOCK,
          "clock rollback fails closed");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "RAM wiped on clock rollback");
    CHECK(dijun_btf_get_status(ctx, &st) == DIJUN_BTF_OK && st.clock_rollback_detected == 1U, "rollback flagged");
    CHECK(dijun_btf_boot_clear(ctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "boot_clear resets epoch");
    dijun_btf_destroy(ctx);

    /* --- T8: Hostile file I/O (FIFO, dir, symlink, mode 0644, valid 0600) --- */
    char p_fifo[256], p_dir[256], p_sym[256], p_0644[256], p_0600[256], p_sock[256];
    snprintf(p_fifo, sizeof(p_fifo), "%s/test.fifo", tmpdir);
    snprintf(p_dir,  sizeof(p_dir),  "%s/test.dir",  tmpdir);
    snprintf(p_sym,  sizeof(p_sym),  "%s/test.sym",  tmpdir);
    snprintf(p_0644, sizeof(p_0644), "%s/slots_0644.json", tmpdir);
    snprintf(p_0600, sizeof(p_0600), "%s/slots_0600.json", tmpdir);
    snprintf(p_sock, sizeof(p_sock), "%s/btf.sock", tmpdir);

    unlink(p_fifo); rmdir(p_dir); unlink(p_sym); unlink(p_0644); unlink(p_0600); unlink(p_sock);
    CHECK(mkfifo(p_fifo, 0600) == 0, "mkfifo");
    CHECK(mkdir(p_dir, 0700) == 0, "mkdir");
    uint8_t fbuf[256];
    size_t flen = 0U;
    CHECK(dijun_btf_read_regular_file_strict(p_fifo, sizeof(fbuf), 0, fbuf, sizeof(fbuf), &flen)
          == DIJUN_BTF_ERR_PERM, "FIFO rejected without hang");
    CHECK(dijun_btf_read_regular_file_strict(p_dir, sizeof(fbuf), 0, fbuf, sizeof(fbuf), &flen)
          == DIJUN_BTF_ERR_PERM, "directory rejected");

    char hex0[DIJUN_BTF_EID_MAX_LEN * 2U + 1U], dig0[DIJUN_BTF_DIGEST_LEN * 2U + 1U];
    bytes_to_hex(slot0.payload, slot0.payload_len, hex0, 0);
    bytes_to_hex(slot0.digest, slot0.digest_len, dig0, 0);
    char slot_json[512];
    int sjn = snprintf(slot_json, sizeof(slot_json),
                       "{\"slots\":[{\"seq\":0,\"sealed\":1,\"eid_hex\":\"%s\",\"digest_hex\":\"%s\"}]}",
                       hex0, dig0);
    CHECK(sjn > 0 && (size_t)sjn < sizeof(slot_json), "format slot json");

    int fd644 = open(p_0644, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    CHECK(fd644 >= 0, "create 0644 file");
    if (fd644 >= 0) { (void)write(fd644, slot_json, (size_t)sjn); close(fd644); }
    CHECK(chmod(p_0644, 0644) == 0, "force 0644 mode");
    dijun_btf_slot_t loaded[4];
    size_t lcnt = 0U;
    CHECK(dijun_btf_load_slot_file(p_0644, loaded, 4U, &lcnt) == DIJUN_BTF_ERR_PERM, "reject 0644 slot file");

    int fd600 = open(p_0600, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    CHECK(fd600 >= 0, "create 0600 file");
    if (fd600 >= 0) { (void)write(fd600, slot_json, (size_t)sjn); close(fd600); }
    CHECK(symlink(p_0600, p_sym) == 0, "create symlink");
    CHECK(dijun_btf_load_slot_file(p_sym, loaded, 4U, &lcnt) == DIJUN_BTF_ERR_PERM, "reject symlink O_NOFOLLOW");
    CHECK(dijun_btf_load_slot_file(p_0600, loaded, 4U, &lcnt) == DIJUN_BTF_OK && lcnt == 1U, "load valid 0600 slot");
    dijun_btf_zero_slot(&loaded[0]);

    /* P0-1 adversarial probes: intermediate dir symlink & dangling symlink to /persist /frp */
    char p_real_persist[256], p_safe_dir[256], p_in_persist[256], p_via_safe[256];
    char p_sym_persist[256], p_sym_frp[256], p_evil_sock[256], p_evil_target[256];
    snprintf(p_real_persist, sizeof(p_real_persist), "%s/real_p_dir", tmpdir);
    snprintf(p_safe_dir,     sizeof(p_safe_dir),     "%s/safe_dir",   tmpdir);
    snprintf(p_in_persist,   sizeof(p_in_persist),   "%s/slot.json",  p_real_persist);
    snprintf(p_via_safe,     sizeof(p_via_safe),     "%s/slot.json",  p_safe_dir);
    snprintf(p_sym_persist,  sizeof(p_sym_persist),  "%s/lnk_p",      tmpdir);
    snprintf(p_sym_frp,      sizeof(p_sym_frp),      "%s/lnk_f",      tmpdir);
    snprintf(p_evil_sock,    sizeof(p_evil_sock),    "%s/evil.sock",  p_safe_dir);
    snprintf(p_evil_target,  sizeof(p_evil_target),  "%s/evil.sock",  p_real_persist);
    unlink(p_in_persist); unlink(p_evil_target); unlink(p_safe_dir); rmdir(p_real_persist);
    unlink(p_sym_persist); unlink(p_sym_frp);
    /* Use neutral dir name first, rename-independent test: symlink to persist target name */
    char p_pdir_name[256], p_pfile[256];
    snprintf(p_pdir_name, sizeof(p_pdir_name), "%s/persist", tmpdir);
    snprintf(p_pfile,     sizeof(p_pfile),     "%s/slot.json", p_pdir_name);
    unlink(p_pfile); unlink(p_pdir_name); rmdir(p_pdir_name);
    CHECK(mkdir(p_pdir_name, 0700) == 0, "mkdir mock persist dir");
    int fdp = open(p_pfile, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    CHECK(fdp >= 0, "create file in mock persist dir");
    if (fdp >= 0) { (void)write(fdp, slot_json, (size_t)sjn); close(fdp); }
    CHECK(symlink(p_pdir_name, p_safe_dir) == 0, "symlink safe_dir -> persist");
    CHECK(symlink("/persist", p_sym_persist) == 0, "symlink -> /persist");
    CHECK(symlink("/dev/block/by-name/frp", p_sym_frp) == 0, "symlink -> /dev/block/by-name/frp");
    CHECK(dijun_btf_validate_safe_path(p_sym_persist, 1) == DIJUN_BTF_ERR_PERM, "block symlink -> /persist");
    CHECK(dijun_btf_validate_safe_path(p_sym_frp, 1) == DIJUN_BTF_ERR_PERM, "block symlink -> frp");
    CHECK(dijun_btf_read_regular_file_strict(p_via_safe, sizeof(fbuf), 0, fbuf, sizeof(fbuf), &flen)
          == DIJUN_BTF_ERR_PERM, "P0-1 block intermediate symlink read");
    CHECK(dijun_btf_load_slot_file(p_via_safe, loaded, 4U, &lcnt) == DIJUN_BTF_ERR_PERM,
          "P0-1 block intermediate symlink load_slot_file");
    {
        dijun_btf_cfg_t ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        snprintf(ecfg.sock_path, sizeof(ecfg.sock_path), "%s", p_evil_sock);
        dijun_btf_ctx_t *ectx = dijun_btf_create(&ecfg, &pol_v);
        CHECK(ectx == NULL || dijun_btf_server_open(ectx) == DIJUN_BTF_ERR_PERM,
              "P0-1 block intermediate symlink server_open");
        if (ectx) dijun_btf_destroy(ectx);
        struct stat est;
        char p_pevil[256];
        snprintf(p_pevil, sizeof(p_pevil), "%s/evil.sock", p_pdir_name);
        CHECK(lstat(p_pevil, &est) != 0, "P0-1 zero sock created in persist dir");
    }
    /* Also test intermediate symlink to a non-forbidden dir is still rejected by openat(O_NOFOLLOW) */
    CHECK(mkdir(p_real_persist, 0700) == 0, "mkdir neutral dir");
    int fdn = open(p_in_persist, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fdn >= 0) { (void)write(fdn, slot_json, (size_t)sjn); close(fdn); }
    unlink(p_safe_dir);
    CHECK(symlink(p_real_persist, p_safe_dir) == 0, "symlink safe_dir -> neutral");
    CHECK(dijun_btf_read_regular_file_strict(p_via_safe, sizeof(fbuf), 0, fbuf, sizeof(fbuf), &flen)
          == DIJUN_BTF_ERR_PERM, "P0-1 openat rejects any intermediate dir symlink");
    {
        dijun_btf_cfg_t ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        snprintf(ecfg.sock_path, sizeof(ecfg.sock_path), "%s", p_evil_sock);
        dijun_btf_ctx_t *ectx = dijun_btf_create(&ecfg, &pol_v);
        CHECK(ectx != NULL && dijun_btf_server_open(ectx) == DIJUN_BTF_ERR_PERM,
              "P0-1 server_open rejects any intermediate dir symlink");
        if (ectx) dijun_btf_destroy(ectx);
        struct stat est;
        CHECK(lstat(p_evil_target, &est) != 0, "P0-1 zero sock created via symlink");
    }
    unlink(p_in_persist); rmdir(p_real_persist); unlink(p_safe_dir);
    unlink(p_pfile); rmdir(p_pdir_name); unlink(p_sym_persist); unlink(p_sym_frp);

    /* --- T10: Live AF_UNIX IPC, SO_PEERCRED, spoof rejection, malformed wire frames --- */
    mock_cred_t mcred = { .uid = 2000U, .pid = 5555 };
    dijun_btf_peer_auth_ops_t auth_ops = { .get_peercred = mock_get_peercred, .user_ctx = &mcred };
    dijun_btf_cfg_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    snprintf(scfg.sock_path, sizeof(scfg.sock_path), "%s", p_sock);
    scfg.hci_ops = &hci_ops;
    scfg.log_fn = cap_log_fn;
    scfg.log_ctx = &logcap;
    scfg.peer_auth_ops = &auth_ops;

    ctx = dijun_btf_create(&scfg, &pol_v);
    CHECK(ctx != NULL, "create IPC server ctx");
    CHECK(dijun_btf_server_open(ctx) == DIJUN_BTF_OK, "server_open");
    srv_arg_t sarg = { .ctx = ctx };
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, srv_thread_fn, &sarg) == 0, "start server thread");

    char rsp[4096];
    size_t rlen = 0U;
    /* Unauthorized UIDs -> -EACCES */
    uid_t bad_uids[3] = { 2000U, 10001U, 65534U };
    for (int i = 0; i < 3; ++i) {
        mcred.uid = bad_uids[i];
        CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"status\"}", 15U, rsp, sizeof(rsp), &rlen, 1000U) == 0,
              "ipc roundtrip unauth");
        CHECK(strstr(rsp, "\"rc\":-13") != NULL, "unauthorized UID returns -EACCES");
    }

    /* Authorized UID 1000 with spoofed claimed_uid=0 -> -EPERM */
    mcred.uid = 1000U;
    const char spoof_req[] = "{\"op\":\"status\",\"claimed_uid\":0}";
    CHECK(dijun_btf_ipc_call(p_sock, spoof_req, sizeof(spoof_req) - 1U, rsp, sizeof(rsp), &rlen, 1000U) == 0,
          "ipc spoof roundtrip");
    CHECK(strstr(rsp, "\"rc\":-1") != NULL, "spoofed claimed_uid rejected with -EPERM");

    /* Check persist/frp redline via IPC */
    const char path_req[] = "{\"op\":\"check_path\",\"path\":\"/dev/block/by-name/persist\"}";
    CHECK(dijun_btf_ipc_call(p_sock, path_req, sizeof(path_req) - 1U, rsp, sizeof(rsp), &rlen, 1000U) == 0,
          "ipc check_path");
    CHECK(strstr(rsp, "\"rc\":-1") != NULL, "ipc persist path blocked");

    /* Authorized full load_slots -> commit -> audit -> zero secret check */
    char load_req[768];
    int lrn = snprintf(load_req, sizeof(load_req), "{\"op\":\"load_slots\",\"slots\":[{\"seq\":0,\"sealed\":1,\"eid_hex\":\"%s\",\"digest_hex\":\"%s\"}]}",
                       hex0, dig0);
    CHECK(dijun_btf_ipc_call(p_sock, load_req, (size_t)lrn, rsp, sizeof(rsp), &rlen, 1000U) == 0, "ipc load_slots");
    CHECK(strstr(rsp, "\"ok\":true") != NULL && !buf_contains_secret(rsp, rlen, &slot0), "load_slots ok & zero leak");
    dijun_btf_secure_zero(load_req, sizeof(load_req));

    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"commit_shutdown\",\"battery_pct\":45}", 41U,
                             rsp, sizeof(rsp), &rlen, 1000U) == 0, "ipc commit");
    CHECK(strstr(rsp, "ARMED_SHUTDOWN") != NULL && !buf_contains_secret(rsp, rlen, &slot0), "ipc commit ok & zero leak");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "RAM wiped after IPC commit");

    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"audit\"}", 14U, rsp, sizeof(rsp), &rlen, 1000U) == 0, "ipc audit");
    CHECK(strstr(rsp, "path_blocked") != NULL && !buf_contains_secret(rsp, rlen, &slot0), "audit ok & zero leak");

    /* P0-3: rsp_len_out == NULL must not segfault */
    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"status\"}", 15U, rsp, sizeof(rsp), NULL, 1000U) == 0 &&
          strstr(rsp, "\"ok\":true") != NULL, "P0-3 ipc_call allows NULL rsp_len_out");

    /* P1-3: INVALID_UID ((uid_t)-1) must never be allowed */
    CHECK(dijun_btf_is_uid_allowed(ctx, (uid_t)-1) == 0, "P1-3 reject INVALID_UID");

    /* P2-1 & P2-2: strict negative number spacing & per-op field allowlist */
    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"configure\",\"tx_power_dbm\":-   4}", 38U,
                             rsp, sizeof(rsp), &rlen, 1000U) == 0 &&
          strstr(rsp, "\"rc\":-74") != NULL, "P2-1 reject whitespace after minus");
    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"status\",\"enabled\":true,\"battery_pct\":999}", 48U,
                             rsp, sizeof(rsp), &rlen, 1000U) == 0 &&
          strstr(rsp, "\"rc\":-74") != NULL, "P2-2 reject extraneous fields on status");
    CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"audit\",\"path\":\"/tmp/x\"}", 30U,
                             rsp, sizeof(rsp), &rlen, 1000U) == 0 &&
          strstr(rsp, "\"rc\":-74") != NULL, "P2-2 reject extraneous fields on audit");

    /* Hostile raw wire frames: len=0, oversized, truncated */
    uint8_t zero_hdr[4] = { 0, 0, 0, 0 };
    uint8_t huge_hdr[4] = { 0xff, 0xff, 0x01, 0x00 };
    uint8_t trunc_msg[7] = { 0x10, 0x00, 0x00, 0x00, '{', '}', ' ' };
    CHECK(send_raw_frame(p_sock, zero_hdr, sizeof(zero_hdr)) == 0, "raw len=0 handled");
    CHECK(send_raw_frame(p_sock, huge_hdr, sizeof(huge_hdr)) == 0, "raw huge len handled");
    CHECK(send_raw_frame(p_sock, trunc_msg, sizeof(trunc_msg)) == 0, "raw truncated frame handled");

    /* Verify non-blocking connect failure to missing socket */
    char miss_sock[256];
    snprintf(miss_sock, sizeof(miss_sock), "%s/nonexistent.sock", tmpdir);
    CHECK(dijun_btf_ipc_call(miss_sock, "{\"op\":\"status\"}", 15U, rsp, sizeof(rsp), &rlen, 150U) < 0,
          "connect missing sock returns negative errno");

    /* P0-2: 4 Slowloris connections must NOT delay stop beyond 200ms */
    int slow_fds[4] = { -1, -1, -1, -1 };
    for (int i = 0; i < 4; ++i) {
        struct sockaddr_un ssun;
        memset(&ssun, 0, sizeof(ssun));
        ssun.sun_family = AF_UNIX;
        snprintf(ssun.sun_path, sizeof(ssun.sun_path), "%s", p_sock);
        slow_fds[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        if (slow_fds[i] >= 0 && connect(slow_fds[i], (const struct sockaddr *)&ssun, sizeof(ssun)) == 0) {
            uint8_t one = 0x10U;
            (void)send(slow_fds[i], &one, 1U, MSG_NOSIGNAL);
        }
    }
    struct timespec brief = { 0, 30000000L };
    (void)nanosleep(&brief, NULL);
    uint64_t t0 = mono_now_ms();
    dijun_btf_server_request_stop(ctx);
    pthread_join(srv_th, NULL);
    uint64_t stop_ms = mono_now_ms() - t0;
    CHECK(stop_ms < 200ULL, "P0-2 slowloris 4x stop < 200ms");
    for (int i = 0; i < 4; ++i) {
        if (slow_fds[i] >= 0) close(slow_fds[i]);
    }
    dijun_btf_destroy(ctx);

    /* P1-3: Real kernel SO_PEERCRED test ALWAYS runs on any host UID (0, 1000, or other) */
    {
        dijun_btf_policy_t kpol = pol_v;
        kpol.allowed_uid_count = 1U;
        kpol.allowed_uids[0] = (geteuid() == 0U) ? 1000U : 0U;
        dijun_btf_cfg_t kcfg;
        memset(&kcfg, 0, sizeof(kcfg));
        snprintf(kcfg.sock_path, sizeof(kcfg.sock_path), "%s", p_sock);
        kcfg.allow_same_uid = 0U;
        ctx = dijun_btf_create(&kcfg, &kpol);
        CHECK(ctx != NULL && dijun_btf_server_open(ctx) == DIJUN_BTF_OK, "real SO_PEERCRED srv open");
        sarg.ctx = ctx;
        CHECK(pthread_create(&srv_th, NULL, srv_thread_fn, &sarg) == 0, "real SO_PEERCRED srv start");
        CHECK(dijun_btf_ipc_call(p_sock, "{\"op\":\"status\"}", 15U, rsp, sizeof(rsp), &rlen, 1000U) == 0,
              "real SO_PEERCRED call");
        CHECK(strstr(rsp, "\"rc\":-13") != NULL, "P1-3 real kernel SO_PEERCRED denies caller uid");
        dijun_btf_server_request_stop(ctx);
        pthread_join(srv_th, NULL);
        dijun_btf_destroy(ctx);
    }

    /* P1-1: Concurrent server_request_stop vs server_close TSan/SIGPIPE race stress */
    for (int iter = 0; iter < 25; ++iter) {
        dijun_btf_cfg_t rcfg;
        memset(&rcfg, 0, sizeof(rcfg));
        snprintf(rcfg.sock_path, sizeof(rcfg.sock_path), "%s", p_sock);
        rcfg.allow_same_uid = 1U;
        dijun_btf_ctx_t *rctx = dijun_btf_create(&rcfg, &pol_v);
        CHECK(rctx != NULL && dijun_btf_server_open(rctx) == DIJUN_BTF_OK, "race srv open");
        pthread_t st1, st2;
        pthread_create(&st1, NULL, stop_race_worker, rctx);
        pthread_create(&st2, NULL, stop_race_worker, rctx);
        dijun_btf_server_close(rctx);
        pthread_join(st1, NULL);
        pthread_join(st2, NULL);
        dijun_btf_destroy(rctx);
    }

    /* Concurrent 8-thread stress test (TSan race check) */
    ctx = dijun_btf_create(&cfg, &pol_v);
    pthread_t ths[8];
    stress_arg_t wargs[8];
    for (int i = 0; i < 8; ++i) {
        wargs[i].ctx = ctx;
        wargs[i].tid = i;
        make_valid_slot(&wargs[i].slot, (uint32_t)i, (uint8_t)(40 + i * 3), 24U);
        CHECK(pthread_create(&ths[i], NULL, stress_worker, &wargs[i]) == 0, "spawn stress worker");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(ths[i], NULL);
    }
    CHECK(dijun_btf_revoke(ctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "post-stress revoke");
    CHECK(dijun_btf_test_peek_secret_nonzero_bytes(ctx) == 0U, "zero secrets post-stress");
    dijun_btf_destroy(ctx);

    /* --- T11: MT6639 /dev/stpbt ioctl byte-exact frames (1-seg, 24-slot 2-seg, 32-slot 3-seg, clear, error rollback, OHOS_SOCKET) --- */
    {
        dijun_btf_policy_t mpol;
        CHECK(dijun_btf_load_policy_file(repo_policy, &mpol) == DIJUN_BTF_OK, "T11 reload MT6639 policy");
        mpol.enabled = 1U;
        CHECK(dijun_btf_validate_hci_profile(&mpol.hci_profile) == DIJUN_BTF_OK, "T11 MT6639 profile valid");
        CHECK(dijun_btf_build_hci_cmd(&mpol.hci_profile, DIJUN_BTF_HCI_OP_CLEAR, NULL, 0U, hframe, &hlen)
              == DIJUN_BTF_ERR_BACKEND_UNCFG, "T11 CLEAR returns -ENOTSUP (no fabricated subop)");
        CHECK(dijun_btf_build_hci_cmd(&mpol.hci_profile, DIJUN_BTF_HCI_OP_QUERY, NULL, 0U, hframe, &hlen)
              == DIJUN_BTF_ERR_BACKEND_UNCFG, "T11 QUERY returns -ENOTSUP (no fabricated subop)");

        mock_stpbt_t ms;
        memset(&ms, 0, sizeof(ms));
        dijun_btf_stpbt_ops_t sops = {
            .open_dev = mock_stpbt_open,
            .ioctl_dev = mock_stpbt_ioctl,
            .close_dev = mock_stpbt_close,
            .user_ctx = &ms,
        };
        dijun_btf_cfg_t mcfg;
        memset(&mcfg, 0, sizeof(mcfg));
        snprintf(mcfg.stpbt_dev_path, sizeof(mcfg.stpbt_dev_path), "%s", "/dev/stpbt");
        mcfg.stpbt_ops = &sops;
        mcfg.clock_ops = &clk_ops;
        mcfg.log_fn = cap_log_fn;
        mcfg.log_ctx = &logcap;

        dijun_btf_ctx_t *mctx = dijun_btf_create(&mcfg, &mpol);
        CHECK(mctx != NULL, "T11 create MT6639 ctx");

        /* Non-20B EID must be rejected on MT6639 */
        dijun_btf_slot_t bad24;
        make_valid_slot(&bad24, 0U, 5U, 24U);
        CHECK(dijun_btf_load_slots(mctx, &bad24, 1U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE,
              "T11 reject non-20B EID on MT6639");

        /* 24-slot (2-segment: seg=0x01 + seg=0x02) exact byte check */
        dijun_btf_slot_t slots32[32];
        for (uint32_t i = 0U; i < 32U; ++i) {
            make_valid_slot(&slots32[i], i, (uint8_t)(7U + i * 3U), 20U);
        }
        CHECK(dijun_btf_load_slots(mctx, slots32, 24U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK,
              "T11 load 24 x 20B slots");
        CHECK(dijun_btf_commit_pre_shutdown(mctx, 2U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_RANGE,
              "T11 reject batt 2% < reserve 3%");
        CHECK(dijun_btf_commit_pre_shutdown(mctx, 40U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK,
              "T11 commit 24 slots ok");
        CHECK(ms.open_cnt == 1 && ms.close_cnt == 1 && ms.ioctl_cnt == 6,
              "T11 open==close==1 and 6 ioctls for 24 slots");

        static const uint8_t exp_dis[6] = { 0x01U, 0x39U, 0x20U, 0x02U, 0x00U, 0x00U };
        static const uint8_t exp_hdr[14] = {
            0x01U, 0x64U, 0xfdU, 0x0dU, 0x06U, 0x08U,
            0x02U, 0x01U, 0x06U, 0x18U, 0x16U, 0xaaU, 0xfeU, 0x40U
        };
        static const uint8_t exp_par[16] = {
            0x01U, 0x64U, 0xfdU, 0x0cU, 0x04U,
            0x80U, 0x84U, 0x1eU, 0x00U,
            0x00U, 0xf9U, 0x15U, 0x00U,
            0x00U, 0x00U, 0x0eU
        };
        CHECK(ms.recs[0].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              memcmp(ms.recs[0].buf, exp_dis, sizeof(exp_dis)) == 0 &&
              bytes_all_zero(ms.recs[0].buf + sizeof(exp_dis), 256U - sizeof(exp_dis)),
              "T11 [0] 0x2039 zero-padded 256B");
        CHECK(ms.recs[1].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              memcmp(ms.recs[1].buf, exp_hdr, sizeof(exp_hdr)) == 0 &&
              bytes_all_zero(ms.recs[1].buf + sizeof(exp_hdr), 256U - sizeof(exp_hdr)),
              "T11 [1] 0xFD64/0x06 SET_HEADER zero-padded 256B");
        CHECK(ms.recs[2].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              memcmp(ms.recs[2].buf, exp_par, sizeof(exp_par)) == 0 &&
              bytes_all_zero(ms.recs[2].buf + sizeof(exp_par), 256U - sizeof(exp_par)),
              "T11 [2] 0xFD64/0x04 SET_PARAM zero-padded 256B");
        CHECK(ms.recs[3].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              ms.recs[3].buf[0] == 0x01U && ms.recs[3].buf[1] == 0x64U &&
              ms.recs[3].buf[2] == 0xfdU && ms.recs[3].buf[3] == 0xf3U &&
              ms.recs[3].buf[4] == 0x05U && ms.recs[3].buf[5] == 0x01U &&
              ms.recs[3].buf[6] == 0xf0U &&
              memcmp(ms.recs[3].buf + 7U, slots32[0].payload, 20U) == 0 &&
              memcmp(ms.recs[3].buf + 7U + 11U * 20U, slots32[11].payload, 20U) == 0 &&
              bytes_all_zero(ms.recs[3].buf + 247U, 9U),
              "T11 [3] SET_EIDS seg=0x01 len=240 zero-padded");
        CHECK(ms.recs[4].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              ms.recs[4].buf[0] == 0x01U && ms.recs[4].buf[3] == 0xf3U &&
              ms.recs[4].buf[4] == 0x05U && ms.recs[4].buf[5] == 0x02U &&
              ms.recs[4].buf[6] == 0xf0U &&
              memcmp(ms.recs[4].buf + 7U, slots32[12].payload, 20U) == 0 &&
              memcmp(ms.recs[4].buf + 7U + 11U * 20U, slots32[23].payload, 20U) == 0 &&
              bytes_all_zero(ms.recs[4].buf + 247U, 9U),
              "T11 [4] SET_EIDS seg=0x02 len=240 zero-padded");
        CHECK(ms.recs[5].req == DIJUN_BTF_MT6639_IOCTL_FINDER_MODE && ms.recs[5].mode_val == 1U,
              "T11 [5] 0x4008b006 mode=1");
        CHECK(dijun_btf_test_peek_secret_nonzero_bytes(mctx) == 0U, "T11 RAM wiped after MT6639 commit");

        /* boot_clear -> mode=0 + 0x2039 + close */
        memset(&ms, 0, sizeof(ms));
        CHECK(dijun_btf_boot_clear(mctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 boot_clear ok");
        CHECK(ms.open_cnt == 1 && ms.close_cnt == 1 && ms.ioctl_cnt == 2,
              "T11 boot_clear 2 ioctls + close");
        CHECK(ms.recs[0].req == DIJUN_BTF_MT6639_IOCTL_FINDER_MODE && ms.recs[0].mode_val == 0U,
              "T11 boot_clear [0] mode=0");
        CHECK(ms.recs[1].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              memcmp(ms.recs[1].buf, exp_dis, sizeof(exp_dis)) == 0 &&
              bytes_all_zero(ms.recs[1].buf + sizeof(exp_dis), 256U - sizeof(exp_dis)),
              "T11 boot_clear [1] 0x2039");

        /* 1-segment (<=12 slots -> seg=0x03) */
        CHECK(dijun_btf_configure(mctx, &mpol, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 re-enable for 1-seg");
        memset(&ms, 0, sizeof(ms));
        CHECK(dijun_btf_load_slots(mctx, slots32, 3U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 load 3 slots");
        CHECK(dijun_btf_commit_pre_shutdown(mctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 commit 3 slots");
        CHECK(ms.open_cnt == 1 && ms.close_cnt == 1 && ms.ioctl_cnt == 5 &&
              ms.recs[3].buf[5] == 0x03U && ms.recs[3].buf[6] == 60U && ms.recs[3].buf[3] == 63U,
              "T11 single-seg uses seg=0x03 len=60");
        CHECK(dijun_btf_revoke(mctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 revoke after 1-seg");

        /* 32-slot (3-segment: 12 seg=0x01, 12 seg=0x00, 8 seg=0x02) */
        CHECK(dijun_btf_configure(mctx, &mpol, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 re-enable for 3-seg");
        memset(&ms, 0, sizeof(ms));
        CHECK(dijun_btf_load_slots(mctx, slots32, 32U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 load 32 slots");
        CHECK(dijun_btf_commit_pre_shutdown(mctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 commit 32 slots");
        CHECK(ms.open_cnt == 1 && ms.close_cnt == 1 && ms.ioctl_cnt == 7 &&
              ms.recs[3].buf[5] == 0x01U && ms.recs[3].buf[6] == 240U &&
              ms.recs[4].buf[5] == 0x00U && ms.recs[4].buf[6] == 240U &&
              ms.recs[5].buf[5] == 0x02U && ms.recs[5].buf[6] == 160U &&
              ms.recs[6].req == DIJUN_BTF_MT6639_IOCTL_FINDER_MODE && ms.recs[6].mode_val == 1U,
              "T11 32-slot 3-seg flags 0x01/0x00/0x02 + mode=1");
        CHECK(dijun_btf_revoke(mctx, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 revoke after 3-seg");

        /* Mid-commit ioctl error -> rollback mode=0 + 0x2039 + close + RAM wipe + FAULT */
        CHECK(dijun_btf_configure(mctx, &mpol, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 re-enable for fault test");
        memset(&ms, 0, sizeof(ms));
        ms.fail_ioctl_at = 4;
        CHECK(dijun_btf_load_slots(mctx, slots32, 24U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_OK, "T11 load 24 for fault");
        CHECK(dijun_btf_commit_pre_shutdown(mctx, 50U, DIJUN_BTF_UID_SYSTEM) == DIJUN_BTF_ERR_IO,
              "T11 mid-commit ioctl fail returns -EIO");
        CHECK(ms.open_cnt == 1 && ms.close_cnt == 1 && ms.ioctl_cnt == 6 &&
              ms.recs[4].req == DIJUN_BTF_MT6639_IOCTL_FINDER_MODE && ms.recs[4].mode_val == 0U &&
              ms.recs[5].req == DIJUN_BTF_MT6639_IOCTL_INTTRX &&
              memcmp(ms.recs[5].buf, exp_dis, sizeof(exp_dis)) == 0,
              "T11 rollback disarms mode=0 + 0x2039 + closes fd");
        CHECK(dijun_btf_test_peek_secret_nonzero_bytes(mctx) == 0U, "T11 RAM wiped on fault");
        CHECK(dijun_btf_get_status(mctx, &st) == DIJUN_BTF_OK &&
              st.state == DIJUN_BTF_STATE_FAULT_FAIL_CLOSED &&
              st.battery_reserve_pct == 3U && st.max_armed_duration_sec == 86400U,
              "T11 fault state & status fields ok");

        for (uint32_t i = 0U; i < 32U; ++i) dijun_btf_zero_slot(&slots32[i]);
        dijun_btf_zero_slot(&bad24);
        dijun_btf_destroy(mctx);

        /* OHOS_SOCKET_dijun_bt_finder_beacon.v1 adoption test (does NOT unlink init socket) */
        char p_init_sock[256];
        snprintf(p_init_sock, sizeof(p_init_sock), "%s/init_adopted.sock", tmpdir);
        unlink(p_init_sock);
        int afd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un asun;
        memset(&asun, 0, sizeof(asun));
        asun.sun_family = AF_UNIX;
        snprintf(asun.sun_path, sizeof(asun.sun_path), "%s", p_init_sock);
        CHECK(afd >= 0 && bind(afd, (struct sockaddr *)&asun, sizeof(asun)) == 0 && listen(afd, 4) == 0,
              "T11 create mock init socket");
        char fd_str[16];
        snprintf(fd_str, sizeof(fd_str), "%d", afd);
        setenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1", fd_str, 1);
        dijun_btf_cfg_t icfg;
        memset(&icfg, 0, sizeof(icfg));
        snprintf(icfg.sock_path, sizeof(icfg.sock_path), "%s", p_init_sock);
        icfg.allow_same_uid = 1U;
        dijun_btf_ctx_t *ictx = dijun_btf_create(&icfg, &mpol);
        CHECK(ictx != NULL && dijun_btf_server_open(ictx) == DIJUN_BTF_OK, "T11 adopt OHOS_SOCKET ok");
        unsetenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1");
        srv_arg_t isa = { .ctx = ictx };
        pthread_t ith;
        CHECK(pthread_create(&ith, NULL, srv_thread_fn, &isa) == 0, "T11 start adopted srv");
        char irsp[1024];
        size_t irlen = 0U;
        CHECK(dijun_btf_ipc_call(p_init_sock, "{\"op\":\"status\"}", 15U, irsp, sizeof(irsp), &irlen, 1000U) == 0 &&
              strstr(irsp, "\"battery_reserve_pct\":3") != NULL &&
              strstr(irsp, "\"max_armed_duration_sec\":86400") != NULL,
              "T11 adopted status exposes reserve & max_armed");
        dijun_btf_server_request_stop(ictx);
        pthread_join(ith, NULL);
        dijun_btf_destroy(ictx);
        struct stat ist;
        CHECK(lstat(p_init_sock, &ist) == 0 && S_ISSOCK(ist.st_mode), "T11 adopted socket NOT unlinked on destroy");
        unlink(p_init_sock);

        /* P0-1 regression: default enabled=false + OHOS_SOCKET must NOT self-exit after configure(true)/load_slots */
        dijun_btf_policy_t def_pol;
        CHECK(dijun_btf_load_policy_file(repo_policy, &def_pol) == DIJUN_BTF_OK && def_pol.enabled == 0U,
              "T11 P0-1 load default disabled policy");
        char p_init_sock2[256];
        snprintf(p_init_sock2, sizeof(p_init_sock2), "%s/init_adopted_p01.sock", tmpdir);
        unlink(p_init_sock2);
        int afd2 = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un asun2;
        memset(&asun2, 0, sizeof(asun2));
        asun2.sun_family = AF_UNIX;
        snprintf(asun2.sun_path, sizeof(asun2.sun_path), "%s", p_init_sock2);
        CHECK(afd2 >= 0 && bind(afd2, (struct sockaddr *)&asun2, sizeof(asun2)) == 0 && listen(afd2, 4) == 0,
              "T11 P0-1 create mock init socket");
        char fd_str2[16];
        snprintf(fd_str2, sizeof(fd_str2), "%d", afd2);
        setenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1", fd_str2, 1);
        dijun_btf_cfg_t icfg2;
        memset(&icfg2, 0, sizeof(icfg2));
        snprintf(icfg2.sock_path, sizeof(icfg2.sock_path), "%s", p_init_sock2);
        icfg2.allow_same_uid = 1U;
        dijun_btf_ctx_t *ictx2 = dijun_btf_create(&icfg2, &def_pol);
        CHECK(ictx2 != NULL && dijun_btf_server_open(ictx2) == DIJUN_BTF_OK, "T11 P0-1 adopt OHOS_SOCKET ok");
        unsetenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1");
        dijun_btf_test_set_idle_timeout_ms(ictx2, 200);
        srv_arg_t isa2 = { .ctx = ictx2 };
        pthread_t ith2;
        CHECK(pthread_create(&ith2, NULL, srv_thread_fn, &isa2) == 0, "T11 P0-1 start adopted srv");

        char p01_rsp[1024];
        size_t p01_rlen = 0U;
        const char cfg_on[] = "{\"op\":\"configure\",\"enabled\":true}";
        CHECK(dijun_btf_ipc_call(p_init_sock2, cfg_on, sizeof(cfg_on) - 1U,
                                 p01_rsp, sizeof(p01_rsp), &p01_rlen, 1000U) == 0 &&
              strstr(p01_rsp, "\"ok\":true") != NULL,
              "T11 P0-1 configure(true) ok");
        struct timespec p01_slp = { .tv_sec = 0, .tv_nsec = 450000000L };
        (void)nanosleep(&p01_slp, NULL);
        CHECK(dijun_btf_ipc_call(p_init_sock2, "{\"op\":\"status\"}", 15U,
                                 p01_rsp, sizeof(p01_rsp), &p01_rlen, 1000U) == 0 &&
              strstr(p01_rsp, "\"enabled\":true") != NULL &&
              strstr(p01_rsp, "\"state\":\"IDLE_CONFIGURED\"") != NULL,
              "T11 P0-1 survives >2x idle window after configure(true)");

        dijun_btf_slot_t p01_slot;
        make_valid_slot(&p01_slot, 0U, 0x33U, 20U);
        char p01_hex[41], p01_dig[65], p01_load[512];
        bytes_to_hex(p01_slot.payload, p01_slot.payload_len, p01_hex, 0);
        bytes_to_hex(p01_slot.digest, p01_slot.digest_len, p01_dig, 0);
        int p01_ln = snprintf(p01_load, sizeof(p01_load),
                              "{\"op\":\"load_slots\",\"slots\":[{\"seq\":0,\"sealed\":1,"
                              "\"eid_hex\":\"%s\",\"digest_hex\":\"%s\"}]}",
                              p01_hex, p01_dig);
        CHECK(p01_ln > 0 && dijun_btf_ipc_call(p_init_sock2, p01_load, (size_t)p01_ln,
                                               p01_rsp, sizeof(p01_rsp), &p01_rlen, 1000U) == 0 &&
              strstr(p01_rsp, "\"ok\":true") != NULL,
              "T11 P0-1 load_slots ok");
        p01_slp.tv_sec = 0;
        p01_slp.tv_nsec = 450000000L;
        (void)nanosleep(&p01_slp, NULL);
        CHECK(dijun_btf_ipc_call(p_init_sock2, "{\"op\":\"status\"}", 15U,
                                 p01_rsp, sizeof(p01_rsp), &p01_rlen, 1000U) == 0 &&
              strstr(p01_rsp, "\"staged_slots\":1") != NULL &&
              strstr(p01_rsp, "\"state\":\"EIDS_LOADED\"") != NULL &&
              dijun_btf_test_peek_secret_nonzero_bytes(ictx2) > 0U,
              "T11 P0-1 survives >2x idle window with loaded RAM EID");

        const char cfg_off[] = "{\"op\":\"configure\",\"enabled\":false}";
        CHECK(dijun_btf_ipc_call(p_init_sock2, cfg_off, sizeof(cfg_off) - 1U,
                                 p01_rsp, sizeof(p01_rsp), &p01_rlen, 1000U) == 0 &&
              strstr(p01_rsp, "\"ok\":true") != NULL &&
              strstr(p01_rsp, "\"enabled\":false") != NULL,
              "T11 P0-1 configure(false) ok");
        uint64_t t_idle0 = mono_now_ms();
        pthread_join(ith2, NULL);
        uint64_t t_idle_dt = mono_now_ms() - t_idle0;
        CHECK(t_idle_dt < 2500ULL && dijun_btf_test_peek_secret_nonzero_bytes(ictx2) == 0U,
              "T11 P0-1 auto-exits cleanly after returning to DISABLED");
        dijun_btf_destroy(ictx2);
        struct stat ist2;
        CHECK(lstat(p_init_sock2, &ist2) == 0 && S_ISSOCK(ist2.st_mode),
              "T11 P0-1 adopted socket preserved on idle exit");
        unlink(p_init_sock2);
        dijun_btf_zero_slot(&p01_slot);
        dijun_btf_secure_zero(p01_hex, sizeof(p01_hex));
        dijun_btf_secure_zero(p01_dig, sizeof(p01_dig));
        dijun_btf_secure_zero(p01_load, sizeof(p01_load));
    }

    /* Zero plaintext secret leak scan across ALL captured logs */
    pthread_mutex_lock(&logcap.lock);
    CHECK(!buf_contains_secret(logcap.buf, logcap.len, &slot0), "zero slot0 secret in logs");
    CHECK(!buf_contains_secret(logcap.buf, logcap.len, &slot1), "zero slot1 secret in logs");
    pthread_mutex_unlock(&logcap.lock);

    /* Cleanup temp files */
    unlink(p_fifo); rmdir(p_dir); unlink(p_sym); unlink(p_0644); unlink(p_0600); unlink(p_sock);
    dijun_btf_zero_slot(&slot0);
    dijun_btf_zero_slot(&slot1);
    dijun_btf_secure_zero(slot_json, sizeof(slot_json));
    dijun_btf_secure_zero(hex0, sizeof(hex0));

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_start;
    CHECK(fd_delta == 0, "fd_delta == 0");

    printf("BT_FINDER_TESTS pass=%d fail=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
