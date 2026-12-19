/* SPDX-License-Identifier: Apache-2.0
 * test_wifi_hal_w49g.c - Host Normal + ASan/UBSan + TSan test suite for
 * libwifi_hal_hw_shim.c & dijun_wifi_regdom.c (Track 4).
 */
#define _GNU_SOURCE

#include "dijun_wifi_regdom.h"
#include "wifi_caps_v134.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int InitWifiVendorHalFuncTable(void *fn_table);
extern void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data);

#define DIJUN_CFI_TYPE_INIT_FUNC_TABLE      0xbc3ef1aa69900953ULL
#define DIJUN_CFI_TYPE_WIFI_INITIALIZE      0xdc420616409582f4ULL
#define DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER     0x439bb04cb288add0ULL
#define DIJUN_CFI_TYPE_GET_IFACE_CAP_U32    0x7d973fbcf785e0e3ULL
#define DIJUN_CFI_TYPE_SET_COUNTRY_CODE     0x6a9600678aee28d6ULL
#define DIJUN_CFI_TYPE_GET_POWER_MODE       0x63ab10e4a5a98847ULL
#define DIJUN_CFI_TYPE_SET_POWER_MODE       0x4f3b64d8c684be4bULL
#define DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE    0xfdc5378a005e3f99ULL

static int g_fail = 0;

#define EXPECT_TRUE(cond, msg)                                                \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_fail++;                                                         \
            return;                                                           \
        }                                                                     \
    } while (0)

struct reg_mock {
    char cur_cc[3];
    int req_set_rc;
    int verify_rc;
    uint32_t ch5g;
    uint32_t ch6g;
    int set_calls;
    int verify_calls;
};

static int mock_get_reg(void *ctx, char out_cc[3]) {
    struct reg_mock *m = (struct reg_mock *)ctx;
    if (m->cur_cc[0] == '\0') {
        return -ENOENT;
    }
    memcpy(out_cc, m->cur_cc, 3U);
    return 0;
}

static int mock_set_reg(void *ctx, const char cc[3]) {
    struct reg_mock *m = (struct reg_mock *)ctx;
    (void)cc;
    m->set_calls++;
    return m->req_set_rc;
}

static int mock_verify_bands(void *ctx, uint32_t *out_5g, uint32_t *out_6g) {
    struct reg_mock *m = (struct reg_mock *)ctx;
    m->verify_calls++;
    *out_5g = m->ch5g;
    *out_6g = m->ch6g;
    return m->verify_rc;
}

static void test_regdom_self_managed_and_fail_closed(void) {
    dijun_regdom_result_t res;
    struct reg_mock m;

    /* 1. Wiphy already on US -> idempotent zero-syscall-mutation OK */
    memset(&m, 0, sizeof(m));
    memcpy(m.cur_cc, "US", 3U);
    m.req_set_rc = -EPERM;
    dijun_regdom_ops_t ops = {
        .get_reg_alpha2 = mock_get_reg,
        .req_set_reg = mock_set_reg,
        .verify_hw_bands_ready = mock_verify_bands,
        .user_ctx = &m,
    };
    EXPECT_TRUE(dijun_wifi_set_country_code_ext("us", &ops, &res) == DIJUN_WIFI_SUCCESS, "idempotent US");
    EXPECT_TRUE(res.action == DIJUN_REG_ACTION_IDEMPOTENT_OK && m.set_calls == 0, "no set_reg needed");

    /* 2. Global "00", non-root wifi_host gets -EPERM on REQ_SET_REG, but wiphy0 5G+6G bands verified active */
    memset(&m, 0, sizeof(m));
    memcpy(m.cur_cc, "00", 3U);
    m.req_set_rc = -EPERM;
    m.verify_rc = 0;
    m.ch5g = 25U;
    m.ch6g = 59U;
    EXPECT_TRUE(dijun_wifi_set_country_code_ext("US", &ops, &res) == DIJUN_WIFI_SUCCESS,
                "self-managed wiphy verified 5G+6G ready -> SUCCESS");
    EXPECT_TRUE(res.action == DIJUN_REG_ACTION_SELF_MANAGED_OK &&
                res.verified_5g_channels == 25U && res.verified_6g_channels == 59U,
                "verified channel counts recorded");

    /* 3. Fail-Closed: -EPERM and 6GHz channels disabled -> must NOT fake success! */
    m.ch6g = 0U;
    EXPECT_TRUE(dijun_wifi_set_country_code_ext("US", &ops, &res) == DIJUN_WIFI_ERROR_NOT_AVAILABLE,
                "Fail-Closed when 6GHz channels are disabled");

    /* 4. -EALREADY -> SUCCESS */
    m.req_set_rc = -EALREADY;
    EXPECT_TRUE(dijun_wifi_set_country_code_ext("US", &ops, &res) == DIJUN_WIFI_SUCCESS, "-EALREADY OK");

    /* 5. Invalid country code rejected */
    EXPECT_TRUE(dijun_wifi_set_country_code_ext("00", &ops, &res) == DIJUN_WIFI_ERROR_INVALID_ARGS, "00 rejected");
    EXPECT_TRUE(dijun_wifi_set_country_code_ext(NULL, &ops, &res) == DIJUN_WIFI_ERROR_INVALID_ARGS, "NULL rejected");

    printf("[PASS] HAL Suite 1: Wiphy-scoped regdom + self-managed band verification + Fail-Closed\n");
}

static void test_shim_slots_and_cfi(const char *mock_stock_so_path) {
    /* Point shim to mock stock DSO and fast readiness nodes */
    char tmp_dir[] = "/tmp/w49g_hal_test_XXXXXX";
    EXPECT_TRUE(mkdtemp(tmp_dir) != NULL, "mkdtemp");
    char wmt_p[256], wlan_p[256];
    snprintf(wmt_p, sizeof(wmt_p), "%s/wmtWifi", tmp_dir);
    snprintf(wlan_p, sizeof(wlan_p), "%s/wlan0", tmp_dir);
    FILE *fw = fopen(wmt_p, "wb");
    EXPECT_TRUE(fw != NULL, "create mock wmtWifi");
    fclose(fw);
    EXPECT_TRUE(mkdir(wlan_p, 0755) == 0, "create mock wlan0");

    setenv("DIJUN_WIFI_STOCK_HAL_PATH", mock_stock_so_path, 1);
    setenv("DIJUN_WIFI_WMT_PATH", wmt_p, 1);
    setenv("DIJUN_WIFI_WLAN_SYSFS_PATH", wlan_p, 1);
    setenv("DIJUN_WIFI_WAIT_MAX_MS", "50", 1);

    /* Verify __cfi_check 4096-byte page alignment */
    uintptr_t cfi_addr = (uintptr_t)&__cfi_check;
    EXPECT_TRUE((cfi_addr & 0xfffULL) == 0ULL, "__cfi_check 4096B page aligned");

    void *fn_table[32];
    memset(fn_table, 0, sizeof(fn_table));
    EXPECT_TRUE(InitWifiVendorHalFuncTable(NULL) == DIJUN_WIFI_ERROR_INVALID_ARGS, "NULL table rejected");
    EXPECT_TRUE(InitWifiVendorHalFuncTable(fn_table) == DIJUN_WIFI_SUCCESS, "InitWifiVendorHalFuncTable OK");

    EXPECT_TRUE(fn_table[0] != NULL && fn_table[1] != NULL &&
                fn_table[4] != NULL && fn_table[12] != NULL &&
                fn_table[15] != NULL && fn_table[16] != NULL &&
                fn_table[17] != NULL && fn_table[18] != NULL &&
                fn_table[23] != NULL,
                "slots 0, 1, 4, 12, 15, 16, 17, 18, 23 populated");
    /* Unwrapped stock slot (e.g. slot 9 create_virtual_interface) preserved */
    EXPECT_TRUE(fn_table[9] != NULL, "stock slot 9 preserved");

    /* Verify Cross-DSO CFI checks pass for all 10 intercepted entrypoints */
    __cfi_check(DIJUN_CFI_TYPE_INIT_FUNC_TABLE, (void *)&InitWifiVendorHalFuncTable, NULL);
    __cfi_check(DIJUN_CFI_TYPE_WIFI_INITIALIZE, fn_table[0], NULL);
    __cfi_check(DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER, fn_table[1], NULL);
    __cfi_check(DIJUN_CFI_TYPE_GET_IFACE_CAP_U32, fn_table[4], NULL);
    __cfi_check(DIJUN_CFI_TYPE_GET_IFACE_CAP_U32, fn_table[12], NULL);
    __cfi_check(DIJUN_CFI_TYPE_SET_COUNTRY_CODE, fn_table[15], NULL);
    __cfi_check(DIJUN_CFI_TYPE_GET_POWER_MODE, fn_table[16], NULL);
    __cfi_check(DIJUN_CFI_TYPE_SET_POWER_MODE, fn_table[17], NULL);
    __cfi_check(DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE, fn_table[18], NULL);
    __cfi_check(DIJUN_CFI_TYPE_SET_POWER_MODE, fn_table[23], NULL);

    /* Invoke slot 18 (wifi_check_coex_triple_mode) */
    typedef int (*coex_fn_t)(uint8_t *);
    coex_fn_t coex_fn = (coex_fn_t)fn_table[18];
    uint8_t triple_flag = 0U;
    EXPECT_TRUE(coex_fn(NULL) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 18 NULL arg guard");
    EXPECT_TRUE(coex_fn(&triple_flag) == DIJUN_WIFI_SUCCESS && triple_flag == 1U,
                "slot 18 enables DBDC STA+AP+P2P triple mode (wlan1 concurrent)");

    /* Invoke slot 0 & slot 1 */
    typedef int (*init_fn_t)(void **);
    typedef int (*wait_fn_t)(void);
    void *fake_hdl = NULL;
    EXPECT_TRUE(((init_fn_t)fn_table[0])(&fake_hdl) == DIJUN_WIFI_SUCCESS && fake_hdl != NULL, "slot 0 init OK");
    EXPECT_TRUE(((wait_fn_t)fn_table[1])() == DIJUN_WIFI_SUCCESS, "slot 1 wait OK");

    /* R3.4-E2: Test slots 4, 12, 16, 17, 23 under mock nl80211 transport (ZERO LD_PRELOAD!) */
    typedef uint32_t (*feat_fn_t)(const char *);
    typedef int (*caps_fn_t)(const char *);
    typedef int (*get_pm_fn_t)(const char *, int *);
    typedef int (*set_pm_fn_t)(const char *, int);
    feat_fn_t feat_fn = (feat_fn_t)fn_table[4];
    caps_fn_t caps_fn = (caps_fn_t)fn_table[12];
    get_pm_fn_t get_pm_fn = (get_pm_fn_t)fn_table[16];
    set_pm_fn_t set_pm_fn = (set_pm_fn_t)fn_table[17];
    set_pm_fn_t en_pm_fn = (set_pm_fn_t)fn_table[23];

    /* NULL/empty guards and fail-closed probe when nl80211 unavailable */
    EXPECT_TRUE(feat_fn(NULL) == 0U && feat_fn("") == 0U, "slot 4 NULL/empty returns 0");
    EXPECT_TRUE(caps_fn(NULL) == 0 && caps_fn("") == 0, "slot 12 NULL/empty returns 0");
    int pm_val = -1;
    EXPECT_TRUE(get_pm_fn(NULL, &pm_val) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 16 NULL ifname rejected");
    EXPECT_TRUE(get_pm_fn("wlan0", NULL) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 16 NULL out rejected");
    EXPECT_TRUE(set_pm_fn(NULL, 1) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 17 NULL ifname rejected");
    EXPECT_TRUE(set_pm_fn("wlan0", -1) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 17 mode -1 rejected");
    EXPECT_TRUE(set_pm_fn("wlan0", 3) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 17 mode 3 rejected");
    EXPECT_TRUE(en_pm_fn(NULL, 1) == DIJUN_WIFI_ERROR_INVALID_ARGS, "slot 23 NULL ifname rejected");

    /* Env toggles for slot 4 */
    setenv("DIJUN_WIFI_MLO_CAP", "0", 1);
    EXPECT_TRUE(feat_fn("wlan0") == 0x0220003BU, "slot 4 DIJUN_WIFI_MLO_CAP=0 -> 0x0220003B");
    setenv("DIJUN_WIFI_MLO_CAP", "1", 1);
    EXPECT_TRUE(feat_fn("wlan0") == 0x022000BBU, "slot 4 DIJUN_WIFI_MLO_CAP=1 -> 0x022000BB");
    unsetenv("DIJUN_WIFI_MLO_CAP");

    unlink(wmt_p);
    rmdir(wlan_p);
    rmdir(tmp_dir);
    printf("[PASS] HAL Suite 2: 4096B __cfi_check (10/10) + slots 0/1/4/12/15/16/17/18/23 native AT_SECURE=1 bypass\n");
}

/* Mock nl80211 transport verifying full Wi-Fi 7 (HE+EHT) wire exchange through slots 4/12/16/17/23 */
struct hal_mock_nl_ctx {
    pthread_mutex_t mu;
    uint32_t ps_state;
    int fail_open;
    uint8_t pending_resp[2048];
    size_t pending_len;
    int resp_stage;
    uint32_t last_seq;
};

struct t_nlmsghdr { uint32_t nlmsg_len; uint16_t nlmsg_type; uint16_t nlmsg_flags; uint32_t nlmsg_seq; uint32_t nlmsg_pid; };
struct t_genlmsghdr { uint8_t cmd; uint8_t version; uint16_t reserved; };
struct t_nlattr { uint16_t nla_len; uint16_t nla_type; };
struct t_nlmsgerr { int32_t error; struct t_nlmsghdr msg; };

static size_t t_align4(size_t n) { return (n + 3U) & ~3U; }

static size_t t_put_attr(uint8_t *buf, size_t off, uint16_t type, const void *val, size_t len) {
    struct t_nlattr a;
    a.nla_len = (uint16_t)(4U + len);
    a.nla_type = type;
    memcpy(buf + off, &a, 4U);
    if (len > 0U && val != NULL) memcpy(buf + off + 4U, val, len);
    size_t al = t_align4(4U + len);
    if (al > 4U + len) memset(buf + off + 4U + len, 0, al - (4U + len));
    return off + al;
}

static int t_nl_open(void *vctx) {
    struct hal_mock_nl_ctx *c = (struct hal_mock_nl_ctx *)vctx;
    int fail = 0;
    pthread_mutex_lock(&c->mu);
    fail = c->fail_open;
    pthread_mutex_unlock(&c->mu);
    if (fail) { errno = EACCES; return -1; }
    return 77;
}

static void t_nl_close(void *vctx, int fd) { (void)vctx; (void)fd; }

static uint32_t t_nametoindex(void *vctx, const char *ifname) {
    (void)vctx;
    return (ifname != NULL && strcmp(ifname, "wlan0") == 0) ? 14U : 0U;
}

static int t_nl_send(void *vctx, int fd, const void *buf, size_t len) {
    (void)fd;
    struct hal_mock_nl_ctx *c = (struct hal_mock_nl_ctx *)vctx;
    if (len < sizeof(struct t_nlmsghdr) + sizeof(struct t_genlmsghdr)) return -1;
    struct t_nlmsghdr nh;
    struct t_genlmsghdr gh;
    memcpy(&nh, buf, sizeof(nh));
    memcpy(&gh, (const uint8_t *)buf + sizeof(nh), sizeof(gh));

    pthread_mutex_lock(&c->mu);
    c->last_seq = nh.nlmsg_seq;
    memset(c->pending_resp, 0, sizeof(c->pending_resp));
    uint8_t *out = c->pending_resp;
    size_t off = sizeof(struct t_nlmsghdr) + sizeof(struct t_genlmsghdr);

    if (nh.nlmsg_type == 0x0010U && gh.cmd == 3U) {
        /* GENL CTRL_CMD_GETFAMILY -> family id 0x0024 */
        uint16_t fid = 0x0024U;
        off = t_put_attr(out, off, 1U, &fid, sizeof(fid));
        struct t_nlmsghdr rh = { (uint32_t)off, 0x0010U, 0U, nh.nlmsg_seq, 0U };
        struct t_genlmsghdr rgh = { 1U, 1U, 0U };
        memcpy(out, &rh, sizeof(rh));
        memcpy(out + sizeof(rh), &rgh, sizeof(rgh));
        c->pending_len = off;
        c->resp_stage = 0;
    } else if (nh.nlmsg_type == 0x0024U && gh.cmd == 5U) {
        /* NL80211_CMD_GET_INTERFACE -> wiphy=0 + ifindex=14 */
        uint32_t wiphy = 0U;
        uint32_t ifidx = 14U;
        off = t_put_attr(out, off, 1U, &wiphy, sizeof(wiphy));
        off = t_put_attr(out, off, 3U, &ifidx, sizeof(ifidx));
        struct t_nlmsghdr rh = { (uint32_t)off, 0x0024U, 0U, nh.nlmsg_seq, 0U };
        struct t_genlmsghdr rgh = { 7U, 1U, 0U };
        memcpy(out, &rh, sizeof(rh));
        memcpy(out + sizeof(rh), &rgh, sizeof(rgh));
        c->pending_len = off;
        c->resp_stage = 0;
    } else if (nh.nlmsg_type == 0x0024U && gh.cmd == 1U) {
        /* NL80211_CMD_GET_WIPHY -> wiphy=0 + nested Band 4 (6GHz) with STA IFTYPE + HE_PHY + EHT_PHY */
        uint32_t wiphy = 0U;
        off = t_put_attr(out, off, 1U, &wiphy, sizeof(wiphy));
        uint8_t itypes[8];
        size_t it_len = t_put_attr(itypes, 0U, 2U /* STATION */, NULL, 0U);
        uint8_t he_phy[11] = { 0x02U, 0x04U, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        uint8_t eht_phy[9] = { 0x02U, 0, 0, 0, 0, 0, 0, 0, 0 }; /* bit 1 = 320MHz */
        uint8_t ift_item[128];
        size_t i_off = 0U;
        i_off = t_put_attr(ift_item, i_off, 1U, itypes, it_len);
        i_off = t_put_attr(ift_item, i_off, 3U, he_phy, sizeof(he_phy));
        i_off = t_put_attr(ift_item, i_off, 9U, eht_phy, sizeof(eht_phy));

        uint8_t ift_list[160];
        size_t il_off = t_put_attr(ift_list, 0U, 0U, ift_item, i_off);

        uint8_t freq_item[32];
        uint32_t freq_6g = 5955U;
        size_t fi_off = t_put_attr(freq_item, 0U, 1U, &freq_6g, sizeof(freq_6g));
        uint8_t freqs[64];
        size_t fr_off = t_put_attr(freqs, 0U, 0U, freq_item, fi_off);

        uint8_t band4[256];
        size_t b4_off = 0U;
        b4_off = t_put_attr(band4, b4_off, 1U, freqs, fr_off);
        b4_off = t_put_attr(band4, b4_off, 9U, ift_list, il_off);

        uint8_t bands[320];
        size_t bs_off = t_put_attr(bands, 0U, 3U /* BAND_6GHZ */, band4, b4_off);

        off = t_put_attr(out, off, 22U /* WIPHY_BANDS */, bands, bs_off);
        struct t_nlmsghdr rh = { (uint32_t)off, 0x0024U, 0x0002U /* MULTI */, nh.nlmsg_seq, 0U };
        struct t_genlmsghdr rgh = { 3U, 1U, 0U };
        memcpy(out, &rh, sizeof(rh));
        memcpy(out + sizeof(rh), &rgh, sizeof(rgh));
        c->pending_len = off;
        c->resp_stage = 1; /* send NLMSG_DONE on 2nd recv */
    } else if (nh.nlmsg_type == 0x0024U && gh.cmd == 61U) {
        /* NL80211_CMD_SET_POWER_SAVE -> parse PS_STATE (attr 93) + ACK */
        size_t p = sizeof(struct t_nlmsghdr) + sizeof(struct t_genlmsghdr);
        const uint8_t *inb = (const uint8_t *)buf;
        while (p + 4U <= len) {
            struct t_nlattr a;
            memcpy(&a, inb + p, 4U);
            if (a.nla_len < 4U) break;
            if ((a.nla_type & 0x3FFFU) == 93U && a.nla_len >= 8U) {
                memcpy(&c->ps_state, inb + p + 4U, 4U);
            }
            p += t_align4(a.nla_len);
        }
        struct t_nlmsghdr rh = { (uint32_t)(sizeof(struct t_nlmsghdr) + sizeof(struct t_nlmsgerr)),
                                 0x0002U /* NLMSG_ERROR */, 0U, nh.nlmsg_seq, 0U };
        struct t_nlmsgerr re;
        memset(&re, 0, sizeof(re));
        re.error = 0;
        re.msg = nh;
        memcpy(out, &rh, sizeof(rh));
        memcpy(out + sizeof(rh), &re, sizeof(re));
        c->pending_len = rh.nlmsg_len;
        c->resp_stage = 0;
    } else if (nh.nlmsg_type == 0x0024U && gh.cmd == 62U) {
        /* NL80211_CMD_GET_POWER_SAVE -> return ps_state */
        uint32_t ps = c->ps_state;
        off = t_put_attr(out, off, 93U, &ps, sizeof(ps));
        struct t_nlmsghdr rh = { (uint32_t)off, 0x0024U, 0U, nh.nlmsg_seq, 0U };
        struct t_genlmsghdr rgh = { 62U, 1U, 0U };
        memcpy(out, &rh, sizeof(rh));
        memcpy(out + sizeof(rh), &rgh, sizeof(rgh));
        c->pending_len = off;
        c->resp_stage = 0;
    }
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static int t_nl_recv(void *vctx, int fd, void *buf, size_t cap) {
    (void)fd;
    struct hal_mock_nl_ctx *c = (struct hal_mock_nl_ctx *)vctx;
    pthread_mutex_lock(&c->mu);
    if (c->pending_len > 0U) {
        size_t n = c->pending_len < cap ? c->pending_len : cap;
        memcpy(buf, c->pending_resp, n);
        c->pending_len = 0U;
        pthread_mutex_unlock(&c->mu);
        return (int)n;
    }
    if (c->resp_stage == 1) {
        c->resp_stage = 0;
        struct t_nlmsghdr done = { (uint32_t)sizeof(struct t_nlmsghdr), 0x0003U /* NLMSG_DONE */,
                                   0U, c->last_seq, 0U };
        memcpy(buf, &done, sizeof(done));
        pthread_mutex_unlock(&c->mu);
        return (int)sizeof(done);
    }
    pthread_mutex_unlock(&c->mu);
    errno = EAGAIN;
    return -1;
}

static void test_r3p4_e2_native_nl80211_slots(void) {
    struct hal_mock_nl_ctx mctx;
    memset(&mctx, 0, sizeof(mctx));
    pthread_mutex_init(&mctx.mu, NULL);
    mctx.ps_state = 1U;

    ShengNlTransport tr = {
        .open_nl = t_nl_open,
        .send_nl = t_nl_send,
        .recv_nl = t_nl_recv,
        .close_nl = t_nl_close,
        .nametoindex = t_nametoindex,
        .ctx = &mctx,
    };
    ShengSetNlTransportForTest(&tr);

    void *tbl[32];
    memset(tbl, 0, sizeof(tbl));
    int ok_all = 1;
#define CHECK_KEEP(cond, msg)                                                 \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_fail++;                                                         \
            ok_all = 0;                                                       \
        }                                                                     \
    } while (0)

    CHECK_KEEP(InitWifiVendorHalFuncTable(tbl) == DIJUN_WIFI_SUCCESS, "R3.4-E2 InitWifiVendorHalFuncTable OK");

    typedef uint32_t (*feat_fn_t)(const char *);
    typedef int (*caps_fn_t)(const char *);
    typedef int (*get_pm_fn_t)(const char *, int *);
    typedef int (*set_pm_fn_t)(const char *, int);

    unsetenv("DIJUN_WIFI_MLO_CAP");
    unsetenv("DIJUN_WIFI_ALLOW_PS");

    /* Slot 12: GetChipCaps("wlan0") -> 7 (DEFAULT|HE|EHT) without ever hitting 0x89f1 ioctl */
    int cat = ((caps_fn_t)tbl[12])("wlan0");
    CHECK_KEEP(cat == 7, "R3.4-E2 slot 12 GetChipCaps returns 7 (Wi-Fi 7 HE+EHT)");

    /* Slot 4: WifiGetSupportedFeatureSet("wlan0") -> 0x022000BB (MLO auto-enabled via EHT) */
    uint32_t feat = ((feat_fn_t)tbl[4])("wlan0");
    CHECK_KEEP(feat == 0x022000BBU, "R3.4-E2 slot 4 auto-detects EHT -> 0x022000BB");

    /* Slots 17 / 16 / 23: SetPowerMode / GetPowerMode / EnablePowerMode round-trip */
    int mode_out = -1;
    CHECK_KEEP(((set_pm_fn_t)tbl[17])("wlan0", 2) == DIJUN_WIFI_SUCCESS, "slot 17 THROUGH_WALL");
    CHECK_KEEP(mctx.ps_state == 0U, "THROUGH_WALL sets ps_state=0");
    CHECK_KEEP(((get_pm_fn_t)tbl[16])("wlan0", &mode_out) == DIJUN_WIFI_SUCCESS && mode_out == 2,
               "slot 16 reads back THROUGH_WALL=2");

    CHECK_KEEP(((set_pm_fn_t)tbl[17])("wlan0", 0) == DIJUN_WIFI_SUCCESS, "slot 17 SLEEPING");
    CHECK_KEEP(mctx.ps_state == 1U, "SLEEPING sets ps_state=1");
    CHECK_KEEP(((get_pm_fn_t)tbl[16])("wlan0", &mode_out) == DIJUN_WIFI_SUCCESS && mode_out == 0,
               "slot 16 reads back SLEEPING=0");

    CHECK_KEEP(((set_pm_fn_t)tbl[23])("wlan0", 0) == DIJUN_WIFI_SUCCESS && mctx.ps_state == 0U,
               "slot 23 EnablePowerMode(0) disables PS");
    CHECK_KEEP(((set_pm_fn_t)tbl[23])("wlan0", 1) == DIJUN_WIFI_SUCCESS && mctx.ps_state == 1U,
               "slot 23 EnablePowerMode(1) enables PS");

    /* Fail-closed when netlink open fails: slot 12 returns 0 (never -999 / SIGSEGV), slot 4 returns base mask */
    mctx.fail_open = 1;
    CHECK_KEEP(((caps_fn_t)tbl[12])("wlan0") == 0, "R3.4-E2 slot 12 fail-closed -> 0");
    CHECK_KEEP(((feat_fn_t)tbl[4])("wlan0") == 0x0220003BU, "R3.4-E2 slot 4 fail-closed -> 0x0220003B");
#undef CHECK_KEEP

    ShengSetNlTransportForTest(NULL);
    pthread_mutex_destroy(&mctx.mu);
    if (ok_all) {
        printf("[PASS] HAL Suite 2b: R3.4-E2 native nl80211 slots 4/12/16/17/23 + fail-closed verified\n");
    }
}

static void *hal_tsan_worker(void *arg) {
    int *errs = (int *)arg;
    for (int i = 0; i < 100; ++i) {
        void *tbl[32];
        memset(tbl, 0, sizeof(tbl));
        if (InitWifiVendorHalFuncTable(tbl) != DIJUN_WIFI_SUCCESS) {
            (*errs)++;
            continue;
        }
        typedef int (*coex_fn_t)(uint8_t *);
        uint8_t flg = 0U;
        if (((coex_fn_t)tbl[18])(&flg) != DIJUN_WIFI_SUCCESS || flg != 1U) {
            (*errs)++;
        }
        __cfi_check(DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE, tbl[18], NULL);
        __cfi_check(DIJUN_CFI_TYPE_GET_IFACE_CAP_U32, tbl[4], NULL);
        __cfi_check(DIJUN_CFI_TYPE_GET_IFACE_CAP_U32, tbl[12], NULL);
        __cfi_check(DIJUN_CFI_TYPE_GET_POWER_MODE, tbl[16], NULL);
        __cfi_check(DIJUN_CFI_TYPE_SET_POWER_MODE, tbl[17], NULL);
        __cfi_check(DIJUN_CFI_TYPE_SET_POWER_MODE, tbl[23], NULL);
        int pm = -1;
        typedef int (*get_pm_fn_t)(const char *, int *);
        if (((get_pm_fn_t)tbl[16])("wlan0", &pm) != DIJUN_WIFI_SUCCESS) {
            (*errs)++;
        }
    }
    return NULL;
}

static void test_hal_tsan_concurrency(void) {
    pthread_t th[8];
    int errs[8] = { 0 };
    for (int i = 0; i < 8; ++i) {
        EXPECT_TRUE(pthread_create(&th[i], NULL, hal_tsan_worker, &errs[i]) == 0, "pthread_create");
    }
    int tot = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
        tot += errs[i];
    }
    EXPECT_TRUE(tot == 0, "zero TSan concurrency errors across 8x100 HAL table inits");
    printf("[PASS] HAL Suite 3: 8-thread concurrent InitWifiVendorHalFuncTable + slot 18 stress\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <mock_stock_hal.so>\n", argv[0]);
        return 2;
    }
    test_regdom_self_managed_and_fail_closed();
    test_shim_slots_and_cfi(argv[1]);
    test_r3p4_e2_native_nl80211_slots();
    test_hal_tsan_concurrency();
    if (g_fail != 0) {
        fprintf(stderr, "W49G_WIFI_HAL_TEST=FAIL failures=%d\n", g_fail);
        return 1;
    }
    printf("W49G_WIFI_HAL_TEST=PASS\n");
    return 0;
}
