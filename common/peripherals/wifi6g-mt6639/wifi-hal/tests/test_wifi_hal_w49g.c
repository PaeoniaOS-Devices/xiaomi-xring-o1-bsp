/* SPDX-License-Identifier: Apache-2.0
 * test_wifi_hal_w49g.c - Host Normal + ASan/UBSan + TSan test suite for
 * libwifi_hal_hw_shim.c & dijun_wifi_regdom.c (Track 4).
 */
#define _GNU_SOURCE

#include "dijun_wifi_regdom.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int InitWifiVendorHalFuncTable(void *fn_table);
extern void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data);

#define DIJUN_CFI_TYPE_INIT_FUNC_TABLE      0xbc3ef1aa69900953ULL
#define DIJUN_CFI_TYPE_WIFI_INITIALIZE      0xdc420616409582f4ULL
#define DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER     0x439bb04cb288add0ULL
#define DIJUN_CFI_TYPE_SET_COUNTRY_CODE     0x6a9600678aee28d6ULL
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
                fn_table[15] != NULL && fn_table[18] != NULL,
                "slots 0, 1, 15, 18 populated");
    /* Unwrapped stock slot (e.g. slot 9 create_virtual_interface) preserved */
    EXPECT_TRUE(fn_table[9] != NULL, "stock slot 9 preserved");

    /* Verify Cross-DSO CFI checks pass for all 5 intercepted entrypoints */
    __cfi_check(DIJUN_CFI_TYPE_INIT_FUNC_TABLE, (void *)&InitWifiVendorHalFuncTable, NULL);
    __cfi_check(DIJUN_CFI_TYPE_WIFI_INITIALIZE, fn_table[0], NULL);
    __cfi_check(DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER, fn_table[1], NULL);
    __cfi_check(DIJUN_CFI_TYPE_SET_COUNTRY_CODE, fn_table[15], NULL);
    __cfi_check(DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE, fn_table[18], NULL);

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

    unlink(wmt_p);
    rmdir(wlan_p);
    rmdir(tmp_dir);
    printf("[PASS] HAL Suite 2: 4096B __cfi_check + slot 0/1/15/18 + DBDC triple-mode flag=1\n");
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
    test_hal_tsan_concurrency();
    if (g_fail != 0) {
        fprintf(stderr, "W49G_WIFI_HAL_TEST=FAIL failures=%d\n", g_fail);
        return 1;
    }
    printf("W49G_WIFI_HAL_TEST=PASS\n");
    return 0;
}
