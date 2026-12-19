/* SPDX-License-Identifier: Apache-2.0
 * mock_stock_wifi_hal.c - Minimal mock of stock libwifi_hal_hw_stock.z.so
 * for offline Normal + ASan/UBSan + TSan verification of libwifi_hal_hw_shim.c.
 */
#include <stddef.h>
#include <stdint.h>

static int mock_stock_wifi_init(void **handle) {
    static int dummy_ctx = 0x6639;
    if (!handle) return -4;
    *handle = &dummy_ctx;
    return 0;
}

static int mock_stock_wait_drv(void) {
    return 0;
}

static int mock_stock_create_viface(void *handle, const char *ifname, int iface_type) {
    (void)handle;
    (void)ifname;
    (void)iface_type;
    return 0;
}

static int mock_stock_broken_set_cc(void *iface, const char *cc) {
    (void)iface;
    (void)cc;
    return -3; /* Simulates stock Broadcom vendor subcmd -EOPNOTSUPP */
}

static int mock_stock_hisilicon_only_triple(uint8_t *out_flag) {
    if (!out_flag) return -4;
    *out_flag = 0U; /* Simulates stock 0x985c rejecting "mt6639" */
    return 0;
}

static uint32_t mock_stock_broken_feat_set(const char *ifname) {
    (void)ifname;
    return 0xDEAD0004U; /* Must be intercepted by shim slot 4 */
}

static int mock_stock_crashing_get_chip_caps(const char *ifname) {
    (void)ifname;
    /* Simulates stock HisiSendCmdIoctl("CMD_WIFI_CATEGORY") returning garbage/crash under AT_SECURE=1 */
    return -999;
}

static int mock_stock_broken_get_pm(const char *ifname, int *mode) {
    (void)ifname;
    if (mode) *mode = -1;
    return -3;
}

static int mock_stock_broken_set_pm(const char *ifname, int mode) {
    (void)ifname;
    (void)mode;
    return -3;
}

static int mock_stock_broken_enable_pm(const char *ifname, int enable) {
    (void)ifname;
    (void)enable;
    return -3;
}

__attribute__((visibility("default")))
int InitWifiVendorHalFuncTable(void *fn_table) {
    if (!fn_table) return -4;
    void **slots = (void **)fn_table;
    slots[0] = (void *)&mock_stock_wifi_init;
    slots[1] = (void *)&mock_stock_wait_drv;
    slots[4] = (void *)&mock_stock_broken_feat_set;
    slots[9] = (void *)&mock_stock_create_viface;
    slots[12] = (void *)&mock_stock_crashing_get_chip_caps;
    slots[15] = (void *)&mock_stock_broken_set_cc;
    slots[16] = (void *)&mock_stock_broken_get_pm;
    slots[17] = (void *)&mock_stock_broken_set_pm;
    slots[18] = (void *)&mock_stock_hisilicon_only_triple;
    slots[23] = (void *)&mock_stock_broken_enable_pm;
    return 0;
}
