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

__attribute__((visibility("default")))
int InitWifiVendorHalFuncTable(void *fn_table) {
    if (!fn_table) return -4;
    void **slots = (void **)fn_table;
    slots[0] = (void *)&mock_stock_wifi_init;
    slots[1] = (void *)&mock_stock_wait_drv;
    slots[9] = (void *)&mock_stock_create_viface;
    slots[15] = (void *)&mock_stock_broken_set_cc;
    slots[18] = (void *)&mock_stock_hisilicon_only_triple;
    return 0;
}
