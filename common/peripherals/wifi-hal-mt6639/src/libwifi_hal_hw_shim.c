/* SPDX-License-Identifier: Apache-2.0
 * libwifi_hal_hw_shim.c - Cross-DSO CFI-compliant OpenHarmony Vendor WiFi HAL shim
 * for Xiaomi 15S Pro (dijun / MediaTek MT6639 Wi-Fi 7).
 *
 * Delegates all Vendor HAL function table slots to stock libwifi_hal_hw_stock.z.so
 * EXCEPT slot offset +0x78 (index 15: wifi_set_country_code), which replaces the
 * Broadcom/Hi110x-only vendor subcmd 0x100E with standard Linux nl80211
 * NL80211_CMD_GET_REG (idempotent check) + NL80211_CMD_REQ_SET_REG.
 *
 * Cross-DSO Clang CFI contract verified from libchip_controller_chip_interface_service_2.0.z.so:
 *   Call site 0x15af0..0x15b04 passes CallSiteTypeId = 0x6a9600678aee28d6ULL to __cfi_slowpath.
 *   Our exported __cfi_check strictly verifies exact target address AND CallSiteTypeId.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_wifi_regdom.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>

#define DIJUN_WIFI_HAL_FN_SET_CC_SLOT  15U  /* byte offset 0x78 in wifi_hal_fn */
#define DIJUN_CFI_TYPE_SET_COUNTRY_CODE 0x6a9600678aee28d6ULL

typedef int (*stock_init_fn_t)(void *fn_table);
typedef int (*wifi_set_cc_fn_t)(void *iface_handle, const char *country_code);

static pthread_once_t g_stock_once = PTHREAD_ONCE_INIT;
static void *g_stock_handle = NULL;
static stock_init_fn_t g_stock_init_fn = NULL;

static void load_stock_wifi_hal_once(void) {
    static const char *const kStockPaths[3] = {
        "/vendor/lib64/libwifi_hal_hw_stock.z.so",
        "/vendor/lib64/chipsetsdk/libwifi_hal_hw_stock.z.so",
        "libwifi_hal_hw_stock.z.so"
    };
    for (size_t i = 0; i < 3U; ++i) {
        g_stock_handle = dlopen(kStockPaths[i], RTLD_NOW | RTLD_LOCAL);
        if (g_stock_handle != NULL) {
            g_stock_init_fn = (stock_init_fn_t)dlsym(g_stock_handle, "InitWifiVendorHalFuncTable");
            if (g_stock_init_fn != NULL) {
                return;
            }
            dlclose(g_stock_handle);
            g_stock_handle = NULL;
        }
    }
}

static int dijun_mt6639_wifi_set_country_code(void *iface_handle, const char *country_code) {
    (void)iface_handle;
    return dijun_wifi_set_country_code_ext(country_code, NULL, NULL);
}

__attribute__((visibility("default")))
int InitWifiVendorHalFuncTable(void *fn_table) {
    if (!fn_table) {
        return DIJUN_WIFI_ERROR_INVALID_ARGS;
    }
    pthread_once(&g_stock_once, load_stock_wifi_hal_once);
    if (!g_stock_init_fn) {
        return DIJUN_WIFI_ERROR_UNINITIALIZED;
    }
    int rc = g_stock_init_fn(fn_table);
    if (rc != DIJUN_WIFI_SUCCESS) {
        return rc;
    }
    void **slots = (void **)fn_table;
    slots[DIJUN_WIFI_HAL_FN_SET_CC_SLOT] = (void *)&dijun_mt6639_wifi_set_country_code;
    return DIJUN_WIFI_SUCCESS;
}

__attribute__((visibility("default")))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data) {
    (void)diag_data;
    if (target_addr == (void *)&dijun_mt6639_wifi_set_country_code &&
        call_site_type_id == DIJUN_CFI_TYPE_SET_COUNTRY_CODE) {
        return;
    }
    if (target_addr == (void *)&InitWifiVendorHalFuncTable) {
        return;
    }
    __builtin_trap();
}
