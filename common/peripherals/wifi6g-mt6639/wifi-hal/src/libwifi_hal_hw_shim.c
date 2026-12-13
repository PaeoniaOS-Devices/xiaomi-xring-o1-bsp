/* SPDX-License-Identifier: Apache-2.0
 * libwifi_hal_hw_shim.c - Page-Aligned Cross-DSO CFI OpenHarmony Vendor WiFi HAL shim
 * for Xiaomi 15S Pro (dijun / MediaTek MT6639 Wi-Fi 7, 6GHz 320MHz Sta6gBw=6 + DBDC SoftAP).
 *
 * Root Causes Closed (Track 4 + Track 4):
 *   1. Cross-DSO CFI Page Alignment:
 *      ld-musl-aarch64.so.1 add_dso_to_cfi_shadow (0xb1888: tst x25, #0xfff) strictly
 *      rejects any DSO whose exported __cfi_check is not 4096-byte (0x1000) aligned.
 *      __cfi_check is explicitly __attribute__((aligned(4096), visibility("default"))).
 *   2. SONAME Self-Loop Elimination:
 *      Stock /vendor/lib64/libwifi_hal_hw_stock.z.so has its DT_SONAME patched to
 *      libwifi_hal_st.z.so so dlopen() loads the real stock vendor HAL rather than
 *      returning a handle to this shim (libwifi_hal_hw.z.so). Guarded against self-handle
 *      via dlsym address comparison (&InitWifiVendorHalFuncTable) as defense-in-depth.
 *   3. Cold-Boot +6.3s /dev/wmtWifi & wlan0 Readiness Wait + Self-Managed Regdom:
 *      Wraps InitWifiVendorHalFuncTable, slot 0 (wifi_initialize), and slot 1
 *      (wifi_wait_for_driver_ready) with bounded exponential backoff (up to 8000ms),
 *      while delegating slot 15 (+0x78: wifi_set_country_code) to wiphy-scoped nl80211
 *      GET_REG / REQ_SET_REG + GET_WIPHY band verification preserving 6GHz 320MHz.
 *   4. True DBDC STA (wlan0) + SoftAP (wlan1) + P2P Triple-Mode Coexistence (baseline):
 *      Stock libwifi_hal_hw_stock.z.so slot 18 (+0x90: wifi_check_coex_triple_mode @ 0x985c)
 *      hardcodes a Hisilicon chip whitelist ("bisheng"/"mp17c"/"mp12") against
 *      ohos.boot.odm.conn.schiptype, returning 0 on "mt6639" and forcing libchip_controller
 *      into mutually exclusive modeId=1 (killing STA wpa_host on wlan0 when enabling SoftAP).
 *      Intercepting slot 18 to set *out_flag = 1 enables full concurrent modeId=0 so
 *      CreateApIface dynamically creates virtual AP interface "wlan1" via NL80211_CMD_NEW_INTERFACE
 *      while keeping 5GHz/6GHz STA wlan0 online without interruption.
 *
 * Exact Clang Cross-DSO CallSiteTypeIds verified from
 * libchip_controller_chip_interface_service_2.0.z.so and stock libwifi_hal_hw_stock.z.so:
 *   - InitWifiVendorHalFuncTable     : 0xbc3ef1aa69900953ULL
 *   - slot 0  wifi_initialize        : 0xdc420616409582f4ULL
 *   - slot 1  wifi_wait_for_drv      : 0x439bb04cb288add0ULL
 *   - slot 15 wifi_set_cc            : 0x6a9600678aee28d6ULL
 *   - slot 18 wifi_check_coex_triple : 0xfdc5378a005e3f99ULL
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_wifi_regdom.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DIJUN_WIFI_HAL_FN_INIT_SLOT           0U   /* byte offset 0x00 in wifi_hal_fn */
#define DIJUN_WIFI_HAL_FN_WAIT_DRV_SLOT       1U   /* byte offset 0x08 in wifi_hal_fn */
#define DIJUN_WIFI_HAL_FN_GET_IFACE_NAME_SLOT 7U   /* byte offset 0x38 in wifi_hal_fn */
#define DIJUN_WIFI_HAL_FN_SET_CC_SLOT         15U  /* byte offset 0x78 in wifi_hal_fn */
#define DIJUN_WIFI_HAL_FN_COEX_TRIPLE_SLOT    18U  /* byte offset 0x90 in wifi_hal_fn */

#define DIJUN_CFI_TYPE_INIT_FUNC_TABLE      0xbc3ef1aa69900953ULL
#define DIJUN_CFI_TYPE_WIFI_INITIALIZE      0xdc420616409582f4ULL
#define DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER     0x439bb04cb288add0ULL
#define DIJUN_CFI_TYPE_SET_COUNTRY_CODE     0x6a9600678aee28d6ULL
#define DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE    0xfdc5378a005e3f99ULL

typedef int (*stock_init_table_fn_t)(void *fn_table);
typedef int (*wifi_initialize_fn_t)(void **handle);
typedef int (*wifi_wait_drv_fn_t)(void);
typedef int (*wifi_get_iface_name_fn_t)(void *iface_handle, char *name, size_t size);
typedef int (*wifi_set_cc_fn_t)(void *iface_handle, const char *country_code);
typedef int (*wifi_check_coex_triple_fn_t)(uint8_t *out_flag);

static pthread_mutex_t g_shim_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_stock_handle = NULL;
static stock_init_table_fn_t g_stock_init_table_fn = NULL;
static wifi_initialize_fn_t g_stock_wifi_init_fn = NULL;
static wifi_wait_drv_fn_t g_stock_wait_drv_fn = NULL;
static wifi_get_iface_name_fn_t g_stock_get_iface_name_fn = NULL;

__attribute__((visibility("default")))
int InitWifiVendorHalFuncTable(void *fn_table);

static void ensure_stock_wifi_hal_loaded_locked(void) {
    if (g_stock_handle != NULL && g_stock_init_table_fn != NULL) {
        return;
    }
    const char *env_stock = getenv("DIJUN_WIFI_STOCK_HAL_PATH");
    const char *paths[4];
    size_t npaths = 0U;
    if (env_stock != NULL && env_stock[0] != '\0') {
        paths[npaths++] = env_stock;
    }
    paths[npaths++] = "/vendor/lib64/libwifi_hal_hw_stock.z.so";
    paths[npaths++] = "/vendor/lib64/chipsetsdk/libwifi_hal_hw_stock.z.so";
    paths[npaths++] = "libwifi_hal_st.z.so";

    for (size_t i = 0U; i < npaths; ++i) {
        void *hdl = dlopen(paths[i], RTLD_NOW | RTLD_LOCAL);
        if (hdl == NULL) {
            continue;
        }
        void *sym = dlsym(hdl, "InitWifiVendorHalFuncTable");
        /* Defense-in-depth: refuse handle if SONAME collision ever resolves back to ourselves */
        if (sym != NULL && sym != (void *)&InitWifiVendorHalFuncTable) {
            g_stock_handle = hdl;
            g_stock_init_table_fn = (stock_init_table_fn_t)sym;
            return;
        }
        dlclose(hdl);
    }
}

static int dijun_mt6639_wifi_initialize(void **handle) {
    int wait_rc = dijun_wifi_wait_hw_ready_ext(NULL, NULL);
    wifi_initialize_fn_t fn = NULL;
    pthread_mutex_lock(&g_shim_lock);
    fn = g_stock_wifi_init_fn;
    pthread_mutex_unlock(&g_shim_lock);
    if (fn == NULL) {
        return (wait_rc != DIJUN_WIFI_SUCCESS) ? wait_rc : DIJUN_WIFI_ERROR_UNINITIALIZED;
    }
    return fn(handle);
}

static int dijun_mt6639_wifi_wait_for_driver_ready(void) {
    int wait_rc = dijun_wifi_wait_hw_ready_ext(NULL, NULL);
    if (wait_rc == DIJUN_WIFI_SUCCESS) {
        return DIJUN_WIFI_SUCCESS;
    }
    wifi_wait_drv_fn_t fn = NULL;
    pthread_mutex_lock(&g_shim_lock);
    fn = g_stock_wait_drv_fn;
    pthread_mutex_unlock(&g_shim_lock);
    if (fn != NULL) {
        return fn();
    }
    return wait_rc;
}

static int dijun_mt6639_wifi_set_country_code(void *iface_handle, const char *country_code) {
    char ifname[16];
    memset(ifname, 0, sizeof(ifname));
    const char *preferred_ifname = NULL;
    if (iface_handle != NULL) {
        wifi_get_iface_name_fn_t get_name_fn = NULL;
        pthread_mutex_lock(&g_shim_lock);
        get_name_fn = g_stock_get_iface_name_fn;
        pthread_mutex_unlock(&g_shim_lock);
        /* Stock slot 7 (+0x38, 0x8420) copies up to 16 bytes via strncpy_s and writes NUL at [15]. */
        if (get_name_fn != NULL &&
            get_name_fn(iface_handle, ifname, sizeof(ifname)) == DIJUN_WIFI_SUCCESS) {
            ifname[sizeof(ifname) - 1U] = '\0';
            if (ifname[0] != '\0') {
                preferred_ifname = ifname;
            }
        }
    }
    return dijun_wifi_set_country_code_for_iface(preferred_ifname, country_code, NULL, NULL);
}

static int dijun_mt6639_wifi_check_coex_triple_mode(uint8_t *out_flag) {
    if (out_flag == NULL) {
        return DIJUN_WIFI_ERROR_INVALID_ARGS;
    }
    /* MediaTek MT6639 natively supports DBDC concurrent STA (wlan0) + SoftAP (wlan1) + P2P */
    *out_flag = 1U;
    return DIJUN_WIFI_SUCCESS;
}

int InitWifiVendorHalFuncTable(void *fn_table) {
    if (fn_table == NULL) {
        return DIJUN_WIFI_ERROR_INVALID_ARGS;
    }

    (void)dijun_wifi_wait_hw_ready_ext(NULL, NULL);

    stock_init_table_fn_t init_fn = NULL;
    pthread_mutex_lock(&g_shim_lock);
    ensure_stock_wifi_hal_loaded_locked();
    init_fn = g_stock_init_table_fn;
    pthread_mutex_unlock(&g_shim_lock);

    if (init_fn == NULL) {
        return DIJUN_WIFI_ERROR_UNINITIALIZED;
    }

    int rc = init_fn(fn_table);
    if (rc != DIJUN_WIFI_SUCCESS) {
        return rc;
    }

    void **slots = (void **)fn_table;
    pthread_mutex_lock(&g_shim_lock);
    if (slots[DIJUN_WIFI_HAL_FN_INIT_SLOT] != NULL &&
        slots[DIJUN_WIFI_HAL_FN_INIT_SLOT] != (void *)&dijun_mt6639_wifi_initialize) {
        g_stock_wifi_init_fn = (wifi_initialize_fn_t)slots[DIJUN_WIFI_HAL_FN_INIT_SLOT];
    }
    if (slots[DIJUN_WIFI_HAL_FN_WAIT_DRV_SLOT] != NULL &&
        slots[DIJUN_WIFI_HAL_FN_WAIT_DRV_SLOT] != (void *)&dijun_mt6639_wifi_wait_for_driver_ready) {
        g_stock_wait_drv_fn = (wifi_wait_drv_fn_t)slots[DIJUN_WIFI_HAL_FN_WAIT_DRV_SLOT];
    }
    if (slots[DIJUN_WIFI_HAL_FN_GET_IFACE_NAME_SLOT] != NULL) {
        g_stock_get_iface_name_fn =
            (wifi_get_iface_name_fn_t)slots[DIJUN_WIFI_HAL_FN_GET_IFACE_NAME_SLOT];
    }
    slots[DIJUN_WIFI_HAL_FN_INIT_SLOT] = (void *)&dijun_mt6639_wifi_initialize;
    slots[DIJUN_WIFI_HAL_FN_WAIT_DRV_SLOT] = (void *)&dijun_mt6639_wifi_wait_for_driver_ready;
    slots[DIJUN_WIFI_HAL_FN_SET_CC_SLOT] = (void *)&dijun_mt6639_wifi_set_country_code;
    slots[DIJUN_WIFI_HAL_FN_COEX_TRIPLE_SLOT] = (void *)&dijun_mt6639_wifi_check_coex_triple_mode;
    pthread_mutex_unlock(&g_shim_lock);

    return DIJUN_WIFI_SUCCESS;
}

#if defined(__clang__)
__attribute__((aligned(4096), visibility("default"), used,
               no_sanitize("undefined", "function", "address", "thread")))
#else
__attribute__((aligned(4096), visibility("default"), used))
#endif
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data) {
    (void)diag_data;
    if (target_addr == (void *)&dijun_mt6639_wifi_set_country_code &&
        call_site_type_id == DIJUN_CFI_TYPE_SET_COUNTRY_CODE) {
        return;
    }
    if (target_addr == (void *)&dijun_mt6639_wifi_check_coex_triple_mode &&
        call_site_type_id == DIJUN_CFI_TYPE_CHECK_COEX_TRIPLE) {
        return;
    }
    if (target_addr == (void *)&dijun_mt6639_wifi_initialize &&
        call_site_type_id == DIJUN_CFI_TYPE_WIFI_INITIALIZE) {
        return;
    }
    if (target_addr == (void *)&dijun_mt6639_wifi_wait_for_driver_ready &&
        call_site_type_id == DIJUN_CFI_TYPE_WIFI_WAIT_DRIVER) {
        return;
    }
    if (target_addr == (void *)&InitWifiVendorHalFuncTable &&
        call_site_type_id == DIJUN_CFI_TYPE_INIT_FUNC_TABLE) {
        return;
    }
    __builtin_trap();
}
