/* SPDX-License-Identifier: Apache-2.0
 * xring_stage1_router.h - Dual-slot (_a/_b) `init_boot` Stage-1 Smart Router
 * Fixes all legacy hardware entry gaps:
 *   1. Private `/stage1_dev` tmpfs + sysfs char/block populator (`# CONFIG_DEVTMPFS is not set`)
 *   2. Exact bootconfig `hwid.ko` numeric params + 20-module UFS + Clock (xr-clk) &
 *      `dijun_wdt_pm_guard` closure
 *   3. `rec_populate_block_by_name` BEFORE reading `misc` & `recovery_<slot>`
 *   4. Dual `misc` BCB (`0x0000` `boot-updater`/`--user_wipe_data`) + `DJBC` (`0x1000`) +
 *      `500ms` `KEY_VOLUMEUP` + `bootconfig` 4-way routing on both `_a` and `_b` slots!
 */
#ifndef XRING_O1_STAGE1_ROUTER_H
#define XRING_O1_STAGE1_ROUTER_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    STAGE1_SLOT_UNKNOWN  = 0,
    STAGE1_SLOT_A        = 1,
    STAGE1_SLOT_B        = 2,
    STAGE1_SLOT_CONFLICT = 3
} stage1_slot_t;

typedef enum {
    STAGE1_ROUTE_FAIL_CLOSED_HOLD    = 0,
    STAGE1_ROUTE_STOCK_A_PASSTHROUGH = 1,
    STAGE1_ROUTE_HMOS_MAIN           = 2,
    STAGE1_ROUTE_RECOVERY_UI         = 3,
    STAGE1_ROUTE_RECOVERY_AUTO_OTA   = 4,
    STAGE1_ROUTE_FASTBOOTD           = 5,
    STAGE1_ROUTE_RECOVERY_WIPE_DATA  = 6,
    STAGE1_ROUTE_CHARGER_UI          = 7
} stage1_route_t;

#define STAGE1_CMDLINE_BUF_CAP    4096U
#define STAGE1_BOOTCONFIG_BUF_CAP 36864U

typedef struct {
    int has_force_normal_boot_one;
    int has_force_normal_boot_zero;
    int bootconfig_valid;
    int bootconfig_truncated;
    int has_recovery_binary;
    int explicit_charger;
    int explicit_recovery;
    int mtdoops_recovery;
    int implicit_recovery;
} stage1_boot_signals_t;

typedef struct {
    stage1_slot_t active_slot;
    stage1_route_t route;
    int djbc_consumed;
    int bcb_matched;
    int fallback_from_corrupt_recovery;
    int slot_fallback_warn;
    stage1_boot_signals_t signals;
    char slot_suffix[4];
    char recovery_part[32];
    char ota_pkg_path[128];
    char reason[64];
} stage1_route_plan_t;

int stage1_prepare_early_devfs(const char *root_prefix);
stage1_slot_t stage1_detect_active_slot(const char *cmdline, const char *bootconfig);
stage1_slot_t stage1_resolve_slot_suffix(const char *cmdline,
                                         const char *bootconfig,
                                         char out_suffix[4],
                                         int *out_fallback_warn);
stage1_slot_t stage1_resolve_slot_from_files(const char *cmdline_path,
                                             const char *bootconfig_path,
                                             char out_suffix[4],
                                             int *out_truncated_warn);
int stage1_format_slot_partition(const char *base_name,
                                 const char *slot_suffix,
                                 char *out_buf,
                                 size_t out_cap);

int stage1_read_proc_text(const char *path,
                          char *out,
                          size_t cap,
                          size_t *out_len,
                          int *out_truncated);
void stage1_trim_truncated_bootconfig(char *bootconfig);

int stage1_boot_text_requests_charger(const char *txt);
int stage1_boot_text_requests_explicit_recovery(const char *txt);
int stage1_boot_text_has_force_normal_boot_one(const char *txt);

int stage1_decide_route_full(const char *misc_path,
                             int volup_pressed,
                             const char *cmdline,
                             const char *bootconfig,
                             int has_recovery_binary,
                             int bootconfig_truncated,
                             stage1_route_plan_t *out_plan);

int stage1_decide_route_ex(const char *misc_path,
                           int volup_pressed,
                           const char *cmdline,
                           const char *bootconfig,
                           int has_recovery_binary,
                           stage1_route_plan_t *out_plan);

int stage1_decide_route_v22(const char *misc_path,
                            int volup_pressed,
                            const char *cmdline,
                            const char *bootconfig,
                            stage1_route_plan_t *out_plan);

int stage1_unpack_recovery_bootimg(const char *recovery_img_path,
                                   const char *dest_root_dir,
                                   uint32_t *out_files_unpacked,
                                   char *err_buf, size_t err_cap);

/* Extract validated AUTO_OTA package path from `/run/dijun_recovery_mode` text
 * written by Stage-1 (`auto_ota:<abs_path>`). Returns 1 if matched, 0 otherwise,
 * or -1 on invalid output buffer (`out_pkg_path == NULL || out_cap == 0`). */
int stage1_extract_auto_ota_pkg(const char *stage1_mode,
                                char *out_pkg_path, size_t out_cap);

/* Select pending AUTO_OTA source and DJBC consume status (R2 P0-1):
 * Only bind djbc_auto_ota_consumed / djbc_auto_ota_consume_rc when the selected
 * source is literally DJBC_MODE_AUTO_OTA with a non-empty ota_pkg_path.
 * Residual DJBC_MODE_NORMAL/RECOVERY blocks never suppress BCB --update_package.
 * Returns 1 when an AUTO_OTA source is selected, 0 when none pending, or -1 on error. */
int stage1_select_auto_ota_source(int have_s1_auto_ota,
                                  const char *s1_auto_ota_pkg,
                                  int have_djbc,
                                  uint32_t djbc_target_mode,
                                  const char *djbc_ota_pkg_path,
                                  size_t djbc_ota_pkg_cap,
                                  int djbc_auto_ota_consumed,
                                  int djbc_auto_ota_consume_rc,
                                  int bcb_is_update_pkg,
                                  const char *bcb_update_pkg_path,
                                  char *out_pkg_path,
                                  size_t out_pkg_cap,
                                  int *out_consumed_flag,
                                  int *out_consume_rc);

int stage1_prepare_recovery_or_fallback(const char *recovery_img_path,
                                        const char *dest_root_dir,
                                        stage1_route_plan_t *io_plan,
                                        char *err_buf, size_t err_cap);

#endif
