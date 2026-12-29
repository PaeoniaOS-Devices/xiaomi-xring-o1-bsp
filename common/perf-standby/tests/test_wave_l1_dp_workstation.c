/* SPDX-License-Identifier: Apache-2.0
 * test_wave_l1_dp_workstation.c - R3 complete ASan/UBSan/LSan + TSan + real dlopen suite:
 *   1. EDID 1.3/1.4 + CTA-861 VIC 97/107 4K60 + HDR10 ST2084 + PNP 1..26 + short EDID reject.
 *   2. Real runtime 4-key dp_pc_mode.conf consumer (enabled, expand_enabled, auto_pc_mode,
 *      external_default_mode -> persist.dijun.pc_desktop.active, persist.sceneboard.ispcmode,
 *      persist.dijun.dp_external_mode, persist.display.expand.enabled; zero dp_pc_effective.para)
 *      with honest pc_param_sync_count / pc_param_sync_fail_count accounting.
 *   3. Real dlopen("libbegetutil.z.so") shared-library test WITHOUT mock_param_hook
 *      (real .so returning 0, real .so returning -1, and missing .so returning -ENOSYS).
 *   4. Per-monitor 11-col TSV persistence (last_seen_ms cross-restart LRU, max-16 cap) +
 *      sanitize-before-len + disconnected set_monitor_mode rejected.
 *   5. 80% bypass charging linkage + alert-only escape hatch (ALERT_NO_WIRELESS ->
 *      ALERT_TIMEOUT -> WIRELESS_ALIVE recovery) + zero BRI=0 writes + card0_fd_violations==0.
 *   6. Subprocess tests: startup-disconnected auto-exit <= 3000 ms, plug->POLL->unplug <= 3000 ms,
 *      no-Netlink default-arg unplug <= 3000 ms (NO IPC POLL!), plug->unplug->replug->unplug,
 *      connected SIGTERM restore, strict CLI range rejection, socket 0660 & inode-safe unlink.
 *   7. Multi-threaded TSan concurrency stress (4 workers, race=0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/dp_workstation/include/dijun_dp_ws_v2.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        g_checks++;                                                                  \
        if (!(cond)) {                                                               \
            g_fails++;                                                               \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        }                                                                            \
    } while (0)

static void mkdir_p_local(const char *path) {
    char tmp[W41R5_PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_rel(const char *root, const char *rel, const void *data, size_t len) {
    char full[W41R5_PATH_MAX], dir[W41R5_PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl > dir) {
        *sl = '\0';
        mkdir_p_local(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, data, len);
        (void)w;
        close(fd);
    }
}

static void write_txt_rel(const char *root, const char *rel, const char *txt) {
    write_file_rel(root, rel, txt, strlen(txt));
}

static void rm_tree_safe(const char *path, int depth) {
    if (!path || depth > 16) return;
    DIR *d = opendir(path);
    if (!d) { (void)unlink(path); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[W41R5_PATH_MAX];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(c, &st) == 0 && S_ISDIR(st.st_mode)) rm_tree_safe(c, depth + 1);
        else (void)unlink(c);
    }
    closedir(d);
    (void)rmdir(path);
}

static void build_synthetic_edid(uint8_t out[256], uint16_t mfg_raw, uint16_t prod, uint32_t serial,
                                 uint8_t vic, const char *name, bool bad_ext_sum) {
    memset(out, 0, 256U);
    static const uint8_t hdr[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
    memcpy(out, hdr, 8U);
    out[8] = (uint8_t)(mfg_raw >> 8);
    out[9] = (uint8_t)(mfg_raw & 0xFFU);
    out[10] = (uint8_t)(prod & 0xFFU);
    out[11] = (uint8_t)((prod >> 8) & 0xFFU);
    out[12] = (uint8_t)(serial & 0xFFU);
    out[13] = (uint8_t)((serial >> 8) & 0xFFU);
    out[14] = (uint8_t)((serial >> 16) & 0xFFU);
    out[15] = (uint8_t)((serial >> 24) & 0xFFU);
    out[18] = 1U; out[19] = 4U;

    uint8_t *d0 = out + 54U;
    uint16_t pclk = 53325U;
    d0[0] = (uint8_t)(pclk & 0xFFU);
    d0[1] = (uint8_t)(pclk >> 8);
    d0[2] = (uint8_t)(3840U & 0xFFU);
    d0[3] = (uint8_t)(160U & 0xFFU);
    d0[4] = (uint8_t)(((3840U >> 8) << 4) | ((160U >> 8) & 0xFU));
    d0[5] = (uint8_t)(2160U & 0xFFU);
    d0[6] = (uint8_t)(62U & 0xFFU);
    d0[7] = (uint8_t)(((2160U >> 8) << 4) | ((62U >> 8) & 0xFU));

    uint8_t *d1 = out + 72U;
    d1[3] = 0xFCU;
    size_t nlen = strlen(name);
    if (nlen > 12U) nlen = 12U;
    memcpy(d1 + 5U, name, nlen);
    d1[5U + nlen] = 0x0AU;

    out[126] = 1U;
    uint8_t sum = 0U;
    for (size_t i = 0U; i < 127U; ++i) sum = (uint8_t)(sum + out[i]);
    out[127] = (uint8_t)(0U - sum);

    uint8_t *ext = out + 128U;
    ext[0] = 0x02U; ext[1] = 0x03U;
    ext[4] = (uint8_t)((2U << 5) | 1U);
    ext[5] = vic;
    ext[6] = (uint8_t)((7U << 5) | 3U);
    ext[7] = 0x06U;
    ext[8] = 0x04U;
    ext[9] = 0x01U;
    ext[2] = 10U;
    uint8_t esum = 0U;
    for (size_t i = 0U; i < 127U; ++i) esum = (uint8_t)(esum + ext[i]);
    ext[127] = bad_ext_sum ? (uint8_t)(esum + 1U) : (uint8_t)(0U - esum);
}

static const uint16_t kMfgDel = (uint16_t)((4U << 10) | (5U << 5) | 12U);

typedef struct {
    pthread_mutex_t mu;
    int calls;
    int ret_code;
    char last_desktop[16];
    char last_pcmode[16];
    char last_expand[16];
    char last_ext_mode[16];
} param_cap_t;

static int mock_param_hook(const char *key, const char *val, void *ctx) {
    param_cap_t *pc = (param_cap_t *)ctx;
    pthread_mutex_lock(&pc->mu);
    pc->calls++;
    int rc = pc->ret_code;
    if (strcmp(key, "persist.dijun.pc_desktop.active") == 0) snprintf(pc->last_desktop, sizeof(pc->last_desktop), "%s", val);
    else if (strcmp(key, "persist.sceneboard.ispcmode") == 0) snprintf(pc->last_pcmode, sizeof(pc->last_pcmode), "%s", val);
    else if (strcmp(key, "persist.display.expand.enabled") == 0) snprintf(pc->last_expand, sizeof(pc->last_expand), "%s", val);
    else if (strcmp(key, "persist.dijun.dp_external_mode") == 0) snprintf(pc->last_ext_mode, sizeof(pc->last_ext_mode), "%s", val);
    pthread_mutex_unlock(&pc->mu);
    return rc;
}

static void test_edid_and_pnp_guard(void) {
    uint8_t e97[256], e107[256], ebad[256], epnp[256];
    build_synthetic_edid(e97, kMfgDel, 0x4123U, 0x11223344U, 97U, "DELL-U2723Q", false);
    dp2_edid_info_t info;
    CHECK(dp2_parse_edid_bytes(e97, sizeof(e97), &info) == W41R5_OK, "VIC 97 parse OK");
    CHECK(info.valid_header && info.checksum_ok && info.ext_checksum_ok, "checksums OK");
    CHECK(strcmp(info.vendor_pnp, "DEL") == 0, "vendor DEL");
    CHECK(info.product_code == 0x4123U && info.serial_num == 0x11223344U, "product/serial");
    CHECK(strcmp(info.monitor_name, "DELL-U2723Q") == 0, "monitor name");
    CHECK(info.supports_4k60 && info.supports_hdr10_pq, "4K60 + HDR10 PQ");

    build_synthetic_edid(e107, kMfgDel, 0x5555U, 0x99887766U, 107U, "HDR-WIDE", false);
    CHECK(dp2_parse_edid_bytes(e107, sizeof(e107), &info) == W41R5_OK, "VIC 107 parse OK");
    CHECK(info.supports_4k60 && info.supports_hdr10_pq, "VIC 107 4K60 + HDR10");

    build_synthetic_edid(ebad, kMfgDel, 0x1111U, 0x2222U, 97U, "BAD-EXT", true);
    CHECK(dp2_parse_edid_bytes(ebad, sizeof(ebad), &info) == W41R5_OK &&
          !info.ext_checksum_ok && !info.supports_hdr10_pq, "corrupt CTA-861 rejected");

    /* P1-A restored: short EDID MUST be rejected */
    uint8_t bogus[64] = {0};
    CHECK(dp2_parse_edid_bytes(bogus, sizeof(bogus), &info) != W41R5_OK, "short EDID rejected");

    /* P2-2: Out-of-range 5-bit PNP code (0 or 27) must map to UNK */
    build_synthetic_edid(epnp, (uint16_t)((27U << 10) | (0U << 5) | 5U), 0x0001U, 1U, 97U, "BAD-PNP", false);
    CHECK(dp2_parse_edid_bytes(epnp, sizeof(epnp), &info) == W41R5_OK &&
          strcmp(info.vendor_pnp, "UNK") == 0, "invalid 5-bit PNP mapped to UNK");
}

static void test_pc_mode_consumer_alert_escape_and_lru_persistence(void) {
    char tmpl[] = "/tmp/dijun-wl1r3-core-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp core");
    if (!root) return;

    uint8_t edid[256];
    build_synthetic_edid(edid, kMfgDel, 0xA001U, 0xCAFEBABEU, 97U, "PAE-4K60", false);
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", edid, sizeof(edid));
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/modes", "3840x2160\n1920x1080\n");
    write_txt_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "4096\n");
    write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "charge80\n");
    write_txt_rel(root, "/sys/class/net/wlan0/operstate", "down\n");
    write_txt_rel(root, "/proc/net/tcp", "");
    write_txt_rel(root, "/proc/net/tcp6", "");
    write_txt_rel(root, "/data/vendor/dijun/dp_pc_mode.conf",
                  "enabled=1\n"
                  "expand_enabled=1\n"
                  "auto_pc_mode=1\n"
                  "external_default_mode=2\n");

    dp2_workstation_t ws;
    param_cap_t pc;
    memset(&pc, 0, sizeof(pc));
    pthread_mutex_init(&pc.mu, NULL);

    CHECK(dp2_workstation_init(&ws, root, 100ULL) == W41R5_OK, "init");
    dp2_workstation_set_param_hook(&ws, mock_param_hook, &pc);

    /* P1-3: set_monitor_mode MUST reject while disconnected (zero ghost profile) */
    CHECK(dp2_workstation_set_monitor_mode(&ws, DP2_MON_MODE_PC, 500ULL) != W41R5_OK,
          "set_monitor_mode rejected when disconnected");
    CHECK(ws.profile_count == 0U, "zero ghost monitor profiles");

    /* Plug in -> consumes ALL 4 runtime dp_pc_mode.conf keys (external_default_mode=2 -> pc) */
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
    CHECK(dp2_workstation_poll_hotplug(&ws, 1000ULL) == W41R5_OK, "plug connect");
    CHECK(ws.dp_connected && ws.bypass80_active, "connected & bypass active");
    CHECK(ws.pc_policy.loaded && ws.pc_policy.enabled && ws.pc_policy.auto_pc_mode, "4-key pc_mode loaded");
    CHECK(ws.active_monitor_mode == DP2_MON_MODE_PC, "external_default_mode=2 drove initial pc mode");
    CHECK(strcmp(pc.last_desktop, "1") == 0 && strcmp(pc.last_pcmode, "true") == 0 &&
          strcmp(pc.last_expand, "1") == 0 && strcmp(pc.last_ext_mode, "pc") == 0,
          "SetParameter hook synced all 4 runtime keys");
    CHECK(ws.pc_param_sync_count == 4ULL && ws.pc_param_sync_fail_count == 0ULL,
          "honest sync_count==4 fail_count==0 on rc==0");

    /* P0-2 (R3): dead dp_pc_effective.para MUST NOT be written */
    char eff_p[W41R5_PATH_MAX];
    struct stat eff_st;
    snprintf(eff_p, sizeof(eff_p), "%s/data/vendor/dijun/fusion/dp_pc_effective.para", root);
    CHECK(lstat(eff_p, &eff_st) != 0, "dead dp_pc_effective.para not created");

    /* Verify honest failure accounting when hook returns -EACCES */
    pc.ret_code = -EACCES;
    CHECK(dp2_workstation_reload_pc_mode_conf(&ws) == W41R5_OK, "reload with failing SetParameter");
    CHECK(ws.pc_param_sync_count == 4ULL && ws.pc_param_sync_fail_count == 4ULL,
          "failed SetParameter increments fail_count only (sync=%llu fail=%llu)",
          (unsigned long long)ws.pc_param_sync_count, (unsigned long long)ws.pc_param_sync_fail_count);
    pc.ret_code = 0;

    /* P1-A restored: alert-only escape hatch + ALERT_TIMEOUT + smart_chg dp\n + backlight 4096 */
    long bri_val = -1;
    char bri_p[W41R5_PATH_MAX];
    snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    CHECK(ws.wireless_escape_alert && ws.escape_state == DP2_ESC_ALERT_NO_WIRELESS,
          "alert-only when wlan0 down");
    CHECK(w41r5_read_long(bri_p, &bri_val) == W41R5_OK && bri_val == 4096L,
          "alert-only preserves backlight (got %ld)", bri_val);

    char sc_p[W41R5_PATH_MAX], sc_buf[32] = {0};
    snprintf(sc_p, sizeof(sc_p), "%s/data/vendor/dijun_smart_chg.mode", root);
    CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
          strcmp(sc_buf, "dp\n") == 0, "smart_chg switched to dp");

    CHECK(dp2_workstation_watchdog_tick(&ws, 1200ULL) == W41R5_OK, "watchdog timeout");
    CHECK(ws.escape_state == DP2_ESC_ALERT_TIMEOUT, "timeout alert state");
    CHECK(w41r5_read_long(bri_p, &bri_val) == W41R5_OK && bri_val == 4096L,
          "backlight still 4096 after ALERT_TIMEOUT");

    /* Save preferred mode = pc and unplug -> resets params + restores charge80 */
    CHECK(dp2_workstation_set_monitor_mode(&ws, DP2_MON_MODE_PC, 1300ULL) == W41R5_OK, "set mode pc");
    CHECK(dp2_workstation_set_connected(&ws, false, 0U, 0U, 1500ULL) == W41R5_OK, "unplug");
    CHECK(strcmp(pc.last_desktop, "0") == 0 && strcmp(pc.last_pcmode, "false") == 0, "unplug resets params");
    CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
          strcmp(sc_buf, "charge80\n") == 0, "smart_chg restored to charge80");
    dp2_workstation_destroy(&ws);

    /* P1-A restored: bring wireless escape hatch UP, re-init, verify recovery + JSON flags + card0_fd==0 */
    write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_txt_rel(root, "/proc/net/tcp",
                  "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
                  "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n");
    CHECK(dp2_workstation_init(&ws, root, 100ULL) == W41R5_OK, "re-init with wireless up");
    dp2_workstation_set_param_hook(&ws, mock_param_hook, &pc);
    CHECK(ws.profile_count == 1U, "profile reloaded from dp_monitors.tsv");
    CHECK(dp2_workstation_set_connected(&ws, true, 0U, 0U, 1800ULL) == W41R5_OK, "re-plug wireless up");
    CHECK(ws.active_monitor_mode == DP2_MON_MODE_PC, "remembered preferred mode=pc");
    CHECK(ws.wireless_escape_alive && !ws.wireless_escape_alert &&
          ws.escape_state == DP2_ESC_WIRELESS_ALIVE, "escape alive clears alert");
    char st_json[2048];
    CHECK(dp2_workstation_format_status(&ws, st_json, sizeof(st_json)) == W41R5_OK, "status json");
    CHECK(strstr(st_json, "\"bri_zero_write_disabled\":true") != NULL, "bri_zero_write_disabled flag");
    CHECK(strstr(st_json, "\"sovereign_sock_removed\":true") != NULL, "sovereign_sock_removed flag");
    CHECK(strstr(st_json, "\"touch_240hz_removed\":true") != NULL, "touch_240hz_removed flag");
    CHECK(strstr(st_json, "\"pc_param_sync_fail_cnt\":0") != NULL, "pc_param_sync_fail_cnt in json");
    CHECK(ws.card0_fd_violations == 0U, "zero card0 fd violations");
    dp2_workstation_destroy(&ws);

    /* P1-3: Cross-restart last_seen_ms LRU eviction + max-16 cap */
    CHECK(dp2_workstation_init(&ws, root, 100ULL) == W41R5_OK, "re-init for LRU");
    dp2_workstation_set_param_hook(&ws, mock_param_hook, &pc);
    for (uint16_t i = 0U; i < 16U; ++i) {
        uint8_t ei[256];
        build_synthetic_edid(ei, kMfgDel, (uint16_t)(0xB000U + i), 0x100U + i, 97U, "MON", false);
        write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", ei, sizeof(ei));
        CHECK(dp2_workstation_set_connected(&ws, true, 0U, 0U, 2000ULL + (uint64_t)i * 10ULL) == W41R5_OK, "lru plug");
        CHECK(dp2_workstation_set_connected(&ws, false, 0U, 0U, 2005ULL + (uint64_t)i * 10ULL) == W41R5_OK, "lru unplug");
    }
    uint8_t e0[256], e99[256];
    build_synthetic_edid(e0, kMfgDel, 0xB000U, 0x100U, 97U, "MON0", false);
    write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", e0, sizeof(e0));
    CHECK(dp2_workstation_set_connected(&ws, true, 0U, 0U, 9000ULL) == W41R5_OK, "refresh #0");
    CHECK(dp2_workstation_set_connected(&ws, false, 0U, 0U, 9001ULL) == W41R5_OK, "unplug #0");
    dp2_workstation_destroy(&ws);

    CHECK(dp2_workstation_init(&ws, root, 100ULL) == W41R5_OK, "reload after LRU");
    dp2_workstation_set_param_hook(&ws, mock_param_hook, &pc);
    bool has_b000_ts = false;
    for (size_t i = 0U; i < ws.profile_count; ++i) {
        if (ws.profiles[i].product_code == 0xB000U && ws.profiles[i].last_seen_ms == 9000ULL) has_b000_ts = true;
    }
    CHECK(has_b000_ts, "last_seen_ms persisted across restart");
    build_synthetic_edid(e99, kMfgDel, 0xD099U, 0x999U, 97U, "MON99", false);
    write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", e99, sizeof(e99));
    CHECK(dp2_workstation_set_connected(&ws, true, 0U, 0U, 9500ULL) == W41R5_OK, "insert 17th");
    bool still_has_0 = false, still_has_1 = false;
    for (size_t i = 0U; i < ws.profile_count; ++i) {
        if (ws.profiles[i].product_code == 0xB000U) still_has_0 = true;
        if (ws.profiles[i].product_code == 0xB001U) still_has_1 = true;
    }
    CHECK(ws.profile_count == DP2_MAX_MONITOR_PROFILES && still_has_0 && !still_has_1,
          "LRU evicted oldest #1, kept refreshed #0");
    CHECK(ws.card0_fd_violations == 0U, "zero card0 fd violations after LRU");

    /* P1-3: sanitize-before-len rejects corrupt short PNP row with trailing spaces */
    dp2_workstation_destroy(&ws);
    write_txt_rel(root, "/data/vendor/dijun/fusion/dp_monitors.tsv",
                  "A  \t0001\t00000001\tBAD\t1920\t1080\t60\t0\t0\textend\t100\n"
                  "DEL\t0002\t00000002\tGOOD\t3840\t2160\t60\t1\t1\textend\t200\n");
    CHECK(dp2_workstation_init(&ws, root, 100ULL) == W41R5_OK, "reload sanitize");
    CHECK(ws.profile_count == 1U && ws.profiles[0].product_code == 0x0002U, "short padded PNP rejected");

    dp2_workstation_destroy(&ws);
    pthread_mutex_destroy(&pc.mu);
    rm_tree_safe(root, 0);
}

#ifndef __OHOS__
static void test_real_dlopen_set_parameter_ok_and_fail(const char *ok_so, const char *fail_so) {
    char tmpl[] = "/tmp/dijun-wl1r3-dl-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp dlopen");
    if (!root) return;

    char log_p[W41R5_PATH_MAX];
    snprintf(log_p, sizeof(log_p), "%s/beget_calls.log", root);
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
    write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "auto\n");
    write_txt_rel(root, "/data/vendor/dijun/dp_pc_mode.conf",
                  "enabled=1\nexpand_enabled=1\nauto_pc_mode=1\nexternal_default_mode=1\n");
    write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_txt_rel(root, "/proc/net/tcp", "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000\n");

    /* 1. Real dlopen OK .so (NO mock_param_hook injected!) */
    setenv("DIJUN_MOCK_BEGET_LOG", log_p, 1);
    setenv("DIJUN_DP_WS_BEGETUTIL_SO", ok_so, 1);
    dp2_reset_rtld_param_cache_for_test();
    dp2_workstation_t ws;
    CHECK(dp2_workstation_init(&ws, root, 200ULL) == W41R5_OK, "dlopen ok init");
    CHECK(ws.param_apply_fn == NULL, "using real default_set_param_rtld path");
    CHECK(dp2_workstation_poll_hotplug(&ws, 1000ULL) == W41R5_OK, "dlopen ok connect");
    CHECK(ws.pc_param_sync_count == 4ULL && ws.pc_param_sync_fail_count == 0ULL,
          "real dlopen OK .so sync=4 fail=0 (got %llu/%llu)",
          (unsigned long long)ws.pc_param_sync_count, (unsigned long long)ws.pc_param_sync_fail_count);
    char log_buf[1024] = {0};
    CHECK(w41r5_read_text(log_p, log_buf, sizeof(log_buf), NULL) == W41R5_OK &&
          strstr(log_buf, "persist.dijun.pc_desktop.active=1") != NULL &&
          strstr(log_buf, "persist.sceneboard.ispcmode=true") != NULL &&
          strstr(log_buf, "persist.dijun.dp_external_mode=extend") != NULL &&
          strstr(log_buf, "persist.display.expand.enabled=1") != NULL,
          "real dlopen OK .so received all 4 SetParameter calls");
    dp2_workstation_destroy(&ws);

    /* 2. Real dlopen FAIL .so (returns -1 -> MUST increment fail_count, NEVER sync_count!) */
    setenv("DIJUN_DP_WS_BEGETUTIL_SO", fail_so, 1);
    dp2_reset_rtld_param_cache_for_test();
    CHECK(dp2_workstation_init(&ws, root, 200ULL) == W41R5_OK, "dlopen fail init");
    CHECK(dp2_workstation_poll_hotplug(&ws, 2000ULL) == W41R5_OK, "dlopen fail connect");
    CHECK(ws.pc_param_sync_count == 0ULL && ws.pc_param_sync_fail_count == 4ULL,
          "real dlopen FAIL .so sync=0 fail=4 (got %llu/%llu)",
          (unsigned long long)ws.pc_param_sync_count, (unsigned long long)ws.pc_param_sync_fail_count);
    dp2_workstation_destroy(&ws);

    /* 3. Missing .so -> -ENOSYS -> sync=0 fail=4 */
    setenv("DIJUN_DP_WS_BEGETUTIL_SO", "/nonexistent/libbegetutil.z.so", 1);
    dp2_reset_rtld_param_cache_for_test();
    CHECK(dp2_workstation_init(&ws, root, 200ULL) == W41R5_OK, "dlopen missing init");
    CHECK(dp2_workstation_poll_hotplug(&ws, 3000ULL) == W41R5_OK, "dlopen missing connect");
    CHECK(ws.pc_param_sync_count == 0ULL && ws.pc_param_sync_fail_count == 4ULL,
          "missing .so sync=0 fail=4 (got %llu/%llu)",
          (unsigned long long)ws.pc_param_sync_count, (unsigned long long)ws.pc_param_sync_fail_count);
    dp2_workstation_destroy(&ws);

    unsetenv("DIJUN_DP_WS_BEGETUTIL_SO");
    unsetenv("DIJUN_MOCK_BEGET_LOG");
    dp2_reset_rtld_param_cache_for_test();
    rm_tree_safe(root, 0);
}
#endif

typedef struct {
    dp2_workstation_t *ws;
    int id;
} tsan_arg_t;

static void *tsan_worker(void *vp) {
    tsan_arg_t *a = (tsan_arg_t *)vp;
    char buf[2048];
    for (int i = 0; i < 12; ++i) {
        uint64_t t = 10000ULL + (uint64_t)(a->id * 50 + i * 5);
        if ((i + a->id) % 3 == 0) (void)dp2_workstation_poll_hotplug(a->ws, t);
        else if ((i + a->id) % 3 == 1) (void)dp2_workstation_reload_pc_mode_conf(a->ws);
        else (void)dp2_workstation_set_monitor_mode(a->ws, (dp2_monitor_mode_t)(i % 3), t);
        (void)dp2_workstation_format_status(a->ws, buf, sizeof(buf));
        (void)dp2_workstation_format_monitors(a->ws, buf, sizeof(buf));
    }
    return NULL;
}

static void test_tsan_concurrency(void) {
    char tmpl[] = "/tmp/dijun-wl1r3-tsan-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp tsan");
    if (!root) return;

    uint8_t edid[256];
    build_synthetic_edid(edid, kMfgDel, 0x7777U, 0x1234U, 97U, "TSAN-MON", false);
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
    write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", edid, sizeof(edid));
    write_txt_rel(root, "/data/vendor/dijun/dp_pc_mode.conf", "enabled=1\nexternal_default_mode=1\n");
    write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "auto\n");

    dp2_workstation_t ws;
    param_cap_t pc;
    memset(&pc, 0, sizeof(pc));
    pthread_mutex_init(&pc.mu, NULL);
    CHECK(dp2_workstation_init(&ws, root, 500ULL) == W41R5_OK, "tsan init");
    dp2_workstation_set_param_hook(&ws, mock_param_hook, &pc);

    pthread_t th[4];
    tsan_arg_t args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].ws = &ws;
        args[i].id = i;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "pthread_create");
    }
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join");
    }
    dp2_workstation_destroy(&ws);
    pthread_mutex_destroy(&pc.mu);
    rm_tree_safe(root, 0);
}

static int run_cli_expect(const char *bin, const char *arg1, const char *arg2) {
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        char *av[] = { (char *)bin, (char *)arg1, (char *)arg2, NULL };
        execv(bin, av);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* P1-A restored: startup-while-disconnected auto-exit <= 3000 ms */
static void test_daemon_startup_disconnected_exit_within_3s(const char *daemon_bin) {
    char tmpl[] = "/tmp/dijun-wl1r3-disc-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp startup-disc");
    if (!root) return;

    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    write_txt_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "2048\n");
    write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "auto\n");
    write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_txt_rel(root, "/proc/net/tcp",
                  "   0: 00000000:2206 00000000:0000 0A 00000000:00000000 00:00000000\n");

    uint64_t t0 = w41r5_mono_ms();
    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { (char *)daemon_bin, (char *)"--sysroot", root,
                       (char *)"--no-netlink", (char *)"--unplug-grace-ms", (char *)"400", NULL };
        execv(daemon_bin, av);
        _exit(127);
    }
    CHECK(pid > 0, "fork startup-disconnected daemon");
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid, "waitpid startup-disconnected daemon");
    uint64_t dt = w41r5_mono_ms() - t0;
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "daemon exited 0 on startup disconnected");
    CHECK(dt <= 3000ULL, "startup-disconnected exited <=3000ms (got %llums)", (unsigned long long)dt);

    char st_p[W41R5_PATH_MAX], st_buf[2048] = {0};
    snprintf(st_p, sizeof(st_p), "%s/data/vendor/dijun/fusion/dp_workstation.status", root);
    CHECK(w41r5_read_text(st_p, st_buf, sizeof(st_buf), NULL) == W41R5_OK &&
          strstr(st_buf, "\"idle_resident\":0") != NULL, "idle_resident==0 persisted on startup-disc");

    char bri_p[W41R5_PATH_MAX];
    long bri_val = -1;
    snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    CHECK(w41r5_read_long(bri_p, &bri_val) == W41R5_OK && bri_val == 2048L,
          "daemon never touched backlight (got %ld)", bri_val);

    rm_tree_safe(root, 0);
}

/* P1-A restored: plug -> IPC POLL unplug -> smart_chg restored + backlight 3000 untouched */
static void test_daemon_plug_then_poll_unplug_within_3s(const char *daemon_bin) {
    char tmpl[] = "/tmp/dijun-wl1r3-plg-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp plug-unplug");
    if (!root) return;

    uint8_t edid[256];
    build_synthetic_edid(edid, kMfgDel, 0xC123U, 0x00004242U, 97U, "LIVE-4K60", false);
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
    write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", edid, sizeof(edid));
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/modes", "3840x2160\n");
    write_txt_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "3000\n");
    write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "charge80\n");
    write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_txt_rel(root, "/proc/net/tcp",
                  "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000\n");

    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { (char *)daemon_bin, (char *)"--sysroot", root,
                       (char *)"--no-netlink", (char *)"--unplug-grace-ms", (char *)"350", NULL };
        execv(daemon_bin, av);
        _exit(127);
    }
    CHECK(pid > 0, "fork connected daemon");

    char sock_p[W41R5_PATH_MAX], reply[2048];
    snprintf(sock_p, sizeof(sock_p), "%s/data/vendor/dijun/fusion/dp_workstation.sock", root);
    int connected_ok = 0;
    for (int i = 0; i < 40; ++i) {
        if (w41r5_unix_send_cmd(sock_p, "STATUS", reply, sizeof(reply), 200) == W41R5_OK &&
            strstr(reply, "\"dp_connected\":true") != NULL) {
            connected_ok = 1;
            break;
        }
        usleep(25000);
    }
    CHECK(connected_ok == 1, "daemon socket online while connected");

    char sc_p[W41R5_PATH_MAX], sc_buf[32] = {0};
    snprintf(sc_p, sizeof(sc_p), "%s/data/vendor/dijun_smart_chg.mode", root);
    CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
          strcmp(sc_buf, "dp\n") == 0, "smart_chg switched to dp while plugged");

    uint64_t t_unplug = w41r5_mono_ms();
    write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    CHECK(w41r5_unix_send_cmd(sock_p, "POLL", reply, sizeof(reply), 300) == W41R5_OK,
          "IPC POLL after unplug");

    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid, "waitpid unplug daemon");
    uint64_t dt = w41r5_mono_ms() - t_unplug;
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "daemon exited 0 after POLL unplug");
    CHECK(dt <= 3000ULL, "POLL unplug exit <=3000ms (got %llums)", (unsigned long long)dt);
    CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
          strcmp(sc_buf, "charge80\n") == 0, "smart_chg restored after POLL unplug");

    char st_p[W41R5_PATH_MAX], st_buf[2048] = {0};
    snprintf(st_p, sizeof(st_p), "%s/data/vendor/dijun/fusion/dp_workstation.status", root);
    CHECK(w41r5_read_text(st_p, st_buf, sizeof(st_buf), NULL) == W41R5_OK &&
          strstr(st_buf, "\"idle_resident\":0") != NULL, "idle_resident==0 after POLL unplug");

    char bri_p[W41R5_PATH_MAX];
    long bri_val = -1;
    snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    CHECK(w41r5_read_long(bri_p, &bri_val) == W41R5_OK && bri_val == 3000L,
          "backlight untouched after unplug (got %ld)", bri_val);

    rm_tree_safe(root, 0);
}

static void test_daemon_scenarios(const char *bin) {
    /* 1. Strict CLI validation (P0-2) */
    CHECK(run_cli_expect(bin, "--unplug-grace-ms", "1501") == 2, "reject grace > 1500");
    CHECK(run_cli_expect(bin, "--unplug-grace-ms", "-1") == 2, "reject negative grace");
    CHECK(run_cli_expect(bin, "--unplug-grace-ms", "abc") == 2, "reject non-numeric grace");
    CHECK(run_cli_expect(bin, "--bogus-flag", "1") == 2, "reject unknown flag");

    /* 2. P1-A restored startup-disconnected and POLL plug->unplug tests */
    test_daemon_startup_disconnected_exit_within_3s(bin);
    test_daemon_plug_then_poll_unplug_within_3s(bin);

    /* 3. P0-2: No-Netlink, NO IPC POLL, DEFAULT --unplug-grace-ms (1000ms) exits <= 3000 ms! */
    {
        char tmpl[] = "/tmp/dijun-wl1r3-def-XXXXXX";
        char *root = mkdtemp(tmpl);
        uint8_t edid[256];
        build_synthetic_edid(edid, kMfgDel, 0x2222U, 0x55U, 97U, "NONL-4K", false);
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
        write_file_rel(root, "/sys/class/drm/card0-DP-1/edid", edid, sizeof(edid));
        write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "charge80\n");
        write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
        write_txt_rel(root, "/proc/net/tcp", "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000\n");

        pid_t pid = fork();
        if (pid == 0) {
            char *av[] = { (char *)bin, (char *)"--sysroot", root, (char *)"--no-netlink", NULL };
            execv(bin, av);
            _exit(127);
        }
        char sock_p[W41R5_PATH_MAX], reply[2048];
        snprintf(sock_p, sizeof(sock_p), "%s/data/vendor/dijun/fusion/dp_workstation.sock", root);
        int up = 0;
        for (int i = 0; i < 40; ++i) {
            if (w41r5_unix_send_cmd(sock_p, "STATUS", reply, sizeof(reply), 200) == W41R5_OK &&
                strstr(reply, "\"dp_connected\":true") != NULL) {
                CHECK(strstr(reply, "\"idle_resident\":0") != NULL, "on-demand idle_resident==0 while running");
                up = 1;
                break;
            }
            usleep(25000);
        }
        CHECK(up == 1, "no-netlink daemon online");
        struct stat sst;
        CHECK(lstat(sock_p, &sst) == 0 && (sst.st_mode & 0777) == 0660, "socket chmod 0660");

        uint64_t t0 = w41r5_mono_ms();
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
        int st = 0;
        CHECK(waitpid(pid, &st, 0) == pid, "waitpid no-netlink unplug");
        uint64_t dt = w41r5_mono_ms() - t0;
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "no-netlink exit 0");
        CHECK(dt <= 3000ULL, "no-netlink default unplug exit <= 3000ms (got %llums)", (unsigned long long)dt);
        char sc_p[W41R5_PATH_MAX], sc_buf[32] = {0};
        snprintf(sc_p, sizeof(sc_p), "%s/data/vendor/dijun_smart_chg.mode", root);
        CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
              strcmp(sc_buf, "charge80\n") == 0, "smart_chg restored after fallback unplug");
        rm_tree_safe(root, 0);
    }

    /* 4. P1-5: plug -> unplug -> replug inside grace (cancels exit!) -> unplug -> exits cleanly */
    {
        char tmpl[] = "/tmp/dijun-wl1r3-rep-XXXXXX";
        char *root = mkdtemp(tmpl);
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
        write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "auto\n");
        write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
        write_txt_rel(root, "/proc/net/tcp", "   0: 00000000:2206 00000000:0000 0A 00000000:00000000 00:00000000\n");

        pid_t pid = fork();
        if (pid == 0) {
            char *av[] = { (char *)bin, (char *)"--sysroot", root, (char *)"--no-netlink",
                           (char *)"--unplug-grace-ms", (char *)"500", NULL };
            execv(bin, av);
            _exit(127);
        }
        char sock_p[W41R5_PATH_MAX], reply[2048];
        snprintf(sock_p, sizeof(sock_p), "%s/data/vendor/dijun/fusion/dp_workstation.sock", root);
        for (int i = 0; i < 40; ++i) {
            if (w41r5_unix_send_cmd(sock_p, "STATUS", reply, sizeof(reply), 200) == W41R5_OK) break;
            usleep(25000);
        }
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
        (void)w41r5_unix_send_cmd(sock_p, "POLL", reply, sizeof(reply), 200);
        usleep(150000);
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
        (void)w41r5_unix_send_cmd(sock_p, "POLL", reply, sizeof(reply), 200);
        usleep(550000);
        CHECK(waitpid(pid, NULL, WNOHANG) == 0, "replug inside grace canceled exit");

        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
        int st = 0;
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "second unplug exited cleanly");
        rm_tree_safe(root, 0);
    }

    /* 5. P1-4 + P1-5: Connected SIGTERM restores smart_chg AND skips unlinking replaced socket */
    {
        char tmpl[] = "/tmp/dijun-wl1r3-sig-XXXXXX";
        char *root = mkdtemp(tmpl);
        write_txt_rel(root, "/sys/class/drm/card0-DP-1/status", "connected\n");
        write_txt_rel(root, "/data/vendor/dijun_smart_chg.mode", "charge80\n");
        write_txt_rel(root, "/sys/class/net/wlan0/operstate", "up\n");
        write_txt_rel(root, "/proc/net/tcp", "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000\n");

        pid_t pid = fork();
        if (pid == 0) {
            char *av[] = { (char *)bin, (char *)"--sysroot", root, (char *)"--no-netlink", NULL };
            execv(bin, av);
            _exit(127);
        }
        char sock_p[W41R5_PATH_MAX], reply[2048];
        snprintf(sock_p, sizeof(sock_p), "%s/data/vendor/dijun/fusion/dp_workstation.sock", root);
        for (int i = 0; i < 40; ++i) {
            if (w41r5_unix_send_cmd(sock_p, "STATUS", reply, sizeof(reply), 200) == W41R5_OK) break;
            usleep(25000);
        }
        (void)unlink(sock_p);
        write_txt_rel(root, "/data/vendor/dijun/fusion/dp_workstation.sock", "NEW_INODE");
        kill(pid, SIGTERM);
        int st = 0;
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "connected SIGTERM exited 0");
        struct stat st_new;
        CHECK(lstat(sock_p, &st_new) == 0, "replaced socket inode NOT unlinked by old daemon");
        char sc_p[W41R5_PATH_MAX], sc_buf[32] = {0};
        snprintf(sc_p, sizeof(sc_p), "%s/data/vendor/dijun_smart_chg.mode", root);
        CHECK(w41r5_read_text(sc_p, sc_buf, sizeof(sc_buf), NULL) == W41R5_OK &&
              strcmp(sc_buf, "charge80\n") == 0, "smart_chg restored on connected SIGTERM");
        rm_tree_safe(root, 0);
    }
}

int main(int argc, char **argv) {
    test_edid_and_pnp_guard();
    test_pc_mode_consumer_alert_escape_and_lru_persistence();
#ifndef __OHOS__
    if (argc >= 4) {
        test_real_dlopen_set_parameter_ok_and_fail(argv[2], argv[3]);
    }
#endif
    test_tsan_concurrency();
    if (argc >= 2) {
        test_daemon_scenarios(argv[1]);
    }
    printf("WAVE_L1_DP_WS_TESTS checks=%d fail=%d\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
