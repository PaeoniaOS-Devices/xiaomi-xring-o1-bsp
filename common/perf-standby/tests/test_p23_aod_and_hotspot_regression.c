/* SPDX-License-Identifier: Apache-2.0
 * test_p23_aod_and_hotspot_regression.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * end-to-end verification suite for P2-3a (AOD force_aod_off=1 comment-matching fixes)
 * and P2-3c (OpenHarmony 7.0 hotspot_config.conf schema unification across dijun_data_seed
 * and dijun_mt6639_ctl).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"
#include "../src/touch_gesture_guard/touch_aod_core.h"
#include "../../peripherals/wifi6g-mt6639/src/dijun_mt6639_ctl.h"

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
    g_pass++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void rm_tree_safe(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static void write_text(const char *path, const char *txt)
{
    ensure_parent(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    size_t n = strlen(txt);
    if (n > 0) (void)!write(fd, txt, n);
    close(fd);
}

/* Exact legacy 439-byte vendor_b:/etc/dijun/aod_default.conf that triggered the bug */
static const char k_legacy_aod_default_conf[] =
    "# dijun (XRING O1 / TCL CSOT M9 o2s) Real Hardware 1Hz GRAM AOD Default Contract\n"
    "# Strict Xiaomi o2s sequence: DOZE(1,30Hz) -> mi_disp doze_brightness(LBM=2/HBM=1) ->\n"
    "#   34ms VBlank -> DOZE_SUSPEND(2, CRTC_ACTIVE=0, 1Hz GRAM, panel0-backlight=0).\n"
    "# Set force_off=1 (or enable=0) for strict post-test BRI=0 / DOZE=0 / DPMS=Off seal-off.\n"
    "version=w49d_hw_aod_v1\n"
    "enable=1\n"
    "force_off=0\n"
    "max_hw_bl=327\n"
    "max_dwell_ms=180000\n"
    "doze_mode=lbm\n";

/* Exact legacy 489-byte vendor_b:/etc/dijun/smart_aod.conf.default */
static const char k_legacy_smart_aod_conf[] =
    "# dijun Smart AOD Default Configuration (/vendor/etc/dijun/smart_aod.conf.default)\n"
    "# Unified 180s (180000ms) default dwell aligned with aod_default.conf;\n"
    "# BRI=0 / oled_blank.lock / force_off=1 / force_aod_off=1 always take highest screen-protection priority.\n"
    "aod_enabled=1\n"
    "force_off=0\n"
    "force_aod_off=0\n"
    "raise_to_wake_aod=1\n"
    "single_tap_aod_5s=1\n"
    "pocket_guard=1\n"
    "aod_duration_ms=180000\n"
    "aod_max_bri_hw=327\n";

static void test_t1_touch_aod_core_ignores_comments(const char *wd)
{
    char vdir[512], sdir[512], p[600], state_p[600], buf[1536];
    snprintf(vdir, sizeof(vdir), "%s/t1_vendor", wd);
    snprintf(sdir, sizeof(sdir), "%s/t1_sys", wd);
    mkdir_p_safe(vdir, 0755);
    mkdir_p_safe(sdir, 0755);

    snprintf(p, sizeof(p), "%s/aod.conf", vdir);
    write_text(p, k_legacy_aod_default_conf);
    snprintf(p, sizeof(p), "%s/aod_gesture.conf", vdir);
    write_text(p, k_legacy_smart_aod_conf);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    TCHECK(touch_aod_reload_policy(&ctx) == 0, "T1 reload policy ok");
    TCHECK(ctx.policy.aod_enabled == 1, "T1 legacy comment must NOT disable aod_enabled");
    TCHECK(ctx.policy.force_aod_off == 0, "T1 legacy comment must NOT set force_aod_off=1");

    TCHECK(touch_aod_write_state_snapshot(&ctx) == 0, "T1 write touch_aod.state");
    snprintf(state_p, sizeof(state_p), "%s/touch_aod.state", vdir);
    TCHECK(slurp_bounded(state_p, buf, sizeof(buf)) > 0, "T1 read touch_aod.state");
    TCHECK(strstr(buf, "force_aod_off=0\n") != NULL, "T1 touch_aod.state exports force_aod_off=0");

    /* Real active force_off=1 MUST still force AOD off */
    snprintf(p, sizeof(p), "%s/aod.conf", vdir);
    write_text(p, "enable=1\nforce_off=1\n");
    TCHECK(touch_aod_reload_policy(&ctx) == 0, "T1 reload active force_off=1");
    TCHECK(ctx.policy.force_aod_off == 1, "T1 active force_off=1 sets force_aod_off=1");
}

static void test_t2_data_seed_aod_comment_parser(void)
{
    TCHECK(!aod_conf_has_active_force_off(k_legacy_aod_default_conf),
           "T2 legacy aod_default.conf comment is NOT active force_off");
    TCHECK(!aod_conf_has_active_force_off(k_legacy_smart_aod_conf),
           "T2 legacy smart_aod.conf comment is NOT active force_off");
    TCHECK(!aod_conf_has_active_force_off("force_off=0\nforce_aod_off=0\nforce_off=10\n"),
           "T2 force_off=0 and force_off=10 are NOT active force_off=1");
    TCHECK(aod_conf_has_active_force_off("enable=1\n  force_off=1 # user override\n"),
           "T2 indented active force_off=1 with inline comment IS detected");
    TCHECK(aod_conf_has_active_force_off("force_aod_off=1\r\n"),
           "T2 CRLF active force_aod_off=1 IS detected");
    TCHECK(aod_conf_has_active_force_off("AOD=OFF\n"),
           "T2 active AOD=OFF IS detected");

    /* R4P9-P2: factory aod.conf upgrade decision (w49d_hw_aod_v1 -> r4p9_hw_aod_ondemand_v2) */
    TCHECK(aod_conf_should_upgrade_factory(k_legacy_aod_default_conf),
           "T2 factory w49d_hw_aod_v1 aod.conf scheduled for on-demand convergence upgrade");
    TCHECK(aod_conf_should_upgrade_factory("wave43_aod_default_off=1\n"),
           "T2 legacy wave43_aod_default_off scheduled for upgrade");
    TCHECK(!aod_conf_should_upgrade_factory("version=w49d_hw_aod_v1\nenable=1\nforce_off=1\n"),
           "T2 factory aod.conf with user force_off=1 MUST be preserved");
    TCHECK(!aod_conf_should_upgrade_factory("version=w49d_hw_aod_v1\nenable=0\nforce_off=0\n"),
           "T2 factory aod.conf with user enable=0 MUST be preserved");
    TCHECK(!aod_conf_should_upgrade_factory("enable=1\nforce_off=0\nmax_hw_bl=327\n"),
           "T2 user/DijunControl custom enable=1 aod.conf (no w49d version) MUST be preserved");
    TCHECK(!aod_conf_should_upgrade_factory("version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\n"),
           "T2 converged r4p9_hw_aod_ondemand_v2 aod.conf is idempotent (no rewrite)");
    TCHECK(!aod_conf_should_upgrade_factory("# version=w49d_hw_aod_v1\nenable=1\nforce_off=0\n"),
           "T2 commented version=w49d_hw_aod_v1 MUST NOT trigger upgrade");
}

static void test_t3_hotspot_seed_and_mt6639_synergy(const char *wd)
{
    char root[512], conf_p[600], uuid_p[600], buf[2048];
    snprintf(root, sizeof(root), "%s/t3_root", wd);
    snprintf(uuid_p, sizeof(uuid_p), "%s/proc/sys/kernel/random/uuid", root);
    write_text(uuid_p, "deadbeef-1234-5678-90ab-cdef12345678\n");

    /* 1. Fresh clean /data: dijun_data_seed seeds OHOS 7.0 format (band=1, ch=6, secType=4) */
    seed_hotspot_conf_if_needed(root, false);
    snprintf(conf_p, sizeof(conf_p), "%s/data/service/el1/public/wifi/hotspot_config.conf", root);
    TCHECK(slurp_bounded(conf_p, buf, sizeof(buf)) > 0, "T3 seeded hotspot_config.conf exists");
    TCHECK(strstr(buf, "<HotspotConfig>") != NULL && strstr(buf, "</HotspotConfig>") != NULL,
           "T3 seeded config has XML tags");
    TCHECK(strstr(buf, "preSharedKey=Dijundeadbeef\n") != NULL, "T3 seeded PSK from random uuid");
    TCHECK(strstr(buf, "securityType=4\n") != NULL, "T3 seeded securityType=4 (WPA2_PSK)");
    TCHECK(strstr(buf, "band=1\n") != NULL && strstr(buf, "channel=6\n") != NULL,
           "T3 seeded band=1 channel=6");
    TCHECK(strstr(buf, "passwdDefault=0\n") != NULL, "T3 seeded passwdDefault=0");

    /* 2. mt6639_heal_hotspot_config MUST accept dijun_data_seed output idempotently (healed == 0)! */
    int healed = -1;
    TCHECK(mt6639_heal_hotspot_config(conf_p, "FallbackAP", "12345678", &healed) == 0 && healed == 0,
           "T3 mt6639_heal_hotspot_config preserves dijun_data_seed output (healed==0, zero conflict)");

    /* 3. Legacy broken [HotspotConfig]{ securityType=3 } (no XML tags) MUST be healed by BOTH! */
    write_text(conf_p, "[HotspotConfig]{\nssid=OldAP\npreSharedKey=12345678\nsecurityType=3\nband=1\nchannel=6\n}\n");
    TCHECK(!hotspot_conf_is_valid_ohos7("[HotspotConfig]{\nssid=OldAP\npreSharedKey=12345678\nsecurityType=3\nband=1\nchannel=6\n}\n"),
           "T3 data_seed rejects legacy securityType=3 without XML tags");
    TCHECK(mt6639_heal_hotspot_config(conf_p, "HealedAP", "87654321", &healed) == 0 && healed == 1,
           "T3 mt6639_heal_hotspot_config heals legacy securityType=3");
    TCHECK(slurp_bounded(conf_p, buf, sizeof(buf)) > 0, "T3 read healed config");
    TCHECK(strstr(buf, "<HotspotConfig>") != NULL && strstr(buf, "</HotspotConfig>") != NULL &&
           strstr(buf, "securityType=4\n") != NULL && strstr(buf, "band=1\n") != NULL &&
           strstr(buf, "channel=6\n") != NULL && strstr(buf, "passwdDefault=0\n") != NULL,
           "T3 mt6639 healed format matches OHOS 7.0 contract");
    TCHECK(hotspot_conf_is_valid_ohos7(buf), "T3 dijun_data_seed accepts mt6639 healed format");

    /* 4. User HUKS-encrypted configs (2.4GHz AND 5GHz channel=36!) MUST be preserved by BOTH! */
    const char *huks_cfg_2g =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=MyHUKS2G\n"
        "    encryptedData=0123456789ABCDEF\n    IV=AABBCCDD\n"
        "    securityType=4\n    band=1\n    channel=11\n    </HotspotConfig>\n}\n";
    write_text(conf_p, huks_cfg_2g);
    seed_hotspot_conf_if_needed(root, false);
    TCHECK(mt6639_heal_hotspot_config(conf_p, "FallbackAP", "12345678", &healed) == 0 && healed == 0,
           "T3 mt6639 preserves 2.4GHz HUKS config");
    TCHECK(slurp_bounded(conf_p, buf, sizeof(buf)) > 0 && strstr(buf, "MyHUKS2G") != NULL,
           "T3 2.4GHz HUKS config untouched by both seed and heal");

    const char *huks_cfg_5g =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=MyHUKS5G\n"
        "    encryptedData=0123456789ABCDEF\n    IV=AABBCCDD\n"
        "    securityType=4\n    band=2\n    channel=36\n    </HotspotConfig>\n}\n";
    write_text(conf_p, huks_cfg_5g);
    seed_hotspot_conf_if_needed(root, false);
    TCHECK(hotspot_conf_is_valid_ohos7(huks_cfg_5g),
           "T3 data_seed preserves 5GHz channel=36 HUKS config");
    TCHECK(mt6639_heal_hotspot_config(conf_p, "FallbackAP", "12345678", &healed) == 0 && healed == 0,
           "T3 mt6639 preserves 5GHz channel=36 HUKS config");
    TCHECK(slurp_bounded(conf_p, buf, sizeof(buf)) > 0 && strstr(buf, "MyHUKS5G") != NULL,
           "T3 5GHz HUKS config untouched by both seed and heal");

    /* 5. User Open/NONE hotspot (OHOS 7.0 KeyMgmt NONE=0, empty PSK) MUST be preserved by BOTH! */
    const char *open_cfg =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=MyOpenAP\n"
        "    preSharedKey=\n    securityType=0\n    band=1\n    channel=6\n"
        "    </HotspotConfig>\n}\n";
    write_text(conf_p, open_cfg);
    seed_hotspot_conf_if_needed(root, false);
    TCHECK(hotspot_conf_is_valid_ohos7(open_cfg),
           "T3 data_seed accepts Open/NONE securityType=0 with empty PSK");
    TCHECK(mt6639_heal_hotspot_config(conf_p, "FallbackAP", "12345678", &healed) == 0 && healed == 0,
           "T3 mt6639 preserves Open/NONE securityType=0 with empty PSK");
    TCHECK(slurp_bounded(conf_p, buf, sizeof(buf)) > 0 && strstr(buf, "MyOpenAP") != NULL,
           "T3 Open/NONE config untouched by both seed and heal");

    /* 6. Malformed Open/NONE (securityType=0 with non-empty PSK) MUST be rejected/healed by BOTH! */
    const char *bad_open_cfg =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=BadOpenAP\n"
        "    preSharedKey=12345678\n    securityType=0\n    band=1\n    channel=6\n"
        "    </HotspotConfig>\n}\n";
    TCHECK(!hotspot_conf_is_valid_ohos7(bad_open_cfg),
           "T3 data_seed rejects securityType=0 with non-empty PSK");
    write_text(conf_p, bad_open_cfg);
    TCHECK(mt6639_heal_hotspot_config(conf_p, "HealedAP", "87654321", &healed) == 0 && healed == 1,
           "T3 mt6639 heals securityType=0 with non-empty PSK");

    /* 7. WPA_PSK (securityType=1): valid iff 8..63B PSK; empty PSK rejected; partial HUKS (no IV) rejected! */
    const char *wpa_ok =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=WpaPskAP\n"
        "    preSharedKey=12345678\n    securityType=1\n    band=1\n    channel=6\n"
        "    </HotspotConfig>\n}\n";
    const char *wpa_empty =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=WpaEmpty\n"
        "    preSharedKey=\n    securityType=1\n    band=1\n    channel=6\n"
        "    </HotspotConfig>\n}\n";
    const char *partial_huks =
        "[HotspotConfig_0] {\n    <HotspotConfig>\n    ssid=NoIvHuks\n"
        "    encryptedData=0123456789ABCDEF\n    IV=\n    securityType=4\n"
        "    band=1\n    channel=6\n    </HotspotConfig>\n}\n";
    TCHECK(hotspot_conf_is_valid_ohos7(wpa_ok), "T3 data_seed accepts securityType=1 with 8B PSK");
    TCHECK(!hotspot_conf_is_valid_ohos7(wpa_empty), "T3 data_seed rejects securityType=1 with empty PSK");
    TCHECK(!hotspot_conf_is_valid_ohos7(partial_huks), "T3 data_seed rejects HUKS without IV");
    write_text(conf_p, wpa_ok);
    TCHECK(mt6639_heal_hotspot_config(conf_p, "FallbackAP", "12345678", &healed) == 0 && healed == 0,
           "T3 mt6639 preserves securityType=1 with 8B PSK");
    write_text(conf_p, wpa_empty);
    TCHECK(mt6639_heal_hotspot_config(conf_p, "HealedAP", "87654321", &healed) == 0 && healed == 1,
           "T3 mt6639 heals securityType=1 with empty PSK");
    write_text(conf_p, partial_huks);
    TCHECK(mt6639_heal_hotspot_config(conf_p, "HealedAP", "87654321", &healed) == 0 && healed == 1,
           "T3 mt6639 heals partial HUKS without IV");
}

static void test_t4_coldboot_fragment_script(const char *wd, const char *script_path)
{
    if (!script_path || !script_path[0]) return;
    char r1[512], r2[512], cmd[1536], buf[1024], aod_p[600];
    snprintf(r1, sizeof(r1), "%s/t4_comment_legacy", wd);
    snprintf(r2, sizeof(r2), "%s/t4_active_force_off", wd);

    /* Case A: legacy wave43_aod_default_off with '# force_off=1' in comment -> MUST upgrade */
    snprintf(aod_p, sizeof(aod_p), "%s/data/vendor/dijun/aod.conf", r1);
    write_text(aod_p, "# Note: force_off=1 disables AOD\nwave43_aod_default_off=1\nenable=0\n");
    snprintf(cmd, sizeof(cmd), "W49D_T2_ROOT='%s' /bin/sh -c '. \"%s\" && w49d_t2_coldboot_apply'", r1, script_path);
    int rc = system(cmd);
    TCHECK(rc == 0, "T4 Case A script exited 0");
    TCHECK(slurp_bounded(aod_p, buf, sizeof(buf)) > 0 && strstr(buf, "enable=1\n") != NULL &&
           strstr(buf, "wave43_aod_default_off") == NULL,
           "T4 Case A upgraded legacy file despite '# force_off=1' comment");

    /* Case B: active force_off=1 -> MUST preserve */
    snprintf(aod_p, sizeof(aod_p), "%s/data/vendor/dijun/aod.conf", r2);
    write_text(aod_p, "wave43_aod_default_off=1\nforce_off=1\n");
    snprintf(cmd, sizeof(cmd), "W49D_T2_ROOT='%s' /bin/sh -c '. \"%s\" && w49d_t2_coldboot_apply'", r2, script_path);
    rc = system(cmd);
    TCHECK(rc == 0, "T4 Case B script exited 0");
    TCHECK(slurp_bounded(aod_p, buf, sizeof(buf)) > 0 && strstr(buf, "force_off=1\n") != NULL &&
           strstr(buf, "wave43_aod_default_off=1") != NULL,
           "T4 Case B preserved active force_off=1");
}

struct t5_ctx {
    char root[512];
    int ok;
};

static void *t5_worker(void *arg)
{
    struct t5_ctx *c = (struct t5_ctx *)arg;
    c->ok = 1;
    char conf_p[600];
    snprintf(conf_p, sizeof(conf_p), "%s/data/service/el1/public/wifi/hotspot_config.conf", c->root);
    for (int i = 0; i < 32; i++) {
        if (aod_conf_has_active_force_off(k_legacy_aod_default_conf)) { c->ok = 0; break; }
        seed_hotspot_conf_if_needed(c->root, false);
        int healed = -1;
        if (mt6639_heal_hotspot_config(conf_p, "StressAP", "87654321", &healed) != 0 || healed != 0) {
            c->ok = 0;
            break;
        }
    }
    return NULL;
}

static void test_t5_tsan_8threads(const char *wd)
{
    pthread_t th[8];
    struct t5_ctx ctxs[8];
    for (int t = 0; t < 8; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        snprintf(ctxs[t].root, sizeof(ctxs[t].root), "%s/t5_th%d", wd, t);
        mkdir_p_safe(ctxs[t].root, 0755);
        TCHECK(pthread_create(&th[t], NULL, t5_worker, &ctxs[t]) == 0, "T5 pthread_create");
    }
    for (int t = 0; t < 8; t++) {
        pthread_join(th[t], NULL);
        TCHECK(ctxs[t].ok == 1, "T5 thread ok");
    }
}

int main(int argc, char **argv)
{
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *raw_base = (argc > 1 && argv[1][0])
        ? argv[1]
        : ((env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp");
    (void)mkdir_p_safe(raw_base, 0755);
    char abs_base[PATH_MAX];
    if (!realpath(raw_base, abs_base)) {
        perror("realpath");
        return 2;
    }

    char default_script[600];
    const char *script_path = (argc > 2 && argv[2][0]) ? argv[2] : "";
    if (!script_path[0]) {
        char self_dir[512];
        snprintf(self_dir, sizeof(self_dir), "%s", __FILE__);
        char *slash = strrchr(self_dir, '/');
        if (slash) {
            *slash = '\0';
            snprintf(default_script, sizeof(default_script),
                     "%s/../scripts/coldboot_fragment_w49d_t2.sh", self_dir);
        } else {
            snprintf(default_script, sizeof(default_script),
                     "../scripts/coldboot_fragment_w49d_t2.sh");
        }
        if (access(default_script, R_OK) == 0) {
            script_path = default_script;
        }
    }

    char tmpl[PATH_MAX + 64];
    snprintf(tmpl, sizeof(tmpl), "%s/p23_reg_test_XXXXXX", abs_base);
    char *wd = mkdtemp(tmpl);
    if (!wd) {
        perror("mkdtemp");
        return 2;
    }

    int fd_before = count_open_fds();
    (void)copy_file_preserve_inode;
    (void)purge_zero_byte_mali_fallbacks;
    (void)prune_stale_huks_keys_once;
    (void)detect_unattended_mode;
    test_t1_touch_aod_core_ignores_comments(wd);
    test_t2_data_seed_aod_comment_parser();
    test_t3_hotspot_seed_and_mt6639_synergy(wd);
    test_t4_coldboot_fragment_script(wd, script_path);
    test_t5_tsan_8threads(wd);
    int fd_after = count_open_fds();

    if (fd_before != fd_after) {
        fprintf(stderr, "[FAIL] fd_delta != 0: before=%d after=%d\n", fd_before, fd_after);
        g_fail++;
    } else {
        g_pass++;
    }

    rm_tree_safe(wd);
    (void)rmdir(wd);

    printf("TEST_P23_AOD_AND_HOTSPOT_REGRESSION: passed=%d failed=%d fd_delta=%d\n",
           g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
