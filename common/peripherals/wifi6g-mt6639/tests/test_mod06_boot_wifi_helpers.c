/* SPDX-License-Identifier: Apache-2.0
 * test_mod06_boot_wifi_helpers.c - 3-mode host unit tests (Normal / ASan+UBSan+LSan / TSan)
 * verifying Mod06 WS-A changes in dijun_kmod_loader.c and dijun_wmt_init.c:
 *   - cfg80211 default regdom == CN (zero US lock)
 *   - wlan_drv_gen4m_eap_6639 default params == "cn_6ghz_ext=1 cn_fw_domain_us=0"
 *   - wlan_kmod_params.conf whitelisted A/B override & injection rejection
 *   - dijun_wmt_init read_wifi_regdom_override default CN / XX / regdom=XX / fail-closed
 *   - heal_wpa_supplicant_conf writes country=CN (or explicit override) and preserves network={}
 *   - 8-thread concurrent TSan read safety
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_KMOD_LOADER_UNIT_TEST 1
#include "../../../perf-standby/src/dijun_kmod_loader.c"

#define DIJUN_WMT_INIT_UNIT_TEST 1
#include "../../../perf-standby/src/dijun_wmt_init.c"

static void write_file_mkp(const char *root, const char *rel, const char *data)
{
    char full[512];
    join_w(full, sizeof(full), root, rel);
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", full);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        mkdir_p(dir, 0755);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t n = strlen(data);
    if (n > 0) {
        assert(write(fd, data, n) == (ssize_t)n);
    }
    close(fd);
}

static void rm_tree_safe(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[1024];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(c, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(c);
            (void)rmdir(c);
        } else {
            (void)unlink(c);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static const struct kmod_spec *find_spec(const char *name)
{
    size_t n = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(k_stage2_mods[i].mod_name, name) == 0) {
            return &k_stage2_mods[i];
        }
    }
    return NULL;
}

struct ConcArg {
    const char *root;
    const struct kmod_spec *wlan_sp;
    int errors;
};

static void *conc_worker(void *p)
{
    struct ConcArg *a = (struct ConcArg *)p;
    for (int i = 0; i < 100; ++i) {
        char pbuf[128];
        const char *ep = kmod_resolve_params(a->root, a->wlan_sp, pbuf, sizeof(pbuf));
        if (strcmp(ep, "cn_6ghz_ext=1 cn_fw_domain_us=1") != 0) a->errors++;
        char cc[3] = { 0 };
        if (!read_wifi_regdom_override(a->root, cc) || strcmp(cc, "JP") != 0) a->errors++;
    }
    return NULL;
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    char tdir[256];
    if (base && base[0] != '\0') {
        snprintf(tdir, sizeof(tdir), "%s/mod06_boot_ut_XXXXXX", base);
    } else {
        snprintf(tdir, sizeof(tdir), ".mod06_boot_ut_XXXXXX");
    }
    assert(mkdtemp(tdir) != NULL);

    /* 1. Verify k_stage2_mods entries & zero US lock */
    const struct kmod_spec *cfg_sp = find_spec("cfg80211");
    const struct kmod_spec *wlan_sp = find_spec("wlan_drv_gen4m_eap_6639");
    assert(cfg_sp != NULL && strcmp(cfg_sp->params, "ieee80211_regdom=CN") == 0);
    assert(wlan_sp != NULL && strcmp(wlan_sp->params, "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);
    assert(run_blacklist_selftest() == 0);

    size_t nmods = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < nmods; ++i) {
        assert(strstr(k_stage2_mods[i].params, "regdom=US") == NULL);
        assert(strcmp(k_stage2_mods[i].ko_file, "xring-xhci-hcd.ko") != 0);
    }

    /* 2. kmod_resolve_params default, valid A/B override, injection rejection */
    char pbuf[128];
    assert(strcmp(kmod_resolve_params(tdir, cfg_sp, pbuf, sizeof(pbuf)), "ieee80211_regdom=CN") == 0);
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);

    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf",
                   "# A/B group B\n"
                   "  cn_fw_domain_us=1  \n"
                   "evil_param=1;bad_token=9\n"
                   "cn_6ghz_ext=2\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=1") == 0);

    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf",
                   "cn_6ghz_ext=0\r\ncn_fw_domain_us=0\r\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=0 cn_fw_domain_us=0") == 0);

    /* Overlong line (>127B) trailing token must be discarded (anti split-line injection) */
    char long_line[256];
    memset(long_line, 'A', 140);
    memcpy(long_line + 140, "cn_fw_domain_us=1\n", 19);
    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf", long_line);
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);

    /* Short buffer falls back cleanly to default without overflow */
    char tiny[8];
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, tiny, sizeof(tiny)), wlan_sp->params) == 0);

    /* Single-line modprobe syntax + inline comment */
    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf",
                   "cn_6ghz_ext=0 cn_fw_domain_us=1 # group B single-line\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=0 cn_fw_domain_us=1") == 0);

    /* Mixed valid + invalid token on same line must be rejected atomically */
    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf",
                   "evil_param=1 cn_fw_domain_us=1\n"
                   "cn_fw_domain_us=1;id\n"
                   "cn_fw_domain_us=1#evil\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);

    /* Layered config: /vendor/etc/wifi/ base (early-fs) + /data/vendor/dijun/ overlay */
    char data_kp[512], real_kp[512];
    join_w(data_kp, sizeof(data_kp), tdir, "/data/vendor/dijun/wlan_kmod_params.conf");
    (void)unlink(data_kp);
    write_file_mkp(tdir, "/vendor/etc/wifi/wlan_kmod_params.conf", "cn_fw_domain_us=1\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=1") == 0);
    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf", "cn_6ghz_ext=0\n");
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=0 cn_fw_domain_us=1") == 0);
    /* Symlink config rejected via O_NOFOLLOW */
    write_file_mkp(tdir, "/data/vendor/dijun/real_kp.conf", "cn_fw_domain_us=0\n");
    join_w(real_kp, sizeof(real_kp), tdir, "/data/vendor/dijun/real_kp.conf");
    (void)unlink(data_kp);
    assert(symlink(real_kp, data_kp) == 0);
    assert(strcmp(kmod_resolve_params(tdir, wlan_sp, pbuf, sizeof(pbuf)), "cn_6ghz_ext=1 cn_fw_domain_us=1") == 0);
    (void)unlink(data_kp);
    char ven_kp[512];
    join_w(ven_kp, sizeof(ven_kp), tdir, "/vendor/etc/wifi/wlan_kmod_params.conf");
    (void)unlink(ven_kp);

    /* Stock OS4 .ko rollback guard on unknown-parameter ENOENT */
    assert(kmod_should_retry_empty_params(wlan_sp, "cn_6ghz_ext=1 cn_fw_domain_us=0", ENOENT));
    assert(!kmod_should_retry_empty_params(wlan_sp, "", ENOENT));
    assert(!kmod_should_retry_empty_params(wlan_sp, "cn_6ghz_ext=1 cn_fw_domain_us=0", EPERM));
    assert(!kmod_should_retry_empty_params(wlan_sp, "cn_6ghz_ext=1 cn_fw_domain_us=0", EEXIST));
    assert(!kmod_should_retry_empty_params(cfg_sp, "ieee80211_regdom=CN", ENOENT));

    /* 3. dijun_wmt_init read_wifi_regdom_override */
    char cc[3] = { 0 };
    assert(!read_wifi_regdom_override(tdir, cc) && strcmp(cc, "CN") == 0);

    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", "# comment\n\nregdom=US\r\n");
    assert(read_wifi_regdom_override(tdir, cc) && strcmp(cc, "US") == 0);

    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", "  JP \n");
    assert(read_wifi_regdom_override(tdir, cc) && strcmp(cc, "JP") == 0);

    const char *bad_vals[] = { "us\n", "USA\n", "U1\n", "regdom=cn\n", "regdom=CN;id\n", "00\n", "\n" };
    for (size_t i = 0; i < sizeof(bad_vals) / sizeof(bad_vals[0]); ++i) {
        write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", bad_vals[i]);
        assert(!read_wifi_regdom_override(tdir, cc) && strcmp(cc, "CN") == 0);
    }

    /* Overlong '#' comment (>127B) must NOT split-inject trailing "US" */
    char long_cmt[200];
    long_cmt[0] = '#';
    memset(long_cmt + 1, 'x', 126);
    memcpy(long_cmt + 127, "US\n", 4);
    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", long_cmt);
    assert(!read_wifi_regdom_override(tdir, cc) && strcmp(cc, "CN") == 0);

    /* Overlong '#' comment followed by valid next line still parses next line */
    char long_cmt_then_jp[210];
    long_cmt_then_jp[0] = '#';
    memset(long_cmt_then_jp + 1, 'x', 126);
    memcpy(long_cmt_then_jp + 127, "US\nJP\n", 7);
    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", long_cmt_then_jp);
    assert(read_wifi_regdom_override(tdir, cc) && strcmp(cc, "JP") == 0);

    /* Overlong malformed non-comment line fails closed without reading line 2 */
    char long_bad[210];
    memset(long_bad, 'A', 130);
    memcpy(long_bad + 130, "\nUS\n", 5);
    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", long_bad);
    assert(!read_wifi_regdom_override(tdir, cc) && strcmp(cc, "CN") == 0);

    /* Symlink wifi_regdom.conf rejected via O_NOFOLLOW */
    char reg_sym[512], reg_real[512];
    write_file_mkp(tdir, "/data/vendor/dijun/real_reg.conf", "US\n");
    join_w(reg_sym, sizeof(reg_sym), tdir, "/data/vendor/dijun/wifi_regdom.conf");
    join_w(reg_real, sizeof(reg_real), tdir, "/data/vendor/dijun/real_reg.conf");
    (void)unlink(reg_sym);
    assert(symlink(reg_real, reg_sym) == 0);
    assert(!read_wifi_regdom_override(tdir, cc) && strcmp(cc, "CN") == 0);
    (void)unlink(reg_sym);

    /* 4. heal_wpa_supplicant_conf writes country=CN and preserves saved network={} */
    write_file_mkp(tdir, "/data/service/el1/public/wifi/wpa_supplicant/wpa_supplicant.conf",
                   "country=US\n"
                   "ctrl_interface=udp\n"
                   "network={\n"
                   "\tssid=\"HomeWiFi7\"\n"
                   "\tkey_mgmt=SAE\n"
                   "}\n");
    heal_wpa_supplicant_conf(tdir, false, "CN");
    char conf_p[512], content[2048] = { 0 };
    join_w(conf_p, sizeof(conf_p), tdir, "/data/service/el1/public/wifi/wpa_supplicant/wpa_supplicant.conf");
    FILE *fp = fopen(conf_p, "r");
    assert(fp != NULL);
    size_t nr = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[nr] = '\0';
    assert(strstr(content, "country=CN\n") != NULL);
    assert(strstr(content, "country=US") == NULL);
    assert(strstr(content, "sae_pwe=2\n") != NULL);
    assert(strstr(content, "ssid=\"HomeWiFi7\"") != NULL);

    /* Explicit invalid regdom arg to heal_wpa_supplicant_conf falls back to CN */
    heal_wpa_supplicant_conf(tdir, false, "bad");
    memset(content, 0, sizeof(content));
    fp = fopen(conf_p, "r");
    assert(fp != NULL);
    nr = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[nr] = '\0';
    assert(strstr(content, "country=CN\n") != NULL);
    assert(strstr(content, "ssid=\"HomeWiFi7\"") != NULL);

    /* 5. Concurrent TSan read safety */
    write_file_mkp(tdir, "/data/vendor/dijun/wlan_kmod_params.conf", "cn_fw_domain_us=1\n");
    write_file_mkp(tdir, "/data/vendor/dijun/wifi_regdom.conf", "regdom=JP\n");
    pthread_t th[8];
    struct ConcArg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].root = tdir;
        args[i].wlan_sp = wlan_sp;
        args[i].errors = 0;
        assert(pthread_create(&th[i], NULL, conc_worker, &args[i]) == 0);
    }
    int errs = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
        errs += args[i].errors;
    }
    assert(errs == 0);

    /* 6. Exercise helper utilities cleanly under -Werror without relaxing warnings */
    write_file_mkp(tdir, "/system/etc/wifi/hostapd_coex.conf", "interface=wlan1\ncountry_code=CN\n");
    copy_hostapd_coex(tdir, false);
    char hc1[512], hc2[512];
    join_w(hc1, sizeof(hc1), tdir, "/data/service/el1/public/wifi/wpa_supplicant/hostapd.conf");
    join_w(hc2, sizeof(hc2), tdir, "/data/service/el1/public/wifi/wpa_supplicant/hostapd_coex.conf");
    assert(access(hc1, R_OK) == 0 && access(hc2, R_OK) == 0);
    write_file_mkp(tdir, "/proc/1234/comm", "wifi_host\n");
    assert(proc_comm_alive(tdir, "wifi_host"));
    assert(!proc_comm_alive(tdir, "nonexistent_proc"));
    sanitize_firmware_path(tdir, true);
    (void)sleep_ms;
    (void)run_bin;
    (void)wave_worker;
    (void)write_ready_marker;

    rm_tree_safe(tdir);
    printf("MOD06_BOOT_WIFI_HELPERS_TEST=PASS\n");
    return 0;
}
