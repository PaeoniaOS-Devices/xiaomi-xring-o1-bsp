/* SPDX-License-Identifier: Apache-2.0
 * dijun_data_seed.c - #00-C2 Single-Pass Idempotent /data/vendor/dijun Config Seeder
 * Target: /vendor/bin/dijun_data_seed (once: 1 in post-fs-data)
 *
 * Replaces all 7 duplicate config copy loops, 0666/0777 log/dir anti-patterns,
 * BH13 0-byte fallback .so purge, and pre-HUKS stale key check in dijun_m4_coldboot.sh:
 *   - Strictly ZERO 0666 files and ZERO 0777 directories!
 *   - Enforces User Ruling #4: daily interactive mode (persist.dijun.unattended_mode=0
 *     default) seeds stock 100% full-charge policy; unattended_mode=1 seeds 80% bypass.
 *   - Runs strictly BEFORE dijun_sidecar_init & huks_service (zero service bounce).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct seed_entry {
    const char *src_rel;
    const char *dst_rel;
    mode_t mode;
    const char *req_substr;   /* Upgrade existing dst in-place if missing this substring */
    const char *stale_substr; /* Upgrade existing dst in-place if containing this substring */
    size_t min_bytes;         /* Upgrade existing dst in-place if smaller than min_bytes */
};

static const struct seed_entry k_seeds[] = {
    { "/vendor/etc/dijun/aod_default.conf",                "/data/vendor/dijun/aod.conf",                     0644, NULL,                  "wave43_aod_default_off", 0 },
    { "/vendor/etc/dijun/dpu_afbc_default.conf",           "/data/vendor/dijun/dpu_afbc.conf",                0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/dp_extended_default.conf",        "/data/vendor/dijun/dp_extended.conf",             0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/gpu_engine.conf",                 "/data/vendor/dijun/gpu_engine.conf",              0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/dpu_overlay.conf",                "/data/vendor/dijun/dpu_overlay.conf",             0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/privacy_ad_rules.conf",           "/data/vendor/dijun/privacy_ad_rules.conf",        0644, NULL,                  NULL,                  4000 },
    { "/vendor/etc/dijun/haptics_profile.conf.default",    "/data/vendor/dijun/haptics_profile.conf",         0644, "vbst_ceiling_pct=",   NULL,                     0 },
    { "/vendor/etc/dijun/dp_audio_policy.conf.default",    "/data/vendor/dijun/dp_audio_policy.conf",         0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/ltpo_modes.conf.default",         "/data/vendor/dijun/ltpo_modes.conf",              0644, "min_vrr_hz=1",        "mode_down_debounce_ms=1200", 0 },
    { "/vendor/etc/dijun/wifi_ps_policy.conf.default",     "/data/vendor/dijun/wifi_ps_policy.conf",          0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/audio_profile.conf.default",      "/data/vendor/dijun/audio_profile.conf",           0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/smart_aod.conf.default",          "/data/vendor/dijun/smart_aod.conf",               0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/nlp_privacy.conf.default",        "/data/vendor/dijun/nlp_privacy.conf",             0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/nfc_access_cards.conf.default",   "/data/vendor/dijun/nfc_access_cards.conf",        0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/fp_mode.conf.default",            "/data/vendor/dijun/fp_mode.conf",                 0644, "sensor_center_x_px=", NULL,                     0 },
    { "/vendor/etc/dijun/enforcing_boot.conf.default",     "/data/vendor/dijun/enforcing_boot.conf",          0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/aod_gesture.conf.default",        "/data/vendor/dijun/aod_gesture.conf",             0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/touch_profile.conf.default",      "/data/vendor/dijun/touch_profile.conf",           0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/oom_flash_swap.conf.default",     "/data/vendor/dijun/oom_flash_swap.conf",          0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/brightness_user_offset.conf.default", "/data/vendor/dijun/brightness_user_offset.conf", 0644, NULL,               NULL,                     0 },
    { "/vendor/etc/dijun/privacy_state.conf.default",      "/data/vendor/dijun/privacy_state.conf",           0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/fuse_passthrough.conf.default",   "/data/vendor/dijun/fuse_passthrough.conf",        0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/touch_boost_profile.conf.default","/data/vendor/dijun/touch_boost_profile.conf",     0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/hald8_color_lut.conf.default",          "/data/vendor/dijun/hald8_color_lut.conf",               0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/npu_aiawb_gate.state.default",    "/data/vendor/dijun/npu_aiawb_gate.state",         0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/typec_audio_routing.conf",        "/data/vendor/dijun/typec_audio_routing.conf",     0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/otacerts.zip",                    "/data/vendor/dijun/otacerts.zip",                 0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/smartedge_status_default.json",   "/data/vendor/dijun/smartedge_status_default.json",0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/backtap_action.conf",             "/data/vendor/backtap_action.conf",                0644, NULL,                  NULL,                     0 },
    { "/vendor/etc/dijun/agent_uid_allowlist.conf.example","/data/vendor/dijun/agent_uid_allowlist.conf",     0600, NULL,                  NULL,                     0 },
};

static void join_root(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || strcmp(root, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 0 && root[rlen - 1] == '/') rlen--;
        snprintf(dst, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

static int mkdir_p_safe(const char *path, mode_t mode)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -EINVAL;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static void ensure_parent(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *sl = strrchr(tmp, '/');
    if (sl && sl != tmp) {
        *sl = '\0';
        (void)mkdir_p_safe(tmp, 0755);
    }
}

static ssize_t slurp_bounded(const char *path, char *buf, size_t cap)
{
    if (!buf || cap < 2) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    return n;
}

/* Preserves existing destination inode when upgrading in-place (safe for inotify watchers). */
static int copy_file_preserve_inode(const char *src, const char *dst, mode_t mode)
{
    int sfd = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) return -errno;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        return -EINVAL;
    }
    ensure_parent(dst);
    mode_t safe_mode = mode & (mode_t)~0002; /* Enforce zero world-writable 0666! */
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, safe_mode);
    if (dfd < 0) {
        int e = errno;
        close(sfd);
        return -e;
    }
    unsigned char buf[16384];
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(sfd);
            close(dfd);
            return -e;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                close(sfd);
                close(dfd);
                return -e;
            }
            off += (size_t)w;
        }
    }
    (void)fchmod(dfd, safe_mode);
    close(sfd);
    close(dfd);
    return 0;
}

static int write_small_file(const char *dst, const char *text, mode_t mode)
{
    ensure_parent(dst);
    mode_t safe_mode = mode & (mode_t)~0002;
    int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, safe_mode);
    if (fd < 0) return -errno;
    size_t len = strlen(text);
    ssize_t w = write(fd, text, len);
    (void)fchmod(fd, safe_mode);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static __attribute__((unused)) int atomic_write_ready_marker(const char *dst, const char *text, mode_t mode)
{
    if (!dst || !dst[0] || !text) return -EINVAL;
    ensure_parent(dst);
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -EPERM;
    }
    static unsigned s_seed_seq = 0u;
    unsigned seq = __atomic_add_fetch(&s_seed_seq, 1u, __ATOMIC_RELAXED);
    char tmp_p[560];
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%ld.%u", dst, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_p)) return -ENAMETOOLONG;
    struct stat tst;
    if (lstat(tmp_p, &tst) == 0) {
        if (!S_ISREG(tst.st_mode)) return -EPERM;
        (void)unlink(tmp_p);
    }
    mode_t safe_mode = mode & (mode_t)~0002;
    mode_t old_um = umask(0022);
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, safe_mode);
    int oerr = (fd < 0) ? errno : 0;
    (void)umask(old_um);
    if (fd < 0) return -oerr;

    size_t len = strlen(text);
    size_t off = 0u;
    int werr = 0;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            werr = -errno;
            break;
        }
        if (w == 0) {
            werr = -EIO;
            break;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, safe_mode);
    if (close(fd) != 0 && werr == 0) werr = -errno;
    if (werr != 0) {
        (void)unlink(tmp_p);
        return werr;
    }
    if (lstat(dst, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_p);
        return -EPERM;
    }
    if (rename(tmp_p, dst) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_p);
        return rerr;
    }
    return 0;
}

static int scan_persist_param_unattended(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }
    static const char kKey[] = "persist.dijun.unattended_mode=";
    const size_t kKeyLen = sizeof(kKey) - 1;
    int decided = -1;
    char line[1024];
    while (fgets(line, sizeof(line), fp) != NULL) {
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (strncmp(s, kKey, kKeyLen) != 0) continue;
        const char *v = s + kKeyLen;
        while (*v == ' ' || *v == '\t' || *v == '"') v++;
        if (*v == '1' || strncmp(v, "true", 4) == 0 || strncmp(v, "enable", 6) == 0) {
            decided = 1;
        } else if (*v == '0' || strncmp(v, "false", 5) == 0 || strncmp(v, "disable", 7) == 0) {
            decided = 0;
        }
    }
    fclose(fp);
    return decided;
}

static bool detect_unattended_mode_ex(const char *root, int cli_override, bool skip_el1)
{
    if (cli_override == 0) return false;
    if (cli_override == 1) return true;

    char p[512], buf[256];
    if (!skip_el1) {
        static const char *const kPersistFiles[] = {
            "/data/service/el1/startup/parameters/public_persist_parameters",
            "/data/service/el1/startup/parameters/persist_parameters",
        };
        for (size_t i = 0; i < 2; i++) {
            join_root(p, sizeof(p), root, kPersistFiles[i]);
            int decided = scan_persist_param_unattended(p);
            if (decided >= 0) return (decided == 1);
        }
    }

    join_root(p, sizeof(p), root, "/data/vendor/dijun/unattended_mode");
    if (slurp_bounded(p, buf, sizeof(buf)) > 0) {
        const char *v = buf;
        while (*v == ' ' || *v == '\t' || *v == '"') v++;
        if (*v == '1' || strncmp(v, "true", 4) == 0 || strncmp(v, "enable", 6) == 0)
            return true;
        if (*v == '0' || strncmp(v, "false", 5) == 0 || strncmp(v, "disable", 7) == 0)
            return false;
    }
    return false; /* Daily interactive default: normal 100% charge & normal brightness */
}

static __attribute__((unused)) bool detect_unattended_mode(const char *root, int cli_override)
{
    return detect_unattended_mode_ex(root, cli_override, false);
}

static unsigned purge_zero_byte_mali_fallbacks(const char *root)
{
    char dirp[512];
    join_root(dirp, sizeof(dirp), root, "/data/vendor/dijun/mali_hybris/fallback");
    DIR *d = opendir(dirp);
    if (!d) return 0;
    unsigned purged = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);
        if (n <= 3 || strcmp(de->d_name + n - 3, ".so") != 0) continue;
        char fp[512];
        if (snprintf(fp, sizeof(fp), "%s/%s", dirp, de->d_name) >= (int)sizeof(fp)) continue;
        struct stat st;
        if (lstat(fp, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0) {
            if (unlink(fp) == 0) purged++;
        }
    }
    closedir(d);
    return purged;
}

static unsigned prune_stale_huks_keys_once(const char *root)
{
    char seed_p[512], mark_p[512];
    struct stat seed_st, mst;
    join_root(mark_p, sizeof(mark_p), root,
              "/data/dijun-sidecar/data_vendor/sec_bridge/.huks_stale_pruned_w34");
    if (lstat(mark_p, &mst) == 0) return 0;

    const char *cands[2] = {
        "/data/dijun-sidecar/data_vendor/sec_bridge/sidecar_kek.seed",
        "/data/vendor/sec_bridge/sidecar_kek.seed"
    };
    bool found_seed = false;
    for (int i = 0; i < 2; i++) {
        join_root(seed_p, sizeof(seed_p), root, cands[i]);
        if (stat(seed_p, &seed_st) == 0 && S_ISREG(seed_st.st_mode)) {
            found_seed = true;
            break;
        }
    }
    if (!found_seed) return 0;

    const char *els[3] = { "el1", "el2", "el4" };
    const char *subs[2] = { "maindata", "bakdata" };
    unsigned pruned = 0;
    for (int e = 0; e < 3; e++) {
        char base_rel[128], base_p[512];
        snprintf(base_rel, sizeof(base_rel), "/data/service/%s", els[e]);
        join_root(base_p, sizeof(base_p), root, base_rel);
        DIR *ed = opendir(base_p);
        if (!ed) continue;
        struct dirent *ude;
        while ((ude = readdir(ed)) != NULL) {
            if (ude->d_name[0] == '.') continue;
            for (int s = 0; s < 2; s++) {
                char hdir[512];
                if (snprintf(hdir, sizeof(hdir), "%s/%s/huks_service/%s",
                             base_p, ude->d_name, subs[s]) >= (int)sizeof(hdir))
                    continue;
                DIR *hd = opendir(hdir);
                if (!hd) continue;
                struct dirent *kde;
                while ((kde = readdir(hd)) != NULL) {
                    if (kde->d_name[0] == '.') continue;
                    char kp[512];
                    if (snprintf(kp, sizeof(kp), "%s/%s", hdir, kde->d_name) >= (int)sizeof(kp))
                        continue;
                    struct stat kst;
                    if (lstat(kp, &kst) == 0 && S_ISREG(kst.st_mode) &&
                        kst.st_mtime < seed_st.st_mtime) {
                        if (unlink(kp) == 0) pruned++;
                    }
                }
                closedir(hd);
            }
        }
        closedir(ed);
    }
    (void)write_small_file(mark_p, "pruned=1\n", 0600);
    return pruned;
}

static void seed_hotspot_conf_if_needed(const char *root, bool chown_live)
{
    char conf_p[512], buf[4096];
    join_root(conf_p, sizeof(conf_p), root, "/data/service/el1/public/wifi/hotspot_config.conf");
    ssize_t n = slurp_bounded(conf_p, buf, sizeof(buf));
    if (n > 0 && strstr(buf, "<HotspotConfig>") != NULL &&
        strstr(buf, "</HotspotConfig>") != NULL) {
        const char *pk = strstr(buf, "preSharedKey=");
        if (pk) {
            pk += strlen("preSharedKey=");
            size_t plen = 0;
            while (pk[plen] && pk[plen] != '\n' && pk[plen] != '\r') plen++;
            if (plen >= 8) return;
        }
        if (strstr(buf, "encryptedData=") != NULL && strstr(buf, "IV=") != NULL) return;
    }
    char uuid_p[512], ubuf[64], psk[32];
    snprintf(psk, sizeof(psk), "Dijun84729163");
    join_root(uuid_p, sizeof(uuid_p), root, "/proc/sys/kernel/random/uuid");
    if (slurp_bounded(uuid_p, ubuf, sizeof(ubuf)) >= 8) {
        bool hex8 = true;
        for (int i = 0; i < 8; i++) {
            if (!isxdigit((unsigned char)ubuf[i])) hex8 = false;
        }
        if (hex8) snprintf(psk, sizeof(psk), "Dijun%.8s", ubuf);
    }
    char content[512];
    snprintf(content, sizeof(content),
             "[HotspotConfig_0] {\n"
             "    <HotspotConfig>\n"
             "    ssid=Xiaomi_15S_Pro_Hotspot\n"
             "    preSharedKey=%s\n"
             "    securityType=4\n"
             "    band=2\n"
             "    channel=36\n"
             "    maxConn=8\n"
             "    ipAddress=192.168.43.1\n"
             "    leaseTime=21600\n"
             "    randomMac=\n"
             "    passwdDefault=0\n"
             "    </HotspotConfig>\n"
             "}\n", psk);
    if (write_small_file(conf_p, content, 0660) == 0 && chown_live) {
        (void)chown(conf_p, 1010, 1010);
    }
}

#ifndef DIJUN_DATA_SEED_UNIT_TEST
static bool proc_comm_is_running(const char *comm_prefix)
{
    DIR *d = opendir("/proc");
    if (!d) return false;
    bool running = false;
    size_t plen = strlen(comm_prefix);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char cp[128], buf[64];
        if (snprintf(cp, sizeof(cp), "/proc/%s/comm", de->d_name) >= (int)sizeof(cp)) continue;
        int fd = open(cp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (strncmp(buf, comm_prefix, plen) == 0) {
            running = true;
            break;
        }
    }
    closedir(d);
    return running;
}

static unsigned wait_for_stage2_kmods_live(void)
{
    unsigned waited_ms = 0;
    struct stat st1, st2;
    while (waited_ms < 5000u) {
        if (stat("/dev/.dijun_kmod.ready", &st1) == 0) break;
        if (stat("/dev/wmtWifi", &st1) == 0 &&
            stat("/dev/sched_rtg_ctrl", &st2) == 0 &&
            !proc_comm_is_running("dijun_kmod_load")) {
            break;
        }
        struct timespec ts = { 0, 25000000L };
        (void)nanosleep(&ts, NULL);
        waited_ms += 25u;
    }
    return waited_ms;
}

static bool is_elx_data_path(const char *rel)
{
    if (!rel) return false;
    return (strncmp(rel, "/data/app/el", 12) == 0) ||
           (strncmp(rel, "/data/service/el", 16) == 0) ||
           (strncmp(rel, "/data/chipset/el", 16) == 0);
}

int main(int argc, char **argv)
{
    const char *root = "/";
    const char *ready_file = "/data/vendor/dijun/.seed_ready";
    bool ready_file_explicit = false;
    bool pre_el1 = false;
    int unattended_override = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strncmp(argv[i], "--sysroot=", 10) == 0) {
            root = argv[i] + 10;
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
            ready_file_explicit = true;
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
            ready_file_explicit = true;
        } else if (strcmp(argv[i], "--pre-el1") == 0) {
            pre_el1 = true;
        } else if (strcmp(argv[i], "--unattended") == 0 && i + 1 < argc) {
            unattended_override = atoi(argv[++i]) ? 1 : 0;
        } else if (strncmp(argv[i], "--unattended=", 13) == 0) {
            unattended_override = atoi(argv[i] + 13) ? 1 : 0;
        } else {
            fprintf(stderr, "dijun_data_seed: unknown arg: %s\n", argv[i]);
            return 2;
        }
    }
    if (pre_el1 && !ready_file_explicit) {
        ready_file = "/data/vendor/dijun/.seed_pre_el1_ready";
    }

    const bool live_root = (strcmp(root, "/") == 0);
    const bool unattended = detect_unattended_mode_ex(root, unattended_override, pre_el1);
    unsigned seeded = 0, upgraded = 0;

    for (size_t i = 0; i < sizeof(k_seeds) / sizeof(k_seeds[0]); i++) {
        char src_p[512], dst_p[512], dbuf[8192];
        struct stat sst, dst;
        if (pre_el1 && is_elx_data_path(k_seeds[i].dst_rel)) continue;
        join_root(src_p, sizeof(src_p), root, k_seeds[i].src_rel);
        if (stat(src_p, &sst) != 0 || !S_ISREG(sst.st_mode)) continue;
        join_root(dst_p, sizeof(dst_p), root, k_seeds[i].dst_rel);

        bool exists = (lstat(dst_p, &dst) == 0 && S_ISREG(dst.st_mode) && dst.st_size > 0);
        bool do_write = !exists;
        if (exists) {
            if (k_seeds[i].min_bytes > 0 && (size_t)dst.st_size < k_seeds[i].min_bytes) {
                do_write = true;
            } else if (k_seeds[i].req_substr || k_seeds[i].stale_substr) {
                if (slurp_bounded(dst_p, dbuf, sizeof(dbuf)) >= 0) {
                    /* Respect explicit user force_off=1 on aod.conf */
                    bool user_locked_aod = (strstr(k_seeds[i].dst_rel, "aod.conf") != NULL &&
                                            strstr(dbuf, "force_off=1") != NULL);
                    if (!user_locked_aod) {
                        if (k_seeds[i].req_substr && strstr(dbuf, k_seeds[i].req_substr) == NULL)
                            do_write = true;
                        if (k_seeds[i].stale_substr && strstr(dbuf, k_seeds[i].stale_substr) != NULL)
                            do_write = true;
                    }
                }
            }
        }
        if (do_write && copy_file_preserve_inode(src_p, dst_p, k_seeds[i].mode) == 0) {
            if (exists) upgraded++;
            else seeded++;
        }
    }

    /* Always refresh operator_config.json + zero-container TLS :443 nlp_config.json */
    {
        char op_src[512], op_d1[512], op_d2[512];
        struct stat st;
        join_root(op_src, sizeof(op_src), root, "/vendor/etc/dijun/operator_config.json");
        if (stat(op_src, &st) == 0 && S_ISREG(st.st_mode)) {
            join_root(op_d1, sizeof(op_d1), root, "/data/vendor/dijun/operator_config.json");
            join_root(op_d2, sizeof(op_d2), root, "/data/dijun-sidecar/data_vendor/dijun/operator_config.json");
            (void)copy_file_preserve_inode(op_src, op_d1, 0644);
            (void)copy_file_preserve_inode(op_src, op_d2, 0644);
        }
        char nlp_src[512], nlp_d1[512], nlp_d2[512], nbuf[4096];
        join_root(nlp_src, sizeof(nlp_src), root, "/vendor/etc/dijun/nlp_config.json");
        if (stat(nlp_src, &st) == 0 && S_ISREG(st.st_mode)) {
            join_root(nlp_d1, sizeof(nlp_d1), root, "/data/vendor/gnss/nlp_config.json");
            join_root(nlp_d2, sizeof(nlp_d2), root, "/data/dijun-sidecar/data_vendor/gnss/nlp_config.json");
            if (slurp_bounded(nlp_d1, nbuf, sizeof(nbuf)) <= 0 ||
                strstr(nbuf, "\"allow_container_assist\": false") == NULL ||
                strstr(nbuf, "https://") == NULL) {
                if (copy_file_preserve_inode(nlp_src, nlp_d1, 0640) == 0 && live_root) {
                    (void)chown(nlp_d1, 1022, 1021);
                }
                (void)copy_file_preserve_inode(nlp_src, nlp_d2, 0640);
                upgraded++;
            }
        }
        char cat_src[512], cat_d1[512], cat_d2[512];
        struct stat cst;
        join_root(cat_src, sizeof(cat_src), root, "/vendor/etc/dijun/dual_store_catalog.json");
        if (stat(cat_src, &st) == 0 && S_ISREG(st.st_mode)) {
            if (!pre_el1) {
                join_root(cat_d1, sizeof(cat_d1), root, "/data/service/el1/public/dijun_store_helper/catalog/dual_store_catalog.json");
                if (lstat(cat_d1, &cst) != 0) (void)copy_file_preserve_inode(cat_src, cat_d1, 0644);
            }
            join_root(cat_d2, sizeof(cat_d2), root, "/data/vendor/dijun_store/dual_store_catalog_v2.1.json");
            if (lstat(cat_d2, &cst) != 0) (void)copy_file_preserve_inode(cat_src, cat_d2, 0644);
        }
    }

    /* Seed sar_state (0660, zero 0666!) */
    {
        const char *sars[2] = {
            "/data/vendor/dijun/sar_state",
            "/data/dijun-sidecar/data_vendor/dijun/sar_state"
        };
        for (int i = 0; i < 2; i++) {
            char sp[512];
            struct stat st;
            join_root(sp, sizeof(sp), root, sars[i]);
            if (lstat(sp, &st) != 0) (void)write_small_file(sp, "0\n", 0660);
        }
    }

    /* User Ruling #4: Charging policy seed respects daily interactive (100%) vs unattended (80%)
     * and tags policy_source=seed; also upgrades exact pre-Mod10 untagged factory seed files in-place
     * without touching any user-customized file.
     * In --pre-el1 mode (fs, before init_global_key unlocks EL1 persist_parameters), defer charging
     * policy seeding to the post-fs-data full pass so persist.dijun.unattended_mode=1 is never misread. */
    if (!pre_el1) {
        static const char k_leg_c1_daily[] =
            "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\n";
        static const char k_leg_c1_unatt[] =
            "charge_limit_pct=80\nbypass_80_enabled=1\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\n";
        static const char k_leg_c2_daily[] =
            "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\n";
        static const char k_leg_c2_unatt[] =
            "cap_pct=80\nauto_bypass=1\nui_normalize=0\npower_tier=90\nrevchg=0\n";

        char chg_conf[512], chg_cfg[512], cur_buf[512];
        struct stat st;
        join_root(chg_conf, sizeof(chg_conf), root, "/data/vendor/dijun/charging_policy.conf");
        join_root(chg_cfg, sizeof(chg_cfg), root, "/data/vendor/dijun/charge_policy.cfg");
        const char *c1 = unattended
            ? "charge_limit_pct=80\nbypass_80_enabled=1\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n"
            : "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\npower_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n";
        if (lstat(chg_conf, &st) != 0) {
            (void)write_small_file(chg_conf, c1, 0644);
            seeded++;
        } else if (S_ISREG(st.st_mode)) {
            ssize_t n = slurp_bounded(chg_conf, cur_buf, sizeof(cur_buf));
            if (n > 0 && (strcmp(cur_buf, k_leg_c1_daily) == 0 || strcmp(cur_buf, k_leg_c1_unatt) == 0)) {
                (void)write_small_file(chg_conf, c1, 0644);
                upgraded++;
            }
        }
        const char *c2 = unattended
            ? "cap_pct=80\nauto_bypass=1\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=seed\n"
            : "cap_pct=100\nauto_bypass=0\nui_normalize=0\npower_tier=90\nrevchg=0\npolicy_source=seed\n";
        if (lstat(chg_cfg, &st) != 0) {
            (void)write_small_file(chg_cfg, c2, 0644);
            seeded++;
        } else if (S_ISREG(st.st_mode)) {
            ssize_t n = slurp_bounded(chg_cfg, cur_buf, sizeof(cur_buf));
            if (n > 0 && (strcmp(cur_buf, k_leg_c2_daily) == 0 || strcmp(cur_buf, k_leg_c2_unatt) == 0)) {
                (void)write_small_file(chg_cfg, c2, 0644);
                upgraded++;
            }
        }
    }

    if (!pre_el1) {
        seed_hotspot_conf_if_needed(root, live_root);
    }
    unsigned purged_so = purge_zero_byte_mali_fallbacks(root);
    unsigned pruned_huks = pre_el1 ? 0u : prune_stale_huks_keys_once(root);
    unsigned kmod_wait_ms = (!pre_el1 && live_root) ? wait_for_stage2_kmods_live() : 0u;

    int ready_rc = 0;
    if (ready_file && ready_file[0]) {
        char rp[512], rbuf[256];
        if (!live_root && ready_file[0] == '/') {
            join_root(rp, sizeof(rp), root, ready_file);
        } else {
            snprintf(rp, sizeof(rp), "%s", ready_file);
        }
        snprintf(rbuf, sizeof(rbuf),
                 "seeded=%u upgraded=%u unattended=%d pre_el1=%d purged_so=%u pruned_huks=%u kmod_wait_ms=%u\n",
                 seeded, upgraded, unattended ? 1 : 0, pre_el1 ? 1 : 0,
                 purged_so, pruned_huks, kmod_wait_ms);
        ready_rc = atomic_write_ready_marker(rp, rbuf, 0644);
        if (ready_rc != 0) {
            fprintf(stderr, "dijun_data_seed: ERR failed writing ready=%s rc=%d\n", rp, ready_rc);
        }
    }

    printf("DIJUN_DATA_SEED_DONE seeded=%u upgraded=%u unattended=%d pre_el1=%d purged_so=%u pruned_huks=%u kmod_wait_ms=%u ready_rc=%d\n",
           seeded, upgraded, unattended ? 1 : 0, pre_el1 ? 1 : 0,
           purged_so, pruned_huks, kmod_wait_ms, ready_rc);
    return (ready_rc == 0) ? 0 : 1;
}
#endif
