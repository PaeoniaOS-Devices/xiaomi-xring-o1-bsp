/* SPDX-License-Identifier: Apache-2.0
 * dijun_00c_bootchain_ondevice_test.c - Static ARM64 & Host Selftest Verifier for #00-C
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void join_p(char *dst, size_t cap, const char *root, const char *rel)
{
    if (!root || !root[0] || strcmp(root, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t n = strlen(root);
        while (n > 0 && root[n - 1] == '/') n--;
        snprintf(dst, cap, "%.*s%s", (int)n, root, rel);
    }
}

static ssize_t read_text_file(const char *path, char *buf, size_t cap)
{
    if (!buf || cap < 2) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while ((size_t)total + 1 < cap) {
        ssize_t r = read(fd, buf + total, cap - 1 - (size_t)total);
        if (r <= 0) break;
        total += r;
    }
    close(fd);
    buf[total] = '\0';
    return total;
}

static int verify_sysroot(const char *sysroot)
{
    int fails = 0;
    char p[512];
    static char big[262144];

    /* 1. Verify /proc/mounts: 0 overlayfs, root / is erofs ro, 0 /compat */
    join_p(p, sizeof(p), sysroot, "/proc/mounts");
    if (read_text_file(p, big, sizeof(big)) <= 0) {
        fprintf(stderr, "FAIL: missing %s\n", p);
        fails++;
    } else {
        bool root_erofs_ro = false;
        unsigned ovl_cnt = 0;
        char *save = NULL;
        for (char *ln = strtok_r(big, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
            char dev[128] = "", mnt[128] = "", fstype[64] = "", opts[128] = "";
            if (sscanf(ln, "%127s %127s %63s %127s", dev, mnt, fstype, opts) == 4) {
                if (strcmp(fstype, "overlay") == 0) ovl_cnt++;
                if (strcmp(mnt, "/") == 0 && strcmp(fstype, "erofs") == 0 &&
                    (strncmp(opts, "ro,", 3) == 0 || strcmp(opts, "ro") == 0)) {
                    root_erofs_ro = true;
                }
                if (strncmp(mnt, "/compat", 7) == 0) fails++;
            }
        }
        if (!root_erofs_ro) {
            fprintf(stderr, "FAIL: / is not mounted ro erofs\n");
            fails++;
        }
        if (ovl_cnt != 0) {
            fprintf(stderr, "FAIL: overlayfs mount count = %u (expected 0)\n", ovl_cnt);
            fails++;
        }
    }

    /* 2. Verify PickerSheet & PickerSheetV2 in install_list_capability.json */
    join_p(p, sizeof(p), sysroot, "/system/etc/app/install_list_capability.json");
    if (read_text_file(p, big, sizeof(big)) <= 0 ||
        strstr(big, "\"com.huawei.hmos.security.pickersheet\"") == NULL ||
        strstr(big, "\"com.huawei.hmos.security.pickersheetv2\"") == NULL) {
        fprintf(stderr, "FAIL: install_list_capability.json missing PickerSheet/V2\n");
        fails++;
    }

    /* 3. Verify static sceneboard.config, ld-musl-aarch64.path, S_IFREG Roboto-Regular.ttf */
    join_p(p, sizeof(p), sysroot, "/system/etc/sceneboard.config");
    if (read_text_file(p, big, sizeof(big)) <= 0 || strncmp(big, "ENABLED", 7) != 0) {
        fprintf(stderr, "FAIL: sceneboard.config not ENABLED\n");
        fails++;
    }
    join_p(p, sizeof(p), sysroot, "/system/etc/ld-musl-aarch64.path");
    if (read_text_file(p, big, sizeof(big)) <= 0 ||
        strstr(big, "/system/lib64/chipset-sdk-sp") == NULL) {
        fprintf(stderr, "FAIL: ld-musl-aarch64.path missing chipset-sdk-sp\n");
        fails++;
    }
    struct stat st;
    join_p(p, sizeof(p), sysroot, "/system/fonts/Roboto-Regular.ttf");
    if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "FAIL: Roboto-Regular.ttf is not regular file\n");
        fails++;
    }

    /* 4. Verify 0 processes in retired u:r:dijun_selinux_probe:s0 */
    join_p(p, sizeof(p), sysroot, "/proc");
    DIR *pd = opendir(p);
    if (pd) {
        struct dirent *de;
        while ((de = readdir(pd)) != NULL) {
            if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
            char ap[600], abuf[128];
            snprintf(ap, sizeof(ap), "%s/%s/attr/current", p, de->d_name);
            if (read_text_file(ap, abuf, sizeof(abuf)) > 0 &&
                strstr(abuf, "dijun_selinux_probe") != NULL) {
                fprintf(stderr, "FAIL: pid %s still in dijun_selinux_probe\n", de->d_name);
                fails++;
            }
        }
        closedir(pd);
    }

    /* 5. Verify USB Debugging default OFF + usb_udc_unbind.nl == 1-byte newline */
    join_p(p, sizeof(p), sysroot, "/system/etc/param/hdc.para");
    if (read_text_file(p, big, sizeof(big)) <= 0 ||
        strstr(big, "persist.hdc.mode.usb") == NULL ||
        strstr(big, "\"disable\"") == NULL) {
        fprintf(stderr, "FAIL: hdc.para default USB mode not disable\n");
        fails++;
    }
    join_p(p, sizeof(p), sysroot, "/vendor/etc/dijun/usb_udc_unbind.nl");
    if (read_text_file(p, big, sizeof(big)) != 1 || big[0] != '\n') {
        fprintf(stderr, "FAIL: usb_udc_unbind.nl is not 1-byte newline\n");
        fails++;
    }
    join_p(p, sizeof(p), sysroot, "/vendor/etc/init.O1_asic.usb.cfg");
    if (read_text_file(p, big, sizeof(big)) <= 0 ||
        strstr(big, "e1ac0000.dwc3") == NULL) {
        fprintf(stderr, "FAIL: init.O1_asic.usb.cfg missing dwc3 controller\n");
        fails++;
    }

    return fails;
}

static void mkdir_all(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *root, const char *rel, const char *txt)
{
    char p[512], dir[512];
    join_p(p, sizeof(p), root, rel);
    snprintf(dir, sizeof(dir), "%s", p);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_all(dir);
    }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        (void)!write(fd, txt, strlen(txt));
        close(fd);
    }
}

static void rm_tree_safe(const char *dpath)
{
    DIR *d = opendir(dpath);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[768];
        snprintf(c, sizeof(c), "%s/%s", dpath, de->d_name);
        struct stat st;
        if (lstat(c, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(c);
            (void)rmdir(c);
        } else {
            (void)unlink(c);
        }
    }
    closedir(d);
}

static int run_selftest(void)
{
    char tmpl[] = "/tmp/dijun_00c_ondev_XXXXXX";
    char *sr = mkdtemp(tmpl);
    if (!sr) return 1;

    write_file_str(sr, "/proc/mounts",
                   "/dev/block/dm-0 / erofs ro,nosuid,nodev,relatime 0 0\n"
                   "/dev/block/dm-1 /vendor erofs ro,nosuid,nodev,relatime 0 0\n"
                   "/dev/block/by-name/userdata /data f2fs rw,nosuid,nodev,noatime 0 0\n");
    write_file_str(sr, "/proc/1/attr/current", "u:r:init:s0\n");
    write_file_str(sr, "/proc/200/attr/current", "u:r:dijun_sidecar_init:s0\n");
    write_file_str(sr, "/system/etc/app/install_list_capability.json",
                   "{\"install_list\":[{\"bundleName\":\"com.huawei.hmos.security.pickersheet\"},"
                   "{\"bundleName\":\"com.huawei.hmos.security.pickersheetv2\"}]}\n");
    write_file_str(sr, "/system/etc/sceneboard.config", "ENABLED\n");
    write_file_str(sr, "/system/etc/ld-musl-aarch64.path", "/system/lib64:/system/lib64/chipset-sdk-sp\n");
    write_file_str(sr, "/system/fonts/Roboto-Regular.ttf", "TTF_FONT_DATA");
    write_file_str(sr, "/system/etc/param/hdc.para", "persist.hdc.mode.usb = \"disable\"\n");
    write_file_str(sr, "/vendor/etc/dijun/usb_udc_unbind.nl", "\n");
    write_file_str(sr, "/vendor/etc/init.O1_asic.usb.cfg", "{\"controller\":\"e1ac0000.dwc3\"}\n");

    int rc = verify_sysroot(sr);
    rm_tree_safe(sr);
    (void)rmdir(sr);
    if (rc == 0) {
        printf("DIJUN_00C_ONDEVICE_SELFTEST=PASS\n");
    }
    return rc;
}

int main(int argc, char **argv)
{
    const char *sysroot = "/";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            return run_selftest();
        }
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        }
    }
    int fails = verify_sysroot(sysroot);
    if (fails == 0) {
        printf("DIJUN_00C_ONDEVICE_VERIFY=PASS\n");
        return 0;
    }
    fprintf(stderr, "DIJUN_00C_ONDEVICE_VERIFY=FAIL count=%d\n", fails);
    return 1;
}
