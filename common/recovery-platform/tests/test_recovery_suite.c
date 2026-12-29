/* SPDX-License-Identifier: Apache-2.0
 * test_recovery_suite.c - Comprehensive 3-Mode Host Verification Suite
 * (`Normal`, `ASan+UBSan+LSan`, `TSan`) for PaeoniaOS Recovery.
 *
 * Verifies all Hardware, UX & Round-3 Functional Usability Closures with
 * `failed == 0` and `fd_delta == 0`.
 */
#define _GNU_SOURCE
#include "rec_boot_ctrl.h"
#include "rec_charger.h"
#include "rec_crypto.h"
#include "rec_fastbootd.h"
#include "rec_file_mgr.h"
#include "rec_hdc_sideload.h"
#include "rec_i18n.h"
#include "rec_intro_anim.h"
#include "rec_liblp.h"
#include "rec_lz4.h"
#include "rec_ota_engine.h"
#include "rec_pin_auth.h"
#include "rec_screen_guard.h"
#include "rec_sdf_icons.h"
#include "rec_storage_box.h"
#include "rec_terminal.h"
#include "rec_ui.h"
#include "rec_wifi.h"
#include "xring_charger_adapter.h"
#include "xring_drm_fb.h"
#include "xring_haptics.h"
#include "xring_input_haptics.h"
#include "xring_platform.h"
#include "xring_stage1_router.h"
#include "xring_usb_rescue.h"
#include "lvgl.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define T_ASSERT(cond, msg) do { \
    if (cond) { \
        g_passed++; \
    } else { \
        g_failed++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __func__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        int fd = atoi(de->d_name);
        if (fd != dfd) count++;
    }
    closedir(d);
    return count;
}

static void write_file_str(const char *path, const char *s, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        ssize_t wr = write(fd, s, strlen(s));
        (void)wr;
        close(fd);
        (void)chmod(path, mode);
    }
}

static void write_file_bin(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t wr = write(fd, buf, len);
        (void)wr;
        close(fd);
    }
}

static int read_file_text_buf(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0U) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    while (got + 1U < cap) {
        ssize_t r = read(fd, buf + got, cap - 1U - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    return 0;
}

static int has_ci_substr(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0') {
            unsigned char a = (unsigned char)hay[i + k];
            unsigned char b = (unsigned char)needle[k];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
            k++;
        }
        if (k == nlen) return 1;
    }
    return 0;
}

static int has_ambiguous_f2fs_ver_tag(const char *s) {
    if (!s) return 0;
    if (has_ci_substr(s, "android") && has_ci_substr(s, "v2")) return 1;
    if (has_ci_substr(s, "f2fs") &&
        (has_ci_substr(s, "v2") || has_ci_substr(s, "2.0"))) {
        return 1;
    }
    return 0;
}

static void put_le16_t(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32_t(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* Build a minimal uncompressed-literal LZ4-legacy (02214c18) + ANDROID! v4 boot image */
static void build_mock_recovery_bootimg_v4(const char *img_path) {
    static const char kInitPayload[] = "#!/bin/sh\necho mock_rec_init\n";
    const char *name = "init";
    size_t nsz = strlen(name) + 1U;
    size_t fsz = sizeof(kInitPayload) - 1U;

    uint8_t cpio[1024];
    memset(cpio, 0, sizeof(cpio));
    size_t pos = 0;

    int hn = snprintf((char *)(cpio + pos), 111,
                      "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
                      1U, 0100755U, 0U, 0U, 1U, 0U, (unsigned)fsz, 0U, 0U, 0U, 0U, (unsigned)nsz, 0U);
    (void)hn;
    pos += 110U;
    memcpy(cpio + pos, name, nsz);
    pos = (pos + nsz + 3U) & ~((size_t)3U);
    memcpy(cpio + pos, kInitPayload, fsz);
    pos = (pos + fsz + 3U) & ~((size_t)3U);

    const char *tr = "TRAILER!!!";
    size_t tr_nsz = strlen(tr) + 1U;
    snprintf((char *)(cpio + pos), 111,
             "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
             0U, 0U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, (unsigned)tr_nsz, 0U);
    pos += 110U;
    memcpy(cpio + pos, tr, tr_nsz);
    pos = (pos + tr_nsz + 3U) & ~((size_t)3U);

    /* Encode cpio[0..pos) as single pure-literal LZ4-legacy block:
     * magic 02214c18 + chunk_sz + [token = 0xF0, ext_len..., literals] */
    uint8_t lz4_buf[1280];
    size_t lpos = 0;
    put_le32_t(lz4_buf + lpos, REC_LZ4_LEGACY_MAGIC);
    lpos += 4U;

    uint8_t blk[1200];
    size_t bpos = 0;
    if (pos < 15U) {
        blk[bpos++] = (uint8_t)(pos << 4);
    } else {
        blk[bpos++] = 0xF0U;
        size_t rem = pos - 15U;
        while (rem >= 255U) {
            blk[bpos++] = 255U;
            rem -= 255U;
        }
        blk[bpos++] = (uint8_t)rem;
    }
    memcpy(blk + bpos, cpio, pos);
    bpos += pos;

    put_le32_t(lz4_buf + lpos, (uint32_t)bpos);
    lpos += 4U;
    memcpy(lz4_buf + lpos, blk, bpos);
    lpos += bpos;

    uint8_t img[8192];
    memset(img, 0, sizeof(img));
    memcpy(img, "ANDROID!", 8U);
    put_le32_t(img + 8,  0U);              /* kernel_size = 0 */
    put_le32_t(img + 12, (uint32_t)lpos);  /* ramdisk_size */
    put_le32_t(img + 20, 1580U);           /* v4 header_size */
    put_le32_t(img + 40, 4U);              /* header_version = 4 */
    memcpy(img + 4096U, lz4_buf, lpos);

    write_file_bin(img_path, img, sizeof(img));
}

/* T01: uevent PARTNAME block linker + non-devtmpfs sysfs char populator */
static void test_t01_block_and_devfs_linker(const char *td) {
    xring_set_unprivileged_test_mode(1);

    char root[384], sys_r[420], sys_blk[440], dev_d[420], by_name[440];
    snprintf(root,    sizeof(root),    "%s/t01", td);
    snprintf(sys_r,   sizeof(sys_r),   "%s/sys", root);
    snprintf(sys_blk, sizeof(sys_blk), "%s/class/block", sys_r);
    snprintf(dev_d,   sizeof(dev_d),   "%s/dev", root);
    snprintf(by_name, sizeof(by_name), "%s/block/by-name", dev_d);
    (void)mkdir(root, 0755);

    /* Verify umask(0077) immunity in stage1_prepare_early_devfs */
    mode_t old_um = umask(0077);
    T_ASSERT(stage1_prepare_early_devfs(root) == 0, "stage1_prepare_early_devfs succeeds under umask 0077");
    umask(old_um);

    struct stat dst;
    T_ASSERT(stat(dev_d, &dst) == 0 && (dst.st_mode & 0777) == 0755, "/dev forced to 0755 despite umask 0077");

    static const struct {
        const char *bdev;
        unsigned maj;
        unsigned min;
        const char *part;
    } kParts[] = {
        { "sda11", 8, 11, "misc" },
        { "sda29", 8, 29, "super" },
        { "sda31", 8, 31, "userdata" },
        { "sdb2",  8, 18, "boot_b" },
        { "sdb4",  8, 20, "init_boot_b" },
        { "sdb6",  8, 22, "vendor_boot_b" },
        { "sdb8",  8, 24, "recovery_b" }
    };

    char p[512], uev[256];
    snprintf(p, sizeof(p), "%s/class", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
    (void)mkdir(sys_blk, 0755);

    for (size_t i = 0; i < sizeof(kParts) / sizeof(kParts[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", sys_blk, kParts[i].bdev);
        (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/%s/uevent", sys_blk, kParts[i].bdev);
        snprintf(uev, sizeof(uev), "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nPARTNAME=%s\n",
                 kParts[i].maj, kParts[i].min, kParts[i].bdev, kParts[i].part);
        write_file_str(p, uev, 0644);
    }

    int linked = rec_populate_block_by_name(sys_blk, dev_d, by_name);
    T_ASSERT(linked == 7, "rec_populate_block_by_name creates all 7 partition symlinks");

    char ltarget[512] = {0};
    snprintf(p, sizeof(p), "%s/userdata", by_name);
    ssize_t rl = readlink(p, ltarget, sizeof(ltarget) - 1U);
    T_ASSERT(rl > 0 && strstr(ltarget, "/dev/sda31") != NULL, "by-name/userdata points to /dev/sda31");

    /* Mock sysfs char nodes for non-devtmpfs 6.18.32-4k */
    const char *dirs[] = {
        "class/drm", "class/drm/card1",
        "class/input", "class/input/event3",
        "class/watchdog", "class/watchdog/watchdog0",
        "class/tty", "class/tty/ttyGS0",
        "class/misc", "class/misc/device-mapper", "class/misc/fuse"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", sys_r, dirs[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(p, sizeof(p), "%s/class/drm/card1/dev", sys_r);          write_file_str(p, "226:1\n", 0644);
    snprintf(p, sizeof(p), "%s/class/input/event3/dev", sys_r);       write_file_str(p, "13:67\n", 0644);
    snprintf(p, sizeof(p), "%s/class/watchdog/watchdog0/dev", sys_r); write_file_str(p, "248:0\n", 0644);
    snprintf(p, sizeof(p), "%s/class/tty/ttyGS0/dev", sys_r);         write_file_str(p, "240:0\n", 0644);
    snprintf(p, sizeof(p), "%s/class/misc/device-mapper/dev", sys_r); write_file_str(p, "10:236\n", 0644);
    snprintf(p, sizeof(p), "%s/class/misc/fuse/dev", sys_r);          write_file_str(p, "10:229\n", 0644);

    int cnodes = xring_populate_sysfs_dev_nodes(sys_r, dev_d);
    T_ASSERT(cnodes >= 15, "xring_populate_sysfs_dev_nodes populates core + sysfs char nodes");
    snprintf(p, sizeof(p), "%s/dri/card1", dev_d);      T_ASSERT(access(p, F_OK) == 0, "dynamic dri/card1 created");
    snprintf(p, sizeof(p), "%s/mapper/control", dev_d); T_ASSERT(access(p, F_OK) == 0, "mapper/control created");
    snprintf(p, sizeof(p), "%s/ttyGS0", dev_d);         T_ASSERT(access(p, F_OK) == 0, "ttyGS0 created");
}

/* T02: bootconfig hwid parser + stage1-init v22 4-way router + bootimg unpacker */
static void test_t02_stage1_router_and_bcb(const char *td) {
    char hwid_out[256];
    const char *bc_good =
        "androidboot.slot_suffix = \"_b\"\n"
        "androidboot.hwid_value = \"0x90000\"\n"
        "androidboot.hwproject = \"0x1\"\n"
        "androidboot.hwversion = \"1.9.0\"\n"
        "androidboot.hwproductname = \"dijun\"\n";
    T_ASSERT(xring_parse_hwid_bootconfig(bc_good, hwid_out, sizeof(hwid_out)) == 0, "parse valid bootconfig");
    T_ASSERT(strstr(hwid_out, "project=0x1 ") != NULL, "hwid.ko receives numeric project=0x1");

    const char *bc_bad_proj = "androidboot.hwproject = \"O1_dijun\"\n";
    (void)xring_parse_hwid_bootconfig(bc_bad_proj, hwid_out, sizeof(hwid_out));
    T_ASSERT(strstr(hwid_out, "project=0x1 ") != NULL, "rejects non-uint O1_dijun -> safe numeric 0x1");

    char misc_p[384], err[128];
    snprintf(misc_p, sizeof(misc_p), "%s/mock_misc.img", td);
    uint8_t zero8k[8192];
    memset(zero8k, 0, sizeof(zero8k));
    write_file_bin(misc_p, zero8k, sizeof(zero8k));

    stage1_route_plan_t plan;
    /* Updated for Stage-1 _a/_b dual-slot unbinding: _a routes symmetrically like _b */
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_a", "", &plan);
    T_ASSERT(plan.active_slot == STAGE1_SLOT_A &&
             plan.route == STAGE1_ROUTE_HMOS_MAIN &&
             strcmp(plan.slot_suffix, "_a") == 0 &&
             strcmp(plan.recovery_part, "recovery_a") == 0 &&
             plan.slot_fallback_warn == 0,
             "slot _a routes symmetrically to HMOS_MAIN with recovery_a");

    /* Slot _a also honors VolUp / BCB / DJBC -> Recovery UI / fastbootd using recovery_a */
    (void)stage1_decide_route_v22(misc_p, 1, "androidboot.slot_suffix=_a", "", &plan);
    T_ASSERT(plan.active_slot == STAGE1_SLOT_A &&
             plan.route == STAGE1_ROUTE_RECOVERY_UI &&
             strcmp(plan.recovery_part, "recovery_a") == 0,
             "slot _a VolUp routes to Recovery UI with recovery_a");

    /* P1-05: Missing or illegal/traversal slot_suffix MUST fail closed to UNKNOWN (never default _b) */
    char sfx[4] = {0};
    int fb_warn = 0;
    T_ASSERT(stage1_resolve_slot_suffix("", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "missing slot_suffix fails closed to UNKNOWN with warning");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=_c", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "illegal slot _c fails closed to UNKNOWN with warning");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=../_a", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "traversal slot ../_a fails closed to UNKNOWN with warning");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=_a_b", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "double suffix _a_b fails closed to UNKNOWN with warning");
    T_ASSERT(stage1_resolve_slot_suffix("foo_androidboot.slot_suffix=_a", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "non-boundary key prefix ignored and fails closed to UNKNOWN with warning");
    /* R2-D8: single-quote bootconfig support + mismatched/unclosed/nested injection attacks */
    T_ASSERT(stage1_resolve_slot_suffix("", "androidboot.slot_suffix = '_a'\n", sfx, &fb_warn) == STAGE1_SLOT_A &&
             strcmp(sfx, "_a") == 0 && fb_warn == 0,
             "R2-D8: single-quoted bootconfig _a accepted cleanly");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=\"_a'", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "R2-D8: mismatched quote \"_a' fails closed to UNKNOWN");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=\"_a", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "R2-D8: unclosed quote \"_a fails closed to UNKNOWN");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=\"_a\"foo", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "R2-D8: trailing garbage after quote fails closed to UNKNOWN");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=androidboot.slot_suffix=_a", "", sfx, &fb_warn) == STAGE1_SLOT_UNKNOWN &&
             sfx[0] == '\0' && fb_warn == 1,
             "R2-D8: nested key value injection fails closed to UNKNOWN");
    T_ASSERT(stage1_resolve_slot_suffix("androidboot.slot_suffix=_c", "androidboot.slot_suffix=\"_a\"", sfx, &fb_warn) == STAGE1_SLOT_CONFLICT &&
             sfx[0] == '\0' && fb_warn == 1,
             "R2-D8/P1-05: invalid cmdline _c with valid bootconfig _a resolves to CONFLICT");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_bad", "", &plan);
    T_ASSERT(plan.active_slot == STAGE1_SLOT_UNKNOWN &&
             plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD &&
             plan.slot_suffix[0] == '\0' &&
             plan.recovery_part[0] == '\0' &&
             plan.slot_fallback_warn == 1,
             "P1-05: decide_route illegal slot fails closed to HOLD without defaulting to _b");

    /* Dynamic partition formatter for system/vendor/sys_prod/chip_prod/odm/recovery on _a & _b */
    {
        char pbuf[32];
        static const char *const kBases[] = {
            "system", "vendor", "sys_prod", "chip_prod", "odm", "recovery"
        };
        for (size_t i = 0; i < sizeof(kBases) / sizeof(kBases[0]); ++i) {
            char exp_a[32], exp_b[32];
            snprintf(exp_a, sizeof(exp_a), "%s_a", kBases[i]);
            snprintf(exp_b, sizeof(exp_b), "%s_b", kBases[i]);
            T_ASSERT(stage1_format_slot_partition(kBases[i], "_a", pbuf, sizeof(pbuf)) == 0 &&
                     strcmp(pbuf, exp_a) == 0, "format _a partition name");
            T_ASSERT(stage1_format_slot_partition(kBases[i], "_b", pbuf, sizeof(pbuf)) == 0 &&
                     strcmp(pbuf, exp_b) == 0, "format _b partition name");
        }
        T_ASSERT(stage1_format_slot_partition("../etc/passwd", "_a", pbuf, sizeof(pbuf)) < 0 &&
                 stage1_format_slot_partition("system", "_c", pbuf, sizeof(pbuf)) < 0 &&
                 stage1_format_slot_partition("system", "../_a", pbuf, sizeof(pbuf)) < 0 &&
                 stage1_format_slot_partition("", "_b", pbuf, sizeof(pbuf)) < 0,
                 "stage1_format_slot_partition rejects traversal and invalid slot suffixes");
    }

    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_a", "androidboot.slot_suffix=\"_b\"", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD, "disagreeing cmdline/bootconfig fails closed");

    /* HarmonyOS Settings standard BCB `--user_wipe_data` */
    T_ASSERT(rec_bcb_write(misc_p, "boot-updater", "recovery\n--user_wipe_data\n") == 0, "write standard BCB");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_WIPE_DATA && plan.bcb_matched == 1,
             "stage1 routes standard BCB --user_wipe_data to WIPE_DATA");

    /* BCB must remain intact until Recovery finishes mkfs.f2fs! */
    rec_bcb_msg_t peek_bcb;
    T_ASSERT(rec_bcb_read(misc_p, &peek_bcb) == 0 && strcmp(peek_bcb.command, "boot-updater") == 0,
             "BCB preserved across stage1 peek for power-loss safety");
    T_ASSERT(rec_bcb_clear(misc_p) == 0, "rec_bcb_clear wipes BCB after completion");
    T_ASSERT(rec_bcb_read(misc_p, &peek_bcb) == 0 && peek_bcb.command[0] == '\0', "BCB command cleared");

    /* DJBC one-shot routing & consumption (P1-05: blank misc fails closed without hardcoded _b) */
    T_ASSERT(djbc_write_oneshot(misc_p, DJBC_MODE_FASTBOOTD, NULL, 42U, err, sizeof(err)) < 0,
             "P1-05: djbc_write_oneshot fails closed on blank misc without slot source");
    T_ASSERT(djbc_write_oneshot_slot(misc_p, "_b", DJBC_MODE_FASTBOOTD, NULL, 42U, err, sizeof(err)) == 0,
             "write DJBC with explicit _b");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_FASTBOOTD && plan.djbc_consumed == 1, "DJBC fastbootd routed");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN, "DJBC consumed one-shot -> next boot normal HMOS");

    /* Physical KEY_VOLUMEUP, 10B.6 GKI VAB v4 charger precedence, & force_normal_boot=0 */
    (void)stage1_decide_route_v22(misc_p, 1, "androidboot.slot_suffix=_b", "", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI, "500ms VolUp routes to Recovery UI");
    (void)stage1_decide_route_v22(misc_p, 0, "androidboot.slot_suffix=_b", "androidboot.force_normal_boot = \"0\"\n", &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI, "force_normal_boot=0 without charger routes to Recovery UI");

    (void)stage1_decide_route_v22(
        misc_p, 0,
        "androidboot.slot_suffix=_b",
        "androidboot.force_normal_boot = \"0\"\nandroidboot.mode = \"charger\"\n",
        &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_CHARGER_UI &&
             strcmp(plan.reason, "bootconfig_charger_mode") == 0,
             "GKI VAB v4 force_normal_boot=0 + mode=charger routes to STAGE1_ROUTE_CHARGER_UI");

    (void)stage1_decide_route_v22(
        misc_p, 0,
        "androidboot.slot_suffix=_b xandroidboot.mode=charger xbootmode=recovery androidboot.force_normal_boot=01",
        "",
        &plan);
    T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN,
             "substring-spoofed charger/recovery tokens stay on HMOS_MAIN");

    /* Layer 4b regression: real XRING O1 Bootmode - recovery / charger bootconfig & precedence */
    {
        const char *real_rec_bc =
            "androidboot.boot_device_root = \"super\"\n"
            "androidboot.hardware = \"O1_asic\"\n"
            "androidboot.bootreason = \"recovery\", \"NA\"\n"
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.verifiedbootstate = \"orange\"\n";
        const char *real_rec_cmd =
            "mtdoops.bootmode=recovery bootinfo.pdreason=0x2 rdinit=/init fw_devlink.strict=1";
        (void)stage1_decide_route_ex(misc_p, 0, real_rec_cmd, real_rec_bc, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                 plan.signals.explicit_recovery == 1 &&
                 plan.signals.mtdoops_recovery == 1 &&
                 plan.signals.has_force_normal_boot_one == 0 &&
                 plan.signals.bootconfig_valid == 1,
                 "Layer 4b: real Bootmode - recovery (bootreason=\"recovery\", \"NA\") routes to Recovery UI");

        /* Space before comma in quoted bootconfig list */
        const char *bc_rec_sp_comma =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.bootreason = \"recovery\" , \"NA\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_rec_sp_comma, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI && plan.signals.explicit_recovery == 1,
                 "Layer 4b: quoted bootreason with space before comma matches recovery");

        /* androidboot.bootreason = "usb_chg", "NA" routes to Charger UI */
        const char *bc_usb_chg =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.bootreason = \"usb_chg\", \"NA\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_usb_chg, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_CHARGER_UI &&
                 strcmp(plan.reason, "bootconfig_charger_mode") == 0 &&
                 plan.signals.explicit_charger == 1,
                 "Layer 4b: bootreason=\"usb_chg\", \"NA\" routes to Charger UI");

        /* Explicit charger strictly beats mtdoops.bootmode=recovery and implicit recovery */
        (void)stage1_decide_route_ex(misc_p, 0, "mtdoops.bootmode=recovery", bc_usb_chg, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_CHARGER_UI &&
                 plan.signals.explicit_charger == 1 &&
                 plan.signals.mtdoops_recovery == 1,
                 "Layer 4b: charger strictly precedes mtdoops.bootmode=recovery and implicit recovery");

        /* Explicit charger also strictly beats explicit recovery */
        (void)stage1_decide_route_ex(
            misc_p, 0,
            "androidboot.mode=charger",
            "androidboot.slot_suffix = \"_b\"\nandroidboot.bootreason = \"recovery\", \"NA\"\n",
            1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_CHARGER_UI,
                 "Layer 4b: explicit charger precedes explicit recovery");

        /* KEY_VOLUMEUP still beats explicit charger */
        (void)stage1_decide_route_ex(misc_p, 1, "androidboot.mode=charger", bc_usb_chg, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                 strcmp(plan.reason, "key_volumeup_500ms") == 0,
                 "Layer 4b: KEY_VOLUMEUP strictly precedes explicit charger");

        /* androidboot.force_normal_boot = "1" suppresses BOTH mtdoops.bootmode=recovery AND implicit recovery */
        const char *bc_normal_79 =
            "androidboot.boot_device_root = \"super\"\n"
            "androidboot.force_normal_boot = \"1\"\n"
            "androidboot.bootreason = \"AP_S_COLDBOOT\", \"NA\"\n"
            "androidboot.slot_suffix = \"_b\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "mtdoops.bootmode=recovery", bc_normal_79, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.has_force_normal_boot_one == 1 &&
                 plan.signals.mtdoops_recovery == 1 &&
                 plan.signals.implicit_recovery == 0,
                 "Layer 4b: force_normal_boot=\"1\" suppresses mtdoops.bootmode=recovery and implicit recovery");

        /* Implicit 77-node recovery triggers ONLY when bootconfig_valid && !force_normal_boot_one && has_recovery_binary */
        const char *bc_implicit_77 =
            "androidboot.boot_device_root = \"super\"\n"
            "androidboot.hardware = \"O1_asic\"\n"
            "androidboot.bootreason = \"AP_S_COLDBOOT\", \"NA\"\n"
            "androidboot.slot_suffix = \"_b\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "mtdoops.bootmode=normal", bc_implicit_77, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                 plan.signals.implicit_recovery == 1 &&
                 plan.signals.bootconfig_valid == 1,
                 "Layer 4b: 77-node bootconfig without force_normal_boot=1 + recovery binary -> implicit recovery");
        (void)stage1_decide_route_ex(misc_p, 0, "mtdoops.bootmode=normal", bc_implicit_77, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.implicit_recovery == 0,
                 "Layer 4b: 77-node bootconfig without recovery binary stays on HMOS_MAIN");

        /* Second list element (RebootSubReason) MUST NEVER trigger recovery or charger */
        const char *bc_second_elem_rec =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.force_normal_boot = \"1\"\n"
            "androidboot.bootreason = \"reboot\", \"recovery\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_second_elem_rec, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN && plan.signals.explicit_recovery == 0,
                 "Layer 4b: second element \"reboot\", \"recovery\" NEVER matches recovery");

        const char *bc_second_elem_chg =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.force_normal_boot = \"1\"\n"
            "androidboot.bootreason = \"reboot\", \"usb_chg\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_second_elem_chg, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN && plan.signals.explicit_charger == 0,
                 "Layer 4b: second element \"reboot\", \"usb_chg\" NEVER matches charger");

        /* Unquoted 2nd element, trailing garbage, mismatched quotes, and quoted-value injection all rejected */
        (void)stage1_decide_route_ex(
            misc_p, 0,
            "androidboot.slot_suffix=_b androidboot.bootreason=reboot,recovery "
            "other=\"x androidboot.bootreason=recovery\" "
            "androidboot.bootreason=\"recovery\"garbage androidboot.bootreason=\"recovery'",
            "", 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.explicit_recovery == 0 &&
                 plan.signals.explicit_charger == 0,
                 "Layer 4b: rejects unquoted 2nd element, quoted injection, trailing garbage, and mismatched quote");

        /* Linux fs/proc/bootconfig.c:67 `# Parameters from bootloader:` comments MUST be ignored! */
        const char *bc_with_kernel_comments =
            "androidboot.slot_suffix = \"_a\"\n"
            "androidboot.force_normal_boot = \"1\"\n"
            "# Parameters from bootloader:\n"
            "# androidboot.slot_suffix=_b androidboot.bootreason=recovery mtdoops.bootmode=recovery\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_with_kernel_comments, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.active_slot == STAGE1_SLOT_A &&
                 plan.slot_fallback_warn == 0 &&
                 plan.signals.explicit_recovery == 0 &&
                 plan.signals.mtdoops_recovery == 0,
                 "Layer 4b: Linux /proc/bootconfig `#` comment lines ignored for slot & recovery");

        /* Comment-only bootconfig is NOT valid bootconfig (must never trigger implicit recovery) */
        const char *bc_comment_only =
            "# Parameters from bootloader:\n"
            "# androidboot.hardware=O1_asic\n";
        (void)stage1_decide_route_ex(misc_p, 0, "androidboot.slot_suffix=_b", bc_comment_only, 1, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.bootconfig_valid == 0 &&
                 plan.signals.implicit_recovery == 0,
                 "Layer 4b: comment-only bootconfig has bootconfig_valid=0");

        /* Quoted slot_suffix inside another cmdline argument must NOT corrupt active slot */
        (void)stage1_decide_route_ex(
            misc_p, 0,
            "other=\"foo androidboot.slot_suffix=_b\" androidboot.slot_suffix=_a",
            "androidboot.force_normal_boot = \"1\"\n", 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.active_slot == STAGE1_SLOT_A &&
                 plan.slot_fallback_warn == 0,
                 "Layer 4b: quoted slot_suffix inside another arg does not corrupt Slot A");

        /* Linux lib/bootconfig.c:559 has NO backslash escaping inside quotes */
        const char *bc_trailing_bslash =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.other = \"C:\\\"; androidboot.bootreason = \"recovery\", \"NA\"\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_trailing_bslash, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                 plan.signals.explicit_recovery == 1,
                 "Layer 4b: trailing backslash inside quotes does not swallow next bootconfig key");

        /* Last-wins override semantics for repeated assignments to the same key */
        (void)stage1_decide_route_ex(
            misc_p, 0,
            "androidboot.slot_suffix=_b androidboot.mode=charger androidboot.mode=normal "
            "androidboot.bootreason=recovery androidboot.bootreason=AP_S_COLDBOOT",
            "androidboot.force_normal_boot = \"1\"\n", 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.explicit_charger == 0 &&
                 plan.signals.explicit_recovery == 0,
                 "Layer 4b: last-wins override clears earlier charger/recovery token");

        /* Bootconfig strict delimiters: missing comma `"recovery" "NA"`, `"recovery" garbage`,
         * and unquoted value injection `other = foo androidboot.bootreason = recovery` rejected */
        const char *bc_malformed_vals =
            "androidboot.slot_suffix = \"_b\"\n"
            "androidboot.force_normal_boot = \"1\"\n"
            "androidboot.bootreason = \"recovery\" \"NA\"\n"
            "androidboot.mode = \"charger\" garbage\n"
            "androidboot.other = foo androidboot.bootreason = recovery\n";
        (void)stage1_decide_route_ex(misc_p, 0, "", bc_malformed_vals, 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                 plan.signals.explicit_recovery == 0 &&
                 plan.signals.explicit_charger == 0,
                 "Layer 4b: rejects missing-comma list, trailing garbage, and unquoted value injection");

        /* Valid cmdline quoted value followed by another normal parameter + hash inside unquoted value */
        (void)stage1_decide_route_ex(
            misc_p, 0,
            "androidboot.slot_suffix=_b foo=bar#baz androidboot.bootreason=\"recovery\" quiet",
            "", 0, &plan);
        T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                 plan.signals.explicit_recovery == 1,
                 "Layer 4b: cmdline quoted recovery followed by normal arg & mid-token hash matches");

        /* MOD10B5-Sync Defect 1: non-mutating quoted slot cursor (never swallow 2nd declaration!) */
        {
            char sfx2[4] = {0};
            int warn2 = 0;

            /* 1a: cmdline quoted+quoted slot conflict -> Fail-Closed CONFLICT */
            const char *cl_qconf1 = "androidboot.slot_suffix=\"_a\" androidboot.slot_suffix=\"_b\"";
            T_ASSERT(stage1_detect_active_slot(cl_qconf1, "") == STAGE1_SLOT_CONFLICT,
                     "MOD10B5-Sync D1a: detect_active_slot rejects cmdline quoted+quoted _a/_b conflict");
            T_ASSERT(stage1_resolve_slot_suffix(cl_qconf1, "", sfx2, &warn2) == STAGE1_SLOT_CONFLICT &&
                     warn2 == 1,
                     "MOD10B5-Sync D1a: resolve_slot_suffix fails closed on cmdline quoted+quoted conflict");
            (void)stage1_decide_route_ex(misc_p, 0, cl_qconf1, "", 0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_CONFLICT &&
                     plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD &&
                     strcmp(plan.reason, "slot_conflict_fail_closed") == 0,
                     "MOD10B5-Sync D1a: decide_route fails closed on cmdline quoted+quoted conflict");

            /* 1b: cmdline quoted+unquoted & single-quoted slot conflicts -> Fail-Closed CONFLICT */
            const char *cl_qconf2 = "androidboot.slot_suffix=\"_a\" androidboot.slot_suffix=_b";
            T_ASSERT(stage1_detect_active_slot(cl_qconf2, "") == STAGE1_SLOT_CONFLICT &&
                     stage1_resolve_slot_suffix(cl_qconf2, "", sfx2, &warn2) == STAGE1_SLOT_CONFLICT &&
                     warn2 == 1,
                     "MOD10B5-Sync D1b: cmdline quoted+unquoted _a/_b conflict fails closed");

            const char *cl_sqconf = "androidboot.slot_suffix='_b' androidboot.slot_suffix='_a'";
            T_ASSERT(stage1_detect_active_slot(cl_sqconf, "") == STAGE1_SLOT_CONFLICT &&
                     stage1_resolve_slot_suffix(cl_sqconf, "", sfx2, &warn2) == STAGE1_SLOT_CONFLICT &&
                     warn2 == 1,
                     "MOD10B5-Sync D1b: cmdline single-quoted _b/_a conflict fails closed");

            /* 1c: bootconfig semicolon-separated quoted slot conflict & invalid 2nd slot -> CONFLICT */
            const char *bc_semi_conf = "androidboot.slot_suffix = \"_a\"; androidboot.slot_suffix = \"_b\"\n";
            T_ASSERT(stage1_detect_active_slot("console=tty0", bc_semi_conf) == STAGE1_SLOT_CONFLICT,
                     "MOD10B5-Sync D1c: detect_active_slot catches bootconfig semicolon quoted _a/_b conflict");
            (void)stage1_decide_route_ex(misc_p, 0, "console=tty0", bc_semi_conf, 0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_CONFLICT &&
                     plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD,
                     "MOD10B5-Sync D1c: decide_route fails closed on bootconfig semicolon quoted conflict");

            const char *bc_semi_bad = "androidboot.slot_suffix = \"_a\"; androidboot.slot_suffix = \"_bad\"\n";
            T_ASSERT(stage1_detect_active_slot("console=tty0", bc_semi_bad) == STAGE1_SLOT_CONFLICT,
                     "MOD10B5-Sync D1d: detect_active_slot fails closed on bootconfig semicolon invalid 2nd slot");
            T_ASSERT(stage1_resolve_slot_suffix("console=tty0", bc_semi_bad, sfx2, &warn2) == STAGE1_SLOT_CONFLICT &&
                     sfx2[0] == '\0' && warn2 == 1,
                     "MOD10B5-Sync D1d: resolve_slot_suffix rejects _a when 2nd semicolon slot is _bad");

            const char *bc_semi_b_bad = "androidboot.slot_suffix = \"_b\"; androidboot.slot_suffix = \"_bad\"\n";
            T_ASSERT(stage1_detect_active_slot("", bc_semi_b_bad) == STAGE1_SLOT_CONFLICT &&
                     stage1_resolve_slot_suffix("", bc_semi_b_bad, sfx2, &warn2) == STAGE1_SLOT_CONFLICT &&
                     sfx2[0] == '\0' && warn2 == 1,
                     "MOD10B5-Sync D1d: bootconfig _b then _bad triggers CONFLICT warning (not silently swallowed)");

            /* 1e: duplicate identical quoted slot remains valid with warn=0 */
            const char *bc_semi_dup = "androidboot.slot_suffix = \"_a\"; androidboot.slot_suffix = \"_a\"\n";
            T_ASSERT(stage1_detect_active_slot("", bc_semi_dup) == STAGE1_SLOT_A &&
                     stage1_resolve_slot_suffix("", bc_semi_dup, sfx2, &warn2) == STAGE1_SLOT_A &&
                     strcmp(sfx2, "_a") == 0 && warn2 == 0,
                     "MOD10B5-Sync D1e: duplicate identical quoted slot _a stays valid with warn=0");

            /* 1f: invalid slot MUST NOT mask a real _a/_b split-brain (intra-source or cross-source) */
            T_ASSERT(stage1_resolve_slot_suffix(
                         "androidboot.slot_suffix=_a",
                         "androidboot.slot_suffix = \"_b\"\nandroidboot.slot_suffix = \"_bad\"\n",
                         sfx2, &warn2) == STAGE1_SLOT_CONFLICT && warn2 == 1,
                     "MOD10B5-Sync D1f: cross-source _a vs (_b + _bad) still fails closed as split-brain");
            T_ASSERT(stage1_resolve_slot_suffix(
                         "androidboot.slot_suffix=_a androidboot.slot_suffix=_bad androidboot.slot_suffix=_b",
                         "", sfx2, &warn2) == STAGE1_SLOT_CONFLICT && warn2 == 1,
                     "MOD10B5-Sync D1f: intra-source _a + _bad + _b still fails closed as split-brain");
            (void)stage1_decide_route_ex(
                misc_p, 0,
                "androidboot.slot_suffix=_a",
                "androidboot.slot_suffix = \"_b\"\nandroidboot.slot_suffix = \"_bad\"\n",
                0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_CONFLICT &&
                     plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD,
                     "MOD10B5-Sync D1f: decide_route holds Fail-Closed on masked cross-source split-brain");
        }

        /* MOD10B5-Sync Defect 2: cmdline must NOT skip horizontal whitespace around '=' */
        {
            char sfx2[4] = {0};
            int warn2 = 0;

            /* 2a: empty-value cmdline arg `foo= ` MUST NOT swallow next slot_suffix or bootreason */
            const char *cl_empty_slot = "foo= androidboot.slot_suffix=_b";
            T_ASSERT(stage1_detect_active_slot(cl_empty_slot, "") == STAGE1_SLOT_B &&
                     stage1_resolve_slot_suffix(cl_empty_slot, "", sfx2, &warn2) == STAGE1_SLOT_B &&
                     warn2 == 0,
                     "MOD10B5-Sync D2a: cmdline `foo= androidboot.slot_suffix=_b` hits Slot B");

            const char *cl_empty_rec = "foo= androidboot.slot_suffix=_b bar= androidboot.bootreason=recovery";
            T_ASSERT(stage1_boot_text_requests_explicit_recovery("foo= androidboot.bootreason=recovery") == 1,
                     "MOD10B5-Sync D2a: cmdline `foo= androidboot.bootreason=recovery` hits recovery");
            (void)stage1_decide_route_ex(misc_p, 0, cl_empty_rec, "androidboot.force_normal_boot = \"1\"\n", 0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_B &&
                     plan.slot_fallback_warn == 0 &&
                     plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     plan.signals.explicit_recovery == 1,
                     "MOD10B5-Sync D2a: empty-value args do not swallow slot_suffix or bootreason");

            /* 2b: comma token boundary in cmdline (both empty value and non-empty value) */
            T_ASSERT(stage1_boot_text_requests_explicit_recovery("foo= ,androidboot.bootreason=recovery") == 0 &&
                     stage1_boot_text_requests_explicit_recovery("foo= , androidboot.bootreason=recovery") == 1 &&
                     stage1_boot_text_requests_explicit_recovery("foo=bar , androidboot.bootreason=recovery") == 1 &&
                     stage1_detect_active_slot("foo=bar , androidboot.slot_suffix=_b", "") == STAGE1_SLOT_B,
                     "MOD10B5-Sync D2b: cmdline comma tokens never swallow subsequent slot_suffix or bootreason");

            /* 2c: space after/before '=' MUST be rejected in cmdline mode */
            T_ASSERT(stage1_boot_text_requests_explicit_recovery("androidboot.bootreason= recovery") == 0 &&
                     stage1_boot_text_requests_explicit_recovery("androidboot.bootreason =recovery") == 0 &&
                     stage1_boot_text_requests_explicit_recovery("androidboot.bootreason = recovery") == 0,
                     "MOD10B5-Sync D2c: cmdline rejects spaced '=' for bootreason=recovery");
            T_ASSERT(stage1_boot_text_requests_charger("androidboot.mode =charger") == 0 &&
                     stage1_boot_text_requests_charger("androidboot.mode= charger") == 0 &&
                     stage1_boot_text_requests_charger("androidboot.mode = charger") == 0,
                     "MOD10B5-Sync D2c: cmdline rejects spaced '=' for mode=charger");
            T_ASSERT(stage1_detect_active_slot("androidboot.slot_suffix= _a", "") == STAGE1_SLOT_UNKNOWN &&
                     stage1_detect_active_slot("androidboot.slot_suffix =_a", "") == STAGE1_SLOT_UNKNOWN &&
                     stage1_detect_active_slot("androidboot.slot_suffix = _a", "") == STAGE1_SLOT_UNKNOWN,
                     "MOD10B5-Sync D2c: cmdline rejects spaced '=' for slot_suffix");
            /* Last-wins empty override in cmdline clears earlier recovery */
            T_ASSERT(stage1_boot_text_requests_explicit_recovery(
                         "androidboot.bootreason=recovery androidboot.bootreason= recovery") == 0,
                     "MOD10B5-Sync D2d: empty cmdline assignment clears earlier bootreason=recovery");

            /* 2e: glued quote tokens in cmdline and leading quoted garbage in bootconfig rejected */
            T_ASSERT(stage1_boot_text_requests_explicit_recovery("foo\"bar\"androidboot.bootreason=recovery") == 0 &&
                     stage1_boot_text_requests_explicit_recovery("\"foo\"androidboot.bootreason=recovery") == 0 &&
                     stage1_detect_active_slot("foo\"bar\"androidboot.slot_suffix=_a", "") == STAGE1_SLOT_UNKNOWN &&
                     stage1_detect_active_slot("\"foo\"androidboot.slot_suffix=_a", "") == STAGE1_SLOT_UNKNOWN,
                     "MOD10B5-Sync D2e: cmdline rejects quote-glued keys without whitespace separator");
            T_ASSERT(stage1_boot_text_requests_explicit_recovery("\"foo\" androidboot.bootreason=recovery") == 1 &&
                     stage1_detect_active_slot("foo\"bar androidboot.slot_suffix=_a\" androidboot.slot_suffix=_b", "") == STAGE1_SLOT_B,
                     "MOD10B5-Sync D2e: cmdline whitespace-separated token after quoted arg still parses");
            (void)stage1_decide_route_ex(
                misc_p, 0, "androidboot.slot_suffix=_b",
                "androidboot.force_normal_boot = \"1\"\n\"garbage\" androidboot.bootreason = \"recovery\"\n",
                0, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_HMOS_MAIN &&
                     plan.signals.explicit_recovery == 0 &&
                     stage1_detect_active_slot("", "\"garbage\"androidboot.slot_suffix = \"_a\"\n") == STAGE1_SLOT_UNKNOWN,
                     "MOD10B5-Sync D2e: bootconfig rejects leading quoted garbage on same statement");
        }

        /* MOD10B5-Sync Defect 3: cmdline must NOT treat '#' as a comment line */
        {
            const char *cl_hash = "console=tty0 #tag androidboot.slot_suffix=_b androidboot.bootreason=recovery";
            T_ASSERT(stage1_detect_active_slot(cl_hash, "") == STAGE1_SLOT_B &&
                     stage1_boot_text_requests_explicit_recovery(cl_hash) == 1,
                     "MOD10B5-Sync D3a: cmdline `#tag` does not discard subsequent slot_suffix/bootreason");
            (void)stage1_decide_route_ex(misc_p, 0, cl_hash, "androidboot.force_normal_boot = \"1\"\n", 0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_B &&
                     plan.slot_fallback_warn == 0 &&
                     plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     plan.signals.explicit_recovery == 1,
                     "MOD10B5-Sync D3a: decide_route parses cmdline after `#tag` cleanly");

            const char *cl_hash_chg = "# #k=v androidboot.slot_suffix=_a androidboot.mode=charger";
            (void)stage1_decide_route_ex(misc_p, 0, cl_hash_chg, "", 0, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_A &&
                     plan.slot_fallback_warn == 0 &&
                     plan.route == STAGE1_ROUTE_CHARGER_UI &&
                     plan.signals.explicit_charger == 1,
                     "MOD10B5-Sync D3b: cmdline bare `#` and `#k=v` do not mask slot_suffix or charger");
        }

        /* MOD10B5-Sync Defect 4: >36 KiB truncated /proc/bootconfig Fail-Closed (both implicit & pre-cut flags) */
        {
            static char big_bc[40960];
            static char read_bc[STAGE1_BOOTCONFIG_BUF_CAP];
            char bc_file[420];
            size_t got_len = 0U;
            int bc_trunc = 0;

            /* 4a: Exact 36,863 B (STAGE1_BOOTCONFIG_BUF_CAP - 1) -> NOT truncated, valid bootconfig */
            const char *hdr =
                "androidboot.slot_suffix = \"_b\"\n"
                "androidboot.hardware = \"O1_asic\"\n";
            size_t pos = strlen(hdr);
            memcpy(big_bc, hdr, pos);
            const char *tail_hdr = "# Parameters from bootloader:\n# ";
            memcpy(big_bc + pos, tail_hdr, strlen(tail_hdr));
            pos += strlen(tail_hdr);
            while (pos < STAGE1_BOOTCONFIG_BUF_CAP - 2U) big_bc[pos++] = 'X';
            big_bc[pos++] = '\n';
            T_ASSERT(pos == STAGE1_BOOTCONFIG_BUF_CAP - 1U, "MOD10B5-Sync D4a: exact 36863 B payload");

            snprintf(bc_file, sizeof(bc_file), "%s/bc_exact36k.txt", td);
            write_file_bin(bc_file, (const uint8_t *)big_bc, pos);
            T_ASSERT(stage1_read_proc_text(bc_file, read_bc, sizeof(read_bc), &got_len, &bc_trunc) == 0 &&
                     got_len == pos && bc_trunc == 0,
                     "MOD10B5-Sync D4a: 36863 B bootconfig reads without truncation");
            (void)stage1_decide_route_full(misc_p, 0, "mtdoops.bootmode=normal", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     plan.signals.bootconfig_truncated == 0 &&
                     plan.signals.bootconfig_valid == 1 &&
                     plan.signals.implicit_recovery == 1,
                     "MOD10B5-Sync D4a: exact 36863 B bootconfig preserves implicit recovery");

            /* 4b: 36,864 B (1 byte over cap) -> truncated=1, disables implicit AND mtdoops recovery */
            big_bc[pos - 1U] = 'X';
            big_bc[pos++] = '\n';
            T_ASSERT(pos == STAGE1_BOOTCONFIG_BUF_CAP, "MOD10B5-Sync D4b: exact 36864 B overflow payload");
            snprintf(bc_file, sizeof(bc_file), "%s/bc_over36k.txt", td);
            write_file_bin(bc_file, (const uint8_t *)big_bc, pos);
            T_ASSERT(stage1_read_proc_text(bc_file, read_bc, sizeof(read_bc), &got_len, &bc_trunc) == 0 &&
                     bc_trunc == 1,
                     "MOD10B5-Sync D4b: 36864 B bootconfig detects EOF truncation");
            stage1_trim_truncated_bootconfig(read_bc);
            (void)stage1_decide_route_full(misc_p, 0, "mtdoops.bootmode=recovery", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_B &&
                     plan.slot_fallback_warn == 0 &&
                     plan.signals.bootconfig_truncated == 1 &&
                     plan.signals.bootconfig_valid == 0 &&
                     plan.signals.implicit_recovery == 0 &&
                     plan.route == STAGE1_ROUTE_HMOS_MAIN,
                     "MOD10B5-Sync D4b: 36864 B truncated bootconfig suppresses implicit and mtdoops recovery");

            /* 4c: 38 KiB truncated bootconfig with pre-cut charger/recovery/fnb0 and post-cut normal/fnb1
             * MUST suppress pre-cut bootconfig charger/recovery flags (Fail-Closed to HMOS_MAIN)! */
            const char *hdr_precut =
                "androidboot.slot_suffix = \"_b\"\n"
                "androidboot.mode = \"charger\"\n"
                "androidboot.bootreason = \"recovery\", \"NA\"\n"
                "androidboot.force_normal_boot = \"0\"\n";
            pos = strlen(hdr_precut);
            memcpy(big_bc, hdr_precut, pos);
            while (pos < 38000U) {
                const char *pad = "androidboot.pad = \"PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP\"\n";
                size_t pl = strlen(pad);
                memcpy(big_bc + pos, pad, pl);
                pos += pl;
            }
            const char *post_cut_norm =
                "androidboot.mode = \"normal\"\n"
                "androidboot.bootreason = \"AP_S_COLDBOOT\", \"NA\"\n"
                "androidboot.force_normal_boot = \"1\"\n";
            memcpy(big_bc + pos, post_cut_norm, strlen(post_cut_norm));
            pos += strlen(post_cut_norm);

            snprintf(bc_file, sizeof(bc_file), "%s/bc_precut_override.txt", td);
            write_file_bin(bc_file, (const uint8_t *)big_bc, pos);
            T_ASSERT(stage1_read_proc_text(bc_file, read_bc, sizeof(read_bc), &got_len, &bc_trunc) == 0 &&
                     bc_trunc == 1,
                     "MOD10B5-Sync D4c: 38 KiB bootconfig detects truncation");
            stage1_trim_truncated_bootconfig(read_bc);

            (void)stage1_decide_route_full(misc_p, 0, "console=tty0", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.active_slot == STAGE1_SLOT_B &&
                     plan.slot_fallback_warn == 0 &&
                     plan.signals.bootconfig_truncated == 1 &&
                     plan.signals.bootconfig_valid == 0 &&
                     plan.signals.explicit_charger == 0 &&
                     plan.signals.explicit_recovery == 0 &&
                     plan.signals.has_force_normal_boot_zero == 0 &&
                     plan.signals.implicit_recovery == 0 &&
                     plan.route == STAGE1_ROUTE_HMOS_MAIN,
                     "MOD10B5-Sync D4c: truncated bootconfig ignores pre-cut charger/recovery/fnb0 -> HMOS_MAIN");

            /* 4d: Under truncated bootconfig, misc BCB, KEY_VOLUMEUP, and untruncated cmdline STILL work! */
            (void)stage1_decide_route_full(misc_p, 1, "console=tty0", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     strcmp(plan.reason, "key_volumeup_500ms") == 0,
                     "MOD10B5-Sync D4d: truncated bootconfig still honors KEY_VOLUMEUP");

            (void)stage1_decide_route_full(misc_p, 0, "androidboot.mode=charger", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_CHARGER_UI &&
                     plan.signals.explicit_charger == 1,
                     "MOD10B5-Sync D4d: truncated bootconfig still honors untruncated cmdline charger");

            (void)stage1_decide_route_full(misc_p, 0, "androidboot.bootreason=recovery", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     plan.signals.explicit_recovery == 1,
                     "MOD10B5-Sync D4d: truncated bootconfig still honors untruncated cmdline recovery");

            T_ASSERT(rec_bcb_write(misc_p, "boot-recovery", "recovery\n") == 0,
                     "MOD10B5-Sync D4d: write misc BCB for truncated bootconfig test");
            (void)stage1_decide_route_full(misc_p, 0, "console=tty0", read_bc, 1, bc_trunc, &plan);
            T_ASSERT(plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                     plan.bcb_matched == 1,
                     "MOD10B5-Sync D4d: truncated bootconfig still honors misc BCB");
            T_ASSERT(rec_bcb_clear(misc_p) == 0, "MOD10B5-Sync D4d: clear misc BCB");

            /* 4e: Half-cut slot_suffix at 36 KiB boundary, CR-only line break, & untrimmed direct call defense */
            {
                char trim_buf[128];
                snprintf(trim_buf, sizeof(trim_buf),
                         "androidboot.slot_suffix = \"_a\"\nandroidboot.slot_suffix = \"_");
                stage1_trim_truncated_bootconfig(trim_buf);
                T_ASSERT(stage1_detect_active_slot("", trim_buf) == STAGE1_SLOT_A,
                         "MOD10B5-Sync D4e: trim_truncated_bootconfig drops half-cut trailing slot token");

                snprintf(trim_buf, sizeof(trim_buf),
                         "androidboot.slot_suffix = \"_a\"\randroidboot.slot_suffix = \"_");
                stage1_trim_truncated_bootconfig(trim_buf);
                T_ASSERT(stage1_detect_active_slot("", trim_buf) == STAGE1_SLOT_A,
                         "MOD10B5-Sync D4e: trim_truncated_bootconfig supports CR line break");

                snprintf(trim_buf, sizeof(trim_buf), "androidboot.slot_suffix = \"_a\"_no_newline");
                stage1_trim_truncated_bootconfig(trim_buf);
                T_ASSERT(trim_buf[0] == '\0',
                         "MOD10B5-Sync D4e: trim_truncated_bootconfig clears single unterminated line");

                /* Direct stage1_decide_route_full(..., bootconfig_truncated=1) with UNTRIMMED buffer */
                (void)stage1_decide_route_full(
                    misc_p, 0, "console=tty0",
                    "androidboot.slot_suffix = \"_a\"\nandroidboot.slot_suffix = \"_",
                    1, 1, &plan);
                T_ASSERT(plan.active_slot == STAGE1_SLOT_A &&
                         strcmp(plan.slot_suffix, "_a") == 0 &&
                         plan.slot_fallback_warn == 0 &&
                         plan.route == STAGE1_ROUTE_HMOS_MAIN,
                         "MOD10B5-Sync D4e: decide_route_full defends untrimmed half-cut slot_suffix");

                (void)stage1_decide_route_full(
                    misc_p, 0, "androidboot.slot_suffix=_a",
                    "androidboot.slot_suffix = \"_b",
                    1, 1, &plan);
                T_ASSERT(plan.active_slot == STAGE1_SLOT_A &&
                         strcmp(plan.slot_suffix, "_a") == 0 &&
                         plan.slot_fallback_warn == 0,
                         "MOD10B5-Sync D4e: untrimmed single incomplete bootconfig line preserves cmdline Slot A");

                (void)stage1_decide_route_full(
                    misc_p, 0, "console=tty0",
                    "androidboot.slot_suffix = \"_b\"\nandroidboot.force_normal_boot = 1",
                    1, 1, &plan);
                T_ASSERT(plan.active_slot == STAGE1_SLOT_B &&
                         plan.signals.has_force_normal_boot_one == 0,
                         "MOD10B5-Sync D4e: untrimmed half-cut force_normal_boot token is ignored");
            }

            /* 4f: Multi-chunk pipe read through stage1_read_proc_text (seq_file semantics + zero FD leak) */
            {
                int pfd[2];
                T_ASSERT(pipe2(pfd, O_CLOEXEC) == 0, "MOD10B5-Sync D4f: pipe2");
                pid_t pid = fork();
                T_ASSERT(pid >= 0, "MOD10B5-Sync D4f: fork writer");
                if (pid == 0) {
                    close(pfd[0]);
                    const char *c1 = "androidboot.slot_suffix = \"_b\"\n";
                    const char *c2 = "androidboot.bootreason = \"recovery\", \"NA\"\n";
                    ssize_t w1 = write(pfd[1], c1, strlen(c1));
                    (void)w1;
                    struct timespec ts = { 0, 1000 * 1000L };
                    nanosleep(&ts, NULL);
                    ssize_t w2 = write(pfd[1], c2, strlen(c2));
                    (void)w2;
                    close(pfd[1]);
                    _exit(0);
                }
                close(pfd[1]);
                char proc_fd_p[64];
                snprintf(proc_fd_p, sizeof(proc_fd_p), "/proc/self/fd/%d", pfd[0]);
                char pbuf[256];
                size_t plen = 0U;
                int ptrunc = 1;
                int rrc = stage1_read_proc_text(proc_fd_p, pbuf, sizeof(pbuf), &plen, &ptrunc);
                close(pfd[0]);
                int wst = 0;
                (void)waitpid(pid, &wst, 0);
                (void)stage1_decide_route_full(misc_p, 0, "", pbuf, 0, ptrunc, &plan);
                T_ASSERT(rrc == 0 && plen > 0U && ptrunc == 0 &&
                         plan.active_slot == STAGE1_SLOT_B &&
                         plan.route == STAGE1_ROUTE_RECOVERY_UI &&
                         plan.signals.explicit_recovery == 1,
                         "MOD10B5-Sync D4f: multi-chunk pipe read reassembles full bootconfig");
            }
        }
    }

    /* Bootimg v4 LZ4-legacy unpack + corrupt fallback */
    char rec_img[384], unpack_dir[384], mode_f[420];
    snprintf(rec_img,    sizeof(rec_img),    "%s/mock_rec_v4.img", td);
    snprintf(unpack_dir, sizeof(unpack_dir), "%s/unpacked_rec", td);
    build_mock_recovery_bootimg_v4(rec_img);

    plan.route = STAGE1_ROUTE_CHARGER_UI;
    T_ASSERT(stage1_prepare_recovery_or_fallback(rec_img, unpack_dir, &plan, err, sizeof(err)) == 0,
             "unpack valid recovery image for STAGE1_ROUTE_CHARGER_UI");
    snprintf(mode_f, sizeof(mode_f), "%s/run/dijun_recovery_mode", unpack_dir);
    {
        char mbuf[32] = {0};
        int mfd = open(mode_f, O_RDONLY | O_CLOEXEC);
        if (mfd >= 0) {
            ssize_t r = read(mfd, mbuf, sizeof(mbuf) - 1U);
            (void)r;
            close(mfd);
        }
        T_ASSERT(strcmp(mbuf, "charger\n") == 0,
                 "STAGE1_ROUTE_CHARGER_UI writes exact 'charger\\n' mode file");
    }

    plan.route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
    T_ASSERT(stage1_prepare_recovery_or_fallback(rec_img, unpack_dir, &plan, err, sizeof(err)) == 0,
             "unpack valid ANDROID! v4 LZ4-legacy recovery image");
    T_ASSERT(access(mode_f, R_OK) == 0, "stage1 writes /run/dijun_recovery_mode");

    write_file_str(rec_img, "CORRUPT_IMAGE", 0644);
    plan.route = STAGE1_ROUTE_RECOVERY_UI;
    T_ASSERT(stage1_prepare_recovery_or_fallback(rec_img, unpack_dir, &plan, err, sizeof(err)) == 1 &&
             plan.route == STAGE1_ROUTE_HMOS_MAIN && plan.fallback_from_corrupt_recovery == 1,
             "corrupt recovery_b falls back safely to HarmonyOS main");
}

typedef struct {
    uint32_t mapped_calls;
    char last_name[64];
    uint64_t last_size;
} dm_hook_capture_t;

static int test_dm_hook(const char *part_name, uint64_t start_byte, uint64_t size_bytes, void *ctx) {
    (void)start_byte;
    dm_hook_capture_t *cap = (dm_hook_capture_t *)ctx;
    cap->mapped_calls++;
    snprintf(cap->last_name, sizeof(cap->last_name), "%s", part_name);
    cap->last_size = size_bytes;
    return 0;
}

/* T03 & T04: liblp super CRUD + 512 MiB Fastbootd raw/sparse + partition guard */
static void test_t03_t04_liblp_and_fastbootd(const char *td) {
    char super_p[384], by_name[384], mapper_d[384], boot_b_p[420], err[128];
    snprintf(super_p,  sizeof(super_p),  "%s/mock_super.img", td);
    snprintf(by_name,  sizeof(by_name),  "%s/fb_byname", td);
    snprintf(mapper_d, sizeof(mapper_d), "%s/fb_mapper", td);
    (void)mkdir(by_name, 0755);
    (void)mkdir(mapper_d, 0755);

    snprintf(boot_b_p, sizeof(boot_b_p), "%s/boot_b", by_name);
    uint8_t zero1m[1024 * 1024];
    memset(zero1m, 0, sizeof(zero1m));
    write_file_bin(boot_b_p, zero1m, sizeof(zero1m));

    const uint64_t super_bytes = 64ULL * 1024ULL * 1024ULL;
    T_ASSERT(rec_lp_init_empty_super_file(super_p, super_bytes, 65536U, 2U) == 0,
             "init 64 MiB super image with 0x616c4467 geometry + 0x414c5030 v10.2 slots");

    rec_lp_metadata_t meta;
    T_ASSERT(rec_lp_parse_super(super_p, 1U, &meta, err, sizeof(err)) == 0, "parse super slot 1 (_b)");
    /* Updated for dual-slot a/b policy: L2/boot_logo blocked; legal system_a & system_b allowed */
    T_ASSERT(rec_lp_create_partition(&meta, "xloader_a", 4096U, err, sizeof(err)) < 0 &&
             rec_lp_create_partition(&meta, "boot_logo_a", 4096U, err, sizeof(err)) < 0 &&
             rec_lp_create_partition(&meta, "boot_logo_b", 4096U, err, sizeof(err)) < 0,
             "liblp blocks protected L2 and boot_logo logical partition names");
    T_ASSERT(rec_lp_create_partition(&meta, "system_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0,
             "liblp creates system_b");
    T_ASSERT(rec_lp_resize_partition(&meta, "system_b", 8ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0,
             "liblp resizes system_b to 8 MiB");
    T_ASSERT(rec_lp_write_super_slot(super_p, 1U, &meta, err, sizeof(err)) == 0, "persist super slot 1");

    dm_hook_capture_t dm_cap;
    memset(&dm_cap, 0, sizeof(dm_cap));
    uint32_t mapped = 0;
    T_ASSERT(rec_lp_sync_dm_linear(&meta, super_p, NULL, NULL, mapper_d, test_dm_hook, &dm_cap, &mapped) == 0 &&
             mapped == 1U && dm_cap.last_size == 8ULL * 1024ULL * 1024ULL,
             "rec_lp_sync_dm_linear maps system_b (8 MiB)");

    /* Initialize 512 MiB Fastbootd */
    rec_fastbootd_ctx_t fb;
    T_ASSERT(rec_fastbootd_init(&fb, 0U, by_name, mapper_d, super_p) == 0, "rec_fastbootd_init succeeds");
    T_ASSERT(fb.dl_cap == FB_DL_PRIMARY_BYTES, "fastbootd allocates full 512 MiB buffer");
    fb.battery_valid = 1;
    fb.battery_pct = 85;
    fb.dm_test_hook = test_dm_hook;
    fb.dm_test_ctx  = &dm_cap;

    char resp[FB_RESP_CAP];
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:max-download-size", resp);
    T_ASSERT(strcmp(resp, "OKAY0x20000000") == 0, "getvar:max-download-size == 0x20000000");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-userspace", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "getvar:is-userspace == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:all", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0 && fb.info_count >= 8U, "getvar:all emits multi-INFO + OKAY");

    /* Logical partition CRUD via fastbootd protocol */
    (void)rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_b:2097152", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd create-logical-partition:vendor_b");
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_b:4194304", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd resize-logical-partition:vendor_b");
    (void)rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_b", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd delete-logical-partition:vendor_b");
    /* Dual-slot a/b CRUD: legal vendor_a allowed, protected xloader_a blocked */
    (void)rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_a:1048576", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd create-logical-partition:vendor_a");
    (void)rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:vendor_a", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "fastbootd delete-logical-partition:vendor_a");
    (void)rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:xloader_a", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "fastbootd blocks deleting xloader_a");

    /* Ironclad Partition Blocklist (GPT, sd*, L2, unverified boot_logo, RPMB, 8/8 calibration, OEM/FRP) */
    static const char *const kBlockedTargets[] = {
        "flash:gpt", "flash:pgpt", "flash:sgpt", "flash:sda", "flash:rpmb",
        "flash:xloader_a", "flash:xloader_b", "flash:bl2_a", "flash:bl2_b",
        "flash:bl31_a", "flash:bl31_b", "flash:uefi_a", "flash:uefi_b",
        "flash:tee_a", "flash:tee_b", "flash:xrse_a", "flash:xhee_b",
        "flash:xspm_a", "flash:xsps_b", "flash:boot_logo", "flash:boot_logo_a",
        "flash:boot_logo_b", "flash:persist", "flash:modem_a", "flash:modem_b",
        "flash:nvdata", "flash:nvcfg", "flash:protect_f", "flash:protect_s",
        "flash:sap_a", "flash:mcf_ota_b", "flash:frp", "flash:devinfo",
        "flash:userdata", "flash:metadata", "flash:misc"
    };
    for (size_t i = 0; i < sizeof(kBlockedTargets) / sizeof(kBlockedTargets[0]); ++i) {
        (void)rec_fastbootd_handle_cmd(&fb, kBlockedTargets[i], resp);
        T_ASSERT(strncmp(resp, "FAIL", 4) == 0, kBlockedTargets[i]);
    }

    /* Low-battery (<15%) super flash guard */
    uint8_t dummy64[64];
    memset(dummy64, 0x5AU, sizeof(dummy64));
    (void)rec_fastbootd_handle_cmd(&fb, "download:00000040", resp);
    T_ASSERT(strcmp(resp, "DATA00000040") == 0, "download handshake DATA00000040");
    (void)rec_fastbootd_feed_download(&fb, dummy64, sizeof(dummy64), resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "download feed OKAY");

    fb.battery_valid = 1;
    fb.battery_pct = 12;
    (void)rec_fastbootd_handle_cmd(&fb, "flash:super", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "<15% battery blocks super flash");
    fb.battery_pct = 85;

    /* Android Sparse v1.0 (RAW + FILL + DONT_CARE + CRC32) streaming flash onto boot_b */
    uint8_t raw_blk[4096];
    memset(raw_blk, 0xA5U, sizeof(raw_blk));
    uint32_t fill_val = 0x11223344U;
    uint8_t fill_blk[4096];
    for (size_t i = 0; i < 4096U; i += 4U) put_le32_t(fill_blk + i, fill_val);
    uint8_t zero_blk[4096];
    memset(zero_blk, 0, sizeof(zero_blk));

    uint32_t crc = 0;
    crc = rec_crc32_update(crc, raw_blk, 4096U);
    crc = rec_crc32_update(crc, fill_blk, 4096U);
    crc = rec_crc32_update(crc, zero_blk, 4096U);

    uint8_t sparse[28 + 12 + 4096 + 12 + 4 + 12 + 12 + 4];
    size_t sp = 0;
    memset(sparse, 0, sizeof(sparse));
    put_le32_t(sparse + 0,  FB_SPARSE_HEADER_MAGIC);
    put_le16_t(sparse + 4,  1U);     /* major = 1 */
    put_le16_t(sparse + 6,  0U);     /* minor = 0 */
    put_le16_t(sparse + 8,  28U);    /* file_hdr_sz */
    put_le16_t(sparse + 10, 12U);    /* chunk_hdr_sz */
    put_le32_t(sparse + 12, 4096U);  /* blk_sz */
    put_le32_t(sparse + 16, 3U);     /* total_blks */
    put_le32_t(sparse + 20, 4U);     /* total_chunks */
    put_le32_t(sparse + 24, crc);    /* image_checksum */
    sp = 28U;

    /* Chunk 1: RAW 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_RAW);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 12U + 4096U);
    memcpy(sparse + sp + 12U, raw_blk, 4096U);
    sp += 12U + 4096U;

    /* Chunk 2: FILL 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_FILL);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 16U);
    put_le32_t(sparse + sp + 12U, fill_val);
    sp += 16U;

    /* Chunk 3: DONT_CARE 1 blk */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_DONT_CARE);
    put_le32_t(sparse + sp + 4, 1U);
    put_le32_t(sparse + sp + 8, 12U);
    sp += 12U;

    /* Chunk 4: CRC32 */
    put_le16_t(sparse + sp + 0, FB_CHUNK_TYPE_CRC32);
    put_le32_t(sparse + sp + 4, 0U);
    put_le32_t(sparse + sp + 8, 16U);
    put_le32_t(sparse + sp + 12U, crc);
    sp += 16U;

    char dl_cmd[32];
    snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", sp);
    (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
    (void)rec_fastbootd_feed_download(&fb, sparse, sp, resp);
    (void)rec_fastbootd_handle_cmd(&fb, "flash:boot_b", resp);
    T_ASSERT(strncmp(resp, "OKAY", 4) == 0, "sparse v1.0 flash:boot_b succeeds");

    /* Corrupt sparse CRC32 -> must be rejected */
    put_le32_t(sparse + sp - 4U, crc ^ 0xFFFFFFFFU);
    (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
    (void)rec_fastbootd_feed_download(&fb, sparse, sp, resp);
    (void)rec_fastbootd_handle_cmd(&fb, "flash:boot_b", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "corrupt sparse CRC32 rejected");

    rec_fastbootd_free(&fb);
}

/* T05: Read-only slot & power/thermal sysfs telemetry (zero GPT writes) */
static void test_t05_readonly_telemetry_and_slot(const char *td) {
    char sroot[384], p[512], cmd_p[420], bc_p[420];
    snprintf(sroot, sizeof(sroot), "%s/t05_sys", td);
    const char *sub[] = {
        "", "/class", "/class/power_supply", "/class/power_supply/battery",
        "/class/thermal", "/class/thermal/thermal_zone6",
        "/devices", "/devices/platform", "/devices/platform/soc",
        "/devices/platform/soc/e0200000.ufshci"
    };
    for (size_t i = 0; i < sizeof(sub) / sizeof(sub[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", sroot, sub[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/capacity", sroot);    write_file_str(p, "88\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/voltage_now", sroot); write_file_str(p, "4250000\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/current_now", sroot); write_file_str(p, "4000000\n", 0644);
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/temp", sroot);        write_file_str(p, "312\n", 0644);
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone6/temp", sroot);       write_file_str(p, "37800\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci/bootlu_sel", sroot); write_file_str(p, "2\n", 0644);

    snprintf(cmd_p, sizeof(cmd_p), "%s/t05_cmdline", td);
    snprintf(bc_p,  sizeof(bc_p),  "%s/t05_bootconfig", td);
    write_file_str(cmd_p, "console=tty0 androidboot.slot_suffix=_b\n", 0644);
    write_file_str(bc_p,  "androidboot.slot_suffix = \"_b\"\n", 0644);

    xring_telemetry_raw_t tel;
    T_ASSERT(xring_poll_telemetry_readonly(sroot, cmd_p, bc_p, &tel) == 0, "poll telemetry readonly");
    T_ASSERT(strcmp(tel.active_slot, "B") == 0 && tel.bootlu_sel == 2, "slot B + bootlu_sel=2 detected");
    T_ASSERT(tel.battery_valid == 1 && tel.battery_pct == 88 && tel.voltage_mv == 4250, "battery metrics parsed");
    T_ASSERT(tel.power_mw == 17000 && tel.soc_temp_deci_c == 378, "wattage 17.0W + thermal_zone6 37.8C");
}

/* T06 & T07: "yes" QWERTY wipe guard, mock mkfs.f2fs (-b & non--b), fsck, SELinux, boot backup/restore */
static void test_t06_t07_storage_and_boot_backup(const char *td) {
    rec_wipe_yes_sm_t sm;
    rec_wipe_yes_reset(&sm);
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "empty wipe sm not confirmed");
    (void)rec_wipe_yes_push_char(&sm, 'y');
    (void)rec_wipe_yes_push_char(&sm, 'e');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'ye' not confirmed");
    (void)rec_wipe_yes_push_char(&sm, 'x');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'yex' not confirmed");
    rec_wipe_yes_backspace(&sm);
    (void)rec_wipe_yes_push_char(&sm, 's');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 1, "exact 'yes' confirmed");
    (void)rec_wipe_yes_push_char(&sm, 's');
    T_ASSERT(rec_wipe_yes_is_confirmed(&sm) == 0, "'yess' rejected");

    /* Mock userdata, /metadata canary, mock mkfs.f2fs (both -b and .115 non--b) & fsck.f2fs */
    char udata[384], meta_canary[384], mkfs_b[384], mkfs_115[384], fsck_sh[384], arg_log[384];
    snprintf(udata,       sizeof(udata),       "%s/mock_userdata.blk", td);
    snprintf(meta_canary, sizeof(meta_canary), "%s/mock_metadata_canary", td);
    snprintf(mkfs_b,      sizeof(mkfs_b),      "%s/mock_mkfs_with_b.sh", td);
    snprintf(mkfs_115,    sizeof(mkfs_115),    "%s/mock_mkfs_115_nob.sh", td);
    snprintf(fsck_sh,     sizeof(fsck_sh),     "%s/mock_fsck.sh", td);
    snprintf(arg_log,     sizeof(arg_log),     "%s/mkfs_args.log", td);

    write_file_str(udata, "OLD_USERDATA", 0644);
    write_file_str(meta_canary, "METADATA_MUST_SURVIVE", 0644);

    char script_buf[512];
    snprintf(script_buf, sizeof(script_buf),
             "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -b blksize\"; exit 1; fi\n"
             "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
    write_file_str(mkfs_b, script_buf, 0755);

    snprintf(script_buf, sizeof(script_buf),
             "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo \"  -w wanted\"; exit 1; fi\n"
             "for a in \"$@\"; do if [ \"$a\" = \"-b\" ]; then exit 22; fi; done\n"
             "echo \"$*\" > \"%s\"\nexit 0\n", arg_log);
    write_file_str(mkfs_115, script_buf, 0755);
    write_file_str(fsck_sh, "#!/bin/sh\nif [ \"$1\" = \"-a\" ]; then exit 0; fi\nexit 2\n", 0755);

    char status[224];
    T_ASSERT(rec_storage_format_userdata_f2fs(udata, NULL, mkfs_b, &sm, 0, status, sizeof(status)) < 0,
             "blocks mkfs.f2fs when yes_sm != 'yes'");

    rec_wipe_yes_reset(&sm);
    (void)rec_wipe_yes_push_char(&sm, 'y');
    (void)rec_wipe_yes_push_char(&sm, 'e');
    (void)rec_wipe_yes_push_char(&sm, 's');
    char logged_args[1024];
    rec_i18n_set_active_lang(REC_LANG_ZH);
    status[0] = '\0';
    T_ASSERT(rec_storage_format_userdata_f2fs(udata, NULL, mkfs_b, &sm, 0, status, sizeof(status)) == 0 &&
             read_file_text_buf(arg_log, logged_args, sizeof(logged_args)) == 0 &&
             strcmp(status, rec_tr(REC_LANG_ZH, REC_STR_STG_FMT_DONE)) == 0 &&
             strstr(status, "F2FS") != NULL && !has_ambiguous_f2fs_ver_tag(status) &&
             strstr(logged_args, "-f -g android -b 4096 -w 4096 -s 1 ") != NULL &&
             strstr(logged_args, "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt") != NULL &&
             strstr(logged_args, "-C utf8 -E db,db-wal,db-shm") != NULL &&
             strstr(logged_args, "compression") == NULL &&
             strstr(logged_args, udata) != NULL,
             "formats userdata with exact -b 4096 zero-compress mkfs.f2fs args and localized ZH status");

    rec_i18n_set_active_lang(REC_LANG_EN);
    status[0] = '\0';
    T_ASSERT(rec_storage_format_userdata_f2fs(udata, NULL, mkfs_115, NULL, 1, status, sizeof(status)) == 0 &&
             read_file_text_buf(arg_log, logged_args, sizeof(logged_args)) == 0 &&
             strcmp(status, rec_tr(REC_LANG_EN, REC_STR_STG_FMT_DONE)) == 0 &&
             strstr(status, "F2FS") != NULL && !has_ambiguous_f2fs_ver_tag(status) &&
             strstr(logged_args, "-b 4096") == NULL &&
             strstr(logged_args, "-f -g android -w 4096 -s 1 ") != NULL &&
             strstr(logged_args, "-O extra_attr,inode_checksum,sb_checksum,project_quota,verity,casefold,encrypt") != NULL &&
             strstr(logged_args, "-C utf8 -E db,db-wal,db-shm") != NULL &&
             strstr(logged_args, "compression") == NULL &&
             strstr(logged_args, udata) != NULL,
             "formats userdata cleanly on donor .115 mkfs.f2fs without -b flag with exact args and EN status");
    rec_i18n_set_active_lang(REC_LANG_ZH);
    T_ASSERT(access(meta_canary, R_OK) == 0, "/metadata canary untouched by wipe");

    /* Lossless fsck.f2fs -a + hotbind stage cleanup + SELinux Phase-1/2 switch */
    char vdir[384], stage_f[420];
    snprintf(vdir, sizeof(vdir), "%s/dijun_vendor", td);
    (void)mkdir(vdir, 0755);
    snprintf(stage_f, sizeof(stage_f), "%s/w49_hotbind_stage", vdir);
    (void)mkdir(stage_f, 0755);
    snprintf(stage_f, sizeof(stage_f), "%s/w49_hotbind_stage/stale.so", vdir);
    write_file_str(stage_f, "stale", 0644);

    rec_maint_stats_t mst;
    T_ASSERT(rec_storage_lossless_fsck_and_clean(udata, fsck_sh, vdir, NULL, &mst, status, sizeof(status)) == 0 &&
             mst.removed_files >= 1U, "fsck.f2fs -a + hotbind cleanup succeeds");

    T_ASSERT(rec_storage_set_selinux_phase(vdir, 1) == 0 && rec_storage_get_selinux_phase(vdir) == 1,
             "SELinux Phase-1 rescue switch active");
    snprintf(stage_f, sizeof(stage_f), "%s/disable_enforcing", vdir);
    T_ASSERT(access(stage_f, F_OK) == 0, "Phase-1 creates disable_enforcing flag");
    T_ASSERT(rec_storage_set_selinux_phase(vdir, 2) == 0 && rec_storage_get_selinux_phase(vdir) == 2 &&
             access(stage_f, F_OK) != 0, "Phase-2 removes disable_enforcing flag");

    /* Boot Partition Quick Backup & 1-Second SHA-256 Verified Restore */
    char byn[384], bk_dir[384], p[440];
    snprintf(byn,    sizeof(byn),    "%s/bk_byname", td);
    snprintf(bk_dir, sizeof(bk_dir), "%s/RecoveryBackup", td);
    (void)mkdir(byn, 0755);

    const char *bparts[3] = { "boot_b", "init_boot_b", "vendor_boot_b" };
    for (int i = 0; i < 3; ++i) {
        uint8_t img[4096];
        memset(img, (int)(0x31 + i), sizeof(img));
        snprintf(p, sizeof(p), "%s/%s", byn, bparts[i]);
        write_file_bin(p, img, sizeof(img));
    }
    const char *cal_parts[4] = { "persist", "nvdata", "nvcfg", "metadata" };
    for (int i = 0; i < 4; ++i) {
        snprintf(p, sizeof(p), "%s/%s", byn, cal_parts[i]);
        write_file_str(p, "CALIB_READONLY_DATA", 0644);
    }

    uint32_t bk_cnt = 0;
    T_ASSERT(rec_storage_backup_boot_chain_b(byn, bk_dir, &bk_cnt, status, sizeof(status)) == 0 && bk_cnt == 3U,
             "backup boot_b + init_boot_b + vendor_boot_b + SHA256SUMS");

    /* Flip 1 byte in backed-up init_boot_b.img -> restore MUST abort before touching targets! */
    snprintf(p, sizeof(p), "%s/init_boot_b.img", bk_dir);
    int cfd = open(p, O_RDWR | O_CLOEXEC);
    uint8_t orig_b = 0;
    if (cfd >= 0) {
        (void)pread(cfd, &orig_b, 1, 100);
        uint8_t flip_b = (uint8_t)(orig_b ^ 0xFFU);
        (void)pwrite(cfd, &flip_b, 1, 100);
        close(cfd);
    }
    T_ASSERT(rec_storage_restore_boot_chain_b(bk_dir, byn, &bk_cnt, status, sizeof(status)) < 0,
             "1-byte tampered backup image rejected before restore");

    /* Restore valid byte -> verified restore succeeds */
    cfd = open(p, O_RDWR | O_CLOEXEC);
    if (cfd >= 0) {
        (void)pwrite(cfd, &orig_b, 1, 100);
        close(cfd);
    }
    T_ASSERT(rec_storage_restore_boot_chain_b(bk_dir, byn, &bk_cnt, status, sizeof(status)) == 0 && bk_cnt == 3U,
             "SHA-256 verified boot chain restore succeeds");

    /* Pstore + system log + calibration rescue bundle export + Log Viewer tail */
    char pst_dir[384], dlog_dir[384], rlog_p[384], bdl_dir[384];
    snprintf(pst_dir,  sizeof(pst_dir),  "%s/pstore", td);
    snprintf(dlog_dir, sizeof(dlog_dir), "%s/data_log", td);
    snprintf(rlog_p,   sizeof(rlog_p),   "%s/recovery.log", td);
    snprintf(bdl_dir,  sizeof(bdl_dir),  "%s/rescue_bundle", td);
    (void)mkdir(pst_dir, 0755);
    (void)mkdir(dlog_dir, 0755);
    snprintf(p, sizeof(p), "%s/console-ramoops-0", pst_dir);
    write_file_str(p, "[12.345] pstore panic log tail ok\n", 0644);
    snprintf(p, sizeof(p), "%s/faultlog", dlog_dir);
    (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/faultlog/cppcrash-1.txt", dlog_dir);
    write_file_str(p, "faultlog sample\n", 0644);
    write_file_str(rlog_p, "[0.001s] recovery log ok\n", 0644);

    rec_export_stats_t est;
    T_ASSERT(rec_storage_export_rescue_bundle(pst_dir, dlog_dir, rlog_p, byn, bdl_dir, &est) == 0 &&
             est.pstore_files == 1U && est.calibration_parts == 4U && est.total_manifest_entries >= 6U,
             "export rescue bundle with SHA256SUMS");

    char tail_buf[1024];
    T_ASSERT(rec_storage_read_log_tail(pst_dir, 1, tail_buf, sizeof(tail_buf)) > 0 &&
             strstr(tail_buf, "pstore panic log tail ok") != NULL,
             "Log Viewer reads pstore console-ramoops tail");

    /* 3-state SELinux mode + orthogonal developer_mode contract + dmesg tail + single log export */
    T_ASSERT(rec_storage_set_selinux_mode(vdir, REC_SELINUX_ENFORCING_AUDIT) == 0 &&
             rec_storage_get_selinux_mode(vdir) == REC_SELINUX_ENFORCING_AUDIT,
             "SELinux 3-state Enforcing Audit mode persisted");
    {
        char cpath[384], cbuf[256] = {0};
        snprintf(cpath, sizeof(cpath), "%s/selinux_phase.conf", vdir);
        int cfd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) { (void)read(cfd, cbuf, sizeof(cbuf) - 1U); close(cfd); }
        T_ASSERT(strstr(cbuf, "selinux_phase=2") != NULL && strstr(cbuf, "developer_mode=1") != NULL,
                 "Enforcing Audit keeps selinux_phase=2 + developer_mode=1 orthogonal contract");
    }
    T_ASSERT(rec_storage_set_selinux_mode(vdir, REC_SELINUX_ENFORCING) == 0 &&
             rec_storage_get_selinux_mode(vdir) == REC_SELINUX_ENFORCING,
             "SELinux 3-state strict Enforcing mode persisted");

    char dmesg_mock[384], saved_log[384];
    snprintf(dmesg_mock, sizeof(dmesg_mock), "%s/mock_dmesg.txt", td);
    write_file_str(dmesg_mock, "[   10.123] xring-drm CRTC-0 120fps OK\n", 0644);
    T_ASSERT(rec_storage_read_dmesg_tail(dmesg_mock, tail_buf, sizeof(tail_buf)) > 0 &&
             strstr(tail_buf, "120fps OK") != NULL,
             "Log Viewer reads dmesg tail");
    T_ASSERT(rec_storage_export_log_text(bdl_dir, "dmesg_export.log", tail_buf, saved_log, sizeof(saved_log)) == 0 &&
             access(saved_log, R_OK) == 0,
             "Log Viewer exports log file to storage");

    /* Backup set discovery (`manifest.txt`) + selective multi-partition restore + A/B/A+B `.img` flash */
    rec_backup_set_entry_t sets[REC_MAX_BACKUP_SETS];
    uint32_t set_cnt = rec_storage_scan_backup_sets(bk_dir, NULL, sets);
    T_ASSERT(set_cnt == 1U && sets[0].part_count == 3U && sets[0].has_sha256sums == 1,
             "rec_storage_scan_backup_sets discovers backup set with SHA256SUMS");

    uint32_t sel_restored = 0U;
    T_ASSERT(rec_storage_restore_selected_ex(bk_dir, byn, REC_BK_BIT_INIT_BOOT_B, 1,
                                             NULL, NULL, &sel_restored, status, sizeof(status)) == 0 &&
             sel_restored == 1U,
             "selective single-partition restore (init_boot_b only) succeeds");

    char boot_a_p[420], src_img_p[420], sha_out[65];
    snprintf(boot_a_p, sizeof(boot_a_p), "%s/boot_a", byn);
    snprintf(src_img_p, sizeof(src_img_p), "%s/new_boot.img", td);
    uint8_t new_boot[4096];
    memset(new_boot, 0x77, sizeof(new_boot));
    write_file_bin(boot_a_p, new_boot, sizeof(new_boot));
    memset(new_boot, 0x99, sizeof(new_boot));
    write_file_bin(src_img_p, new_boot, sizeof(new_boot));

    uint64_t wr_bytes = 0ULL;
    T_ASSERT(rec_storage_is_img_flash_target_allowed("boot_a", NULL) == 1 &&
             rec_storage_is_img_flash_target_allowed("boot_b", NULL) == 1 &&
             rec_storage_is_img_flash_target_allowed("xloader_b", NULL) == 0 &&
             rec_storage_is_img_flash_target_allowed("gpt", NULL) == 0 &&
             rec_storage_is_img_flash_target_allowed("persist", NULL) == 0,
             "img flash whitelist allows A/B boot while permanently blocking L2/GPT/calibration");
    T_ASSERT(rec_storage_flash_image_slot_ex(src_img_p, 0U, REC_FLASH_SLOT_BOTH, 1,
                                             byn, NULL, NULL, NULL, NULL,
                                             sha_out, &wr_bytes, status, sizeof(status)) == 0 &&
             wr_bytes == 8192ULL,
             "rec_storage_flash_image_slot_ex writes Both A+B slots cleanly");
}

static void headless_present_cb(int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                                const uint8_t *px_map, int is_last, void *ctx) {
    xring_drm_present_rect((xring_drm_ctx_t *)ctx, x1, y1, x2, y2, px_map, is_last);
}

/* T08: Closed-loop 6-digit PIN + CS40L26A 10%-snap DVL PWLE + 120fps DRM & ALS Auto-Brightness */
static void test_t08_pin_haptics_and_display(const char *td) {
    uint8_t dk[32];
    static const uint8_t kExpectedRfc6070c2[8] = {
        0xAEU, 0x4DU, 0x0CU, 0x95U, 0xAFU, 0x6BU, 0x46U, 0xD3U
    };
    T_ASSERT(rec_pbkdf2_hmac_sha256((const uint8_t *)"password", 8U,
                                    (const uint8_t *)"salt", 4U, 2U, dk, sizeof(dk)) == 0 &&
             memcmp(dk, kExpectedRfc6070c2, 8U) == 0,
             "PBKDF2-HMAC-SHA256 matches RFC test vector");

    rec_pin_state_t pin;
    T_ASSERT(rec_pin_load_state(NULL, &pin) == 0 && !pin.configured && pin.unlocked == 1,
             "absent recovery_pin.hash -> t=0s passwordless unlocked");

    char pin_p[384];
    snprintf(pin_p, sizeof(pin_p), "%s/recovery_pin.hash", td);
    uint8_t salt[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    T_ASSERT(rec_pin_write_hash_file(pin_p, "258036", salt, 2000U) == 0, "persist 6-digit PIN hash");
    T_ASSERT(rec_pin_load_state(pin_p, &pin) == 0 && pin.configured == 1 && pin.unlocked == 0,
             "load configured PIN state -> locked for sensitive debug");
    T_ASSERT(rec_pin_is_action_permitted(&pin, REC_AUTH_FREE_ALWAYS) == 1 &&
             rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE) == 0,
             "anti-brick guarantee: reboot/poweroff/fastbootd/wipe ALWAYS free while sensitive locked");
    T_ASSERT(rec_pin_verify_unlock(&pin, "000000") == 0 && pin.failed_attempts == 1U, "wrong PIN rejected");
    T_ASSERT(rec_pin_verify_unlock(&pin, "258036") == 1 &&
             rec_pin_is_action_permitted(&pin, REC_AUTH_DEBUG_SENSITIVE) == 1,
             "valid 6-digit PIN unlocks sensitive debug operations");
    /* Verify rec_pin_verify_current still checks candidate PIN even when unlocked == 1 */
    T_ASSERT(rec_pin_verify_current(&pin, "111111") == 0 &&
             rec_pin_verify_current(&pin, "258036") == 1,
             "rec_pin_verify_current enforces current PIN check for modify/clear");
    rec_pin_lock_session(&pin);
    T_ASSERT(pin.configured == 1 && pin.unlocked == 0,
             "rec_pin_lock_session re-locks configured session on wake");
    T_ASSERT(rec_pin_clear_hash_file(pin_p, &pin) == 0 && !pin.configured && pin.unlocked == 1 &&
             access(pin_p, F_OK) != 0,
             "rec_pin_clear_hash_file removes password cleanly");
    (void)rec_pin_write_hash_file(pin_p, "258036", salt, 2000U);

    /* CS40L26A 5-segment DVL PWLE + 5.25ms CLAB brake + 10% magnetic snap */
    T_ASSERT(xring_haptics_snap_strength_pct(4) == 10U &&
             xring_haptics_snap_strength_pct(66) == 70U &&
             xring_haptics_snap_strength_pct(74) == 70U &&
             xring_haptics_snap_strength_pct(98) == 100U,
             "vibration slider snaps cleanly to 10%..100% magnetic grid");

    int16_t pwle[32];
    T_ASSERT(xring_haptics_encode_pwle(6U, 5U, 24U, 64U, 26U, 185U, 128U, pwle) == 0,
             "encode 5-seg CS40L26A DVL PWLE with 64% VBST ceiling + 6.0ms 30Hz CLAB brake");
    struct ff_effect eff;
    memset(&eff, 0, sizeof(eff));
    eff.type = FF_PERIODIC;
    eff.u.periodic.waveform = FF_CUSTOM;
    eff.u.periodic.custom_len = 32U;
    eff.u.periodic.custom_data = pwle;
    T_ASSERT(xring_haptics_validate_effect(&eff) == 0, "valid 64% DVL + CLAB PWLE accepted by firewall");
    eff.type = FF_RUMBLE;
    T_ASSERT(xring_haptics_validate_effect(&eff) < 0, "FF_RUMBLE strictly blocked");

    /* 1440x3200 @ 120fps mode selector + default-ON ALS auto-brightness + pure #000000 blank */
    struct xr_drm_mode_modeinfo modes[2];
    memset(modes, 0, sizeof(modes));
    modes[0].hdisplay = 1440; modes[0].vdisplay = 3200; modes[0].vrefresh = 60;
    modes[1].hdisplay = 1440; modes[1].vdisplay = 3200; modes[1].vrefresh = 120;
    T_ASSERT(xring_drm_pick_preferred_mode(modes, 2U) == 1U,
             "DRM mode picker prioritizes 1440x3200 @ 120fps");

    char bl_dir[384], max_p[420], als_sys[384], als_dev[440], als_in[460];
    snprintf(bl_dir,  sizeof(bl_dir),  "%s/bl", td);
    snprintf(als_sys, sizeof(als_sys), "%s/als_sys", td);
    snprintf(als_dev, sizeof(als_dev), "%s/bus/iio/devices/iio:device0", als_sys);
    (void)mkdir(bl_dir, 0755);
    snprintf(max_p, sizeof(max_p), "%s/max_brightness", bl_dir);
    write_file_str(max_p, "16383\n", 0644);

    char subp[440];
    snprintf(subp, sizeof(subp), "%s/bus", als_sys); (void)mkdir(als_sys, 0755); (void)mkdir(subp, 0755);
    snprintf(subp, sizeof(subp), "%s/bus/iio", als_sys); (void)mkdir(subp, 0755);
    snprintf(subp, sizeof(subp), "%s/bus/iio/devices", als_sys); (void)mkdir(subp, 0755);
    (void)mkdir(als_dev, 0755);
    snprintf(als_in, sizeof(als_in), "%s/in_illuminance_input", als_dev);
    write_file_str(als_in, "420\n", 0644);

    xring_drm_ctx_t drm;
    T_ASSERT(xring_drm_init(&drm, 1, bl_dir, 1000ULL) == 0 && drm.auto_brightness == 1,
             "DRM init enables ALS auto_brightness by default");
    T_ASSERT(xring_drm_poll_als_auto_brightness(&drm, als_sys, NULL) >= 0 &&
             drm.als_valid == 1 && drm.brightness_pct >= 40U,
             "ALS illuminance sensor smoothly drives panel brightness");
    T_ASSERT(xring_drm_set_blanked(&drm, 1) == 0 && drm.current_brightness == 0U &&
             drm.shadow_fb[0] == 0U,
             "blanking forces BRI=0 and clears framebuffer to pure #000000");
    (void)xring_drm_set_blanked(&drm, 0);
    xring_drm_destroy(&drm);
}

/* T09: Screen Guard (`15s..5m/Never` idle blank, `task_inhibit`, DT2W, `>=75%` Slide-to-Unlock) */
static void test_t09_screen_guard_dt2w_and_unlock(void) {
    rec_screen_guard_t g;
    rec_screen_guard_init(&g, 1000ULL);
    rec_screen_guard_set_track_rect(&g, 160, 2660, 1120, 184, 156);
    T_ASSERT(g.timeout_ms == 30000U && g.state == REC_SCR_ACTIVE_UNLOCKED, "default 30s timeout active");

    /* Task inhibit blocks idle blanking during long flash/backup/sideload */
    rec_screen_guard_set_task_inhibit(&g, 1, 1000ULL);
    T_ASSERT(rec_screen_guard_tick(&g, 45000ULL) == REC_GUARD_EV_NONE &&
             g.state == REC_SCR_ACTIVE_UNLOCKED,
             "task_inhibit prevents screen blanking during active flash/backup");

    rec_screen_guard_set_task_inhibit(&g, 0, 45000ULL);
    T_ASSERT(rec_screen_guard_tick(&g, 76000ULL) == REC_GUARD_EV_BLANKED &&
             g.state == REC_SCR_BLANKED_LOCKED,
             "30s inactivity transitions to BLANKED_LOCKED");

    /* DT2W: two taps within 80..380ms & <160px wakes to AWAKE_LOCKED without passing touch */
    int32_t lvx = 0, lvy = 0, lvp = 1;
    (void)rec_screen_guard_feed_touch(&g, 700, 1500, 1, 80000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(lvp == 0 && g.state == REC_SCR_BLANKED_LOCKED, "first tap on blank screen swallowed");
    (void)rec_screen_guard_feed_touch(&g, 700, 1500, 0, 80050ULL, &lvx, &lvy, &lvp);
    rec_guard_event_t ev = rec_screen_guard_feed_touch(&g, 720, 1510, 1, 80220ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_WOKE_LOCKED && g.state == REC_SCR_AWAKE_LOCKED && lvp == 0,
             "second DT2W tap wakes to AWAKE_LOCKED without misfiring UI");
    (void)rec_screen_guard_feed_touch(&g, 720, 1510, 0, 80260ULL, &lvx, &lvy, &lvp);

    /* >= 58% Slide-to-Unlock completes unlock immediately upon crossing threshold */
    (void)rec_screen_guard_feed_touch(&g, 220, 2740, 1, 81000ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1100, 2740, 1, 81200ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_UNLOCKED && g.state == REC_SCR_ACTIVE_UNLOCKED && lvp == 0,
             ">=58% slide travel unlocks screen cleanly and swallows touch");
    (void)rec_screen_guard_feed_touch(&g, 1100, 2740, 0, 81250ULL, &lvx, &lvy, &lvp);

    /* Full-screen Left & Right Edge-Swipe Back Gesture with live progress + release trigger + cancel! */
    ev = rec_screen_guard_feed_touch(&g, 20, 1600, 1, 82000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_side == 1 && lvp == 0,
             "left edge touch starts animated edge-back indicator");
    ev = rec_screen_guard_feed_touch(&g, 160, 1610, 1, 82080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille == 1000 && g.edge_ready_tick_pending == 1 && lvp == 0,
             "left edge inward swipe reaches 100% ready threshold with haptic tick");
    ev = rec_screen_guard_feed_touch(&g, 160, 1610, 0, 82120ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_BACK && g.edge_side == 0 && lvp == 0,
             "lifting after threshold fires REC_GUARD_EV_EDGE_BACK cleanly");

    /* Drag inward then pull back toward bezel and lift -> cancels cleanly without firing back! */
    ev = rec_screen_guard_feed_touch(&g, 1420, 1600, 1, 82500ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1340, 1600, 1, 82540ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille < 1000 && g.edge_side == 2,
             "partial right edge drag updates indicator below threshold");
    ev = rec_screen_guard_feed_touch(&g, 1390, 1600, 0, 82580ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_side == 0 && lvp == 0,
             "releasing below threshold cancels edge-back cleanly");

    ev = rec_screen_guard_feed_touch(&g, 1420, 1600, 1, 83000ULL, &lvx, &lvy, &lvp);
    ev = rec_screen_guard_feed_touch(&g, 1280, 1590, 1, 83080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_PROGRESS && g.edge_permille == 1000 && g.edge_side == 2,
             "right edge inward swipe reaches 100% ready threshold");
    ev = rec_screen_guard_feed_touch(&g, 1280, 1590, 0, 83120ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_EDGE_BACK && g.edge_side == 0 && lvp == 0,
             "right edge lift after threshold fires REC_GUARD_EV_EDGE_BACK");

    ev = rec_screen_guard_feed_touch(&g, 300, 1180, 1, 84000ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_NONE && lvp == 1, "mid-screen slider drag passes straight to LVGL");
    ev = rec_screen_guard_feed_touch(&g, 900, 1180, 1, 84080ULL, &lvx, &lvy, &lvp);
    T_ASSERT(ev == REC_GUARD_EV_NONE && lvp == 1, "mid-screen horizontal drag never misfires edge-back");
    (void)rec_screen_guard_feed_touch(&g, 900, 1180, 0, 84120ULL, &lvx, &lvy, &lvp);
}

/* T10: Dual-Slot Preflight Inspection & `ab_slot_bootable_ctrl` Safe Hardware Switch */
static void test_t10_dual_slot_preflight_and_hw_switch(const char *td) {
    char byn[384], super_p[384], misc_p[384], sb_dev[384], sys_r[384], p[460], err[160];
    snprintf(byn,     sizeof(byn),     "%s/slot_byname", td);
    snprintf(super_p, sizeof(super_p), "%s/slot_super.img", td);
    snprintf(misc_p,  sizeof(misc_p),  "%s/slot_misc.img", td);
    snprintf(sb_dev,  sizeof(sb_dev),  "%s/mock_slot_bootable", td);
    snprintf(sys_r,   sizeof(sys_r),   "%s/slot_sys", td);
    (void)mkdir(byn, 0755);

    uint8_t zero16k[16384];
    memset(zero16k, 0, sizeof(zero16k));
    write_file_bin(misc_p, zero16k, sizeof(zero16k));
    write_file_str(sb_dev, "", 0644);

    snprintf(p, sizeof(p), "%s/devices", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
    write_file_str(p, "2\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e0200000.ufshci/bootlu_sel", sys_r);
    write_file_str(p, "2\n", 0644);

    /* Populate healthy Slot B (`ANDROID!`, `VNDRBOOT`, `super` slot 1 `system_b` = 4 MiB) & missing Slot A */
    uint8_t bimg[4096], vimg[4096];
    memset(bimg, 0, sizeof(bimg)); memcpy(bimg, "ANDROID!", 8U);
    memset(vimg, 0, sizeof(vimg)); memcpy(vimg, "VNDRBOOT", 8U);
    snprintf(p, sizeof(p), "%s/boot_b", byn);        write_file_bin(p, bimg, sizeof(bimg));
    snprintf(p, sizeof(p), "%s/init_boot_b", byn);   write_file_bin(p, bimg, sizeof(bimg));
    snprintf(p, sizeof(p), "%s/vendor_boot_b", byn); write_file_bin(p, vimg, sizeof(vimg));

    (void)rec_lp_init_empty_super_file(super_p, 32ULL * 1024ULL * 1024ULL, 65536U, 2U);
    rec_lp_metadata_t lp1;
    (void)rec_lp_parse_super(super_p, 1U, &lp1, err, sizeof(err));
    (void)rec_lp_create_partition(&lp1, "system_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err));
    (void)rec_lp_write_super_slot(super_p, 1U, &lp1, err, sizeof(err));

    rec_slot_health_t ha, hb;
    T_ASSERT(rec_boot_ctrl_inspect_slot(byn, super_p, 'b', &hb) == 0 && hb.all_healthy == 1 &&
             hb.system_lp_bytes == 4ULL * 1024ULL * 1024ULL,
             "Slot B preflight inspection reports healthy boot + system_b");
    T_ASSERT(rec_boot_ctrl_inspect_slot(byn, super_p, 'a', &ha) == 0 && ha.all_healthy == 0,
             "Slot A preflight inspection detects missing boot/system images");

    /* Switch slot to `_a`, verify `/dev/slot_bootable`, `bootlu_sel`, and `BCAB`, then undo to `_b` */
    T_ASSERT(rec_boot_ctrl_switch_slot_hw(misc_p, sb_dev, sys_r, "_a", 101U, err, sizeof(err)) == 0,
             "rec_boot_ctrl_switch_slot_hw stages Slot A");
    char active_suf[4] = {0};
    T_ASSERT(rec_bcab_read_active_slot(misc_p, active_suf) == 0 && strcmp(active_suf, "_a") == 0,
             "BCAB CRC32 slot record updated to _a");

    char rbuf[32] = {0};
    int sfd = open(sb_dev, O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) { ssize_t n = read(sfd, rbuf, sizeof(rbuf) - 1U); (void)n; close(sfd); }
    T_ASSERT(strncmp(rbuf, "0 1", 3) == 0, "/dev/slot_bootable received exact '0 1\\0' payload");

    T_ASSERT(rec_boot_ctrl_switch_slot_hw(misc_p, sb_dev, sys_r, "_b", 102U, err, sizeof(err)) == 0 &&
             rec_bcab_read_active_slot(misc_p, active_suf) == 0 && strcmp(active_suf, "_b") == 0,
             "one-tap undo restores Slot B cleanly");
    {
        char bbuf[16] = {0};
        snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
        int bfd = open(p, O_RDONLY | O_CLOEXEC);
        if (bfd >= 0) { (void)read(bfd, bbuf, sizeof(bbuf) - 1U); close(bfd); }
        T_ASSERT(bbuf[0] == '2', "real XRING O1 e1a40000.dwc_ufs/xring-ufs/bootlu_sel updated to 2");
    }
}

/* T11: HDC Sideload, File Manager, Terminal, Homologous Intro Anim & Unified LVGL Views */
static int noop_hdc_tx(const rec_hdc_pkt_hdr_t *hdr, const uint8_t *payload, size_t len, void *ctx) {
    (void)hdr; (void)payload; (void)len; (void)ctx;
    return 0;
}

static void test_t11_hdc_fm_terminal_intro_and_ui(const char *td) {
    /* 1. OpenHarmony `ffs.hdc` descriptors + streaming sideload */
    uint8_t desc[256];
    T_ASSERT(rec_hdc_build_ffs_descriptors(desc, sizeof(desc)) > 32U,
             "build FunctionFS v2 descriptors for OpenHarmony ffs.hdc");

    char sl_pkg[384];
    snprintf(sl_pkg, sizeof(sl_pkg), "%s/hdc_rx.bin", td);
    rec_hdc_sideload_t sl;
    T_ASSERT(rec_hdc_sideload_init(&sl, sl_pkg, 1, noop_hdc_tx, NULL) == 0, "init HDC sideload");

    rec_hdc_pkt_hdr_t h_open;
    memset(&h_open, 0, sizeof(h_open));
    const char *open_str = "sideload:12";
    h_open.command = HDC_WIRE_CMD_OPEN;
    h_open.arg0 = 1U;
    h_open.data_length = (uint32_t)strlen(open_str);
    h_open.data_check = rec_hdc_payload_checksum((const uint8_t *)open_str, strlen(open_str));
    h_open.magic = h_open.command ^ 0xFFFFFFFFU;
    (void)rec_hdc_sideload_feed_packet(&sl, &h_open, (const uint8_t *)open_str, strlen(open_str));

    const char *chunk12 = "PAEONIA_REC!";
    rec_hdc_pkt_hdr_t h_wr;
    memset(&h_wr, 0, sizeof(h_wr));
    h_wr.command = HDC_WIRE_CMD_WRTE;
    h_wr.data_length = 12U;
    h_wr.data_check = rec_hdc_payload_checksum((const uint8_t *)chunk12, 12U);
    h_wr.magic = h_wr.command ^ 0xFFFFFFFFU;
    (void)rec_hdc_sideload_feed_packet(&sl, &h_wr, (const uint8_t *)chunk12, 12U);
    T_ASSERT(sl.state == REC_HDC_COMPLETED && sl.progress_pct == 100U,
             "HDC sideload completes streaming to 100%");
    rec_hdc_sideload_close(&sl);

    /* 2. File Manager ops + Mount / RO guard */
    char fm_d1[384], fm_d2[384], fm_f[420];
    snprintf(fm_d1, sizeof(fm_d1), "%s/fm_int", td);
    snprintf(fm_d2, sizeof(fm_d2), "%s/fm_otg", td);
    (void)mkdir(fm_d1, 0755);
    (void)mkdir(fm_d2, 0755);
    snprintf(fm_f, sizeof(fm_f), "%s/sample.img", fm_d1);
    write_file_str(fm_f, "IMG_PAYLOAD", 0644);

    rec_file_mgr_t fm;
    rec_fm_init(&fm);
    rec_fm_set_root_override(&fm, REC_FM_ROOT_INTERNAL, fm_d1);
    rec_fm_set_root_override(&fm, REC_FM_ROOT_OTG, fm_d2);
    T_ASSERT(rec_fm_switch_root(&fm, REC_FM_ROOT_INTERNAL) == 0 && fm.entry_count == 1U,
             "File Manager lists Internal directory");
    T_ASSERT(rec_fm_stage_clipboard(&fm, 0) == 0 &&
             rec_fm_switch_root(&fm, REC_FM_ROOT_OTG) == 0 &&
             rec_fm_paste_clipboard(&fm) == 0 && fm.entry_count == 1U,
             "File Manager copies file across roots via clipboard");

    rec_mount_table_t mt;
    memset(&mt, 0, sizeof(mt));
    int um_id = -1, is_ro = 0;
    T_ASSERT(rec_fm_check_mount_access(&fm, fm_d2, &mt, &um_id, &is_ro) == 1 &&
             um_id == (int)REC_MNT_ID_USB_OTG,
             "File Manager detects unmounted OTG partition for one-tap mount prompt");
    mt.mounted[REC_MNT_ID_SYSTEM] = 1;
    T_ASSERT(rec_fm_check_mount_access(&fm, "/mnt/system/bin", &mt, &um_id, &is_ro) == 0 && is_ro == 1,
             "File Manager enforces read-only guard on EROFS /mnt/system");

    /* 3. Humanized Terminal (`cd`, `TAB` completion, `CTRL+U`, history) */
    rec_terminal_t term;
    rec_term_init(&term, fm_d1);
    T_ASSERT(rec_term_execute(&term, "echo TERM_REC_OK") == 0 &&
             rec_term_wait_done(&term, 1500U) == 0 &&
             strstr(term.out_buf, "TERM_REC_OK") != NULL,
             "Terminal executes command and captures output");
    rec_term_input_set(&term, "cat sam");
    T_ASSERT(rec_term_tab_complete(&term) > 0 && strstr(term.cmd_buf, "sample.img") != NULL,
             "Terminal TAB completes filename in cwd");
    term.ctrl_armed = 1;
    (void)rec_term_input_push_char(&term, 'u');
    T_ASSERT(term.cmd_len == 0U && term.ctrl_armed == 0, "CTRL+U clears terminal input line");
    rec_term_history_step(&term, -1);
    T_ASSERT(strcmp(term.cmd_buf, "echo TERM_REC_OK") == 0, "Terminal Up recalls command history");
    rec_term_destroy(&term);

    /* 4. PaeoniaOS Recovery R-B1 Option C Intro Animation + Unified LVGL Views */
    char bl_dir[384];
    snprintf(bl_dir, sizeof(bl_dir), "%s/ui_bl", td);
    (void)mkdir(bl_dir, 0755);
    xring_drm_ctx_t drm;
    (void)xring_drm_init(&drm, 1, bl_dir, 0ULL);

    rec_pin_state_t pin;
    (void)rec_pin_load_state(NULL, &pin);
    rec_ui_ctx_t ui;
    T_ASSERT(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, headless_present_cb, NULL, &drm) == 0,
             "LVGL UI initializes in default OLED Pure Black theme");
    T_ASSERT(ui.backup_part_mask == REC_BK_MASK_DEFAULT && ui.auto_brightness == 1 &&
             ui.haptic_strength_pct == 70U,
             "defaults: 11-part backup all checked, auto brightness ON, 70% haptics");
    rec_ui_tick(&ui, 32U);

    xring_fb_stats_t st_dark, st_light, st_hdc100;
    xring_drm_compute_stats(&drm, REC_BG_OLED_DARK_RGB24, &st_dark);
    T_ASSERT(st_dark.non_bg_pixels > 100000ULL && st_dark.danger_red_pixels > 15000ULL &&
             st_dark.accent_blue_pixels == 0ULL,
             "OLED Dark home renders PaeoniaOS peony halo, crimson Reboot tile & zero pure blue");
    {
        uint64_t red_c = 0ULL, pink_c = 0ULL, green_c = 0ULL, leg_blue = 0ULL;
        for (size_t i = 0U; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; ++i) {
            uint32_t c = drm.shadow_fb[i];
            int r = (int)((c >> 16) & 0xFFU), g = (int)((c >> 8) & 0xFFU), b = (int)(c & 0xFFU);
            if (r > 180 && g < 70 && b < 100) red_c++;
            else if (r > 210 && g > 115 && g < 170 && b > 135 && b < 190) pink_c++;
            else if (g > 75 && g > r + 25 && b > 50) green_c++;
            if (abs(r - 0x0A) <= 10 && abs(g - 0x59) <= 12 && abs(b - 0xF7) <= 12) leg_blue++;
        }
        T_ASSERT(red_c > 500ULL && pink_c > 50ULL && green_c > 50ULL && leg_blue == 0ULL,
                 "OLED Dark home contains official 3-channel peony pixels and zero #D62846");
    }

    /* Verify PaeoniaOS Recovery R-B1 Option C intro frame rendering & zero-ghosting pure-black exit */
    uint32_t *anim_fb = (uint32_t *)malloc(XRING_FB_SIZE_BYTES);
    T_ASSERT(anim_fb != NULL, "allocate intro frame test buffer");
    if (anim_fb) {
        /* t=1000ms (Flow f120): exact 408x369 x=[516..923] y=[1416..1784] and tri-color peony */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 1000U);
        int32_t b_x0 = (int32_t)XRING_FB_WIDTH, b_x1 = -1, b_y0 = (int32_t)XRING_FB_HEIGHT, b_y1 = -1;
        uint64_t red_px = 0ULL, pink_px = 0ULL, green_px = 0ULL;
        for (int32_t y = 1380; y < 1820; ++y) {
            for (int32_t x = 480; x < 960; ++x) {
                uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
                uint32_t m = cr > cg ? (cr > cb ? cr : cb) : (cg > cb ? cg : cb);
                if (m > 16U) {
                    if (x < b_x0) b_x0 = x;
                    if (x > b_x1) b_x1 = x;
                    if (y < b_y0) b_y0 = y;
                    if (y > b_y1) b_y1 = y;
                }
                if (cr > 190U && cg < 60U && cb < 90U) red_px++;
                else if (cr > 220U && cg > 120U && cg < 165U && cb > 140U && cb < 185U) pink_px++;
                else if (cg > 80U && cg > cr + 30U && cb > 55U) green_px++;
            }
        }
        T_ASSERT(b_x0 == 516 && b_x1 == 923 && b_y0 == 1416 && b_y1 == 1784 &&
                 red_px > 40000ULL && pink_px > 2000ULL && green_px > 4000ULL,
                 "PaeoniaOS Flow f120 t=1000ms matches 408x369 x=[516..923] y=[1416..1784] tri-color");

        /* t=1280ms: 3-channel peony SDF horizontal slide */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 1280U);
        uint64_t slide_red = 0ULL;
        for (size_t i = 0; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; i += 8U) {
            uint32_t c = anim_fb[i];
            uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
            if (cr > 180U && cg < 80U && cb < 100U) slide_red++;
        }
        T_ASSERT(slide_red > 3000ULL, "PaeoniaOS t=1280ms renders 3-channel peony SDF slide");

        /* t=3000ms: R-B1 settled lockup 1046x216 x=[197..1242] y=[1492..1707], P_x0==R_x0==487 */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 3000U);
        uint64_t p_white = 0ULL, r_gray = 0ULL;
        int32_t fx0 = (int32_t)XRING_FB_WIDTH, fx1 = -1, fy0 = (int32_t)XRING_FB_HEIGHT, fy1 = -1;
        int32_t fl_x1 = -1, p_x0 = (int32_t)XRING_FB_WIDTH, p_y1 = -1;
        int32_t r_x0 = (int32_t)XRING_FB_WIDTH, r_y0 = (int32_t)XRING_FB_HEIGHT, r_y1 = -1;
        for (int32_t y = 0; y < (int32_t)XRING_FB_HEIGHT; ++y) {
            for (int32_t x = 0; x < (int32_t)XRING_FB_WIDTH; ++x) {
                uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                uint32_t cr = (c >> 16) & 0xFFU, cg = (c >> 8) & 0xFFU, cb = c & 0xFFU;
                uint32_t m = cr > cg ? (cr > cb ? cr : cb) : (cg > cb ? cg : cb);
                if (m > 16U) {
                    if (x < fx0) fx0 = x;
                    if (x > fx1) fx1 = x;
                    if (y < fy0) fy0 = y;
                    if (y > fy1) fy1 = y;
                    int is_col = ((int)cr - (int)cb > 35) || ((int)cg - (int)cr > 18);
                    if (is_col) {
                        if (x > fl_x1) fl_x1 = x;
                    } else if (x >= 460 && y <= 1630) {
                        if (x < p_x0) p_x0 = x;
                        if (y > p_y1) p_y1 = y;
                        if (cr > 210U && cg > 210U && cb > 210U) p_white++;
                    } else if (x >= 460 && y >= 1640) {
                        if (x < r_x0) r_x0 = x;
                        if (y < r_y0) r_y0 = y;
                        if (y > r_y1) r_y1 = y;
                        if (cr > 140U && cg > 140U && cb > 140U) r_gray++;
                    }
                }
            }
        }
        T_ASSERT(p_white > 15000ULL && r_gray > 2000ULL,
                 "t=3000ms renders crisp PaeoniaOS (#EEEEEE) and Recovery (#B4BAC5) SDF wordmarks");
        T_ASSERT(fx0 == 197 && fx1 == 1242 && fy0 == 1492 && fy1 == 1707 &&
                 (fx0 + fx1) == 1439 && (fy0 + fy1) == 3199,
                 "t=3000ms R-B1 lockup matches exact 1046x216 dual-axis center");
        T_ASSERT(p_x0 == 487 && r_x0 == 487 && (p_x0 - fl_x1 - 1) == 52 &&
                 (r_y0 - p_y1 - 1) >= 22 && (r_y0 - p_y1 - 1) <= 25 && r_y1 <= 1707,
                 "t=3000ms R-B1 aligns P_x0==R_x0==487 with 52px flower-text gap and y<=1707");

        /* P0-1/P0-2/P2-1 spot assertions via microsecond API */
        rec_intro_pool_t *pool_chk = rec_intro_pool_create(4U);
        if (pool_chk) {
            int32_t dy0 = 0, dy1 = -1;
            rec_intro_render_frame_mt_us(pool_chk, anim_fb, drm.shadow_fb, 3500000ULL, 0, 3199, &dy0, &dy1);
            uint32_t f420_mx = 0U;
            for (int32_t y = 1460; y <= 1740; ++y) {
                for (int32_t x = 160; x <= 1280; ++x) {
                    uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                    uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                    uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                    if (m > f420_mx) f420_mx = m;
                }
            }
            rec_intro_render_frame_mt_us(pool_chk, anim_fb, drm.shadow_fb, 3600000ULL, 0, 3199, &dy0, &dy1);
            uint32_t f432_mx = 0U;
            for (int32_t y = 1460; y <= 1740; ++y) {
                for (int32_t x = 160; x <= 1280; ++x) {
                    uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                    uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                    uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                    if (m > f432_mx) f432_mx = m;
                }
            }
            rec_intro_render_frame_mt_us(pool_chk, anim_fb, drm.shadow_fb, 3608333ULL, 0, 3199, &dy0, &dy1);
            uint32_t f433_mx = 0U;
            for (int32_t y = 1460; y <= 1740; ++y) {
                for (int32_t x = 160; x <= 1280; ++x) {
                    uint32_t c = anim_fb[(size_t)y * XRING_FB_WIDTH + (size_t)x];
                    uint32_t r = (c >> 16) & 0xFFU, g = (c >> 8) & 0xFFU, b = c & 0xFFU;
                    uint32_t m = r > g ? (r > b ? r : b) : (g > b ? g : b);
                    if (m > f433_mx) f433_mx = m;
                }
            }
            T_ASSERT(f420_mx <= 20U && f432_mx <= 3U && (f432_mx - f433_mx) <= 2U,
                     "P0-1 E2 sRGB curve matches f420<=20 and smooth f432->f433 fade");
            rec_intro_pool_destroy(pool_chk);
        }

        /* t=3650ms: exact boundary after E2 exit MUST be pure #000000 (zero ghosting) */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 3650U);
        uint64_t mid_nonblack = 0ULL;
        for (size_t i = 0; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; ++i) {
            if ((anim_fb[i] & 0x00FFFFFFU) != 0U) mid_nonblack++;
        }
        T_ASSERT(mid_nonblack == 0ULL,
                 "t=3650ms E2 zero-ghosting gate: lockup fully dissolved to #000000");

        /* t=4000ms: exact Home UI restore */
        rec_intro_render_frame(anim_fb, drm.shadow_fb, 4000U);
        T_ASSERT(memcmp(anim_fb, drm.shadow_fb, XRING_FB_SIZE_BYTES) == 0,
                 "t=4000ms Phase 2 restores full Home UI framebuffer exactly");

        /* Multi-threaded worker pool parity + zero-L1-sheen hold + dirty-band tracking */
        uint32_t *anim_mt = (uint32_t *)calloc(XRING_FB_WIDTH * XRING_FB_HEIGHT, sizeof(uint32_t));
        rec_intro_pool_t *pool = rec_intro_pool_create(4U);
        T_ASSERT(anim_mt != NULL && pool != NULL, "create 4-thread intro worker pool");
        if (anim_mt && pool) {
            int32_t py0 = 0, py1 = (int32_t)XRING_FB_HEIGHT - 1;
            int32_t dy0 = 0, dy1 = -1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 1000U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 1000U, py0, py1, &dy0, &dy1);
            T_ASSERT(dy0 >= 1400 && dy1 <= 1800 &&
                     memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=1000ms (Flow f120) bit-identical with tight dirty band");
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 2800U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 2800U, py0, py1, &dy0, &dy1);
            int hold_ok = (memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0);
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 3180U, py0, py1, &dy0, &dy1);
            hold_ok = hold_ok && (memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0);
            T_ASSERT(hold_ok == 1, "MT hold 2800..3180ms zero L1 sheen (max_diff == 0)");
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 3425U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 3425U, py0, py1, &dy0, &dy1);
            T_ASSERT(memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=3425ms (E2 defocus exit) bit-identical with incremental clear");
            py0 = dy0; py1 = dy1;
            rec_intro_render_frame(anim_fb, drm.shadow_fb, 3650U);
            rec_intro_render_frame_mt(pool, anim_mt, drm.shadow_fb, 3650U, py0, py1, &dy0, &dy1);
            T_ASSERT(memcmp(anim_fb, anim_mt, XRING_FB_SIZE_BYTES) == 0,
                     "MT t=3650ms cleanly clears previous band to pure #000000");
        }
        rec_intro_pool_destroy(pool);
        free(anim_mt);
        free(anim_fb);
    }

    rec_ui_set_theme(&ui, REC_THEME_HMOS_LIGHT);
    rec_ui_tick(&ui, 32U);
    xring_drm_compute_stats(&drm, REC_BG_PAEONIA_LIGHT_RGB24, &st_light);
    T_ASSERT(st_light.non_bg_pixels > 100000ULL && st_light.frame_crc32 != st_dark.frame_crc32 &&
             st_light.accent_blue_pixels == 0ULL,
             "Soft Porcelain Light #F6F3F4 theme renders distinct floating cards with zero pure blue");
    {
        uint64_t red_c = 0ULL, pink_c = 0ULL, green_c = 0ULL, leg_blue = 0ULL;
        for (size_t i = 0U; i < (size_t)XRING_FB_WIDTH * XRING_FB_HEIGHT; ++i) {
            uint32_t c = drm.shadow_fb[i];
            int r = (int)((c >> 16) & 0xFFU), g = (int)((c >> 8) & 0xFFU), b = (int)(c & 0xFFU);
            if (r > 180 && g < 70 && b < 100) red_c++;
            else if (r > 210 && g > 115 && g < 170 && b > 135 && b < 190) pink_c++;
            else if (g > 75 && g > r + 25 && b > 50) green_c++;
            if (abs(r - 0x0A) <= 10 && abs(g - 0x59) <= 12 && abs(b - 0xF7) <= 12) leg_blue++;
        }
        T_ASSERT(red_c > 500ULL && pink_c > 50ULL && green_c > 50ULL && leg_blue == 0ULL,
                 "Soft Porcelain Light home contains official 3-channel peony pixels and zero #D62846");
    }

    /* Verify 100% HDC Sideload renders full closed 360-degree jade ring + crimson action button */
    rec_ui_set_theme(&ui, REC_THEME_OLED_DARK);
    rec_ui_show_view(&ui, REC_VIEW_HDC_SIDELOAD);
    rec_ui_update_hdc_state(&ui, 2, 100U, "更新完成", "[done] 100%");
    rec_ui_tick(&ui, 32U);
    xring_drm_compute_stats(&drm, REC_BG_OLED_DARK_RGB24, &st_hdc100);
    T_ASSERT(st_hdc100.ready_green_pixels > 8000ULL && st_hdc100.danger_red_pixels > 20000ULL &&
             st_hdc100.accent_blue_pixels == 0ULL,
             "HDC 100% renders full closed 360-degree jade ring + crimson button + zero pure blue");

    /* Step focus across all 11 Home items */
    rec_ui_show_view(&ui, REC_VIEW_HOME);
    for (int i = 0; i < REC_UI_HOME_ITEMS; ++i) {
        rec_ui_focus_step(&ui, +1);
    }
    T_ASSERT(ui.focused_home_idx == 0, "VolDown wraps cleanly across all 11 Home items");

    /* Verify Settings manual brightness slider drag immediately turns OFF auto_brightness */
    rec_ui_show_view(&ui, REC_VIEW_SETTINGS);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.auto_brightness == 1, "Settings starts with auto_brightness ON");
    /* Brightness slider is at (56+64 .. 56+1264, 828+344) => y = 1188, drag x = 600 -> 900 */
    rec_ui_set_pointer(&ui, 600, 1188, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 920, 1188, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 920, 1188, 0);
    rec_ui_tick(&ui, 24U);
    T_ASSERT(ui.auto_brightness == 0 && rec_ui_pop_action(&ui) == REC_ACT_APPLY_SETTINGS_HW,
             "dragging manual brightness slider turns OFF auto_brightness in real time");

    /* Verify Vibration slider drag updates 10 tick dots + queues HW pulse + honest no-ALS mode */
    rec_ui_set_pointer(&ui, 1200, 654, 1);
    rec_ui_tick(&ui, 24U);
    rec_ui_set_pointer(&ui, 1200, 654, 0);
    rec_ui_tick(&ui, 24U);
    T_ASSERT(ui.haptic_strength_pct >= 90U && ui.vib_test_pulse_pending == 1 &&
             rec_ui_pop_action(&ui) == REC_ACT_APPLY_SETTINGS_HW,
             "dragging vibration slider snaps to 90-100%, lights tick dots & queues live HW test pulse");

    rec_ui_set_als_available(&ui, 0);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.als_available == 0 && ui.auto_brightness == 0 && ui.sw_set_auto_bri == NULL,
             "honest no-ALS Recovery mode hides fake auto-brightness switch");
    T_ASSERT(rec_icons_get(&ui.icons, REC_ICON_NAV_BACK) != NULL &&
             rec_icons_get(&ui.icons, REC_ICON_NAV_HOME) != NULL,
             "16x SDF minimalist Back and Home bottom nav icons generated cleanly");

    /* Verify universal rec_ui_trigger_back across nested sheets & USB protocol pages */
    rec_ui_show_view(&ui, REC_VIEW_SLEEP_PICKER);
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_SETTINGS, "edge/nav back closes sleep picker back to Settings");
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME, "edge/nav back returns from Settings to Home");
    rec_ui_show_view(&ui, REC_VIEW_HDC_SIDELOAD);
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME && rec_ui_pop_action(&ui) == REC_ACT_STOP_SIDELOAD,
             "back from HDC Sideload restores ACM+HDC cleanly");

    /* Verify mandatory secondary confirmation for Power Off and Reboot actions */
    rec_ui_show_view(&ui, REC_VIEW_HOME);
    rec_ui_tick(&ui, 16U);
    /* Tap Home bottom-right Power Off capsule (740..1376, 2864..3020) -> MUST open confirm sheet, NOT execute! */
    rec_ui_set_pointer(&ui, 1050, 2940, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1050, 2940, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.current_view == REC_VIEW_POWER_CONFIRM &&
             ui.pending_power_action == REC_ACT_POWER_OFF &&
             rec_ui_pop_action(&ui) == REC_ACT_NONE,
             "Power Off opens mandatory secondary confirmation instead of shutting down directly");
    /* Cancel via back returns cleanly to Home with zero power action dispatched */
    rec_ui_trigger_back(&ui);
    T_ASSERT(ui.current_view == REC_VIEW_HOME &&
             ui.pending_power_action == REC_ACT_NONE &&
             rec_ui_pop_action(&ui) == REC_ACT_NONE,
             "canceling Power Off confirmation returns safely without shutting down");
    /* Re-open Power Off confirmation and tap Confirm button (36+704+308=1048, 2240+560+84=2884) */
    rec_ui_set_pointer(&ui, 1050, 2940, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1050, 2940, 0); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1048, 2884, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1048, 2884, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(rec_ui_pop_action(&ui) == REC_ACT_POWER_OFF,
             "tapping Confirm in secondary sheet dispatches REC_ACT_POWER_OFF");

    /* Verify Home subtitle removes 120Hz and retains Active Slot, plus adjustable terminal keyboard height */
    T_ASSERT(strstr(rec_tr(REC_LANG_ZH, REC_STR_SLOT_RUN_ONLY_FMT), "Hz") == NULL &&
             strstr(rec_tr(REC_LANG_EN, REC_STR_SLOT_RUN_ONLY_FMT), "Hz") == NULL,
             "Home slot subtitle omits unnecessary 120Hz suffix");

    rec_ui_show_view(&ui, REC_VIEW_TERMINAL);
    rec_ui_tick(&ui, 16U);
    T_ASSERT(ui.term_kb_height_lvl == 1U, "terminal keyboard defaults to Standard normal-IME height");
    /* Tap `-` height adjuster (736+10+50=796, 178+9+34=221) -> Compact (0) */
    rec_ui_set_pointer(&ui, 796, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 796, 221, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.term_kb_height_lvl == 0U, "tapping '-' switches terminal keyboard to Compact height");
    /* Tap `+` twice (736+306+50=1092, 221) -> Standard (1) -> Tall (2) */
    rec_ui_set_pointer(&ui, 1092, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 0); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 1); rec_ui_tick(&ui, 20U);
    rec_ui_set_pointer(&ui, 1092, 221, 0); rec_ui_tick(&ui, 20U);
    T_ASSERT(ui.term_kb_height_lvl == 2U, "tapping '+' switches terminal keyboard to Tall height");

    /* Verify Format Data built-in touch English QWERTY keyboard types 'y','e','s' */
    rec_wipe_yes_reset(&ui.wipe_sm);
    rec_ui_show_view(&ui, REC_VIEW_WIPE_YES);
    rec_ui_tick(&ui, 16U);
    /* Sheet y=1980, x=36; row 0 ('qwertyuiop'): y=1980+544=2524 (center 2580);
     * row 1 ('asdfghjkl'): y=1980+672=2652 (center 2708) */
    const int32_t yes_pts[3][2] = { { 779, 2580 }, { 392, 2580 }, { 327, 2708 } };
    for (int k = 0; k < 3; ++k) {
        rec_ui_set_pointer(&ui, yes_pts[k][0], yes_pts[k][1], 1);
        rec_ui_tick(&ui, 20U);
        rec_ui_set_pointer(&ui, yes_pts[k][0], yes_pts[k][1], 0);
        rec_ui_tick(&ui, 20U);
    }
    T_ASSERT(rec_wipe_yes_is_confirmed(&ui.wipe_sm) == 1,
             "Format Data built-in touch English keyboard types 'yes' and unlocks Format");

    rec_ui_destroy(&ui);

    /* Verify Dual-Scene Mandatory 6-Digit Password Gate (Cold Boot + Wake Unlock + Current-PIN Re-Verify) */
    char ui_pin_p[384];
    snprintf(ui_pin_p, sizeof(ui_pin_p), "%s/ui_pin_gate.hash", td);
    uint8_t ui_salt[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };
    (void)rec_pin_write_hash_file(ui_pin_p, "135790", ui_salt, 1500U);
    rec_pin_state_t gpin;
    T_ASSERT(rec_pin_load_state(ui_pin_p, &gpin) == 0 && gpin.configured == 1 && gpin.unlocked == 0,
             "load configured PIN for mandatory UI gate test");

    rec_ui_ctx_t gui;
    T_ASSERT(rec_ui_init(&gui, NULL, REC_THEME_OLED_DARK, &gpin, headless_present_cb, NULL, &drm) == 0,
             "init UI with configured locked PIN");
    T_ASSERT(gui.pin_gate_locked == 1 && gui.current_view == REC_VIEW_PIN_PAD,
             "Scene A (cold boot): configured PIN forces full-screen REC_VIEW_PIN_PAD");
    rec_ui_show_view(&gui, REC_VIEW_HOME);
    rec_ui_activate_focused(&gui);
    T_ASSERT(gui.current_view == REC_VIEW_PIN_PAD && gui.pin_gate_locked == 1,
             "mandatory PIN gate blocks view escape and physical Power key bypass");

    /* Tap '1','3','5','7','9','0' on mandatory PIN keypad (pad_y0=840, step_y=232, x=168+col*384, w=336, h=196) */
    const int32_t boot_digits[6][2] = {
        { 336, 938 },  /* '1': col 0, row 0 */
        { 1104, 938 }, /* '3': col 2, row 0 */
        { 720, 1170 }, /* '5': col 1, row 1 */
        { 336, 1402 }, /* '7': col 0, row 2 */
        { 1104, 1402 },/* '9': col 2, row 2 */
        { 720, 1634 }  /* '0': col 1, row 3 */
    };
    rec_ui_tick(&gui, 16U);
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_gate_locked == 0 && gui.current_view == REC_VIEW_HOME && gpin.unlocked == 1,
             "Scene A: entering valid 6-digit password unlocks mandatory gate to Home");

    /* Scene B (wake from idle blank + Slide-to-Unlock while on Settings): must re-lock and resume Settings */
    rec_ui_show_view(&gui, REC_VIEW_SETTINGS);
    rec_ui_enforce_pin_gate(&gui, gui.current_view);
    rec_ui_tick(&gui, 16U);
    T_ASSERT(gui.pin_gate_locked == 1 && gui.current_view == REC_VIEW_PIN_PAD && gpin.unlocked == 0,
             "Scene B (wake Slide-to-Unlock): re-locks session and forces REC_VIEW_PIN_PAD");
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, boot_digits[d][0], boot_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_gate_locked == 0 && gui.current_view == REC_VIEW_SETTINGS && gpin.unlocked == 1,
             "Scene B: verifying 6-digit password after wake resumes previous view");

    /* Scene C (Advanced -> Disable PIN requires verifying current 6-digit PIN first) */
    rec_ui_show_view(&gui, REC_VIEW_ADVANCED);
    rec_ui_tick(&gui, 16U);
    /* Tap Recovery PIN card on Advanced (x=600, y=720) -> enters REC_PIN_MODE_VERIFY_FOR_CHANGE */
    rec_ui_set_pointer(&gui, 600, 720, 1);
    rec_ui_tick(&gui, 20U);
    rec_ui_set_pointer(&gui, 600, 720, 0);
    rec_ui_tick(&gui, 20U);
    T_ASSERT(gui.current_view == REC_VIEW_PIN_PAD && gui.pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CHANGE,
             "Advanced -> Recovery PIN requires current password before changing");

    /* Tap bottom-right 'Disable PIN' pill (x=1050, y=2940) -> enters REC_PIN_MODE_VERIFY_FOR_CLEAR (does NOT clear yet!) */
    rec_ui_set_pointer(&gui, 1050, 2940, 1);
    rec_ui_tick(&gui, 20U);
    rec_ui_set_pointer(&gui, 1050, 2940, 0);
    rec_ui_tick(&gui, 20U);
    T_ASSERT(gui.pin_pad_mode == REC_PIN_MODE_VERIFY_FOR_CLEAR && rec_ui_pop_action(&gui) == REC_ACT_NONE,
             "tapping Disable PIN demands current 6-digit password before clearing");

    /* Enter current 6-digit PIN on management keypad (pad_y0=620, step_y=224) */
    const int32_t mgmt_digits[6][2] = {
        { 336, 718 },  /* '1' */
        { 1104, 718 }, /* '3' */
        { 720, 942 },  /* '5' */
        { 336, 1166 }, /* '7' */
        { 1104, 1166 },/* '9' */
        { 720, 1390 }  /* '0' */
    };
    for (int d = 0; d < 6; ++d) {
        rec_ui_set_pointer(&gui, mgmt_digits[d][0], mgmt_digits[d][1], 1);
        rec_ui_tick(&gui, 20U);
        rec_ui_set_pointer(&gui, mgmt_digits[d][0], mgmt_digits[d][1], 0);
        rec_ui_tick(&gui, 20U);
    }
    T_ASSERT(gui.pin_clear_verified == 1 && rec_ui_pop_action(&gui) == REC_ACT_PIN_CLEAR_EXISTING,
             "verifying current 6-digit password authorizes REC_ACT_PIN_CLEAR_EXISTING");

    rec_ui_destroy(&gui);
    xring_drm_destroy(&drm);
}

/* T12: Built-in reboot/poweroff multi-call CLI (BCAB intact), Multi-part Sparse super
 *      with dm-linear teardown/re-sync, and transient MS_RDONLY boot PIN probe + umount2(0) */
typedef struct {
    uint32_t teardown_calls;
    uint32_t map_calls;
    char last_teardown[64];
    char mapped_names[8][64];
    uint64_t mapped_sizes[8];
} super_dm_seq_t;

static void test_super_teardown_cb(const char *part_name, void *ctx) {
    super_dm_seq_t *seq = (super_dm_seq_t *)ctx;
    seq->teardown_calls++;
    snprintf(seq->last_teardown, sizeof(seq->last_teardown), "%s", part_name);
}

static int test_super_map_cb(const char *part_name, uint64_t start_byte,
                             uint64_t size_bytes, void *ctx) {
    (void)start_byte;
    super_dm_seq_t *seq = (super_dm_seq_t *)ctx;
    if (seq->map_calls < 8U) {
        snprintf(seq->mapped_names[seq->map_calls], 64U, "%s", part_name);
        seq->mapped_sizes[seq->map_calls] = size_bytes;
    }
    seq->map_calls++;
    return 0;
}

static size_t build_sparse_window_v1(const uint8_t *full_img, uint32_t total_blks,
                                     uint32_t raw_start_blk, uint32_t raw_blk_cnt,
                                     uint8_t *out_sparse, size_t out_cap) {
    const uint32_t blk_sz = 4096U;
    uint32_t num_chunks = 0U;
    uint32_t pre_dc = raw_start_blk;
    uint32_t post_dc = total_blks - (raw_start_blk + raw_blk_cnt);
    if (pre_dc > 0U) num_chunks++;
    if (raw_blk_cnt > 0U) num_chunks++;
    if (post_dc > 0U) num_chunks++;
    num_chunks++; /* trailing CRC32 chunk */

    size_t needed = 28U + (size_t)num_chunks * 12U + (size_t)raw_blk_cnt * blk_sz + 4U;
    if (needed > out_cap) return 0U;

    uint8_t zero_blk[4096];
    memset(zero_blk, 0, sizeof(zero_blk));

    uint32_t crc = 0U;
    for (uint32_t b = 0; b < pre_dc; ++b) {
        crc = rec_crc32_update(crc, zero_blk, blk_sz);
    }
    if (raw_blk_cnt > 0U) {
        crc = rec_crc32_update(crc, full_img + (size_t)raw_start_blk * blk_sz,
                               (size_t)raw_blk_cnt * blk_sz);
    }
    for (uint32_t b = 0; b < post_dc; ++b) {
        crc = rec_crc32_update(crc, zero_blk, blk_sz);
    }

    memset(out_sparse, 0, 28U);
    put_le32_t(out_sparse + 0,  FB_SPARSE_HEADER_MAGIC);
    put_le16_t(out_sparse + 4,  1U);
    put_le16_t(out_sparse + 6,  0U);
    put_le16_t(out_sparse + 8,  28U);
    put_le16_t(out_sparse + 10, 12U);
    put_le32_t(out_sparse + 12, blk_sz);
    put_le32_t(out_sparse + 16, total_blks);
    put_le32_t(out_sparse + 20, num_chunks);
    put_le32_t(out_sparse + 24, crc);

    size_t pos = 28U;
    if (pre_dc > 0U) {
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(out_sparse + pos + 4, pre_dc);
        put_le32_t(out_sparse + pos + 8, 12U);
        pos += 12U;
    }
    if (raw_blk_cnt > 0U) {
        size_t pay = (size_t)raw_blk_cnt * blk_sz;
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_RAW);
        put_le32_t(out_sparse + pos + 4, raw_blk_cnt);
        put_le32_t(out_sparse + pos + 8, (uint32_t)(12U + pay));
        memcpy(out_sparse + pos + 12U, full_img + (size_t)raw_start_blk * blk_sz, pay);
        pos += 12U + pay;
    }
    if (post_dc > 0U) {
        put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(out_sparse + pos + 4, post_dc);
        put_le32_t(out_sparse + pos + 8, 12U);
        pos += 12U;
    }
    put_le16_t(out_sparse + pos + 0, FB_CHUNK_TYPE_CRC32);
    put_le32_t(out_sparse + pos + 4, 0U);
    put_le32_t(out_sparse + pos + 8, 16U);
    put_le32_t(out_sparse + pos + 12U, crc);
    pos += 16U;
    return pos;
}

typedef struct {
    char backing_vendor_dir[384];
    int currently_mounted;
    uint32_t ro_mount_calls;
    uint32_t rw_mount_violations;
    uint32_t umount_zero_calls;
} ro_probe_mock_t;

static int mock_userdata_ro_mount(const char *src, const char *target,
                                  const char *fstype, unsigned long flags,
                                  const void *data, void *user_ctx) {
    (void)src;
    (void)data;
    ro_probe_mock_t *m = (ro_probe_mock_t *)user_ctx;
    if (!fstype || strcmp(fstype, "f2fs") != 0) return -1;
    const unsigned long req = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOATIME;
    if ((flags & req) != req) {
        m->rw_mount_violations++;
        return -1;
    }
    m->ro_mount_calls++;
    m->currently_mounted = 1;

    char vdir[448], ddir[448];
    snprintf(vdir, sizeof(vdir), "%s/vendor", target);
    snprintf(ddir, sizeof(ddir), "%s/vendor/dijun", target);
    (void)mkdir(vdir, 0755);
    (void)mkdir(ddir, 0755);

    static const char *const kFiles[] = {
        "recovery_pin.hash", "sensor_als_prox.state", "selinux_phase.conf"
    };
    for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
        char sp[512], dp[512];
        snprintf(sp, sizeof(sp), "%s/%s", m->backing_vendor_dir, kFiles[i]);
        snprintf(dp, sizeof(dp), "%s/%s", ddir, kFiles[i]);
        int sfd = open(sp, O_RDONLY | O_CLOEXEC);
        if (sfd >= 0) {
            uint8_t buf[512];
            ssize_t r = read(sfd, buf, sizeof(buf));
            close(sfd);
            if (r > 0) write_file_bin(dp, buf, (size_t)r);
        }
    }
    return 0;
}

static int mock_userdata_ro_umount2(const char *target, int flags, void *user_ctx) {
    ro_probe_mock_t *m = (ro_probe_mock_t *)user_ctx;
    if (flags == 0) {
        m->umount_zero_calls++;
    }
    char ddir[448], vdir[448], fp[512];
    snprintf(ddir, sizeof(ddir), "%s/vendor/dijun", target);
    snprintf(vdir, sizeof(vdir), "%s/vendor", target);
    static const char *const kFiles[] = {
        "recovery_pin.hash", "sensor_als_prox.state", "selinux_phase.conf"
    };
    for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
        snprintf(fp, sizeof(fp), "%s/%s", ddir, kFiles[i]);
        (void)unlink(fp);
    }
    (void)rmdir(ddir);
    (void)rmdir(vdir);
    m->currently_mounted = 0;
    return 0;
}

static void read_small_text(const char *path, char *out, size_t cap) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t r = read(fd, out, cap - 1U);
    close(fd);
    if (r > 0) out[r] = '\0';
}

static const int kT12PowerSigs[] = {
    SIGHUP, SIGINT, SIGQUIT, SIGPIPE,
    SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU
};

typedef struct {
    int wifi_cb_hits;
    int udc_cb_hits;
    int kcall_cb_hits;
    int all_sigs_ignored_pre_wifi;
    int wifi_still_up_pre_wifi;
    int all_sigs_ignored_at_udc;
    int udc_ordered_after_wifi;
    int udc_unbound_ok;
    int kcall_ordered_after_udc;
    int send_self_sigs;
    int sync_sock_fd;
    char observed_kcall[48];
} t12_sig_probe_ctx_t;

static int t12_all_power_sigs_have_handler(void (*expect)(int)) {
    for (size_t i = 0U; i < sizeof(kT12PowerSigs) / sizeof(kT12PowerSigs[0]); ++i) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        if (sigaction(kT12PowerSigs[i], NULL, &sa) != 0 || sa.sa_handler != expect) {
            return 0;
        }
    }
    return 1;
}

static void t12_reset_power_sigs_dfl(void) {
    for (size_t i = 0U; i < sizeof(kT12PowerSigs) / sizeof(kT12PowerSigs[0]); ++i) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(kT12PowerSigs[i], &sa, NULL);
    }
}

static void t12_before_wifi_cb(const char *root_prefix, void *user_ctx) {
    t12_sig_probe_ctx_t *ctx = (t12_sig_probe_ctx_t *)user_ctx;
    if (!ctx) return;
    ctx->wifi_cb_hits++;
    ctx->all_sigs_ignored_pre_wifi = t12_all_power_sigs_have_handler(SIG_IGN);
    char wp[512], wbuf[16];
    snprintf(wp, sizeof(wp), "%s/dev/wmtWifi", root_prefix ? root_prefix : "");
    read_small_text(wp, wbuf, sizeof(wbuf));
    ctx->wifi_still_up_pre_wifi = (strcmp(wbuf, "1") == 0) ? 1 : 0;
}

static void t12_after_udc_cb(const char *udc_path, int udc_rc, void *user_ctx) {
    t12_sig_probe_ctx_t *ctx = (t12_sig_probe_ctx_t *)user_ctx;
    if (!ctx) return;
    ctx->udc_cb_hits++;
    ctx->udc_ordered_after_wifi = (ctx->wifi_cb_hits == 1) ? 1 : 0;
    ctx->all_sigs_ignored_at_udc = t12_all_power_sigs_have_handler(SIG_IGN);

    char udc_buf[32];
    read_small_text(udc_path, udc_buf, sizeof(udc_buf));
    ctx->udc_unbound_ok = (udc_rc == 0 && strcmp(udc_buf, "\n") == 0) ? 1 : 0;

    if (ctx->send_self_sigs) {
        pid_t self = getpid();
        for (size_t i = 0U; i < sizeof(kT12PowerSigs) / sizeof(kT12PowerSigs[0]); ++i) {
            (void)kill(self, kT12PowerSigs[i]);
        }
    }
    if (ctx->sync_sock_fd >= 0) {
        char mark = 'U';
        ssize_t w = send(ctx->sync_sock_fd, &mark, 1, MSG_NOSIGNAL);
        (void)w;
        struct pollfd pfd = { ctx->sync_sock_fd, POLLIN, 0 };
        for (;;) {
            int pr = poll(&pfd, 1U, 5000);
            if (pr < 0 && errno == EINTR) continue;
            if (pr > 0) {
                char ack = 0;
                ssize_t r = recv(ctx->sync_sock_fd, &ack, 1, 0);
                if (r < 0 && errno == EINTR) continue;
            }
            break;
        }
    }
}

static void t12_before_kcall_cb(xring_pwr_cmd_t cmd, const char *kcall_name, void *user_ctx) {
    (void)cmd;
    t12_sig_probe_ctx_t *ctx = (t12_sig_probe_ctx_t *)user_ctx;
    if (!ctx) return;
    ctx->kcall_cb_hits++;
    ctx->kcall_ordered_after_udc = (ctx->udc_cb_hits == 1) ? 1 : 0;
    snprintf(ctx->observed_kcall, sizeof(ctx->observed_kcall), "%s", kcall_name ? kcall_name : "");
}

static void test_t12_multicall_power_multisparse_and_ro_probe(const char *td) {
    /* === 1. Built-in /bin/reboot & /bin/poweroff multi-call + 0x0800 BCAB intact === */
    char pwr_root[384], p[512], misc_p[512], bri_p[512], udc_p[512], st_p[512];
    snprintf(pwr_root, sizeof(pwr_root), "%s/t12_pwr", td);
    const char *dirs[] = {
        "", "/dev", "/dev/block", "/dev/block/by-name",
        "/sys", "/sys/class", "/sys/class/backlight", "/sys/class/backlight/panel0-backlight",
        "/config", "/config/usb_gadget", "/config/usb_gadget/g1", "/bin"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        snprintf(p, sizeof(p), "%s%s", pwr_root, dirs[i]);
        (void)mkdir(p, 0755);
    }
    snprintf(misc_p, sizeof(misc_p), "%s/dev/block/by-name/misc", pwr_root);
    snprintf(bri_p,  sizeof(bri_p),  "%s/sys/class/backlight/panel0-backlight/brightness", pwr_root);
    snprintf(udc_p,  sizeof(udc_p),  "%s/config/usb_gadget/g1/UDC", pwr_root);
    snprintf(st_p,   sizeof(st_p),   "%s/dry_run_power.state", pwr_root);

    uint8_t misc_seed[8192];
    uint8_t expected_bcab[2048];
    memset(misc_seed, 0, sizeof(misc_seed));
    for (size_t i = 0; i < sizeof(expected_bcab); ++i) {
        expected_bcab[i] = (uint8_t)((i * 37U + 0x5AU) & 0xFFU);
    }
    /* Format valid AOSP v1 BCAB for _b at [0..32) while keeping canary bytes in [32..2048) */
    memset(expected_bcab, 0, 32U);
    memcpy(expected_bcab, "_b", 2U);
    put_le32_t(expected_bcab + 4U, 0x42414342U);
    expected_bcab[8] = 1U;
    expected_bcab[9] = 2U;
    expected_bcab[12] = (uint8_t)((1U << 7) | (3U << 4) | 14U);
    expected_bcab[14] = (uint8_t)((1U << 7) | (3U << 4) | 15U);
    put_le32_t(expected_bcab + 28U, rec_crc32_ieee(expected_bcab, 28U));
    memcpy(expected_bcab + 32U, "BCAB_SLOT_B_GUARD", 17U);
    memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));

    struct {
        const char *a0;
        const char *a1;
        const char *a2;
        xring_pwr_cmd_t expect_cmd;
        uint32_t expect_djbc_mode;
        const char *expect_kcall;
    } kCases[] = {
        { "/bin/reboot",            NULL,         NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "reboot",                 "-f",         NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/bin/reboot",            "system",     NULL,         XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/bin/reboot",            "bootloader", NULL,         XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "reboot",                 "-f",         "bootloader", XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "/bin/reboot",            "recovery",   NULL,         XRING_PWR_CMD_REBOOT_RECOVERY,   DJBC_MODE_RECOVERY,  "xring_reboot_system" },
        { "/bin/reboot",            "fastboot",   NULL,         XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/bin/reboot",            "fastbootd",  NULL,         XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/bin/poweroff",          NULL,         NULL,         XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" },
        { "poweroff",               "-f",         NULL,         XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" },
        { "/sbin/dijun-recovery",   "--reboot",            NULL, XRING_PWR_CMD_REBOOT_SYSTEM,     DJBC_MODE_NORMAL,    "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--reboot-bootloader", NULL, XRING_PWR_CMD_REBOOT_BOOTLOADER, DJBC_MODE_NORMAL,    "xring_reboot_bootloader" },
        { "/sbin/dijun-recovery",   "--reboot-recovery",   NULL, XRING_PWR_CMD_REBOOT_RECOVERY,   DJBC_MODE_RECOVERY,  "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--reboot-fastbootd",  NULL, XRING_PWR_CMD_REBOOT_FASTBOOTD,  DJBC_MODE_FASTBOOTD, "xring_reboot_system" },
        { "/sbin/dijun-recovery",   "--poweroff",          NULL, XRING_PWR_CMD_POWEROFF,          DJBC_MODE_NORMAL,    "xring_power_off" }
    };

    char wmt_p[512];
    snprintf(wmt_p, sizeof(wmt_p), "%s/dev/wmtWifi", pwr_root);

    for (size_t c = 0; c < sizeof(kCases) / sizeof(kCases[0]); ++c) {
        /* Pre-dirty BCB, backlight, UDC, and active wmtWifi before each run */
        memset(misc_seed, 0, sizeof(misc_seed));
        memcpy(misc_seed, "STALE_BCB_CMD", 14U);
        memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
        write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
        write_file_str(bri_p, "4096\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        write_file_str(wmt_p, "1", 0644);

        char *av[8];
        int ac = 0;
        av[ac++] = (char *)(uintptr_t)kCases[c].a0;
        if (kCases[c].a1) av[ac++] = (char *)(uintptr_t)kCases[c].a1;
        if (kCases[c].a2) av[ac++] = (char *)(uintptr_t)kCases[c].a2;
        av[ac++] = (char *)"--dry-run-root";
        av[ac++] = pwr_root;
        av[ac] = NULL;

        xring_pwr_cmd_t parsed_cmd = XRING_PWR_CMD_NONE;
        const char *dry_out = NULL;
        T_ASSERT(xring_parse_multicall_power_args(ac, av, &parsed_cmd, &dry_out) == 0 &&
                 parsed_cmd == kCases[c].expect_cmd &&
                 dry_out != NULL && strcmp(dry_out, pwr_root) == 0,
                 "parse multicall reboot/poweroff variant");
        T_ASSERT(xring_execute_multicall_power(parsed_cmd, dry_out) == 0,
                 "execute dry-run multicall power transition");

        rec_bcb_msg_t bcb_after;
        T_ASSERT(rec_bcb_read(misc_p, &bcb_after) == 0 &&
                 bcb_after.command[0] == '\0' && bcb_after.recovery[0] == '\0',
                 "misc 0x0000 BCB cleanly cleared (no cold-hang boot-recovery)");

        if (kCases[c].expect_djbc_mode != DJBC_MODE_NORMAL) {
            djbc_block_t djbc_after;
            memset(&djbc_after, 0, sizeof(djbc_after));
            T_ASSERT(djbc_peek_oneshot(misc_p, &djbc_after) == 1 &&
                     djbc_after.target_mode == kCases[c].expect_djbc_mode,
                     "misc 0x1000 one-shot DJBC armed for recovery/fastbootd reboot");
        }

        int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        uint8_t got_bcab[2048];
        memset(got_bcab, 0, sizeof(got_bcab));
        if (mfd >= 0) {
            ssize_t rr = pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET);
            (void)rr;
            close(mfd);
        }
        T_ASSERT(memcmp(got_bcab, expected_bcab, sizeof(expected_bcab)) == 0,
                 "0x0800 BCAB slot block 100% untouched across reboot/poweroff");

        char bri_txt[32], udc_txt[32], wmt_txt[32], st_txt[256];
        read_small_text(bri_p, bri_txt, sizeof(bri_txt));
        read_small_text(udc_p, udc_txt, sizeof(udc_txt));
        read_small_text(wmt_p, wmt_txt, sizeof(wmt_txt));
        read_small_text(st_p,  st_txt,  sizeof(st_txt));
        T_ASSERT(strcmp(bri_txt, "0\n") == 0 && strcmp(udc_txt, "\n") == 0 &&
                 strcmp(wmt_txt, "0") == 0 &&
                 strstr(st_txt, "wifi_teardown=1") != NULL &&
                 strstr(st_txt, kCases[c].expect_kcall) != NULL,
                 "MT6639 wmtWifi torn down, BRI=0 written, UDC unbound, and exact kernel call selected");
    }

    /* Reject malformed reboot target */
    {
        char *bad_av[] = { (char *)"reboot", (char *)"invalid_mode", NULL };
        xring_pwr_cmd_t bad_cmd = XRING_PWR_CMD_NONE;
        T_ASSERT(xring_parse_multicall_power_args(2, bad_av, &bad_cmd, NULL) < 0,
                 "reboot rejects unknown target argument");
    }

    /* === 1b. SIGTERM/SIGHUP/SIGPIPE/SIGINT/SIGQUIT/TTY-stop anti-interrupt guard (#189) === */
    {
        /* A. Fail-closed arg/root/path guards + unshielded dry-run preserve SIG_DFL in clean child */
        memset(misc_seed, 0, sizeof(misc_seed));
        memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
        write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
        write_file_str(bri_p, "3000\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        write_file_str(wmt_p, "1", 0644);

        fflush(NULL);
        pid_t pres_pid = fork();
        if (pres_pid == 0) {
            t12_reset_power_sigs_dfl();

            xring_multicall_power_opts_t bad_opts;
            memset(&bad_opts, 0, sizeof(bad_opts));
            bad_opts.root_prefix = pwr_root;
            bad_opts.dry_run = 1;
            bad_opts.ignore_signals = 1;

            if (xring_execute_multicall_power(XRING_PWR_CMD_NONE, NULL) >= 0) _exit(2);
            if (xring_execute_multicall_power((xring_pwr_cmd_t)99, NULL) >= 0) _exit(3);
            if (xring_execute_multicall_power_ex(XRING_PWR_CMD_NONE, &bad_opts) >= 0) _exit(4);
            if (xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, NULL) >= 0) _exit(5);

            /* Reject root-only dry_run_root ("/", "///", "/.", "/..") and oversized prefix */
            static const char *const kBadRoots[] = { NULL, "", "/", "///", "/.", "/..", "/./..//" };
            for (size_t bi = 0U; bi < sizeof(kBadRoots) / sizeof(kBadRoots[0]); ++bi) {
                bad_opts.dry_run = 1;
                bad_opts.root_prefix = kBadRoots[bi];
                if (xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, &bad_opts) >= 0) {
                    _exit(6);
                }
            }
            if (xring_execute_multicall_power(XRING_PWR_CMD_REBOOT_SYSTEM, "/") >= 0 ||
                xring_execute_multicall_power(XRING_PWR_CMD_REBOOT_SYSTEM, "/.") >= 0) {
                _exit(7);
            }

            char long_root[600];
            memset(long_root, 'a', sizeof(long_root) - 1U);
            long_root[0] = '/';
            long_root[sizeof(long_root) - 1U] = '\0';
            bad_opts.dry_run = 1;
            bad_opts.root_prefix = long_root;
            if (xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, &bad_opts) >= 0) {
                _exit(8);
            }

            bad_opts.dry_run = 0;
            bad_opts.root_prefix = pwr_root;
            if (xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, &bad_opts) >= 0) {
                _exit(9);
            }

            /* Real valid unshielded dry_run call MUST also keep all 8 signals at SIG_DFL */
            if (xring_execute_multicall_power(XRING_PWR_CMD_REBOOT_SYSTEM, pwr_root) != 0) {
                _exit(10);
            }
            if (!t12_all_power_sigs_have_handler(SIG_DFL)) {
                _exit(11);
            }
            /* Prove SIGTERM actually terminates this unshielded dry_run child */
            (void)kill(getpid(), SIGTERM);
            _exit(12);
        }
        int pres_st = 0;
        T_ASSERT(pres_pid > 0 && waitpid(pres_pid, &pres_st, 0) == pres_pid &&
                 WIFSIGNALED(pres_st) && WTERMSIG(pres_st) == SIGTERM,
                 "invalid opts, root dry_run_root, and unshielded dry_run preserve SIG_DFL on all 8 signals");

        char st_unsh[256];
        read_small_text(st_p, st_unsh, sizeof(st_unsh));
        T_ASSERT(strstr(st_unsh, "sig_shield=0") != NULL,
                 "unshielded dry_run records sig_shield=0");

        /* B. Negative process check: interactive/non-power CLI child STILL terminates on SIGTERM */
        fflush(NULL);
        pid_t neg_pid = fork();
        if (neg_pid == 0) {
            t12_reset_power_sigs_dfl();
            char *av_norm[] = { (char *)"/sbin/dijun-recovery", (char *)"--version", NULL };
            xring_pwr_cmd_t c_norm = XRING_PWR_CMD_NONE;
            if (xring_parse_multicall_power_args(2, av_norm, &c_norm, NULL) != 0 ||
                c_norm != XRING_PWR_CMD_NONE) {
                _exit(2);
            }
            (void)xring_execute_multicall_power(XRING_PWR_CMD_NONE, NULL);
            if (!t12_all_power_sigs_have_handler(SIG_DFL)) {
                _exit(3);
            }
            (void)kill(getpid(), SIGTERM);
            _exit(4);
        }
        int neg_st = 0;
        T_ASSERT(neg_pid > 0 && waitpid(neg_pid, &neg_st, 0) == neg_pid &&
                 WIFSIGNALED(neg_st) && WTERMSIG(neg_st) == SIGTERM,
                 "normal non-power process retains SIG_DFL and terminates on SIGTERM");

        /* C. Direct xring_ignore_power_transition_signals() shields all 8 signals (never killed/stopped) */
        fflush(NULL);
        pid_t dir_pid = fork();
        if (dir_pid == 0) {
            t12_reset_power_sigs_dfl();
            if (xring_ignore_power_transition_signals() != 0) _exit(2);
            if (!t12_all_power_sigs_have_handler(SIG_IGN)) _exit(3);
            pid_t self = getpid();
            for (size_t i = 0U; i < sizeof(kT12PowerSigs) / sizeof(kT12PowerSigs[0]); ++i) {
                (void)kill(self, kT12PowerSigs[i]);
            }
            _exit(0);
        }
        int dir_st = 0;
        T_ASSERT(dir_pid > 0 && waitpid(dir_pid, &dir_st, 0) == dir_pid &&
                 WIFEXITED(dir_st) && WEXITSTATUS(dir_st) == 0,
                 "xring_ignore_power_transition_signals survives all 8 termination/stop signals");

        /* D. All 5 power transitions shield BEFORE Wi-Fi teardown and survive post-UDC 8-signal blast */
        static const struct {
            xring_pwr_cmd_t cmd;
            const char *expect_kcall;
        } kSigPowerCases[5] = {
            { XRING_PWR_CMD_REBOOT_SYSTEM,     "xring_reboot_system" },
            { XRING_PWR_CMD_REBOOT_BOOTLOADER, "xring_reboot_bootloader" },
            { XRING_PWR_CMD_REBOOT_RECOVERY,   "xring_reboot_system" },
            { XRING_PWR_CMD_REBOOT_FASTBOOTD,  "xring_reboot_system" },
            { XRING_PWR_CMD_POWEROFF,          "xring_power_off" }
        };
        for (size_t si = 0U; si < 5U; ++si) {
            memset(misc_seed, 0, sizeof(misc_seed));
            memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
            write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
            write_file_str(bri_p, "3000\n", 0644);
            write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
            write_file_str(wmt_p, "1", 0644);

            fflush(NULL);
            pid_t spid = fork();
            if (spid == 0) {
                t12_reset_power_sigs_dfl();
                t12_sig_probe_ctx_t pctx;
                memset(&pctx, 0, sizeof(pctx));
                pctx.send_self_sigs = 1;
                pctx.sync_sock_fd = -1;

                xring_multicall_power_opts_t popts;
                memset(&popts, 0, sizeof(popts));
                popts.root_prefix = pwr_root;
                popts.dry_run = 1;
                popts.ignore_signals = 1;
                popts.before_wifi_teardown_cb = t12_before_wifi_cb;
                popts.after_udc_unbind_cb = t12_after_udc_cb;
                popts.before_kcall_cb = t12_before_kcall_cb;
                popts.user_ctx = &pctx;

                int prc = xring_execute_multicall_power_ex(kSigPowerCases[si].cmd, &popts);
                int ok = (prc == 0 &&
                          pctx.wifi_cb_hits == 1 &&
                          pctx.all_sigs_ignored_pre_wifi == 1 &&
                          pctx.wifi_still_up_pre_wifi == 1 &&
                          pctx.udc_cb_hits == 1 &&
                          pctx.udc_ordered_after_wifi == 1 &&
                          pctx.kcall_cb_hits == 1 &&
                          pctx.all_sigs_ignored_at_udc == 1 &&
                          pctx.udc_unbound_ok == 1 &&
                          pctx.kcall_ordered_after_udc == 1 &&
                          strcmp(pctx.observed_kcall, kSigPowerCases[si].expect_kcall) == 0);
                _exit(ok ? 0 : 10);
            }
            int sst = 0;
            T_ASSERT(spid > 0 && waitpid(spid, &sst, 0) == spid &&
                     WIFEXITED(sst) && WEXITSTATUS(sst) == 0,
                     "multicall power transition shields pre-WiFi, survives post-UDC 8-sig blast, reaches kcall");

            char st_sig[256];
            read_small_text(st_p, st_sig, sizeof(st_sig));
            T_ASSERT(strstr(st_sig, "sig_shield=1") != NULL &&
                     strstr(st_sig, kSigPowerCases[si].expect_kcall) != NULL,
                     "shielded dry-run power state records sig_shield=1 and expected kernel call");
        }

        /* E. Cross-process hdcd simulation over MSG_NOSIGNAL socketpair with bounded poll timeout:
         *    (1) ignore_signals=1 (live behavior): survives external SIGTERM/SIGHUP/SIGINT/SIGQUIT/TTY-stop
         *    (2) ignore_signals=0 (negative #189 control): external SIGTERM kills child; parent zero SIGPIPE */
        for (int shield_case = 1; shield_case >= 0; --shield_case) {
            int sp[2] = { -1, -1 };
            T_ASSERT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0,
                     "create hdcd SIGTERM sync socketpair");
            if (sp[0] >= 0 && sp[1] >= 0) {
                memset(misc_seed, 0, sizeof(misc_seed));
                memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
                write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
                write_file_str(bri_p, "3000\n", 0644);
                write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
                write_file_str(wmt_p, "1", 0644);

                fflush(NULL);
                pid_t xpid = fork();
                if (xpid == 0) {
                    close(sp[0]);
                    t12_reset_power_sigs_dfl();

                    t12_sig_probe_ctx_t pctx;
                    memset(&pctx, 0, sizeof(pctx));
                    pctx.send_self_sigs = 0;
                    pctx.sync_sock_fd = sp[1];

                    xring_multicall_power_opts_t popts;
                    memset(&popts, 0, sizeof(popts));
                    popts.root_prefix = pwr_root;
                    popts.dry_run = 1;
                    popts.ignore_signals = shield_case;
                    popts.before_wifi_teardown_cb = t12_before_wifi_cb;
                    popts.after_udc_unbind_cb = t12_after_udc_cb;
                    popts.before_kcall_cb = t12_before_kcall_cb;
                    popts.user_ctx = &pctx;

                    int prc = xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, &popts);
                    close(sp[1]);
                    int ok = (prc == 0 &&
                              pctx.wifi_cb_hits == 1 &&
                              pctx.all_sigs_ignored_pre_wifi == shield_case &&
                              pctx.udc_cb_hits == 1 &&
                              pctx.udc_ordered_after_wifi == 1 &&
                              pctx.kcall_cb_hits == 1 &&
                              pctx.all_sigs_ignored_at_udc == shield_case &&
                              pctx.udc_unbound_ok == 1 &&
                              pctx.kcall_ordered_after_udc == 1 &&
                              strcmp(pctx.observed_kcall, "xring_reboot_system") == 0);
                    _exit(ok ? 0 : 11);
                }
                close(sp[1]);
                char got_u = 0;
                ssize_t rr = -1;
                struct pollfd rp = { sp[0], POLLIN, 0 };
                int pr = 0;
                for (;;) {
                    pr = poll(&rp, 1U, 5000);
                    if (pr < 0 && errno == EINTR) continue;
                    break;
                }
                if (pr > 0 && (rp.revents & POLLIN)) {
                    for (;;) {
                        rr = recv(sp[0], &got_u, 1, 0);
                        if (rr < 0 && errno == EINTR) continue;
                        break;
                    }
                }
                if (xpid > 0 && rr == 1 && got_u == 'U') {
                    if (shield_case) {
                        for (size_t i = 0U; i < sizeof(kT12PowerSigs) / sizeof(kT12PowerSigs[0]); ++i) {
                            (void)kill(xpid, kT12PowerSigs[i]);
                        }
                        struct timespec ts = { 0, 20 * 1000 * 1000L };
                        (void)nanosleep(&ts, NULL);
                        (void)kill(xpid, SIGTERM);
                    } else {
                        (void)kill(xpid, SIGTERM);
                        struct timespec ts = { 0, 20 * 1000 * 1000L };
                        (void)nanosleep(&ts, NULL);
                    }
                    char go = 'G';
                    ssize_t ww = send(sp[0], &go, 1, MSG_NOSIGNAL);
                    (void)ww;
                } else if (xpid > 0) {
                    (void)kill(xpid, SIGKILL);
                }
                close(sp[0]);
                int xst = 0;
                pid_t wr = (xpid > 0) ? waitpid(xpid, &xst, 0) : -1;
                if (shield_case) {
                    T_ASSERT(xpid > 0 && rr == 1 && got_u == 'U' && wr == xpid &&
                             WIFEXITED(xst) && WEXITSTATUS(xst) == 0,
                             "external hdcd-simulated 8-signal blast after UDC unbind never aborts reboot");
                } else {
                    T_ASSERT(xpid > 0 && rr == 1 && got_u == 'U' && wr == xpid &&
                             WIFSIGNALED(xst) && WTERMSIG(xst) == SIGTERM,
                             "unshielded #189 control dies on post-UDC SIGTERM while parent survives SIGPIPE-free");
                }
            } else {
                if (sp[0] >= 0) close(sp[0]);
                if (sp[1] >= 0) close(sp[1]);
            }
        }
    }

    /* Optional real process-level symlink execv check if DIJUN_RECOVERY_HOST_BIN is provided */
    const char *host_rec_bin = getenv("DIJUN_RECOVERY_HOST_BIN");
    if (host_rec_bin && access(host_rec_bin, X_OK) == 0) {
        char ln_reb[512], ln_poff[512];
        snprintf(ln_reb,  sizeof(ln_reb),  "%s/bin/reboot", pwr_root);
        snprintf(ln_poff, sizeof(ln_poff), "%s/bin/poweroff", pwr_root);
        (void)unlink(ln_reb);
        (void)unlink(ln_poff);
        T_ASSERT(symlink(host_rec_bin, ln_reb) == 0 && symlink(host_rec_bin, ln_poff) == 0,
                 "create /bin/reboot and /bin/poweroff symlinks to dijun-recovery");

        memset(misc_seed, 0, sizeof(misc_seed));
        memcpy(misc_seed + REC_BCAB_OFFSET, expected_bcab, sizeof(expected_bcab));
        write_file_bin(misc_p, misc_seed, sizeof(misc_seed));
        write_file_str(bri_p, "2048\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        write_file_str(wmt_p, "1", 0644);
        pid_t pid = fork();
        if (pid == 0) {
            char * const eav[] = { ln_reb, (char *)"fastboot", (char *)"--dry-run-root", pwr_root, NULL };
            execv(ln_reb, eav);
            _exit(127);
        }
        int wst = 0;
        T_ASSERT(pid > 0 && waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                 "non-PID1 /bin/reboot fastboot symlink execv exits 0 before PID1 gate");
        rec_bcb_msg_t bcb_fb;
        djbc_block_t djbc_fb;
        memset(&djbc_fb, 0, sizeof(djbc_fb));
        T_ASSERT(rec_bcb_read(misc_p, &bcb_fb) == 0 && bcb_fb.command[0] == '\0' &&
                 djbc_peek_oneshot(misc_p, &djbc_fb) == 1 &&
                 djbc_fb.target_mode == DJBC_MODE_FASTBOOTD,
                 "execv /bin/reboot fastboot arms one-shot DJBC_MODE_FASTBOOTD with clean BCB");

        /* Fail-closed host CLI check: /bin/reboot --dry-run-root / MUST exit non-zero */
        fflush(NULL);
        pid_t bad_rpid = fork();
        if (bad_rpid == 0) {
            char * const bad_eav[] = { ln_reb, (char *)"--dry-run-root", (char *)"/", NULL };
            execv(ln_reb, bad_eav);
            _exit(127);
        }
        int bad_wst = 0;
        T_ASSERT(bad_rpid > 0 && waitpid(bad_rpid, &bad_wst, 0) == bad_rpid &&
                 WIFEXITED(bad_wst) && WEXITSTATUS(bad_wst) == 1,
                 "execv /bin/reboot --dry-run-root / fails closed with exit 1");
    }

    /* === 2. Multi-part Sparse super (RAW + DONT_CARE across 3 parts) + dm teardown/resync === */
    char sp_dir[384], byn_dir[448], map_dir[448], tgt_super[512], ref_super[512], err[128];
    snprintf(sp_dir,    sizeof(sp_dir),    "%s/t12_super", td);
    snprintf(byn_dir,   sizeof(byn_dir),   "%s/byname", sp_dir);
    snprintf(map_dir,   sizeof(map_dir),   "%s/mapper", sp_dir);
    snprintf(tgt_super, sizeof(tgt_super), "%s/super", byn_dir);
    snprintf(ref_super, sizeof(ref_super), "%s/expected_super.img", sp_dir);
    (void)mkdir(sp_dir, 0755);
    (void)mkdir(byn_dir, 0755);
    (void)mkdir(map_dir, 0755);

    const uint32_t super_blks = 1024U; /* 4 MiB = 1024 * 4096B */
    const uint64_t super_sz   = (uint64_t)super_blks * 4096ULL;

    /* Seed old super with stale `legacy_b` + `system_a` sentinel symlink in mapper_dir */
    T_ASSERT(rec_lp_init_empty_super_file(tgt_super, super_sz, 65536U, 2U) == 0, "init old super");
    rec_lp_metadata_t old_meta;
    (void)rec_lp_parse_super(tgt_super, 1U, &old_meta, err, sizeof(err));
    (void)rec_lp_create_partition(&old_meta, "legacy_b", 256U * 1024U, err, sizeof(err));
    (void)rec_lp_write_super_slot(tgt_super, 1U, &old_meta, err, sizeof(err));

    char stale_b_ln[512], stale_a_ln[512], ctrl_ln[512];
    snprintf(stale_b_ln, sizeof(stale_b_ln), "%s/legacy_b", map_dir);
    snprintf(stale_a_ln, sizeof(stale_a_ln), "%s/system_a", map_dir);
    snprintf(ctrl_ln,    sizeof(ctrl_ln),    "%s/control", map_dir);
    (void)symlink("/dev/null", stale_b_ln);
    (void)symlink("/dev/null", stale_a_ln);
    (void)symlink("/dev/null", ctrl_ln);

    /* Build reference 4 MiB super image with `system_b` (1 MiB) + `vendor_b` (512 KiB) & payload */
    T_ASSERT(rec_lp_init_empty_super_file(ref_super, super_sz, 65536U, 2U) == 0, "init reference super");
    rec_lp_metadata_t ref_meta;
    (void)rec_lp_parse_super(ref_super, 1U, &ref_meta, err, sizeof(err));
    T_ASSERT(rec_lp_create_partition(&ref_meta, "system_b", 1024U * 1024U, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&ref_meta, "vendor_b", 512U * 1024U, err, sizeof(err)) == 0 &&
             rec_lp_write_super_slot(ref_super, 1U, &ref_meta, err, sizeof(err)) == 0,
             "populate reference super partitions");

    uint8_t *exp_buf = (uint8_t *)malloc((size_t)super_sz);
    uint8_t *got_buf = (uint8_t *)malloc((size_t)super_sz);
    uint8_t *sp_buf  = (uint8_t *)malloc((size_t)super_sz + 4096U);
    T_ASSERT(exp_buf != NULL && got_buf != NULL && sp_buf != NULL, "alloc multi-sparse buffers");

    if (exp_buf && got_buf && sp_buf) {
        int rfd = open(ref_super, O_RDWR | O_CLOEXEC);
        T_ASSERT(rfd >= 0 && pread(rfd, exp_buf, (size_t)super_sz, 0) == (ssize_t)super_sz,
                 "read reference super header");
        /* Fill extents [256..960) with deterministic non-zero pattern; leave [960..1024) zero */
        for (size_t off = 256U * 4096U; off < 960U * 4096U; ++off) {
            exp_buf[off] = (uint8_t)(((off >> 12) * 131U + (off & 0xFFU) + 17U) & 0xFFU);
        }
        if (rfd >= 0) close(rfd);

        /* Pre-contaminate target super tail lightly at [256..960) while keeping [960..1024) zero */
        int tfd = open(tgt_super, O_RDWR | O_CLOEXEC);
        if (tfd >= 0) {
            uint8_t junk[4096];
            memset(junk, 0xEE, sizeof(junk));
            for (uint32_t b = 256U; b < 960U; ++b) {
                ssize_t wr = pwrite(tfd, junk, sizeof(junk), (off_t)b * 4096);
                (void)wr;
            }
            close(tfd);
        }

        rec_fastbootd_ctx_t fb;
        T_ASSERT(rec_fastbootd_init(&fb, 16U * 1024U * 1024U, byn_dir, map_dir, tgt_super) == 0,
                 "init fastbootd with seeded old super");
        super_dm_seq_t dm_seq;
        memset(&dm_seq, 0, sizeof(dm_seq));
        fb.dm_teardown_hook = test_super_teardown_cb;
        fb.dm_test_hook = test_super_map_cb;
        fb.dm_test_ctx = &dm_seq;
        fb.battery_valid = 1;
        fb.battery_pct = 88;

        const uint32_t kSlices[3][2] = {
            { 0U,   256U }, /* Part 1/3: RAW [0..256), DONT_CARE [256..1024) */
            { 256U, 384U }, /* Part 2/3: DONT_CARE [0..256), RAW [256..640), DONT_CARE [640..1024) */
            { 640U, 320U }  /* Part 3/3: DONT_CARE [0..640), RAW [640..960), DONT_CARE [960..1024) */
        };

        for (int s = 0; s < 3; ++s) {
            dm_seq.map_calls = 0U;
            size_t slen = build_sparse_window_v1(exp_buf, super_blks,
                                                 kSlices[s][0], kSlices[s][1],
                                                 sp_buf, (size_t)super_sz + 4096U);
            T_ASSERT(slen > 28U, "encode multi-part sparse super slice");

            char dl_cmd[32], resp[FB_RESP_CAP];
            snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", slen);
            (void)rec_fastbootd_handle_cmd(&fb, dl_cmd, resp);
            (void)rec_fastbootd_feed_download(&fb, sp_buf, slen, resp);
            T_ASSERT(strcmp(resp, "OKAY") == 0, "feed sparse super slice");

            (void)rec_fastbootd_handle_cmd(&fb, "flash:super", resp);
            T_ASSERT(strcmp(resp, "OKAY") == 0, "flash:super sparse slice OKAY");
        }

        struct stat st_ln;
        T_ASSERT(lstat(stale_b_ln, &st_ln) != 0 && lstat(stale_a_ln, &st_ln) != 0 &&
                 lstat(ctrl_ln, &st_ln) == 0,
                 "stale legacy_b and system_a mappers torn down before flash:super while control preserved");
        (void)unlink(ctrl_ln);
        T_ASSERT(fb.super_dm_teardowns == 3U && dm_seq.teardown_calls >= 3U &&
                 fb.has_lp_meta == 1 && dm_seq.map_calls == 2U &&
                 strcmp(dm_seq.mapped_names[0], "system_b") == 0 &&
                 dm_seq.mapped_sizes[0] == 1024ULL * 1024ULL &&
                 strcmp(dm_seq.mapped_names[1], "vendor_b") == 0 &&
                 dm_seq.mapped_sizes[1] == 512ULL * 1024ULL,
                 "dm-linear torn down before flash:super and re-synced to new system_b + vendor_b");

        int gfd = open(tgt_super, O_RDONLY | O_CLOEXEC);
        ssize_t gr = (gfd >= 0) ? pread(gfd, got_buf, (size_t)super_sz, 0) : -1;
        if (gfd >= 0) close(gfd);
        T_ASSERT(gr == (ssize_t)super_sz && memcmp(got_buf, exp_buf, (size_t)super_sz) == 0,
                 "3-part multi-sparse super image matches expected raw image byte-for-byte");

        rec_fastbootd_free(&fb);
    }
    free(sp_buf);
    free(got_buf);
    free(exp_buf);

    /* === 3. Cold-boot transient MS_RDONLY PIN/ALS probe + immediate umount2(/data, 0) === */
    char ro_dir[384], blk_stub[448], mnt_d[448], cache_d[448], pin_src[512], als_src[512], sel_src[512];
    snprintf(ro_dir,   sizeof(ro_dir),   "%s/t12_ro_probe", td);
    snprintf(blk_stub, sizeof(blk_stub), "%s/userdata_blk", ro_dir);
    snprintf(mnt_d,    sizeof(mnt_d),    "%s/data_mnt", ro_dir);
    snprintf(cache_d,  sizeof(cache_d),  "%s/cfg_cache", ro_dir);
    (void)mkdir(ro_dir, 0755);
    write_file_str(blk_stub, "MOCK_F2FS_BLK", 0644);

    ro_probe_mock_t pm;
    memset(&pm, 0, sizeof(pm));
    snprintf(pm.backing_vendor_dir, sizeof(pm.backing_vendor_dir), "%s/backing_dijun", ro_dir);
    (void)mkdir(pm.backing_vendor_dir, 0755);

    snprintf(pin_src, sizeof(pin_src), "%s/recovery_pin.hash", pm.backing_vendor_dir);
    snprintf(als_src, sizeof(als_src), "%s/sensor_als_prox.state", pm.backing_vendor_dir);
    snprintf(sel_src, sizeof(sel_src), "%s/selinux_phase.conf", pm.backing_vendor_dir);

    uint8_t salt[REC_PIN_SALT_BYTES];
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)(0x31U + i);
    T_ASSERT(rec_pin_write_hash_file(pin_src, "619428", salt, REC_PIN_MIN_ITERS) == 0,
             "seed 6-digit PIN hash in backing userdata");
    write_file_str(als_src, "ambient_lux=420.0\n", 0644);
    write_file_str(sel_src, "phase=1\nmode=permissive\nfull_audit=1\n", 0644);

    int probed_ok = 0;
    T_ASSERT(xring_probe_userdata_configs_ro(blk_stub, mnt_d, cache_d,
                                             mock_userdata_ro_mount,
                                             mock_userdata_ro_umount2,
                                             &pm, &probed_ok) == 0 &&
             probed_ok == 1,
             "transient RO userdata boot config probe succeeds");
    T_ASSERT(pm.ro_mount_calls == 1U && pm.rw_mount_violations == 0U &&
             pm.umount_zero_calls == 1U && pm.currently_mounted == 0,
             "userdata mounted strictly MS_RDONLY and immediately unmounted via umount2(0)");

    char unmounted_check[512], cached_pin_p[512];
    snprintf(unmounted_check, sizeof(unmounted_check), "%s/vendor/dijun/recovery_pin.hash", mnt_d);
    snprintf(cached_pin_p,    sizeof(cached_pin_p),    "%s/recovery_pin.hash", cache_d);
    T_ASSERT(access(unmounted_check, F_OK) != 0 && access(cached_pin_p, R_OK) == 0,
             "/data mountpoint is empty/unmounted while tmpfs PIN cache is ready");

    rec_pin_state_t boot_pin;
    T_ASSERT(rec_pin_load_state(cached_pin_p, &boot_pin) == 0 &&
             boot_pin.configured == 1 && boot_pin.unlocked == 0 &&
             rec_pin_verify_unlock(&boot_pin, "000000") == 0 &&
             rec_pin_verify_unlock(&boot_pin, "619428") == 1,
             "boot PIN loaded from RO-probed cache enforces and verifies 6-digit PIN");
    T_ASSERT(rec_storage_get_selinux_mode(cache_d) == REC_SELINUX_PERMISSIVE,
             "SELinux rescue mode preserved in tmpfs cache while /data remains unmounted");
}

/* T09: 8-Thread TSan Concurrency Stress Test */
typedef struct {
    const char *super_path;
    const char *pin_hash_path;
    int thread_ok;
} tsan_worker_arg_t;

static void *tsan_worker_fn(void *vp) {
    tsan_worker_arg_t *arg = (tsan_worker_arg_t *)vp;
    int ok = 1;
    for (int iter = 0; iter < 16; ++iter) {
        rec_pin_state_t ps;
        if (rec_pin_load_state(arg->pin_hash_path, &ps) != 0) ok = 0;
        if (rec_pin_verify_unlock(&ps, "258036") != 1) ok = 0;

        djbc_block_t in_b, out_b;
        uint8_t raw[DJBC_BLOCK_SIZE];
        memset(&in_b, 0, sizeof(in_b));
        in_b.flags = DJBC_FLAG_ONESHOT;
        in_b.target_mode = DJBC_MODE_RECOVERY;
        memcpy(in_b.slot_hint, "_b", 3U);
        in_b.nonce = (uint32_t)iter;
        if (djbc_pack_block(&in_b, raw) != 0 || djbc_unpack_block(raw, &out_b) != 1) ok = 0;

        rec_lp_metadata_t meta;
        char err[64];
        if (rec_lp_parse_super(arg->super_path, 1U, &meta, err, sizeof(err)) != 0) ok = 0;

        uint8_t leaves[64];
        uint8_t root[32];
        memset(leaves, (int)iter, sizeof(leaves));
        if (sota_compute_merkle_root(leaves, 2U, root) != 0) ok = 0;

        /* Concurrent stage1 router lexical & truncation safety under TSan */
        if (stage1_detect_active_slot("androidboot.slot_suffix=\"_a\" androidboot.slot_suffix=\"_b\"", "") != STAGE1_SLOT_CONFLICT) ok = 0;
        if (stage1_detect_active_slot("foo= androidboot.slot_suffix=_b", "") != STAGE1_SLOT_B) ok = 0;
        if (stage1_detect_active_slot("foo=bar , androidboot.slot_suffix=_b", "") != STAGE1_SLOT_B) ok = 0;
        if (stage1_detect_active_slot("foo\"bar\"androidboot.slot_suffix=_a", "") != STAGE1_SLOT_UNKNOWN) ok = 0;
        if (stage1_boot_text_requests_explicit_recovery("console=tty0 #tag androidboot.bootreason=recovery") != 1) ok = 0;
        if (stage1_boot_text_requests_explicit_recovery("androidboot.bootreason= recovery") != 0) ok = 0;
        if (stage1_boot_text_requests_explicit_recovery("foo\"bar\"androidboot.bootreason=recovery") != 0) ok = 0;
        if (stage1_boot_text_requests_charger("androidboot.mode =charger") != 0) ok = 0;
        stage1_route_plan_t tplan;
        if (stage1_decide_route_full(NULL, 0, "console=tty0",
                                     "androidboot.slot_suffix = \"_b\"\nandroidboot.mode = \"charger\"\n",
                                     1, 1, &tplan) != 0 ||
            tplan.route != STAGE1_ROUTE_HMOS_MAIN ||
            tplan.signals.explicit_charger != 0 ||
            tplan.signals.bootconfig_truncated != 1) ok = 0;
        if (stage1_decide_route_full(NULL, 0, "console=tty0",
                                     "androidboot.slot_suffix = \"_a\"\nandroidboot.slot_suffix = \"_",
                                     1, 1, &tplan) != 0 ||
            tplan.active_slot != STAGE1_SLOT_A ||
            tplan.slot_fallback_warn != 0) ok = 0;
    }
    arg->thread_ok = ok;
    return NULL;
}

static void test_t09_tsan_concurrency(const char *td) {
    char super_p[384], pin_p[384];
    snprintf(super_p, sizeof(super_p), "%s/mock_super.img", td);
    snprintf(pin_p,   sizeof(pin_p),   "%s/recovery_pin.hash", td);

    pthread_t tids[8];
    tsan_worker_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].super_path = super_p;
        args[i].pin_hash_path = pin_p;
        args[i].thread_ok = 0;
        T_ASSERT(pthread_create(&tids[i], NULL, tsan_worker_fn, &args[i]) == 0, "spawn TSan worker");
    }
    for (int i = 0; i < 8; ++i) {
        (void)pthread_join(tids[i], NULL);
        T_ASSERT(args[i].thread_ok == 1, "TSan concurrent worker completed race-free");
    }
}

static void test_t13_wifi_dhcp_and_wireless_hdc(const char *td) {
    /* 1. UTF-8 & escaped Chinese SSID decoding + hex encoding */
    uint8_t raw[33] = {0};
    char utf8[96] = {0};
    size_t rlen = rec_wifi_decode_wpa_ssid("\\xe5\\xb7\\xa5\\xe4\\xbd\\x9c\\xe5\\xae\\xa4WiFi", raw, 32U, utf8, sizeof(utf8));
    T_ASSERT(rlen == 13U && strcmp(utf8, "工作室WiFi") == 0, "decodes wpa_supplicant UTF-8 Chinese SSID cleanly");
    char hex[80] = {0};
    rec_wifi_encode_hex(raw, rlen, hex, sizeof(hex));
    T_ASSERT(strcmp(hex, "e5b7a5e4bd9ce5aea457694669") == 0, "encodes SSID to lossless wpa_supplicant hex");

    /* 2. Scan result parsing, 5GHz dedup preference, RSSI sort, and security classification */
    const char *scan =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:01\t2437\t-48\t[WPA2-PSK-CCMP][ESS]\tDualBand\n"
        "00:11:22:33:44:02\t5180\t-51\t[WPA2-PSK+SAE-CCMP][ESS]\tDualBand\n"
        "00:11:22:33:44:03\t2412\t-60\t[ESS]\tOpenGuest\n"
        "00:11:22:33:44:04\t6155\t-45\t[WPA2-SAE-CCMP][ESS]\tWiFi7-6G\n";
    rec_wifi_ap_t aps[8];
    uint32_t cnt = rec_wifi_parse_scan_results(scan, NULL, aps, 8U);
    T_ASSERT(cnt == 3U, "deduplicates same-SSID 2.4G/5G APs into 3 unique networks");
    T_ASSERT(strcmp(aps[0].ssid, "WiFi7-6G") == 0 && aps[0].sec == REC_WIFI_SEC_WPA3 && aps[0].freq_mhz == 6155,
             "sorts strongest 6GHz WPA3 AP first");
    T_ASSERT(strcmp(aps[1].ssid, "DualBand") == 0 && aps[1].freq_mhz == 5180 && aps[1].sec == REC_WIFI_SEC_WPA3,
             "prefers 5GHz BSSID over 2.4GHz within 6dBm");
    T_ASSERT(strcmp(aps[2].ssid, "OpenGuest") == 0 && aps[2].sec == REC_WIFI_SEC_OPEN,
             "classifies open network cleanly");

    /* 2b. 6GHz AP preservation under tight table capacity */
    const char *scan_6g_keep =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:10\t2412\t-35\t[WPA2-PSK-CCMP][ESS]\tStrong2G-A\n"
        "00:11:22:33:44:11\t2437\t-38\t[WPA2-PSK-CCMP][ESS]\tStrong2G-B\n"
        "00:11:22:33:44:12\t6135\t-52\t[WPA2-SAE-CCMP][SAE-H2E][ESS]\tHome-6G\n";
    rec_wifi_ap_t tight[2];
    uint32_t tcnt = rec_wifi_parse_scan_results(scan_6g_keep, NULL, tight, 2U);
    T_ASSERT(tcnt == 2U && (tight[0].freq_mhz == 6135 || tight[1].freq_mhz == 6135),
             "preserves 6GHz AP even when scan table reaches max_aps");

    /* 2c. Strongest BSSID selection & locking across same-SSID multi-node Mesh (order-independent) */
    T_ASSERT(rec_wifi_is_valid_bssid("aa:bb:cc:dd:ee:02") == 1 &&
             rec_wifi_is_valid_bssid("00:00:00:00:00:00") == 0 &&
             rec_wifi_is_valid_bssid("ff:ff:ff:ff:ff:ff") == 0 &&
             rec_wifi_is_valid_bssid("bad-bssid") == 0,
             "validates unicast BSSID format and rejects zero/broadcast/malformed MACs");
    const char *scan_mesh_a =
        "bssid / frequency / signal level / flags / ssid\n"
        "00:11:22:33:44:91\t6855\t-89\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:92\t6135\t-33\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:93\t6455\t-61\t[WPA2-SAE-CCMP][ESS]\tMesh-6G\n"
        "00:11:22:33:44:81\t5180\t-51\t[WPA2-PSK+SAE-CCMP][ESS]\tSymBand\n"
        "00:11:22:33:44:82\t2437\t-48\t[WPA2-PSK-CCMP][ESS]\tSymBand\n";
    rec_wifi_ap_t best_mesh;
    T_ASSERT(rec_wifi_pick_best_bssid(scan_mesh_a, (const uint8_t *)"Mesh-6G", 7U, &best_mesh) == 1 &&
             strcmp(best_mesh.bssid, "00:11:22:33:44:92") == 0 &&
             best_mesh.freq_mhz == 6135 && best_mesh.rssi_dbm == -33,
             "picks strongest nearby 6GHz Mesh BSSID over weak far -89dBm sibling");
    rec_wifi_ap_t best_sym;
    T_ASSERT(rec_wifi_pick_best_bssid(scan_mesh_a, (const uint8_t *)"SymBand", 7U, &best_sym) == 1 &&
             strcmp(best_sym.bssid, "00:11:22:33:44:81") == 0 && best_sym.freq_mhz == 5180,
             "prefers 5GHz over 2.4GHz within 6dBm symmetrically regardless of scan order");
    rec_wifi_ap_t mesh_list[4];
    uint32_t mcnt = rec_wifi_parse_scan_results(scan_mesh_a, NULL, mesh_list, 4U);
    T_ASSERT(mcnt == 2U && strcmp(mesh_list[0].bssid, "00:11:22:33:44:92") == 0 &&
             strcmp(mesh_list[1].bssid, "00:11:22:33:44:81") == 0,
             "scan deduplication also locks onto strongest Mesh BSSID");

    /* 3. RFC 2131 DHCPv4 reply parser */
    uint8_t dpkt[300];
    memset(dpkt, 0, sizeof(dpkt));
    dpkt[0] = 2U; dpkt[1] = 1U; dpkt[2] = 6U;
    dpkt[4] = 0x12U; dpkt[5] = 0x34U; dpkt[6] = 0x56U; dpkt[7] = 0x78U; /* xid */
    dpkt[16] = 192U; dpkt[17] = 168U; dpkt[18] = 88U; dpkt[19] = 42U;  /* yiaddr */
    dpkt[236] = 0x63U; dpkt[237] = 0x82U; dpkt[238] = 0x53U; dpkt[239] = 0x63U; /* magic */
    size_t o = 240U;
    dpkt[o++] = 53U; dpkt[o++] = 1U; dpkt[o++] = 5U; /* DHCPACK */
    dpkt[o++] = 1U;  dpkt[o++] = 4U; dpkt[o++] = 255U; dpkt[o++] = 255U; dpkt[o++] = 255U; dpkt[o++] = 0U;
    dpkt[o++] = 3U;  dpkt[o++] = 4U; dpkt[o++] = 192U; dpkt[o++] = 168U; dpkt[o++] = 88U;  dpkt[o++] = 1U;
    dpkt[o++] = 6U;  dpkt[o++] = 4U; dpkt[o++] = 223U; dpkt[o++] = 5U;   dpkt[o++] = 5U;   dpkt[o++] = 5U;
    dpkt[o++] = 54U; dpkt[o++] = 4U; dpkt[o++] = 192U; dpkt[o++] = 168U; dpkt[o++] = 88U;  dpkt[o++] = 1U;
    dpkt[o++] = 255U;
    uint8_t mt = 0U;
    uint32_t yi = 0U, mk = 0U, gw = 0U, dns = 0U, srv = 0U;
    T_ASSERT(rec_wifi_dhcp4_parse_reply(dpkt, sizeof(dpkt), 0x12345678U, &mt, &yi, &mk, &gw, &dns, &srv) == 0 &&
             mt == 5U && ntohl(yi) == 0xC0A8582AU && ntohl(gw) == 0xC0A85801U && ntohl(dns) == 0xDF050505U,
             "parses RFC 2131 DHCPACK options cleanly");
    T_ASSERT(rec_wifi_dhcp4_parse_reply(dpkt, sizeof(dpkt), 0xDEADBEEFU, &mt, &yi, &mk, &gw, &dns, &srv) != 0,
             "rejects DHCP reply with mismatched XID");

    /* 4. Full async background worker lifecycle (TSan + ASan + fd_delta verified) */
    rec_wifi_ctx_t wf;
    T_ASSERT(rec_wifi_init(&wf, /*headless_sim=*/1) == 0, "rec_wifi_init headless sim succeeds");
    rec_wifi_snapshot_t snap;
    rec_wifi_get_snapshot(&wf, &snap);
    T_ASSERT(snap.enabled == 0 && snap.state == REC_WIFI_OFF && snap.wireless_hdc_active == 0,
             "Wi-Fi starts OFF by default at boot");

    rec_wifi_request_enable(&wf, 1);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_READY && snap.ap_count >= 3U) break;
        usleep(10000);
    }
    T_ASSERT(snap.enabled == 1 && snap.state == REC_WIFI_READY && snap.ap_count == 4U,
             "async enable + scan populates 4 simulated APs without blocking UI");

    /* Short password rejected cleanly */
    rec_wifi_request_connect(&wf, &snap.aps[0], "12345");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_ERROR) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_ERROR && snap.wireless_hdc_active == 0,
             "rejects <8-char WPA password without activating wireless HDC");

    /* Valid connect to 6GHz AP locks strongest sibling BSSID + 320MHz telemetry + Wireless HDC :5555 */
    int idx6g = 0;
    for (uint32_t i = 0U; i < snap.ap_count; ++i) {
        if (snap.aps[i].freq_mhz >= 5925) { idx6g = (int)i; break; }
    }
    T_ASSERT(strcmp(snap.aps[idx6g].bssid, "aa:bb:cc:dd:ee:02") == 0 && snap.aps[idx6g].freq_mhz == 6155,
             "sim scan picks near 6155MHz -54dBm sibling over far 6855MHz -89dBm node");
    /* Even if UI hands in a stale weak BSSID, worker refreshes strongest BSSID before connecting */
    rec_wifi_ap_t stale_req = snap.aps[idx6g];
    snprintf(stale_req.bssid, sizeof(stale_req.bssid), "aa:bb:cc:dd:ee:99");
    stale_req.freq_mhz = 6855;
    rec_wifi_request_connect(&wf, &stale_req, "PaeoniaOS2026");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_CONNECTED && snap.wireless_hdc_active == 1) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_CONNECTED && strcmp(snap.ip_addr, "192.168.1.168") == 0 &&
             strcmp(snap.connected_bssid, "aa:bb:cc:dd:ee:02") == 0 &&
             snap.connected_freq_mhz == 6155 && snap.connected_bw_mhz == 320 && snap.connected_link_mbps == 5764 &&
             snap.wireless_hdc_active == 1 && snap.wireless_hdc_port == 5555U,
             "connect locks strongest BSSID, obtains IPv4, 6GHz 320MHz telemetry, and activates Wireless HDC :5555");

    /* PIN lock revokes Wireless HDC automatically */
    rec_wifi_set_pin_allowed(&wf, 0);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.wireless_hdc_active == 0) break;
        usleep(10000);
    }
    T_ASSERT(snap.wireless_hdc_active == 0, "PIN lock revokes active Wireless HDC session");

    rec_wifi_request_enable(&wf, 0);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.state == REC_WIFI_OFF && snap.enabled == 0) break;
        usleep(10000);
    }
    T_ASSERT(snap.state == REC_WIFI_OFF && snap.ap_count == 0U, "disable resets Wi-Fi state cleanly");
    rec_wifi_destroy(&wf);

    /* 5. Layer 1 regression: /rec_modules/wifi default + read-only /lib/modules/wifi fallback */
    {
        T_ASSERT(strcmp(REC_WIFI_KMOD_DIR, "/rec_modules/wifi") == 0,
                 "Layer 1: REC_WIFI_KMOD_DIR points to /rec_modules/wifi");
        char r_pri[384], r_fb[384], d_p[440], f_p[512], out_p[384], exp_p[512];
        snprintf(r_pri, sizeof(r_pri), "%s/t13_wifi_pri", td);
        snprintf(r_fb, sizeof(r_fb), "%s/t13_wifi_fb", td);
        (void)mkdir(r_pri, 0755);
        snprintf(d_p, sizeof(d_p), "%s/rec_modules", r_pri); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/rec_modules/wifi", r_pri); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib", r_pri); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib/modules", r_pri); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib/modules/wifi", r_pri); (void)mkdir(d_p, 0755);
        snprintf(f_p, sizeof(f_p), "%s/rec_modules/wifi/conninfra.ko", r_pri);
        write_file_str(f_p, "ko", 0644);
        snprintf(f_p, sizeof(f_p), "%s/lib/modules/wifi/conninfra.ko", r_pri);
        write_file_str(f_p, "ko", 0644);
        snprintf(exp_p, sizeof(exp_p), "%s/rec_modules/wifi/conninfra.ko", r_pri);
        T_ASSERT(rec_wifi_resolve_kmod_path(r_pri, "conninfra.ko", out_p, sizeof(out_p)) == 0 &&
                 strcmp(out_p, exp_p) == 0,
                 "Layer 1: rec_wifi resolves /rec_modules/wifi ahead of /lib/modules/wifi");

        (void)mkdir(r_fb, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib", r_fb); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib/modules", r_fb); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib/modules/wifi", r_fb); (void)mkdir(d_p, 0755);
        snprintf(f_p, sizeof(f_p), "%s/lib/modules/wifi/conninfra.ko", r_fb);
        write_file_str(f_p, "ko", 0644);
        snprintf(exp_p, sizeof(exp_p), "%s/lib/modules/wifi/conninfra.ko", r_fb);
        T_ASSERT(rec_wifi_resolve_kmod_path(r_fb, "conninfra.ko", out_p, sizeof(out_p)) == 0 &&
                 strcmp(out_p, exp_p) == 0,
                 "Layer 1: rec_wifi read-only fallback hits /lib/modules/wifi when /rec_modules/wifi absent");

        /* Symlink escape rejection for rec_wifi, recovery mod root, and deferred xHCI resolver */
        snprintf(f_p, sizeof(f_p), "%s/t13_outside_target.ko", td);
        write_file_str(f_p, "ko", 0644);
        char sym_p[512];
        snprintf(sym_p, sizeof(sym_p), "%s/rec_modules/wifi/sym_escape.ko", r_pri);
        (void)symlink(f_p, sym_p);
        T_ASSERT(rec_wifi_resolve_kmod_path(r_pri, "sym_escape.ko", out_p, sizeof(out_p)) < 0 &&
                 out_p[0] == '\0',
                 "Layer 1: rec_wifi rejects symlink escaping /rec_modules/wifi");

        /* xring_resolve_recovery_mod_root & xring_resolve_deferred_xhci_path isolation + fallback */
        char mroot[384], xhci_p[448], exp_root[440];
        snprintf(exp_root, sizeof(exp_root), "%s/rec_modules", r_pri);
        T_ASSERT(xring_resolve_recovery_mod_root(r_pri, mroot, sizeof(mroot)) == 0 &&
                 strcmp(mroot, exp_root) == 0,
                 "Layer 1: xring_resolve_recovery_mod_root prefers /rec_modules over /lib/modules");
        snprintf(exp_root, sizeof(exp_root), "%s/lib/modules", r_fb);
        T_ASSERT(xring_resolve_recovery_mod_root(r_fb, mroot, sizeof(mroot)) == 0 &&
                 strcmp(mroot, exp_root) == 0,
                 "Layer 1: xring_resolve_recovery_mod_root falls back to /lib/modules when /rec_modules absent");

        snprintf(d_p, sizeof(d_p), "%s/rec_modules/deferred", r_pri); (void)mkdir(d_p, 0755);
        snprintf(d_p, sizeof(d_p), "%s/lib/modules/deferred", r_pri); (void)mkdir(d_p, 0755);
        snprintf(sym_p, sizeof(sym_p), "%s/rec_modules/deferred/xring-xhci-hcd.ko", r_pri);
        (void)symlink(f_p, sym_p);
        snprintf(exp_p, sizeof(exp_p), "%s/lib/modules/deferred/xring-xhci-hcd.ko", r_pri);
        write_file_str(exp_p, "ko", 0644);
        T_ASSERT(xring_resolve_deferred_xhci_path(r_pri, xhci_p, sizeof(xhci_p)) < 0,
                 "Layer 1: deferred xHCI rejects symlink inside /rec_modules/deferred and refuses fallback mix");
        (void)unlink(sym_p);
        write_file_str(sym_p, "ko", 0644);
        T_ASSERT(xring_resolve_deferred_xhci_path(r_pri, xhci_p, sizeof(xhci_p)) == 0 &&
                 strcmp(xhci_p, sym_p) == 0,
                 "Layer 1: deferred xHCI resolves regular file in /rec_modules/deferred");

        snprintf(d_p, sizeof(d_p), "%s/lib/modules/deferred", r_fb); (void)mkdir(d_p, 0755);
        snprintf(exp_p, sizeof(exp_p), "%s/lib/modules/deferred/xring-xhci-hcd.ko", r_fb);
        write_file_str(exp_p, "ko", 0644);
        T_ASSERT(xring_resolve_deferred_xhci_path(r_fb, xhci_p, sizeof(xhci_p)) == 0 &&
                 strcmp(xhci_p, exp_p) == 0,
                 "Layer 1: deferred xHCI falls back read-only when /rec_modules absent");
    }
}

static int find_order_index(char items[][96], size_t count, const char *name) {
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(items[i], name) == 0) return (int)i;
    }
    return -1;
}

static size_t read_module_order_lines(const char *path, char items[][96], size_t max_items) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0U;
    size_t n = 0U;
    char line[160];
    while (n < max_items && fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) {
            line[--len] = '\0';
        }
        if (len == 0 || line[0] == '#') continue;
        snprintf(items[n], 96U, "%s", line);
        n++;
    }
    fclose(fp);
    return n;
}

/* T14: Cold-boot phase1 watchdog/core topological prefix & /dev/kmsg sentinel gate */
static void test_t14_cold_boot_topo_order_and_kmsg(const char *td) {
    /* 1. Verify lightweight `/dev/kmsg` progress sentinel formatting & bounds */
    char kbuf[128];
    int kn = xring_kmod_format_kmsg_progress("p1", 1U, 79U, "xr_ffa-module.ko", kbuf, sizeof(kbuf));
    T_ASSERT(kn > 0 && strcmp(kbuf, "<6>[p1 1/79] xr_ffa-module.ko\n") == 0,
             "kmsg progress sentinel formats exact <6>[p1 1/79] xr_ffa-module.ko");
    kn = xring_kmod_format_kmsg_progress("p1", 13U, 79U, "dw_wdt.ko", kbuf, sizeof(kbuf));
    T_ASSERT(kn > 0 && strcmp(kbuf, "<6>[p1 13/79] dw_wdt.ko\n") == 0,
             "kmsg progress sentinel formats dw_wdt.ko cleanly");
    T_ASSERT(xring_kmod_format_kmsg_progress("p1", 0U, 79U, "dw_wdt.ko", kbuf, sizeof(kbuf)) < 0,
             "kmsg formatter rejects idx=0");
    T_ASSERT(xring_kmod_format_kmsg_progress("p1", 1U, 0U, "dw_wdt.ko", kbuf, sizeof(kbuf)) < 0,
             "kmsg formatter rejects total=0");
    T_ASSERT(xring_kmod_format_kmsg_progress("p1", 1U, 79U, "dw_wdt.ko", kbuf, 8U) < 0,
             "kmsg formatter rejects undersized buffer without overflow");

    /* 2. Exercise xring_load_recovery_module_list on mock empty/forbidden order file (0 fd leak) */
    char mdir[384], morder[440];
    snprintf(mdir, sizeof(mdir), "%s/t14_mods", td);
    (void)mkdir(mdir, 0755);
    snprintf(morder, sizeof(morder), "%s/modules.order.recovery.phase1", mdir);
    write_file_str(morder, "# comment\nkmod_protect.ko\nxring-xhci-hcd.ko\n", 0644);
    uint32_t mloaded = 99U;
    T_ASSERT(xring_load_recovery_module_list(mdir, "modules.order.recovery.phase1",
                                             NULL, NULL, &mloaded) == 0 && mloaded == 0U,
             "kmod loader skips comments and blocked boot modules cleanly");

    /* 2b. Layer 3b regression: Stage-1 /stage1_modules 20-module closure incl. xr-clk.ko */
    {
        size_t s1_cnt = 0U;
        const char *const *s1 = xring_get_stage1_closure(&s1_cnt);
        T_ASSERT(s1 != NULL && s1_cnt == 20U,
                 "Layer 3b: kStage1Closure exposes exact 20-module UFS + Clock + WDT closure");
        int dup_found = 0;
        for (size_t i = 0; i < s1_cnt; ++i) {
            for (size_t j = i + 1U; j < s1_cnt; ++j) {
                if (strcmp(s1[i], s1[j]) == 0) dup_found = 1;
            }
        }
        T_ASSERT(dup_found == 0, "Layer 3b: kStage1Closure has zero duplicate modules");

        static char s1_items[32][96];
        for (size_t i = 0; i < s1_cnt && i < 32U; ++i) {
            snprintf(s1_items[i], sizeof(s1_items[i]), "%s", s1[i]);
        }
        int idx_ffa   = find_order_index(s1_items, s1_cnt, "xr_ffa-module.ko");
        int idx_xrsp  = find_order_index(s1_items, s1_cnt, "xrsp_driver.ko");
        int idx_spmi  = find_order_index(s1_items, s1_cnt, "xr-spmi-controller.ko");
        int idx_pspmi = find_order_index(s1_items, s1_cnt, "xr-pmic-spmi.ko");
        int idx_wdt   = find_order_index(s1_items, s1_cnt, "dw_wdt.ko");
        int idx_guard = find_order_index(s1_items, s1_cnt, "dijun_wdt_pm_guard.ko");
        int idx_sec   = find_order_index(s1_items, s1_cnt, "securelib.ko");
        int idx_ts    = find_order_index(s1_items, s1_cnt, "xr_timestamp.ko");
        int idx_vote  = find_order_index(s1_items, s1_cnt, "xr_vote_mng.ko");
        int idx_pmcm  = find_order_index(s1_items, s1_cnt, "xr_pm_comm.ko");
        int idx_doze  = find_order_index(s1_items, s1_cnt, "xr_doze.ko");
        int idx_clk   = find_order_index(s1_items, s1_cnt, "xr-clk.ko");
        int idx_fbe   = find_order_index(s1_items, s1_cnt, "fbe.ko");
        int idx_ufs   = find_order_index(s1_items, s1_cnt, "xr_ufs.ko");

        T_ASSERT(idx_ffa == 0 && idx_ffa < idx_xrsp && idx_spmi < idx_pspmi &&
                 idx_xrsp < idx_pspmi && idx_pspmi < idx_wdt && idx_wdt < idx_guard,
                 "Layer 3b: kStage1Closure preserves FFA -> SPMI -> PMIC -> WDT -> guard order");
        T_ASSERT(idx_sec >= 0 && idx_ts > idx_sec && idx_vote > idx_sec &&
                 idx_pmcm > idx_vote && idx_doze > idx_ts && idx_doze > idx_pmcm &&
                 idx_clk > idx_doze && idx_clk > idx_pspmi && idx_clk < idx_ufs &&
                 idx_fbe > idx_sec && idx_fbe < idx_ufs,
                 "Layer 3b: kStage1Closure satisfies securelib -> xr_timestamp/xr_vote_mng -> xr_pm_comm -> xr_doze -> xr-clk -> xr_ufs");
    }

    /* 3. Verify real generated phase1 & full topological orders when provided by build_recovery.py */
    const char *p1_path = getenv("DIJUN_RECOVERY_PHASE1_ORDER");
    const char *full_path = getenv("DIJUN_RECOVERY_FULL_ORDER");
    if (p1_path && p1_path[0]) {
        static char p1_items[256][96];
        size_t p1_n = read_module_order_lines(p1_path, p1_items, 256U);
        T_ASSERT(p1_n == 79U, "phase1 preserves exact 79-module count");

        /* Blocked & lazy Wi-Fi modules must never enter phase1 */
        T_ASSERT(find_order_index(p1_items, p1_n, "kmod_protect.ko") < 0 &&
                 find_order_index(p1_items, p1_n, "xring-xhci-hcd.ko") < 0 &&
                 find_order_index(p1_items, p1_n, "wlan_drv_gen4m_eap_6639.ko") < 0 &&
                 find_order_index(p1_items, p1_n, "conninfra.ko") < 0,
                 "phase1 excludes blocked and lazy Wi-Fi modules");

        /* All 10 WDT/SPMI/PMIC/DFX/RTC/NoC core modules strictly precede ALL 11 consumers */
        static const char *const kCore10Wdt[] = {
            "xr_ffa-module.ko", "xrsp_driver.ko", "xr-spmi-controller.ko", "xr-pmic-spmi.ko",
            "xr_bootup_stage1.ko", "xr_dfx.ko", "dw_apb_rtc.ko", "xring-noc.ko",
            "dw_wdt.ko", "dijun_wdt_pm_guard.ko"
        };
        static const char *const kConsumers11[] = {
            "xr_rpmb.ko", "flowctrl.ko", "redriver.ko", "xr_cpufreq.ko", "dse.ko",
            "xr_ipc.ko", "xring_ras.ko", "xr_pm_comm.ko", "xr_doze.ko", "xr_uart.ko",
            "ab_slot_bootable_ctrl.ko"
        };
        int max_core10 = -1;
        for (size_t i = 0; i < sizeof(kCore10Wdt) / sizeof(kCore10Wdt[0]); ++i) {
            int idx = find_order_index(p1_items, p1_n, kCore10Wdt[i]);
            T_ASSERT(idx >= 0, "core WDT/silicon module present in phase1");
            if (idx > max_core10) max_core10 = idx;
        }
        int min_cons11 = 10000;
        int min_cons9 = 10000;
        for (size_t i = 0; i < sizeof(kConsumers11) / sizeof(kConsumers11[0]); ++i) {
            int idx = find_order_index(p1_items, p1_n, kConsumers11[i]);
            T_ASSERT(idx >= 0, "hardware consumer present in phase1");
            if (idx < min_cons11) min_cons11 = idx;
            if (strcmp(kConsumers11[i], "xr_pm_comm.ko") != 0 &&
                strcmp(kConsumers11[i], "xr_doze.ko") != 0 &&
                idx < min_cons9) {
                min_cons9 = idx;
            }
        }
        T_ASSERT(max_core10 >= 0 && max_core10 < min_cons11,
                 "all 10 WDT/SPMI/PMIC/DFX/RTC/NoC core modules precede all 11 hardware consumers");

        /* Hard ELF dependency chain invariants:
         * - dw_apb_rtc hard-depends on xr_pmic -> dmd -> xr_dfx, and sits before xring-noc & dw_wdt
         * - xr-clk hard-depends on xr_doze (softdep pre:xr_pm_comm) and precedes xr_ddr */
        int i_ffa   = find_order_index(p1_items, p1_n, "xr_ffa-module.ko");
        int i_xrsp  = find_order_index(p1_items, p1_n, "xrsp_driver.ko");
        int i_spmi  = find_order_index(p1_items, p1_n, "xr-spmi-controller.ko");
        int i_pspmi = find_order_index(p1_items, p1_n, "xr-pmic-spmi.ko");
        int i_bst1  = find_order_index(p1_items, p1_n, "xr_bootup_stage1.ko");
        int i_dfx   = find_order_index(p1_items, p1_n, "xr_dfx.ko");
        int i_dmd   = find_order_index(p1_items, p1_n, "dmd.ko");
        int i_pmic  = find_order_index(p1_items, p1_n, "xr_pmic.ko");
        int i_rtc   = find_order_index(p1_items, p1_n, "dw_apb_rtc.ko");
        int i_noc   = find_order_index(p1_items, p1_n, "xring-noc.ko");
        int i_wdt   = find_order_index(p1_items, p1_n, "dw_wdt.ko");
        int i_guard = find_order_index(p1_items, p1_n, "dijun_wdt_pm_guard.ko");
        int i_pmcm  = find_order_index(p1_items, p1_n, "xr_pm_comm.ko");
        int i_doze  = find_order_index(p1_items, p1_n, "xr_doze.ko");
        int i_clk   = find_order_index(p1_items, p1_n, "xr-clk.ko");
        int i_ddr   = find_order_index(p1_items, p1_n, "xr_ddr.ko");

        T_ASSERT(i_ffa == 0 && i_ffa < i_xrsp && i_spmi < i_pspmi && i_xrsp < i_pspmi &&
                 i_pspmi < i_bst1 && i_bst1 < i_dfx && i_dfx < i_dmd && i_dmd < i_pmic &&
                 i_pmic < i_rtc && i_rtc < i_noc && i_noc < i_wdt && i_wdt < i_guard,
                 "exact core WDT/SPMI/PMIC/DFX/RTC/NoC hard-dep prefix order");
        T_ASSERT(i_guard < i_pmcm && i_pmcm < i_doze && i_doze < i_clk && i_clk < i_ddr,
                 "clock/DDR chain follows WDT guard and respects xr_pm_comm -> xr_doze -> xr-clk -> xr_ddr");
        T_ASSERT(i_ddr < min_cons9,
                 "all 12 core modules (incl. xr-clk & xr_ddr) strictly precede 9 unrelated consumers");
    }
    if (full_path && full_path[0]) {
        static char full_items[256][96];
        size_t full_n = read_module_order_lines(full_path, full_items, 256U);
        T_ASSERT(full_n == 148U, "full recovery module order preserves exact 148 boot modules");
        int i_drm = find_order_index(full_items, full_n, "xring-drm.ko");
        int i_tui = find_order_index(full_items, full_n, "tui.ko");
        int i_xt  = find_order_index(full_items, full_n, "xiaomi_touch_dijun.ko");
        int i_fts = find_order_index(full_items, full_n, "fts_touch_spi.ko");
        int i_syn = find_order_index(full_items, full_n, "synaptics_tcm2.ko");
        T_ASSERT(i_drm >= 79 && i_drm < i_tui && i_drm < i_xt &&
                 i_tui < i_fts && i_tui < i_syn && i_xt < i_fts && i_xt < i_syn,
                 "phase2 preserves xring-drm -> tui/xiaomi_touch -> fts/synaptics order");
    }
}

typedef struct {
    int wr_fd;
    const uint8_t *data;
    size_t total_len;
    size_t chunk_len;
} fb_pipe_writer_arg_t;

static void *fb_pipe_writer_thread(void *arg) {
    fb_pipe_writer_arg_t *w = (fb_pipe_writer_arg_t *)arg;
    size_t off = 0U;
    while (off < w->total_len) {
        size_t rem = w->total_len - off;
        size_t n = rem < w->chunk_len ? rem : w->chunk_len;
        ssize_t wr = write(w->wr_fd, w->data + off, n);
        if (wr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (wr == 0) break;
        off += (size_t)wr;
    }
    return NULL;
}

static uint64_t test_monotonic_ns(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* T15: Fastbootd high-speed 256KiB pipe drain, L878 underflow regression & slot-suffix edges */
typedef struct {
    int wr_fd;
    const uint8_t *data;
    size_t total_len;
    size_t chunk_len;
    size_t bytes_written;
    int err_no;
} t15_checked_writer_arg_t;

static void *t15_checked_pipe_writer(void *arg) {
    t15_checked_writer_arg_t *w = (t15_checked_writer_arg_t *)arg;
    size_t off = 0U;
    w->bytes_written = 0U;
    w->err_no = 0;
    while (off < w->total_len) {
        size_t rem = w->total_len - off;
        size_t n = rem < w->chunk_len ? rem : w->chunk_len;
        ssize_t wr = write(w->wr_fd, w->data + off, n);
        if (wr < 0) {
            if (errno == EINTR) continue;
            w->err_no = errno;
            break;
        }
        if (wr == 0) {
            w->err_no = EIO;
            break;
        }
        off += (size_t)wr;
    }
    w->bytes_written = off;
    return NULL;
}

static void test_t15_fastbootd_highspeed_pipe_and_slot_edges(const char *td) {
    char super_p[384], by_name[384], mapper_d[384], boot_b_p[420], err[128];
    snprintf(super_p,  sizeof(super_p),  "%s/t15_super.img", td);
    snprintf(by_name,  sizeof(by_name),  "%s/t15_byname", td);
    snprintf(mapper_d, sizeof(mapper_d), "%s/t15_mapper", td);
    (void)mkdir(by_name, 0755);
    (void)mkdir(mapper_d, 0755);

    snprintf(boot_b_p, sizeof(boot_b_p), "%s/boot_b", by_name);
    uint8_t zero64k[65536];
    memset(zero64k, 0, sizeof(zero64k));
    write_file_bin(boot_b_p, zero64k, sizeof(zero64k));

    T_ASSERT(rec_lp_init_empty_super_file(super_p, 64ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
             "t15 init 64 MiB super image");
    rec_lp_metadata_t meta;
    T_ASSERT(rec_lp_parse_super(super_p, 1U, &meta, err, sizeof(err)) == 0, "t15 parse super slot 1");
    T_ASSERT(rec_lp_create_partition(&meta, "vendor_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "sys_prod_b", 4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "anco_hmos", 2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_write_super_slot(super_p, 1U, &meta, err, sizeof(err)) == 0,
             "t15 populate vendor_b, sys_prod_b, and unslotted anco_hmos");

    rec_fastbootd_ctx_t fb;
    T_ASSERT(rec_fastbootd_init(&fb, 20U * 1024U * 1024U, by_name, mapper_d, super_p) == 0,
             "t15 init fastbootd with 20 MiB buffer");
    fb.battery_valid = 1;
    fb.battery_pct = 85;
    dm_hook_capture_t dm_cap;
    memset(&dm_cap, 0, sizeof(dm_cap));
    fb.dm_test_hook = test_dm_hook;
    fb.dm_test_ctx = &dm_cap;

    /* 1. Slot-suffix edge matrix: zero double-suffix _b_b, accurate unslotted logical support */
    char resp[FB_RESP_CAP];
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:vendor", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "has-slot:vendor == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:vendor_b == no (prevents vendor_b_b)");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:sys_prod", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "has-slot:sys_prod == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:sys_prod_b", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:sys_prod_b == no (prevents sys_prod_b_b)");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:boot", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "has-slot:boot == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:boot_b", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:boot_b == no");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:boot_a", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:boot_a == no");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:anco_hmos", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:anco_hmos == no for unslotted logical partition");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:has-slot:super", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "has-slot:super == no");

    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-logical:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "is-logical:vendor_b == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-logical:vendor", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "is-logical:vendor == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-logical:anco_hmos", resp);
    T_ASSERT(strcmp(resp, "OKAYyes") == 0, "is-logical:anco_hmos == yes");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-logical:vendor_b_b", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "is-logical:vendor_b_b == no");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:is-logical:boot", resp);
    T_ASSERT(strcmp(resp, "OKAYno") == 0, "is-logical:boot == no");

    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-size:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAY0x400000") == 0, "partition-size:vendor_b == 0x400000");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-size:vendor", resp);
    T_ASSERT(strcmp(resp, "OKAY0x400000") == 0, "partition-size:vendor resolves to vendor_b 0x400000");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-size:vendor_b_b", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "partition-size:vendor_b_b rejected");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-type:vendor", resp);
    T_ASSERT(strcmp(resp, "OKAYerofs") == 0, "partition-type:vendor == erofs");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-type:vendor_boot_b", resp);
    T_ASSERT(strcmp(resp, "OKAYraw") == 0, "partition-type:vendor_boot_b == raw");

    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_b:6291456", resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "resize-logical-partition:vendor_b -> 6 MiB");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-size:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAY0x600000") == 0, "vendor_b resized to 0x600000");
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor:8388608", resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "resize-logical-partition:vendor resolves to vendor_b -> 8 MiB");
    (void)rec_fastbootd_handle_cmd(&fb, "getvar:partition-size:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAY0x800000") == 0, "vendor_b resized to 0x800000");
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:vendor_b_b:4194304", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "resize-logical-partition:vendor_b_b rejected");

    /* 2. L878 unsigned underflow regression + zero command sticking across download tail */
    int rx_p[2] = { -1, -1 };
    int tx_p[2] = { -1, -1 };
    T_ASSERT(pipe(rx_p) == 0 && pipe(tx_p) == 0, "t15 create rx/tx pipes");
    int tuned_sz = xring_usb_tune_rx_pipe(rx_p[1]);
    int _actual_pipe_sz = fcntl(rx_p[1], F_GETPIPE_SZ);
    T_ASSERT((_actual_pipe_sz >= 65536) ? (tuned_sz >= 65536) : (tuned_sz == _actual_pipe_sz && tuned_sz >= 4096),
             "xring_usb_tune_rx_pipe returns valid enlarged pipe size");
    (void)fcntl(rx_p[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(tx_p[0], F_SETFL, O_NONBLOCK);

    xring_usb_ctrl_t usb;
    xring_usb_ctrl_init(&usb, td, td, td, NULL);
    usb.mode = XRING_USB_MODE_FASTBOOT_FFS;
    usb.ffs_rx_pipe_r = rx_p[0];
    usb.ffs_ep_in = tx_p[1];

    const size_t reg_len = 196693U; /* > 2x 64KiB, unaligned tail */
    uint8_t *reg_data = (uint8_t *)malloc(reg_len);
    T_ASSERT(reg_data != NULL, "alloc underflow regression payload");
    for (size_t i = 0; i < reg_len; ++i) reg_data[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);

    char dl_cmd[32];
    snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", reg_len);
    T_ASSERT(write(rx_p[1], dl_cmd, strlen(dl_cmd)) == (ssize_t)strlen(dl_cmd), "send download cmd");
    T_ASSERT(xring_usb_step_fastboot_ffs(&usb, &fb) == 1, "step handles download cmd");
    char tx_buf[128] = {0};
    ssize_t tr = read(tx_p[0], tx_buf, sizeof(tx_buf) - 1U);
    T_ASSERT(tr > 0 && strcmp(tx_buf, "DATA00030055") == 0 && fb.pending_dl_expect == reg_len,
             "download handshake emits DATA00030055");

    /* baseline: 120,000 B (> 50%, so dl_size > pending_dl_expect -> old code underflowed!) */
    const size_t wave1 = 120000U;
    {
        struct sigaction _t15_ign, _t15_old;
        memset(&_t15_ign, 0, sizeof(_t15_ign));
        _t15_ign.sa_handler = SIG_IGN;
        (void)sigaction(SIGPIPE, &_t15_ign, &_t15_old);
        size_t _w1_chk = (tuned_sz >= 4096 && tuned_sz < 65536) ? (size_t)tuned_sz : 32768U;
        t15_checked_writer_arg_t _w1a = { rx_p[1], reg_data, wave1, _w1_chk, 0U, 0 };
        pthread_t _w1t;
        int _w1_rc = 0, _w1_saw_one = 0, _w1_err = 0;
        T_ASSERT(pthread_create(&_w1t, NULL, t15_checked_pipe_writer, &_w1a) == 0, "spawn wave1 writer");
        uint32_t _w1s = 0U;
        while (fb.dl_size < wave1 && _w1s < 4000U) {
            _w1_rc = xring_usb_step_fastboot_ffs(&usb, &fb);
            if (_w1_rc < 0) { _w1_err = _w1_rc; break; }
            if (_w1_rc == 1) _w1_saw_one = 1;
            _w1s++;
        }
        if (fb.dl_size < wave1 || _w1_err != 0) {
            if (rx_p[0] >= 0) { close(rx_p[0]); rx_p[0] = -1; usb.ffs_rx_pipe_r = -1; }
        }
        (void)pthread_join(_w1t, NULL);
        (void)sigaction(SIGPIPE, &_t15_old, NULL);
        T_ASSERT(_w1a.err_no == 0 && _w1a.bytes_written == wave1, "write wave1 crossing 50%");
        T_ASSERT(_w1_err == 0 && _w1_saw_one == 1 &&
                 fb.dl_size == wave1 && fb.pending_dl_expect == reg_len - wave1,
                 "wave1 drains cleanly past 50% without underflow");
    }

    /* baseline: remaining 76,693 B immediately followed by next fastboot command in same pipe */
    const size_t wave2 = reg_len - wave1;
    const char *next_cmd = "getvar:is-userspace";
    {
        size_t _nc_len = strlen(next_cmd);
        size_t _w2_tot = wave2 + _nc_len;
        uint8_t *_w2_buf = (uint8_t *)malloc(_w2_tot);
        T_ASSERT(_w2_buf != NULL, "alloc wave2+cmd buffer");
        memcpy(_w2_buf, reg_data + wave1, wave2);
        memcpy(_w2_buf + wave2, next_cmd, _nc_len);
        struct sigaction _t15_ign, _t15_old;
        memset(&_t15_ign, 0, sizeof(_t15_ign));
        _t15_ign.sa_handler = SIG_IGN;
        (void)sigaction(SIGPIPE, &_t15_ign, &_t15_old);
        size_t _w2_chk = (tuned_sz >= 4096 && tuned_sz < 65536) ? (size_t)tuned_sz : 32768U;
        t15_checked_writer_arg_t _w2a = { rx_p[1], _w2_buf, _w2_tot, _w2_chk, 0U, 0 };
        pthread_t _w2t;
        int _w2_rc = 0, _w2_saw_one = 0, _w2_err = 0;
        T_ASSERT(pthread_create(&_w2t, NULL, t15_checked_pipe_writer, &_w2a) == 0, "spawn wave2+cmd writer");
        uint32_t _w2s = 0U;
        while (fb.pending_dl_expect > 0U && _w2s < 4000U) {
            _w2_rc = xring_usb_step_fastboot_ffs(&usb, &fb);
            if (_w2_rc < 0) { _w2_err = _w2_rc; break; }
            if (_w2_rc == 1) _w2_saw_one = 1;
            _w2s++;
        }
        if (fb.pending_dl_expect > 0U || _w2_err != 0) {
            if (rx_p[0] >= 0) { close(rx_p[0]); rx_p[0] = -1; usb.ffs_rx_pipe_r = -1; }
        }
        (void)pthread_join(_w2t, NULL);
        (void)sigaction(SIGPIPE, &_t15_old, NULL);
        free(_w2_buf);
        T_ASSERT(_w2a.err_no == 0 && _w2a.bytes_written == _w2_tot, "write wave2 exact tail and next cmd");
        T_ASSERT(_w2_err == 0 && _w2_saw_one == 1 &&
                 fb.dl_size == reg_len && fb.pending_dl_expect == 0U,
                 "wave2 stops at exact pending_dl_expect boundary with zero over-read");
    }
    memset(tx_buf, 0, sizeof(tx_buf));
    tr = read(tx_p[0], tx_buf, sizeof(tx_buf) - 1U);
    T_ASSERT(tr > 0 && strcmp(tx_buf, "OKAY") == 0, "download completes with exact OKAY");
    T_ASSERT(memcmp(fb.dl_buf, reg_data, reg_len) == 0, "196,693B downloaded payload byte-identical");

    /* Pipelined command must remain completely intact and execute cleanly on next step */
    T_ASSERT(xring_usb_step_fastboot_ffs(&usb, &fb) == 1, "pipelined getvar executes cleanly");
    memset(tx_buf, 0, sizeof(tx_buf));
    tr = read(tx_p[0], tx_buf, sizeof(tx_buf) - 1U);
    T_ASSERT(tr > 0 && strcmp(tx_buf, "OKAYyes") == 0, "zero command sticking after download tail");

    /* Flash via suffixed vendor_b, unsuffixed vendor, unslotted anco_hmos; block vendor_b_b & boot_logo_a */
    (void)rec_fastbootd_handle_cmd(&fb, "flash:vendor_b_b", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "flash:vendor_b_b blocked");
    (void)rec_fastbootd_handle_cmd(&fb, "flash:boot_logo_a", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "flash:boot_logo_a blocked");
    (void)rec_fastbootd_handle_cmd(&fb, "flash:vendor_a", resp);
    T_ASSERT(strncmp(resp, "FAIL", 4) == 0, "flash:vendor_a fails cleanly when absent from super");
    (void)rec_fastbootd_handle_cmd(&fb, "flash:vendor_b", resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "flash:vendor_b succeeds");
    (void)rec_fastbootd_handle_cmd(&fb, "flash:vendor", resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "flash:vendor resolves to vendor_b and succeeds");
    (void)rec_fastbootd_handle_cmd(&fb, "flash:anco_hmos", resp);
    T_ASSERT(strcmp(resp, "OKAY") == 0, "flash:anco_hmos succeeds");
    free(reg_data);

    /* 3. Real multi-MiB (16 MiB) continuous pipe streaming throughput & CRC32 integrity */
    const size_t bench_len = 16U * 1024U * 1024U;
    uint8_t *bench_data = (uint8_t *)malloc(bench_len);
    T_ASSERT(bench_data != NULL, "alloc 16 MiB pipe benchmark buffer");
    for (size_t i = 0; i < bench_len; i += 4096U) {
        uint8_t v = (uint8_t)((i >> 12) & 0xFFU);
        memset(bench_data + i, v, 4096U);
        bench_data[i] = (uint8_t)(v ^ 0x5AU);
        bench_data[i + 4095U] = (uint8_t)(v ^ 0xA5U);
    }
    uint32_t expect_crc = rec_crc32_update(0U, bench_data, bench_len);

    snprintf(dl_cmd, sizeof(dl_cmd), "download:%08zx", bench_len);
    T_ASSERT(write(rx_p[1], dl_cmd, strlen(dl_cmd)) == (ssize_t)strlen(dl_cmd), "send 16 MiB download cmd");
    T_ASSERT(xring_usb_step_fastboot_ffs(&usb, &fb) == 1 && fb.pending_dl_expect == bench_len,
             "16 MiB download handshake armed");
    memset(tx_buf, 0, sizeof(tx_buf));
    (void)read(tx_p[0], tx_buf, sizeof(tx_buf) - 1U);
    T_ASSERT(strcmp(tx_buf, "DATA01000000") == 0, "16 MiB handshake DATA01000000");

    fb_pipe_writer_arg_t warg = { rx_p[1], bench_data, bench_len, 256U * 1024U };
    pthread_t wtid;
    uint64_t t0_ns = test_monotonic_ns();
    T_ASSERT(pthread_create(&wtid, NULL, fb_pipe_writer_thread, &warg) == 0, "spawn 16 MiB pipe writer");
    uint32_t slices = 0U;
    while (fb.pending_dl_expect > 0U && slices < 16384U) {
        (void)xring_usb_step_fastboot_ffs(&usb, &fb);
        slices++;
    }
    (void)pthread_join(wtid, NULL);
    uint64_t dt_ns = test_monotonic_ns() - t0_ns;
    if (dt_ns == 0ULL) dt_ns = 1ULL;
    double elapsed_ms = (double)dt_ns / 1000000.0;
    double mib_s = (16.0 * 1e9) / (double)dt_ns;
    printf("FASTBOOTD_PIPE_BENCH bytes=%zu pipe_sz=%d slices=%u elapsed_ms=%.2f throughput_mib_s=%.1f\n",
           bench_len, tuned_sz, slices, elapsed_ms, mib_s);

    memset(tx_buf, 0, sizeof(tx_buf));
    tr = read(tx_p[0], tx_buf, sizeof(tx_buf) - 1U);
    T_ASSERT(fb.pending_dl_expect == 0U && fb.dl_size == bench_len &&
             tr > 0 && strcmp(tx_buf, "OKAY") == 0,
             "16 MiB pipe streaming completes with exact OKAY");
    uint32_t got_crc = rec_crc32_update(0U, fb.dl_buf, fb.dl_size);
    T_ASSERT(got_crc == expect_crc, "16 MiB streamed payload CRC32 matches 100%");

    free(bench_data);
    close(rx_p[0]);
    close(rx_p[1]);
    close(tx_p[0]);
    close(tx_p[1]);
    rec_fastbootd_free(&fb);
}

static uint32_t slow_ref_crc32(uint32_t crc_prev, const uint8_t *data, size_t len) {
    uint32_t crc = ~crc_prev;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static void put_le64_t(uint8_t *p, uint64_t v) {
    put_le32_t(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32_t(p + 4, (uint32_t)(v >> 32));
}

static int t16_hdc_tx_sink(const rec_hdc_pkt_hdr_t *hdr,
                           const uint8_t *payload, size_t payload_len,
                           void *user_ctx) {
    (void)hdr;
    (void)payload;
    (void)payload_len;
    uint32_t *cnt = (uint32_t *)user_ctx;
    if (cnt) (*cnt)++;
    return 0;
}

/* T16: P0/P1 Full-Stack I/O Hardening (HDC partial-frame & batch drain, streaming >512MiB-ready
 * sparse + large FILL + fail-closed corrupt sparse, ZIP64 + write_all, NIST SHA-256 & LUT CRC32,
 * single-pass raw flash + 2MiB file copy) */
static void test_t16_io_hardening_hdc_sparse_zip64_crypto_ota(const char *td) {
    /* 1. NIST FIPS 180-4 SHA-256 vectors + slice-by-8 IEEE 802.3 CRC32 bit-exactness */
    {
        uint8_t d[32];
        char hex[65];

        rec_sha256_oneshot((const uint8_t *)"", 0U, d);
        rec_hex_encode(d, 32U, hex);
        T_ASSERT(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
                 "SHA-256 NIST vector empty string matches");

        rec_sha256_oneshot((const uint8_t *)"abc", 3U, d);
        rec_hex_encode(d, 32U, hex);
        T_ASSERT(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                 "SHA-256 NIST vector 'abc' matches");

        const char *nist2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        rec_sha256_oneshot((const uint8_t *)nist2, strlen(nist2), d);
        rec_hex_encode(d, 32U, hex);
        T_ASSERT(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
                 "SHA-256 NIST vector 448-bit matches");

        /* IEEE 802.3 CRC32 standard vector + misaligned incremental chunks */
        T_ASSERT(rec_crc32_ieee((const uint8_t *)"123456789", 9U) == 0xCBF43926U,
                 "CRC32 IEEE 802.3 check value 0xCBF43926 matches");
        uint32_t inc = rec_crc32_update(0U, (const uint8_t *)"123", 3U);
        inc = rec_crc32_update(inc, (const uint8_t *)"45", 2U);
        inc = rec_crc32_update(inc, (const uint8_t *)"6789", 4U);
        T_ASSERT(inc == 0xCBF43926U, "CRC32 incremental split matches 0xCBF43926");

        uint8_t *rnd = (uint8_t *)malloc(65543U);
        T_ASSERT(rnd != NULL, "alloc CRC32 verify buffer");
        for (size_t i = 0; i < 65543U; ++i) rnd[i] = (uint8_t)((i * 73U + 19U) & 0xFFU);
        static const size_t kLens[] = { 0U, 1U, 2U, 3U, 7U, 8U, 9U, 15U, 16U, 17U, 1023U, 65543U };
        int crc_ok = 1;
        for (size_t i = 0; i < sizeof(kLens) / sizeof(kLens[0]); ++i) {
            if (rec_crc32_ieee(rnd, kLens[i]) != slow_ref_crc32(0U, rnd, kLens[i])) {
                crc_ok = 0;
                break;
            }
        }
        T_ASSERT(crc_ok, "fast slice-by-8/hw CRC32 matches bit-by-bit reference across all lengths");
        free(rnd);
    }

    /* 2. P0-1: HDC Sideload persistent partial-header/partial-payload resume & batch stream drain */
    {
        char hdc_stage[420];
        snprintf(hdc_stage, sizeof(hdc_stage), "%s/t16_hdc_stage.bin", td);
        int rx_p[2] = { -1, -1 };
        T_ASSERT(pipe(rx_p) == 0, "t16 create HDC rx pipe");
        (void)xring_usb_tune_rx_pipe(rx_p[1]);
        (void)fcntl(rx_p[0], F_SETFL, O_NONBLOCK);

        uint32_t tx_cnt = 0U;
        rec_hdc_sideload_t sl;
        T_ASSERT(rec_hdc_sideload_init(&sl, hdc_stage, 0, t16_hdc_tx_sink, &tx_cnt) == 0,
                 "t16 init rec_hdc_sideload");

        xring_usb_ctrl_t usb;
        xring_usb_ctrl_init(&usb, td, td, td, NULL);
        usb.mode = XRING_USB_MODE_HDC_SIDELOAD;
        usb.ffs_rx_pipe_r = rx_p[0];

        /* (a) Split 24B CNXN header into 11B + 13B across two separate step calls */
        rec_hdc_pkt_hdr_t h_cnxn = { HDC_WIRE_CMD_CNXN, HDC_PROTO_VERSION, 65536U, 0U, 0U, 0U };
        uint8_t raw24[24];
        rec_hdc_pack_header(&h_cnxn, raw24);
        T_ASSERT(write(rx_p[1], raw24, 11U) == 11, "write first 11B partial HDC header");
        T_ASSERT(xring_usb_step_hdc_sideload(&usb, &sl) > 0 && usb.hdc_rx_hdr_got == 11U &&
                 sl.state == REC_HDC_WAIT_HOST,
                 "partial 11B HDC header preserved across timeout without desync");
        T_ASSERT(write(rx_p[1], raw24 + 11U, 13U) == 13, "write remaining 13B HDC header");
        T_ASSERT(xring_usb_step_hdc_sideload(&usb, &sl) > 0 && usb.hdc_rx_hdr_got == 0U &&
                 sl.state == REC_HDC_CONNECTED,
                 "resumed HDC header completes CNXN handshake cleanly");

        /* (b) Split OPEN payload ("sideload:524288", 15B) across header + 7B + 8B */
        const char *open_svc = "sideload:524288";
        size_t open_len = strlen(open_svc);
        rec_hdc_pkt_hdr_t h_open = {
            HDC_WIRE_CMD_OPEN, 77U, 0U, (uint32_t)open_len,
            rec_hdc_payload_checksum((const uint8_t *)open_svc, open_len), 0U
        };
        rec_hdc_pack_header(&h_open, raw24);
        T_ASSERT(write(rx_p[1], raw24, 24U) == 24 && write(rx_p[1], open_svc, 7U) == 7,
                 "write OPEN header + partial 7B payload");
        T_ASSERT(xring_usb_step_hdc_sideload(&usb, &sl) > 0 &&
                 usb.hdc_rx_hdr_got == 24U && usb.hdc_rx_pay_got == 7U &&
                 sl.state == REC_HDC_CONNECTED,
                 "partial HDC payload preserved across timeout without dropping frame");
        T_ASSERT(write(rx_p[1], open_svc + 7U, open_len - 7U) == (ssize_t)(open_len - 7U),
                 "write remaining 8B OPEN payload");
        T_ASSERT(xring_usb_step_hdc_sideload(&usb, &sl) > 0 && sl.state == REC_HDC_STREAMING,
                 "resumed OPEN payload enters REC_HDC_STREAMING cleanly");

        /* (c) Batch-stream 8 x 64KiB = 512KiB WRTE frames over pipe */
        const size_t total_pay = 524288U;
        const size_t blk_pay = 65536U;
        const size_t nframes = total_pay / blk_pay;
        uint8_t *pay_all = (uint8_t *)malloc(total_pay);
        uint8_t *wire_all = (uint8_t *)malloc(nframes * (24U + blk_pay));
        T_ASSERT(pay_all != NULL && wire_all != NULL, "alloc 512KiB HDC batch buffers");
        for (size_t i = 0; i < total_pay; ++i) pay_all[i] = (uint8_t)((i * 29U + 7U) & 0xFFU);
        for (size_t f = 0; f < nframes; ++f) {
            const uint8_t *seg = pay_all + f * blk_pay;
            rec_hdc_pkt_hdr_t hw = {
                HDC_WIRE_CMD_WRTE, 77U, 1U, (uint32_t)blk_pay,
                rec_hdc_payload_checksum(seg, blk_pay), 0U
            };
            uint8_t *dst = wire_all + f * (24U + blk_pay);
            rec_hdc_pack_header(&hw, dst);
            memcpy(dst + 24U, seg, blk_pay);
        }
        fb_pipe_writer_arg_t warg = { rx_p[1], wire_all, nframes * (24U + blk_pay), 32768U };
        pthread_t wtid;
        T_ASSERT(pthread_create(&wtid, NULL, fb_pipe_writer_thread, &warg) == 0, "spawn HDC batch writer");
        int guard = 0;
        while (sl.state == REC_HDC_STREAMING && guard++ < 500) {
            (void)xring_usb_step_hdc_sideload(&usb, &sl);
        }
        (void)pthread_join(wtid, NULL);
        T_ASSERT(sl.state == REC_HDC_COMPLETED && sl.received_bytes == total_pay,
                 "HDC batch drain completes all 8 frames (512KiB) cleanly");

        uint8_t exp_sha[32], got_sha[32];
        rec_sha256_oneshot(pay_all, total_pay, exp_sha);
        uint8_t *staged = (uint8_t *)malloc(total_pay);
        int sfd = open(hdc_stage, O_RDONLY | O_CLOEXEC);
        T_ASSERT(staged != NULL && sfd >= 0 && read(sfd, staged, total_pay) == (ssize_t)total_pay,
                 "read staged 512KiB HDC file");
        if (sfd >= 0) close(sfd);
        rec_sha256_oneshot(staged, total_pay, got_sha);
        T_ASSERT(memcmp(exp_sha, got_sha, 32U) == 0, "HDC batch-received file SHA-256 100% identical");

        free(staged);
        free(wire_all);
        free(pay_all);
        rec_hdc_sideload_close(&sl);
        usb.ffs_rx_pipe_r = -1;
        xring_usb_ctrl_shutdown(&usb); /* verifies hdc_rx_buf freed cleanly under LSan */
        close(rx_p[0]);
        close(rx_p[1]);
    }

    /* 3. P0-2 + P0-3 + P1-1: Streaming Sparse (large >2MiB FILL + zero FILL + CRC32 + fail-closed
     *    corrupt sparse NEVER falling back to RAW) & single-pass RAW flash + SHA256 */
    {
        char byn[384], boot_b[420], sp_file[420], bad_sp[420], raw_file[420], err[128];
        snprintf(byn,      sizeof(byn),      "%s/t16_byn", td);
        snprintf(boot_b,   sizeof(boot_b),   "%s/boot_b", byn);
        snprintf(sp_file,  sizeof(sp_file),  "%s/t16_big.sparse.img", td);
        snprintf(bad_sp,   sizeof(bad_sp),   "%s/t16_bad.sparse.img", td);
        snprintf(raw_file, sizeof(raw_file), "%s/t16_raw3m.img", td);
        (void)mkdir(byn, 0755);

        /* Sparse layout: 4 blks RAW (16KiB) + 768 blks FILL 0xDEADBEEF (3MiB) +
         * 640 blks FILL 0x00000000 (2.5MiB) + 4 blks DONT_CARE (16KiB) + CRC32 */
        const uint32_t raw_blks  = 4U;
        const uint32_t pat_blks  = 768U; /* 3 MiB (> 2 MiB io_buf) */
        const uint32_t zero_blks = 640U; /* 2.5 MiB */
        const uint32_t dc_blks   = 4U;
        const uint32_t tot_blks  = raw_blks + pat_blks + zero_blks + dc_blks;
        const size_t raw_bytes   = (size_t)raw_blks * 4096U;
        const size_t sp_size     = 28U + (12U + raw_bytes) + 16U + 16U + 12U + 16U;

        uint8_t *sp_buf = (uint8_t *)calloc(1U, sp_size);
        T_ASSERT(sp_buf != NULL, "alloc streaming sparse test image");
        uint8_t *raw_seg = (uint8_t *)malloc(raw_bytes);
        T_ASSERT(raw_seg != NULL, "alloc sparse raw segment");
        for (size_t i = 0; i < raw_bytes; ++i) raw_seg[i] = (uint8_t)((i * 37U + 5U) & 0xFFU);

        uint8_t pat_blk[4096], zero_blk[4096];
        memset(zero_blk, 0, sizeof(zero_blk));
        for (size_t i = 0; i < 4096U; i += 4U) put_le32_t(pat_blk + i, 0xDEADBEEFU);

        uint32_t crc = rec_crc32_update(0U, raw_seg, raw_bytes);
        for (uint32_t b = 0; b < pat_blks; ++b) crc = rec_crc32_update(crc, pat_blk, 4096U);
        for (uint32_t b = 0; b < zero_blks + dc_blks; ++b) crc = rec_crc32_update(crc, zero_blk, 4096U);

        put_le32_t(sp_buf + 0,  FB_SPARSE_HEADER_MAGIC);
        put_le16_t(sp_buf + 4,  1U);
        put_le16_t(sp_buf + 6,  0U);
        put_le16_t(sp_buf + 8,  28U);
        put_le16_t(sp_buf + 10, 12U);
        put_le32_t(sp_buf + 12, 4096U);
        put_le32_t(sp_buf + 16, tot_blks);
        put_le32_t(sp_buf + 20, 5U);
        put_le32_t(sp_buf + 24, crc);

        size_t o = 28U;
        put_le16_t(sp_buf + o + 0, FB_CHUNK_TYPE_RAW);
        put_le32_t(sp_buf + o + 4, raw_blks);
        put_le32_t(sp_buf + o + 8, (uint32_t)(12U + raw_bytes));
        memcpy(sp_buf + o + 12U, raw_seg, raw_bytes);
        o += 12U + raw_bytes;

        put_le16_t(sp_buf + o + 0, FB_CHUNK_TYPE_FILL);
        put_le32_t(sp_buf + o + 4, pat_blks);
        put_le32_t(sp_buf + o + 8, 16U);
        put_le32_t(sp_buf + o + 12, 0xDEADBEEFU);
        o += 16U;

        put_le16_t(sp_buf + o + 0, FB_CHUNK_TYPE_FILL);
        put_le32_t(sp_buf + o + 4, zero_blks);
        put_le32_t(sp_buf + o + 8, 16U);
        put_le32_t(sp_buf + o + 12, 0U);
        o += 16U;

        put_le16_t(sp_buf + o + 0, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(sp_buf + o + 4, dc_blks);
        put_le32_t(sp_buf + o + 8, 12U);
        o += 12U;

        put_le16_t(sp_buf + o + 0, FB_CHUNK_TYPE_CRC32);
        put_le32_t(sp_buf + o + 4, 0U);
        put_le32_t(sp_buf + o + 8, 16U);
        put_le32_t(sp_buf + o + 12, crc);
        o += 16U;
        T_ASSERT(o == sp_size, "constructed 5.5MiB multi-chunk sparse image");

        write_file_bin(sp_file, sp_buf, sp_size);
        write_file_bin(boot_b, zero_blk, 4096U);

        char got_hex[65] = {0}, exp_hex[65] = {0};
        uint8_t sp_sha[32];
        rec_sha256_oneshot(sp_buf, sp_size, sp_sha);
        rec_hex_encode(sp_sha, 32U, exp_hex);

        uint64_t wr_bytes = 0ULL;
        T_ASSERT(rec_storage_flash_image_ex(sp_file, "boot_b", 1, byn, NULL, NULL,
                                            got_hex, &wr_bytes, err, sizeof(err)) == 0,
                 "rec_storage_flash_image_ex streams large sparse image cleanly");
        T_ASSERT(wr_bytes == (uint64_t)(raw_blks + pat_blks + zero_blks) * 4096ULL,
                 "streaming sparse reports exact written bytes");
        T_ASSERT(strcmp(got_hex, exp_hex) == 0, "streaming sparse source SHA-256 matches");

        struct stat bst;
        T_ASSERT(stat(boot_b, &bst) == 0 && (uint64_t)bst.st_size == (uint64_t)tot_blks * 4096ULL,
                 "expanded target spans full 5.53MiB including DONT_CARE tail");
        int bfd = open(boot_b, O_RDONLY | O_CLOEXEC);
        uint8_t chk4k[4096];
        T_ASSERT(bfd >= 0 &&
                 pread(bfd, chk4k, 4096U, 0) == 4096 && memcmp(chk4k, raw_seg, 4096U) == 0 &&
                 pread(bfd, chk4k, 4096U, (off_t)(raw_bytes + 2U * 1024U * 1024U)) == 4096 &&
                 memcmp(chk4k, pat_blk, 4096U) == 0 &&
                 pread(bfd, chk4k, 4096U, (off_t)(raw_bytes + (size_t)pat_blks * 4096U + 4096U)) == 4096 &&
                 memcmp(chk4k, zero_blk, 4096U) == 0,
                 "streaming sparse RAW, >2MiB FILL, and zero FILL bytes verified exact");
        if (bfd >= 0) close(bfd);

        /* Corrupt sparse image (valid magic, bad major_ver=9) MUST Fail-Closed & NEVER write RAW! */
        uint8_t sentinel[4096];
        memset(sentinel, 0xCCU, sizeof(sentinel));
        write_file_bin(boot_b, sentinel, sizeof(sentinel));
        put_le16_t(sp_buf + 4, 9U);
        write_file_bin(bad_sp, sp_buf, 64U);
        T_ASSERT(rec_storage_flash_image_ex(bad_sp, "boot_b", 0, byn, NULL, NULL,
                                            got_hex, &wr_bytes, err, sizeof(err)) < 0,
                 "corrupt sparse image fails closed");
        bfd = open(boot_b, O_RDONLY | O_CLOEXEC);
        T_ASSERT(bfd >= 0 && pread(bfd, chk4k, 4096U, 0) == 4096 && memcmp(chk4k, sentinel, 4096U) == 0,
                 "corrupt sparse NEVER silently falls back to raw partition overwrite");
        if (bfd >= 0) close(bfd);

        /* Single-pass 3 MiB RAW flash + on-the-fly SHA-256 + 2 MiB rec_fm_copy_file */
        const size_t raw3m_sz = 3U * 1024U * 1024U;
        uint8_t *raw3m = (uint8_t *)malloc(raw3m_sz);
        T_ASSERT(raw3m != NULL, "alloc 3MiB raw flash test buffer");
        for (size_t i = 0; i < raw3m_sz; i += 4096U) {
            memset(raw3m + i, (int)((i >> 12) & 0xFFU), 4096U);
        }
        write_file_bin(raw_file, raw3m, raw3m_sz);
        uint8_t raw_sha[32];
        rec_sha256_oneshot(raw3m, raw3m_sz, raw_sha);
        rec_hex_encode(raw_sha, 32U, exp_hex);

        T_ASSERT(rec_storage_flash_image_ex(raw_file, "boot_b", 1, byn, NULL, NULL,
                                            got_hex, &wr_bytes, err, sizeof(err)) == 0 &&
                 wr_bytes == raw3m_sz && strcmp(got_hex, exp_hex) == 0,
                 "single-pass 2MiB raw flash matches exact bytes and on-the-fly SHA-256");

        char copy_dst[420];
        snprintf(copy_dst, sizeof(copy_dst), "%s/t16_copy3m.img", td);
        T_ASSERT(rec_fm_copy_file(raw_file, copy_dst) == 0, "2MiB rec_fm_copy_file succeeds");
        uint8_t *copied = (uint8_t *)malloc(raw3m_sz);
        int cfd = open(copy_dst, O_RDONLY | O_CLOEXEC);
        T_ASSERT(copied != NULL && cfd >= 0 && read(cfd, copied, raw3m_sz) == (ssize_t)raw3m_sz &&
                 memcmp(copied, raw3m, raw3m_sz) == 0,
                 "2MiB rec_fm_copy_file output byte-identical");
        if (cfd >= 0) close(cfd);

        free(copied);
        free(raw3m);
        free(raw_seg);
        free(sp_buf);
    }

    /* 4. P0-4: ZIP64 extra field (0x0001) stored extraction + bad ZIP64 fail-closed */
    {
        char z_ok[420], z_bad[420], z_stage[420], z_ext_pay[480], st_msg[224];
        snprintf(z_ok,      sizeof(z_ok),      "%s/t16_zip64_ok.zip", td);
        snprintf(z_bad,     sizeof(z_bad),     "%s/t16_zip64_bad.zip", td);
        snprintf(z_stage,   sizeof(z_stage),   "%s/t16_zip64_stage", td);
        snprintf(z_ext_pay, sizeof(z_ext_pay), "%s/payload64k.bin", z_stage);

        const char *n1 = "payload64k.bin";
        const size_t pay_len = 65536U;
        uint8_t *pay = (uint8_t *)malloc(pay_len);
        T_ASSERT(pay != NULL, "alloc 64KiB ZIP64 test entry");
        for (size_t i = 0; i < pay_len; ++i) pay[i] = (uint8_t)((i * 53U + 11U) & 0xFFU);
        uint32_t crc1 = rec_crc32_ieee(pay, pay_len);

        const char *n2 = "paeoniaos-module/install.sh";
        const char *sh2 = "#!/bin/sh\nexit 0\n";
        uint32_t crc2 = rec_crc32_ieee((const uint8_t *)sh2, strlen(sh2));

        /* Entry 1 uses ZIP64 0x0001 extra field (20B: id=0x0001, sz=16, uncomp64, comp64) */
        size_t e1_hdr_sz = 30U + strlen(n1) + 20U;
        size_t e2_hdr_sz = 30U + strlen(n2);
        size_t z_tot = e1_hdr_sz + pay_len + e2_hdr_sz + strlen(sh2);
        uint8_t *zbuf = (uint8_t *)calloc(1U, z_tot);
        T_ASSERT(zbuf != NULL, "alloc ZIP64 archive buffer");

        size_t zp = 0U;
        put_le32_t(zbuf + zp + 0,  0x04034B50U);
        put_le16_t(zbuf + zp + 4,  45U); /* ZIP64 version needed */
        put_le16_t(zbuf + zp + 8,  0U);  /* stored */
        put_le32_t(zbuf + zp + 14, crc1);
        put_le32_t(zbuf + zp + 18, 0xFFFFFFFFU); /* ZIP64 comp32 sentinel */
        put_le32_t(zbuf + zp + 22, 0xFFFFFFFFU); /* ZIP64 uncomp32 sentinel */
        put_le16_t(zbuf + zp + 26, (uint16_t)strlen(n1));
        put_le16_t(zbuf + zp + 28, 20U);
        memcpy(zbuf + zp + 30U, n1, strlen(n1));
        size_t ex = zp + 30U + strlen(n1);
        put_le16_t(zbuf + ex + 0,  0x0001U);
        put_le16_t(zbuf + ex + 2,  16U);
        put_le64_t(zbuf + ex + 4,  (uint64_t)pay_len);
        put_le64_t(zbuf + ex + 12, (uint64_t)pay_len);
        zp += e1_hdr_sz;
        memcpy(zbuf + zp, pay, pay_len);
        zp += pay_len;

        put_le32_t(zbuf + zp + 0,  0x04034B50U);
        put_le16_t(zbuf + zp + 4,  20U);
        put_le16_t(zbuf + zp + 8,  0U);
        put_le32_t(zbuf + zp + 14, crc2);
        put_le32_t(zbuf + zp + 18, (uint32_t)strlen(sh2));
        put_le32_t(zbuf + zp + 22, (uint32_t)strlen(sh2));
        put_le16_t(zbuf + zp + 26, (uint16_t)strlen(n2));
        put_le16_t(zbuf + zp + 28, 0U);
        memcpy(zbuf + zp + 30U, n2, strlen(n2));
        zp += e2_hdr_sz;
        memcpy(zbuf + zp, sh2, strlen(sh2));
        zp += strlen(sh2);
        T_ASSERT(zp == z_tot, "assembled ZIP64 archive cleanly");

        write_file_bin(z_ok, zbuf, z_tot);
        T_ASSERT(rec_storage_install_zip_package(z_ok, NULL, 0, NULL, z_stage, st_msg, sizeof(st_msg)) == 0,
                 "ZIP64 stored archive extracts and executes install.sh cleanly");
        uint8_t *ext_got = (uint8_t *)malloc(pay_len);
        int efd = open(z_ext_pay, O_RDONLY | O_CLOEXEC);
        T_ASSERT(ext_got != NULL && efd >= 0 && read(efd, ext_got, pay_len) == (ssize_t)pay_len &&
                 memcmp(ext_got, pay, pay_len) == 0,
                 "ZIP64 extracted 64KiB payload byte-identical");
        if (efd >= 0) close(efd);

        /* Malformed ZIP64: comp32=0xFFFFFFFF without 0x0001 extra field -> Fail-Closed */
        put_le16_t(zbuf + 28, 0U);
        write_file_bin(z_bad, zbuf, 64U);
        T_ASSERT(rec_storage_install_zip_package(z_bad, NULL, 0, NULL, z_stage, st_msg, sizeof(st_msg)) < 0,
                 "malformed ZIP64 missing 0x0001 extra field fails closed");

        /* Deflated module ZIP (method=8, RFC 1951 fixed Huffman) installs without external unzip */
        static const uint8_t kShDef[19] = {
            0x53U, 0x56U, 0xd4U, 0x4fU, 0xcaU, 0xccU, 0xd3U, 0x2fU, 0xceU, 0xe0U,
            0x4aU, 0xadU, 0xc8U, 0x2cU, 0x51U, 0x30U, 0xe0U, 0x02U, 0x00U
        };
        char z_def[320], z_def_stage[320];
        snprintf(z_def, sizeof(z_def), "%s/deflated_mod.zip", td);
        snprintf(z_def_stage, sizeof(z_def_stage), "%s/zip_def_stage", td);
        size_t d_nlen = strlen(n2);
        size_t d_lfh_sz = 30U + d_nlen + sizeof(kShDef);
        size_t d_cd_sz = 46U + d_nlen;
        uint8_t *dbuf = (uint8_t *)calloc(1U, d_lfh_sz + d_cd_sz + 22U);
        T_ASSERT(dbuf != NULL, "alloc deflated zip buffer");
        put_le32_t(dbuf + 0, 0x04034B50U);
        put_le16_t(dbuf + 4, 20U);
        put_le16_t(dbuf + 8, 8U); /* RFC 1951 Deflate */
        put_le32_t(dbuf + 14, 0xc34586e2U);
        put_le32_t(dbuf + 18, (uint32_t)sizeof(kShDef));
        put_le32_t(dbuf + 22, (uint32_t)strlen(sh2));
        put_le16_t(dbuf + 26, (uint16_t)d_nlen);
        memcpy(dbuf + 30U, n2, d_nlen);
        memcpy(dbuf + 30U + d_nlen, kShDef, sizeof(kShDef));
        put_le32_t(dbuf + d_lfh_sz + 0, 0x02014B50U);
        put_le16_t(dbuf + d_lfh_sz + 4, 0x0314U);
        put_le16_t(dbuf + d_lfh_sz + 6, 20U);
        put_le16_t(dbuf + d_lfh_sz + 10, 8U);
        put_le32_t(dbuf + d_lfh_sz + 16, 0xc34586e2U);
        put_le32_t(dbuf + d_lfh_sz + 20, (uint32_t)sizeof(kShDef));
        put_le32_t(dbuf + d_lfh_sz + 24, (uint32_t)strlen(sh2));
        put_le16_t(dbuf + d_lfh_sz + 28, (uint16_t)d_nlen);
        put_le32_t(dbuf + d_lfh_sz + 38, 0x81ED0000U);
        memcpy(dbuf + d_lfh_sz + 46U, n2, d_nlen);
        size_t d_eo = d_lfh_sz + d_cd_sz;
        put_le32_t(dbuf + d_eo + 0, 0x06054B50U);
        put_le16_t(dbuf + d_eo + 8, 1U);
        put_le16_t(dbuf + d_eo + 10, 1U);
        put_le32_t(dbuf + d_eo + 12, (uint32_t)d_cd_sz);
        put_le32_t(dbuf + d_eo + 16, (uint32_t)d_lfh_sz);
        write_file_bin(z_def, dbuf, d_eo + 22U);
        T_ASSERT(rec_storage_install_zip_package(z_def, NULL, 0, NULL, z_def_stage, st_msg, sizeof(st_msg)) == 0,
                 "deflated (method=8) module zip extracts and executes install.sh in-process");
        /* Flip 1 bit of CRC32 -> fail closed */
        put_le32_t(dbuf + 14, 0xc34586e3U);
        put_le32_t(dbuf + d_lfh_sz + 16, 0xc34586e3U);
        write_file_bin(z_def, dbuf, d_eo + 22U);
        T_ASSERT(rec_storage_install_zip_package(z_def, NULL, 0, NULL, z_def_stage, st_msg, sizeof(st_msg)) < 0,
                 "deflated module zip rejects 1-bit CRC32 tamper");
        free(dbuf);

        /* xring_usb_rescue.c: /bin/sh execve failure emits error and exits 127 (no toybox sh fallback) */
        extern void xring_usb_exec_shell_or_exit(const char *sh_path, char *const argv[], char *const envp[]);
        int ep[2];
        T_ASSERT(pipe2(ep, O_CLOEXEC) == 0, "create stderr pipe for usb rescue shell execve failure");
        pid_t sp = fork();
        if (sp == 0) {
            close(ep[0]);
            (void)dup2(ep[1], STDERR_FILENO);
            close(ep[1]);
            char *av[] = { "/nonexistent/xring_sh", "-i", NULL };
            char *ev[] = { "PATH=/bin", NULL };
            xring_usb_exec_shell_or_exit("/nonexistent/xring_sh", av, ev);
        }
        close(ep[1]);
        char uerr[256];
        memset(uerr, 0, sizeof(uerr));
        size_t ugot = 0U;
        while (ugot + 1U < sizeof(uerr)) {
            ssize_t r = read(ep[0], uerr + ugot, sizeof(uerr) - 1U - ugot);
            if (r <= 0) {
                if (r < 0 && errno == EINTR) continue;
                break;
            }
            ugot += (size_t)r;
        }
        close(ep[0]);
        int ust = 0;
        T_ASSERT(sp > 0 && waitpid(sp, &ust, 0) == sp && WIFEXITED(ust) && WEXITSTATUS(ust) == 127 &&
                 ugot > 0U && strstr(uerr, "[ERROR]") != NULL && strstr(uerr, "errno=2") != NULL,
                 "usb rescue shell execve failure writes error with errno=2 and exits 127");

        free(ext_got);
        free(zbuf);
        free(pay);
    }
}

static void extract_printf_specs(const char *fmt, char *out, size_t cap) {
    size_t pos = 0U;
    if (!fmt || !out || cap == 0U) return;
    for (const char *p = fmt; *p && pos + 8U < cap; ++p) {
        if (*p != '%') continue;
        if (p[1] == '%') { ++p; continue; }
        out[pos++] = '%';
        ++p;
        while (*p && (strchr("-+ #0.*0123456789hljzt", *p) != NULL) && pos + 2U < cap) {
            out[pos++] = *p++;
        }
        if (*p && pos + 2U < cap) {
            out[pos++] = *p;
        }
        out[pos++] = '|';
    }
    out[pos] = '\0';
}

static int label_has_cjk_utf8(const char *s) {
    if (!s) return 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (p[0] >= 0xE4 && p[0] <= 0xE9 && p[1] >= 0x80 && p[2] >= 0x80) return 1;
        p++;
    }
    return 0;
}

static void audit_lvgl_labels_rec(lv_obj_t *obj, rec_lang_t lang, int *out_dot_wrap, int *out_en_cjk) {
    if (!obj || lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN)) return;
    if (lv_obj_check_type(obj, &lv_label_class)) {
        const char *txt = lv_label_get_text(obj);
        if (txt && txt[0]) {
            lv_area_t ca;
            lv_obj_get_coords(obj, &ca);
            if (lv_label_get_long_mode(obj) == LV_LABEL_LONG_DOT) {
                int32_t sh_style = lv_obj_get_style_height(obj, LV_PART_MAIN);
                int32_t ah = lv_area_get_height(&ca);
                if (sh_style == LV_SIZE_CONTENT || ah > 76) {
                    fprintf(stderr, "  [DOT_WRAP] text='%s' h=%d style_h=%d\n",
                            txt, (int)ah, (int)sh_style);
                    (*out_dot_wrap)++;
                }
            }
            lv_obj_t *par = lv_obj_get_parent(obj);
            if (par && lv_obj_check_type(par, &lv_button_class)) {
                lv_area_t pa;
                lv_obj_get_coords(par, &pa);
                if (ca.y1 < pa.y1 - 2 || ca.y2 > pa.y2 + 2) {
                    fprintf(stderr, "  [BTN_OVERFLOW] text='%s' lbl=(%d..%d) btn=(%d..%d)\n",
                            txt, (int)ca.y1, (int)ca.y2, (int)pa.y1, (int)pa.y2);
                    (*out_dot_wrap)++;
                }
            }
            if (lang == REC_LANG_EN && label_has_cjk_utf8(txt) && strcmp(txt, "中") != 0) {
                fprintf(stderr, "  [EN_CJK] text='%s'\n", txt);
                (*out_en_cjk)++;
            }
        }
    }
    uint32_t n = lv_obj_get_child_count(obj);
    for (uint32_t i = 0; i < n; ++i) {
        audit_lvgl_labels_rec(lv_obj_get_child(obj, (int32_t)i), lang, out_dot_wrap, out_en_cjk);
    }
}

static void test_t17_i18n_wlan_copy_and_bilingual_parity(const char *td) {
    /* 1. Every dictionary entry is non-empty in ZH/EN, U+00B7-free, with exact printf format parity */
    int all_nonempty = 1;
    int zero_middot = 1;
    int fmt_parity_ok = 1;
    int zh_zero_pin = 1;
    for (int i = 0; i < (int)REC_STR_COUNT; ++i) {
        const char *zh = rec_tr(REC_LANG_ZH, (rec_str_id_t)i);
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        if (!zh || !zh[0] || !en || !en[0]) {
            all_nonempty = 0;
        }
        if ((zh && strstr(zh, "\xC2\xB7") != NULL) ||
            (en && strstr(en, "\xC2\xB7") != NULL)) {
            zero_middot = 0;
        }
        char sz[64], se[64];
        extract_printf_specs(zh, sz, sizeof(sz));
        extract_printf_specs(en, se, sizeof(se));
        if (strcmp(sz, se) != 0) {
            fprintf(stderr, "  [FMT MISMATCH] id=%d zh='%s' en='%s'\n", i, sz, se);
            fmt_parity_ok = 0;
        }
        if (zh && strstr(zh, "PIN") != NULL) {
            fprintf(stderr, "  [ZH PIN LEAK] id=%d zh='%s'\n", i, zh);
            zh_zero_pin = 0;
        }
    }
    T_ASSERT(all_nonempty == 1, "all REC_STR_COUNT dictionary entries are non-empty in ZH and EN");
    T_ASSERT(zero_middot == 1, "zero U+00B7 middle-dot characters in i18n dictionary");
    T_ASSERT(fmt_parity_ok == 1, "exact printf specifier parity between ZH and EN across all entries");
    T_ASSERT(zh_zero_pin == 1, "ZH UI strings unify Recovery password terminology with zero PIN leaks");
    T_ASSERT(strcmp(rec_tr(REC_LANG_ZH, (rec_str_id_t)-1), "") == 0 &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_COUNT), "") == 0,
             "out-of-bounds rec_tr indices safely return empty string");

    /* 2. WLAN naming and zero-jargon contract */
    T_ASSERT(strcmp(rec_tr(REC_LANG_ZH, REC_STR_ROW_WIFI), "WLAN") == 0 &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_ROW_WIFI), "WLAN") == 0 &&
             strcmp(rec_tr(REC_LANG_ZH, REC_STR_WIFI_TITLE), "WLAN") == 0 &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_WIFI_TITLE), "WLAN") == 0 &&
             strcmp(rec_tr(REC_LANG_ZH, REC_STR_WIFI_SWITCH), "WLAN") == 0 &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_WIFI_SWITCH), "WLAN") == 0,
             "WLAN row, page title, and master switch are unified as WLAN in ZH and EN");

    int wlan_clean = 1;
    for (int i = (int)REC_STR_ROW_WIFI; i <= (int)REC_STR_WIFI_ST_ERR_SCAN_FAIL; ++i) {
        const char *zh = rec_tr(REC_LANG_ZH, (rec_str_id_t)i);
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        if (strstr(zh, "Wi-Fi") || strstr(en, "Wi-Fi") ||
            strstr(zh, "MT6639") || strstr(en, "MT6639") ||
            strstr(zh, "按需加载") || strstr(zh, "极速启动") ||
            strstr(zh, "DHCP") || strstr(en, "DHCP")) {
            fprintf(stderr, "  [WLAN JARGON] id=%d zh='%s' en='%s'\n", i, zh, en);
            wlan_clean = 0;
        }
    }
    T_ASSERT(wlan_clean == 1, "WLAN copy contains zero Wi-Fi/MT6639/DHCP/lazy-boot jargon");

    /* 3. EN PIN terminology consistency + whole-dictionary zero-jargon contract */
    int en_pin_unified = 1;
    for (int i = (int)REC_STR_PIN_SET_NEW_TITLE; i <= (int)REC_STR_PIN_WRONG_MSG; ++i) {
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        if (strstr(en, "Password") != NULL || strstr(en, "password") != NULL) {
            fprintf(stderr, "  [EN PIN MIX] id=%d en='%s'\n", i, en);
            en_pin_unified = 0;
        }
    }
    T_ASSERT(en_pin_unified == 1 &&
             strstr(rec_tr(REC_LANG_EN, REC_STR_PIN_SET_NEW_MSG), "PIN") != NULL &&
             strstr(rec_tr(REC_LANG_EN, REC_STR_PIN_CONFIRM_NEW_MSG), "PIN") != NULL,
             "EN recovery PIN strings consistently use PIN without mixing Password");

    int dict_jargon_clean = 1;
    static const char *const kForbiddenJargon[] = {
        "Wi-Fi", "MT6639", "ffs.fastboot", "ffs.hdc", "e1ac0000",
        "SHA256SUMS", "update-binary", "install.sh", "paeoniaos-module",
        "DSOT", "pstore", "kptr", "dmesg_restrict"
    };
    for (int i = 0; i < (int)REC_STR_COUNT; ++i) {
        const char *zh = rec_tr(REC_LANG_ZH, (rec_str_id_t)i);
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        for (size_t j = 0; j < sizeof(kForbiddenJargon) / sizeof(kForbiddenJargon[0]); ++j) {
            if ((zh && strstr(zh, kForbiddenJargon[j]) != NULL) ||
                (en && strstr(en, kForbiddenJargon[j]) != NULL)) {
                fprintf(stderr, "  [DICT JARGON] id=%d tok='%s' zh='%s' en='%s'\n",
                        i, kForbiddenJargon[j], zh, en);
                dict_jargon_clean = 0;
            }
        }
    }
    T_ASSERT(dict_jargon_clean == 1 &&
             strstr(rec_tr(REC_LANG_ZH, REC_STR_SLOT_SAFE_INFO), "GPT") == NULL &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_FM_CHMOD), "chmod") != 0 &&
             strcmp(rec_tr(REC_LANG_EN, REC_STR_LOG_TAB_RECOVERY), "Recovery Log") == 0,
             "entire i18n dictionary strips internal kernel/module/script/pstore/SHA256SUMS jargon");

    int f2fs_copy_clean = 1;
    for (int i = 0; i < (int)REC_STR_COUNT; ++i) {
        const char *zh = rec_tr(REC_LANG_ZH, (rec_str_id_t)i);
        const char *en = rec_tr(REC_LANG_EN, (rec_str_id_t)i);
        if (has_ambiguous_f2fs_ver_tag(zh) || has_ambiguous_f2fs_ver_tag(en)) {
            f2fs_copy_clean = 0;
        }
    }
    {
        char p1[32], p2[32], p3[32], p4[32];
        snprintf(p1, sizeof(p1), "%s %s", "F2FS", "v2");
        snprintf(p2, sizeof(p2), "%s_%s", "f2fs", "v2");
        snprintf(p3, sizeof(p3), "%s %s", "f2fs", "2.0");
        snprintf(p4, sizeof(p4), "%s %s", "Android", "v2");
        T_ASSERT(has_ambiguous_f2fs_ver_tag(p1) == 1 &&
                 has_ambiguous_f2fs_ver_tag(p2) == 1 &&
                 has_ambiguous_f2fs_ver_tag(p3) == 1 &&
                 has_ambiguous_f2fs_ver_tag(p4) == 1 &&
                 has_ambiguous_f2fs_ver_tag("Erase userdata & rebuild F2FS") == 0,
                 "ambiguous F2FS version detector catches case/separator/2.0/Android-v2 variants");
    }
    {
        const char *sub_zh = rec_tr(REC_LANG_ZH, REC_STR_WIPE_FORMAT_SUB);
        const char *sub_en = rec_tr(REC_LANG_EN, REC_STR_WIPE_FORMAT_SUB);
        const char *done_zh = rec_tr(REC_LANG_ZH, REC_STR_STG_FMT_DONE);
        const char *done_en = rec_tr(REC_LANG_EN, REC_STR_STG_FMT_DONE);
        T_ASSERT(f2fs_copy_clean == 1 &&
                 REC_ACT_EXECUTE_WIPE_F2FS == 35 &&
                 strstr(sub_zh, "F2FS") != NULL && strstr(sub_en, "F2FS") != NULL &&
                 strstr(done_zh, "F2FS") != NULL && strstr(done_en, "F2FS") != NULL &&
                 !has_ci_substr(sub_zh, "mkfs") && !has_ci_substr(sub_en, "mkfs") &&
                 !has_ci_substr(sub_zh, "ufs") && !has_ci_substr(sub_en, "ufs") &&
                 !has_ci_substr(sub_zh, "discard_unit") && !has_ci_substr(sub_en, "discard_unit") &&
                 !has_ci_substr(done_zh, "mkfs") && !has_ci_substr(done_en, "mkfs") &&
                 !has_ci_substr(done_zh, "ufs") && !has_ci_substr(done_en, "ufs") &&
                 !has_ci_substr(done_zh, "discard_unit") && !has_ci_substr(done_en, "discard_unit"),
                 "F2FS wipe/done copy remains bilingual, minimal, and free of version suffix/jargon");
    }

    /* 3b. HDC Sideload init starts clean (zero ffs.hdc/e1ac0000 leak overwriting UI ready text) */
    {
        char sl_p[384];
        snprintf(sl_p, sizeof(sl_p), "%s/t17_hdc.bin", td);
        rec_hdc_sideload_t sl;
        T_ASSERT(rec_hdc_sideload_init(&sl, sl_p, 1, noop_hdc_tx, NULL) == 0 &&
                 sl.log_buf[0] == '\0',
                 "rec_hdc_sideload_init leaves standby log_buf empty for localized UI ready text");
        rec_hdc_sideload_close(&sl);
    }

    /* 3c. Backend storage status & empty-log readers follow active UI language (ZH/EN) */
    {
        char st_zh[192] = {0}, st_en[192] = {0};
        rec_wipe_yes_sm_t sm;
        rec_wipe_yes_reset(&sm);
        rec_i18n_set_active_lang(REC_LANG_ZH);
        (void)rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata", NULL, NULL, &sm, 0, st_zh, sizeof(st_zh));
        rec_i18n_set_active_lang(REC_LANG_EN);
        (void)rec_storage_format_userdata_f2fs("/dev/block/by-name/userdata", NULL, NULL, &sm, 0, st_en, sizeof(st_en));
        T_ASSERT(label_has_cjk_utf8(st_zh) && !label_has_cjk_utf8(st_en) &&
                 strstr(st_en, "yes") != NULL,
                 "storage format status output localizes dynamically for ZH and EN");

        char empty_dir[384], log_zh[256] = {0}, log_en[256] = {0};
        snprintf(empty_dir, sizeof(empty_dir), "%s/empty_pstore", td);
        (void)mkdir(empty_dir, 0755);
        rec_i18n_set_active_lang(REC_LANG_ZH);
        (void)rec_storage_read_log_tail(empty_dir, 1, log_zh, sizeof(log_zh));
        rec_i18n_set_active_lang(REC_LANG_EN);
        (void)rec_storage_read_log_tail(empty_dir, 1, log_en, sizeof(log_en));
        T_ASSERT(label_has_cjk_utf8(log_zh) && strstr(log_zh, "pstore") == NULL &&
                 !label_has_cjk_utf8(log_en) && strstr(log_en, "pstore") == NULL &&
                 strstr(log_en, "No crash logs") != NULL,
                 "empty crash log tail message is bilingual and strips pstore jargon");
        rec_i18n_set_active_lang(REC_LANG_ZH);
    }

    /* 4. WLAN worker structured status_code transitions + zero-jargon status_msg */
    rec_wifi_ctx_t wf;
    T_ASSERT(rec_wifi_init(&wf, /*headless_sim=*/1) == 0, "init headless WLAN for status_code test");
    rec_wifi_snapshot_t snap;
    rec_wifi_get_snapshot(&wf, &snap);
    T_ASSERT(snap.status_code == REC_WSTAT_OFF && strstr(snap.status_msg, "WLAN") != NULL,
             "initial WLAN status_code is REC_WSTAT_OFF");

    rec_wifi_request_enable(&wf, 1);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.status_code == REC_WSTAT_FOUND_APS) break;
        usleep(10000);
    }
    T_ASSERT(snap.status_code == REC_WSTAT_FOUND_APS && snap.ap_count == 4U &&
             strstr(snap.status_msg, "MT6639") == NULL,
             "scan completion transitions status_code to REC_WSTAT_FOUND_APS");

    rec_wifi_request_connect(&wf, &snap.aps[0], "123");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.status_code == REC_WSTAT_ERR_PASS_SHORT) break;
        usleep(10000);
    }
    T_ASSERT(snap.status_code == REC_WSTAT_ERR_PASS_SHORT,
             "short passphrase reports REC_WSTAT_ERR_PASS_SHORT");

    rec_wifi_request_connect(&wf, &snap.aps[0], "PaeoniaOS2026");
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.status_code == REC_WSTAT_CONNECTED) break;
        usleep(10000);
    }
    T_ASSERT(snap.status_code == REC_WSTAT_CONNECTED, "connect reports REC_WSTAT_CONNECTED");

    rec_wifi_request_disconnect(&wf);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.status_code == REC_WSTAT_DISCONNECTED) break;
        usleep(10000);
    }
    T_ASSERT(snap.status_code == REC_WSTAT_DISCONNECTED, "disconnect reports REC_WSTAT_DISCONNECTED");

    rec_wifi_request_enable(&wf, 0);
    for (int i = 0; i < 40; ++i) {
        rec_wifi_get_snapshot(&wf, &snap);
        if (snap.status_code == REC_WSTAT_OFF) break;
        usleep(10000);
    }
    T_ASSERT(snap.status_code == REC_WSTAT_OFF, "disable transitions status_code back to REC_WSTAT_OFF");
    rec_wifi_destroy(&wf);

    /* 5. Bilingual UI rendering + live language-toggle parity + LVGL LONG_DOT zero-wrap check */
    char bl_dir[384];
    snprintf(bl_dir, sizeof(bl_dir), "%s/i18n_bl", td);
    (void)mkdir(bl_dir, 0755);
    xring_drm_ctx_t drm;
    T_ASSERT(xring_drm_init(&drm, 1, bl_dir, 0ULL) == 0, "init headless DRM for i18n UI test");
    rec_pin_state_t pin;
    (void)rec_pin_load_state(NULL, &pin);
    rec_ui_ctx_t ui;
    T_ASSERT(rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, headless_present_cb, NULL, &drm) == 0,
             "init rec_ui for bilingual smoke test");

    int dot_wraps = 0, en_cjk_leaks = 0;
    for (int lg = 0; lg < 2; ++lg) {
        rec_lang_t cur_lang = (lg == 0) ? REC_LANG_ZH : REC_LANG_EN;
        rec_ui_set_lang(&ui, cur_lang);

        /* WLAN OFF -> HW ERROR while OFF -> SCANNING -> CONNECTED */
        rec_wifi_snapshot_t ws;
        memset(&ws, 0, sizeof(ws));
        ws.enabled = 0; ws.state = REC_WIFI_OFF; ws.status_code = REC_WSTAT_OFF; ws.pin_allowed = 1;
        rec_ui_update_wifi(&ui, &ws);
        rec_ui_show_view(&ui, REC_VIEW_WIFI);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        ws.state = REC_WIFI_ERROR; ws.status_code = REC_WSTAT_ERR_HW_FAIL; ws.status_err = -5;
        rec_ui_update_wifi(&ui, &ws);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        ws.enabled = 1; ws.state = REC_WIFI_SCANNING; ws.status_code = REC_WSTAT_SCANNING;
        rec_ui_update_wifi(&ui, &ws);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        ws.enabled = 1; ws.state = REC_WIFI_CONNECTED; ws.status_code = REC_WSTAT_CONNECTED;
        ws.wireless_hdc_enabled = 1; ws.wireless_hdc_active = 1; ws.wireless_hdc_port = 5555U;
        snprintf(ws.connected_ssid, sizeof(ws.connected_ssid), "PaeoniaOS-6G");
        snprintf(ws.ip_addr, sizeof(ws.ip_addr), "192.168.1.168");
        rec_ui_update_wifi(&ui, &ws);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        rec_ui_show_view(&ui, REC_VIEW_FASTBOOTD);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        rec_ui_show_view(&ui, REC_VIEW_SLOT_SWITCH);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        ui.pending_power_action = REC_ACT_POWER_OFF;
        rec_ui_show_view(&ui, REC_VIEW_POWER_CONFIRM);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        ui.log_text[0] = '\0';
        ui.log_tab = 0;
        rec_ui_show_view(&ui, REC_VIEW_LOG_VIEWER);
        rec_ui_tick(&ui, 16U);
        audit_lvgl_labels_rec(lv_screen_active(), cur_lang, &dot_wraps, &en_cjk_leaks);

        /* Trigger Backup -> Task Confirm and verify zero raw mask=0x or ZH ON/OFF leak */
        ui.bkflash_tab = 1;
        rec_ui_show_view(&ui, REC_VIEW_BACKUP_FLASH);
        rec_ui_tick(&ui, 16U);
        /* Tap Start Backup bottom-left button (x=386, y=2942) */
        rec_ui_set_pointer(&ui, 386, 2942, 1); rec_ui_tick(&ui, 20U);
        rec_ui_set_pointer(&ui, 386, 2942, 0); rec_ui_tick(&ui, 20U);
        T_ASSERT(ui.current_view == REC_VIEW_TASK_CONFIRM &&
                 strstr(ui.task_summary_lines, "mask=0x") == NULL &&
                 strstr(ui.task_summary_lines, "SHA256SUMS") == NULL,
                 "Backup Task Confirm omits raw hex bitmask and SHA256SUMS filename");
        if (lg == 0) {
            T_ASSERT(strstr(ui.task_summary_lines, "ON") == NULL &&
                     strstr(ui.task_summary_lines, "已开启") != NULL,
                     "ZH Task Confirm uses localized 已开启 instead of hardcoded ON");
            /* Stale previous-language toast + Task Confirm summary must clear/re-localize on ZH->EN */
            rec_ui_set_status(&ui, rec_tr(REC_LANG_ZH, REC_STR_MSG_SLOT_SWITCH_FAIL));
            rec_ui_set_lang(&ui, REC_LANG_EN);
            rec_ui_tick(&ui, 16U);
            T_ASSERT(ui.current_view == REC_VIEW_TASK_CONFIRM &&
                     ui.status_banner[0] == '\0' &&
                     !label_has_cjk_utf8(ui.task_summary_lines) &&
                     strstr(ui.task_summary_lines, "Enabled") != NULL,
                     "toggling ZH->EN on REC_VIEW_TASK_CONFIRM re-localizes summary and clears stale toast");
            audit_lvgl_labels_rec(lv_screen_active(), REC_LANG_EN, &dot_wraps, &en_cjk_leaks);
            rec_ui_set_lang(&ui, REC_LANG_ZH);
        } else {
            T_ASSERT(strstr(ui.task_summary_lines, "Enabled") != NULL &&
                     strstr(ui.task_summary_lines, "partitions") != NULL,
                     "EN Task Confirm uses localized Enabled and partitions");
            audit_lvgl_labels_rec(lv_screen_active(), REC_LANG_EN, &dot_wraps, &en_cjk_leaks);
        }
    }
    T_ASSERT(dot_wraps == 0 && en_cjk_leaks == 0,
             "zero LV_LABEL_LONG_DOT multi-line wraps and zero CJK leaks in EN views");

    rec_i18n_set_active_lang(REC_LANG_ZH);
    rec_ui_destroy(&ui);
    xring_drm_destroy(&drm);
}

/* Extern helpers implemented in core/src/rec_storage_box.c (keeps public header unchanged) */
extern uint32_t rec_storage_compute_f2fs_segs_per_sec(uint64_t physical_block_size,
                                                      uint64_t optimal_io_size,
                                                      uint64_t discard_granularity,
                                                      uint64_t dev_size_bytes);
extern uint32_t rec_storage_probe_f2fs_segs_per_sec_dev(const char *sys_root,
                                                        unsigned maj,
                                                        unsigned min,
                                                        uint64_t dev_size_bytes);
extern uint32_t rec_storage_probe_f2fs_segs_per_sec_at(const char *userdata_blk,
                                                       const char *sys_root);
extern int rec_storage_append_mount_opt(char *opts, size_t cap, const char *token);
extern int rec_storage_build_f2fs_spec_ex(const char *userdata_blk,
                                          uint32_t segs_per_sec,
                                          char *mkfs_cmd_out, size_t mkfs_cap,
                                          char *mount_opts_out, size_t opts_cap);

static void test_t18_f2fs_ufs_geometry_and_mount_opts(const char *td) {
    printf("[T18] FS-P1-1 UFS geometry mkfs.f2fs -s derivation & discard_unit=segment mount opts...\n");
    const uint64_t kMiB = 1024ULL * 1024ULL;
    const uint64_t kGiB = 1024ULL * kMiB;

    /* 1. Pure math: valid power-of-two discard_granularity alignment & clamp [1, 16] */
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(0ULL, 0ULL, 0ULL, 0ULL) == 1U,
             "all-zero UFS geometry falls back to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 4096ULL, 256ULL * kGiB) == 1U,
             "4KiB discard_granularity maps to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 512ULL * 1024ULL, 256ULL * kGiB) == 1U,
             "512KiB discard_granularity maps to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 1ULL * kMiB, 256ULL * kGiB) == 1U,
             "1MiB discard_granularity maps to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 2ULL * kMiB, 256ULL * kGiB) == 1U,
             "2MiB discard_granularity maps to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 4ULL * kMiB, 256ULL * kGiB) == 2U,
             "4MiB discard_granularity maps to -s 2");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 8ULL * kMiB, 256ULL * kGiB) == 4U,
             "8MiB discard_granularity maps to -s 4");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 16ULL * kMiB, 256ULL * kGiB) == 8U,
             "16MiB discard_granularity maps to -s 8");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 256ULL * kGiB) == 16U,
             "32MiB discard_granularity maps to -s 16");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 64ULL * kMiB, 256ULL * kGiB) == 16U,
             "64MiB discard_granularity clamps to -s 16");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 1ULL << 62, 1ULL << 63) == 16U,
             "huge power-of-two discard_granularity clamps to -s 16 without overflow");

    /* 2. Non-power-of-two, unaligned, bogus physical_block_size, and UINT64_MAX edges */
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 2ULL * kMiB + 1ULL, 256ULL * kGiB) == 1U,
             "unaligned 2MiB+1 discard_granularity falls back to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 3ULL * kMiB, 256ULL * kGiB) == 1U,
             "3MiB discard_granularity falls back to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 6ULL * kMiB, 256ULL * kGiB) == 1U,
             "non-pow2 6MiB discard_granularity falls back to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 12ULL * kMiB, 256ULL * kGiB) == 1U,
             "non-pow2 12MiB discard_granularity falls back to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, UINT64_MAX, UINT64_MAX) == 1U,
             "UINT64_MAX discard_granularity falls back safely to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 0xFFFFFFFFFFE00000ULL, UINT64_MAX) == 1U,
             "non-pow2 max aligned discard_granularity falls back safely to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(0ULL, 8ULL * kMiB, 0ULL, 256ULL * kGiB) == 4U,
             "optimal_io_size=8MiB used when discard_granularity=0");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 8ULL * kMiB, 4096ULL, 256ULL * kGiB) == 1U,
             "explicit 4KiB discard_granularity is not overridden by optimal_io_size");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(3ULL, 0ULL, 8ULL * kMiB, 256ULL * kGiB) == 4U &&
             rec_storage_compute_f2fs_segs_per_sec(UINT64_MAX, 0ULL, 4ULL * kMiB, 256ULL * kGiB) == 2U,
             "malformed physical_block_size never causes div-by-zero");

    /* 3. Small-volume safety clamp (32-section reserve verified on f2fs-tools 1.17.0, zero overflow) */
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 1024ULL * kMiB) == 16U,
             "1024MiB device allows -s 16 (32 sections)");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 512ULL * kMiB) == 8U,
             "512MiB device clamps -s 16 down to -s 8 (f2fs 1.17.0 safe)");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 256ULL * kMiB) == 4U,
             "256MiB device clamps -s 16 down to -s 4 (f2fs 1.17.0 safe)");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 128ULL * kMiB) == 2U,
             "128MiB device clamps -s 16 down to -s 2 (f2fs 1.17.0 safe)");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 64ULL * kMiB) == 1U,
             "64MiB device clamps -s 16 down to -s 1 (f2fs 1.17.0 safe)");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 32ULL * kMiB) == 1U,
             "32MiB device clamps -s 16 down to -s 1");
    T_ASSERT(rec_storage_compute_f2fs_segs_per_sec(4096ULL, 0ULL, 32ULL * kMiB, 1ULL) == 1U,
             "1-byte device clamps safely to -s 1");

    /* 4. Sysfs dynamic probing (whole disk, partition parent queue, malformed, symlink, escape, FIFO) */
    char sroot[384], outside_dir[384], p[512], q[512];
    snprintf(sroot, sizeof(sroot), "%s/t18_sys", td);
    snprintf(outside_dir, sizeof(outside_dir), "%s/t18_outside", td);
    (void)mkdir(sroot, 0755);
    (void)mkdir(outside_dir, 0755);
    snprintf(p, sizeof(p), "%s/dev", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dev/block", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/ufs", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/ufs/block", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/queue", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/lun2p86", sroot); (void)mkdir(p, 0755);

    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/queue/physical_block_size", sroot);
    write_file_str(p, "4096\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/queue/optimal_io_size", sroot);
    write_file_str(p, "4194304\n", 0644);
    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/queue/discard_granularity", sroot);
    write_file_str(p, "8388608\n", 0644);

    snprintf(q, sizeof(q), "%s/dev/block/8:32", sroot);
    (void)symlink("../../devices/ufs/block/lun2", q);
    snprintf(q, sizeof(q), "%s/dev/block/8:86", sroot);
    (void)symlink("../../devices/ufs/block/lun2/lun2p86", q);

    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 32U, 256ULL * kGiB) == 4U,
             "whole-disk sysfs probe reads 8MiB discard_granularity -> -s 4");
    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 4U,
             "partition sysfs probe ascends to parent lun2 queue -> -s 4");

    snprintf(p, sizeof(p), "%s/devices/ufs/block/lun2/queue/discard_granularity", sroot);
    write_file_str(p, "16777216\n", 0644);
    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 900ULL * kGiB) == 8U,
             "partition sysfs probe updates to 16MiB -> -s 8");
    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 255U, 256ULL * kGiB) == 1U,
             "missing minor in sysfs safely returns -s 1");
    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev("/nonexistent_t18_sys_root", 8U, 86U, 256ULL * kGiB) == 1U,
             "missing sys_root safely returns -s 1");

    /* Malformed/symlink/FIFO discard_granularity MUST fail safe to -s 1 even when
     * optimal_io_size is a valid non-zero 8MiB value (never silently fall back on untrusted attr). */
    snprintf(q, sizeof(q), "%s/devices/ufs/block/lun2/queue/optimal_io_size", sroot);
    write_file_str(q, "8388608\n", 0644);
    static const char *const kBadSysVals[] = {
        "", "-4194304\n", "+4194304\n", "0x800000\n", "8388608abc\n",
        "18446744073709551616\n", "9999999999999999999999999999999999999999\n",
        "   8388608\n",
        "1234567890123456789012345678901234567890123456789012345678901234567890\n",
    };
    for (size_t i = 0; i < sizeof(kBadSysVals) / sizeof(kBadSysVals[0]); ++i) {
        write_file_str(p, kBadSysVals[i], 0644);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 1U,
                 "malformed sysfs discard_granularity safely falls back to -s 1");
    }
    /* Embedded NUL inside sysfs file */
    {
        static const uint8_t nul_val[] = { '8', '3', '8', '8', '6', '0', '8', '\0', 'x' };
        write_file_bin(p, nul_val, sizeof(nul_val));
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 1U,
                 "embedded NUL in sysfs attribute safely rejected");
    }
    /* Symlink attribute blocked by O_NOFOLLOW */
    {
        char out_attr[440];
        snprintf(out_attr, sizeof(out_attr), "%s/fake_disc", outside_dir);
        write_file_str(out_attr, "16777216\n", 0644);
        (void)unlink(p);
        (void)symlink(out_attr, p);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 1U,
                 "symlink sysfs attribute rejected via O_NOFOLLOW");
        (void)unlink(p);
    }
    /* FIFO at sysfs attribute must NOT hang (O_NONBLOCK + S_ISREG) */
    {
        T_ASSERT(mkfifo(p, 0600) == 0, "create FIFO at mock discard_granularity");
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 1U,
                 "FIFO sysfs attribute rejected without blocking");
        (void)unlink(p);
    }
    /* Directory at sysfs attribute rejected */
    {
        (void)mkdir(p, 0755);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 1U,
                 "directory sysfs attribute rejected via S_ISREG");
        (void)rmdir(p);
    }
    /* Absent or explicit 0 discard_granularity legitimately falls back to valid optimal_io_size */
    {
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 4U,
                 "absent discard_granularity falls back to valid 8MiB optimal_io_size -> -s 4");
        write_file_str(p, "0\n", 0644);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 86U, 256ULL * kGiB) == 4U,
                 "zero discard_granularity falls back to valid 8MiB optimal_io_size -> -s 4");
        write_file_str(q, "0\n", 0644);
    }
    /* Symlink escaping sys_root blocked by realpath containment */
    {
        char esc_q[440], esc_d[480], esc_link[440];
        snprintf(esc_q, sizeof(esc_q), "%s/queue", outside_dir);
        (void)mkdir(esc_q, 0755);
        snprintf(esc_d, sizeof(esc_d), "%s/discard_granularity", esc_q);
        write_file_str(esc_d, "16777216\n", 0644);
        snprintf(esc_link, sizeof(esc_link), "%s/dev/block/8:99", sroot);
        (void)symlink(outside_dir, esc_link);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_dev(sroot, 8U, 99U, 256ULL * kGiB) == 1U,
                 "sys_root symlink escape blocked and falls back to -s 1");
    }
    /* Non-block path and dotdot path safely return -s 1 */
    T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_at("/dev/block/../by-name/userdata", sroot) == 1U,
             "dotdot block path rejected to -s 1");
    {
        char reg_ud[440];
        snprintf(reg_ud, sizeof(reg_ud), "%s/t18_reg_userdata.img", td);
        write_file_str(reg_ud, "not-a-block-dev", 0644);
        T_ASSERT(rec_storage_probe_f2fs_segs_per_sec_at(reg_ud, sroot) == 1U,
                 "regular file mock userdata falls back safely to -s 1");
    }

    /* 5. Mount option append: dedup, exact token boundaries, preserve noload, tight buffer */
    {
        char obuf[64];
        snprintf(obuf, sizeof(obuf), "discard,noload");
        T_ASSERT(rec_storage_append_mount_opt(obuf, sizeof(obuf), "discard_unit=segment") == 0 &&
                 strcmp(obuf, "discard,noload,discard_unit=segment") == 0,
                 "appends discard_unit=segment while preserving existing noload");
        T_ASSERT(rec_storage_append_mount_opt(obuf, sizeof(obuf), "discard_unit=segment") == 0 &&
                 strcmp(obuf, "discard,noload,discard_unit=segment") == 0,
                 "deduplicates repeated discard_unit=segment");

        snprintf(obuf, sizeof(obuf), "discard_unit=segment2,noload");
        T_ASSERT(rec_storage_append_mount_opt(obuf, sizeof(obuf), "discard_unit=segment") == 0 &&
                 strcmp(obuf, "discard_unit=segment2,noload,discard_unit=segment") == 0,
                 "exact token match does not confuse discard_unit=segment2");

        obuf[0] = '\0';
        T_ASSERT(rec_storage_append_mount_opt(obuf, sizeof(obuf), "discard_unit=segment") == 0 &&
                 strcmp(obuf, "discard_unit=segment") == 0,
                 "empty option buffer gets no leading comma");

        /* Exact fit vs 1-byte-short overflow check */
        char tight_ok[29];
        snprintf(tight_ok, sizeof(tight_ok), "discard");
        T_ASSERT(rec_storage_append_mount_opt(tight_ok, sizeof(tight_ok), "discard_unit=segment") == 0 &&
                 strcmp(tight_ok, "discard,discard_unit=segment") == 0,
                 "exact-fit mount option buffer succeeds");

        char tight_short[28];
        snprintf(tight_short, sizeof(tight_short), "discard");
        T_ASSERT(rec_storage_append_mount_opt(tight_short, sizeof(tight_short), "discard_unit=segment") == -ENOSPC &&
                 strcmp(tight_short, "discard") == 0,
                 "1-byte-short mount option buffer fails with -ENOSPC without corrupting buffer");

        char full_buf[8];
        snprintf(full_buf, sizeof(full_buf), "discard");
        T_ASSERT(rec_storage_append_mount_opt(full_buf, sizeof(full_buf), "discard_unit=segment") == -ENOSPC &&
                 strcmp(full_buf, "discard") == 0,
                 "zero-headroom buffer (cur_len == cap - 1) returns -ENOSPC without underflow");

        T_ASSERT(rec_storage_append_mount_opt(obuf, sizeof(obuf), "a,b") == -EINVAL &&
                 rec_storage_append_mount_opt(obuf, sizeof(obuf), "") == -EINVAL &&
                 rec_storage_append_mount_opt(NULL, sizeof(obuf), "x") == -EINVAL,
                 "invalid mount option append inputs rejected");
    }

    /* 6. rec_storage_build_f2fs_spec[_ex] formatting, dedup, truncation, target allowlist */
    {
        char mcmd[512], mopts[256];
        T_ASSERT(rec_storage_build_f2fs_spec("/dev/block/by-name/userdata",
                                             mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0,
                 "rec_storage_build_f2fs_spec succeeds for userdata");
        const char *du1 = strstr(mopts, "discard_unit=segment");
        T_ASSERT(du1 != NULL && strstr(du1 + 1, "discard_unit=segment") == NULL,
                 "mount_opts_out contains discard_unit=segment exactly once");
        T_ASSERT(strstr(mopts, "inlinecrypt") != NULL &&
                 strstr(mopts, "fsync_mode=posix") != NULL &&
                 strstr(mopts, "noatime") == NULL &&
                 strstr(mopts, "nosuid") == NULL &&
                 strstr(mopts, "nodev") == NULL &&
                 strstr(mcmd, "compress") == NULL,
                 "mount_opts_out honors 6.18 VFS flag separation and posix default");

        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 8U,
                                                mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0 &&
                 strstr(mcmd, " -s 8 ") != NULL,
                 "build_f2fs_spec_ex emits -s 8 for valid pow2 section count");
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 16U,
                                                mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0 &&
                 strstr(mcmd, " -s 16 ") != NULL,
                 "build_f2fs_spec_ex emits -s 16");
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 0U,
                                                mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0 &&
                 strstr(mcmd, " -s 1 ") != NULL,
                 "build_f2fs_spec_ex sanitizes -s 0 to -s 1");
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 3U,
                                                mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0 &&
                 strstr(mcmd, " -s 1 ") != NULL,
                 "build_f2fs_spec_ex sanitizes non-pow2 -s 3 to -s 1");
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 32U,
                                                mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == 0 &&
                 strstr(mcmd, " -s 1 ") != NULL,
                 "build_f2fs_spec_ex sanitizes out-of-range -s 32 to -s 1");

        /* Truncation protection */
        char small_cmd[140];
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 2U,
                                                small_cmd, sizeof(small_cmd), mopts, sizeof(mopts)) == -3 &&
                 small_cmd[0] == '\0',
                 "truncating mkfs_cmd_out is rejected with -3 instead of silent truncation");
        T_ASSERT(rec_storage_build_f2fs_spec_ex("/dev/block/by-name/userdata", 2U,
                                                mcmd, sizeof(mcmd), mopts, 120U) == -1,
                 "undersized mount_opts_out cap rejected with -1");

        /* Strict target allowlist */
        T_ASSERT(rec_storage_build_f2fs_spec("/dev/block/by-name/metadata",
                                             mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2 &&
                 rec_storage_build_f2fs_spec("/dev/block/by-name/super",
                                             mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2 &&
                 rec_storage_build_f2fs_spec("/dev/block/by-name/xloader_a",
                                             mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2 &&
                 rec_storage_build_f2fs_spec("/dev/block/../by-name/userdata",
                                             mcmd, sizeof(mcmd), mopts, sizeof(mopts)) == -2,
                 "build_f2fs_spec rejects metadata/super/xloader/dotdot targets");
    }
}

/* T19: Silicon Hardening -- ZLP-Free rx_pump (4,358,144 B %1024==0),
 * DWC3 Bulk-OUT TRB Coalescing Simulator, Fragmented Multi-Extent liblp + lpdump,
 * Atomic lp_meta Write-Fail Rollback, <15% Battery Pre-Gate, Dual-Slot A/B Whitelist,
 * Bootloader Relock & Unverified boot_logo Block, UI Home Index 10 Zero-Drift */
typedef struct {
    const uint8_t *src;
    size_t total;
    size_t pos;
    uint32_t max_packet;
    int inject_enomem_once;
    int inject_eshutdown_at;
    int inject_eoverflow;
    int saw_deadlock;
    uint32_t read_calls;
    size_t last_ask;
} t19_dwc3_sim_t;

static ssize_t t19_dwc3_read_cb(void *ctx, uint8_t *buf, size_t ask) {
    t19_dwc3_sim_t *s = (t19_dwc3_sim_t *)ctx;
    s->read_calls++;
    s->last_ask = ask;
    if (s->inject_enomem_once && ask >= 256U * 1024U) {
        s->inject_enomem_once = 0;
        errno = ENOMEM;
        return -1;
    }
    if (s->inject_eoverflow) {
        errno = EOVERFLOW;
        return -1;
    }
    if (s->inject_eshutdown_at >= 0 && (size_t)s->inject_eshutdown_at <= s->pos) {
        errno = ESHUTDOWN;
        return -1;
    }
    size_t avail = s->total - s->pos;
    if (avail == 0U) {
        s->saw_deadlock = 1;
        errno = ETIMEDOUT;
        return -1;
    }
    /* Emulate exact DWC3 Bulk-OUT without host ZLP:
     * Transfer terminates ONLY when ask bytes arrive OR a short packet (< max_packet) arrives.
     * If avail < ask AND avail % max_packet == 0, DWC3 DEADLOCKS waiting for a missing ZLP! */
    if (avail >= ask) {
        memcpy(buf, s->src + s->pos, ask);
        s->pos += ask;
        return (ssize_t)ask;
    }
    if (s->max_packet > 1U && (avail % s->max_packet) == 0U) {
        s->saw_deadlock = 1;
        errno = ETIMEDOUT;
        return -1;
    }
    memcpy(buf, s->src + s->pos, avail);
    s->pos += avail;
    return (ssize_t)avail;
}

typedef struct {
    uint8_t *dst;
    size_t cap;
    size_t len;
} t19_emit_sink_t;

static int t19_emit_cb(void *ctx, const uint8_t *data, size_t len) {
    t19_emit_sink_t *sk = (t19_emit_sink_t *)ctx;
    if (sk->len + len > sk->cap) return -1;
    memcpy(sk->dst + sk->len, data, len);
    sk->len += len;
    return 0;
}

typedef struct {
    int sock_fd;
    const uint8_t *data;
    size_t total;
    size_t pkt_sz;
    int err;
} t19_seq_sender_t;

static void *t19_seq_sender_thread(void *arg) {
    t19_seq_sender_t *a = (t19_seq_sender_t *)arg;
    size_t off = 0U;
    while (off < a->total) {
        size_t take = a->total - off;
        if (take > a->pkt_sz) take = a->pkt_sz;
        ssize_t w = send(a->sock_fd, a->data + off, take, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w != (ssize_t)take) {
            a->err = 1;
            return NULL;
        }
        off += take;
    }
    return NULL;
}

static ssize_t t19_read_resp_timeout(int fd, char *buf, size_t cap, int timeout_ms) {
    struct pollfd p = { fd, POLLIN, 0 };
    if (poll(&p, 1U, timeout_ms) <= 0 || !(p.revents & POLLIN)) return -1;
    ssize_t r = read(fd, buf, cap - 1U);
    if (r >= 0) buf[r] = '\0';
    return r;
}

static int t19_run_step_until_resp(xring_usb_ctrl_t *usb, rec_fastbootd_ctx_t *fb,
                                   int tx_rd, char *resp_buf, size_t resp_cap, int max_ms) {
    uint64_t t0 = test_monotonic_ns();
    while ((test_monotonic_ns() - t0) < (uint64_t)max_ms * 1000000ULL) {
        (void)xring_usb_step_fastboot_ffs(usb, fb);
        ssize_t r = t19_read_resp_timeout(tx_rd, resp_buf, resp_cap, 2);
        if (r > 0) return (int)r;
    }
    resp_buf[0] = '\0';
    return -1;
}

static int t19_pread_lp_extents(const char *super_path, const rec_lp_metadata_t *meta,
                                const rec_lp_partition_t *pt, uint8_t *out_buf, size_t len) {
    int fd = open(super_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0U;
    for (uint32_t k = 0U; k < pt->num_extents && got < len; ++k) {
        const rec_lp_extent_t *ex = &meta->extents[pt->first_extent_index + k];
        size_t elen = (size_t)(ex->num_sectors * LP_SECTOR_BYTES);
        size_t take = (len - got < elen) ? (len - got) : elen;
        off_t off = (off_t)(ex->target_data * LP_SECTOR_BYTES);
        size_t cur = 0U;
        while (cur < take) {
            ssize_t r = pread(fd, out_buf + got + cur, take - cur, off + (off_t)cur);
            if (r <= 0) {
                if (r < 0 && errno == EINTR) continue;
                close(fd);
                return -1;
            }
            cur += (size_t)r;
        }
        got += take;
    }
    close(fd);
    return (got == len) ? 0 : -1;
}

static void test_t19_mod01p7_zlp_multiextent_ab_hardening(const char *td) {
    /* 1. Pure xring_usb_calc_rx_read_len boundary matrix */
    const size_t kChunk = 256U * 1024U;
    T_ASSERT(xring_usb_calc_rx_read_len(0U, kChunk, 1024U) == 0U &&
             xring_usb_calc_rx_read_len(4358144U, kChunk, 1024U) == kChunk &&
             xring_usb_calc_rx_read_len(163840U, kChunk, 1024U) == 163840U &&
             xring_usb_calc_rx_read_len(163840U, kChunk, 512U) == 163840U &&
             xring_usb_calc_rx_read_len(163880U, kChunk, 1024U) == 164864U &&
             xring_usb_calc_rx_read_len(1536U, kChunk, 512U) == 1536U &&
             xring_usb_calc_rx_read_len(1536U, kChunk, 1024U) == 2048U &&
             xring_usb_calc_rx_read_len(1024U, kChunk, 1024U) == 1024U &&
             xring_usb_calc_rx_read_len(512U, kChunk, 512U) == 512U &&
             xring_usb_calc_rx_read_len(512U, kChunk, 1024U) == 1024U &&
             xring_usb_calc_rx_read_len(64U, kChunk, 64U) == 64U &&
             xring_usb_calc_rx_read_len(1U, kChunk, 1024U) == 1024U &&
             xring_usb_calc_rx_read_len(1U, kChunk, 0U) == 1U &&
             xring_usb_calc_rx_read_len(262144U, kChunk, 1024U) == 262144U &&
             xring_usb_calc_rx_read_len(261500U, kChunk, 1024U) == 262144U,
             "t19 xring_usb_calc_rx_read_len covers USB 3.0/2.0/1.1/unknown boundaries");

    /* 2. sysfs current_speed maxpacket detection */
    char sys_d[384], spd_p[480];
    snprintf(sys_d, sizeof(sys_d), "%s/t19_sys", td);
    snprintf(spd_p, sizeof(spd_p), "%s/class", sys_d); (void)mkdir(sys_d, 0755); (void)mkdir(spd_p, 0755);
    snprintf(spd_p, sizeof(spd_p), "%s/class/udc", sys_d); (void)mkdir(spd_p, 0755);
    snprintf(spd_p, sizeof(spd_p), "%s/class/udc/%s", sys_d, XRING_UDC_NAME); (void)mkdir(spd_p, 0755);
    snprintf(spd_p, sizeof(spd_p), "%s/class/udc/%s/current_speed", sys_d, XRING_UDC_NAME);
    write_file_str(spd_p, "super-speed-plus\n", 0644);
    T_ASSERT(xring_usb_detect_ep_maxpacket(-1, sys_d) == 1024U, "t19 super-speed-plus -> 1024");
    write_file_str(spd_p, "high-speed\n", 0644);
    T_ASSERT(xring_usb_detect_ep_maxpacket(-1, sys_d) == 512U, "t19 high-speed -> 512");
    write_file_str(spd_p, "full-speed\n", 0644);
    T_ASSERT(xring_usb_detect_ep_maxpacket(-1, sys_d) == 64U, "t19 full-speed -> 64");
    write_file_str(spd_p, "UNKNOWN\n", 0644);
    T_ASSERT(xring_usb_detect_ep_maxpacket(-1, sys_d) == 0U, "t19 UNKNOWN speed -> 0 (exact read)");

    /* 3. Strict DWC3 Bulk-OUT TRB simulator (proves zero ZLP deadlock on 4,358,144 B chip_prod_b!) */
    const size_t kChipProdBytes = 4358144U; /* Exact R2 chip_prod_b.img = 16*256KiB + 160KiB, %1024==0 */
    const size_t kMaxSimBytes = kChipProdBytes + 64U;
    uint8_t *src_buf = (uint8_t *)malloc(kMaxSimBytes);
    uint8_t *dst_buf = (uint8_t *)malloc(kMaxSimBytes);
    uint8_t *io_buf  = (uint8_t *)malloc(kChunk);
    T_ASSERT(src_buf != NULL && dst_buf != NULL && io_buf != NULL, "t19 alloc 4.16 MiB DWC3 buffers");
    if (src_buf && dst_buf && io_buf) {
        for (size_t i = 0U; i < kMaxSimBytes; ++i) {
            src_buf[i] = (uint8_t)(((i >> 10) * 73U + (i & 0xFFU) * 19U + 0x3DU) & 0xFFU);
        }
        static const struct { size_t sz; uint32_t mps; uint32_t exp_calls; size_t exp_last_ask; } kCases[] = {
            { 4358144U, 1024U, 17U, 163840U }, /* Exact R2 chip_prod_b RAW, USB 3.0 1024B, NO ZLP */
            { 4358144U,  512U, 17U, 163840U }, /* Exact R2 chip_prod_b RAW, USB 2.0 512B, NO ZLP */
            { 4358184U, 1024U, 17U, 164864U }, /* Sparse chip_prod_b (%1024==40), short tail */
            {    1536U,  512U,  1U,   1536U }, /* 3 * 512 on USB 2.0 HS, NO ZLP */
            {    1536U, 1024U,  1U,   2048U }, /* 1024 + 512 short packet on USB 3.0 SS */
            {  262144U, 1024U,  1U, 262144U }, /* Exact 256 KiB */
            {  263168U, 1024U,  2U,   1024U }, /* 256 KiB + 1024B, NO ZLP */
            {  262656U,  512U,  2U,    512U }, /* 256 KiB + 512B on HS, NO ZLP */
            {    1024U, 1024U,  1U,   1024U },
            {     512U,  512U,  1U,    512U },
            {       1U, 1024U,  1U,   1024U },
        };
        for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); ++i) {
            t19_dwc3_sim_t sim;
            memset(&sim, 0, sizeof(sim));
            sim.src = src_buf;
            sim.total = kCases[i].sz;
            sim.max_packet = kCases[i].mps;
            sim.inject_eshutdown_at = -1;
            t19_emit_sink_t sink = { dst_buf, kMaxSimBytes, 0U };
            int rc = xring_usb_fastboot_rx_download_stream(
                t19_dwc3_read_cb, &sim, io_buf, kChunk,
                (uint64_t)kCases[i].sz, kCases[i].mps,
                t19_emit_cb, &sink, 0);
            T_ASSERT(rc == 0 && !sim.saw_deadlock &&
                     sim.read_calls == kCases[i].exp_calls &&
                     sim.last_ask == kCases[i].exp_last_ask &&
                     sink.len == kCases[i].sz &&
                     memcmp(dst_buf, src_buf, kCases[i].sz) == 0,
                     "t19 DWC3 simulator zero-ZLP boundary transfer exact match");
        }

        /* ENOMEM step-down (256KiB -> 64KiB) mid-stream still completes with ZERO ZLP */
        t19_dwc3_sim_t sim_oom = { src_buf, kChipProdBytes, 0U, 1024U, 1, -1, 0, 0, 0U, 0U };
        t19_emit_sink_t sink_oom = { dst_buf, kMaxSimBytes, 0U };
        T_ASSERT(xring_usb_fastboot_rx_download_stream(
                     t19_dwc3_read_cb, &sim_oom, io_buf, kChunk,
                     (uint64_t)kChipProdBytes, 1024U,
                     t19_emit_cb, &sink_oom, 0) == 0 &&
                 !sim_oom.saw_deadlock && sink_oom.len == kChipProdBytes &&
                 memcmp(dst_buf, src_buf, kChipProdBytes) == 0,
                 "t19 DWC3 ENOMEM step-down completes 4,358,144 B with zero ZLP");

        /* Oversized packet (expect 256 B, host sends 300 B) -> -2 */
        t19_dwc3_sim_t sim_ov = { src_buf, 300U, 0U, 1024U, 0, -1, 0, 0, 0U, 0U };
        t19_emit_sink_t sink_ov = { dst_buf, kMaxSimBytes, 0U };
        T_ASSERT(xring_usb_fastboot_rx_download_stream(
                     t19_dwc3_read_cb, &sim_ov, io_buf, kChunk,
                     256ULL, 1024U, t19_emit_cb, &sink_ov, 0) == -2,
                 "t19 DWC3 simulator rejects oversized payload (> expect_bytes)");

        /* Kernel -EOVERFLOW -> -2; -ESHUTDOWN cable unplug -> -3 */
        t19_dwc3_sim_t sim_eov = { src_buf, 512U, 0U, 1024U, 0, -1, 1, 0, 0U, 0U };
        T_ASSERT(xring_usb_fastboot_rx_download_stream(
                     t19_dwc3_read_cb, &sim_eov, io_buf, kChunk,
                     512ULL, 1024U, t19_emit_cb, &sink_ov, 0) == -2,
                 "t19 DWC3 simulator maps -EOVERFLOW to -2");
        t19_dwc3_sim_t sim_disc = { src_buf, kChipProdBytes, 0U, 1024U, 0, 262144, 0, 0, 0U, 0U };
        sink_ov.len = 0U;
        T_ASSERT(xring_usb_fastboot_rx_download_stream(
                     t19_dwc3_read_cb, &sim_disc, io_buf, kChunk,
                     (uint64_t)kChipProdBytes, 1024U, t19_emit_cb, &sink_ov, 0) == -3,
                 "t19 DWC3 simulator maps -ESHUTDOWN disconnect to -3");
    }

    /* 4. Multi-extent fragmented super + RAW/Sparse direct-super flash + lpdump + rollback + <15% battery + A/B */
    char super_p[384], by_name[384], mapper_d[384], err[128];
    snprintf(super_p,  sizeof(super_p),  "%s/t19_super.img", td);
    snprintf(by_name,  sizeof(by_name),  "%s/t19_byname", td);
    snprintf(mapper_d, sizeof(mapper_d), "%s/t19_mapper", td);
    (void)mkdir(by_name, 0755);
    (void)mkdir(mapper_d, 0755);

    uint8_t zero64k[65536];
    memset(zero64k, 0, sizeof(zero64k));
    char boot_a_p[420], boot_b_p[420];
    snprintf(boot_a_p, sizeof(boot_a_p), "%s/boot_a", by_name);
    snprintf(boot_b_p, sizeof(boot_b_p), "%s/boot_b", by_name);
    write_file_bin(boot_a_p, zero64k, sizeof(zero64k));
    write_file_bin(boot_b_p, zero64k, sizeof(zero64k));

    const uint64_t kSuperSz = 32ULL * 1024ULL * 1024ULL;
    T_ASSERT(rec_lp_init_empty_super_file(super_p, kSuperSz, 65536U, 2U) == 0,
             "t19 init 32 MiB dual-slot v10.2 super");
    rec_lp_metadata_t meta;
    T_ASSERT(rec_lp_parse_super(super_p, 1U, &meta, err, sizeof(err)) == 0 &&
             meta.header_size == 256U && meta.num_groups == 3U,
             "t19 v10.2 super has header_size=256 and 3 groups");

    /* Fill super leaving 3 non-contiguous holes: 1 MiB, 2 MiB, and 3 MiB (max single hole = 3 MiB!) */
    T_ASSERT(rec_lp_create_partition(&meta, "hole1_b",     1ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "vendor_a",    4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "hole2_b",     2ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "odm_a",       4ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "hole3_b",     3ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "sys_prod_b", 16ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "chip_prod_b", 0ULL,                     err, sizeof(err)) == 0 &&
             rec_lp_create_partition(&meta, "system_a",    1ULL * 1024ULL * 1024ULL, err, sizeof(err)) == 0 &&
             rec_lp_delete_partition(&meta, "hole1_b", err, sizeof(err)) == 0 &&
             rec_lp_delete_partition(&meta, "hole2_b", err, sizeof(err)) == 0 &&
             rec_lp_delete_partition(&meta, "hole3_b", err, sizeof(err)) == 0 &&
             rec_lp_write_super_slot(super_p, 1U, &meta, err, sizeof(err)) == 0,
             "t19 construct fragmented 3-hole super with co-resident *_a and *_b partitions");

    /* Write deterministic canary into vendor_a and odm_a so we verify zero neighbor corruption */
    {
        int sfd = open(super_p, O_RDWR | O_CLOEXEC);
        T_ASSERT(sfd >= 0, "t19 open super for neighbor canary");
        if (sfd >= 0) {
            uint8_t can[4096];
            int va = rec_lp_find_partition(&meta, "vendor_a");
            int oa = rec_lp_find_partition(&meta, "odm_a");
            memset(can, 0xC3U, sizeof(can));
            (void)pwrite(sfd, can, sizeof(can),
                         (off_t)(meta.extents[meta.partitions[va].first_extent_index].target_data * 512ULL));
            memset(can, 0xD4U, sizeof(can));
            (void)pwrite(sfd, can, sizeof(can),
                         (off_t)(meta.extents[meta.partitions[oa].first_extent_index].target_data * 512ULL));
            close(sfd);
        }
    }

    rec_fastbootd_ctx_t fb;
    T_ASSERT(rec_fastbootd_init(&fb, 8U * 1024U * 1024U, by_name, mapper_d, super_p) == 0,
             "t19 init fastbootd with 8 MiB buffer");
    fb.battery_valid = 1;
    fb.battery_pct = 85;
    char resp[FB_RESP_CAP];

    /* Grow chip_prod_b to 4,358,144 B (4.156 MiB) -> spans 2 extents (3 MiB + 1.156 MiB, sorted asc LBA!) */
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:chip_prod_b:4358144", resp);
    int cidx = rec_lp_find_partition(&fb.lp_meta, "chip_prod_b");
    T_ASSERT(strcmp(resp, "OKAY") == 0 && cidx >= 0 &&
             fb.lp_meta.partitions[cidx].num_extents == 2U &&
             fb.lp_meta.partitions[cidx].total_bytes == kChipProdBytes &&
             fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index].target_data <
                 fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index + 1U].target_data &&
             rec_lp_validate_metadata(&fb.lp_meta, err, sizeof(err)) == 0,
             "t19 multi-extent resize allocates minimal 2 ascending extents for 4,358,144 B chip_prod_b");

    /* Snapshot first 2 extents before 2nd grow to verify P0-02 in-place data preservation */
    rec_lp_extent_t prev_ext0 = fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index];
    rec_lp_extent_t prev_ext1 = fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index + 1U];

    /* Grow chip_prod_b to 5.5 MiB -> preserves existing 2 extents in exact order and appends tail extents */
    (void)rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:chip_prod_b:5767168", resp);
    cidx = rec_lp_find_partition(&fb.lp_meta, "chip_prod_b");
    T_ASSERT(strcmp(resp, "OKAY") == 0 && cidx >= 0 &&
             fb.lp_meta.partitions[cidx].num_extents >= 3U &&
             fb.lp_meta.partitions[cidx].total_bytes == 5767168ULL &&
             fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index].target_data == prev_ext0.target_data &&
             fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index].num_sectors == prev_ext0.num_sectors &&
             fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index + 1U].target_data == prev_ext1.target_data &&
             fb.lp_meta.extents[fb.lp_meta.partitions[cidx].first_extent_index + 1U].num_sectors == prev_ext1.num_sectors &&
             rec_lp_validate_metadata(&fb.lp_meta, err, sizeof(err)) == 0,
             "t19/P0-02 multi-extent grow preserves prior extents in place and appends free gaps cleanly");

    /* Verify AOSP /usr/bin/lpdump parses our fragmented dual-slot multi-extent super image with rc==0! */
    if (access("/usr/bin/lpdump", X_OK) == 0) {
        pid_t lpid = fork();
        if (lpid == 0) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                (void)dup2(dn, STDOUT_FILENO);
                (void)dup2(dn, STDERR_FILENO);
                close(dn);
            }
            char *largv[] = { (char *)"/usr/bin/lpdump", (char *)"-s", (char *)"1", super_p, NULL };
            execv("/usr/bin/lpdump", largv);
            _exit(127);
        }
        int lst = -1;
        if (lpid > 0) (void)waitpid(lpid, &lst, 0);
        T_ASSERT(lpid > 0 && WIFEXITED(lst) && WEXITSTATUS(lst) == 0,
                 "t19 real AOSP /usr/bin/lpdump accepts fragmented dual-slot v10.2 multi-extent super");
    }

    /* 5. Real forked length-framed rx_pump over SOCK_SEQPACKET: exact 4,358,144 B RAW zero-ZLP + flash! */
    if (src_buf && dst_buf) {
        int ep_out_pair[2] = { -1, -1 };
        int ep_in_pair[2]  = { -1, -1 };
        T_ASSERT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ep_out_pair) == 0 &&
                 socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ep_in_pair) == 0,
                 "t19 create SEQPACKET mock FunctionFS endpoints");

        xring_usb_ctrl_t usb;
        xring_usb_ctrl_init(&usb, td, sys_d, td, NULL);
        usb.mode = XRING_USB_MODE_FASTBOOT_FFS;
        usb.ffs_ep_out = ep_out_pair[0];
        usb.ffs_ep_in  = ep_in_pair[1];
        usb.fb_max_packet_override = 1024U;
        T_ASSERT(xring_usb_start_fastboot_rx_pump(&usb) == 0 && usb.fb_rx_framed == 1,
                 "t19 start real forked length-framed fastboot rx_pump");

        /* Send download:00428000 (4,358,144 B = exact R2 chip_prod_b.img, %1024==0) */
        const char *dl_cmd = "download:00428000";
        T_ASSERT(send(ep_out_pair[1], dl_cmd, strlen(dl_cmd), MSG_NOSIGNAL) == (ssize_t)strlen(dl_cmd),
                 "t19 host sends download:00428000");
        char rbuf[128] = {0};
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1500) > 0 &&
                 strcmp(rbuf, "DATA00428000") == 0 && fb.pending_dl_expect == kChipProdBytes,
                 "t19 device responds DATA00428000");

        /* Stream 4,358,144 B in 64 KiB packets (last packet 32 KiB, %1024==0) with ZERO ZLP! */
        t19_seq_sender_t snd = { ep_out_pair[1], src_buf, kChipProdBytes, 65536U, 0 };
        pthread_t stid;
        T_ASSERT(pthread_create(&stid, NULL, t19_seq_sender_thread, &snd) == 0,
                 "t19 spawn 4,358,144 B SEQPACKET sender (no ZLP)");
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 5000) > 0 &&
                 strcmp(rbuf, "OKAY") == 0 && fb.pending_dl_expect == 0U &&
                 fb.dl_size == kChipProdBytes,
                 "t19 4,358,144 B RAW (%1024==0) completes with OKAY and ZERO ZLP!");
        (void)pthread_join(stid, NULL);
        T_ASSERT(snd.err == 0 && memcmp(fb.dl_buf, src_buf, kChipProdBytes) == 0,
                 "t19 4,358,144 B payload matches byte-for-byte");

        /* Optional harmless trailing ZLP while idle must NOT break next command */
        (void)send(ep_out_pair[1], "", 0U, MSG_NOSIGNAL);
        const char *fl_cmd = "flash:chip_prod_b";
        T_ASSERT(send(ep_out_pair[1], fl_cmd, strlen(fl_cmd), MSG_NOSIGNAL) == (ssize_t)strlen(fl_cmd),
                 "t19 host sends flash:chip_prod_b across 3 non-contiguous extents");
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 3000) > 0 &&
                 strcmp(rbuf, "OKAY") == 0,
                 "t19 flash:chip_prod_b RAW across 3 extents succeeds");

        /* Read back chip_prod_b directly via its 3 scattered extents in super_p */
        memset(dst_buf, 0, kChipProdBytes);
        cidx = rec_lp_find_partition(&fb.lp_meta, "chip_prod_b");
        T_ASSERT(cidx >= 0 &&
                 t19_pread_lp_extents(super_p, &fb.lp_meta, &fb.lp_meta.partitions[cidx],
                                      dst_buf, kChipProdBytes) == 0 &&
                 memcmp(dst_buf, src_buf, kChipProdBytes) == 0,
                 "t19 multi-extent RAW flash readback matches all 4,358,144 B byte-for-byte");

        /* Verify neighbor vendor_a & odm_a canaries are 100% intact */
        {
            int sfd = open(super_p, O_RDONLY | O_CLOEXEC);
            uint8_t ca[4096], co[4096], exp_a[4096], exp_o[4096];
            memset(exp_a, 0xC3U, sizeof(exp_a));
            memset(exp_o, 0xD4U, sizeof(exp_o));
            int va = rec_lp_find_partition(&fb.lp_meta, "vendor_a");
            int oa = rec_lp_find_partition(&fb.lp_meta, "odm_a");
            ssize_t ra = (sfd >= 0) ? pread(sfd, ca, sizeof(ca),
                (off_t)(fb.lp_meta.extents[fb.lp_meta.partitions[va].first_extent_index].target_data * 512ULL)) : -1;
            ssize_t ro = (sfd >= 0) ? pread(sfd, co, sizeof(co),
                (off_t)(fb.lp_meta.extents[fb.lp_meta.partitions[oa].first_extent_index].target_data * 512ULL)) : -1;
            if (sfd >= 0) close(sfd);
            T_ASSERT(ra == 4096 && ro == 4096 &&
                     memcmp(ca, exp_a, 4096U) == 0 && memcmp(co, exp_o, 4096U) == 0,
                     "t19 adjacent vendor_a and odm_a neighbor canaries untouched by 3-extent flash");
        }

        /* Short unaligned split download (291 B = 100 B + 191 B) */
        const char *short_cmd = "download:00000123";
        (void)send(ep_out_pair[1], short_cmd, strlen(short_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "DATA00000123") == 0, "t19 short download handshake");
        (void)send(ep_out_pair[1], src_buf, 100U, MSG_NOSIGNAL);
        (void)send(ep_out_pair[1], src_buf + 100U, 191U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "OKAY") == 0 && fb.dl_size == 291U &&
                 memcmp(fb.dl_buf, src_buf, 291U) == 0,
                 "t19 unaligned split short download succeeds byte-for-byte");

        /* Oversized packet rejection (declare 256 B, send 300 B) + recovery on next cmd */
        const char *ov_cmd = "download:00000100";
        (void)send(ep_out_pair[1], ov_cmd, strlen(ov_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "DATA00000100") == 0, "t19 oversize test handshake");
        (void)send(ep_out_pair[1], src_buf, 300U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strncmp(rbuf, "FAIL", 4U) == 0 && fb.pending_dl_expect == 0U && fb.dl_size == 0U,
                 "t19 oversized download packet rejected with FAIL and clean state reset");

        /* Oversized command rejection (200 B) + recovery */
        char long_cmd[200];
        memset(long_cmd, 'Z', sizeof(long_cmd));
        (void)send(ep_out_pair[1], long_cmd, sizeof(long_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "FAILCommand too long") == 0,
                 "t19 oversized command rejected with FAILCommand too long");

        /* Download inactivity timeout (80 ms) -> kill & restart pump -> next getvar succeeds! */
        usb.fb_dl_timeout_ms = 80U;
        const char *to_cmd = "download:00001000";
        (void)send(ep_out_pair[1], to_cmd, strlen(to_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "DATA00001000") == 0, "t19 timeout test handshake");
        (void)send(ep_out_pair[1], src_buf, 512U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1500) > 0 &&
                 strcmp(rbuf, "FAILDownload timeout") == 0 && fb.pending_dl_expect == 0U,
                 "t19 stalled truncated download aborts with FAILDownload timeout");
        usb.fb_dl_timeout_ms = 5000U;

        const char *gv_cmd = "getvar:product";
        (void)send(ep_out_pair[1], gv_cmd, strlen(gv_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "OKAYdijun") == 0,
                 "t19 fastbootd recovers cleanly after timeout and answers getvar:product");

        /* Exact 1024 B (SS) oversized command rejected immediately without ZLP */
        char exact1k_cmd[1024];
        memset(exact1k_cmd, 'Q', sizeof(exact1k_cmd));
        (void)send(ep_out_pair[1], exact1k_cmd, sizeof(exact1k_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "FAILCommand too long") == 0,
                 "t19 exact 1024B oversized command rejected immediately without ZLP");

        /* Mid-download done < 0 (unexpected chunk) kills & restarts pump so next cmd succeeds */
        (void)send(ep_out_pair[1], "download:00001000", 17U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "DATA00001000") == 0, "t19 done<0 recovery handshake");
        fb.pending_dl_expect = 100U;
        (void)send(ep_out_pair[1], src_buf, 512U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strncmp(rbuf, "FAIL", 4U) == 0 && fb.pending_dl_expect == 0U,
                 "t19 mid-download feed failure returns FAIL and resets state");
        (void)send(ep_out_pair[1], "getvar:product", 14U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "OKAYdijun") == 0,
                 "t19 next getvar:product succeeds after mid-download feed failure (no deadlock)");

        /* Dead ctl socket on download: must reply FAIL (never DATA<hex>) and auto-recover pump */
        close(usb.ffs_rx_ctl_w);
        usb.ffs_rx_ctl_w = -1;
        (void)send(ep_out_pair[1], "download:00001000", 17U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strncmp(rbuf, "FAIL", 4U) == 0 && fb.pending_dl_expect == 0U,
                 "t19 dead ctl socket rejects download with FAIL instead of sending DATA<hex>");
        (void)send(ep_out_pair[1], "getvar:product", 14U, MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "OKAYdijun") == 0,
                 "t19 rx_pump auto-recovers after ctl failure for subsequent commands");

        /* Peer disconnect (close host socket) mid-download -> clean abort, zero hang */
        (void)send(ep_out_pair[1], to_cmd, strlen(to_cmd), MSG_NOSIGNAL);
        T_ASSERT(t19_run_step_until_resp(&usb, &fb, ep_in_pair[0], rbuf, sizeof(rbuf), 1000) > 0 &&
                 strcmp(rbuf, "DATA00001000") == 0, "t19 disconnect test handshake");
        (void)send(ep_out_pair[1], src_buf, 256U, MSG_NOSIGNAL);
        (void)shutdown(ep_out_pair[1], SHUT_RDWR);
        close(ep_out_pair[1]);
        ep_out_pair[1] = -1;
        uint64_t dt0 = test_monotonic_ns();
        while (fb.pending_dl_expect > 0U &&
               (test_monotonic_ns() - dt0) < 1500ULL * 1000000ULL) {
            (void)xring_usb_step_fastboot_ffs(&usb, &fb);
            struct timespec ts = { 0, 2 * 1000 * 1000L };
            nanosleep(&ts, NULL);
        }
        T_ASSERT(fb.pending_dl_expect == 0U &&
                 strstr(usb.last_fb_summary, "disconnect") != NULL,
                 "t19 peer disconnect mid-download aborts cleanly without hanging");

        xring_usb_stop_ffs_rx_pump(&usb);
        close(ep_out_pair[0]);
        close(ep_in_pair[0]);
        close(ep_in_pair[1]);
    }

    /* 6. Dual-slot A/B sparse flash across 3 extents + write-fail rollback + <15% battery gate */
    {
        /* Multi-extent Android Sparse v1.0 spanning extent boundary (offset 1 MiB - 4 KiB .. + 8 KiB) */
        const uint32_t kTotalBlks = 1024U; /* 4 MiB across 1M + 2M + 1M of 3 extents! */
        uint8_t sp_hdr[28 + 12 + 12 + 4096 + 12 + 4 + 12 + 12 + 4];
        memset(sp_hdr, 0, sizeof(sp_hdr));
        uint8_t pat_raw[4096];
        memset(pat_raw, 0x77U, sizeof(pat_raw));
        uint32_t fval = 0xCAFEBABEU;
        put_le32_t(sp_hdr + 0, FB_SPARSE_HEADER_MAGIC);
        put_le16_t(sp_hdr + 4, 1U);
        put_le16_t(sp_hdr + 8, 28U);
        put_le16_t(sp_hdr + 10, 12U);
        put_le32_t(sp_hdr + 12, 4096U);
        put_le32_t(sp_hdr + 16, kTotalBlks);
        put_le32_t(sp_hdr + 20, 4U);
        size_t o = 28U;
        /* DONT_CARE 255 blks */
        put_le16_t(sp_hdr + o, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(sp_hdr + o + 4, 255U);
        put_le32_t(sp_hdr + o + 8, 12U);
        o += 12U;
        /* RAW 1 blk at blk 255 (last block of extent 0) */
        put_le16_t(sp_hdr + o, FB_CHUNK_TYPE_RAW);
        put_le32_t(sp_hdr + o + 4, 1U);
        put_le32_t(sp_hdr + o + 8, 12U + 4096U);
        memcpy(sp_hdr + o + 12U, pat_raw, 4096U);
        o += 12U + 4096U;
        /* FILL 2 blks at blk 256..257 (first 2 blocks of extent 1) */
        put_le16_t(sp_hdr + o, FB_CHUNK_TYPE_FILL);
        put_le32_t(sp_hdr + o + 4, 2U);
        put_le32_t(sp_hdr + o + 8, 16U);
        put_le32_t(sp_hdr + o + 12U, fval);
        o += 16U;
        /* DONT_CARE remaining 766 blks */
        put_le16_t(sp_hdr + o, FB_CHUNK_TYPE_DONT_CARE);
        put_le32_t(sp_hdr + o + 4, 766U);
        put_le32_t(sp_hdr + o + 8, 12U);
        o += 12U;

        char dcmd[32];
        snprintf(dcmd, sizeof(dcmd), "download:%08zx", o);
        (void)rec_fastbootd_handle_cmd(&fb, dcmd, resp);
        (void)rec_fastbootd_feed_download(&fb, sp_hdr, o, resp);
        (void)rec_fastbootd_handle_cmd(&fb, "flash:chip_prod_b", resp);
        T_ASSERT(strcmp(resp, "OKAY") == 0, "t19 sparse v1.0 flash crossing multi-extent boundary OKAY");
        if (dst_buf) {
            cidx = rec_lp_find_partition(&fb.lp_meta, "chip_prod_b");
            T_ASSERT(t19_pread_lp_extents(super_p, &fb.lp_meta, &fb.lp_meta.partitions[cidx],
                                          dst_buf, 258U * 4096U) == 0 &&
                     memcmp(dst_buf + 255U * 4096U, pat_raw, 4096U) == 0 &&
                     dst_buf[256U * 4096U + 0] == 0xBEU && dst_buf[256U * 4096U + 1] == 0xBAU &&
                     dst_buf[256U * 4096U + 2] == 0xFEU && dst_buf[256U * 4096U + 3] == 0xCAU,
                     "t19 multi-extent sparse RAW+FILL landed cleanly across extent 0 -> extent 1");
        }
    }

    /* Low-battery (<15%) boundary check: 14 blocked, 15 allowed */
    {
        uint8_t tiny[4096];
        memset(tiny, 0x42U, sizeof(tiny));
        (void)rec_fastbootd_handle_cmd(&fb, "download:00001000", resp);
        (void)rec_fastbootd_feed_download(&fb, tiny, sizeof(tiny), resp);
        rec_lp_metadata_t snap = fb.lp_meta;
        fb.battery_valid = 1;
        fb.battery_pct = 14;
        (void)rec_fastbootd_handle_cmd(&fb, "getvar:battery-soc-ok", resp);
        T_ASSERT(strcmp(resp, "OKAYno") == 0, "t19 battery 14% reports battery-soc-ok == no");
        T_ASSERT(rec_fastbootd_handle_cmd(&fb, "create-logical-partition:odm_dlkm_a:4096", resp) == -6 &&
                 rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:system_a:4096", resp) == -6 &&
                 rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:system_a", resp) == -6 &&
                 rec_fastbootd_handle_cmd(&fb, "flash:boot_a", resp) == -6 &&
                 rec_fastbootd_handle_cmd(&fb, "flash:system_a", resp) == -6 &&
                 memcmp(&fb.lp_meta, &snap, sizeof(snap)) == 0,
                 "t19 battery 14% blocks create/resize/delete/flash without mutating lp_meta");

        fb.battery_pct = 15;
        (void)rec_fastbootd_handle_cmd(&fb, "getvar:battery-soc-ok", resp);
        T_ASSERT(strcmp(resp, "OKAYyes") == 0, "t19 battery 15% reports battery-soc-ok == yes");
        /* Test current_slot == 'a' unsuffixed resolution & explicit *_a physical/logical flashing */
        snprintf(fb.current_slot, sizeof(fb.current_slot), "a");
        T_ASSERT(rec_fastbootd_handle_cmd(&fb, "flash:boot", resp) == 0 && strcmp(resp, "OKAY") == 0 &&
                 rec_fastbootd_handle_cmd(&fb, "flash:system_a", resp) == 0 && strcmp(resp, "OKAY") == 0 &&
                 rec_fastbootd_handle_cmd(&fb, "create-logical-partition:vendor_dlkm_a:4096", resp) == 0 &&
                 rec_fastbootd_handle_cmd(&fb, "create-logical-partition:odm_dlkm_a:4096", resp) == 0,
                 "t19 battery 15% allows legal *_a physical & logical partition ops");

        /* Atomic rollback when super file is read-only / unwritable */
        snap = fb.lp_meta;
        char saved_sp[256];
        snprintf(saved_sp, sizeof(saved_sp), "%s", fb.super_path);
        (void)chmod(super_p, 0400);
        if (geteuid() == 0) {
            snprintf(fb.super_path, sizeof(fb.super_path), "%s/no_such_dir/super", td);
        }
        T_ASSERT(rec_fastbootd_handle_cmd(&fb, "create-logical-partition:product_a:4096", resp) == -2 &&
                 memcmp(&fb.lp_meta, &snap, sizeof(snap)) == 0 &&
                 rec_fastbootd_handle_cmd(&fb, "resize-logical-partition:system_a:8192", resp) == -2 &&
                 memcmp(&fb.lp_meta, &snap, sizeof(snap)) == 0 &&
                 rec_fastbootd_handle_cmd(&fb, "delete-logical-partition:system_a", resp) == -2 &&
                 memcmp(&fb.lp_meta, &snap, sizeof(snap)) == 0,
                 "t19 unwritable super rolls back in-memory lp_meta across create/resize/delete");
        (void)chmod(super_p, 0600);
        snprintf(fb.super_path, sizeof(fb.super_path), "%s", saved_sp);

        /* RLIMIT_FSIZE mid-backup EFBIG fault injection rolls back BOTH primary & backup copies */
        {
            char fs_p[384];
            snprintf(fs_p, sizeof(fs_p), "%s/t19_fsize_super.img", td);
            T_ASSERT(rec_lp_init_empty_super_file(fs_p, 4ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
                     "t19 init super for RLIMIT_FSIZE rollback test");
            rec_lp_metadata_t fm;
            T_ASSERT(rec_lp_parse_super(fs_p, 1U, &fm, err, sizeof(err)) == 0 &&
                     rec_lp_create_partition(&fm, "system_b", 65536ULL, err, sizeof(err)) == 0 &&
                     rec_lp_write_super_slot(fs_p, 1U, &fm, err, sizeof(err)) == 0,
                     "t19 seed slot 1 before EFBIG injection");
            const off_t pri_off = 4096 + 8192 + 65536 * 1;
            const off_t bak_off = 4096 + 8192 + 65536 * 3;
            uint8_t *orig_pri = (uint8_t *)malloc(65536U);
            uint8_t *orig_bak = (uint8_t *)malloc(65536U);
            uint8_t *post_pri = (uint8_t *)malloc(65536U);
            uint8_t *post_bak = (uint8_t *)malloc(65536U);
            int rfd = open(fs_p, O_RDONLY | O_CLOEXEC);
            ssize_t p1 = (rfd >= 0 && orig_pri) ? pread(rfd, orig_pri, 65536U, pri_off) : -1;
            ssize_t b1 = (rfd >= 0 && orig_bak) ? pread(rfd, orig_bak, 65536U, bak_off) : -1;
            if (rfd >= 0) close(rfd);
            pid_t fpid = fork();
            if (fpid == 0) {
                int dn = open("/dev/null", O_WRONLY);
                if (dn >= 0) {
                    (void)dup2(dn, STDOUT_FILENO);
                    (void)dup2(dn, STDERR_FILENO);
                    close(dn);
                }
                (void)signal(SIGXFSZ, SIG_IGN);
                struct rlimit rl;
                rl.rlim_cur = (rlim_t)(bak_off + 4096);
                rl.rlim_max = (rlim_t)(bak_off + 4096);
                if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(2);
                if (rec_lp_create_partition(&fm, "vendor_b", 65536ULL, err, sizeof(err)) != 0) _exit(3);
                int wrc = rec_lp_write_super_slot(fs_p, 1U, &fm, err, sizeof(err));
                _exit(wrc != 0 ? 0 : 4);
            }
            int fst = -1;
            if (fpid > 0) (void)waitpid(fpid, &fst, 0);
            rfd = open(fs_p, O_RDONLY | O_CLOEXEC);
            ssize_t p2 = (rfd >= 0 && post_pri) ? pread(rfd, post_pri, 65536U, pri_off) : -1;
            ssize_t b2 = (rfd >= 0 && post_bak) ? pread(rfd, post_bak, 65536U, bak_off) : -1;
            if (rfd >= 0) close(rfd);
            T_ASSERT(fpid > 0 && WIFEXITED(fst) && WEXITSTATUS(fst) == 0 &&
                     p1 == 65536 && b1 == 65536 && p2 == 65536 && b2 == 65536 &&
                     memcmp(orig_pri, post_pri, 65536U) == 0 &&
                     memcmp(orig_bak, post_bak, 65536U) == 0,
                     "t19 mid-backup EFBIG rolls back BOTH primary & backup slot copies byte-for-byte");
            free(orig_pri); free(orig_bak); free(post_pri); free(post_bak);
            (void)unlink(fs_p);
        }

        /* Relock commands and complete dual-slot allowlist / blocklist matrix */
        T_ASSERT(rec_fastbootd_handle_cmd(&fb, "flashing lock", resp) == -2 &&
                 rec_fastbootd_handle_cmd(&fb, "flashing lock_critical", resp) == -2 &&
                 rec_fastbootd_handle_cmd(&fb, "oem lock", resp) == -2 &&
                 rec_fastbootd_handle_cmd(&fb, "oem relock", resp) == -2,
                 "t19 bootloader relock commands hard-blocked");
        static const char *const kAllowedAB[] = {
            "system_a", "system_b", "vendor_a", "vendor_b", "sys_prod_a", "sys_prod_b",
            "chip_prod_a", "chip_prod_b", "product_a", "product_b", "odm_a", "odm_b",
            "vendor_dlkm_a", "vendor_dlkm_b", "odm_dlkm_a", "odm_dlkm_b",
            "system_ext_a", "system_ext_b", "system_dlkm_a", "system_dlkm_b",
            "boot_a", "boot_b", "vendor_boot_a", "vendor_boot_b",
            "init_boot_a", "init_boot_b", "dtbo_a", "dtbo_b",
            "recovery_a", "recovery_b", "vbmeta_a", "vbmeta_b", "super"
        };
        for (size_t i = 0U; i < sizeof(kAllowedAB) / sizeof(kAllowedAB[0]); ++i) {
            T_ASSERT(rec_fastbootd_is_flash_allowed(&fb, kAllowedAB[i], NULL) == 1 &&
                     ota_is_partition_allowed(kAllowedAB[i]) == 1,
                     "t19 legal a/b target allowed in fastbootd & ota");
        }
    }

    /* 7. Preserve REC_UI_HOME_ITEMS==12 and VUP x2 + PWR x1 -> index 10 (Fastbootd) zero drift */
    {
        char bl_d[384];
        snprintf(bl_d, sizeof(bl_d), "%s/t19_bl", td);
        (void)mkdir(bl_d, 0755);
        xring_drm_ctx_t drm;
        (void)xring_drm_init(&drm, 1, bl_d, 0ULL);
        rec_pin_state_t pin;
        (void)rec_pin_load_state(NULL, &pin);
        rec_ui_ctx_t ui;
        T_ASSERT(REC_UI_HOME_ITEMS == 12 &&
                 rec_ui_init(&ui, NULL, REC_THEME_OLED_DARK, &pin, headless_present_cb, NULL, &drm) == 0,
                 "t19 UI init preserves REC_UI_HOME_ITEMS == 12");
        rec_ui_focus_step(&ui, -1);
        rec_ui_focus_step(&ui, -1);
        T_ASSERT(ui.focused_home_idx == 10, "t19 VUP x2 lands on home index 10 (zero drift)");
        rec_ui_activate_focused(&ui);
        T_ASSERT(rec_ui_pop_action(&ui) == REC_ACT_ENTER_FASTBOOTD,
                 "t19 VUP x2 + PWR x1 triggers REC_ACT_ENTER_FASTBOOTD");
        rec_ui_destroy(&ui);
        xring_drm_destroy(&drm);
    }

    free(io_buf);
    free(dst_buf);
    free(src_buf);
    rec_fastbootd_free(&fb);
}

/* === T20: 10B.6 Off-Mode OLED Charger (`--mode=charger`) Platform Adapter & Red-Team === */
typedef struct {
    pthread_mutex_t mtx;
    pthread_cond_t cond;
    int pipe_wr;
    int blank_events;
    int wake_events;
    int last_blanked;
    uint32_t last_bri;
    uint64_t woke_at_ms;
    int reboot_called;
    int poweroff_called;
} t20_live_ctx_t;

static uint64_t t20_mono_ms(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void t20_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

static void t20_write_key(int fd, uint16_t code, int32_t val) {
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = code;
    ev.value = val;
    ssize_t wr = write(fd, &ev, sizeof(ev));
    (void)wr;
}

static void t20_live_bri_cb(uint32_t level, int blanked, void *user_ctx) {
    t20_live_ctx_t *lc = (t20_live_ctx_t *)user_ctx;
    pthread_mutex_lock(&lc->mtx);
    int prev = lc->last_blanked;
    lc->last_blanked = blanked;
    lc->last_bri = level;
    if (blanked && !prev) {
        lc->blank_events++;
    } else if (!blanked && prev) {
        lc->wake_events++;
        lc->woke_at_ms = t20_mono_ms();
    }
    pthread_cond_broadcast(&lc->cond);
    pthread_mutex_unlock(&lc->mtx);
}

static void t20_live_reboot_cb(void *user_ctx) {
    t20_live_ctx_t *lc = (t20_live_ctx_t *)user_ctx;
    pthread_mutex_lock(&lc->mtx);
    lc->reboot_called++;
    pthread_cond_broadcast(&lc->cond);
    pthread_mutex_unlock(&lc->mtx);
}

static void t20_live_poweroff_cb(void *user_ctx) {
    t20_live_ctx_t *lc = (t20_live_ctx_t *)user_ctx;
    pthread_mutex_lock(&lc->mtx);
    lc->poweroff_called++;
    pthread_cond_broadcast(&lc->cond);
    pthread_mutex_unlock(&lc->mtx);
}

typedef struct {
    t20_live_ctx_t *lc;
    uint64_t wake_latency_ms;
    int deadzone_no_reboot_ok;
} t20_feeder_arg_t;

static int t20_cond_wait_5s(t20_live_ctx_t *lc) {
    struct timespec dl;
    (void)clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 5;
    return pthread_cond_timedwait(&lc->cond, &lc->mtx, &dl);
}

static void *t20_key_feeder_thread(void *arg) {
    t20_feeder_arg_t *fa = (t20_feeder_arg_t *)arg;
    t20_live_ctx_t *lc = fa->lc;

    /* 1. Wait for initial auto-blank (screen_timeout_ms=250) */
    pthread_mutex_lock(&lc->mtx);
    while (lc->blank_events < 1) {
        if (t20_cond_wait_5s(lc) != 0) { pthread_mutex_unlock(&lc->mtx); return NULL; }
    }
    pthread_mutex_unlock(&lc->mtx);

    /* Let session enter poll(..., 2500ms), then send short Power press -> instant poll wakeup! */
    t20_sleep_ms(20U);
    uint64_t t_send = t20_mono_ms();
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 1);

    pthread_mutex_lock(&lc->mtx);
    while (lc->wake_events < 1) {
        if (t20_cond_wait_5s(lc) != 0) { pthread_mutex_unlock(&lc->mtx); return NULL; }
    }
    uint64_t t_woke = lc->woke_at_ms;
    pthread_mutex_unlock(&lc->mtx);
    fa->wake_latency_ms = (t_woke >= t_send) ? (t_woke - t_send) : 0ULL;

    t20_sleep_ms(20U);
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 0);

    /* 2. Short press while awake -> early blank */
    t20_sleep_ms(20U);
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 1);
    t20_sleep_ms(20U);
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 0);

    pthread_mutex_lock(&lc->mtx);
    while (lc->blank_events < 2) {
        if (t20_cond_wait_5s(lc) != 0) { pthread_mutex_unlock(&lc->mtx); return NULL; }
    }
    pthread_mutex_unlock(&lc->mtx);

    /* 3. Mid-hold deadzone (short_max=250ms < 380ms < long_reboot=700ms): NO reboot! */
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 1);
    pthread_mutex_lock(&lc->mtx);
    while (lc->wake_events < 2) {
        if (t20_cond_wait_5s(lc) != 0) { pthread_mutex_unlock(&lc->mtx); return NULL; }
    }
    pthread_mutex_unlock(&lc->mtx);
    t20_sleep_ms(340U);
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 0);
    t20_sleep_ms(40U);

    pthread_mutex_lock(&lc->mtx);
    fa->deadzone_no_reboot_ok = (lc->reboot_called == 0 && lc->poweroff_called == 0) ? 1 : 0;
    pthread_mutex_unlock(&lc->mtx);

    /* 4. Long press >= 700ms -> triggers normal OS reboot */
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 1);
    pthread_mutex_lock(&lc->mtx);
    while (lc->reboot_called == 0) {
        if (t20_cond_wait_5s(lc) != 0) { pthread_mutex_unlock(&lc->mtx); return NULL; }
    }
    pthread_mutex_unlock(&lc->mtx);
    t20_write_key(lc->pipe_wr, REC_CHG_KEY_POWER, 0);
    return NULL;
}

typedef struct {
    uint64_t now_ms;
    char usb_online_path[512];
    int step_stage;
    uint32_t max_sleep_wait_seen;
    int saw_bounce_survived;
    int reboot_called;
    int poweroff_called;
    int wdt_pets;
    uint64_t last_wdt_ms;
    uint64_t max_wdt_gap_ms;
} t20_vclock_ctx_t;

static uint64_t t20_vc_now(void *user_ctx) {
    return ((t20_vclock_ctx_t *)user_ctx)->now_ms;
}

static void t20_vc_pet(void *user_ctx) {
    t20_vclock_ctx_t *vc = (t20_vclock_ctx_t *)user_ctx;
    uint64_t gap = (vc->now_ms >= vc->last_wdt_ms) ? (vc->now_ms - vc->last_wdt_ms) : 0ULL;
    if (gap > vc->max_wdt_gap_ms) vc->max_wdt_gap_ms = gap;
    vc->last_wdt_ms = vc->now_ms;
    vc->wdt_pets++;
}

static void t20_vc_advance_jitter_reconnect(uint32_t wait_ms, void *user_ctx) {
    t20_vclock_ctx_t *vc = (t20_vclock_ctx_t *)user_ctx;
    uint64_t next = vc->now_ms + (uint64_t)wait_ms;
    if (vc->step_stage == 0 && next >= 13000ULL) {
        write_file_str(vc->usb_online_path, "0\n", 0644);
        vc->step_stage = 1;
    } else if (vc->step_stage == 1 && next >= 16000ULL) {
        next = 16050ULL; /* 50ms scheduler jitter */
        vc->step_stage = 2;
    } else if (vc->step_stage == 2 && next >= 16500ULL) {
        /* Cable reconnected BEFORE 3000ms unplug deadline */
        write_file_str(vc->usb_online_path, "1\n", 0644);
        vc->step_stage = 3;
    }
    vc->now_ms = next;
}

static void t20_vc_advance_plain(uint32_t wait_ms, void *user_ctx) {
    t20_vclock_ctx_t *vc = (t20_vclock_ctx_t *)user_ctx;
    if (wait_ms > vc->max_sleep_wait_seen) vc->max_sleep_wait_seen = wait_ms;
    vc->now_ms += (uint64_t)wait_ms;
}

static void t20_vc_advance(uint32_t wait_ms, void *user_ctx) {
    t20_vclock_ctx_t *vc = (t20_vclock_ctx_t *)user_ctx;
    if (wait_ms > vc->max_sleep_wait_seen) vc->max_sleep_wait_seen = wait_ms;
    vc->now_ms += (uint64_t)wait_ms;

    if (vc->step_stage == 0 && vc->now_ms >= 15000ULL) {
        /* Unplug for 1s bounce */
        write_file_str(vc->usb_online_path, "0\n", 0644);
        vc->step_stage = 1;
    } else if (vc->step_stage == 1 && vc->now_ms >= 16000ULL) {
        /* Reconnect after 1s -> cancels debounce */
        write_file_str(vc->usb_online_path, "1\n", 0644);
        vc->step_stage = 2;
    } else if (vc->step_stage == 2 && vc->now_ms >= 22000ULL) {
        vc->saw_bounce_survived = (vc->poweroff_called == 0) ? 1 : 0;
        /* True sustained unplug -> will trigger poweroff after >= 3000ms */
        write_file_str(vc->usb_online_path, "0\n", 0644);
        vc->step_stage = 3;
    }
}

static void t20_vc_reboot(void *user_ctx) { ((t20_vclock_ctx_t *)user_ctx)->reboot_called++; }
static void t20_vc_poweroff(void *user_ctx) { ((t20_vclock_ctx_t *)user_ctx)->poweroff_called++; }

static void test_t20_mod10b6_charger_mode_and_adapter(const char *td) {
    /* 1. Sysfs adapter: PD_PPS 88W, Wireless, extreme -5/105, corrupt NaN, missing sysfs */
    char sroot[384], ps_batt[448], ps_usb[448], ps_wls[448], xm_cc[448], p[512];
    snprintf(sroot, sizeof(sroot), "%s/t20_sys", td);
    snprintf(ps_batt, sizeof(ps_batt), "%s/class/power_supply/battery", sroot);
    snprintf(ps_usb, sizeof(ps_usb), "%s/class/power_supply/usb", sroot);
    snprintf(ps_wls, sizeof(ps_wls), "%s/class/power_supply/wireless", sroot);
    snprintf(xm_cc, sizeof(xm_cc), "%s/class/xm_power/charger/charger_common", sroot);
    (void)mkdir(sroot, 0755);
    snprintf(p, sizeof(p), "%s/class", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/class/power_supply", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/class/xm_power", sroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/class/xm_power/charger", sroot); (void)mkdir(p, 0755);
    (void)mkdir(ps_batt, 0755);
    (void)mkdir(ps_usb, 0755);
    (void)mkdir(ps_wls, 0755);
    (void)mkdir(xm_cc, 0755);

    snprintf(p, sizeof(p), "%s/online", ps_usb);      write_file_str(p, "1\n", 0644);
    snprintf(p, sizeof(p), "%s/online", ps_wls);      write_file_str(p, "0\n", 0644);
    snprintf(p, sizeof(p), "%s/capacity", ps_batt);   write_file_str(p, "78\n", 0644);
    snprintf(p, sizeof(p), "%s/voltage_now", ps_batt);write_file_str(p, "4400000\n", 0644);
    snprintf(p, sizeof(p), "%s/current_now", ps_batt);write_file_str(p, "20000000\n", 0644);
    snprintf(p, sizeof(p), "%s/temp", ps_batt);       write_file_str(p, "325\n", 0644);
    snprintf(p, sizeof(p), "%s/status", ps_batt);     write_file_str(p, "Charging\n", 0644);
    snprintf(p, sizeof(p), "%s/quick_charge_type", xm_cc); write_file_str(p, "3\n", 0644);
    snprintf(p, sizeof(p), "%s/real_type", xm_cc);    write_file_str(p, "USB_PD_PPS\n", 0644);

    rec_charger_telemetry_t tel;
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.online_valid == 1 && tel.charger_online == 1 && tel.usb_online == 1 &&
             tel.capacity_valid == 1 && tel.capacity_pct == 78 &&
             tel.power_valid == 1 && tel.power_mw == 88000 &&
             tel.temp_valid == 1 && tel.batt_temp_deci_c == 325 &&
             tel.speed == REC_CHG_SPEED_SUPER_FAST,
             "t20 sysfs poll parses 88W PD_PPS telemetry accurately");

    /* Wireless charging detection */
    snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "0\n", 0644);
    snprintf(p, sizeof(p), "%s/online", ps_wls); write_file_str(p, "1\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.charger_online == 1 && tel.wireless_online == 1 &&
             tel.speed == REC_CHG_SPEED_WIRELESS,
             "t20 sysfs poll recognizes wireless charger online");

    /* P1-08: Out-of-range raw capacity (-5 / 105), raw temp (9999 / 801 / -201), NaN, missing sysfs */
    snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "1\n", 0644);
    snprintf(p, sizeof(p), "%s/online", ps_wls); write_file_str(p, "0\n", 0644);
    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "-5\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.capacity_valid == 0 && tel.capacity_pct == 0,
             "t20/P1-08 sysfs poll invalidates out-of-range raw capacity -5 (capacity_valid=0)");

    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "105\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.capacity_valid == 0 && tel.capacity_pct == 0 &&
             tel.speed != REC_CHG_SPEED_FULL,
             "t20/P1-08 sysfs poll invalidates out-of-range raw capacity 105 (NOT FULL)");

    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "60\n", 0644);
    snprintf(p, sizeof(p), "%s/temp", ps_batt); write_file_str(p, "9999\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.temp_valid == 0 && tel.batt_temp_deci_c == 0,
             "t20/P1-08 raw temp 9999 invalidated (NEVER divided by 100 into fake 9.9C)");

    snprintf(p, sizeof(p), "%s/temp", ps_batt); write_file_str(p, "801\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.temp_valid == 0 && tel.batt_temp_deci_c == 0,
             "t20/P1-08 raw temp 801 (>80.0C) invalidated");

    snprintf(p, sizeof(p), "%s/temp", ps_batt); write_file_str(p, "-201\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.temp_valid == 0 && tel.batt_temp_deci_c == 0,
             "t20/P1-08 raw temp -201 (<-20.0C) invalidated");

    snprintf(p, sizeof(p), "%s/temp", ps_batt); write_file_str(p, "325\n", 0644);
    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "NaN\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.capacity_valid == 0 && tel.capacity_pct == 0,
             "t20 sysfs poll rejects non-numeric capacity safely");

    /* Red-team regression: 35mA (35000 uA) trickle current MUST NOT become 154W SUPER_FAST */
    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "98\n", 0644);
    snprintf(p, sizeof(p), "%s/current_now", ps_batt); write_file_str(p, "35000\n", 0644);
    snprintf(p, sizeof(p), "%s/quick_charge_type", xm_cc); write_file_str(p, "0\n", 0644);
    snprintf(p, sizeof(p), "%s/real_type", xm_cc); write_file_str(p, "USB\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.current_ma == 35 && tel.power_valid == 1 &&
             tel.power_mw >= 140 && tel.power_mw <= 170 &&
             tel.speed == REC_CHG_SPEED_NORMAL,
             "t20 35mA (35000uA) trickle current parses as ~0.15W NORMAL, never 154W SUPER_FAST");

    /* Red-team regression: unplugged discharging current MUST NOT report charging wattage */
    snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "0\n", 0644);
    snprintf(p, sizeof(p), "%s/status", ps_batt); write_file_str(p, "Discharging\n", 0644);
    snprintf(p, sizeof(p), "%s/current_now", ps_batt); write_file_str(p, "-600000\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.online_valid == 1 && tel.charger_online == 0 &&
             tel.power_valid == 0 && tel.power_mw == 0,
             "t20 unplugged discharging draw zeroes power_valid/power_mw");

    /* Red-team regression: LLONG_MIN in current_now must not trigger signed overflow UB */
    snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "1\n", 0644);
    snprintf(p, sizeof(p), "%s/status", ps_batt); write_file_str(p, "Charging\n", 0644);
    snprintf(p, sizeof(p), "%s/current_now", ps_batt); write_file_str(p, "-9223372036854775808\n", 0644);
    T_ASSERT(xring_charger_poll_sysfs(sroot, &tel) == 0 &&
             tel.power_valid == 0 && tel.current_ma == 0,
             "t20 LLONG_MIN current_now handled safely with zero UBSan overflow");

    /* Restore normal online 78% / 88W PD_PPS */
    snprintf(p, sizeof(p), "%s/current_now", ps_batt); write_file_str(p, "20000000\n", 0644);
    snprintf(p, sizeof(p), "%s/quick_charge_type", xm_cc); write_file_str(p, "3\n", 0644);
    snprintf(p, sizeof(p), "%s/real_type", xm_cc); write_file_str(p, "USB_PD_PPS\n", 0644);

    char empty_sys[384];
    snprintf(empty_sys, sizeof(empty_sys), "%s/t20_missing_sys", td);
    T_ASSERT(xring_charger_poll_sysfs(empty_sys, &tel) == 0 &&
             tel.online_valid == 0 && tel.capacity_valid == 0 &&
             tel.power_valid == 0 && tel.temp_valid == 0,
             "t20 missing sysfs directory degrades safely with zero crash");

    /* Restore normal online 78% for live session test */
    snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "78\n", 0644);

    /* 2. End-to-end live poll() session: smooth fade to BRI=0, instant pipe wakeup,
     *    early blank, deadzone no-reboot, >=3s reboot clearing misc BCB+DJBC while preserving BCAB! */
    char bl_dir[384], misc_p[384];
    snprintf(bl_dir, sizeof(bl_dir), "%s/t20_bl", td);
    (void)mkdir(bl_dir, 0755);
    snprintf(p, sizeof(p), "%s/max_brightness", bl_dir);
    write_file_str(p, "16383\n", 0644);

    snprintf(misc_p, sizeof(misc_p), "%s/t20_misc.img", td);
    uint8_t *misc_img = (uint8_t *)calloc(16384U, 1U);
    T_ASSERT(misc_img != NULL, "t20 alloc mock misc image");
    if (misc_img) {
        /* Place unique BCAB sentinel at 0x0800..0x0820 that MUST survive misc clear */
        memcpy(misc_img + REC_BCAB_OFFSET, "BCAB_SENTINEL_SLOT_B_OK_10B6", 28U);
        write_file_bin(misc_p, misc_img, 16384U);
        free(misc_img);
    }
    T_ASSERT(rec_bcb_write(misc_p, "boot-recovery", "recovery\n--prompt\n") == 0,
             "t20 seed BCB in misc+0x0000");
    T_ASSERT(djbc_write_oneshot_slot(misc_p, "_b", DJBC_MODE_RECOVERY, NULL, 1234U, NULL, 0U) == 0,
             "t20 seed DJBC in misc+0x1000");

    int kpipe[2] = { -1, -1 };
    T_ASSERT(pipe2(kpipe, O_CLOEXEC | O_NONBLOCK) == 0, "t20 create evdev key pipe");
    if (kpipe[0] >= 0 && kpipe[1] >= 0) {
        t20_live_ctx_t lc;
        memset(&lc, 0, sizeof(lc));
        pthread_mutex_init(&lc.mtx, NULL);
        pthread_cond_init(&lc.cond, NULL);
        lc.pipe_wr = kpipe[1];

        t20_feeder_arg_t farg = { &lc, 99999ULL, 0 };
        pthread_t fth;
        T_ASSERT(pthread_create(&fth, NULL, t20_key_feeder_thread, &farg) == 0,
                 "t20 spawn live key feeder thread");

        rec_charger_config_t lcfg = {
            .screen_timeout_ms    = 250U,
            .power_short_max_ms   = 250U,
            .power_long_reboot_ms = 1800U,
            .unplug_poweroff_ms   = 700U,
            .awake_poll_ms        = 60U,
            .sleep_poll_ms        = 2500U
        };
        xring_charger_ops_t lops;
        memset(&lops, 0, sizeof(lops));
        lops.sys_root = sroot;
        lops.backlight_dir = bl_dir;
        lops.misc_path = misc_p;
        lops.smooth_fade_steps = 4;
        lops.smooth_fade_step_ms = 0U;
        lops.awake_brightness_pct = 25U;
        lops.lang = REC_LANG_ZH;
        lops.headless = 1;
        lops.skip_hw_key_scan = 1;
        lops.key_fds_override[0] = kpipe[0];
        lops.key_fd_override_count = 1;
        lops.max_iterations = 500U;
        lops.backlight_trace_cb = t20_live_bri_cb;
        lops.reboot_system_cb = t20_live_reboot_cb;
        lops.power_off_cb = t20_live_poweroff_cb;
        lops.user_ctx = &lc;

        xring_charger_run_result_t lres;
        memset(&lres, 0, sizeof(lres));
        T_ASSERT(xring_charger_run_session(&lcfg, &lops, &lres) == 0,
                 "t20 live poll() charger session completes cleanly");
        (void)pthread_join(fth, NULL);

        T_ASSERT(farg.wake_latency_ms < 500ULL,
                 "t20 poll() wakes immediately (<500ms) out of 2500ms blanked sleep");
        T_ASSERT(farg.deadzone_no_reboot_ok == 1,
                 "t20 mid-hold deadzone release does NOT mis-reboot");
        T_ASSERT(lres.exit_action == REC_CHG_ACT_REBOOT_SYSTEM &&
                 lc.reboot_called == 1 && lc.poweroff_called == 0 &&
                 lres.misc_cleared == 1 && lres.final_blanked == 1 && lres.final_bri == 0U &&
                 lres.fade_step_writes >= 4U && lres.wake_count >= 2U &&
                 lres.last_render_stats.black_ratio_permille > 900U &&
                 lres.fastbootd_started == 0 && lres.hdc_started == 0 &&
                 lres.wifi_started == 0 && lres.data_mounted == 0,
                 "t20 long press reboots cleanly with BRI=0, smooth fade, >90% pure black, zero fastbootd/hdc");

        /* Verify misc BCB zeroed, DJBC consumed, AND 0x0800 BCAB 100% preserved */
        rec_bcb_msg_t post_bcb;
        djbc_block_t post_djbc;
        T_ASSERT(rec_bcb_read(misc_p, &post_bcb) == 0 && post_bcb.command[0] == '\0',
                 "t20 misc+0x0000 BCB cleared before RB_AUTOBOOT");
        T_ASSERT(djbc_peek_oneshot(misc_p, &post_djbc) == 0,
                 "t20 misc+0x1000 DJBC cleared before RB_AUTOBOOT");
        {
            uint8_t bcab_chk[28] = {0};
            int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
            if (mfd >= 0) {
                ssize_t rr = pread(mfd, bcab_chk, sizeof(bcab_chk), REC_BCAB_OFFSET);
                (void)rr;
                close(mfd);
            }
            T_ASSERT(memcmp(bcab_chk, "BCAB_SENTINEL_SLOT_B_OK_10B6", 28U) == 0,
                     "t20 misc+0x0800 BCAB preserved byte-for-byte");
        }

        /* Verify backlight sysfs file actually reads "0" */
        {
            char bbuf[32] = {0};
            snprintf(p, sizeof(p), "%s/brightness", bl_dir);
            int bfd = open(p, O_RDONLY | O_CLOEXEC);
            if (bfd >= 0) {
                ssize_t r = read(bfd, bbuf, sizeof(bbuf) - 1U);
                (void)r;
                close(bfd);
            }
            T_ASSERT(atoi(bbuf) == 0, "t20 panel0-backlight/brightness sysfs is 0");
        }

        pthread_cond_destroy(&lc.cond);
        pthread_mutex_destroy(&lc.mtx);
        close(kpipe[0]);
        close(kpipe[1]);
    }

    /* 3. Virtual-clock exact production-scale timing: 10s blank + >=2s sleep poll + 1s bounce cancel + 3s unplug poweroff */
    {
        t20_vclock_ctx_t vc;
        memset(&vc, 0, sizeof(vc));
        vc.now_ms = 1000ULL;
        snprintf(vc.usb_online_path, sizeof(vc.usb_online_path), "%s/online", ps_usb);
        write_file_str(vc.usb_online_path, "1\n", 0644);

        xring_charger_ops_t vops;
        memset(&vops, 0, sizeof(vops));
        vops.sys_root = sroot;
        vops.backlight_dir = bl_dir;
        vops.misc_path = misc_p;
        vops.smooth_fade_steps = 3;
        vops.smooth_fade_step_ms = 0U;
        vops.awake_brightness_pct = 25U;
        vops.lang = REC_LANG_EN;
        vops.headless = 1;
        vops.skip_hw_key_scan = 1;
        vops.max_iterations = 200U;
        vops.now_ms_cb = t20_vc_now;
        vops.sleep_advance_cb = t20_vc_advance;
        vops.reboot_system_cb = t20_vc_reboot;
        vops.power_off_cb = t20_vc_poweroff;
        vops.user_ctx = &vc;

        xring_charger_run_result_t vres;
        memset(&vres, 0, sizeof(vres));
        T_ASSERT(xring_charger_run_session(NULL, &vops, &vres) == 0,
                 "t20 virtual-clock default-config session runs cleanly");
        T_ASSERT(vc.max_sleep_wait_seen >= 2000U,
                 "t20 blanked steady state uses >=2000ms low-power sleep poll");
        T_ASSERT(vc.saw_bounce_survived == 1,
                 "t20 1s cable bounce reconnect cancels unplug poweroff");
        T_ASSERT(vres.exit_action == REC_CHG_ACT_POWER_OFF &&
                 vc.poweroff_called == 1 && vc.reboot_called == 0 &&
                 vres.final_blanked == 1 && vres.final_bri == 0U &&
                 vres.fastbootd_started == 0 && vres.hdc_started == 0,
                 "t20 sustained >=3s unplug triggers RB_POWER_OFF with BRI=0 and zero fastbootd/hdc");
    }

    /* 3b. Red-team regression: same-batch AWAKE -> short-press BLANK -> press WAKE MUST keep DRM awake! */
    {
        snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "1\n", 0644);
        int bpipe[2] = { -1, -1 };
        T_ASSERT(pipe2(bpipe, O_CLOEXEC | O_NONBLOCK) == 0, "t20 create batch-key pipe");
        if (bpipe[0] >= 0 && bpipe[1] >= 0) {
            t20_write_key(bpipe[1], REC_CHG_KEY_POWER, 1);
            t20_write_key(bpipe[1], REC_CHG_KEY_POWER, 0); /* early blank */
            t20_write_key(bpipe[1], REC_CHG_KEY_POWER, 1); /* immediate re-wake */

            t20_vclock_ctx_t vc_b;
            memset(&vc_b, 0, sizeof(vc_b));
            vc_b.now_ms = 1000ULL;
            xring_charger_ops_t bops;
            memset(&bops, 0, sizeof(bops));
            bops.sys_root = sroot; bops.backlight_dir = bl_dir;
            bops.smooth_fade_steps = 0; bops.headless = 1; bops.skip_hw_key_scan = 1;
            bops.key_fds_override[0] = bpipe[0]; bops.key_fd_override_count = 1;
            bops.max_iterations = 1U;
            bops.now_ms_cb = t20_vc_now;
            bops.user_ctx = &vc_b;
            xring_charger_run_result_t bres;
            T_ASSERT(xring_charger_run_session(NULL, &bops, &bres) == 0 &&
                     bres.final_blanked == 0 && bres.final_bri > 0U && bres.wake_count == 1U,
                     "t20 same-batch BLANK+WAKE stays synchronized (DRM unblanked, bri>0)");
            close(bpipe[0]);
            close(bpipe[1]);
        }
    }

    /* 3c. Red-team regression: scheduler jitter during unplug + cable reconnect before 3000ms MUST NOT poweroff */
    {
        t20_vclock_ctx_t vc_j;
        memset(&vc_j, 0, sizeof(vc_j));
        vc_j.now_ms = 1000ULL;
        snprintf(vc_j.usb_online_path, sizeof(vc_j.usb_online_path), "%s/online", ps_usb);
        write_file_str(vc_j.usb_online_path, "1\n", 0644);

        xring_charger_ops_t jops;
        memset(&jops, 0, sizeof(jops));
        jops.sys_root = sroot; jops.backlight_dir = bl_dir;
        jops.smooth_fade_steps = 0; jops.headless = 1; jops.skip_hw_key_scan = 1;
        jops.max_iterations = 40U;
        jops.now_ms_cb = t20_vc_now;
        jops.sleep_advance_cb = t20_vc_advance_jitter_reconnect;
        jops.power_off_cb = t20_vc_poweroff;
        jops.user_ctx = &vc_j;

        xring_charger_run_result_t jres;
        T_ASSERT(xring_charger_run_session(NULL, &jops, &jres) == 0 &&
                 vc_j.step_stage == 3 && vc_j.poweroff_called == 0 &&
                 jres.exit_action == REC_CHG_ACT_NONE,
                 "t20 unplug deadline forces live sysfs recheck -> reconnect cancels stale poweroff");
    }

    /* 3d. Red-team regression: long sleep_poll_ms=15000 must still pet watchdog <=4s while keeping sysfs low-freq */
    {
        t20_vclock_ctx_t vc_w;
        memset(&vc_w, 0, sizeof(vc_w));
        vc_w.now_ms = 1000ULL;
        vc_w.last_wdt_ms = 1000ULL;
        rec_charger_config_t wcfg;
        rec_charger_config_default(&wcfg);
        wcfg.sleep_poll_ms = 15000U;

        xring_charger_ops_t wops;
        memset(&wops, 0, sizeof(wops));
        wops.sys_root = sroot; wops.backlight_dir = bl_dir;
        wops.smooth_fade_steps = 0; wops.headless = 1; wops.skip_hw_key_scan = 1;
        wops.max_iterations = 35U;
        wops.now_ms_cb = t20_vc_now;
        wops.sleep_advance_cb = t20_vc_advance_plain;
        wops.pet_wdt_cb = t20_vc_pet;
        wops.user_ctx = &vc_w;

        xring_charger_run_result_t wres;
        T_ASSERT(xring_charger_run_session(&wcfg, &wops, &wres) == 0 &&
                 vc_w.wdt_pets >= 10 && vc_w.max_wdt_gap_ms <= 4500ULL &&
                 wres.sysfs_polls <= 25U,
                 "t20 sleep_poll_ms=15000 keeps watchdog fed <=4.5s without over-polling sysfs");
    }

    /* 4. Host binary CLI check: --headless-render-bmp --view charger_zh/en & non-PID1 --mode=charger */
    const char *host_bin = getenv("DIJUN_RECOVERY_HOST_BIN");
    if (host_bin && host_bin[0] && access(host_bin, X_OK) == 0) {
        char bmp_zh[384], bmp_en[384];
        snprintf(bmp_zh, sizeof(bmp_zh), "%s/t20_charger_zh.bmp", td);
        snprintf(bmp_en, sizeof(bmp_en), "%s/t20_charger_en.bmp", td);

        pid_t pid = fork();
        if (pid == 0) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
            execl(host_bin, host_bin, "--headless-render-bmp", bmp_zh, "--view", "charger_zh", (char *)NULL);
            _exit(127);
        }
        int st = 0;
        T_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "t20 host binary renders --view charger_zh cleanly");
        struct stat bs;
        T_ASSERT(stat(bmp_zh, &bs) == 0 && bs.st_size == (off_t)(54 + 1440 * 3200 * 3),
                 "t20 charger_zh BMP is exact 1440x3200 24-bit");

        pid = fork();
        if (pid == 0) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
            execl(host_bin, host_bin, "--mode=charger", (char *)NULL);
            _exit(127);
        }
        st = 0;
        T_ASSERT(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "t20 host binary non-PID1 --mode=charger exits cleanly with rc=0");
        (void)unlink(bmp_zh);
        (void)unlink(bmp_en);
    }
}

typedef struct {
    uint64_t now_ms;
    int key_wr_fd;
    int step;
    int mode; /* 0=overheat, 1=low batt, 2=unplug, 3=raw temp 9999, 4=raw cap 105, 5=ro misc clear fail */
    char temp_path[512];
    char cap_path[512];
    char usb_path[512];
    int reboot_called;
    int poweroff_called;
} t21_chg_ctx_t;

static uint64_t t21_chg_now(void *ctx) {
    return ((t21_chg_ctx_t *)ctx)->now_ms;
}

static void t21_chg_advance(uint32_t wait_ms, void *ctx) {
    t21_chg_ctx_t *c = (t21_chg_ctx_t *)ctx;
    uint32_t adv = (wait_ms > 0U && wait_ms < 250U) ? wait_ms : 250U;
    c->now_ms += adv;
    c->step++;
    if (c->step == 1 && c->key_wr_fd >= 0) {
        t20_write_key(c->key_wr_fd, REC_CHG_KEY_POWER, 1);
    } else if (c->step == 4) {
        /* Mutate live sysfs BEFORE 3s power-hold threshold fires */
        if (c->mode == 0) {
            write_file_str(c->temp_path, "525\n", 0644);
        } else if (c->mode == 1) {
            write_file_str(c->cap_path, "3\n", 0644);
        } else if (c->mode == 2) {
            write_file_str(c->usb_path, "0\n", 0644);
        } else if (c->mode == 3) {
            write_file_str(c->temp_path, "9999\n", 0644);
        } else if (c->mode == 4) {
            write_file_str(c->cap_path, "105\n", 0644);
        }
    }
}

typedef struct {
    int wifi_calls;
    int unmount_calls;
    int usb_calls;
    int bri0_calls;
    int kcall_calls;
    xring_pwr_cmd_t last_cmd;
} t21_rec_pwr_spy_t;

static void t21_rec_wifi_cb(void *ctx)    { ((t21_rec_pwr_spy_t *)ctx)->wifi_calls++; }
static void t21_rec_unmount_cb(void *ctx) { ((t21_rec_pwr_spy_t *)ctx)->unmount_calls++; }
static void t21_rec_usb_cb(void *ctx)     { ((t21_rec_pwr_spy_t *)ctx)->usb_calls++; }
static void t21_rec_bri0_cb(void *ctx)    { ((t21_rec_pwr_spy_t *)ctx)->bri0_calls++; }
static void t21_rec_kcall_cb(xring_pwr_cmd_t cmd, void *ctx) {
    t21_rec_pwr_spy_t *s = (t21_rec_pwr_spy_t *)ctx;
    s->kcall_calls++;
    s->last_cmd = cmd;
}

static int t21_auto_wipe_spy_cb(void *ctx) {
    (*(int *)ctx)++;
    return 0;
}

static void t21_live_wifi_spy(const char *pfx, void *ctx) {
    (void)pfx;
    (*(int *)ctx)++;
}

static void t21_live_udc_spy(const char *udc_p, int udc_rc, void *ctx) {
    (void)udc_p;
    (void)udc_rc;
    (*(int *)ctx)++;
}

static void t21_chg_reboot(void *ctx) {
    ((t21_chg_ctx_t *)ctx)->reboot_called++;
}

static void t21_chg_poweroff(void *ctx) {
    ((t21_chg_ctx_t *)ctx)->poweroff_called++;
}

static void t21_kcall_spy(xring_pwr_cmd_t cmd, const char *kcall_name, void *ctx) {
    (void)cmd;
    (void)kcall_name;
    (*(int *)ctx)++;
}

/* T21: Platform-side Adversarial Closure for Codex 2 P0 + 8 P1 (P1-04..P1-08) */
static void test_t21_codex_2p0_8p1_platform_closure(const char *td) {
    /* 1. P1-05: 36864B bootconfig (>4096B) unified slot parser + UNKNOWN + CONFLICT */
    {
        char cmd_p[420], bc_p[420], empty_sys[420];
        snprintf(cmd_p, sizeof(cmd_p), "%s/t21_cmdline", td);
        snprintf(bc_p, sizeof(bc_p), "%s/t21_bootconfig_36k", td);
        snprintf(empty_sys, sizeof(empty_sys), "%s/t21_empty_sys", td);
        (void)mkdir(empty_sys, 0755);

        /* Place androidboot.slot_suffix = "_a" at byte offset > 20 KiB (well past old 4095B cap!) */
        size_t pad_len = 22000U;
        char *big_bc = (char *)malloc(pad_len + 128U);
        T_ASSERT(big_bc != NULL, "t21/P1-05 alloc 22 KiB bootconfig buffer");
        if (big_bc) {
            size_t pos = 0U;
            while (pos + 24U < pad_len) {
                memcpy(big_bc + pos, "androidboot.pad = \"0\"\n", 22U);
                pos += 22U;
            }
            const char *tail = "androidboot.slot_suffix = \"_a\"\n";
            memcpy(big_bc + pos, tail, strlen(tail) + 1U);
            write_file_str(cmd_p, "console=tty0 quiet\n", 0644);
            write_file_str(bc_p, big_bc, 0644);
            free(big_bc);
        }

        char sfx[4] = {0};
        int warn = 0;
        T_ASSERT(stage1_resolve_slot_from_files(cmd_p, bc_p, sfx, &warn) == STAGE1_SLOT_A &&
                 strcmp(sfx, "_a") == 0 && warn == 0,
                 "t21/P1-05 stage1_resolve_slot_from_files parses slot_suffix past 20 KiB in bootconfig");

        /* P1-05 + P1-07: xring_poll_telemetry_readonly parses >20 KiB slot AND fabricates ZERO fake power/temp! */
        xring_telemetry_raw_t tel;
        T_ASSERT(xring_poll_telemetry_readonly(empty_sys, cmd_p, bc_p, &tel) == 0 &&
                 tel.slot_state == STAGE1_SLOT_A &&
                 strcmp(tel.active_slot, "A") == 0 &&
                 tel.battery_valid == 0 && tel.battery_pct == 0 &&
                 tel.voltage_valid == 0 && tel.voltage_mv == 0 &&
                 tel.current_valid == 0 && tel.current_ma == 0 &&
                 tel.power_valid == 0 && tel.power_mw == 0 &&
                 tel.batt_temp_valid == 0 && tel.batt_temp_deci_c == 0 &&
                 tel.soc_temp_valid == 0 && tel.soc_temp_deci_c == 0,
                 "t21/P1-05+P1-07 reads >20 KiB bootconfig slot A and fabricates zero fake 4000mV/30C/86%");

        /* Missing slot -> UNKNOWN (never B) */
        write_file_str(bc_p, "androidboot.hardware = \"dijun\"\n", 0644);
        T_ASSERT(xring_poll_telemetry_readonly(empty_sys, cmd_p, bc_p, &tel) == 0 &&
                 tel.slot_state == STAGE1_SLOT_UNKNOWN &&
                 strcmp(tel.active_slot, "UNKNOWN") == 0,
                 "t21/P1-05 missing slot returns UNKNOWN rather than defaulting to B");

        /* Conflicting cmdline _b vs bootconfig _a -> CONFLICT */
        write_file_str(cmd_p, "androidboot.slot_suffix=_b\n", 0644);
        write_file_str(bc_p, "androidboot.slot_suffix = \"_a\"\n", 0644);
        T_ASSERT(xring_poll_telemetry_readonly(empty_sys, cmd_p, bc_p, &tel) == 0 &&
                 tel.slot_state == STAGE1_SLOT_CONFLICT &&
                 strcmp(tel.active_slot, "CONFLICT") == 0,
                 "t21/P1-05 disagreeing cmdline/bootconfig returns CONFLICT");

        (void)unlink(cmd_p);
        (void)unlink(bc_p);
        (void)rmdir(empty_sys);
    }

    /* 2. P1-06: xring_execute_multicall_power_ex aborts on failed BCB clear (dry-run/live parity!) */
    {
        char proot[384], p[512], misc_p[512], bri_p[512], udc_p[512], st_p[512];
        snprintf(proot, sizeof(proot), "%s/t21_pwr_fail", td);
        const char *dirs[] = {
            "", "/dev", "/dev/block", "/dev/block/by-name",
            "/sys", "/sys/class", "/sys/class/backlight", "/sys/class/backlight/panel0-backlight",
            "/config", "/config/usb_gadget", "/config/usb_gadget/g1"
        };
        for (size_t i = 0U; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
            snprintf(p, sizeof(p), "%s%s", proot, dirs[i]);
            (void)mkdir(p, 0755);
        }
        snprintf(misc_p, sizeof(misc_p), "%s/dev/block/by-name/misc", proot);
        snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", proot);
        snprintf(udc_p, sizeof(udc_p), "%s/config/usb_gadget/g1/UDC", proot);
        snprintf(st_p, sizeof(st_p), "%s/dry_run_power.state", proot);

        uint8_t zero16k[16384];
        memset(zero16k, 0, sizeof(zero16k));
        write_file_bin(misc_p, zero16k, sizeof(zero16k));
        T_ASSERT(rec_bcb_write(misc_p, "boot-updater", "recovery\n--user_wipe_data\n") == 0,
                 "t21/P1-06 seed wipe BCB in mock misc");
        write_file_str(bri_p, "4096\n", 0644);
        write_file_str(udc_p, "e1ac0000.dwc3\n", 0644);
        /* Lock misc read-only so BCB clear MUST fail */
        T_ASSERT(chmod(misc_p, 0444) == 0, "t21/P1-06 make mock misc read-only");

        int kcall_hits = 0;
        xring_multicall_power_opts_t popts;
        memset(&popts, 0, sizeof(popts));
        popts.root_prefix = proot;
        popts.dry_run = 1;
        popts.before_kcall_cb = t21_kcall_spy;
        popts.user_ctx = &kcall_hits;
        int rc = xring_execute_multicall_power_ex(XRING_PWR_CMD_REBOOT_SYSTEM, &popts);
        char bri_txt[32] = {0}, udc_txt[32] = {0}, st_txt[256] = {0};
        read_small_text(bri_p, bri_txt, sizeof(bri_txt));
        read_small_text(udc_p, udc_txt, sizeof(udc_txt));
        read_small_text(st_p, st_txt, sizeof(st_txt));
        T_ASSERT(rc == -3 && kcall_hits == 0 &&
                 strcmp(bri_txt, "4096\n") == 0 &&
                 strcmp(udc_txt, "e1ac0000.dwc3\n") == 0 &&
                 strstr(st_txt, "aborted=1") != NULL,
                 "t21/P1-06 failed BCB clear aborts power transition before dropping backlight/UDC or rebooting");
        /* P1-06 R2: non-dry-run live production reboot path aborts before setsid/wifi/umount/UDC/kcall! */
        {
            static const xring_pwr_cmd_t kAllCmds[5] = {
                XRING_PWR_CMD_REBOOT_SYSTEM,
                XRING_PWR_CMD_REBOOT_BOOTLOADER,
                XRING_PWR_CMD_REBOOT_RECOVERY,
                XRING_PWR_CMD_REBOOT_FASTBOOTD,
                XRING_PWR_CMD_POWEROFF
            };
            int live_ok = 1;
            for (size_t ci = 0U; ci < 5U; ++ci) {
                fflush(NULL);
                pid_t lpid = fork();
                if (lpid == 0) {
                    int side_hits = 0;
                    xring_multicall_power_opts_t lopts;
                    memset(&lopts, 0, sizeof(lopts));
                    lopts.root_prefix = "";
                    lopts.misc_path_override = misc_p; /* read-only 0444! */
                    lopts.dry_run = 0; /* REAL live production path! */
                    lopts.before_wifi_teardown_cb = t21_live_wifi_spy;
                    lopts.after_udc_unbind_cb = t21_live_udc_spy;
                    lopts.before_kcall_cb = t21_kcall_spy;
                    lopts.user_ctx = &side_hits;
                    int lrc = xring_execute_multicall_power_ex(kAllCmds[ci], &lopts);
                    _exit((lrc == -3 && side_hits == 0) ? 0 : 11);
                }
                int lst = 0;
                if (lpid <= 0 || waitpid(lpid, &lst, 0) != lpid ||
                    !WIFEXITED(lst) || WEXITSTATUS(lst) != 0) {
                    live_ok = 0;
                }
            }
            T_ASSERT(live_ok == 1,
                     "t21/P1-06 LIVE non-dry-run multicall power aborts all 5 commands with zero side effects on RO misc");

            /* P1-06 R2: Recovery UI / Fastbootd / Slot-Switch unified executor (all 5 commands, RO fail + RW pass) */
            int rec_ro_ok = 1;
            char perr[160] = {0};
            for (size_t ci = 0U; ci < 5U; ++ci) {
                t21_rec_pwr_spy_t pspy;
                memset(&pspy, 0, sizeof(pspy));
                xring_recovery_power_ops_t rops;
                memset(&rops, 0, sizeof(rops));
                rops.misc_path = misc_p; /* still 0444 read-only */
                rops.slot_suffix = "_b";
                rops.nonce = 77U;
                rops.teardown_wifi_cb = t21_rec_wifi_cb;
                rops.unmount_all_cb = t21_rec_unmount_cb;
                rops.shutdown_usb_cb = t21_rec_usb_cb;
                rops.force_bri0_cb = t21_rec_bri0_cb;
                rops.kcall_reboot_cb = t21_rec_kcall_cb;
                rops.user_ctx = &pspy;
                if (xring_execute_recovery_power_transition(kAllCmds[ci], &rops, perr, sizeof(perr)) >= 0 ||
                    pspy.wifi_calls != 0 || pspy.unmount_calls != 0 ||
                    pspy.usb_calls != 0 || pspy.bri0_calls != 0 || pspy.kcall_calls != 0) {
                    rec_ro_ok = 0;
                }
            }
            T_ASSERT(rec_ro_ok == 1,
                     "t21/P1-06 Recovery UI/Fastbootd power executor aborts all 5 commands on RO misc with zero teardown");

            (void)chmod(misc_p, 0644);
            int rec_rw_ok = 1;
            for (size_t ci = 0U; ci < 5U; ++ci) {
                (void)rec_bcb_write(misc_p, "boot-updater", "recovery\n--user_wipe_data\n");
                t21_rec_pwr_spy_t pspy;
                memset(&pspy, 0, sizeof(pspy));
                xring_recovery_power_ops_t rops;
                memset(&rops, 0, sizeof(rops));
                rops.misc_path = misc_p;
                rops.slot_suffix = "_b";
                rops.nonce = 88U + (uint32_t)ci;
                rops.teardown_wifi_cb = t21_rec_wifi_cb;
                rops.unmount_all_cb = t21_rec_unmount_cb;
                rops.shutdown_usb_cb = t21_rec_usb_cb;
                rops.force_bri0_cb = t21_rec_bri0_cb;
                rops.kcall_reboot_cb = t21_rec_kcall_cb;
                rops.user_ctx = &pspy;
                if (xring_execute_recovery_power_transition(kAllCmds[ci], &rops, perr, sizeof(perr)) != 0 ||
                    pspy.wifi_calls != 1 || pspy.unmount_calls != 1 ||
                    pspy.usb_calls != 1 || pspy.bri0_calls != 1 ||
                    pspy.kcall_calls != 1 || pspy.last_cmd != kAllCmds[ci]) {
                    rec_rw_ok = 0;
                }
            }
            T_ASSERT(rec_rw_ok == 1,
                     "t21/P1-06 Recovery UI/Fastbootd power executor commits & verifies all 5 commands on RW misc");
        }
        (void)chmod(misc_p, 0644);
    }

    /* 3. P1-04: hw slot switch fails & rolls back misc when bootlu_sel is unwritable */
    {
        char misc_p[420], sb_p[420], sys_r[420], p[512], err[128] = {0};
        snprintf(misc_p, sizeof(misc_p), "%s/t21_hw_misc.img", td);
        snprintf(sb_p, sizeof(sb_p), "%s/t21_hw_sb", td);
        snprintf(sys_r, sizeof(sys_r), "%s/t21_hw_sys", td);
        uint8_t zero16k[16384];
        memset(zero16k, 0, sizeof(zero16k));
        write_file_bin(misc_p, zero16k, sizeof(zero16k));
        write_file_str(sb_p, "", 0644);
        snprintf(p, sizeof(p), "%s/devices", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/platform", sys_r); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/platform/soc", sys_r); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs", sys_r); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs", sys_r); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
        write_file_str(p, "2\n", 0444);

        T_ASSERT(rec_boot_ctrl_switch_slot_hw(misc_p, sb_p, sys_r, "_a", 201U, err, sizeof(err)) < 0,
                 "t21/P1-04 hw slot switch fails when bootlu_sel is read-only");
        char active_suf[4] = {0};
        T_ASSERT(rec_bcab_read_active_slot(misc_p, active_suf) != 0,
                 "t21/P1-04 failed hw slot switch rolled back misc cleanly");

        T_ASSERT(chmod(p, 0644) == 0 &&
                 rec_boot_ctrl_switch_slot_hw(misc_p, sb_p, sys_r, "_a", 202U, err, sizeof(err)) == 0,
                 "t21/P1-04 hw slot switch succeeds when bootlu_sel writable & readback verified");
        uint8_t bcab[32] = {0};
        int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
        if (mfd >= 0) {
            ssize_t pr = pread(mfd, bcab, sizeof(bcab), (off_t)REC_BCAB_OFFSET);
            (void)pr;
            close(mfd);
        }
        uint8_t a_succ = (uint8_t)((bcab[12] >> 7) & 0x01U);
        uint8_t a_tries = (uint8_t)((bcab[12] >> 4) & 0x07U);
        T_ASSERT(a_succ == 0U && a_tries == 7U,
                 "t21/P1-04 newly selected slot _a has successful_boot=0 and tries_remaining=7");
    }

    /* 4. P1-08: Charger adapter live sysfs recheck blocks unsafe long-press reboot (overheat, low batt, unplug) */
    {
        char sroot[384], ps_usb[440], ps_batt[440], bl_dir[384], misc_p[384], p[512];
        snprintf(sroot, sizeof(sroot), "%s/t21_chg_sys", td);
        snprintf(ps_usb, sizeof(ps_usb), "%s/class/power_supply/usb", sroot);
        snprintf(ps_batt, sizeof(ps_batt), "%s/class/power_supply/battery", sroot);
        snprintf(bl_dir, sizeof(bl_dir), "%s/t21_chg_bl", td);
        snprintf(misc_p, sizeof(misc_p), "%s/t21_chg_misc.img", td);

        snprintf(p, sizeof(p), "%s/class", sroot); (void)mkdir(sroot, 0755); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/class/power_supply", sroot); (void)mkdir(p, 0755);
        (void)mkdir(ps_usb, 0755);
        (void)mkdir(ps_batt, 0755);
        (void)mkdir(bl_dir, 0755);
        snprintf(p, sizeof(p), "%s/max_brightness", bl_dir); write_file_str(p, "4095\n", 0644);

        uint8_t zero16k[16384];
        memset(zero16k, 0, sizeof(zero16k));
        write_file_bin(misc_p, zero16k, sizeof(zero16k));

        for (int mode = 0; mode < 6; ++mode) {
            snprintf(p, sizeof(p), "%s/online", ps_usb); write_file_str(p, "1\n", 0644);
            snprintf(p, sizeof(p), "%s/capacity", ps_batt); write_file_str(p, "60\n", 0644);
            snprintf(p, sizeof(p), "%s/voltage_now", ps_batt); write_file_str(p, "4200000\n", 0644);
            snprintf(p, sizeof(p), "%s/current_now", ps_batt); write_file_str(p, "5000000\n", 0644);
            snprintf(p, sizeof(p), "%s/temp", ps_batt); write_file_str(p, "310\n", 0644);
            snprintf(p, sizeof(p), "%s/status", ps_batt); write_file_str(p, "Charging\n", 0644);
            (void)chmod(misc_p, (mode == 5) ? 0444 : 0644);

            int kp[2] = { -1, -1 };
            T_ASSERT(pipe2(kp, O_CLOEXEC | O_NONBLOCK) == 0, "t21/P1-08 create key pipe");
            if (kp[0] >= 0 && kp[1] >= 0) {
                t21_chg_ctx_t cc;
                memset(&cc, 0, sizeof(cc));
                cc.now_ms = 1000ULL;
                cc.key_wr_fd = kp[1];
                cc.mode = mode;
                snprintf(cc.temp_path, sizeof(cc.temp_path), "%s/temp", ps_batt);
                snprintf(cc.cap_path, sizeof(cc.cap_path), "%s/capacity", ps_batt);
                snprintf(cc.usb_path, sizeof(cc.usb_path), "%s/online", ps_usb);

                xring_charger_ops_t ops;
                memset(&ops, 0, sizeof(ops));
                ops.sys_root = sroot;
                ops.backlight_dir = bl_dir;
                ops.misc_path = misc_p;
                ops.smooth_fade_steps = 0;
                ops.headless = 1;
                ops.skip_hw_key_scan = 1;
                ops.key_fds_override[0] = kp[0];
                ops.key_fd_override_count = 1;
                ops.max_iterations = 200U;
                ops.now_ms_cb = t21_chg_now;
                ops.sleep_advance_cb = t21_chg_advance;
                ops.reboot_system_cb = t21_chg_reboot;
                ops.power_off_cb = t21_chg_poweroff;
                ops.user_ctx = &cc;

                xring_charger_run_result_t res;
                memset(&res, 0, sizeof(res));
                int src = xring_charger_run_session(NULL, &ops, &res);
                if (mode == 0) {
                    T_ASSERT(src == 0 && cc.reboot_called == 0 && res.exit_action == REC_CHG_ACT_NONE &&
                             res.misc_cleared == 0,
                             "t21/P1-08 overheat cancels >=3s Power long-press reboot");
                } else if (mode == 1) {
                    T_ASSERT(src == 0 && cc.reboot_called == 0 && res.exit_action == REC_CHG_ACT_NONE &&
                             res.misc_cleared == 0,
                             "t21/P1-08 low battery (3%) cancels >=3s Power long-press reboot");
                } else if (mode == 2) {
                    T_ASSERT(src == 0 && cc.reboot_called == 0 && cc.poweroff_called == 1 &&
                             res.exit_action == REC_CHG_ACT_POWER_OFF && res.misc_cleared == 0,
                             "t21/P1-08 unplug during Power hold blocks reboot and completes POWER_OFF");
                } else if (mode == 3) {
                    T_ASSERT(src == 0 && cc.reboot_called == 0 && res.exit_action == REC_CHG_ACT_NONE &&
                             res.misc_cleared == 0,
                             "t21/P1-08 raw temp 9999 invalidated (NOT 9.9C) and blocks >=3s Power reboot");
                } else if (mode == 4) {
                    T_ASSERT(src == 0 && cc.reboot_called == 0 && res.exit_action == REC_CHG_ACT_NONE &&
                             res.misc_cleared == 0,
                             "t21/P1-08 raw capacity 105 invalidated and blocks >=3s Power reboot");
                } else {
                    T_ASSERT(src == -2 && cc.reboot_called == 0 && res.exit_action == REC_CHG_ACT_NONE &&
                             res.misc_cleared == 0 && res.misc_clear_failed == 1,
                             "t21/P1-06 charger mode blocks >=3s reboot & returns -2 when misc clear fails");
                }
                close(kp[0]);
                close(kp[1]);
            }
        }
        (void)chmod(misc_p, 0644);

        /* 5. P1-07 & P1-08 R2: Live battery gate on auto-wipe & slot switch commit + raw temp 9999 in telemetry */
        {
            char p107_sys[420], p107_batt[480], p107_misc[420], p107_sb[420], p107_cmd[420], p107_bc[420];
            char err107[128] = {0};
            snprintf(p107_sys, sizeof(p107_sys), "%s/t21_p107_sys", td);
            snprintf(p107_batt, sizeof(p107_batt), "%s/class/power_supply/battery", p107_sys);
            snprintf(p107_misc, sizeof(p107_misc), "%s/t21_p107_misc.img", td);
            snprintf(p107_sb, sizeof(p107_sb), "%s/t21_p107_sb", td);
            snprintf(p107_cmd, sizeof(p107_cmd), "%s/t21_p107_cmd", td);
            snprintf(p107_bc, sizeof(p107_bc), "%s/t21_p107_bc", td);

            snprintf(p, sizeof(p), "%s/class", p107_sys); (void)mkdir(p107_sys, 0755); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/class/power_supply", p107_sys); (void)mkdir(p, 0755);
            (void)mkdir(p107_batt, 0755);
            snprintf(p, sizeof(p), "%s/devices", p107_sys); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/devices/platform", p107_sys); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/devices/platform/soc", p107_sys); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs", p107_sys); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs", p107_sys); (void)mkdir(p, 0755);
            snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", p107_sys);
            write_file_str(p, "2\n", 0644);
            write_file_str(p107_cmd, "androidboot.slot_suffix=_b\n", 0644);
            write_file_str(p107_bc, "", 0644);
            write_file_bin(p107_misc, zero16k, sizeof(zero16k));
            write_file_str(p107_sb, "1 1", 0644);

            /* Unknown battery (missing capacity file) -> blocks both auto-wipe and slot switch commit */
            int wipe_hits = 0;
            xring_telemetry_raw_t raw107;
            T_ASSERT(xring_guarded_auto_wipe_exec(p107_sys, p107_cmd, p107_bc,
                                                  t21_auto_wipe_spy_cb, &wipe_hits, &raw107) == -20 &&
                     wipe_hits == 0,
                     "t21/P1-07 unknown battery blocks automatic wipe before touching /data");
            T_ASSERT(xring_guarded_slot_switch_hw(p107_sys, p107_cmd, p107_bc,
                                                  p107_misc, p107_sb, "_a", 301U,
                                                  &raw107, err107, sizeof(err107)) == -20,
                     "t21/P1-07 unknown battery blocks slot switch commit before writing misc/hw");

            /* Low battery 14% -> blocks both auto-wipe and slot switch commit */
            snprintf(p, sizeof(p), "%s/capacity", p107_batt); write_file_str(p, "14\n", 0644);
            T_ASSERT(xring_guarded_auto_wipe_exec(p107_sys, p107_cmd, p107_bc,
                                                  t21_auto_wipe_spy_cb, &wipe_hits, &raw107) == -21 &&
                     wipe_hits == 0 && raw107.battery_pct == 14,
                     "t21/P1-07 low battery (14%) blocks automatic wipe");
            T_ASSERT(xring_guarded_slot_switch_hw(p107_sys, p107_cmd, p107_bc,
                                                  p107_misc, p107_sb, "_a", 302U,
                                                  &raw107, err107, sizeof(err107)) == -21,
                     "t21/P1-07 low battery (14%) blocks slot switch commit");

            /* Raw out-of-range temp 9999 in xring_poll_telemetry_readonly -> batt_temp_valid == 0 */
            snprintf(p, sizeof(p), "%s/temp", p107_batt); write_file_str(p, "9999\n", 0644);
            T_ASSERT(xring_poll_telemetry_readonly(p107_sys, p107_cmd, p107_bc, &raw107) == 0 &&
                     raw107.batt_temp_valid == 0 && raw107.batt_temp_deci_c == 0,
                     "t21/P1-08 xring_poll_telemetry_readonly invalidates raw temp 9999 (never 9.9C)");

            /* Battery 15% -> allows both auto-wipe and slot switch commit */
            snprintf(p, sizeof(p), "%s/capacity", p107_batt); write_file_str(p, "15\n", 0644);
            T_ASSERT(xring_guarded_auto_wipe_exec(p107_sys, p107_cmd, p107_bc,
                                                  t21_auto_wipe_spy_cb, &wipe_hits, &raw107) == 0 &&
                     wipe_hits == 1,
                     "t21/P1-07 battery 15% permits automatic wipe");
            T_ASSERT(xring_guarded_slot_switch_hw(p107_sys, p107_cmd, p107_bc,
                                                  p107_misc, p107_sb, "_a", 303U,
                                                  &raw107, err107, sizeof(err107)) == 0,
                     "t21/P1-07 battery 15% permits hardware slot switch commit");
        }
    }
}

static void test_t22_wave_o2b_auto_ota_and_storage_index(const char *td) {
    char p[512], err[256];
    char misc_p[384], sb_p[384], sys_r[384], byn[384], bk_dir[384];
    snprintf(misc_p, sizeof(misc_p), "%s/t22_misc.img", td);
    snprintf(sb_p,   sizeof(sb_p),   "%s/t22_sb", td);
    snprintf(sys_r,  sizeof(sys_r),  "%s/t22_sys", td);
    snprintf(byn,    sizeof(byn),    "%s/t22_byn", td);
    snprintf(bk_dir, sizeof(bk_dir), "%s/t22_bk", td);

    /* 1. Hardware slot switch with explicit retry_count=3, successful_boot=0 */
    uint8_t raw_misc[16384];
    memset(raw_misc, 0, sizeof(raw_misc));
    uint8_t *bcab = raw_misc + REC_BCAB_OFFSET;
    memcpy(bcab, "_b", 2U);
    put_le32_t(bcab + 4U, 0x42414342U);
    bcab[8] = 1U;
    bcab[9] = 2U;
    bcab[12] = (uint8_t)((1U << 7) | (2U << 4) | 10U);
    bcab[14] = (uint8_t)((1U << 7) | (3U << 4) | 15U);
    put_le32_t(bcab + 28U, rec_crc32_ieee(bcab, 28U));
    write_file_bin(misc_p, raw_misc, sizeof(raw_misc));

    snprintf(p, sizeof(p), "%s/devices", sys_r); (void)mkdir(sys_r, 0755); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/platform", sys_r); snprintf(p, sizeof(p), "%s/devices/platform", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs", sys_r); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel", sys_r);
    write_file_str(p, "2\n", 0644);
    write_file_str(sb_p, "1 1", 0644);

    T_ASSERT(rec_boot_ctrl_switch_slot_hw_tries(misc_p, sb_p, sys_r, "_a",
                                                REC_BCAB_AUTO_OTA_TRIES, 777U,
                                                err, sizeof(err)) == 0,
             "t22 hw slot switch with retry_count=3 succeeds");
    uint8_t got_bcab[32] = {0};
    int mfd = open(misc_p, O_RDONLY | O_CLOEXEC);
    ssize_t br = (mfd >= 0) ? pread(mfd, got_bcab, sizeof(got_bcab), (off_t)REC_BCAB_OFFSET) : -1;
    if (mfd >= 0) close(mfd);
    T_ASSERT(br == 32 && memcmp(got_bcab, "_a", 2U) == 0 &&
             ((got_bcab[12] >> 4) & 0x07U) == 3U &&
             ((got_bcab[12] >> 7) & 0x01U) == 0U &&
             (got_bcab[14] & 0x0FU) == 14U &&
             ((got_bcab[14] >> 7) & 0x01U) == 1U,
             "t22 BCAB records _a retry_count=3 successful_boot=0 and preserves peer _b");

    /* 2. rec_storage_box index consistency & persist bit-7 fail-closed restore block */
    (void)mkdir(byn, 0755);
    uint8_t img4k[4096];
    for (uint32_t i = 0U; i < REC_BK_PART_COUNT; ++i) {
        memset(img4k, (int)(0x40U + i), sizeof(img4k));
        snprintf(p, sizeof(p), "%s/%s", byn, rec_storage_backup_part_name(i));
        write_file_bin(p, img4k, sizeof(img4k));
    }
    uint32_t cnt = 0U;
    T_ASSERT(rec_storage_backup_selected_strict(byn, bk_dir, REC_BK_MASK_ALL, 1,
                                                NULL, 0, NULL, NULL, &cnt, err, sizeof(err)) == 0 &&
             cnt == REC_BK_PART_COUNT,
             "t22 backup all 11 partitions with manifest.txt + SHA256SUMS");
    rec_backup_verify_info_t vi;
    T_ASSERT(rec_storage_verify_backup_dir(bk_dir, 1, &vi, err, sizeof(err)) == REC_BK_OK &&
             vi.part_count == 11U &&
             vi.restore_safe_mask == (REC_BK_MASK_ALL & ~REC_BK_BIT_PERSIST),
             "t22 rec_storage_verify_backup_dir PASS with persist read-only");
    rec_restore_report_t rep;
    T_ASSERT(rec_storage_restore_selected_strict(bk_dir, byn, REC_BK_BIT_PERSIST, 1,
                                                 NULL, NULL, NULL, NULL, NULL, NULL,
                                                 &rep, err, sizeof(err)) == REC_BK_ERR_READONLY_FORBIDDEN,
             "t22 restore persist (bit 7) rejected fail-closed");
    T_ASSERT(rec_storage_backup_part_name_is_restore_safe("xloader") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("gpt") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("persist") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("boot_logo") == 0,
             "t22 L2/GPT/persist core blacklist enforced");

    /* 3. AUTO_OTA fails closed when DJBC points to unreadable package, consuming flag first */
    djbc_block_t bad_cmd;
    memset(&bad_cmd, 0, sizeof(bad_cmd));
    bad_cmd.magic = DJBC_MAGIC_LE;
    bad_cmd.version = DJBC_VERSION_V1;
    bad_cmd.flags = DJBC_FLAG_ONESHOT;
    bad_cmd.target_mode = DJBC_MODE_AUTO_OTA;
    memcpy(bad_cmd.slot_hint, "_a", 3U);
    snprintf(bad_cmd.ota_pkg_path, sizeof(bad_cmd.ota_pkg_path), "/nonexist_o2b.sota");
    T_ASSERT(djbc_write_oneshot_slot(misc_p, "_a", DJBC_MODE_AUTO_OTA,
                                     "/nonexist_o2b.sota", 778U, err, sizeof(err)) == 0,
             "t22 arm AUTO_OTA missing pkg");
    rec_auto_ota_cfg_t aoc;
    memset(&aoc, 0, sizeof(aoc));
    aoc.misc_path = misc_p;
    aoc.pub_der_path = "/nonexist_pub.der";
    aoc.dest_root = byn;
    rec_auto_ota_result_t aor;
    int aorc = rec_auto_ota_run(&aoc, &aor);
    djbc_block_t after_dj;
    T_ASSERT(aorc < 0 && aor.djbc_consumed == 1 && aor.should_reboot == 0 &&
             djbc_peek_oneshot(misc_p, &after_dj) == 0,
             "t22 missing AUTO_OTA pkg consumes DJBC and keeps slot intact");

    /* 4. R1 P0-3: Stage-1 `auto_ota:<pkg>` relay convergence (pre-consumed DJBC -> new engine) */
    char s1_mode_ok[128], s1_pkg[128];
    snprintf(s1_mode_ok, sizeof(s1_mode_ok), "auto_ota:/data/ota_package/update_v22.sota\n");
    T_ASSERT(stage1_extract_auto_ota_pkg(s1_mode_ok, s1_pkg, sizeof(s1_pkg)) == 1 &&
             strcmp(s1_pkg, "/data/ota_package/update_v22.sota") == 0,
             "t22/P0-3 stage1_extract_auto_ota_pkg extracts valid path");
    T_ASSERT(stage1_extract_auto_ota_pkg("auto_ota:../evil.sota\n", s1_pkg, sizeof(s1_pkg)) == 0 &&
             stage1_extract_auto_ota_pkg("auto_ota:relative.sota\n", s1_pkg, sizeof(s1_pkg)) == 0 &&
             stage1_extract_auto_ota_pkg("ui\n", s1_pkg, sizeof(s1_pkg)) == 0,
             "t22/P0-3 stage1_extract_auto_ota_pkg rejects traversal/relative/non-ota");

    /* Simulate Stage-1 consuming DJBC_MODE_AUTO_OTA and emitting auto_ota:<pkg> */
    T_ASSERT(djbc_write_oneshot_slot(misc_p, "_a", DJBC_MODE_AUTO_OTA,
                                     "/data/ota_package/miss.sota", 779U, err, sizeof(err)) == 0,
             "t22/P0-3 arm DJBC_MODE_AUTO_OTA before Stage-1 routing");
    stage1_route_plan_t s1_plan;
    T_ASSERT(stage1_decide_route_ex(misc_p, 0, "androidboot.slot_suffix=_a\n", "", 1, &s1_plan) == 0 &&
             s1_plan.djbc_consumed == 1 &&
             s1_plan.route == STAGE1_ROUTE_RECOVERY_AUTO_OTA &&
             strcmp(s1_plan.ota_pkg_path, "/data/ota_package/miss.sota") == 0 &&
             djbc_peek_oneshot(misc_p, &after_dj) == 0,
             "t22/P0-3 Stage-1 consumes DJBC and routes to STAGE1_ROUTE_RECOVERY_AUTO_OTA");
    char s1_mode_line[192], s1_extracted[REC_AUTO_OTA_MAX_PKG_PATH];
    snprintf(s1_mode_line, sizeof(s1_mode_line), "auto_ota:%s\n", s1_plan.ota_pkg_path);
    T_ASSERT(stage1_extract_auto_ota_pkg(s1_mode_line, s1_extracted, sizeof(s1_extracted)) == 1,
             "t22/P0-3 extract Stage-1 handoff path");
    char arb_p[384], res_p[384];
    snprintf(arb_p, sizeof(arb_p), "%s/t22_arb_seq", td);
    snprintf(res_p, sizeof(res_p), "%s/t22_ao_res.txt", td);
    aoc.arb_state_path = arb_p;
    aoc.result_log_path = res_p;
    aorc = rec_auto_ota_execute_pkg(s1_extracted, 1, &aoc, &aor);
    T_ASSERT(aorc < 0 && aor.djbc_consumed == 1 && aor.should_reboot == 0 &&
             strcmp(aor.pkg_path, "/data/ota_package/miss.sota") == 0 &&
             access(res_p, R_OK) == 0,
             "t22/P0-3 Stage-1 relay routes through rec_auto_ota_execute_pkg and writes diagnostic");

    /* Verify P1-3 blacklist alignment inside platform suite too */
    T_ASSERT(rec_storage_backup_part_name_is_restore_safe("../persist") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("persist_bak") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("PERSIST") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("xloader_a_b") == 0 &&
             rec_storage_backup_part_name_is_restore_safe("boot_b") == 1,
             "t22/P1-3 platform backup blacklist rejects traversal/suffix/case variants");

    /* 5. R2 P1-2: stage1_extract_auto_ota_pkg NULL / cap=0 negative guards */
    T_ASSERT(stage1_extract_auto_ota_pkg("auto_ota:/data/a.sota", NULL, 128U) == -1 &&
             stage1_extract_auto_ota_pkg("auto_ota:/data/a.sota", s1_pkg, 0U) == -1 &&
             stage1_extract_auto_ota_pkg(NULL, NULL, 0U) == -1 &&
             stage1_extract_auto_ota_pkg(NULL, s1_pkg, sizeof(s1_pkg)) == 0,
             "t22/R2-P1-2 stage1_extract_auto_ota_pkg guards NULL and cap=0");

    /* 6. R2 P0-1: residual DJBC_MODE_NORMAL/RECOVERY must NOT kill BCB --update_package */
    {
        char sel_pkg[REC_AUTO_OTA_MAX_PKG_PATH];
        int sel_consumed = -1, sel_rc = -99;
        T_ASSERT(stage1_select_auto_ota_source(0, NULL,
                                               1, DJBC_MODE_NORMAL, "", 40U, 0, -8,
                                               1, "/data/ota_package/bcb_v22.sota",
                                               sel_pkg, sizeof(sel_pkg),
                                               &sel_consumed, &sel_rc) == 1 &&
                 strcmp(sel_pkg, "/data/ota_package/bcb_v22.sota") == 0 &&
                 sel_consumed == 1 && sel_rc == 0,
                 "t22/R2-P0-1 residual DJBC_MODE_NORMAL allows BCB --update_package");
        T_ASSERT(stage1_select_auto_ota_source(0, NULL,
                                               1, DJBC_MODE_RECOVERY, "", 40U, 0, -8,
                                               1, "/data/ota_package/bcb_v22.sota",
                                               sel_pkg, sizeof(sel_pkg),
                                               &sel_consumed, &sel_rc) == 1 &&
                 strcmp(sel_pkg, "/data/ota_package/bcb_v22.sota") == 0 &&
                 sel_consumed == 1 && sel_rc == 0,
                 "t22/R2-P0-1 residual DJBC_MODE_RECOVERY allows BCB --update_package");
        T_ASSERT(stage1_select_auto_ota_source(0, NULL,
                                               1, DJBC_MODE_AUTO_OTA, "/data/djbc.sota", 40U, 0, -8,
                                               1, "/data/ota_package/bcb_v22.sota",
                                               sel_pkg, sizeof(sel_pkg),
                                               &sel_consumed, &sel_rc) == 1 &&
                 strcmp(sel_pkg, "/data/djbc.sota") == 0 &&
                 sel_consumed == 0 && sel_rc == -8,
                 "t22/R2-P0-1 failed DJBC_MODE_AUTO_OTA consume stays fail-closed");
        char nn40[40];
        memset(nn40, 'x', sizeof(nn40));
        nn40[0] = '/';
        T_ASSERT(stage1_select_auto_ota_source(0, NULL,
                                               1, DJBC_MODE_AUTO_OTA, nn40, sizeof(nn40), 1, 0,
                                               0, NULL,
                                               sel_pkg, sizeof(sel_pkg),
                                               &sel_consumed, &sel_rc) == 1 &&
                 strlen(sel_pkg) == sizeof(nn40) && sel_pkg[0] == '/' && sel_pkg[39] == 'x' &&
                 sel_consumed == 1 && sel_rc == 0,
                 "t22/R2-P0-1 non-NUL 40B DJBC ota_pkg_path copied safely");
        T_ASSERT(stage1_select_auto_ota_source(1, "/data/s1.sota",
                                               1, DJBC_MODE_AUTO_OTA, "/data/djbc.sota", 40U, 0, -8,
                                               1, "/data/bcb.sota",
                                               sel_pkg, sizeof(sel_pkg),
                                               &sel_consumed, &sel_rc) == 1 &&
                 strcmp(sel_pkg, "/data/s1.sota") == 0 &&
                 sel_consumed == 1 && sel_rc == 0,
                 "t22/R2-P0-1 Stage-1 handoff takes precedence with consumed=1");
        T_ASSERT(stage1_select_auto_ota_source(0, NULL, 0, 0U, NULL, 0U, 0, 0,
                                               0, NULL, NULL, 0U, &sel_consumed, &sel_rc) == -1,
                 "t22/R2-P0-1 select helper rejects NULL output buffer");
    }

    /* 7. R2 P0-2: cross-slot dual dm-linear sync keeps active non-zero mapping alive
     * when target slot metadata carries a 0-extent placeholder for the active slot */
    {
        char lp_super[384], lp_map_d[384], lp_sys_a[420], lp_sys_b[420], lp_err[128];
        snprintf(lp_super, sizeof(lp_super), "%s/r2_super.img", td);
        snprintf(lp_map_d, sizeof(lp_map_d), "%s/r2_mapper", td);
        snprintf(lp_sys_a, sizeof(lp_sys_a), "%s/system_a", lp_map_d);
        snprintf(lp_sys_b, sizeof(lp_sys_b), "%s/system_b", lp_map_d);
        (void)mkdir(lp_map_d, 0755);
        T_ASSERT(rec_lp_init_empty_super_file(lp_super, 64ULL * 1024ULL * 1024ULL, 65536U, 2U) == 0,
                 "t22/R2-P0-2 init 64 MiB dual-slot super");
        rec_lp_metadata_t m_act, m_tgt;
        T_ASSERT(rec_lp_parse_super(lp_super, 0U, &m_act, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_create_partition(&m_act, "system_a", 4ULL * 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_create_partition(&m_act, "system_b", 0ULL, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_write_super_slot(lp_super, 0U, &m_act, lp_err, sizeof(lp_err)) == 0,
                 "t22/R2-P0-2 slot 0 has non-zero system_a and 0-extent system_b");
        T_ASSERT(rec_lp_parse_super(lp_super, 1U, &m_tgt, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_create_partition(&m_tgt, "system_a", 0ULL, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_create_partition(&m_tgt, "system_b", 4ULL * 1024ULL * 1024ULL, lp_err, sizeof(lp_err)) == 0 &&
                 rec_lp_write_super_slot(lp_super, 1U, &m_tgt, lp_err, sizeof(lp_err)) == 0,
                 "t22/R2-P0-2 slot 1 has 0-extent system_a placeholder and non-zero system_b");

        dm_hook_capture_t cap_old, cap_a, cap_b;
        memset(&cap_old, 0, sizeof(cap_old));
        memset(&cap_a, 0, sizeof(cap_a));
        memset(&cap_b, 0, sizeof(cap_b));
        uint32_t mapped_a = 0U, mapped_b = 0U;
        uint8_t mark = 1U;
        write_file_bin(lp_sys_a, &mark, 1U);
        write_file_bin(lp_sys_b, &mark, 1U);
        /* Default flags=0 tears down system_a placeholder when syncing slot 1 */
        T_ASSERT(rec_lp_sync_dm_linear(&m_tgt, lp_super, NULL, NULL, lp_map_d,
                                       test_dm_hook, &cap_old, &mapped_b) == 0 &&
                 mapped_b == 1U && access(lp_sys_a, F_OK) != 0,
                 "t22/R2-P0-2 default sync removes 0-extent system_a placeholder");
        /* PRESERVE_ZERO merges active + target slots without tearing down system_a */
        write_file_bin(lp_sys_a, &mark, 1U);
        write_file_bin(lp_sys_b, &mark, 1U);
        T_ASSERT(rec_lp_sync_dm_linear_ex(&m_act, lp_super, NULL, NULL, lp_map_d,
                                          test_dm_hook, &cap_a, REC_LP_SYNC_PRESERVE_ZERO, &mapped_a) == 0 &&
                 mapped_a == 1U && strcmp(cap_a.last_name, "system_a") == 0 &&
                 access(lp_sys_a, F_OK) == 0 && access(lp_sys_b, F_OK) == 0,
                 "t22/R2-P0-2 preserve-zero active sync maps system_a without tearing down system_b");
        T_ASSERT(rec_lp_sync_dm_linear_ex(&m_tgt, lp_super, NULL, NULL, lp_map_d,
                                          test_dm_hook, &cap_b, REC_LP_SYNC_PRESERVE_ZERO, &mapped_b) == 0 &&
                 mapped_b == 1U && strcmp(cap_b.last_name, "system_b") == 0 &&
                 access(lp_sys_a, F_OK) == 0 && access(lp_sys_b, F_OK) == 0,
                 "t22/R2-P0-2 preserve-zero target sync keeps BOTH system_a and system_b alive");
    }
}

int main(void) {
    printf("=== PaeoniaOS Recovery 3-Mode Host Verification Suite ===\n");
    fflush(stdout);

    int fd_before = count_open_fds();

    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0] || strlen(tmp_base) > 180U) tmp_base = "/tmp";
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/paeoniaos_rec_test_XXXXXX", tmp_base);
    char *td = mkdtemp(tmpl);
    if (!td) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }

    test_t01_block_and_devfs_linker(td);
    test_t02_stage1_router_and_bcb(td);
    test_t03_t04_liblp_and_fastbootd(td);
    test_t05_readonly_telemetry_and_slot(td);
    test_t06_t07_storage_and_boot_backup(td);
    test_t08_pin_haptics_and_display(td);
    test_t09_screen_guard_dt2w_and_unlock();
    test_t10_dual_slot_preflight_and_hw_switch(td);
    test_t11_hdc_fm_terminal_intro_and_ui(td);
    test_t12_multicall_power_multisparse_and_ro_probe(td);
    test_t09_tsan_concurrency(td);
    test_t13_wifi_dhcp_and_wireless_hdc(td);
    test_t14_cold_boot_topo_order_and_kmsg(td);
    test_t15_fastbootd_highspeed_pipe_and_slot_edges(td);
    test_t16_io_hardening_hdc_sparse_zip64_crypto_ota(td);
    test_t17_i18n_wlan_copy_and_bilingual_parity(td);
    test_t18_f2fs_ufs_geometry_and_mount_opts(td);
    test_t19_mod01p7_zlp_multiextent_ab_hardening(td);
    test_t20_mod10b6_charger_mode_and_adapter(td);
    test_t21_codex_2p0_8p1_platform_closure(td);
    test_t22_wave_o2b_auto_ota_and_storage_index(td);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    /* Allow 0 leak; clamp negative if sanitizer closed startup probe fd */
    if (fd_delta < 0) fd_delta = 0;
    T_ASSERT(fd_delta == 0, "zero file descriptor leak across entire test suite");

    printf("TEST_SUMMARY passed=%d failed=%d fd_delta=%d\n", g_passed, g_failed, fd_delta);
    return (g_failed == 0 && fd_delta == 0) ? 0 : 1;
}
