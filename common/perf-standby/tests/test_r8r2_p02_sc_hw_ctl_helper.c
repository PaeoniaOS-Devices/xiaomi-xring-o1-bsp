/* SPDX-License-Identifier: Apache-2.0
 * test_r8r2_p02_sc_hw_ctl_helper.c - Dedicated TU testing sc_hw_ctl.c P0-2 fixes:
 *   - TEMP_CG2_MNT_PRIMARY == /data/vendor/dijun/.cg2_hwctl
 *   - mkdir_p skips already-existing unwritable ancestor dirs (stat-first)
 *   - find_or_mount_cg2 prefers primary and cleanly falls back to secondary on EACCES
 *   - cleanup_temp_cg2 unmounts and rmdirs the exact chosen cg2_root
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SC_HW_CTL_UNIT_TEST 1

#include "../../security-codesign/huks-mitee/probe/sc_hw_ctl.c"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_mock_mount_calls = 0;
static int g_mock_umount_calls = 0;
static char g_mock_mounted_path[384] = {0};
static char g_mock_umounted_path[384] = {0};

static int mock_mount_cg2_ok(const char *mp)
{
    g_mock_mount_calls++;
    snprintf(g_mock_mounted_path, sizeof(g_mock_mounted_path), "%s", mp);
    return 0;
}

static int mock_umount_cg2_ok(const char *mp)
{
    g_mock_umount_calls++;
    snprintf(g_mock_umounted_path, sizeof(g_mock_umounted_path), "%s", mp);
    return 0;
}

int test_r8r2_p02_sc_hw_ctl_suite(const char *td)
{
    (void)cmd_start_hals;
    (void)cmd_stop_hals;
    (void)cmd_status;
    (void)cmd_run_in_sidecar;

    int fails = 0;
    if (strcmp(TEMP_CG2_MNT_PRIMARY, "/data/vendor/dijun/.cg2_hwctl") != 0) {
        fprintf(stderr, "[FAIL] TEMP_CG2_MNT_PRIMARY mismatch: %s\n", TEMP_CG2_MNT_PRIMARY);
        fails++;
    }
    if (strcmp(TEMP_CG2_MNT_FALLBACK, "/data/local/tmp/.cg2_hwctl") != 0) {
        fprintf(stderr, "[FAIL] TEMP_CG2_MNT_FALLBACK mismatch: %s\n", TEMP_CG2_MNT_FALLBACK);
        fails++;
    }

    /* 1) mkdir_p must skip already-existing ancestor dir even if ancestor is chmod 0555 */
    char anc[256], sub[300], leaf[340];
    snprintf(anc, sizeof(anc), "%s/ro_anc", td);
    snprintf(sub, sizeof(sub), "%s/rw_sub", anc);
    snprintf(leaf, sizeof(leaf), "%s/cg_leaf", sub);
    if (mkdir_p(sub, 0755) != 0) {
        fprintf(stderr, "[FAIL] mkdir_p(sub) failed\n");
        return fails + 1;
    }
    if (geteuid() != 0) {
        (void)chmod(anc, 0555);
    }
    int mkrc = mkdir_p(leaf, 0755);
    if (mkrc != 0) {
        fprintf(stderr, "[FAIL] mkdir_p(leaf) under 0555 ancestor failed rc=%d\n", mkrc);
        fails++;
    }
    struct stat lst;
    if (lstat(leaf, &lst) != 0 || !S_ISDIR(lst.st_mode)) {
        fprintf(stderr, "[FAIL] leaf dir not created\n");
        fails++;
    }
    (void)rmdir(leaf);
    (void)chmod(anc, 0755);

    /* 2) Primary candidate succeeds -> selected and cleaned up via exact cg2_root */
    char pri_parent[256], fb_parent[256], pri_mp[320], fb_mp[320];
    snprintf(pri_parent, sizeof(pri_parent), "%s/pri_dijun", td);
    snprintf(fb_parent, sizeof(fb_parent), "%s/fb_tmp", td);
    snprintf(pri_mp, sizeof(pri_mp), "%s/.cg2_hwctl", pri_parent);
    snprintf(fb_mp, sizeof(fb_mp), "%s/.cg2_hwctl", fb_parent);
    (void)mkdir_p(pri_parent, 0755);
    (void)mkdir_p(fb_parent, 0755);

    g_mock_mount_calls = 0;
    g_mock_umount_calls = 0;
    g_mock_mounted_path[0] = '\0';
    g_mock_umounted_path[0] = '\0';
    g_test_mount_cg2_fn = mock_mount_cg2_ok;
    g_test_umount_cg2_fn = mock_umount_cg2_ok;
    setenv("DIJUN_SC_HW_CTL_CG2_PRIMARY", pri_mp, 1);
    setenv("DIJUN_SC_HW_CTL_CG2_FALLBACK", fb_mp, 1);

    char cg2_root[384] = {0};
    bool mounted_temp = false;
    int frc = find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp);
    if (frc != 0 || !mounted_temp || strcmp(cg2_root, pri_mp) != 0 ||
        g_mock_mount_calls != 1 || strcmp(g_mock_mounted_path, pri_mp) != 0) {
        fprintf(stderr, "[FAIL] primary cg2 mount failed frc=%d mt=%d root=%s calls=%d\n",
                frc, mounted_temp ? 1 : 0, cg2_root, g_mock_mount_calls);
        fails++;
    }
    cleanup_temp_cg2(cg2_root, mounted_temp);
    if (g_mock_umount_calls != 1 || strcmp(g_mock_umounted_path, pri_mp) != 0 || lstat(pri_mp, &lst) == 0) {
        fprintf(stderr, "[FAIL] primary cg2 cleanup failed ucalls=%d upath=%s\n",
                g_mock_umount_calls, g_mock_umounted_path);
        fails++;
    }

    /* 3) Unwritable primary parent (0555 simulating data_local EACCES) -> falls back to secondary */
    if (geteuid() != 0) {
        (void)chmod(pri_parent, 0555);
        g_mock_mount_calls = 0;
        g_mock_umount_calls = 0;
        g_mock_mounted_path[0] = '\0';
        g_mock_umounted_path[0] = '\0';
        cg2_root[0] = '\0';
        mounted_temp = false;
        frc = find_or_mount_cg2(cg2_root, sizeof(cg2_root), &mounted_temp);
        if (frc != 0 || !mounted_temp || strcmp(cg2_root, fb_mp) != 0 ||
            g_mock_mount_calls != 1 || strcmp(g_mock_mounted_path, fb_mp) != 0) {
            fprintf(stderr, "[FAIL] fallback cg2 mount failed frc=%d mt=%d root=%s calls=%d\n",
                    frc, mounted_temp ? 1 : 0, cg2_root, g_mock_mount_calls);
            fails++;
        }
        cleanup_temp_cg2(cg2_root, mounted_temp);
        if (g_mock_umount_calls != 1 || strcmp(g_mock_umounted_path, fb_mp) != 0 || lstat(fb_mp, &lst) == 0) {
            fprintf(stderr, "[FAIL] fallback cg2 cleanup failed ucalls=%d upath=%s\n",
                    g_mock_umount_calls, g_mock_umounted_path);
            fails++;
        }
        (void)chmod(pri_parent, 0755);
    }

    unsetenv("DIJUN_SC_HW_CTL_CG2_PRIMARY");
    unsetenv("DIJUN_SC_HW_CTL_CG2_FALLBACK");
    g_test_mount_cg2_fn = NULL;
    g_test_umount_cg2_fn = NULL;
    return fails;
}
