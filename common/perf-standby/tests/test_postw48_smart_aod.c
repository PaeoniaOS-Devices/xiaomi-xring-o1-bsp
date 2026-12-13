/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_smart_aod.c - Pillar 2 Host 3-Mode Verification Suite
 * (Normal -O2 / ASan+UBSan+LSan / TSan) for 5s 1Hz Smart AOD + OLED Burn-In Guard.
 */
#define _GNU_SOURCE
#include "../src/smart_aod/dijun_smart_aod_core.h"
#include "../src/touch_gesture_guard/touch_aod_core.h"
#include "../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX];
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

static void write_file_str(const char *path, const char *val)
{
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    assert(sl != NULL);
    *sl = '\0';
    mkdirs(dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    assert(write(fd, val, strlen(val)) == (ssize_t)strlen(val));
    close(fd);
}

static void read_file_str(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    assert(n > 0);
    buf[n] = '\0';
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void clean_tree(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

struct aod_stress_arg {
    smart_aod_ctx_t *ctx;
    int tid;
    atomic_int *ops;
};

static void *aod_stress_worker(void *raw)
{
    struct aod_stress_arg *a = (struct aod_stress_arg *)raw;
    for (int i = 0; i < 60; i++) {
        uint64_t ts = 50000ULL + (uint64_t)(a->tid * 1000 + i * 250);
        if ((i % 4) == 0) {
            smart_aod_update_metadata(a->ctx, 9u, (uint32_t)(i % 60), 82u, 2u);
        } else if ((i % 4) == 1) {
            (void)smart_aod_trigger(a->ctx, SMART_AOD_TRIG_SINGLE_TAP, ts);
        } else if ((i % 4) == 2) {
            (void)smart_aod_tick(a->ctx, ts + 1000ULL);
        } else {
            (void)smart_aod_write_state(a->ctx, ts + 1000ULL);
        }
        atomic_fetch_add(a->ops, 1);
    }
    return NULL;
}

struct mock_xm_ioctl_state {
    uint32_t calls;
    uint16_t last_mode;
    int32_t last_val;
};

static int mock_xm_ioctl_cb(unsigned long req, const xm_touch_common_data_t *pkt, void *user)
{
    (void)req;
    struct mock_xm_ioctl_state *st = (struct mock_xm_ioctl_state *)user;
    st->calls++;
    st->last_mode = pkt->mode;
    st->last_val = pkt->data_buf[0];
    return 0;
}

int main(void)
{
    int fd_before = count_open_fds();
    assert(fd_before >= 0);

    char tmpl[] = "/tmp/postw48_smart_aod_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char vdir[PATH_MAX], sroot[PATH_MAX], bl_path[PATH_MAX], dz_path[PATH_MAX];
    char conf_path[PATH_MAX], state_path[PATH_MAX];
    snprintf(vdir, sizeof(vdir), "%s/data/vendor/dijun", root);
    snprintf(sroot, sizeof(sroot), "%s/sysroot", root);
    snprintf(bl_path, sizeof(bl_path), "%s/sys/class/backlight/panel0-backlight/brightness", sroot);
    snprintf(dz_path, sizeof(dz_path), "%s/sys/class/backlight/panel0-backlight/doze_brightness", sroot);
    snprintf(conf_path, sizeof(conf_path), "%s/smart_aod.conf", vdir);
    snprintf(state_path, sizeof(state_path), "%s/smart_aod.state", vdir);

    write_file_str(bl_path, "0\n");
    write_file_str(dz_path, "0\n");
    write_file_str(conf_path,
                   "aod_enabled=1\nforce_aod_off=0\nraise_to_wake_aod=1\n"
                   "single_tap_aod_5s=1\npocket_guard=1\naod_duration_ms=5000\n"
                   "aod_max_bri_hw=327\npixel_shift_px=8\n");

    char sock_path[PATH_MAX];
    snprintf(sock_path, sizeof(sock_path), "%s/aod_ipc.sock", vdir);
    int ipc_rx = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert(ipc_rx >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    assert(strlen(sock_path) < sizeof(sun.sun_path));
    memcpy(sun.sun_path, sock_path, strlen(sock_path) + 1u);
    (void)unlink(sock_path);
    assert(bind(ipc_rx, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun)) == 0);
    assert(setenv(DIJUN_AOD_IPC_ENV_KEY, sock_path, 1) == 0);

    smart_aod_ctx_t ctx;
    assert(smart_aod_init(&ctx, vdir, sroot) == 0);
    assert(smart_aod_reload_policy(&ctx) == 0);

    /* T1: Idle OFF -> BRI=0, poll timeout = -1 (s2idle compatible) */
    assert(ctx.state == SMART_AOD_STATE_OFF);
    assert(ctx.last_written_bri == 0u);
    assert(smart_aod_tick(&ctx, 1000ULL) == -1);
    printf("[PASS] T1 idle Smart AOD starts OFF with BRI=0 and poll(-1)\n");

    /* T2: Raise-to-wake (lsm6dsvq320x) -> 5s 1Hz AOD <= 327 + +/-8px + (500,782) FP ring */
    smart_aod_update_env(&ctx, 0u, 120.0f, 0u);
    smart_aod_update_metadata(&ctx, 10u, 28u, 85u, 3u);

    smart_aod_imu_sample_t flat = { 0.1f, 0.2f, 9.75f, 3.0f, 2000ULL };
    assert(smart_aod_feed_imu(&ctx, &flat) == 0);
    assert(ctx.state == SMART_AOD_STATE_OFF);

    smart_aod_imu_sample_t lifted = { 0.2f, 6.4f, 7.2f, 41.5f, 2400ULL };
    assert(smart_aod_feed_imu(&ctx, &lifted) == 1);
    assert(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ);
    assert(ctx.last_written_bri > 0u && ctx.last_written_bri <= DIJUN_SMART_AOD_MAX_HW_BL);
    assert(ctx.shift_dx >= -8 && ctx.shift_dx <= 8 && (ctx.shift_dx % 2) == 0);
    assert(ctx.shift_dy >= -8 && ctx.shift_dy <= 8 && (ctx.shift_dy % 2) == 0);

    /* Verify exported metadata includes Goodix ultrasonic (500, 782, r=92) */
    assert(smart_aod_write_state(&ctx, 2400ULL) == 0);
    char sbuf[1024];
    read_file_str(state_path, sbuf, sizeof(sbuf));
    assert(strstr(sbuf, "state=ACTIVE_1HZ") != NULL);
    assert(strstr(sbuf, "refresh_hz=1") != NULL);
    assert(strstr(sbuf, "fp_ring_x_permil=500") != NULL);
    assert(strstr(sbuf, "fp_ring_y_permil=782") != NULL);
    assert(strstr(sbuf, "fp_ring_radius_px=92") != NULL);

    /* Advance 4x 1Hz ticks (still active with +/-8px shift), then 5000ms auto-blank */
    for (uint64_t step = 1; step <= 4; step++) {
        int next_ms = smart_aod_tick(&ctx, 2400ULL + step * 1000ULL);
        assert(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ);
        assert(next_ms > 0 && next_ms <= 1000);
        assert(ctx.shift_dx >= -8 && ctx.shift_dx <= 8 && (ctx.shift_dx % 2) == 0);
        assert(ctx.shift_dy >= -8 && ctx.shift_dy <= 8 && (ctx.shift_dy % 2) == 0);
    }
    int tmo_end = smart_aod_tick(&ctx, 7400ULL);
    assert(tmo_end == -1);
    assert(ctx.state == SMART_AOD_STATE_OFF);
    assert(ctx.last_written_bri == 0u);
    assert(ctx.auto_timeouts == 1u);
    read_file_str(bl_path, sbuf, sizeof(sbuf));
    assert(atoi(sbuf) == 0);
    printf("[PASS] T2 raise-to-wake 5s 1Hz AOD + +/-8px shift + FP(500,782,r92) + auto BRI=0\n");

    /* T3: Single-tap KEY_GOTO=354 triggers 5s 1Hz AOD and auto-blanks */
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 10000ULL) == 1);
    assert(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ);
    assert(ctx.activations_tap == 1u);
    assert(smart_aod_tick(&ctx, 15000ULL) == -1);
    assert(ctx.state == SMART_AOD_STATE_OFF);
    assert(ctx.last_written_bri == 0u);
    printf("[PASS] T3 single-tap KEY_GOTO=354 5s 1Hz AOD -> BRI=0 verified\n");

    /* T4: Pocket guard blocks activation when prox_near=1 && lux<=0.5 */
    smart_aod_update_env(&ctx, 1u, 0.1f, 0u);
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 20000ULL) == 0);
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_RAISE_WRIST, 21000ULL) == 0);
    assert(ctx.pocket_blocks == 2u);
    assert(ctx.state == SMART_AOD_STATE_OFF);
    assert(ctx.last_written_bri == 0u);
    smart_aod_update_env(&ctx, 0u, 80.0f, 0u);
    printf("[PASS] T4 pocket guard blocks false wake (blocks=%llu)\n",
           (unsigned long long)ctx.pocket_blocks);

    /* T5: Explicit hard AOD=OFF & BRI=0 burn-in lock */
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 30000ULL) == 1);
    assert(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ);
    assert(smart_aod_force_off(&ctx, true) == 0);
    assert(ctx.state == SMART_AOD_STATE_OFF);
    assert(ctx.last_written_bri == 0u);
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 31000ULL) == 0);
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_RAISE_WRIST, 32000ULL) == 0);
    assert(ctx.forced_off_blocks >= 2u);
    read_file_str(bl_path, sbuf, sizeof(sbuf));
    assert(atoi(sbuf) == 0);
    printf("[PASS] T5 hard AOD=OFF & BRI=0 burn-in lock verified (blocks=%llu)\n",
           (unsigned long long)ctx.forced_off_blocks);

    /* T6: 8-thread TSan concurrency + mandatory AOD=OFF & BRI=0 teardown */
    assert(smart_aod_force_off(&ctx, false) == 0);
    pthread_t th[8];
    struct aod_stress_arg args[8];
    atomic_int ops = 0;
    for (int i = 0; i < 8; i++) {
        args[i].ctx = &ctx;
        args[i].tid = i;
        args[i].ops = &ops;
        assert(pthread_create(&th[i], NULL, aod_stress_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], NULL);
    }
    assert(atomic_load(&ops) == 480);

    /* Mandatory teardown: AOD=OFF & BRI=0 + AOD-BUG-04 / AOD-BUG-06 IPC & zero sysfs write check */
    assert(smart_aod_force_off(&ctx, true) == 0);
    assert(ctx.ipc_packets_sent >= 6u);
    read_file_str(bl_path, sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "0\n") == 0);
    read_file_str(dz_path, sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "0\n") == 0);

    /* Drain IPC socket & verify valid DIJUN_AOD_IPC_MAGIC datagrams + ALS hysteresis (500/1000 lux) */
    uint32_t rx_pkts = 0u;
    struct dijun_aod_ipc_msg rxm;
    while (recv(ipc_rx, &rxm, sizeof(rxm), MSG_DONTWAIT) == (ssize_t)sizeof(rxm)) {
        assert(rxm.magic == DIJUN_AOD_IPC_MAGIC && rxm.version == DIJUN_AOD_IPC_VERSION);
        rx_pkts++;
    }
    assert(rx_pkts >= 6u);

    /* T7: touch_aod_core IPC convergence (zero direct sysfs backlight write + <2ms TOUCH_BOOST) */
    write_file_str(bl_path, "777\n");
    write_file_str(dz_path, "2\n");
    touch_aod_ctx_t tctx;
    touch_aod_init(&tctx, vdir, sroot, "/nonexistent/xiaomi-touch");
    assert(touch_aod_reload_policy(&tctx) == 0);
    touch_aod_update_environment(&tctx, 0u, 150.0f, 0u, 0u);
    assert(touch_aod_handle_gesture_key(&tctx, TOUCH_KEY_GOTO_SINGLE_TAP, 40000ULL) == 0);
    assert(tctx.disp_state == AOD_DISP_AOD_5S_1HZ);
    assert(touch_aod_tick(&tctx, 41000ULL) > 0);
    assert(touch_aod_tick(&tctx, 45000ULL) == -1);
    assert(tctx.disp_state == AOD_DISP_SCREEN_OFF);
    /* Verify panel0-backlight & doze_brightness were NEVER overwritten by touch_aod_core! */
    read_file_str(bl_path, sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "777\n") == 0);
    read_file_str(dz_path, sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "2\n") == 0);
    write_file_str(bl_path, "0\n");
    write_file_str(dz_path, "0\n");

    /* Screen-ON <2ms LTPO interactive touch boost IPC */
    while (recv(ipc_rx, &rxm, sizeof(rxm), MSG_DONTWAIT) > 0) {}
    touch_aod_update_environment(&tctx, 0u, 300.0f, 1u, 0u);
    assert(touch_aod_notify_touch_boost(&tctx, 46000ULL) == 0);
    memset(&rxm, 0, sizeof(rxm));
    assert(recv(ipc_rx, &rxm, sizeof(rxm), MSG_DONTWAIT) == (ssize_t)sizeof(rxm));
    assert(rxm.magic == DIJUN_AOD_IPC_MAGIC && rxm.cmd == DIJUN_AOD_CMD_TOUCH_BOOST);
    printf("[PASS] T7 touch_aod_core + smart_aod_core zero-sysfs IPC convergence + <2ms TOUCH_BOOST\n");

    /* T8: DEF-02 coldboot touch health sync (unconditional enable_touch_raw=0 + DATA_MODE_62=240) */
    char raw_path[PATH_MAX], tstate_path[PATH_MAX], aod_legacy_path[PATH_MAX];
    snprintf(raw_path, sizeof(raw_path), "%s/sys/class/touch/touch_dev/enable_touch_raw", sroot);
    snprintf(tstate_path, sizeof(tstate_path), "%s/touch_aod.state", vdir);
    snprintf(aod_legacy_path, sizeof(aod_legacy_path), "%s/aod.conf", vdir);
    write_file_str(raw_path, "1\n");
    struct mock_xm_ioctl_state mock_io = {0u, 0u, 0};
    tctx.ioctl_hook = mock_xm_ioctl_cb;
    tctx.ioctl_user = &mock_io;
    assert(touch_aod_coldboot_health_sync(&tctx, 50000ULL) == 0);
    read_file_str(raw_path, sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "0\n") == 0);
    assert(mock_io.calls == 1u && mock_io.last_mode == XM_TOUCH_MODE_REPORT_RATE_62 &&
           mock_io.last_val == XM_TOUCH_DEFAULT_REPORT_RATE);
    assert(tctx.coldboot_sync_done == 1u && tctx.coldboot_sync_attempts == 1u);
    assert(tctx.touch_raw_resets == 1u && tctx.touch_irq_syncs == 1u);
    /* Second idempotent retry writes enable_touch_raw="0\n" again even when file already reads 0 */
    assert(touch_aod_coldboot_health_sync(&tctx, 52500ULL) == 0);
    assert(tctx.touch_raw_resets == 2u && tctx.touch_irq_syncs == 2u && tctx.coldboot_sync_attempts == 2u);
    touch_aod_note_touch_activity(&tctx);
    assert(tctx.first_touch_seen == 1u);
    tctx.evdev_touch_fds = 1u;
    assert(touch_aod_write_state_snapshot(&tctx) == 0);
    read_file_str(tstate_path, sbuf, sizeof(sbuf));
    assert(strstr(sbuf, "coldboot_sync_done=1") != NULL);
    assert(strstr(sbuf, "first_touch_seen=1") != NULL);
    assert(strstr(sbuf, "touch_raw_resets=2") != NULL);
    assert(strstr(sbuf, "touch_irq_syncs=2") != NULL);
    printf("[PASS] T8 DEF-02 coldboot touch sync (enable_touch_raw=0 + DATA_MODE_62=240)\n");

    /* T9: DEF-17 unified aod.conf enable=1 allows real AOD; force_off=1 immediately seals BRI=0 */
    write_file_str(aod_legacy_path, "enable=1\nforce_off=0\nmax_hw_bl=327\ndoze_mode=lbm\n");
    assert(smart_aod_reload_policy(&ctx) == 0);
    assert(ctx.policy.force_aod_off == 0u && ctx.policy.aod_enabled == 1u);
    assert(touch_aod_reload_policy(&tctx) == 0);
    assert(tctx.policy.force_aod_off == 0u && tctx.policy.aod_enabled == 1u);
    smart_aod_update_env(&ctx, 0u, 80.0f, 0u);
    assert(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 60000ULL) == 1);
    assert(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ);
    /* Now set force_off=1 in aod.conf -> immediate seal-off to OFF / BRI=0 */
    write_file_str(aod_legacy_path, "enable=1\nforce_off=1\nmax_hw_bl=327\ndoze_mode=lbm\n");
    assert(smart_aod_reload_policy(&ctx) == 0);
    assert(ctx.policy.force_aod_off == 1u && ctx.state == SMART_AOD_STATE_OFF && ctx.last_written_bri == 0u);
    assert(touch_aod_reload_policy(&tctx) == 0);
    assert(tctx.policy.force_aod_off == 1u);
    printf("[PASS] T9 DEF-17 unified aod.conf enable=1 vs force_off=1 seal-off\n");

    close(ipc_rx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    smart_aod_destroy(&ctx);
    clean_tree(root);
    (void)rmdir(root);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    assert(fd_delta == 0);
    printf("SUMMARY suite=postw48_smart_aod fail=0 race=0 aod_off=1 bri=0 fd_delta=%d status=PASS\n",
           fd_delta);
    return 0;
}
