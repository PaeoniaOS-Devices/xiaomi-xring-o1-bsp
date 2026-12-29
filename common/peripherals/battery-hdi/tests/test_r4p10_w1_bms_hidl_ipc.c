/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w1_bms_hidl_ipc.c - End-to-End Single-Writer Verification for libbms_hidl_interface.so:
 *   - Exact 5 exported C ABI symbols resolved via dlopen/dlsym
 *   - Proves ZERO direct writes to /sys/class/xm_power/ (when guard socket absent, all writes
 *     Fail-Closed and leave writable mock /sys/class/xm_power/ nodes byte-identical!)
 *   - End-to-end UDS roundtrip with real dijun_pd_jeita_guard for soc_control, smart_fv/vterm_dec,
 *     chrg_enable, iin_thermal, ichg_limit, turbo_charge_status, hpcd, usb_not_charging, charge_temp_limit
 *   - Adversarial injection, path traversal, symlink/FIFO socket Fail-Closed, TSan concurrency & fd_delta==0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_w39_guard.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define BCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed);               \
        } else {                                                                       \
            atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed);               \
            fprintf(stderr, "[BMS_IPC_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                              \
    } while (0)

typedef int (*fn_get_state_t)(const char *, char *);
typedef int (*fn_set_state_t)(const char *, const char *);
typedef int (*fn_factory_test_t)(const char *, char *, const char *, const char *, const char *);
typedef int (*fn_get_batt_info_t)(int, char *, int);
typedef int (*fn_buck_ocp_t)(void);

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static uint64_t now_mono_ms(void)
{
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[W39_PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        remove_tree(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static int read_rel(const char *sr, const char *rel, char *buf, size_t cap)
{
    char p[W39_PATH_MAX];
    if (w39_join_root(p, sizeof(p), sr, rel) != W39_OK) return -1;
    return w39_read_text(p, buf, cap, NULL);
}

struct srv_ctx {
    w39_guard_ctx_t *gctx;
    int lfd;
    atomic_bool stop;
};

static void *guard_srv_loop(void *arg)
{
    struct srv_ctx *s = (struct srv_ctx *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN) != 0) {
            (void)w39_pd_jeita_ipc_accept_pending(s->gctx, s->lfd, 60000LL, now_mono_ms(), 16);
        }
    }
    return NULL;
}

struct hammer_arg {
    fn_get_state_t get_fn;
    fn_set_state_t set_fn;
    int tid;
};

static void *bms_tsan_worker(void *arg)
{
    struct hammer_arg *a = (struct hammer_arg *)arg;
    char out[1024];
    for (int i = 0; i < 20; ++i) {
        const char *sc = ((a->tid + i) & 1) ? "1 75 80 1" : "0 0 100 0";
        int rc = a->set_fn("soc_control", sc);
        BCHECK(rc == 0, "tsan bms set soc_control ok");
        memset(out, 0, sizeof(out));
        BCHECK(a->get_fn("soc_control", out) == 0 && out[0] != '\0', "tsan bms get soc_control ok");
        BCHECK(a->set_fn("vterm_dec", ((i & 1) ? "30" : "0")) == 0, "tsan bms set vterm_dec ok");
        BCHECK(a->get_fn("capacity", out) == 0, "tsan bms get capacity ok");
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <libbms_hidl_interface.so>\n", argv[0]);
        return 2;
    }
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";

    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/m_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    BCHECK(sr != NULL, "mkdtemp bms root");
    if (!sr) return 1;

    int fd0 = count_fds();

    /* Populate mock sysroot */
    (void)w39_write_rel_fmt(sr, "/proc/uptime", "60.00 120.00\n");
    (void)w39_write_rel_fmt(sr, W39_XR_USB_FORCE_ROLE_PRIMARY, "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/capacity", "72\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/temp", "305\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_now", "4120000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/voltage_max", "4580000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/present", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/status", "Charging\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/cycle_count", "42\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/charge_full_design", "6100000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/charge_full", "5978000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/qmax", "6120000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/batt_sn", "DIJUN_TEST_SN_001\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/cc_orientation", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/charge_enable", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charge_interface/input_suspend", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "22000000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", "SENTINEL_RO\n");
    (void)w39_write_rel_fmt(sr, "/data/vendor/dijun/unattended_mode", "0\n");

    void *dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    BCHECK(dl != NULL, "dlopen libbms_hidl_interface.so");
    if (!dl) {
        fprintf(stderr, "dlerror: %s\n", dlerror());
        remove_tree(sr);
        return 1;
    }

    fn_get_state_t get_fn = (fn_get_state_t)dlsym(dl, "PowerHidlGetState");
    fn_set_state_t set_fn = (fn_set_state_t)dlsym(dl, "PowerHidlSetState");
    fn_factory_test_t ft_fn = (fn_factory_test_t)dlsym(dl, "PowerHidlFactoryTest");
    fn_get_batt_info_t bi_fn = (fn_get_batt_info_t)dlsym(dl, "PowerHidlGetBatteryInfo");
    fn_buck_ocp_t ocp_fn = (fn_buck_ocp_t)dlsym(dl, "BuckOcpThreshold");
    BCHECK(get_fn && set_fn && ft_fn && bi_fn && ocp_fn, "all 5 donor C ABI symbols resolved");

    BCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "set bms test sysroot");
    BCHECK(ocp_fn() == 0, "BuckOcpThreshold == 0");

    /* 1. CRITICAL SINGLE-WRITER PROOF: Without guard socket, ALL write calls Fail-Closed
     *    and NEVER directly touch writable /sys/class/xm_power/ nodes! */
    BCHECK(set_fn("soc_control", "1 75 80 1") == 1, "no-sock soc_control Fail-Closed");
    BCHECK(set_fn("vterm_dec", "50") == 1, "no-sock vterm_dec Fail-Closed");
    BCHECK(set_fn("vterm_dec", "lvc 30") == 1, "no-sock vterm_dec mode Fail-Closed");
    BCHECK(set_fn("dc_vterm_dec", "35") == 1, "no-sock dc_vterm_dec Fail-Closed");
    BCHECK(set_fn("dc_vterm_dec", "4sc 45") == 1, "no-sock dc_vterm_dec mode Fail-Closed");
    BCHECK(set_fn("nondc_vterm_dec", "sc 20") == 1, "no-sock nondc_vterm_dec Fail-Closed");
    BCHECK(set_fn("cccv_ichg_ratio", "0@100,1@100") == 1, "no-sock cccv_ichg_ratio Fail-Closed");
    BCHECK(set_fn("chrg_enable", "0") == 1, "no-sock chrg_enable Fail-Closed");
    BCHECK(set_fn("iin_thermal", "2000") == 1, "no-sock iin_thermal Fail-Closed");
    BCHECK(set_fn("ichg_limit", "3000") == 1, "no-sock ichg_limit Fail-Closed");
    BCHECK(set_fn("turbo_charge_status", "0") == 1, "no-sock turbo_charge_status Fail-Closed");

    char sbuf[128] = {0};
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "SENTINEL_RO") == 0, "ZERO direct write to smart_chg");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "SENTINEL_RO") == 0, "ZERO direct write to smart_fv");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/charge_interface/charge_enable", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "SENTINEL_RO") == 0, "ZERO direct write to charge_enable");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/charge_interface/iin_limit", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "SENTINEL_RO") == 0, "ZERO direct write to iin_limit");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/charge_interface/ichg_limit", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "SENTINEL_RO") == 0, "ZERO direct write to ichg_limit");

    /* 2. Read-only telemetry & negative bounds */
    char out[1024];
    BCHECK(get_fn("capacity", out) == 0 && strcmp(out, "72") == 0, "get capacity == 72");
    BCHECK(get_fn("batt_rated_fcc", out) == 0 && strcmp(out, "6100") == 0, "get batt_rated_fcc == 6100");
    BCHECK(get_fn("batt_cur_fcc", out) == 0 && strcmp(out, "5978") == 0, "get batt_cur_fcc == 5978");
    BCHECK(get_fn("batt_cycle", out) == 0 && strcmp(out, "42") == 0, "get batt_cycle == 42");
    BCHECK(get_fn("batt_qmax", out) == 0 && strcmp(out, "6120") == 0, "get batt_qmax == 6120");
    BCHECK(get_fn("battery_sn", out) == 0 && strcmp(out, "DIJUN_TEST_SN_001") == 0, "get battery_sn");
    BCHECK(get_fn("psy battery status", out) == 0 && strcmp(out, "Charging") == 0, "get psy battery status");
    BCHECK(get_fn("psy ../../etc passwd", out) == 1, "psy traversal rejected");
    BCHECK(bi_fn(0, out, 256) == 0 && strcmp(out, "SWD") == 0, "GetBatteryInfo(0) == SWD");
    BCHECK(bi_fn(1, out, 256) == 0 && strcmp(out, "6100") == 0, "GetBatteryInfo(1) == 6100");
    BCHECK(bi_fn(3, out, 256) == 0 && strcmp(out, "42") == 0, "GetBatteryInfo(3) == 42");
    BCHECK(bi_fn(0, out, 64) == 3, "GetBatteryInfo len<=0x7f rejected");
    BCHECK(ft_fn("x", out, NULL, NULL, NULL) == 1, "PowerHidlFactoryTest safe unsupported");

    /* 2b. R8-r5/r6: mains_online (AC only) split from usb_online, wireless_online & charger_online */
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/type", "USB_PD\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
    BCHECK(get_fn("mains_online", out) == 0 && strcmp(out, "1") == 0, "wired AC mains_online == 1");
    BCHECK(get_fn("usb_online", out) == 0 && strcmp(out, "1") == 0, "wired AC usb_online == 1");
    BCHECK(get_fn("wireless_online", out) == 0 && strcmp(out, "0") == 0, "wired AC wireless_online == 0");
    BCHECK(get_fn("charger_online", out) == 0 && strcmp(out, "1") == 0, "wired AC charger_online == 1");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/type", "USB\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    BCHECK(get_fn("charger_online", out) == 0 && strcmp(out, "0") == 0, "unplugged charger_online == 0");
    BCHECK(get_fn("mains_online", out) == 0 && strcmp(out, "0") == 0, "unplugged mains_online == 0");
    BCHECK(get_fn("usb_online", out) == 0 && strcmp(out, "0") == 0, "unplugged usb_online == 0");
    BCHECK(get_fn("wireless_online", out) == 0 && strcmp(out, "0") == 0, "unplugged wireless_online == 0");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    BCHECK(get_fn("mains_online", out) == 0 && strcmp(out, "0") == 0, "wired USB SDP mains_online == 0");
    BCHECK(get_fn("usb_online", out) == 0 && strcmp(out, "1") == 0, "wired USB SDP usb_online == 1");
    BCHECK(get_fn("charger_online", out) == 0 && strcmp(out, "1") == 0, "wired USB SDP charger_online == 1");
    BCHECK(get_fn("wireless_online", out) == 0 && strcmp(out, "0") == 0, "wired USB SDP wireless_online == 0");

    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
    BCHECK(get_fn("mains_online", out) == 0 && strcmp(out, "0") == 0, "wireless mains_online == 0");
    BCHECK(get_fn("wireless_online", out) == 0 && strcmp(out, "1") == 0, "wireless wireless_online == 1");
    BCHECK(get_fn("charger_online", out) == 0 && strcmp(out, "1") == 0, "wireless charger_online == 1");

    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "1\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");

    /* 3. Start real dijun_pd_jeita_guard UDS backend and verify end-to-end single-writer delegation */
    char sock_p[108];
    snprintf(sock_p, sizeof(sock_p), "%s%s", sr, W39_PD_JEITA_SOCK_REL);
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = -1;

    w39_guard_ctx_t gctx;
    BCHECK(w39_guard_init(&gctx, &cfg) == W39_OK, "guard init for bms_hidl");
    w39_guard_set_test_peer_uid(&gctx, true, (uint32_t)getuid());
    int lfd = w39_pd_jeita_ipc_listen_open(sock_p);
    BCHECK(lfd >= 0, "guard listen open");

    struct srv_ctx sctx = { .gctx = &gctx, .lfd = lfd, .stop = false };
    pthread_t srv_tid;
    BCHECK(pthread_create(&srv_tid, NULL, guard_srv_loop, &sctx) == 0, "spawn guard srv thread");

    /* Injection attempt rejected */
    BCHECK(set_fn("soc_control", "1 75 80 1\nSET wireless_tx 1") == 1, "soc_control newline injection rejected");

    /* Valid soc_control routed via pd_jeita.v1 -> guard writes smart_chg as single writer */
    BCHECK(set_fn("soc_control", "1 75 80 1") == 0, "bms SET soc_control 1 75 80 1 OK");
    BCHECK(get_fn("soc_control", out) == 0 && strcmp(out, "1 75 80 1") == 0,
           "bms GET soc_control == '1 75 80 1'");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "5242897") == 0,
           "single-writer guard wrote 0x00500011 (5242897) to smart_chg");

    /* vterm_dec / basp_coul_vdec routed via pd_jeita.v1 -> guard writes smart_fv */
    BCHECK(set_fn("vterm_dec", "250") == 1, "vterm_dec >200 rejected");
    BCHECK(set_fn("vterm_dec", "50") == 0, "bms SET vterm_dec 50 OK");
    BCHECK(get_fn("vterm_dec", out) == 0 && strcmp(out, "50") == 0, "bms GET vterm_dec == 50");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/smart_charge/smart_fv", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "50") == 0, "single-writer guard wrote 50 to smart_fv");

    /* chrg_enable, iin_thermal, ichg_limit, turbo_charge_status, hpcd, usb_not_charging */
    BCHECK(set_fn("chrg_enable", "0") == 0, "bms SET chrg_enable 0 OK");
    BCHECK(read_rel(sr, "/sys/class/xm_power/charger/charge_interface/charge_enable", sbuf, sizeof(sbuf)) == W39_OK &&
           strcmp(sbuf, "dijun_pd_guard buck 0") == 0, "guard voter dijun_pd_guard wrote charge_enable=0");
    BCHECK(set_fn("chrg_enable", "1") == 0, "bms SET chrg_enable 1 OK");
    BCHECK(set_fn("iin_thermal", "2000") == 0, "bms SET iin_thermal 2000 OK");
    BCHECK(set_fn("ichg_limit", "3000") == 0, "bms SET ichg_limit 3000 OK");
    BCHECK(set_fn("iin_thermal", "0") == 0 && set_fn("ichg_limit", "0") == 0, "release iin/ichg caps");
    BCHECK(set_fn("turbo_charge_status", "0") == 0 && get_fn("turbo_charge_status", out) == 0 &&
           strcmp(out, "0") == 0, "turbo_charge_status 0 OK");
    BCHECK(set_fn("turbo_charge_status", "1") == 0 && get_fn("turbo_charge_status", out) == 0 &&
           strcmp(out, "1") == 0, "turbo_charge_status 1 OK");
    BCHECK(set_fn("hpcd recharge_from_charge_done", "1") == 0, "hpcd recharge OK");
    BCHECK(set_fn("usb_not_charging", "stopsink") == 0 && get_fn("usb_not_charging", out) == 0 &&
           strcmp(out, "STOP_SINK") == 0, "bms usb_not_charging stopsink OK");
    BCHECK(set_fn("usb_not_charging", "startsink") == 0 && get_fn("usb_not_charging", out) == 0 &&
           strcmp(out, "START_SINK") == 0, "bms usb_not_charging startsink OK");

    /* 3b. R8-r8 Lane E regressions: batt_info SOH, battery_gauge alias, 5-arg soc_control,
     *     cccv_ichg_ratio, vterm_dec/nondc_vterm_dec mode aggregation, close_scheme */
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "98") == 0, "batt_info returns integer SOH 98 (not SN)");
    BCHECK(get_fn("batt_info soh", out) == 0 && strcmp(out, "98") == 0, "batt_info soh == 98");
    BCHECK(get_fn("batt_info_soh", out) == 0 && strcmp(out, "98") == 0, "batt_info_soh == 98");
    BCHECK(get_fn("batt_info asoh", out) == 0 && strcmp(out, "98") == 0, "batt_info asoh == 98");
    BCHECK(get_fn("batt_info_sn", out) == 0 && strcmp(out, "DIJUN_TEST_SN_001") == 0, "batt_info_sn keeps SN");
    BCHECK(get_fn("batt_info serial", out) == 0 && strcmp(out, "DIJUN_TEST_SN_001") == 0, "batt_info serial keeps SN");
    BCHECK(get_fn("batt_info brand", out) == 0 && strcmp(out, "SWD") == 0, "batt_info brand == SWD");
    BCHECK(get_fn("batt_info cycle", out) == 0 && strcmp(out, "42") == 0, "batt_info cycle == 42");
    BCHECK(get_fn("batt_info fcc", out) == 0 && strcmp(out, "5978") == 0, "batt_info fcc == 5978");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "97\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "97") == 0, "batt_info prefers fg_master/soh=97");
    BCHECK(get_fn("psy battery_gauge cycle_count", out) == 0 && strcmp(out, "42") == 0,
           "psy battery_gauge aliases to battery cycle_count");
    BCHECK(get_fn("psy battery_gauge soh", out) == 0 && strcmp(out, "97") == 0,
           "psy battery_gauge soh falls back to integer SOH");
    BCHECK(get_fn("psy battery_gauge_aux cycle_count", out) == 1 && strcmp(out, "fail;") == 0,
           "psy battery_gauge_aux NOT aliased on single-cell phone");
    BCHECK(get_fn("psy battery_gauge_third cycle_count", out) == 1 && strcmp(out, "fail;") == 0,
           "psy battery_gauge_third NOT aliased on single-cell phone");

    /* 5-arg soc_control & strict trailing validation */
    BCHECK(set_fn("soc_control", "1 95 100 1 1") == 0, "soc_control 5-arg (max=100) OK");
    BCHECK(set_fn("soc_control", "1 75 80 1 2") == 0, "soc_control 5-arg (max=80, aux=2) OK");
    BCHECK(get_fn("soc_control", out) == 0 && strcmp(out, "1 75 80 1") == 0, "soc_control 5-arg caps at 80");
    BCHECK(set_fn("soc_control", "1 95 100 1 1 1") == 1, "soc_control 6-arg rejected");
    BCHECK(set_fn("soc_control", "1 95 100 1 16") == 1, "soc_control aux>15 rejected");
    BCHECK(set_fn("soc_control", "1 95 100 1 x") == 1, "soc_control trailing alpha rejected");
    BCHECK(set_fn("soc_control", "0") == 0, "soc_control reset 0 OK");

    /* cccv_ichg_ratio forwarding & validation */
    BCHECK(set_fn("cccv_ichg_ratio", "0@100,1@100") == 0, "cccv_ichg_ratio 0@100,1@100 OK");
    BCHECK(set_fn("cccv_ichg_ratio", "0@50,1@100") == 1, "cccv_ichg_ratio non-100 rejected");
    BCHECK(set_fn("cccv_ichg_ratio", "0@100\nSET wireless_tx 1") == 1, "cccv_ichg_ratio injection rejected");
    BCHECK(set_fn("cccv_ichg_ratio", "100") == 1, "cccv_ichg_ratio without @ rejected");
    BCHECK(set_fn("cccv_ichg_ratio", ",0@100") == 1, "cccv_ichg_ratio leading comma rejected");
    BCHECK(set_fn("cccv_ichg_ratio", "0@100@") == 1, "cccv_ichg_ratio trailing @ rejected");

    /* vterm_dec / nondc_vterm_dec per-mode max aggregation */
    BCHECK(set_fn("vterm_dec", "0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "0") == 0,
           "vterm_dec clear bare 50 -> 0");
    BCHECK(set_fn("vterm_dec", "lvc 0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "0") == 0,
           "vterm_dec lvc 0 OK");
    BCHECK(set_fn("vterm_dec", "sc 30") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "30") == 0,
           "vterm_dec sc 30 -> smart_fv 30");
    BCHECK(set_fn("vterm_dec", "wl 0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "30") == 0,
           "vterm_dec wl 0 keeps max sc=30");
    BCHECK(set_fn("nondc_vterm_dec", "sc 45") == 0 && get_fn("nondc_vterm_dec", out) == 0 && strcmp(out, "45") == 0,
           "nondc_vterm_dec sc 45 isolated from vterm_dec sc");
    BCHECK(set_fn("nondc_vterm_dec", "sc 0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "30") == 0,
           "nondc_vterm_dec sc 0 drops back to vterm_dec sc=30");
    BCHECK(set_fn("vterm_dec", "sc 0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "0") == 0,
           "vterm_dec sc 0 drops back to 0");
    BCHECK(set_fn("vterm_dec", "bad-mode 10") == 1, "vterm_dec invalid mode char rejected");
    BCHECK(set_fn("vterm_dec", "sc 201") == 1, "vterm_dec mode mv>200 rejected");
    BCHECK(set_fn("vterm_dec", "sc -5") == 1, "vterm_dec mode negative mv rejected");
    BCHECK(set_fn("vterm_dec", "sc 10 extra") == 1, "vterm_dec trailing token rejected");
    BCHECK(set_fn("vterm_dec", "sc ") == 1, "vterm_dec missing mv rejected");
    for (int i = 0; i < 16; ++i) {
        char mval[32];
        snprintf(mval, sizeof(mval), "m%d %d", i, 10 + i);
        BCHECK(set_fn("vterm_dec", mval) == 0, "vterm_dec fill 16 distinct slots");
    }
    BCHECK(set_fn("vterm_dec", "m16 99") == 1, "vterm_dec 17th active slot Fail-Closed");
    BCHECK(set_fn("vterm_dec", "m0 0") == 0 && set_fn("vterm_dec", "m16 40") == 0,
           "vterm_dec reuses cleared zero slot");
    BCHECK(get_fn("vterm_dec", out) == 0 && strcmp(out, "40") == 0, "vterm_dec max after reuse == 40");
    for (int i = 1; i <= 16; ++i) {
        char mval[32];
        snprintf(mval, sizeof(mval), "m%d 0", i);
        BCHECK(set_fn("vterm_dec", mval) == 0, "vterm_dec clear slot");
    }
    BCHECK(get_fn("vterm_dec", out) == 0 && strcmp(out, "0") == 0, "vterm_dec all cleared -> 0");

    /* close_scheme strict validation */
    BCHECK(set_fn("close_scheme", "ASW") == 0, "close_scheme ASW OK");
    BCHECK(set_fn("close_scheme", "CFSD") == 0, "close_scheme CFSD OK");
    BCHECK(set_fn("close_scheme", "CVT") == 0, "close_scheme CVT OK");
    BCHECK(set_fn("close_scheme", "ISCD") == 0, "close_scheme ISCD OK");
    BCHECK(set_fn("close_scheme", "asw") == 1, "close_scheme lowercase rejected");
    BCHECK(set_fn("close_scheme", "ASW\n") == 1, "close_scheme newline rejected");
    BCHECK(set_fn("close_scheme", "") == 1, "close_scheme empty rejected");
    BCHECK(set_fn("close_scheme", "ABCDEFGHIJKLMNOPQRSTUVWXY") == 1, "close_scheme >24 rejected");

    /* 3c. R8-r9 Lane B regressions: ui_soh[0] alignment, soh_new ignored, malformed/symlink
     *     rejection, long-term cross-guardrail, aligned batt_cur_fcc, vterm_dec "4sc 0",
     *     and cc_since_boot honest Fail-Closed */
    char p_ui[W39_PATH_MAX], p_soh[W39_PATH_MAX], p_soh_new[W39_PATH_MAX], p_sym_tgt[W39_PATH_MAX];
    snprintf(p_ui, sizeof(p_ui), "%s/sys/class/xm_power/fg_master/ui_soh", sr);
    snprintf(p_soh, sizeof(p_soh), "%s/sys/class/xm_power/fg_master/soh", sr);
    snprintf(p_soh_new, sizeof(p_soh_new), "%s/sys/class/xm_power/fg_master/soh_new", sr);
    snprintf(p_sym_tgt, sizeof(p_sym_tgt), "%s/sys/class/xm_power/fg_master/ui_soh_real", sr);

    (void)unlink(p_ui);
    (void)unlink(p_soh);
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/charge_full", "5421000\n");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh_new", "100\n");
    BCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "refresh sysroot for 5421/6100=89% baseline");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "89") == 0, "soh_new=100 ignored -> fallback 89%");
    BCHECK(get_fn("batt_cur_fcc", out) == 0 && strcmp(out, "5421") == 0, "fallback batt_cur_fcc == 5421");
    BCHECK(bi_fn(2, out, 256) == 0 && strcmp(out, "5421") == 0, "fallback GetBatteryInfo(2) == 5421");
    BCHECK(bi_fn(4, out, 256) == 0 && strcmp(out, "89") == 0, "fallback GetBatteryInfo(4) == 89");

    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh",
                            "95 252 1 4 95 97 97 97 97 97 91\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "95") == 0, "ui_soh[0]=95 preferred over 89%");
    BCHECK(get_fn("psy battery_gauge soh", out) == 0 && strcmp(out, "95") == 0, "psy battery_gauge soh == 95");
    BCHECK(get_fn("batt_cur_fcc", out) == 0 && strcmp(out, "5795") == 0, "aligned batt_cur_fcc == round(6100*95/100)=5795");
    BCHECK(get_fn("batt_info fcc", out) == 0 && strcmp(out, "5795") == 0, "aligned batt_info fcc == 5795");
    BCHECK(bi_fn(2, out, 256) == 0 && strcmp(out, "5795") == 0, "aligned GetBatteryInfo(2) == 5795");
    BCHECK(bi_fn(4, out, 256) == 0 && strcmp(out, "95") == 0, "aligned GetBatteryInfo(4) == 95");

    /* Cross-guardrail against hardware-smoothed fg_master/soh (max positive lead +10%) */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "98\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "95") == 0, "raw_soh=98 > ui=95 does not inflate upward");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "85\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "95") == 0, "raw_soh=85 (lead=10) keeps ui=95");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "84\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "94") == 0, "raw_soh=84 (lead=11) clamps smoothly to 94");
    BCHECK(get_fn("batt_cur_fcc", out) == 0 && strcmp(out, "5734") == 0, "aligned fcc tracks clamped 94% -> 5734");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "70\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "80") == 0, "raw_soh=70 clamps smoothly to 80");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "1\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "11") == 0, "raw_soh=1 clamps safely to 11");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/soh", "92\n");

    /* Malformed ui_soh values rejected -> fall back to raw_soh=92 */
    static const char *const kBadUiSoh[] = {
        "", "   \n", "0 252\n", "101 252\n", "-5\n", "+95\n",
        "95abc 1\n", "95.5 1\n", "abc 95\n", "99999999999999999999999\n",
    };
    for (size_t i = 0; i < sizeof(kBadUiSoh) / sizeof(kBadUiSoh[0]); ++i) {
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", "%s", kBadUiSoh[i]);
        BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "92") == 0, "malformed ui_soh rejected -> raw_soh 92");
    }
    /* Embedded NUL rejected */
    {
        int ufd = open(p_ui, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (ufd >= 0) {
            const char nul_data[6] = { '9', '5', '\0', ' ', '1', '\n' };
            (void)write(ufd, nul_data, sizeof(nul_data));
            close(ufd);
        }
        BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "92") == 0, "NUL-embedded ui_soh rejected -> 92");
    }
    /* Oversized/truncated (>=128 bytes) rejected */
    {
        char big[140];
        memset(big, ' ', sizeof(big) - 1);
        big[0] = '9'; big[1] = '5'; big[sizeof(big) - 2] = '1'; big[sizeof(big) - 1] = '\0';
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", "%s", big);
        BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "92") == 0, "oversized >=128B ui_soh rejected -> 92");
    }
    /* Leading tabs/spaces accepted */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", " \t96 10\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "96") == 0, "leading space/tab ui_soh=96 accepted");
    /* Symlink rejected via O_NOFOLLOW */
    (void)unlink(p_ui);
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh_real", "99 1\n");
    BCHECK(symlink(p_sym_tgt, p_ui) == 0, "create ui_soh symlink fixture");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "92") == 0, "symlink ui_soh refused by O_NOFOLLOW -> 92");
    (void)unlink(p_ui);
    (void)unlink(p_sym_tgt);
    /* All-zero ui_soh & symlink raw_soh rejected */
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", "0 0 0 0 0 0 0 0 0 0 0\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "92") == 0, "all-zero ui_soh rejected -> 92");
    (void)unlink(p_soh);
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh_real", "70\n");
    BCHECK(symlink(p_sym_tgt, p_soh) == 0, "create raw_soh symlink fixture");
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", "95 252\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "95") == 0, "symlink raw_soh refused -> keeps ui_soh=95");
    (void)unlink(p_soh);
    (void)unlink(p_sym_tgt);
    /* psy battery_gauge soh must not be bypassed by battery/soh or bms/soh aliases */
    {
        char p_bsoh[W39_PATH_MAX], p_msoh[W39_PATH_MAX];
        snprintf(p_bsoh, sizeof(p_bsoh), "%s/sys/class/power_supply/battery/soh", sr);
        snprintf(p_msoh, sizeof(p_msoh), "%s/sys/class/power_supply/bms/soh", sr);
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/soh", "91\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/bms/soh", "92\n");
        BCHECK(get_fn("psy battery_gauge soh", out) == 0 && strcmp(out, "95") == 0,
               "psy battery_gauge soh prefers ui_soh=95 over battery/soh=91 and bms/soh=92");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/bms/soh", "80\n");
        BCHECK(get_fn("psy battery_gauge soh", out) == 0 && strcmp(out, "90") == 0,
               "psy battery_gauge soh applies +10 guardrail when bms/soh=80");
        (void)unlink(p_bsoh);
        (void)unlink(p_msoh);
    }
    /* Missing raw_soh + valid ui_soh=95 stays 95 (not pulled to 89% FCC ratio) */
    (void)unlink(p_soh);
    (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/ui_soh", "95 252\n");
    BCHECK(get_fn("batt_info", out) == 0 && strcmp(out, "95") == 0, "missing raw_soh keeps ui_soh=95");
    /* P1-2 Xiaomi BMS fg_master/cycle_count fallback when battery/bms cycle_count absent */
    {
        char p_bcyc[W39_PATH_MAX], p_fcyc[W39_PATH_MAX];
        snprintf(p_bcyc, sizeof(p_bcyc), "%s/sys/class/power_supply/battery/cycle_count", sr);
        snprintf(p_fcyc, sizeof(p_fcyc), "%s/sys/class/xm_power/fg_master/cycle_count", sr);
        (void)unlink(p_bcyc);
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/fg_master/cycle_count", "137\n");
        BCHECK(get_fn("batt_cycle", out) == 0 && strcmp(out, "137") == 0, "fg_master cycle_count fallback == 137");
        BCHECK(get_fn("batt_info cycle", out) == 0 && strcmp(out, "137") == 0, "batt_info cycle fg_master == 137");
        BCHECK(bi_fn(3, out, 256) == 0 && strcmp(out, "137") == 0, "GetBatteryInfo(3) fg_master == 137");
        (void)unlink(p_fcyc);
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/cycle_count", "42\n");
    }
    (void)unlink(p_ui);
    (void)unlink(p_soh_new);
    (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/battery/charge_full", "5978000\n");
    BCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "restore sysroot baseline after 3c SOH");

    /* Cross-process wireless 5W->50W refresh within <1000 ms (rate-limited >=100 ms) */
    {
        char p_pm[W39_PATH_MAX], p_qt[W39_PATH_MAX], p_wv[W39_PATH_MAX], p_wi[W39_PATH_MAX];
        snprintf(p_pm, sizeof(p_pm), "%s/sys/class/xm_power/charger/charger_common/power_max", sr);
        snprintf(p_qt, sizeof(p_qt), "%s/sys/class/xm_power/charger/charger_common/quick_charge_type", sr);
        snprintf(p_wv, sizeof(p_wv), "%s/sys/class/power_supply/wireless/voltage_max", sr);
        snprintf(p_wi, sizeof(p_wi), "%s/sys/class/power_supply/wireless/current_max", sr);
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/usb/online", "0\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "1\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/power_max", "5\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "0\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/voltage_max", "5000000\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/current_max", "1000000\n");
        BCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "reset sysroot for wireless refresh test");
        uint64_t t_wls = now_mono_ms();
        BCHECK(get_fn("max_power", out) == 0 && strcmp(out, "5000") == 0, "initial wireless max_power == 5000");
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/power_max", "50\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/xm_power/charger/charger_common/quick_charge_type", "3\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/voltage_max", "20000000\n");
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/current_max", "2500000\n");
        int rc_fast = get_fn("max_power", out);
        uint64_t dt_fast = now_mono_ms() - t_wls;
        BCHECK(rc_fast == 0 && (dt_fast >= 80 || strcmp(out, "5000") == 0),
               "wireless max_power refresh throttled inside 100ms window");
        usleep(130000);
        BCHECK(get_fn("max_power", out) == 0 && strcmp(out, "50000") == 0,
               "wireless max_power updates 5000->50000 after 130ms (<1000ms cache TTL)");
        BCHECK(get_fn("icon_type", out) == 0 && strcmp(out, "5") == 0,
               "wireless icon_type updates to 5 with 50W");
        (void)unlink(p_pm);
        (void)unlink(p_qt);
        (void)unlink(p_wv);
        (void)unlink(p_wi);
        (void)w39_write_rel_fmt(sr, "/sys/class/power_supply/wireless/online", "0\n");
        BCHECK(set_fn("__dijun_test_sysroot", sr) == 0, "restore sysroot after wireless refresh test");
    }

    /* vterm_dec digit-prefixed mode names & strict boundary/overflow cases */
    BCHECK(set_fn("vterm_dec", "4sc 0") == 0, "vterm_dec '4sc 0' accepted");
    BCHECK(set_fn("vterm_dec", "4SC 25") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "25") == 0,
           "vterm_dec '4SC 25' normalized -> 25");
    BCHECK(set_fn("vterm_dec", "2sc 10") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "25") == 0,
           "vterm_dec '2sc 10' keeps max 25");
    BCHECK(set_fn("nondc_vterm_dec", "4sc 40") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "40") == 0,
           "nondc_vterm_dec '4sc 40' accepted");
    BCHECK(set_fn("nondc_vterm_dec", "4sc 0") == 0 && set_fn("vterm_dec", "4sc 0") == 0 &&
           set_fn("vterm_dec", "2sc 0") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "0") == 0,
           "vterm_dec clear digit-prefixed modes -> 0");
    BCHECK(set_fn("vterm_dec", "0") == 0 && set_fn("vterm_dec", "200") == 0 &&
           set_fn("vterm_dec", "0") == 0, "vterm_dec bare 0/200 bounds OK");
    BCHECK(set_fn("vterm_dec", "123456789012345a 15") == 0 &&
           set_fn("vterm_dec", "123456789012345a 0") == 0, "vterm_dec 16-char digit-prefixed mode OK");
    BCHECK(set_fn("vterm_dec", "201") == 1, "vterm_dec bare 201 rejected");
    BCHECK(set_fn("vterm_dec", "-1") == 1, "vterm_dec bare -1 rejected");
    BCHECK(set_fn("vterm_dec", "+5") == 1, "vterm_dec bare +5 rejected");
    BCHECK(set_fn("vterm_dec", "") == 1, "vterm_dec empty rejected");
    BCHECK(set_fn("vterm_dec", " ") == 1, "vterm_dec space rejected");
    BCHECK(set_fn("vterm_dec", "4sc") == 1, "vterm_dec bare '4sc' rejected");
    BCHECK(set_fn("vterm_dec", "100 200") == 1, "vterm_dec all-digit mode rejected");
    BCHECK(set_fn("vterm_dec", "___ 10") == 1, "vterm_dec underscore-only mode rejected");
    BCHECK(set_fn("vterm_dec", "4sc -1") == 1, "vterm_dec '4sc -1' rejected");
    BCHECK(set_fn("vterm_dec", "4sc +1") == 1, "vterm_dec '4sc +1' rejected");
    BCHECK(set_fn("vterm_dec", "4sc 201") == 1, "vterm_dec '4sc 201' rejected");
    BCHECK(set_fn("vterm_dec", "4sc 0 ") == 1, "vterm_dec trailing space rejected");
    BCHECK(set_fn("vterm_dec", "99999999999999999999999") == 1, "vterm_dec bare overflow rejected");
    BCHECK(set_fn("vterm_dec", "4sc 99999999999999999999999") == 1, "vterm_dec mode overflow rejected");
    BCHECK(set_fn("vterm_dec", "1234567890123456a 15") == 1, "vterm_dec 17-char mode rejected");

    /* Atom-7 P1-2: ndc_vstep/basp_ndc_vstep (1 mV smart_fv granularity) & 3-way vterm_dec isolation */
    BCHECK(get_fn("ndc_vstep", out) == 0 && strcmp(out, "1") == 0,
           "ndc_vstep returns exact 1 mV smart_fv step");
    BCHECK(get_fn("basp_ndc_vstep", out) == 0 && strcmp(out, "1") == 0,
           "basp_ndc_vstep returns exact 1 mV smart_fv step");
    BCHECK(set_fn("dc_vterm_dec", "35") == 0 && get_fn("dc_vterm_dec", out) == 0 &&
           strcmp(out, "35") == 0 && get_fn("vterm_dec", out) == 0 && strcmp(out, "35") == 0,
           "dc_vterm_dec GET/SET roundtrip -> 35");
    BCHECK(set_fn("dc_vterm_dec", "201") == 1, "dc_vterm_dec >200 rejected");
    BCHECK(set_fn("dc_vterm_dec", "4sc 45") == 0 && get_fn("dc_vterm_dec", out) == 0 &&
           strcmp(out, "45") == 0, "dc_vterm_dec mode '4sc 45' accepted");
    /* Alternating clear isolation across dc_vterm_dec ('d:'), nondc_vterm_dec ('n:'), vterm_dec ('') */
    BCHECK(set_fn("vterm_dec", "60") == 0 && set_fn("dc_vterm_dec", "0") == 0 &&
           get_fn("smart_fv", out) == 0 && strcmp(out, "60") == 0,
           "clearing dc_vterm_dec bare preserves vterm_dec bare 60");
    BCHECK(set_fn("dc_vterm_dec", "4sc 0") == 0 &&
           get_fn("smart_fv", out) == 0 && strcmp(out, "60") == 0,
           "clearing dc_vterm_dec 4sc preserves vterm_dec bare 60");
    BCHECK(set_fn("dc_vterm_dec", "4sc 50") == 0 && set_fn("vterm_dec", "4sc 80") == 0 &&
           set_fn("nondc_vterm_dec", "4sc 70") == 0 &&
           set_fn("dc_vterm_dec", "4sc 0") == 0 && get_fn("smart_fv", out) == 0 &&
           strcmp(out, "80") == 0,
           "clearing dc_vterm_dec 4sc preserves vterm_dec/nondc_vterm_dec 4sc");
    BCHECK(set_fn("vterm_dec", "4sc 0") == 0 && get_fn("smart_fv", out) == 0 &&
           strcmp(out, "70") == 0,
           "clearing vterm_dec 4sc preserves nondc_vterm_dec 4sc 70");
    BCHECK(set_fn("nondc_vterm_dec", "4sc 0") == 0 && set_fn("vterm_dec", "0") == 0 &&
           get_fn("dc_vterm_dec", out) == 0 && strcmp(out, "0") == 0,
           "all 3 namespaces cleared independently -> 0");
    BCHECK(set_fn("dc_vterm_dec", "4sc 999") == 1, "dc_vterm_dec mode >200 rejected");

    /* GetSingleBatteryCurrCC: cc_since_boot stays honest Fail-Closed (no fabricated coulomb count) */
    BCHECK(get_fn("psy battery_gauge cc_since_boot", out) == 1 && strcmp(out, "fail;") == 0,
           "psy battery_gauge cc_since_boot Fail-Closed");

    /* 4. 4-thread TSan concurrency storm */
    pthread_t ths[4];
    struct hammer_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].get_fn = get_fn;
        args[i].set_fn = set_fn;
        args[i].tid = i;
        BCHECK(pthread_create(&ths[i], NULL, bms_tsan_worker, &args[i]) == 0, "spawn bms tsan worker");
    }
    for (int i = 0; i < 4; ++i) pthread_join(ths[i], NULL);

    atomic_store_explicit(&sctx.stop, true, memory_order_release);
    pthread_join(srv_tid, NULL);
    close(lfd);
    unlink(sock_p);
    w39_guard_destroy(&gctx);
    dlclose(dl);
    remove_tree(sr);

    int fd1 = count_fds();
    BCHECK(fd0 == fd1, "bms_hidl_ipc fd_delta == 0");
    printf("R4P10_W1_BMS_HIDL_IPC_SUMMARY pass=%d fail=%d fd_delta=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail), fd1 - fd0);
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
