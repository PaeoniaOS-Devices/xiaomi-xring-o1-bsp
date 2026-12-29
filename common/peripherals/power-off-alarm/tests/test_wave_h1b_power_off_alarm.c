/* SPDX-License-Identifier: Apache-2.0
 * test_wave_h1b_power_off_alarm.c - 3-mode host sanitizer unit tests for dijun_power_off_alarm.
 * Covers:
 *   - Strict numeric/overflow/injection parsing
 *   - Past / too-soon (< min_lead_sec) / > U32_MAX / > horizon rejection
 *   - Valid set with boot_lead pre-wake + hardware readback verification + atomic state file
 *   - Hardware readback mismatch rollback (auto-disarms RTC!)
 *   - Clear (RTC_WKALM_SET(enabled=0) + RTC_AIE_OFF + state reset)
 *   - apply-param (0 -> clear, valid -> arm, bad string -> ERR_ARG)
 *   - sync-shutdown (valid pending -> re-commit; expired before shutdown -> auto-disarm;
 *     corrupt/symlink state -> fail-closed disarm)
 *   - TSan multi-threaded validation & concurrent status/set/clear safety + fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_HOST_TEST 1

#include "dijun_power_off_alarm.h"

#include <dirent.h>
#include <errno.h>
#include <linux/rtc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define PCHECK(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { atomic_fetch_add(&g_fail, 1); fprintf(stderr, "[POA_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

typedef struct {
    pthread_mutex_t mu;
    int64_t rtc_now;
    bool    alarm_enabled;
    int64_t alarm_epoch;
    int     set_calls;
    int     aie_off_calls;
    int     timerfd12_calls;
    int64_t last_timerfd12_epoch;
    bool    inject_readback_corrupt;
    bool    inject_set_fail;
    bool    inject_aie_off_fail;
    bool    inject_readback_stuck_enabled;
} mock_rtc_t;

static int mock_read_rtc(void *u, int64_t *out)
{
    mock_rtc_t *m = (mock_rtc_t *)u;
    pthread_mutex_lock(&m->mu);
    *out = m->rtc_now;
    pthread_mutex_unlock(&m->mu);
    return DIJUN_POA_OK;
}

static int mock_read_wkalrm(void *u, dijun_poa_hw_alarm_t *out)
{
    mock_rtc_t *m = (mock_rtc_t *)u;
    pthread_mutex_lock(&m->mu);
    out->enabled = m->inject_readback_stuck_enabled ? true : m->alarm_enabled;
    out->pending = false;
    out->epoch_sec = m->inject_readback_corrupt ? (m->alarm_epoch + 999) : m->alarm_epoch;
    pthread_mutex_unlock(&m->mu);
    return DIJUN_POA_OK;
}

static int mock_set_wkalrm(void *u, int64_t wake, bool en)
{
    mock_rtc_t *m = (mock_rtc_t *)u;
    pthread_mutex_lock(&m->mu);
    m->set_calls++;
    if (m->inject_set_fail) {
        pthread_mutex_unlock(&m->mu);
        return DIJUN_POA_ERR_IO;
    }
    m->alarm_enabled = en;
    m->alarm_epoch = en ? wake : 0;
    pthread_mutex_unlock(&m->mu);
    return DIJUN_POA_OK;
}

static int mock_aie_off(void *u)
{
    mock_rtc_t *m = (mock_rtc_t *)u;
    pthread_mutex_lock(&m->mu);
    m->aie_off_calls++;
    if (m->inject_aie_off_fail) {
        pthread_mutex_unlock(&m->mu);
        return DIJUN_POA_ERR_IO;
    }
    m->alarm_enabled = false;
    pthread_mutex_unlock(&m->mu);
    return DIJUN_POA_OK;
}

static int mock_timerfd12(void *u, int64_t wake)
{
    mock_rtc_t *m = (mock_rtc_t *)u;
    pthread_mutex_lock(&m->mu);
    m->timerfd12_calls++;
    m->last_timerfd12_epoch = wake;
    pthread_mutex_unlock(&m->mu);
    return DIJUN_POA_OK;
}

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

static void rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[512];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        rm_tree(c);
    }
    closedir(d);
    (void)rmdir(path);
}

static void init_mock_cfg(dijun_poa_config_t *cfg, mock_rtc_t *m, const char *sr)
{
    dijun_poa_config_init_default(cfg);
    snprintf(cfg->sysroot, sizeof(cfg->sysroot), "%s", sr);
    cfg->ops.read_rtc_time = mock_read_rtc;
    cfg->ops.read_wkalrm = mock_read_wkalrm;
    cfg->ops.set_wkalrm = mock_set_wkalrm;
    cfg->ops.aie_off = mock_aie_off;
    cfg->ops.timerfd12_arm = mock_timerfd12;
    cfg->ops.user = m;
}

struct tsan_worker_arg {
    dijun_poa_config_t cfg;
    int tid;
};

static void *poa_tsan_worker(void *arg)
{
    struct tsan_worker_arg *a = (struct tsan_worker_arg *)arg;
    for (int i = 0; i < 40; ++i) {
        dijun_poa_state_t wr;
        memset(&wr, 0, sizeof(wr));
        wr.armed = ((i + a->tid) & 1) != 0;
        wr.target_epoch_sec = 1797603600LL + i * 60 + a->tid;
        wr.wake_epoch_sec = wr.target_epoch_sec - 60LL;
        wr.boot_lead_sec = 60LL;
        wr.updated_rtc_sec = 1797600000LL;
        int wrc = dijun_poa_save_state(&a->cfg, &wr);
        PCHECK(wrc == DIJUN_POA_OK, "tsan concurrent dijun_poa_save_state succeeds without tmp race");

        dijun_poa_state_t rd;
        int lrc = dijun_poa_load_state(&a->cfg, &rd);
        PCHECK(lrc == DIJUN_POA_OK, "tsan concurrent dijun_poa_load_state sees complete atomic state");

        dijun_poa_status_t st;
        (void)dijun_poa_get_status(&a->cfg, &st);
        int64_t w = 0;
        int rc = dijun_poa_validate_target(1797600000LL, 1797603600LL + i * 60 + a->tid,
                                           60, 60, DIJUN_POA_DEFAULT_HORIZON_SEC, &w);
        PCHECK(rc == DIJUN_POA_OK && w == 1797603540LL + i * 60 + a->tid, "tsan validate_target");
    }
    return NULL;
}

/* ---------- [P2-1] Low-level /dev/rtc0 fd-transaction & -EBUSY retry fake ---------- */
typedef struct {
    int open_calls;
    int close_calls;
    int active_fds;
    int sleep_calls;
    int ebusy_remaining;
    int open_eintr_remaining;
    int ioctl_eintr_remaining;
    int ioctl_rd_time_calls;
    int ioctl_wkalm_set_calls;
    int ioctl_wkalm_rd_calls;
    int ioctl_aie_off_calls;
    int64_t rtc_now;
    bool hw_en;
    int64_t hw_epoch;
    bool corrupt_rd;
} fd_fake_rtc_t;

static fd_fake_rtc_t g_fd_fake;

static void fd_fake_epoch_to_rtm(int64_t ep, struct rtc_time *rtm)
{
    time_t tt = (time_t)ep;
    struct tm t;
    memset(&t, 0, sizeof(t));
    gmtime_r(&tt, &t);
    memset(rtm, 0, sizeof(*rtm));
    rtm->tm_sec = t.tm_sec;
    rtm->tm_min = t.tm_min;
    rtm->tm_hour = t.tm_hour;
    rtm->tm_mday = t.tm_mday;
    rtm->tm_mon = t.tm_mon;
    rtm->tm_year = t.tm_year;
}

static int64_t fd_fake_rtm_to_epoch(const struct rtc_time *rtm)
{
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_sec = rtm->tm_sec;
    t.tm_min = rtm->tm_min;
    t.tm_hour = rtm->tm_hour;
    t.tm_mday = rtm->tm_mday;
    t.tm_mon = rtm->tm_mon;
    t.tm_year = rtm->tm_year;
    return (int64_t)timegm(&t);
}

static int fake_rtc_open(const char *path, int flags)
{
    (void)path; (void)flags;
    g_fd_fake.open_calls++;
    if (g_fd_fake.open_eintr_remaining > 0) {
        g_fd_fake.open_eintr_remaining--;
        errno = EINTR;
        return -1;
    }
    if (g_fd_fake.ebusy_remaining > 0) {
        g_fd_fake.ebusy_remaining--;
        errno = EBUSY;
        return -1;
    }
    g_fd_fake.active_fds++;
    return 77;
}

static int fake_rtc_ioctl(int fd, unsigned long req, void *arg)
{
    if (fd != 77) {
        errno = EBADF;
        return -1;
    }
    if (g_fd_fake.ioctl_eintr_remaining > 0) {
        g_fd_fake.ioctl_eintr_remaining--;
        errno = EINTR;
        return -1;
    }
    if (req == (unsigned long)RTC_RD_TIME) {
        g_fd_fake.ioctl_rd_time_calls++;
        fd_fake_epoch_to_rtm(g_fd_fake.rtc_now, (struct rtc_time *)arg);
        return 0;
    }
    if (req == (unsigned long)RTC_WKALM_SET) {
        struct rtc_wkalrm *w = (struct rtc_wkalrm *)arg;
        g_fd_fake.ioctl_wkalm_set_calls++;
        g_fd_fake.hw_en = (w->enabled != 0U);
        g_fd_fake.hw_epoch = w->enabled ? fd_fake_rtm_to_epoch(&w->time) : 0;
        return 0;
    }
    if (req == (unsigned long)RTC_WKALM_RD) {
        struct rtc_wkalrm *w = (struct rtc_wkalrm *)arg;
        g_fd_fake.ioctl_wkalm_rd_calls++;
        memset(w, 0, sizeof(*w));
        w->enabled = g_fd_fake.hw_en ? 1U : 0U;
        if (g_fd_fake.hw_en) {
            fd_fake_epoch_to_rtm(g_fd_fake.corrupt_rd ? (g_fd_fake.hw_epoch + 123) : g_fd_fake.hw_epoch, &w->time);
        }
        return 0;
    }
    if (req == (unsigned long)RTC_AIE_OFF) {
        g_fd_fake.ioctl_aie_off_calls++;
        g_fd_fake.hw_en = false;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static int fake_rtc_close(int fd)
{
    if (fd != 77) {
        errno = EBADF;
        return -1;
    }
    g_fd_fake.close_calls++;
    g_fd_fake.active_fds--;
    return 0;
}

static void fake_rtc_sleep_ns(long ns)
{
    (void)ns;
    g_fd_fake.sleep_calls++;
}

static void test_single_fd_txn_and_ebusy_retry(const char *sr)
{
    dijun_poa_test_fd_hooks_t hooks = {
        .open_fn = fake_rtc_open,
        .ioctl_fn = fake_rtc_ioctl,
        .close_fn = fake_rtc_close,
        .sleep_ns_fn = fake_rtc_sleep_ns,
    };
    dijun_poa_set_test_fd_hooks(&hooks);

    dijun_poa_config_t dcfg;
    dijun_poa_config_init_default(&dcfg);
    snprintf(dcfg.sysroot, sizeof(dcfg.sysroot), "%s", sr);
    dcfg.boot_lead_sec = 60LL;
    dcfg.use_timerfd12 = true; /* ops.timerfd12_arm == NULL: must NOT do short-lived timerfd_create+close */

    /* 9a. Single-fd transaction: dijun_poa_set performs RTC_RD_TIME + RTC_WKALM_SET + RTC_WKALM_RD on 1 open/1 close */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    dijun_poa_state_t st;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_OK,
           "P2-1 single-fd dijun_poa_set succeeds");
    PCHECK(g_fd_fake.open_calls == 1 && g_fd_fake.close_calls == 1 && g_fd_fake.active_fds == 0,
           "P2-1 dijun_poa_set reuses 1 single /dev/rtc0 fd (exact 1 open, 1 close)");
    PCHECK(g_fd_fake.ioctl_rd_time_calls == 1 && g_fd_fake.ioctl_wkalm_set_calls == 1 &&
           g_fd_fake.ioctl_wkalm_rd_calls == 1 && g_fd_fake.hw_en &&
           g_fd_fake.hw_epoch == g_fd_fake.rtc_now + 3540,
           "P2-1 single-fd transaction executed all 3 ioctls cleanly");

    /* 9b. Rollback on readback mismatch ALSO stays inside the same 1 open/1 close transaction */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.corrupt_rd = true;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_ERR_VERIFY,
           "P2-1 readback mismatch fails with ERR_VERIFY");
    PCHECK(g_fd_fake.open_calls == 1 && g_fd_fake.close_calls == 1 && g_fd_fake.active_fds == 0 &&
           g_fd_fake.ioctl_wkalm_set_calls == 2 && g_fd_fake.ioctl_aie_off_calls == 1 && !g_fd_fake.hw_en,
           "P2-1 rollback disarm executes on same single fd with 0 FD leak");

    /* 9c. Transient -EBUSY (3 retries) recovers cleanly after backoff sleeps */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.ebusy_remaining = 3;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_OK,
           "P2-1 transient -EBUSY recovers after 3 backoff retries");
    PCHECK(g_fd_fake.open_calls == 4 && g_fd_fake.sleep_calls == 3 &&
           g_fd_fake.close_calls == 1 && g_fd_fake.active_fds == 0,
           "P2-1 transient -EBUSY retried 3x with sleep and held 1 fd for full txn");

    /* 9d. Persistent -EBUSY exhausts 5 retries and returns DIJUN_POA_ERR_BUSY with 0 FD leak */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.ebusy_remaining = 99;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_ERR_BUSY,
           "P2-1 persistent -EBUSY returns DIJUN_POA_ERR_BUSY");
    PCHECK(g_fd_fake.open_calls == 6 && g_fd_fake.sleep_calls == 5 &&
           g_fd_fake.close_calls == 0 && g_fd_fake.active_fds == 0,
           "P2-1 persistent -EBUSY retried 5x with 0 FD leak");

    /* 9e. dijun_poa_clear & dijun_poa_get_status & dijun_poa_sync_shutdown each use 1 single fd */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.hw_en = true;
    g_fd_fake.hw_epoch = g_fd_fake.rtc_now + 3540;
    dijun_poa_status_t st_out;
    PCHECK(dijun_poa_get_status(&dcfg, &st_out) == DIJUN_POA_OK &&
           g_fd_fake.open_calls == 1 && g_fd_fake.close_calls == 1,
           "P2-1 get_status uses single fd");
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    bool sa = false;
    int64_t sw = 0;
    PCHECK(dijun_poa_sync_shutdown(&dcfg, &sa, &sw) == DIJUN_POA_OK && sa &&
           g_fd_fake.open_calls == 1 && g_fd_fake.close_calls == 1,
           "P2-1 sync_shutdown uses single fd");
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    PCHECK(dijun_poa_clear(&dcfg) == DIJUN_POA_OK &&
           g_fd_fake.open_calls == 1 && g_fd_fake.close_calls == 1 && !g_fd_fake.hw_en,
           "P2-1 clear uses single fd");

    /* 9f. EINTR retries do NOT consume -EBUSY budget & persistent EINTR returns ERR_IO (not ERR_BUSY) */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.open_eintr_remaining = 3;
    g_fd_fake.ebusy_remaining = 5;
    g_fd_fake.ioctl_eintr_remaining = 2;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_OK &&
           g_fd_fake.open_calls == 9 && g_fd_fake.sleep_calls == 5 &&
           g_fd_fake.close_calls == 1 && g_fd_fake.active_fds == 0,
           "P2-1 EINTR retries do not consume EBUSY budget and ioctl retries EINTR cleanly");

    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.open_eintr_remaining = 99;
    PCHECK(dijun_poa_set(&dcfg, g_fd_fake.rtc_now + 3600, &st) == DIJUN_POA_ERR_IO &&
           g_fd_fake.sleep_calls == 0 && g_fd_fake.active_fds == 0,
           "P2-1 persistent EINTR returns ERR_IO (never misreported as ERR_BUSY)");

    /* 9g. Sticky open_err: persistent -EBUSY in dijun_poa_clear/get_status retries ONCE (6 opens, not 18/12) */
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.ebusy_remaining = 99;
    PCHECK(dijun_poa_clear(&dcfg) == DIJUN_POA_ERR_BUSY &&
           g_fd_fake.open_calls == 6 && g_fd_fake.sleep_calls == 5 && g_fd_fake.active_fds == 0,
           "P2-1 dijun_poa_clear sticky open_err avoids 3x repeated EBUSY storms");

    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    g_fd_fake.rtc_now = 1797600000LL;
    g_fd_fake.ebusy_remaining = 99;
    PCHECK(dijun_poa_get_status(&dcfg, &st_out) == DIJUN_POA_ERR_BUSY &&
           g_fd_fake.open_calls == 6 && g_fd_fake.sleep_calls == 5 && g_fd_fake.active_fds == 0,
           "P2-1 dijun_poa_get_status sticky open_err avoids 2x repeated EBUSY storms");

    dijun_poa_set_test_fd_hooks(NULL);
}

static int g_bad_date_mode = 0;

static int fake_rtc_ioctl_bad_date(int fd, unsigned long req, void *arg)
{
    if (fd == 77 && req == (unsigned long)RTC_RD_TIME) {
        struct rtc_time *rtm = (struct rtc_time *)arg;
        memset(rtm, 0, sizeof(*rtm));
        if (g_bad_date_mode == 1) {
            /* R1 P1-5: impossible date with tm_sec == 60 must be rejected */
            rtm->tm_year = 126; /* 2026 */
            rtm->tm_mon = 1;    /* Feb */
            rtm->tm_mday = 30;  /* impossible date */
            rtm->tm_hour = 0;
            rtm->tm_min = 0;
            rtm->tm_sec = 60;
        } else if (g_bad_date_mode == 2) {
            /* Non-leap year Feb 29 23:59:60 must be rejected */
            rtm->tm_year = 126; /* 2026 */
            rtm->tm_mon = 1;    /* Feb */
            rtm->tm_mday = 29;
            rtm->tm_hour = 23;
            rtm->tm_min = 59;
            rtm->tm_sec = 60;
        } else if (g_bad_date_mode == 3) {
            /* Real UTC leap second 2016-12-31 23:59:60 must be accepted */
            rtm->tm_year = 116; /* 2016 */
            rtm->tm_mon = 11;   /* Dec */
            rtm->tm_mday = 31;
            rtm->tm_hour = 23;
            rtm->tm_min = 59;
            rtm->tm_sec = 60;
        } else {
            rtm->tm_year = 126; /* 2026 */
            rtm->tm_mon = 1;    /* Feb */
            rtm->tm_mday = 30;  /* impossible date */
            rtm->tm_hour = 8;
        }
        return 0;
    }
    return fake_rtc_ioctl(fd, req, arg);
}

static void test_tz_switch_invalid_date_and_cancel_rollback(const char *sr)
{
    /* 1. Timezone switch invariance (UTC <-> Asia/Shanghai <-> America/New_York across DST) */
    const char *orig_tz = getenv("TZ");
    char saved_tz[128];
    saved_tz[0] = '\0';
    bool had_tz = (orig_tz != NULL);
    if (had_tz) {
        snprintf(saved_tz, sizeof(saved_tz), "%s", orig_tz);
    }

    mock_rtc_t m;
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    m.rtc_now = 1793494800LL; /* 2026-11-01 01:00:00 UTC (US DST fall-back day) */
    dijun_poa_config_t cfg;
    init_mock_cfg(&cfg, &m, sr);
    cfg.boot_lead_sec = 60LL;

    setenv("TZ", "Asia/Shanghai", 1);
    tzset();
    dijun_poa_state_t st1;
    const int64_t target = m.rtc_now + 7200LL;
    PCHECK(dijun_poa_set(&cfg, target, &st1) == DIJUN_POA_OK &&
           st1.wake_epoch_sec == target - 60LL && m.alarm_epoch == target - 60LL,
           "B-4 arm under TZ=Asia/Shanghai stores exact UTC wake epoch");

    setenv("TZ", "America/New_York", 1);
    tzset();
    dijun_poa_status_t q_ny;
    PCHECK(dijun_poa_get_status(&cfg, &q_ny) == DIJUN_POA_OK &&
           q_ny.hw_alarm.enabled && q_ny.hw_alarm.epoch_sec == target - 60LL &&
           q_ny.state.wake_epoch_sec == target - 60LL,
           "B-4 TZ switch to America/New_York (DST boundary) has zero epoch drift");

    setenv("TZ", "UTC", 1);
    tzset();
    bool s_armed = false;
    int64_t s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == target - 60LL,
           "B-4 sync-shutdown under TZ=UTC preserves exact wake epoch");

    /* 2. R1 P0-3: Cancel/clear MUST keep armed=1 until BOTH disables succeed & readback confirms off */
    dijun_poa_state_t chk_st;
    m.inject_set_fail = true;
    PCHECK(dijun_poa_clear(&cfg) == DIJUN_POA_ERR_IO && !m.alarm_enabled,
           "B-4 clear propagates ERR_IO on set_wkalrm failure while still issuing aie_off");
    PCHECK(dijun_poa_load_state(&cfg, &chk_st) == DIJUN_POA_OK && chk_st.armed &&
           chk_st.wake_epoch_sec == target - 60LL,
           "R1 P0-3 set_wkalrm fail preserves persisted armed=1 so sync_shutdown retries");
    m.inject_set_fail = false;

    m.alarm_enabled = true;
    m.alarm_epoch = target - 60LL;
    m.inject_aie_off_fail = true;
    PCHECK(dijun_poa_clear(&cfg) == DIJUN_POA_ERR_IO,
           "R1 P0-3 clear propagates ERR_IO on aie_off failure");
    PCHECK(dijun_poa_load_state(&cfg, &chk_st) == DIJUN_POA_OK && chk_st.armed &&
           chk_st.wake_epoch_sec == target - 60LL,
           "R1 P0-3 aie_off fail preserves persisted armed=1");
    m.inject_aie_off_fail = false;

    m.alarm_enabled = true;
    m.alarm_epoch = target - 60LL;
    m.inject_readback_stuck_enabled = true;
    PCHECK(dijun_poa_clear(&cfg) == DIJUN_POA_ERR_VERIFY,
           "R1 P0-3 clear fails closed with ERR_VERIFY when readback still reports enabled=1");
    PCHECK(dijun_poa_load_state(&cfg, &chk_st) == DIJUN_POA_OK && chk_st.armed,
           "R1 P0-3 readback still enabled preserves persisted armed=1");
    m.inject_readback_stuck_enabled = false;

    /* With armed=1 preserved and alarm expired at shutdown, sync_shutdown cleans up HW & clears state */
    m.rtc_now = target + 120LL;
    m.alarm_enabled = true;
    m.alarm_epoch = target - 60LL;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           !s_armed && !m.alarm_enabled,
           "R1 P0-3 preserved armed=1 lets sync_shutdown disarm stale HW alarm on shutdown");
    PCHECK(dijun_poa_load_state(&cfg, &chk_st) == DIJUN_POA_OK && !chk_st.armed,
           "R1 P0-3 sync_shutdown resets persisted armed=0 after disarming expired alarm");

    /* Re-arm & confirm clean clear persists armed=0 only after readback confirms disabled */
    m.rtc_now = 1793494800LL;
    PCHECK(dijun_poa_set(&cfg, target, &st1) == DIJUN_POA_OK && st1.armed,
           "R1 P0-3 re-arm before verified clear");
    PCHECK(dijun_poa_clear(&cfg) == DIJUN_POA_OK && !m.alarm_enabled,
           "B-4 retry clear succeeds cleanly");
    PCHECK(dijun_poa_load_state(&cfg, &chk_st) == DIJUN_POA_OK && !chk_st.armed,
           "R1 P0-3 verified clear persists armed=0");

    /* 3. Impossible RTC calendar dates (incl. tm_sec==60 leap-second bypass) rejected with ERR_RANGE */
    dijun_poa_test_fd_hooks_t bad_hooks = {
        .open_fn = fake_rtc_open,
        .ioctl_fn = fake_rtc_ioctl_bad_date,
        .close_fn = fake_rtc_close,
        .sleep_ns_fn = fake_rtc_sleep_ns,
    };
    memset(&g_fd_fake, 0, sizeof(g_fd_fake));
    dijun_poa_set_test_fd_hooks(&bad_hooks);
    dijun_poa_config_t dcfg;
    dijun_poa_config_init_default(&dcfg);
    snprintf(dcfg.sysroot, sizeof(dcfg.sysroot), "%s", sr);
    int64_t bad_now = 0;
    g_bad_date_mode = 0;
    PCHECK(dijun_poa_read_rtc_time(&dcfg, &bad_now) == DIJUN_POA_ERR_RANGE &&
           g_fd_fake.active_fds == 0,
           "B-4 corrupted RTC calendar date 2026-02-30 rejected with ERR_RANGE (0 FD leak)");
    g_bad_date_mode = 1;
    PCHECK(dijun_poa_read_rtc_time(&dcfg, &bad_now) == DIJUN_POA_ERR_RANGE &&
           g_fd_fake.active_fds == 0,
           "R1 P1-5 impossible date 2026-02-30 00:00:60 rejected with ERR_RANGE");
    g_bad_date_mode = 2;
    PCHECK(dijun_poa_read_rtc_time(&dcfg, &bad_now) == DIJUN_POA_ERR_RANGE &&
           g_fd_fake.active_fds == 0,
           "R1 P1-5 non-leap date 2026-02-29 23:59:60 rejected with ERR_RANGE");
    g_bad_date_mode = 3;
    int64_t leap_now = 0;
    PCHECK(dijun_poa_read_rtc_time(&dcfg, &leap_now) == DIJUN_POA_OK &&
           leap_now == 1483228800LL && g_fd_fake.active_fds == 0,
           "R1 P1-5 genuine leap second 2016-12-31 23:59:60 accepted as 1483228800");
    g_bad_date_mode = 0;
    dijun_poa_set_test_fd_hooks(NULL);

    if (had_tz) {
        setenv("TZ", saved_tz, 1);
    } else {
        unsetenv("TZ");
    }
    tzset();
    pthread_mutex_destroy(&m.mu);
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/poa_XXXXXX", base);
    char *sr = mkdtemp(tmpl);
    PCHECK(sr != NULL, "mkdtemp poa sysroot");
    if (!sr) return 1;

    int fd0 = count_fds();

    /* 1. Strict parser boundary tests */
    int64_t val = -1;
    PCHECK(!dijun_poa_parse_epoch_strict("", &val), "reject empty string");
    PCHECK(!dijun_poa_parse_epoch_strict("-100", &val), "reject negative");
    PCHECK(!dijun_poa_parse_epoch_strict("+100", &val), "reject plus sign");
    PCHECK(!dijun_poa_parse_epoch_strict("1797600000abc", &val), "reject trailing alpha");
    PCHECK(!dijun_poa_parse_epoch_strict("1797600000\n", &val), "reject trailing newline");
    PCHECK(!dijun_poa_parse_epoch_strict("99999999999999999999999", &val), "reject u64 overflow");
    PCHECK(dijun_poa_parse_epoch_strict("0", &val) && val == 0, "parse 0");
    PCHECK(dijun_poa_parse_epoch_strict("1797603600", &val) && val == 1797603600LL, "parse valid epoch");

    mock_rtc_t m;
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    m.rtc_now = 1797600000LL; /* 2026-12-18 */

    dijun_poa_config_t cfg;
    init_mock_cfg(&cfg, &m, sr);
    cfg.boot_lead_sec = 60LL;
    cfg.use_timerfd12 = true;

    /* 2. Past / too-soon / >U32_MAX / >horizon rejection */
    dijun_poa_state_t st;
    PCHECK(dijun_poa_set(&cfg, m.rtc_now - 10, &st) == DIJUN_POA_ERR_PAST, "reject past epoch");
    PCHECK(dijun_poa_set(&cfg, m.rtc_now, &st) == DIJUN_POA_ERR_PAST, "reject equal epoch");
    PCHECK(dijun_poa_set(&cfg, m.rtc_now + 90, &st) == DIJUN_POA_ERR_PAST,
           "reject wake < rtc_now + min_lead when boot_lead=60 (wake=now+30 < now+60)");
    PCHECK(dijun_poa_set(&cfg, DIJUN_POA_HW_MAX_EPOCH + 1LL, &st) == DIJUN_POA_ERR_RANGE,
           "reject > UINT32_MAX hardware limit");
    /* 0xFFFFFFFF (ALARM_DEFAULT_VALUE sentinel) MUST be rejected, while 0xFFFFFFFE is valid */
    int64_t edge_wake = 0;
    PCHECK(dijun_poa_validate_target(DIJUN_POA_HW_MAX_EPOCH - 3600LL, DIJUN_POA_HW_MAX_EPOCH,
                                     0, 60, DIJUN_POA_DEFAULT_HORIZON_SEC, &edge_wake) == DIJUN_POA_ERR_RANGE,
           "reject wake_sec == 0xFFFFFFFF (PMIC disabled sentinel)");
    PCHECK(dijun_poa_validate_target(DIJUN_POA_HW_MAX_EPOCH - 3600LL, DIJUN_POA_HW_MAX_EPOCH - 1LL,
                                     0, 60, DIJUN_POA_DEFAULT_HORIZON_SEC, &edge_wake) == DIJUN_POA_OK &&
           edge_wake == DIJUN_POA_HW_MAX_EPOCH - 1LL,
           "accept wake_sec == 0xFFFFFFFE (max valid 32-bit PMIC wake epoch)");
    PCHECK(dijun_poa_set(&cfg, m.rtc_now + DIJUN_POA_DEFAULT_HORIZON_SEC + 3600, &st) == DIJUN_POA_ERR_RANGE,
           "reject > 1-year horizon");
    PCHECK(dijun_poa_set(&cfg, 0, &st) == DIJUN_POA_ERR_RANGE, "reject 0 in set()");
    PCHECK(!m.alarm_enabled && m.set_calls == 0, "zero RTC writes on rejected inputs");

    /* 3. Valid set -> programs wake = target - boot_lead, verifies readback, syncs timerfd12 & persists */
    const int64_t target = m.rtc_now + 3600;
    PCHECK(dijun_poa_set(&cfg, target, &st) == DIJUN_POA_OK, "valid set succeeds");
    PCHECK(st.armed && st.target_epoch_sec == target && st.wake_epoch_sec == target - 60,
           "state reflects target & boot_lead pre-wake");
    PCHECK(m.alarm_enabled && m.alarm_epoch == target - 60, "mock RTC armed with pre-wake epoch");
    PCHECK(m.timerfd12_calls == 1 && m.last_timerfd12_epoch == target - 60, "timerfd12 synced");

    dijun_poa_status_t status;
    PCHECK(dijun_poa_get_status(&cfg, &status) == DIJUN_POA_OK &&
           status.hw_readable && status.hw_alarm.enabled && status.hw_alarm.epoch_sec == target - 60 &&
           status.state_present && status.state.armed && status.state.target_epoch_sec == target,
           "get_status matches armed hardware & persisted state");

    /* 4. Hardware readback mismatch triggers Fail-Closed rollback disarm (including timerfd12!) */
    m.inject_readback_corrupt = true;
    PCHECK(dijun_poa_set(&cfg, target + 600, &st) == DIJUN_POA_ERR_VERIFY,
           "corrupt readback returns DIJUN_POA_ERR_VERIFY");
    PCHECK(!m.alarm_enabled && m.aie_off_calls >= 1 && m.last_timerfd12_epoch == 0,
           "readback mismatch auto-disarms RTC AND timerfd12");
    m.inject_readback_corrupt = false;

    /* 5. apply-param: valid arms, 0 clears, bad string rejected */
    PCHECK(dijun_poa_apply_param(&cfg, "not_a_number", &st) == DIJUN_POA_ERR_ARG, "apply-param bad string");
    char tbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%lld", (long long)(m.rtc_now + 7200));
    PCHECK(dijun_poa_apply_param(&cfg, tbuf, &st) == DIJUN_POA_OK && st.armed && m.alarm_enabled,
           "apply-param valid epoch arms");
    PCHECK(dijun_poa_apply_param(&cfg, "0", &st) == DIJUN_POA_OK && !st.armed && !m.alarm_enabled,
           "apply-param 0 clears");

    /* 6. sync-shutdown: active future alarm re-committed; expired alarm auto-disarmed */
    PCHECK(dijun_poa_set(&cfg, m.rtc_now + 1800, &st) == DIJUN_POA_OK, "arm before shutdown");
    m.alarm_enabled = false; /* Simulate cleared volatile hw reg before shutdown sync */
    bool s_armed = false;
    int64_t s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == m.rtc_now + 1740 && m.alarm_enabled,
           "sync-shutdown re-commits valid pending alarm");

    /* Advance RTC past alarm -> sync-shutdown MUST disarm so phone never phantom-boots */
    m.rtc_now += 2000;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           !s_armed && !m.alarm_enabled,
           "sync-shutdown auto-disarms expired stale alarm");

    /* 6b. CRITICAL: HarmonyOS time_service arms CLOCK_POWEROFF_ALARM (12) directly in /dev/rtc0
     * without writing power_off_alarm.state. sync-shutdown MUST preserve a valid future HW alarm! */
    char st_path[512];
    snprintf(st_path, sizeof(st_path), "%s%s", sr, DIJUN_POA_DEFAULT_STATE_REL);
    (void)unlink(st_path);
    m.alarm_enabled = true;
    m.alarm_epoch = m.rtc_now + 1200;
    s_armed = false;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == m.rtc_now + 1200 && m.alarm_enabled,
           "sync-shutdown PRESERVES external CLOCK_POWEROFF_ALARM when state file absent");

    /* 6c. Missing state file + EXPIRED HW alarm -> MUST disarm so device never phantom-boots */
    m.alarm_enabled = true;
    m.alarm_epoch = m.rtc_now - 30;
    s_armed = true;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           !s_armed && !m.alarm_enabled,
           "sync-shutdown disarms expired external HW alarm when state file absent");

    /* 6d. Missing state file + 0xffffffff stale sentinel -> MUST disarm */
    (void)unlink(st_path);
    m.alarm_enabled = true;
    m.alarm_epoch = (int64_t)0xFFFFFFFFULL;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           !s_armed && !m.alarm_enabled,
           "sync-shutdown disarms 0xffffffff stale HW sentinel");

    /* 6e. Stale expired state file (armed=1) + NEW distinct valid future external HW alarm ->
     * MUST preserve external HW alarm and clear only the stale state file. */
    PCHECK(dijun_poa_set(&cfg, m.rtc_now + 600, &st) == DIJUN_POA_OK, "arm state for 6e");
    m.rtc_now += 900; /* persisted state is now expired */
    const int64_t ext_new_epoch = m.rtc_now + 1500;
    m.alarm_enabled = true;
    m.alarm_epoch = ext_new_epoch; /* HarmonyOS time_service wrote a fresh future RTC alarm */
    int prev_set_calls = m.set_calls;
    int prev_aie_calls = m.aie_off_calls;
    s_armed = false;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == ext_new_epoch &&
           m.alarm_enabled && m.alarm_epoch == ext_new_epoch &&
           m.set_calls == prev_set_calls && m.aie_off_calls == prev_aie_calls,
           "sync-shutdown preserves distinct future external HW alarm despite expired state file");
    dijun_poa_state_t cleared_st;
    PCHECK(dijun_poa_load_state(&cfg, &cleared_st) == DIJUN_POA_OK && !cleared_st.armed,
           "sync-shutdown clears stale state file while preserving external HW alarm");

    /* 6f. Invalid persisted state (target > horizon) where HW equals stale state.wake_epoch_sec ->
     * MUST disarm (do NOT preserve alarm matching invalid state value). */
    dijun_poa_state_t bad_st;
    memset(&bad_st, 0, sizeof(bad_st));
    bad_st.armed = true;
    bad_st.target_epoch_sec = m.rtc_now + DIJUN_POA_DEFAULT_HORIZON_SEC + 7200;
    bad_st.wake_epoch_sec = m.rtc_now + 2400;
    bad_st.boot_lead_sec = 60;
    bad_st.updated_rtc_sec = m.rtc_now;
    PCHECK(dijun_poa_save_state(&cfg, &bad_st) == DIJUN_POA_OK, "save invalid-horizon state for 6f");
    m.alarm_enabled = true;
    m.alarm_epoch = bad_st.wake_epoch_sec;
    s_armed = true;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           !s_armed && !m.alarm_enabled,
           "sync-shutdown disarms HW alarm matching invalid persisted wake_epoch_sec");

    /* 6g. Valid future persisted state + STRICTLY EARLIER valid future external HW alarm ->
     * MUST preserve earlier HW alarm and NOT overwrite with later wake_sec. */
    const int64_t later_target = m.rtc_now + 3600;
    PCHECK(dijun_poa_set(&cfg, later_target, &st) == DIJUN_POA_OK, "arm later state for 6g");
    const int64_t earlier_hw = m.rtc_now + 900;
    m.alarm_enabled = true;
    m.alarm_epoch = earlier_hw;
    prev_set_calls = m.set_calls;
    s_armed = false;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == earlier_hw &&
           m.alarm_enabled && m.alarm_epoch == earlier_hw &&
           m.set_calls == prev_set_calls,
           "sync-shutdown preserves strictly earlier valid external HW alarm");
    dijun_poa_state_t kept_st;
    PCHECK(dijun_poa_load_state(&cfg, &kept_st) == DIJUN_POA_OK &&
           kept_st.armed && kept_st.target_epoch_sec == later_target,
           "sync-shutdown keeps valid future state file intact when preserving earlier HW alarm");

    /* 6h. Valid future persisted state + STRICTLY LATER external HW alarm ->
     * MUST program earlier persisted wake_sec. */
    m.alarm_enabled = true;
    m.alarm_epoch = later_target + 3600;
    s_armed = false;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == later_target - 60 &&
           m.alarm_enabled && m.alarm_epoch == later_target - 60,
           "sync-shutdown overwrites later external HW alarm with earlier persisted wake_sec");

    /* 6i. Valid future persisted state + EXPIRED HW alarm (< rtc_now + 10) ->
     * MUST NOT treat expired HW alarm as earlier valid alarm; MUST program persisted wake_sec. */
    m.alarm_enabled = true;
    m.alarm_epoch = m.rtc_now - 20;
    s_armed = false;
    s_wake = 0;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
           s_armed && s_wake == later_target - 60 &&
           m.alarm_enabled && m.alarm_epoch == later_target - 60,
           "sync-shutdown ignores expired HW alarm and programs valid persisted wake_sec");

    /* 6j. sync-shutdown readback verify mismatch MUST also disarm timerfd12 */
    m.alarm_enabled = false;
    m.inject_readback_corrupt = true;
    PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_ERR_VERIFY &&
           !s_armed && !m.alarm_enabled && m.last_timerfd12_epoch == 0,
           "sync-shutdown verify mismatch disarms RTC AND timerfd12");
    m.inject_readback_corrupt = false;

    /* 6k. Read-only /data during shutdown + expired state + valid external HW alarm ->
     * MUST preserve external HW alarm and return DIJUN_POA_OK; read-only /data during
     * dijun_poa_set() MUST fail with DIJUN_POA_ERR_IO and roll back RTC + timerfd12. */
    char ro_dir[512];
    snprintf(ro_dir, sizeof(ro_dir), "%s/data/vendor/dijun", sr);
    PCHECK(dijun_poa_set(&cfg, m.rtc_now + 600, &st) == DIJUN_POA_OK, "arm state before RO test");
    m.rtc_now += 900; /* expire persisted state */
    const int64_t ro_ext_epoch = m.rtc_now + 2400;
    m.alarm_enabled = true;
    m.alarm_epoch = ro_ext_epoch;
    if (geteuid() != 0) {
        PCHECK(chmod(ro_dir, 0555) == 0, "make state dir read-only (0555)");
        s_armed = false;
        s_wake = 0;
        PCHECK(dijun_poa_sync_shutdown(&cfg, &s_armed, &s_wake) == DIJUN_POA_OK &&
               s_armed && s_wake == ro_ext_epoch && m.alarm_enabled && m.alarm_epoch == ro_ext_epoch,
               "RO state dir during shutdown still preserves distinct external HW alarm");
        PCHECK(dijun_poa_set(&cfg, m.rtc_now + 3600, &st) == DIJUN_POA_ERR_IO &&
               !m.alarm_enabled && m.last_timerfd12_epoch == 0,
               "RO state dir during dijun_poa_set fails IO and rolls back RTC + timerfd12");
        PCHECK(chmod(ro_dir, 0750) == 0, "restore state dir mode (0750)");
    }

    /* 7. Symlink & corrupt/truncated state file attacks -> Fail-Closed */
    (void)unlink(st_path);
    PCHECK(symlink("/etc/passwd", st_path) == 0, "plant symlink attack on state file");
    PCHECK(dijun_poa_load_state(&cfg, &st) != DIJUN_POA_OK, "O_NOFOLLOW rejects symlink state file");
    (void)unlink(st_path);

    {
        static const char *kCorruptStates[] = {
            "armed=1\ntarget_epoch=garbage\nwake_epoch=1797603600\n",
            "armed=1\n",
            "armed=2\ntarget_epoch=1797603600\nwake_epoch=1797603540\n",
            "armed=1\ntarget_epoch=1797603600\nunknown_key=1\n",
        };
        for (size_t ci = 0; ci < sizeof(kCorruptStates) / sizeof(kCorruptStates[0]); ++ci) {
            FILE *cf = fopen(st_path, "wb");
            PCHECK(cf != NULL, "write corrupt state fixture");
            if (cf) {
                fputs(kCorruptStates[ci], cf);
                fclose(cf);
            }
            dijun_poa_state_t bad_load;
            PCHECK(dijun_poa_load_state(&cfg, &bad_load) == DIJUN_POA_ERR_IO && !bad_load.armed,
                   "corrupt/truncated state file rejected fail-closed");
        }
        (void)unlink(st_path);
    }

    /* 8. TSan concurrency check (concurrent save_state/load_state/get_status/validate_target) */
    pthread_t th[4];
    struct tsan_worker_arg wargs[4];
    for (int t = 0; t < 4; ++t) {
        wargs[t].cfg = cfg;
        wargs[t].tid = t;
        pthread_create(&th[t], NULL, poa_tsan_worker, &wargs[t]);
    }
    for (int t = 0; t < 4; ++t) pthread_join(th[t], NULL);
    /* Verify zero leftover .tmp.* files after concurrent save_state storm */
    char st_dir[512];
    snprintf(st_dir, sizeof(st_dir), "%s/data/vendor/dijun", sr);
    int leftover_tmp = 0;
    DIR *sd = opendir(st_dir);
    if (sd) {
        struct dirent *de;
        while ((de = readdir(sd)) != NULL) {
            if (strstr(de->d_name, ".tmp.") != NULL) leftover_tmp++;
        }
        closedir(sd);
    }
    PCHECK(leftover_tmp == 0, "zero leftover .tmp.* files after concurrent save_state");

    /* 9. [P2-1] Single-fd /dev/rtc0 transaction, -EBUSY backoff retry & no short-lived timerfd12 */
    test_single_fd_txn_and_ebusy_retry(sr);

    /* 10. [Wave P1 B-4] Timezone switch invariance, invalid RTC date rejection & clear error rollback */
    test_tz_switch_invalid_date_and_cancel_rollback(sr);

    int fd1 = count_fds();
    PCHECK(fd1 == fd0, "zero FD leak");
    pthread_mutex_destroy(&m.mu);
    rm_tree(sr);

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("WAVE_H1B_POWER_OFF_ALARM_SUMMARY pass=%d fail=%d fd=%d->%d\n", p, f, fd0, fd1);
    return f == 0 ? 0 : 1;
}
