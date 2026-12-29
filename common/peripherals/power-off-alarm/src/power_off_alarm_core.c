/* SPDX-License-Identifier: Apache-2.0
 * power_off_alarm_core.c - Pure OHOS musl C11 hardware RTC power-off alarm core.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_power_off_alarm.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/rtc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define POA_RTC_OPEN_MAX_RETRIES  5
#define POA_RTC_EINTR_MAX_RETRIES 16
#define POA_RTC_RETRY_DELAY_NS    (20L * 1000L * 1000L) /* 20ms backoff on -EBUSY */

#ifdef DIJUN_HOST_TEST
static dijun_poa_test_fd_hooks_t g_poa_fd_hooks = { NULL, NULL, NULL, NULL };

void dijun_poa_set_test_fd_hooks(const dijun_poa_test_fd_hooks_t *hooks)
{
    if (hooks) {
        g_poa_fd_hooks = *hooks;
    } else {
        memset(&g_poa_fd_hooks, 0, sizeof(g_poa_fd_hooks));
    }
}

static int poa_sys_open(const char *path, int flags)
{
    if (g_poa_fd_hooks.open_fn) {
        return g_poa_fd_hooks.open_fn(path, flags);
    }
    return open(path, flags);
}

static int poa_sys_ioctl(int fd, unsigned long req, void *arg)
{
    if (g_poa_fd_hooks.ioctl_fn) {
        return g_poa_fd_hooks.ioctl_fn(fd, req, arg);
    }
    return ioctl(fd, req, arg);
}

static int poa_sys_close(int fd)
{
    if (g_poa_fd_hooks.close_fn) {
        return g_poa_fd_hooks.close_fn(fd);
    }
    return close(fd);
}

static void poa_sys_sleep_ns(long ns)
{
    if (g_poa_fd_hooks.sleep_ns_fn) {
        g_poa_fd_hooks.sleep_ns_fn(ns);
        return;
    }
    struct timespec ts = { .tv_sec = 0, .tv_nsec = ns };
    (void)nanosleep(&ts, NULL);
}
#else
static int poa_sys_open(const char *path, int flags)
{
    return open(path, flags);
}

static int poa_sys_ioctl(int fd, unsigned long req, void *arg)
{
    return ioctl(fd, req, arg);
}

static int poa_sys_close(int fd)
{
    return close(fd);
}

static void poa_sys_sleep_ns(long ns)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = ns };
    (void)nanosleep(&ts, NULL);
}
#endif

static int poa_join_path(char *out, size_t cap, const char *sysroot, const char *rel)
{
    if (!out || cap < 2U || !rel || rel[0] != '/') {
        return DIJUN_POA_ERR_ARG;
    }
    if (strstr(rel, "..") != NULL) {
        return DIJUN_POA_ERR_ARG;
    }
    if (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, cap, "%s", rel);
        return (n > 0 && (size_t)n < cap) ? DIJUN_POA_OK : DIJUN_POA_ERR_ARG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1U && sysroot[slen - 1U] == '/') {
        slen--;
    }
    int n = snprintf(out, cap, "%.*s%s", (int)slen, sysroot, rel);
    return (n > 0 && (size_t)n < cap) ? DIJUN_POA_OK : DIJUN_POA_ERR_ARG;
}

static int poa_ensure_parent_dirs(const char *full_path)
{
    char tmp[DIJUN_POA_PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", full_path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return DIJUN_POA_ERR_ARG;
    }
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) {
        return DIJUN_POA_OK;
    }
    *slash = '\0';
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0750) != 0 && errno != EEXIST) {
                return DIJUN_POA_ERR_IO;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0750) != 0 && errno != EEXIST) {
        return DIJUN_POA_ERR_IO;
    }
    return DIJUN_POA_OK;
}

static int poa_rtc_tm_to_epoch(const struct rtc_time *rtm, int64_t *out_sec)
{
    if (!rtm || !out_sec) {
        return DIJUN_POA_ERR_ARG;
    }
    if (rtm->tm_sec < 0 || rtm->tm_sec > 60 ||
        rtm->tm_min < 0 || rtm->tm_min > 59 ||
        rtm->tm_hour < 0 || rtm->tm_hour > 23 ||
        rtm->tm_mday < 1 || rtm->tm_mday > 31 ||
        rtm->tm_mon < 0 || rtm->tm_mon > 11 ||
        rtm->tm_year < 70 || rtm->tm_year > 206) {
        return DIJUN_POA_ERR_RANGE;
    }
    struct tm t;
    memset(&t, 0, sizeof(t));
    int chk_sec = (rtm->tm_sec == 60) ? 59 : rtm->tm_sec;
    t.tm_sec = chk_sec;
    t.tm_min = rtm->tm_min;
    t.tm_hour = rtm->tm_hour;
    t.tm_mday = rtm->tm_mday;
    t.tm_mon = rtm->tm_mon;
    t.tm_year = rtm->tm_year;
    time_t ep = timegm(&t);
    if (ep < 0) {
        return DIJUN_POA_ERR_RANGE;
    }
    /* Reject impossible calendar dates (e.g. 2026-02-30 or 2026-02-30 00:00:60)
     * silently normalized by timegm(); validate leap seconds (tm_sec == 60) via tm_sec = 59. */
    struct tm chk;
    memset(&chk, 0, sizeof(chk));
    if (gmtime_r(&ep, &chk) == NULL ||
        chk.tm_year != rtm->tm_year ||
        chk.tm_mon != rtm->tm_mon ||
        chk.tm_mday != rtm->tm_mday ||
        chk.tm_hour != rtm->tm_hour ||
        chk.tm_min != rtm->tm_min ||
        chk.tm_sec != chk_sec) {
        return DIJUN_POA_ERR_RANGE;
    }
    *out_sec = (int64_t)ep + ((rtm->tm_sec == 60) ? 1LL : 0LL);
    return DIJUN_POA_OK;
}

static int poa_epoch_to_rtc_tm(int64_t epoch_sec, struct rtc_time *out_rtm)
{
    if (!out_rtm || epoch_sec < 0 || epoch_sec >= DIJUN_POA_HW_MAX_EPOCH) {
        return DIJUN_POA_ERR_RANGE;
    }
    time_t tt = (time_t)epoch_sec;
    struct tm t;
    memset(&t, 0, sizeof(t));
    if (gmtime_r(&tt, &t) == NULL) {
        return DIJUN_POA_ERR_RANGE;
    }
    memset(out_rtm, 0, sizeof(*out_rtm));
    out_rtm->tm_sec = t.tm_sec;
    out_rtm->tm_min = t.tm_min;
    out_rtm->tm_hour = t.tm_hour;
    out_rtm->tm_mday = t.tm_mday;
    out_rtm->tm_mon = t.tm_mon;
    out_rtm->tm_year = t.tm_year;
    out_rtm->tm_wday = t.tm_wday;
    out_rtm->tm_yday = t.tm_yday;
    out_rtm->tm_isdst = 0;
    return DIJUN_POA_OK;
}

/* ---------- Single-fd Linux /dev/rtc0 transaction with -EBUSY backoff ---------- */

typedef struct {
    const dijun_poa_config_t *cfg;
    int fd;
    int open_err;
} poa_rtc_txn_t;

static void poa_txn_begin(poa_rtc_txn_t *txn, const dijun_poa_config_t *cfg)
{
    txn->cfg = cfg;
    txn->fd = -1;
    txn->open_err = 0;
}

static void poa_txn_end(poa_rtc_txn_t *txn)
{
    if (txn && txn->fd >= 0) {
        (void)poa_sys_close(txn->fd);
        txn->fd = -1;
    }
}

static int poa_map_open_errno(int neg_err)
{
    if (neg_err == -ENOENT) {
        return DIJUN_POA_ERR_NODEV;
    }
    if (neg_err == -EBUSY) {
        return DIJUN_POA_ERR_BUSY;
    }
    if (neg_err == -EINVAL) {
        return DIJUN_POA_ERR_ARG;
    }
    return DIJUN_POA_ERR_IO;
}

static int default_open_rtc_retry(const dijun_poa_config_t *cfg)
{
    const char *rel = (cfg && cfg->rtc_dev[0] != '\0') ? cfg->rtc_dev : DIJUN_POA_DEFAULT_RTC_PATH;
    char path[DIJUN_POA_PATH_MAX];
    if (poa_join_path(path, sizeof(path), cfg ? cfg->sysroot : "", rel) != DIJUN_POA_OK) {
        return -EINVAL;
    }
    int ebusy_retries = 0;
    int eintr_retries = 0;
    for (;;) {
        errno = 0;
        int fd = poa_sys_open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            return fd;
        }
        int err = (errno > 0) ? errno : EIO;
        if (err == EINTR) {
            if (eintr_retries < POA_RTC_EINTR_MAX_RETRIES) {
                eintr_retries++;
                continue;
            }
            return -EINTR;
        }
        if (err == EBUSY && ebusy_retries < POA_RTC_OPEN_MAX_RETRIES) {
            ebusy_retries++;
            poa_sys_sleep_ns(POA_RTC_RETRY_DELAY_NS);
            continue;
        }
        return -err;
    }
}

static int poa_txn_ensure_fd(poa_rtc_txn_t *txn)
{
    if (txn->fd >= 0) {
        return txn->fd;
    }
    if (txn->open_err < 0) {
        return txn->open_err;
    }
    int fd = default_open_rtc_retry(txn->cfg);
    if (fd < 0) {
        txn->open_err = fd;
        return fd;
    }
    txn->fd = fd;
    return fd;
}

static int poa_ioctl_retry(int fd, unsigned long req, void *arg)
{
    for (int i = 0; i <= POA_RTC_EINTR_MAX_RETRIES; ++i) {
        errno = 0;
        if (poa_sys_ioctl(fd, req, arg) == 0) {
            return DIJUN_POA_OK;
        }
        int err = (errno > 0) ? errno : EIO;
        if (err == EINTR && i < POA_RTC_EINTR_MAX_RETRIES) {
            continue;
        }
        return (err == EBUSY) ? DIJUN_POA_ERR_BUSY : DIJUN_POA_ERR_IO;
    }
    return DIJUN_POA_ERR_IO;
}

static int default_read_rtc_time_txn(poa_rtc_txn_t *txn, int64_t *out_rtc_sec)
{
    int fd = poa_txn_ensure_fd(txn);
    if (fd < 0) {
        return poa_map_open_errno(fd);
    }
    struct rtc_time rtm;
    memset(&rtm, 0, sizeof(rtm));
    int rc = poa_ioctl_retry(fd, RTC_RD_TIME, &rtm);
    if (rc != DIJUN_POA_OK) {
        return rc;
    }
    return poa_rtc_tm_to_epoch(&rtm, out_rtc_sec);
}

static int default_read_wkalrm_txn(poa_rtc_txn_t *txn, dijun_poa_hw_alarm_t *out_alarm)
{
    int fd = poa_txn_ensure_fd(txn);
    if (fd < 0) {
        return poa_map_open_errno(fd);
    }
    struct rtc_wkalrm wka;
    memset(&wka, 0, sizeof(wka));
    int rc = poa_ioctl_retry(fd, RTC_WKALM_RD, &wka);
    if (rc != DIJUN_POA_OK) {
        return rc;
    }
    int64_t ep = 0;
    if (wka.enabled != 0U) {
        int trc = poa_rtc_tm_to_epoch(&wka.time, &ep);
        if (trc != DIJUN_POA_OK) {
            ep = 0;
        }
    }
    out_alarm->enabled = (wka.enabled != 0U);
    out_alarm->pending = (wka.pending != 0U);
    out_alarm->epoch_sec = ep;
    return DIJUN_POA_OK;
}

static int default_set_wkalrm_txn(poa_rtc_txn_t *txn, int64_t wake_epoch_sec, bool enabled)
{
    struct rtc_wkalrm wka;
    memset(&wka, 0, sizeof(wka));
    wka.enabled = enabled ? 1U : 0U;
    wka.pending = 0U;
    if (enabled) {
        int trc = poa_epoch_to_rtc_tm(wake_epoch_sec, &wka.time);
        if (trc != DIJUN_POA_OK) {
            return trc;
        }
    } else {
        /* Exact stock vendor.xring.hardware.alarm-impl.so cancelAlarm epoch (1970-01-01 00:00:00) */
        wka.time.tm_mday = 1;
        wka.time.tm_year = 70;
    }
    int fd = poa_txn_ensure_fd(txn);
    if (fd < 0) {
        return poa_map_open_errno(fd);
    }
    return poa_ioctl_retry(fd, RTC_WKALM_SET, &wka);
}

static int default_aie_off_txn(poa_rtc_txn_t *txn)
{
    int fd = poa_txn_ensure_fd(txn);
    if (fd < 0) {
        return poa_map_open_errno(fd);
    }
    return poa_ioctl_retry(fd, RTC_AIE_OFF, NULL);
}

/* Wave H1-B R2 [P2-1]: Short-lived timerfd_create(CLOCK_POWEROFF_ALARM) + close()
 * immediately cancels the kernel alarmtimer inside timerfd_release(). Never perform
 * a misleading open-arm-close in one-shot context; only resident callers supplying
 * cfg->ops.timerfd12_arm may arm CLOCK_POWEROFF_ALARM(12). */
static int default_timerfd12_arm(int64_t wake_epoch_sec)
{
    (void)wake_epoch_sec;
    return DIJUN_POA_ERR_UNSUP;
}

/* ---------- Public API ---------- */

void dijun_poa_config_init_default(dijun_poa_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->rtc_dev, sizeof(cfg->rtc_dev), "%s", DIJUN_POA_DEFAULT_RTC_PATH);
    snprintf(cfg->state_rel, sizeof(cfg->state_rel), "%s", DIJUN_POA_DEFAULT_STATE_REL);
    cfg->min_lead_sec = DIJUN_POA_DEFAULT_MIN_LEAD_SEC;
    cfg->boot_lead_sec = 0LL;
    cfg->max_horizon_sec = DIJUN_POA_DEFAULT_HORIZON_SEC;
    cfg->use_timerfd12 = false;
}

bool dijun_poa_parse_epoch_strict(const char *str, int64_t *out_epoch)
{
    if (!str || !out_epoch || str[0] == '\0') {
        return false;
    }
    size_t len = strlen(str);
    if (len == 0U || len > 19U) {
        return false;
    }
    if (str[0] == '-' || str[0] == '+') {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if (str[i] < '0' || str[i] > '9') {
            return false;
        }
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(str, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v > (unsigned long long)INT64_MAX) {
        return false;
    }
    *out_epoch = (int64_t)v;
    return true;
}

int dijun_poa_validate_target(int64_t rtc_now_sec, int64_t target_epoch_sec,
                              int64_t boot_lead_sec, int64_t min_lead_sec,
                              int64_t max_horizon_sec, int64_t *out_wake_sec)
{
    if (!out_wake_sec) {
        return DIJUN_POA_ERR_ARG;
    }
    if (rtc_now_sec < 0 || rtc_now_sec > DIJUN_POA_HW_MAX_EPOCH) {
        return DIJUN_POA_ERR_RANGE;
    }
    if (target_epoch_sec <= 0 || target_epoch_sec > DIJUN_POA_HW_MAX_EPOCH) {
        return DIJUN_POA_ERR_RANGE;
    }
    if (boot_lead_sec < 0 || boot_lead_sec > DIJUN_POA_MAX_BOOT_LEAD_SEC) {
        return DIJUN_POA_ERR_ARG;
    }
    if (min_lead_sec < 1 || min_lead_sec > 86400LL) {
        return DIJUN_POA_ERR_ARG;
    }
    if (max_horizon_sec < min_lead_sec || max_horizon_sec > (10LL * 366LL * 86400LL)) {
        return DIJUN_POA_ERR_ARG;
    }
    if (target_epoch_sec <= rtc_now_sec) {
        return DIJUN_POA_ERR_PAST;
    }
    int64_t wake_sec = target_epoch_sec - boot_lead_sec;
    if (wake_sec < rtc_now_sec + min_lead_sec) {
        return DIJUN_POA_ERR_PAST;
    }
    /* Reject 0xFFFFFFFF (DIJUN_POA_HW_MAX_EPOCH) since PMIC RTC reserves it as disabled sentinel. */
    if ((wake_sec - rtc_now_sec) > max_horizon_sec || wake_sec >= DIJUN_POA_HW_MAX_EPOCH) {
        return DIJUN_POA_ERR_RANGE;
    }
    *out_wake_sec = wake_sec;
    return DIJUN_POA_OK;
}

static int poa_txn_read_rtc_time(poa_rtc_txn_t *txn, int64_t *out_rtc_sec)
{
    if (txn->cfg->ops.read_rtc_time) {
        return txn->cfg->ops.read_rtc_time(txn->cfg->ops.user, out_rtc_sec);
    }
    return default_read_rtc_time_txn(txn, out_rtc_sec);
}

int dijun_poa_read_rtc_time(const dijun_poa_config_t *cfg, int64_t *out_rtc_sec)
{
    if (!cfg || !out_rtc_sec) {
        return DIJUN_POA_ERR_ARG;
    }
    poa_rtc_txn_t txn;
    poa_txn_begin(&txn, cfg);
    int rc = poa_txn_read_rtc_time(&txn, out_rtc_sec);
    poa_txn_end(&txn);
    return rc;
}

static int poa_txn_read_wkalrm(poa_rtc_txn_t *txn, dijun_poa_hw_alarm_t *out_alarm)
{
    if (txn->cfg->ops.read_wkalrm) {
        return txn->cfg->ops.read_wkalrm(txn->cfg->ops.user, out_alarm);
    }
    return default_read_wkalrm_txn(txn, out_alarm);
}

static int poa_txn_set_wkalrm(poa_rtc_txn_t *txn, int64_t wake_epoch_sec, bool enabled)
{
    if (txn->cfg->ops.set_wkalrm) {
        return txn->cfg->ops.set_wkalrm(txn->cfg->ops.user, wake_epoch_sec, enabled);
    }
    return default_set_wkalrm_txn(txn, wake_epoch_sec, enabled);
}

static int poa_txn_aie_off(poa_rtc_txn_t *txn)
{
    if (txn->cfg->ops.aie_off) {
        return txn->cfg->ops.aie_off(txn->cfg->ops.user);
    }
    return default_aie_off_txn(txn);
}

static int poa_hw_timerfd12_arm(const dijun_poa_config_t *cfg, int64_t wake_epoch_sec)
{
    if (cfg->ops.timerfd12_arm) {
        return cfg->ops.timerfd12_arm(cfg->ops.user, wake_epoch_sec);
    }
    return default_timerfd12_arm(wake_epoch_sec);
}

static int poa_txn_disarm_hw_only(poa_rtc_txn_t *txn)
{
    int rc1 = poa_txn_set_wkalrm(txn, 0, false);
    int rc2 = poa_txn_aie_off(txn);
    if (txn->cfg->use_timerfd12 && txn->cfg->ops.timerfd12_arm != NULL) {
        (void)poa_hw_timerfd12_arm(txn->cfg, 0);
    }
    return (rc1 != DIJUN_POA_OK) ? rc1 : rc2;
}

static uint64_t g_poa_tmp_seq = 0ULL;

static bool poa_hw_alarm_is_valid_future(const dijun_poa_hw_alarm_t *hw,
                                         int64_t rtc_now,
                                         int64_t horizon)
{
    return (hw != NULL &&
            hw->enabled &&
            rtc_now >= 0 &&
            rtc_now <= DIJUN_POA_HW_MAX_EPOCH &&
            hw->epoch_sec > 0 &&
            hw->epoch_sec < DIJUN_POA_HW_MAX_EPOCH &&
            hw->epoch_sec >= rtc_now + DIJUN_POA_SHUTDOWN_MIN_LEAD_SEC &&
            (hw->epoch_sec - rtc_now) <= horizon);
}

int dijun_poa_save_state(const dijun_poa_config_t *cfg, const dijun_poa_state_t *state)
{
    if (!cfg || !state) {
        return DIJUN_POA_ERR_ARG;
    }
    const char *rel = (cfg->state_rel[0] != '\0') ? cfg->state_rel : DIJUN_POA_DEFAULT_STATE_REL;
    char full_path[DIJUN_POA_PATH_MAX];
    char tmp_path[DIJUN_POA_PATH_MAX + 64U];
    if (poa_join_path(full_path, sizeof(full_path), cfg->sysroot, rel) != DIJUN_POA_OK) {
        return DIJUN_POA_ERR_ARG;
    }
    if (poa_ensure_parent_dirs(full_path) != DIJUN_POA_OK) {
        return DIJUN_POA_ERR_IO;
    }
    unsigned long long seq =
        (unsigned long long)__atomic_fetch_add(&g_poa_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu", full_path, (long)getpid(), seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return DIJUN_POA_ERR_ARG;
    }

    char body[256];
    int blen = snprintf(body, sizeof(body),
                        "armed=%d\ntarget_epoch=%lld\nwake_epoch=%lld\nboot_lead=%lld\nupdated_rtc=%lld\n",
                        state->armed ? 1 : 0,
                        (long long)state->target_epoch_sec,
                        (long long)state->wake_epoch_sec,
                        (long long)state->boot_lead_sec,
                        (long long)state->updated_rtc_sec);
    if (blen <= 0 || (size_t)blen >= sizeof(body)) {
        return DIJUN_POA_ERR_ARG;
    }

    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (fd < 0) {
        return DIJUN_POA_ERR_IO;
    }
    size_t off = 0U;
    while (off < (size_t)blen) {
        ssize_t w = write(fd, body + off, (size_t)blen - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            (void)unlink(tmp_path);
            return DIJUN_POA_ERR_IO;
        }
    }
    (void)fsync(fd);
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return DIJUN_POA_ERR_IO;
    }
    if (rename(tmp_path, full_path) != 0) {
        (void)unlink(tmp_path);
        return DIJUN_POA_ERR_IO;
    }
    return DIJUN_POA_OK;
}

int dijun_poa_load_state(const dijun_poa_config_t *cfg, dijun_poa_state_t *out_state)
{
    if (!cfg || !out_state) {
        return DIJUN_POA_ERR_ARG;
    }
    memset(out_state, 0, sizeof(*out_state));
    const char *rel = (cfg->state_rel[0] != '\0') ? cfg->state_rel : DIJUN_POA_DEFAULT_STATE_REL;
    char full_path[DIJUN_POA_PATH_MAX];
    if (poa_join_path(full_path, sizeof(full_path), cfg->sysroot, rel) != DIJUN_POA_OK) {
        return DIJUN_POA_ERR_ARG;
    }
    int fd = open(full_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? DIJUN_POA_ERR_NODEV : DIJUN_POA_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 1024) {
        close(fd);
        return DIJUN_POA_ERR_IO;
    }
    char buf[1025];
    size_t got = 0U;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(fd);
            return DIJUN_POA_ERR_IO;
        }
    }
    close(fd);
    buf[got] = '\0';

    bool saw_armed = false;
    bool saw_target = false;
    bool saw_wake = false;
    char *line = buf;
    while (line && *line != '\0') {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (*line == '\0') {
            line = nl ? (nl + 1) : NULL;
            continue;
        }
        int64_t val = 0;
        if (strncmp(line, "armed=", 6U) == 0) {
            if (!dijun_poa_parse_epoch_strict(line + 6U, &val) || (val != 0 && val != 1)) {
                memset(out_state, 0, sizeof(*out_state));
                return DIJUN_POA_ERR_IO;
            }
            out_state->armed = (val == 1);
            saw_armed = true;
        } else if (strncmp(line, "target_epoch=", 13U) == 0) {
            if (!dijun_poa_parse_epoch_strict(line + 13U, &val)) {
                memset(out_state, 0, sizeof(*out_state));
                return DIJUN_POA_ERR_IO;
            }
            out_state->target_epoch_sec = val;
            saw_target = true;
        } else if (strncmp(line, "wake_epoch=", 11U) == 0) {
            if (!dijun_poa_parse_epoch_strict(line + 11U, &val)) {
                memset(out_state, 0, sizeof(*out_state));
                return DIJUN_POA_ERR_IO;
            }
            out_state->wake_epoch_sec = val;
            saw_wake = true;
        } else if (strncmp(line, "boot_lead=", 10U) == 0) {
            if (!dijun_poa_parse_epoch_strict(line + 10U, &val)) {
                memset(out_state, 0, sizeof(*out_state));
                return DIJUN_POA_ERR_IO;
            }
            out_state->boot_lead_sec = val;
        } else if (strncmp(line, "updated_rtc=", 12U) == 0) {
            if (!dijun_poa_parse_epoch_strict(line + 12U, &val)) {
                memset(out_state, 0, sizeof(*out_state));
                return DIJUN_POA_ERR_IO;
            }
            out_state->updated_rtc_sec = val;
        } else {
            memset(out_state, 0, sizeof(*out_state));
            return DIJUN_POA_ERR_IO;
        }
        line = nl ? (nl + 1) : NULL;
    }
    if (!saw_armed || (out_state->armed && (!saw_target || !saw_wake))) {
        memset(out_state, 0, sizeof(*out_state));
        return DIJUN_POA_ERR_IO;
    }
    return DIJUN_POA_OK;
}

int dijun_poa_set(const dijun_poa_config_t *cfg, int64_t target_epoch_sec,
                  dijun_poa_state_t *out_state)
{
    if (!cfg) {
        return DIJUN_POA_ERR_ARG;
    }
    poa_rtc_txn_t txn;
    poa_txn_begin(&txn, cfg);

    int64_t rtc_now = 0;
    int rc = poa_txn_read_rtc_time(&txn, &rtc_now);
    if (rc != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        return rc;
    }
    int64_t min_lead = (cfg->min_lead_sec > 0) ? cfg->min_lead_sec : DIJUN_POA_DEFAULT_MIN_LEAD_SEC;
    int64_t horizon = (cfg->max_horizon_sec > 0) ? cfg->max_horizon_sec : DIJUN_POA_DEFAULT_HORIZON_SEC;
    int64_t wake_sec = 0;
    rc = dijun_poa_validate_target(rtc_now, target_epoch_sec, cfg->boot_lead_sec,
                                   min_lead, horizon, &wake_sec);
    if (rc != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        return rc;
    }

    rc = poa_txn_set_wkalrm(&txn, wake_sec, true);
    if (rc != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        return rc;
    }
    if (cfg->use_timerfd12 && cfg->ops.timerfd12_arm != NULL) {
        /* Resident host hook for HMOS CLOCK_POWEROFF_ALARM(12) */
        (void)poa_hw_timerfd12_arm(cfg, wake_sec);
    }

    /* Hardware readback verification on the SAME /dev/rtc0 fd: confirm enabled==1 and epoch==wake_sec */
    dijun_poa_hw_alarm_t rd;
    memset(&rd, 0, sizeof(rd));
    rc = poa_txn_read_wkalrm(&txn, &rd);
    if (rc != DIJUN_POA_OK || !rd.enabled || rd.epoch_sec != wake_sec) {
        (void)poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        return DIJUN_POA_ERR_VERIFY;
    }

    dijun_poa_state_t st;
    st.armed = true;
    st.target_epoch_sec = target_epoch_sec;
    st.wake_epoch_sec = wake_sec;
    st.boot_lead_sec = cfg->boot_lead_sec;
    st.updated_rtc_sec = rtc_now;

    rc = dijun_poa_save_state(cfg, &st);
    if (rc != DIJUN_POA_OK) {
        (void)poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        return rc;
    }
    poa_txn_end(&txn);
    if (out_state) {
        *out_state = st;
    }
    return DIJUN_POA_OK;
}

int dijun_poa_clear(const dijun_poa_config_t *cfg)
{
    if (!cfg) {
        return DIJUN_POA_ERR_ARG;
    }
    poa_rtc_txn_t txn;
    poa_txn_begin(&txn, cfg);

    int64_t rtc_now = 0;
    (void)poa_txn_read_rtc_time(&txn, &rtc_now);

    int rc1 = poa_txn_set_wkalrm(&txn, 0, false);
    int rc2 = poa_txn_aie_off(&txn);
    if (cfg->use_timerfd12 && cfg->ops.timerfd12_arm != NULL) {
        (void)poa_hw_timerfd12_arm(cfg, 0);
    }
    if (rc1 != DIJUN_POA_OK || rc2 != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        /* Keep armed=1 persisted until hardware disable succeeds so sync_shutdown retries. */
        return (rc1 != DIJUN_POA_OK) ? rc1 : rc2;
    }
    dijun_poa_hw_alarm_t rd;
    memset(&rd, 0, sizeof(rd));
    int rc_rd = poa_txn_read_wkalrm(&txn, &rd);
    poa_txn_end(&txn);
    if (rc_rd != DIJUN_POA_OK) {
        return rc_rd;
    }
    if (rd.enabled) {
        return DIJUN_POA_ERR_VERIFY;
    }

    dijun_poa_state_t st;
    memset(&st, 0, sizeof(st));
    st.armed = false;
    st.updated_rtc_sec = rtc_now;
    return dijun_poa_save_state(cfg, &st);
}

int dijun_poa_get_status(const dijun_poa_config_t *cfg, dijun_poa_status_t *out_status)
{
    if (!cfg || !out_status) {
        return DIJUN_POA_ERR_ARG;
    }
    memset(out_status, 0, sizeof(*out_status));
    poa_rtc_txn_t txn;
    poa_txn_begin(&txn, cfg);
    int r_rtc = poa_txn_read_rtc_time(&txn, &out_status->rtc_now_sec);
    int r_wka = poa_txn_read_wkalrm(&txn, &out_status->hw_alarm);
    poa_txn_end(&txn);
    out_status->hw_readable = (r_rtc == DIJUN_POA_OK && r_wka == DIJUN_POA_OK);
    out_status->state_present = (dijun_poa_load_state(cfg, &out_status->state) == DIJUN_POA_OK);
    return out_status->hw_readable ? DIJUN_POA_OK : (r_rtc != DIJUN_POA_OK ? r_rtc : r_wka);
}

int dijun_poa_apply_param(const dijun_poa_config_t *cfg, const char *param_val,
                          dijun_poa_state_t *out_state)
{
    if (!cfg || !param_val) {
        return DIJUN_POA_ERR_ARG;
    }
    int64_t epoch = 0;
    if (!dijun_poa_parse_epoch_strict(param_val, &epoch)) {
        return DIJUN_POA_ERR_ARG;
    }
    if (epoch == 0) {
        int rc = dijun_poa_clear(cfg);
        if (rc == DIJUN_POA_OK && out_state) {
            memset(out_state, 0, sizeof(*out_state));
        }
        return rc;
    }
    return dijun_poa_set(cfg, epoch, out_state);
}

int dijun_poa_sync_shutdown(const dijun_poa_config_t *cfg, bool *out_armed, int64_t *out_wake_sec)
{
    if (out_armed) *out_armed = false;
    if (out_wake_sec) *out_wake_sec = 0;
    if (!cfg) {
        return DIJUN_POA_ERR_ARG;
    }

    int64_t horizon = (cfg->max_horizon_sec > 0) ? cfg->max_horizon_sec : DIJUN_POA_DEFAULT_HORIZON_SEC;
    dijun_poa_state_t st;
    int lrc = dijun_poa_load_state(cfg, &st);
    poa_rtc_txn_t txn;
    poa_txn_begin(&txn, cfg);

    if (lrc == DIJUN_POA_ERR_NODEV || (lrc == DIJUN_POA_OK && !st.armed)) {
        /* HarmonyOS time_service arms CLOCK_POWEROFF_ALARM (12) directly in /dev/rtc0
         * without creating power_off_alarm.state. Inspect hardware RTC first and PRESERVE
         * any valid future hardware wakealarm instead of wiping it on shutdown.
         */
        int64_t rtc_now = 0;
        dijun_poa_hw_alarm_t hw;
        memset(&hw, 0, sizeof(hw));
        if (poa_txn_read_rtc_time(&txn, &rtc_now) == DIJUN_POA_OK &&
            poa_txn_read_wkalrm(&txn, &hw) == DIJUN_POA_OK &&
            poa_hw_alarm_is_valid_future(&hw, rtc_now, horizon)) {
            poa_txn_end(&txn);
            if (out_armed) *out_armed = true;
            if (out_wake_sec) *out_wake_sec = hw.epoch_sec;
            return DIJUN_POA_OK;
        }
        /* No valid future alarm in hardware (disabled, expired, or sentinel): ensure disarmed.
         * Best-effort state save in case /data is already read-only during shutdown.
         */
        int drc = poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        dijun_poa_state_t clr;
        memset(&clr, 0, sizeof(clr));
        clr.armed = false;
        clr.updated_rtc_sec = rtc_now;
        (void)dijun_poa_save_state(cfg, &clr);
        return drc;
    }
    if (lrc != DIJUN_POA_OK) {
        /* Corrupted state file: fail closed and disarm hardware */
        (void)poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        return lrc;
    }

    int64_t rtc_now = 0;
    int rc = poa_txn_read_rtc_time(&txn, &rtc_now);
    if (rc != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        return rc;
    }
    int64_t wake_sec = 0;
    rc = dijun_poa_validate_target(rtc_now, st.target_epoch_sec, st.boot_lead_sec,
                                   DIJUN_POA_SHUTDOWN_MIN_LEAD_SEC, horizon, &wake_sec);
    if (rc != DIJUN_POA_OK) {
        /* Persisted alarm expired or became invalid before shutdown. Inspect /dev/rtc0 first:
         * if HarmonyOS time_service (via CLOCK_POWEROFF_ALARM) armed a distinct valid future
         * hardware alarm afterwards, preserve it and only clear the stale state file.
         */
        dijun_poa_hw_alarm_t hw;
        memset(&hw, 0, sizeof(hw));
        bool preserve_external = (poa_txn_read_wkalrm(&txn, &hw) == DIJUN_POA_OK &&
                                  poa_hw_alarm_is_valid_future(&hw, rtc_now, horizon) &&
                                  hw.epoch_sec != st.wake_epoch_sec);
        dijun_poa_state_t clr;
        memset(&clr, 0, sizeof(clr));
        clr.armed = false;
        clr.updated_rtc_sec = rtc_now;
        if (preserve_external) {
            poa_txn_end(&txn);
            (void)dijun_poa_save_state(cfg, &clr);
            if (out_armed) *out_armed = true;
            if (out_wake_sec) *out_wake_sec = hw.epoch_sec;
            return DIJUN_POA_OK;
        }
        (void)poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        (void)dijun_poa_save_state(cfg, &clr);
        return DIJUN_POA_OK;
    }

    /* Check if /dev/rtc0 already holds a strictly earlier valid future hardware alarm
     * (e.g. armed directly by HarmonyOS CLOCK_POWEROFF_ALARM (12)); never overwrite it
     * with a later wake time.
     */
    dijun_poa_hw_alarm_t hw;
    memset(&hw, 0, sizeof(hw));
    if (poa_txn_read_wkalrm(&txn, &hw) == DIJUN_POA_OK &&
        poa_hw_alarm_is_valid_future(&hw, rtc_now, horizon) &&
        hw.epoch_sec < wake_sec) {
        poa_txn_end(&txn);
        if (out_armed) *out_armed = true;
        if (out_wake_sec) *out_wake_sec = hw.epoch_sec;
        return DIJUN_POA_OK;
    }

    rc = poa_txn_set_wkalrm(&txn, wake_sec, true);
    if (rc != DIJUN_POA_OK) {
        poa_txn_end(&txn);
        return rc;
    }
    if (cfg->use_timerfd12 && cfg->ops.timerfd12_arm != NULL) {
        (void)poa_hw_timerfd12_arm(cfg, wake_sec);
    }
    dijun_poa_hw_alarm_t rd;
    memset(&rd, 0, sizeof(rd));
    rc = poa_txn_read_wkalrm(&txn, &rd);
    if (rc != DIJUN_POA_OK || !rd.enabled || rd.epoch_sec != wake_sec) {
        (void)poa_txn_disarm_hw_only(&txn);
        poa_txn_end(&txn);
        return DIJUN_POA_ERR_VERIFY;
    }
    poa_txn_end(&txn);
    if (out_armed) *out_armed = true;
    if (out_wake_sec) *out_wake_sec = wake_sec;
    return DIJUN_POA_OK;
}

const char *dijun_poa_strerror(int rc)
{
    switch (rc) {
    case DIJUN_POA_OK:         return "OK";
    case DIJUN_POA_ERR_ARG:    return "ERR_ARG";
    case DIJUN_POA_ERR_PAST:   return "ERR_PAST_OR_TOO_SOON";
    case DIJUN_POA_ERR_RANGE:  return "ERR_RANGE";
    case DIJUN_POA_ERR_IO:     return "ERR_IO";
    case DIJUN_POA_ERR_BUSY:   return "ERR_RTC_BUSY";
    case DIJUN_POA_ERR_NODEV:  return "ERR_NODEV";
    case DIJUN_POA_ERR_VERIFY: return "ERR_VERIFY_MISMATCH";
    case DIJUN_POA_ERR_UNSUP:  return "ERR_UNSUPPORTED";
    default:                   return "ERR_UNKNOWN";
    }
}
