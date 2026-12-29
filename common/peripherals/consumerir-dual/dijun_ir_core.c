/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_core.c - Pure C11 1.92 MHz SPI ConsumerIR encoder & dual-channel
 * exclusive flock arbiter (zero abort/assert/fchmod/chmod/emutls).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_core.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const struct dijun_ir_freq_range kDijunIrFreqRanges[] = {
    { DIJUN_IR_MIN_CARRIER_HZ, DIJUN_IR_MAX_CARRIER_HZ },
};

static pthread_mutex_t g_ir_tx_mu_top = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ir_tx_mu_rear = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ir_stats_mu = PTHREAD_MUTEX_INITIALIZER;
static struct dijun_ir_stats g_ir_stats = {0};
static volatile int g_inproc_sole_arbiter = 0;

void dijun_ir_set_inproc_sole_arbiter(int active)
{
    __atomic_store_n(&g_inproc_sole_arbiter, active ? 1 : 0, __ATOMIC_RELEASE);
}

int dijun_ir_is_inproc_sole_arbiter(void)
{
    return __atomic_load_n(&g_inproc_sole_arbiter, __ATOMIC_ACQUIRE);
}

#ifdef DIJUN_HOST_TEST
static pthread_mutex_t g_ir_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static const struct dijun_ir_sys_ops *g_ir_test_ops = NULL;
static char g_ir_test_dev[256] = {0};
static char g_ir_test_lock[256] = {0};
static char g_ir_test_dev_rear[256] = {0};
static char g_ir_test_lock_rear[256] = {0};
#endif

static bool ir_emitter_path_safe(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
        ++p;
    }
    return true;
}

static uint64_t ir_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void ir_wait_ms(unsigned int ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000U);
    (void)nanosleep(&req, NULL);
}

static int real_open_fn(const char *path, int flags, unsigned int mode)
{
    if (!ir_emitter_path_safe(path)) {
        errno = EINVAL;
        return -1;
    }
    return open(path, flags | O_CLOEXEC | O_NOFOLLOW, (mode_t)mode);
}

static int real_close_fn(int fd)
{
    if (fd < 0) {
        return 0;
    }
    return close(fd);
}

static int real_ioctl_u32_fn(int fd, unsigned long req, uint32_t *val)
{
    return ioctl(fd, req, val);
}

static ssize_t real_write_fn(int fd, const void *buf, size_t len)
{
    return write(fd, buf, len);
}

static int real_flock_fn(int fd, int op)
{
    return flock(fd, op);
}

static int real_is_chr_fn(int fd)
{
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(fd, &st) != 0) {
        return 0;
    }
    return S_ISCHR(st.st_mode) ? 1 : 0;
}

static const struct dijun_ir_sys_ops kRealSysOps = {
    .open_fn      = real_open_fn,
    .close_fn     = real_close_fn,
    .ioctl_u32_fn = real_ioctl_u32_fn,
    .write_fn     = real_write_fn,
    .flock_fn     = real_flock_fn,
    .is_chr_fn    = real_is_chr_fn,
};

static const struct dijun_ir_sys_ops *get_sys_ops(void)
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&g_ir_cfg_mu);
    const struct dijun_ir_sys_ops *ops = g_ir_test_ops ? g_ir_test_ops : &kRealSysOps;
    pthread_mutex_unlock(&g_ir_cfg_mu);
    return ops;
#else
    return &kRealSysOps;
#endif
}

static int copy_str_safe(char *dst, size_t cap, const char *src)
{
    if (dst == NULL || cap == 0U || src == NULL) {
        return -EINVAL;
    }
    size_t len = strlen(src);
    if (len >= cap) {
        return -ENAMETOOLONG;
    }
    memcpy(dst, src, len + 1U);
    return 0;
}

int dijun_ir_copy_dev_path(enum dijun_ir_emitter_id emitter, char *buf, size_t cap)
{
    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }
    if (emitter == DIJUN_IR_EMITTER_AUTO || emitter == DIJUN_IR_EMITTER_TOP) {
#ifdef DIJUN_HOST_TEST
        pthread_mutex_lock(&g_ir_cfg_mu);
        if (g_ir_test_dev[0] != '\0') {
            if (!ir_emitter_path_safe(g_ir_test_dev)) {
                pthread_mutex_unlock(&g_ir_cfg_mu);
                return -EINVAL;
            }
            int rc = copy_str_safe(buf, cap, g_ir_test_dev);
            pthread_mutex_unlock(&g_ir_cfg_mu);
            return rc;
        }
        pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
        const char *env = getenv("DIJUN_IR_SPI_DEV");
        if (env != NULL && env[0] != '\0') {
            if (!ir_emitter_path_safe(env)) {
                return -EINVAL;
            }
            return copy_str_safe(buf, cap, env);
        }
        return copy_str_safe(buf, cap, DIJUN_IR_SPI_DEV_DEFAULT);
    }
    if (emitter == DIJUN_IR_EMITTER_REAR) {
#ifdef DIJUN_HOST_TEST
        pthread_mutex_lock(&g_ir_cfg_mu);
        if (g_ir_test_dev_rear[0] != '\0') {
            if (!ir_emitter_path_safe(g_ir_test_dev_rear)) {
                pthread_mutex_unlock(&g_ir_cfg_mu);
                return -EINVAL;
            }
            int rc = copy_str_safe(buf, cap, g_ir_test_dev_rear);
            pthread_mutex_unlock(&g_ir_cfg_mu);
            return rc;
        }
        pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
        const char *env = getenv(DIJUN_IR_SPI_DEV_REAR_ENV);
        if (env != NULL && env[0] != '\0') {
            if (!ir_emitter_path_safe(env)) {
                return -EINVAL;
            }
            return copy_str_safe(buf, cap, env);
        }
        /* Verified on OS4.0.5.0 DTBO entry05..07: only dw_spi4/ir-spi@0 exists */
        return -ENODEV;
    }
    return -EINVAL;
}

int dijun_ir_copy_lock_path(enum dijun_ir_emitter_id emitter, char *buf, size_t cap)
{
    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }
    if (emitter == DIJUN_IR_EMITTER_AUTO || emitter == DIJUN_IR_EMITTER_TOP) {
#ifdef DIJUN_HOST_TEST
        pthread_mutex_lock(&g_ir_cfg_mu);
        if (g_ir_test_lock[0] != '\0') {
            if (!ir_emitter_path_safe(g_ir_test_lock)) {
                pthread_mutex_unlock(&g_ir_cfg_mu);
                return -EINVAL;
            }
            int rc = copy_str_safe(buf, cap, g_ir_test_lock);
            pthread_mutex_unlock(&g_ir_cfg_mu);
            return rc;
        }
        pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
        const char *env = getenv("DIJUN_IR_LOCK_PATH");
        if (env != NULL && env[0] != '\0') {
            if (!ir_emitter_path_safe(env)) {
                return -EINVAL;
            }
            return copy_str_safe(buf, cap, env);
        }
        env = getenv("DIJUN_IR_LOCK_FILE");
        if (env != NULL && env[0] != '\0') {
            if (!ir_emitter_path_safe(env)) {
                return -EINVAL;
            }
            return copy_str_safe(buf, cap, env);
        }
        return copy_str_safe(buf, cap, DIJUN_IR_LOCK_DEFAULT);
    }
    if (emitter == DIJUN_IR_EMITTER_REAR) {
#ifdef DIJUN_HOST_TEST
        pthread_mutex_lock(&g_ir_cfg_mu);
        if (g_ir_test_lock_rear[0] != '\0') {
            if (!ir_emitter_path_safe(g_ir_test_lock_rear)) {
                pthread_mutex_unlock(&g_ir_cfg_mu);
                return -EINVAL;
            }
            int rc = copy_str_safe(buf, cap, g_ir_test_lock_rear);
            pthread_mutex_unlock(&g_ir_cfg_mu);
            return rc;
        }
        pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
        const char *env = getenv(DIJUN_IR_LOCK_REAR_ENV);
        if (env != NULL && env[0] != '\0') {
            if (!ir_emitter_path_safe(env)) {
                return -EINVAL;
            }
            return copy_str_safe(buf, cap, env);
        }
        return copy_str_safe(buf, cap, DIJUN_IR_LOCK_REAR_DEFAULT);
    }
    return -EINVAL;
}

const char *dijun_ir_resolve_dev_path(void)
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&g_ir_cfg_mu);
    if (g_ir_test_dev[0] != '\0') {
        const char *r = g_ir_test_dev;
        pthread_mutex_unlock(&g_ir_cfg_mu);
        return r;
    }
    pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
    const char *env = getenv("DIJUN_IR_SPI_DEV");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    return DIJUN_IR_SPI_DEV_DEFAULT;
}

const char *dijun_ir_resolve_lock_path(void)
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&g_ir_cfg_mu);
    if (g_ir_test_lock[0] != '\0') {
        const char *r = g_ir_test_lock;
        pthread_mutex_unlock(&g_ir_cfg_mu);
        return r;
    }
    pthread_mutex_unlock(&g_ir_cfg_mu);
#endif
    const char *env = getenv("DIJUN_IR_LOCK_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    env = getenv("DIJUN_IR_LOCK_FILE");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    return DIJUN_IR_LOCK_DEFAULT;
}

#ifdef DIJUN_HOST_TEST
void dijun_ir_set_sys_ops_for_test(const struct dijun_ir_sys_ops *ops)
{
    pthread_mutex_lock(&g_ir_cfg_mu);
    g_ir_test_ops = ops;
    pthread_mutex_unlock(&g_ir_cfg_mu);
}

void dijun_ir_set_paths_for_test(const char *dev_path, const char *lock_path)
{
    pthread_mutex_lock(&g_ir_cfg_mu);
    if (dev_path != NULL && dev_path[0] != '\0') {
        snprintf(g_ir_test_dev, sizeof(g_ir_test_dev), "%s", dev_path);
    } else {
        g_ir_test_dev[0] = '\0';
    }
    if (lock_path != NULL && lock_path[0] != '\0') {
        snprintf(g_ir_test_lock, sizeof(g_ir_test_lock), "%s", lock_path);
    } else {
        g_ir_test_lock[0] = '\0';
    }
    pthread_mutex_unlock(&g_ir_cfg_mu);
}

void dijun_ir_set_rear_paths_for_test(const char *dev_path, const char *lock_path)
{
    pthread_mutex_lock(&g_ir_cfg_mu);
    if (dev_path != NULL && dev_path[0] != '\0') {
        snprintf(g_ir_test_dev_rear, sizeof(g_ir_test_dev_rear), "%s", dev_path);
    } else {
        g_ir_test_dev_rear[0] = '\0';
    }
    if (lock_path != NULL && lock_path[0] != '\0') {
        snprintf(g_ir_test_lock_rear, sizeof(g_ir_test_lock_rear), "%s", lock_path);
    } else {
        g_ir_test_lock_rear[0] = '\0';
    }
    pthread_mutex_unlock(&g_ir_cfg_mu);
}
#endif

int dijun_ir_validate_duty_pct(uint32_t duty_pct)
{
    if (duty_pct == 0U) {
        return 0;
    }
    if (duty_pct < DIJUN_IR_MIN_DUTY_PCT || duty_pct > DIJUN_IR_MAX_DUTY_PCT) {
        return -EINVAL;
    }
    return 0;
}

int dijun_ir_get_capabilities(struct dijun_ir_capabilities *out_caps)
{
    if (out_caps == NULL) {
        return -EINVAL;
    }
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->emitter_count = 1U;
    out_caps->emitter_mask = (1U << (uint32_t)DIJUN_IR_EMITTER_TOP);
    out_caps->default_emitter = (uint32_t)DIJUN_IR_EMITTER_TOP;
    out_caps->min_carrier_hz = DIJUN_IR_MIN_CARRIER_HZ;
    out_caps->max_carrier_hz = DIJUN_IR_MAX_CARRIER_HZ;
    out_caps->min_duty_pct = DIJUN_IR_MIN_DUTY_PCT;
    out_caps->max_duty_pct = DIJUN_IR_MAX_DUTY_PCT;
    out_caps->default_duty_pct = DIJUN_IR_DEFAULT_DUTY_PCT;
    out_caps->max_pattern_len = DIJUN_IR_MAX_PATTERN_LEN;
    out_caps->max_burst_us = (uint32_t)DIJUN_IR_MAX_US_BOUND;
    out_caps->max_spi_bytes = DIJUN_IR_MAX_BYTES;
    out_caps->default_timeout_ms = DIJUN_IR_DEFAULT_TIMEOUT_MS;
    out_caps->max_timeout_ms = DIJUN_IR_MAX_TIMEOUT_MS;

    char rear_path[256];
    if (dijun_ir_copy_dev_path(DIJUN_IR_EMITTER_REAR, rear_path, sizeof(rear_path)) == 0) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        int valid = 0;
        if (ir_emitter_path_safe(rear_path)) {
#ifdef DIJUN_HOST_TEST
            valid = 1;
            if (lstat(rear_path, &st) == 0 && S_ISLNK(st.st_mode)) {
                valid = 0;
            }
#else
            if (lstat(rear_path, &st) == 0 && S_ISCHR(st.st_mode)) {
                valid = 1;
            }
#endif
        }
        if (valid) {
            out_caps->emitter_count = 2U;
            out_caps->emitter_mask |= (1U << (uint32_t)DIJUN_IR_EMITTER_REAR);
        }
    }
    return 0;
}

int dijun_ir_validate_request(int carrier_hz, const int32_t *pattern, int pattern_len)
{
    if (pattern == NULL || pattern_len <= 0 || pattern_len > DIJUN_IR_MAX_PATTERN_LEN) {
        return -EINVAL;
    }
    if (carrier_hz < DIJUN_IR_MIN_CARRIER_HZ || carrier_hz > DIJUN_IR_MAX_CARRIER_HZ) {
        return -EINVAL;
    }

    int64_t acc = -5;
    for (int i = 0; i < pattern_len; ++i) {
        int32_t seg = pattern[i];
        if (seg < DIJUN_IR_MIN_PULSE_US || seg > DIJUN_IR_MAX_PULSE_US) {
            return -EINVAL;
        }
        acc += (int64_t)seg;
        if (acc >= DIJUN_IR_MAX_US_BOUND) {
            return -EMSGSIZE;
        }
    }
    if (acc <= 0) {
        return -EINVAL;
    }

    uint64_t end_us = (uint64_t)acc;
    uint64_t total_bits = (end_us * DIJUN_IR_SPI_CLOCK_HZ) / 1000000ULL;
    if (total_bits == 0ULL) {
        return -EINVAL;
    }
    uint64_t min_bytes = (total_bits + 7ULL) >> 3U;
    uint64_t aligned_bytes = (min_bytes + (uint64_t)(DIJUN_IR_ALIGN_BYTES - 1U)) &
                             ~(uint64_t)(DIJUN_IR_ALIGN_BYTES - 1U);
    if (aligned_bytes == 0ULL) {
        aligned_bytes = DIJUN_IR_ALIGN_BYTES;
    }
    if (aligned_bytes > DIJUN_IR_MAX_BYTES) {
        return -EMSGSIZE;
    }
    return 0;
}

int dijun_ir_encode_spi_words_ex(int carrier_hz, const int32_t *pattern, int pattern_len,
                                 uint32_t duty_pct,
                                 uint32_t **out_words, struct dijun_ir_encode_meta *out_meta)
{
    if (out_words == NULL) {
        return -EINVAL;
    }
    *out_words = NULL;

    int drc = dijun_ir_validate_duty_pct(duty_pct);
    if (drc != 0) {
        return drc;
    }
    int vrc = dijun_ir_validate_request(carrier_hz, pattern, pattern_len);
    if (vrc != 0) {
        return vrc;
    }

    uint64_t *dur_time = (uint64_t *)calloc((size_t)pattern_len, sizeof(uint64_t));
    if (dur_time == NULL) {
        return -ENOMEM;
    }

    int64_t acc = -5;
    uint32_t mark_pulses = 0U;
    uint32_t space_pulses = 0U;
    for (int i = 0; i < pattern_len; ++i) {
        acc += (int64_t)pattern[i];
        dur_time[i] = (acc > 0) ? (uint64_t)acc : 0ULL;
        if ((i & 1) == 0) {
            ++mark_pulses;
        } else {
            ++space_pulses;
        }
    }

    uint64_t end_us = (uint64_t)acc;
    uint64_t total_bits = (end_us * DIJUN_IR_SPI_CLOCK_HZ) / 1000000ULL;
    uint64_t min_bytes = (total_bits + 7ULL) >> 3U;
    uint64_t aligned_bytes = (min_bytes + (uint64_t)(DIJUN_IR_ALIGN_BYTES - 1U)) &
                             ~(uint64_t)(DIJUN_IR_ALIGN_BYTES - 1U);
    if (aligned_bytes == 0ULL) {
        aligned_bytes = DIJUN_IR_ALIGN_BYTES;
    }
    if (aligned_bytes > DIJUN_IR_MAX_BYTES) {
        free(dur_time);
        return -EMSGSIZE;
    }

    /* Carrier period and duty cycle safety guardrail */
    uint32_t period_bits = (uint32_t)((DIJUN_IR_SPI_CLOCK_HZ + (uint64_t)(carrier_hz / 2)) /
                                      (uint64_t)carrier_hz);
    if (period_bits < 2U) {
        free(dur_time);
        return -EINVAL;
    }
    uint32_t min_high = (period_bits * DIJUN_IR_MIN_DUTY_PCT + 99U) / 100U;
    uint32_t max_high = (period_bits * DIJUN_IR_MAX_DUTY_PCT) / 100U;
    if (min_high < 1U) {
        min_high = 1U;
    }
    if (max_high >= period_bits) {
        max_high = period_bits - 1U;
    }
    if (min_high > max_high) {
        free(dur_time);
        return -EINVAL;
    }
    uint32_t high_bits = (duty_pct == 0U)
                             ? (period_bits * DIJUN_IR_DEFAULT_DUTY_NUM) / DIJUN_IR_DEFAULT_DUTY_DEN
                             : (period_bits * duty_pct + 50U) / 100U;
    if (high_bits < min_high) {
        high_bits = min_high;
    }
    if (high_bits > max_high) {
        high_bits = max_high;
    }
    uint32_t duty_pct_x10 = (uint32_t)(((uint64_t)high_bits * 1000ULL + (period_bits / 2U)) / period_bits);
    if (duty_pct_x10 < DIJUN_IR_MIN_DUTY_PCT * 10U || duty_pct_x10 > DIJUN_IR_MAX_DUTY_PCT * 10U) {
        free(dur_time);
        return -EINVAL;
    }

    size_t word_count = (size_t)(aligned_bytes >> 2U);
    uint32_t *words = (uint32_t *)calloc(word_count, sizeof(uint32_t));
    if (words == NULL) {
        free(dur_time);
        return -ENOMEM;
    }

    /* Zero-drift cumulative-boundary MSB-first 32-bit SPI word bitstream */
    uint32_t duty_cnt = 0U;
    size_t seg_idx = 0U;
    for (uint64_t b = 0ULL; b < total_bits; ++b) {
        uint64_t t_us = (b * 1000ULL) / 1920ULL;
        while (seg_idx < (size_t)pattern_len && t_us > dur_time[seg_idx]) {
            ++seg_idx;
        }
        if (seg_idx >= (size_t)pattern_len || (seg_idx & 1U) != 0U) {
            duty_cnt = 0U;
            continue;
        }
        if (duty_cnt < high_bits) {
            words[b >> 5U] |= (1U << (31U - (b & 31U)));
            ++duty_cnt;
        } else {
            ++duty_cnt;
            if (duty_cnt >= period_bits) {
                duty_cnt = 0U;
            }
        }
    }

    free(dur_time);
    *out_words = words;
    if (out_meta != NULL) {
        out_meta->total_bits   = total_bits;
        out_meta->period_bits  = period_bits;
        out_meta->high_bits    = high_bits;
        out_meta->duty_pct_x10 = duty_pct_x10;
        out_meta->byte_len     = (uint32_t)aligned_bytes;
        out_meta->end_us       = (uint32_t)end_us;
        out_meta->mark_pulses  = mark_pulses;
        out_meta->space_pulses = space_pulses;
    }
    return 0;
}

int dijun_ir_encode_spi_words(int carrier_hz, const int32_t *pattern, int pattern_len,
                              uint32_t **out_words, struct dijun_ir_encode_meta *out_meta)
{
    return dijun_ir_encode_spi_words_ex(carrier_hz, pattern, pattern_len,
                                        0U, out_words, out_meta);
}

int dijun_ir_get_num_carrier_freqs(void)
{
    return (int)(sizeof(kDijunIrFreqRanges) / sizeof(kDijunIrFreqRanges[0]));
}

int dijun_ir_get_carrier_freqs(size_t count, struct dijun_ir_freq_range *out_ranges)
{
    if (out_ranges == NULL) {
        return -EINVAL;
    }
    const size_t avail = sizeof(kDijunIrFreqRanges) / sizeof(kDijunIrFreqRanges[0]);
    const size_t n = (count < avail) ? count : avail;
    if (n > 0U) {
        memcpy(out_ranges, kDijunIrFreqRanges, n * sizeof(struct dijun_ir_freq_range));
    }
    return (int)n;
}

static int is_custom_test_lock_configured(enum dijun_ir_emitter_id emitter)
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&g_ir_cfg_mu);
    int custom = (emitter == DIJUN_IR_EMITTER_REAR)
                     ? ((g_ir_test_lock_rear[0] != '\0') ? 1 : 0)
                     : ((g_ir_test_lock[0] != '\0') ? 1 : 0);
    pthread_mutex_unlock(&g_ir_cfg_mu);
    if (custom) {
        return 1;
    }
#endif
    if (emitter == DIJUN_IR_EMITTER_REAR) {
        const char *er = getenv(DIJUN_IR_LOCK_REAR_ENV);
        return (er != NULL && er[0] != '\0') ? 1 : 0;
    }
    const char *env1 = getenv("DIJUN_IR_LOCK_PATH");
    if (env1 != NULL && env1[0] != '\0') {
        return 1;
    }
    const char *env2 = getenv("DIJUN_IR_LOCK_FILE");
    return (env2 != NULL && env2[0] != '\0') ? 1 : 0;
}

static int acquire_external_flock(const struct dijun_ir_sys_ops *ops,
                                  enum dijun_ir_emitter_id emitter,
                                  uint32_t timeout_ms,
                                  int *out_lock_fd,
                                  int *out_contended)
{
    *out_lock_fd = -1;
    *out_contended = 0;

    char lp[256];
    int prc = dijun_ir_copy_lock_path(emitter, lp, sizeof(lp));
    if (prc != 0) {
        return prc;
    }
    const char *def_lp = (emitter == DIJUN_IR_EMITTER_REAR)
                             ? DIJUN_IR_LOCK_REAR_DEFAULT
                             : DIJUN_IR_LOCK_DEFAULT;
    const char *fb_lp = (emitter == DIJUN_IR_EMITTER_REAR)
                            ? DIJUN_IR_LOCK_REAR_FALLBACK
                            : DIJUN_IR_LOCK_FALLBACK;

    int lfd = ops->open_fn(lp, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0660U);
    if (lfd < 0 && strcmp(lp, def_lp) == 0) {
        lfd = ops->open_fn(fb_lp, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0660U);
    }
    if (lfd < 0) {
        int open_err = errno ? -errno : -ENOENT;
        /* When running inside resident consumerir_host (sole DAC/SELinux owner of /dev/ir_spi,
         * where both native HDI Dispatch and ir.v1 container/CLI requests funnel into per-emitter
         * mutex), do NOT self-deadlock if chipset mount-namespace hides external lock dirs. */
        if (dijun_ir_is_inproc_sole_arbiter() && !is_custom_test_lock_configured(emitter) &&
            (open_err == -ENOENT || open_err == -EACCES || open_err == -EROFS)) {
            return 0;
        }
        return open_err;
    }

    /* Enforce regular lockfile on opened fd to defeat FIFO/device/symlink races */
    {
        struct stat lst;
        memset(&lst, 0, sizeof(lst));
        if (fstat(lfd, &lst) == 0) {
            if (!S_ISREG(lst.st_mode)) {
                ops->close_fn(lfd);
                return -EINVAL;
            }
        } else if (ops->open_fn == real_open_fn) {
            int err = errno ? -errno : -EIO;
            ops->close_fn(lfd);
            return err;
        }
    }

    /* Non-blocking fast path to observe real contention without blocking indefinitely */
    if (ops->flock_fn(lfd, LOCK_EX | LOCK_NB) == 0) {
        *out_lock_fd = lfd;
        return 0;
    }
    if (errno == EWOULDBLOCK || errno == EAGAIN) {
        *out_contended = 1;
        uint32_t wait_limit = (timeout_ms == 0U) ? DIJUN_IR_DEFAULT_TIMEOUT_MS : timeout_ms;
        if (wait_limit > DIJUN_IR_MAX_TIMEOUT_MS) {
            wait_limit = DIJUN_IR_MAX_TIMEOUT_MS;
        }
        uint64_t deadline = ir_mono_ms() + (uint64_t)wait_limit;
        for (;;) {
            if (ops->flock_fn(lfd, LOCK_EX | LOCK_NB) == 0) {
                *out_lock_fd = lfd;
                return 0;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                int err = -errno;
                ops->close_fn(lfd);
                return err;
            }
            if (ir_mono_ms() >= deadline) {
                ops->close_fn(lfd);
                return -ETIMEDOUT;
            }
            ir_wait_ms(2U);
        }
    }

    int err = -errno;
    ops->close_fn(lfd);
    return err;
}

static void release_external_flock(const struct dijun_ir_sys_ops *ops, int lock_fd)
{
    if (lock_fd >= 0) {
        (void)ops->flock_fn(lock_fd, LOCK_UN);
        (void)ops->close_fn(lock_fd);
    }
}

int dijun_ir_transmit_ex(int carrier_hz, const int32_t *pattern, int pattern_len,
                         enum dijun_ir_channel chan,
                         const struct dijun_ir_tx_params *params,
                         struct dijun_ir_encode_meta *out_meta)
{
    enum dijun_ir_emitter_id emitter = DIJUN_IR_EMITTER_TOP;
    uint32_t duty_pct = 0U;
    uint32_t timeout_ms = DIJUN_IR_DEFAULT_TIMEOUT_MS;

    if (params != NULL) {
        if (params->emitter >= DIJUN_IR_EMITTER_MAX) {
            pthread_mutex_lock(&g_ir_stats_mu);
            g_ir_stats.tx_err_total++;
            pthread_mutex_unlock(&g_ir_stats_mu);
            return -EINVAL;
        }
        emitter = (params->emitter == DIJUN_IR_EMITTER_AUTO)
                      ? DIJUN_IR_EMITTER_TOP
                      : params->emitter;
        duty_pct = params->duty_pct;
        if (params->timeout_ms > DIJUN_IR_MAX_TIMEOUT_MS) {
            pthread_mutex_lock(&g_ir_stats_mu);
            g_ir_stats.tx_err_total++;
            pthread_mutex_unlock(&g_ir_stats_mu);
            return -EINVAL;
        }
        if (params->timeout_ms > 0U) {
            timeout_ms = params->timeout_ms;
        }
    }

    char dev_path[256];
    int dprc = dijun_ir_copy_dev_path(emitter, dev_path, sizeof(dev_path));
    if (dprc != 0) {
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        return dprc;
    }

    uint32_t *words = NULL;
    struct dijun_ir_encode_meta meta;
    memset(&meta, 0, sizeof(meta));

    /* Phase 1: Validate & encode outside critical section (minimizes lock hold window) */
    int rc = dijun_ir_encode_spi_words_ex(carrier_hz, pattern, pattern_len,
                                          duty_pct, &words, &meta);
    if (rc != 0) {
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        return rc;
    }

    const struct dijun_ir_sys_ops *ops = get_sys_ops();
    pthread_mutex_t *tx_mu = (emitter == DIJUN_IR_EMITTER_REAR)
                                 ? &g_ir_tx_mu_rear
                                 : &g_ir_tx_mu_top;

    /* Phase 2: Per-emitter mutex + cross-process external-lockfile flock BEFORE open(/dev/ir_spi*) */
    pthread_mutex_lock(tx_mu);

    int lock_fd = -1;
    int contended = 0;
    int lrc = acquire_external_flock(ops, emitter, timeout_ms, &lock_fd, &contended);
    if (lrc != 0) {
        /* BUG-IR-3H Fail-Closed: NEVER open /dev/ir_spi without exclusive flock! */
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        pthread_mutex_unlock(tx_mu);
        free(words);
        return lrc;
    }
    pthread_mutex_lock(&g_ir_stats_mu);
    g_ir_stats.lock_acquires++;
    if (contended) {
        g_ir_stats.lock_contentions++;
    }
    pthread_mutex_unlock(&g_ir_stats_mu);

    int dev_fd = ops->open_fn(dev_path, O_RDWR | O_NOFOLLOW | O_NONBLOCK, 0U);
    if (dev_fd < 0) {
        int err = errno ? -errno : -ENOENT;
        release_external_flock(ops, lock_fd);
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        pthread_mutex_unlock(tx_mu);
        free(words);
        return err;
    }

    int is_chr = ops->is_chr_fn(dev_fd);
#ifndef DIJUN_HOST_TEST
    if (!is_chr) {
        ops->close_fn(dev_fd);
        release_external_flock(ops, lock_fd);
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        pthread_mutex_unlock(tx_mu);
        free(words);
        return -ENOTTY;
    }
#endif
    uint32_t xfer_bytes = meta.byte_len;
    if (ops->ioctl_u32_fn(dev_fd, DIJUN_LIRC_SET_SEND_MODE, &xfer_bytes) != 0) {
        int io_err = errno ? errno : EIO;
#ifdef DIJUN_HOST_TEST
        if (!(io_err == ENOTTY && !is_chr)) {
            ops->close_fn(dev_fd);
            release_external_flock(ops, lock_fd);
            pthread_mutex_lock(&g_ir_stats_mu);
            g_ir_stats.tx_err_total++;
            pthread_mutex_unlock(&g_ir_stats_mu);
            pthread_mutex_unlock(tx_mu);
            free(words);
            return -io_err;
        }
#else
        ops->close_fn(dev_fd);
        release_external_flock(ops, lock_fd);
        pthread_mutex_lock(&g_ir_stats_mu);
        g_ir_stats.tx_err_total++;
        pthread_mutex_unlock(&g_ir_stats_mu);
        pthread_mutex_unlock(tx_mu);
        free(words);
        return -io_err;
#endif
    }

    size_t off = 0U;
    int wr_rc = 0;
    const uint8_t *raw = (const uint8_t *)words;
    uint64_t wr_deadline = ir_mono_ms() + (uint64_t)timeout_ms;
    while (off < meta.byte_len) {
        ssize_t n = ops->write_fn(dev_fd, raw + off, meta.byte_len - off);
        if (n < 0) {
            if (errno == EINTR) {
                if (ir_mono_ms() >= wr_deadline) {
                    wr_rc = -ETIMEDOUT;
                    break;
                }
                continue;
            }
            wr_rc = errno ? -errno : -EIO;
            break;
        }
        if (n == 0) {
            wr_rc = -EIO;
            break;
        }
        off += (size_t)n;
        if (off < meta.byte_len && ir_mono_ms() >= wr_deadline) {
            wr_rc = -ETIMEDOUT;
            break;
        }
    }

    /* CRITICAL: close(/dev/ir_spi*) BEFORE flock(LOCK_UN) so kernel idata->nusers drops to 0 */
    ops->close_fn(dev_fd);
    release_external_flock(ops, lock_fd);

    pthread_mutex_lock(&g_ir_stats_mu);
    if (wr_rc == 0) {
        g_ir_stats.tx_ok_total++;
        if (chan == DIJUN_IR_CHAN_NATIVE_HMOS) {
            g_ir_stats.tx_ok_native++;
        } else if (chan == DIJUN_IR_CHAN_ANCO_CONT) {
            g_ir_stats.tx_ok_container++;
        }
        g_ir_stats.last_carrier_hz = (uint32_t)carrier_hz;
        g_ir_stats.last_byte_len = meta.byte_len;
    } else {
        g_ir_stats.tx_err_total++;
    }
    pthread_mutex_unlock(&g_ir_stats_mu);
    pthread_mutex_unlock(tx_mu);

    free(words);
    if (wr_rc == 0 && out_meta != NULL) {
        *out_meta = meta;
    }
    return wr_rc;
}

int dijun_ir_transmit_serialized(int carrier_hz, const int32_t *pattern, int pattern_len,
                                 enum dijun_ir_channel chan,
                                 struct dijun_ir_encode_meta *out_meta)
{
    return dijun_ir_transmit_ex(carrier_hz, pattern, pattern_len, chan, NULL, out_meta);
}

void dijun_ir_get_stats(struct dijun_ir_stats *out_stats)
{
    if (out_stats == NULL) {
        return;
    }
    pthread_mutex_lock(&g_ir_stats_mu);
    *out_stats = g_ir_stats;
    pthread_mutex_unlock(&g_ir_stats_mu);
}

void dijun_ir_reset_stats(void)
{
    pthread_mutex_lock(&g_ir_stats_mu);
    memset(&g_ir_stats, 0, sizeof(g_ir_stats));
    pthread_mutex_unlock(&g_ir_stats_mu);
}
