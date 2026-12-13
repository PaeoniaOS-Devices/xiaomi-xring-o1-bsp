/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HILOG_COMPAT_H
#define DIJUN_HILOG_COMPAT_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LOG_TYPE_MIN = 0,
    LOG_APP = 0,
    LOG_INIT = 1,
    LOG_CORE = 3,
    LOG_KMSG = 4,
    LOG_TYPE_MAX
} LogType;

typedef enum {
    LOG_LEVEL_MIN = 0,
    LOG_DEBUG = 3,
    LOG_INFO = 4,
    LOG_WARN = 5,
    LOG_ERROR = 6,
    LOG_FATAL = 7,
    LOG_LEVEL_MAX
} LogLevel;

#ifdef DIJUN_HOST_TEST
static inline int HiLogPrint(LogType type, LogLevel level, unsigned int domain,
                             const char *tag, const char *fmt, ...)
{
    (void)type;
    (void)level;
    (void)domain;
    (void)tag;
    (void)fmt;
    return 0;
}
#else
int HiLogPrint(LogType type, LogLevel level, unsigned int domain,
               const char *tag, const char *fmt, ...);
#endif

#ifdef __cplusplus
}
#endif

#define DIJUN_PWR_DOMAIN 0xD002926U
#define DIJUN_LOGI(tag, fmt, ...) \
    (void)HiLogPrint(LOG_CORE, LOG_INFO, DIJUN_PWR_DOMAIN, (tag), fmt, ##__VA_ARGS__)
#define DIJUN_LOGW(tag, fmt, ...) \
    (void)HiLogPrint(LOG_CORE, LOG_WARN, DIJUN_PWR_DOMAIN, (tag), fmt, ##__VA_ARGS__)
#define DIJUN_LOGE(tag, fmt, ...) \
    (void)HiLogPrint(LOG_CORE, LOG_ERROR, DIJUN_PWR_DOMAIN, (tag), fmt, ##__VA_ARGS__)

#endif /* DIJUN_HILOG_COMPAT_H */
