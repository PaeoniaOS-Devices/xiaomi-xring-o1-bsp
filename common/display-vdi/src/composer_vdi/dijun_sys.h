/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI —— 系统调用薄层。
 *
 * 将全部内核访问点集中在此，使主机侧单元测试可以用 mock_drm.c 替换
 * 系统调用而无需在被测代码里埋 #ifdef。真实实现见 src/dijun_sys.c。
 */
#ifndef DIJUN_SYS_H
#define DIJUN_SYS_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NATIVE_AOD_DISABLE_PATH "/data/vendor/dijun/native_aod.disable"

int dijun_sys_open(const char *path, int flags);
int dijun_sys_open_create(const char *path, int flags, unsigned int mode);
int dijun_sys_close(int fd);
int dijun_sys_ioctl(int fd, unsigned long request, void *arg);
void *dijun_sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset);
int dijun_sys_munmap(void *addr, size_t length);
int dijun_sys_open_ro(const char *path);
long dijun_sys_read(int fd, char *buf, size_t length);
long dijun_sys_write(int fd, const char *buf, size_t length);
int dijun_sys_poll(struct pollfd *fds, unsigned long nfds, int timeout_ms);
int dijun_sys_eventfd(unsigned int initval, int flags);
int dijun_sys_netlink_open(void);
int dijun_sys_access(const char *path, int mode);
int dijun_sys_file_age_ms(int fd, uint64_t *out_age_ms);
int dijun_sys_dup_cloexec(int fd);
int dijun_sys_now_ms(void);
uint64_t dijun_sys_now_ns(void);
/* Identity helpers used for diagnostics and service-UID path selection. */
int dijun_sys_getpid(void);
int dijun_sys_getuid(void);
int dijun_sys_bootanim_window_state(int *out_started, int *out_finished);
int dijun_sys_aod_service_active(int *out_active);
int dijun_vdi_eval_aod_param_active(const char *persist_sw, const char *aod_svc_pid,
	int has_dev_aod);
int dijun_sys_unattended_mode_active(int *out_active);
int dijun_sys_get_param(const char *key, const char *def, char *val, uint32_t cap);

/* b000028 T3: Real-time OHOS SENSOR_TYPE_ID_COLOR (14) ambient CCT sensor hook. */
typedef void (*dijun_ambient_cct_cb_fn)(void *user, uint32_t cct_kelvin,
	uint32_t lux, uint64_t timestamp_ns);
int dijun_sys_ambient_cct_subscribe(dijun_ambient_cct_cb_fn cb, void *user);
void dijun_sys_ambient_cct_unsubscribe(void);

enum dijun_hilog_slot {
	DIJUN_HILOG_SLOT_DP_HPD    = 0,
	DIJUN_HILOG_SLOT_COMP_MODE = 1,
	DIJUN_HILOG_SLOT_AOD       = 2,
	DIJUN_HILOG_SLOT_COLOR     = 3,
	DIJUN_HILOG_SLOT_POWER     = 4,
	DIJUN_HILOG_SLOT_OTHER     = 5,
	DIJUN_HILOG_SLOT_COUNT     = 8
};

void dijun_sys_log(const char *line);
void dijun_sys_hilog_mirror(int slot, int level, uint32_t min_interval_ms, const char *line);

const char *dijun_sys_log_primary_path(void);
const char *dijun_sys_log_fallback_path(void);
unsigned long long dijun_sys_log_cap_bytes(void);
int dijun_sys_log_fd(void);
const char *dijun_sys_log_path(void);
unsigned long long dijun_sys_log_bytes_written(void);
unsigned long long dijun_sys_log_existing_bytes(void);
unsigned long long dijun_sys_log_truncated_bytes(void);
int dijun_sys_log_capped(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SYS_H */
