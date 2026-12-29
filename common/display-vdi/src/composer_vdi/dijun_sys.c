/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI —— 真实系统调用实现 + 三路诊断。
 *
 * 诊断行格式保持 "dijun vdi: " 前缀，文件主通道带 per-boot O_TRUNC 轮转与 256 KiB 上限。
 */
#define _GNU_SOURCE
#include "dijun_sys.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/netlink.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_KMSG_PATH "/dev/kmsg"

#ifndef DIJUN_LOG_PRIMARY
#define DIJUN_LOG_PRIMARY "/data/local/tmp/dijun-vdi.log"
#endif
#ifndef DIJUN_LOG_FALLBACK
#define DIJUN_LOG_FALLBACK "/data/vendor/display/dijun-vdi.log"
#endif
#ifndef DIJUN_LOG_CAP_BYTES
#define DIJUN_LOG_CAP_BYTES (256ull * 1024ull)
#endif
#ifndef DIJUN_LOG_MARKER_RESERVE
#define DIJUN_LOG_MARKER_RESERVE 128
#endif

#define DIJUN_LOG_RECORD_MAX 768

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_kmsg_fd = -1;
static int g_kmsg_tried;

static int g_log_fd = -1;
static int g_log_tried;
static int g_log_capped;
static int g_log_primary_errno;
static int g_log_fallback_errno;
static const char *g_log_path;
static int g_log_is_fallback;
static unsigned long long g_log_bytes;
static unsigned long long g_log_existing_bytes;
static unsigned long long g_log_truncated_bytes;

static void kmsg_lazy_open(void)
{
	if (g_kmsg_tried)
		return;
	g_kmsg_tried = 1;
	g_kmsg_fd = open(DIJUN_KMSG_PATH, O_WRONLY | O_CLOEXEC);
}

int dijun_sys_open(const char *path, int flags)
{
	return open(path, flags | O_CLOEXEC);
}

int dijun_sys_open_create(const char *path, int flags, unsigned int mode)
{
	return open(path, flags | O_CLOEXEC, (mode_t)mode);
}

int dijun_sys_open_ro(const char *path)
{
	return open(path, O_RDONLY | O_CLOEXEC);
}

int dijun_sys_close(int fd)
{
	return close(fd);
}

int dijun_sys_ioctl(int fd, unsigned long request, void *arg)
{
	return ioctl(fd, request, arg);
}

void *dijun_sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset)
{
	return mmap(addr, length, prot, flags, fd, (off_t)offset);
}

int dijun_sys_munmap(void *addr, size_t length)
{
	return munmap(addr, length);
}

long dijun_sys_read(int fd, char *buf, size_t length)
{
	return read(fd, buf, length);
}

long dijun_sys_write(int fd, const char *buf, size_t length)
{
	return write(fd, buf, length);
}

int dijun_sys_poll(struct pollfd *fds, unsigned long nfds, int timeout_ms)
{
	return poll(fds, (nfds_t)nfds, timeout_ms);
}

int dijun_sys_eventfd(unsigned int initval, int flags)
{
	return eventfd(initval, flags);
}

int dijun_sys_netlink_open(void)
{
	struct sockaddr_nl nl;
	int rcvbuf = 256 * 1024;
	int fd;

	fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
		NETLINK_KOBJECT_UEVENT);
	if (fd < 0)
		return -1;
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	memset(&nl, 0, sizeof(nl));
	nl.nl_family = AF_NETLINK;
	nl.nl_pid = 0;
	nl.nl_groups = 1u;
	if (bind(fd, (const struct sockaddr *)&nl, sizeof(nl)) != 0) {
		(void)close(fd);
		return -1;
	}
	return fd;
}

int dijun_sys_access(const char *path, int mode)
{
	return access(path, mode);
}

int dijun_sys_file_age_ms(int fd, uint64_t *out_age_ms)
{
	struct stat st;
	struct timespec now;
	int64_t sec_diff;
	int64_t nsec_diff;
	int64_t total_ms;

	if (fd < 0 || out_age_ms == NULL)
		return -EINVAL;
	if (fstat(fd, &st) != 0)
		return -errno;
	if (clock_gettime(CLOCK_REALTIME, &now) != 0)
		return -errno;
	sec_diff = (int64_t)now.tv_sec - (int64_t)st.st_mtim.tv_sec;
	nsec_diff = (int64_t)now.tv_nsec - (int64_t)st.st_mtim.tv_nsec;
	if (sec_diff < 0 || (sec_diff == 0 && nsec_diff < 0)) {
		*out_age_ms = 0ull;
		return 0;
	}
	total_ms = sec_diff * 1000ll + nsec_diff / 1000000ll;
	*out_age_ms = total_ms > 0 ? (uint64_t)total_ms : 0ull;
	return 0;
}

int dijun_sys_dup_cloexec(int fd)
{
	if (fd < 0) {
		errno = EBADF;
		return -1;
	}
	return fcntl(fd, F_DUPFD_CLOEXEC, 0);
}

int dijun_sys_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (int)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

uint64_t dijun_sys_now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int dijun_sys_getpid(void)
{
	return (int)getpid();
}

int dijun_sys_getuid(void)
{
	return (int)getuid();
}

typedef int (*dijun_ohos_get_param_fn)(const char *key, const char *def,
	char *val, uint32_t len);

int dijun_sys_bootanim_window_state(int *out_started, int *out_finished)
{
	static dijun_ohos_get_param_fn s_get_param;
	static int s_probed;
	dijun_ohos_get_param_fn fn;
	char v_start[32];
	char v_fin[32];

	if (out_started != NULL)
		*out_started = 0;
	if (out_finished != NULL)
		*out_finished = 0;

	if (__atomic_load_n(&s_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "GetParameter");
		dijun_ohos_get_param_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_get_param, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&s_get_param, __ATOMIC_RELAXED);
	if (fn == NULL)
		return -ENOSYS;

	memset(v_start, 0, sizeof(v_start));
	memset(v_fin, 0, sizeof(v_fin));
	if (fn("bootevent.bootanimation.started", "false", v_start, (uint32_t)sizeof(v_start)) >= 0) {
		if (out_started != NULL &&
		    (strcmp(v_start, "true") == 0 || strcmp(v_start, "1") == 0))
			*out_started = 1;
	}
	if (fn("bootevent.bootanimation.finished", "false", v_fin, (uint32_t)sizeof(v_fin)) >= 0) {
		if (out_finished != NULL &&
		    (strcmp(v_fin, "true") == 0 || strcmp(v_fin, "1") == 0))
			*out_finished = 1;
	}
	return 0;
}

int dijun_sys_aod_service_active(int *out_active)
{
	static dijun_ohos_get_param_fn s_get_param;
	static int s_probed;
	dijun_ohos_get_param_fn fn;
	char v_pid[32];
	char v_sw[32];

	if (out_active != NULL)
		*out_active = 0;
	if (dijun_sys_access(DIJUN_NATIVE_AOD_DISABLE_PATH, F_OK) == 0)
		return 0;

	if (__atomic_load_n(&s_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "GetParameter");
		dijun_ohos_get_param_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_get_param, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&s_get_param, __ATOMIC_RELAXED);
	if (fn == NULL)
		return -ENOSYS;

	memset(v_sw, 0, sizeof(v_sw));
	(void)fn("persist.dijun.aod.enable", "", v_sw, (uint32_t)sizeof(v_sw));

	memset(v_pid, 0, sizeof(v_pid));
	(void)fn("startup.service.ctl.aod_service.pid", "0", v_pid, (uint32_t)sizeof(v_pid));

	if (out_active != NULL) {
		int has_dev_aod = (dijun_sys_access("/dev/aod", F_OK) == 0 ||
			dijun_sys_access("/data/vendor/display/native_aod_frame.bin", F_OK) == 0) ? 1 : 0;

		*out_active = dijun_vdi_eval_aod_param_active(v_sw, v_pid, has_dev_aod);
	}
	return 0;
}

int dijun_sys_unattended_mode_active(int *out_active)
{
	static dijun_ohos_get_param_fn s_get_param;
	static int s_probed;
	dijun_ohos_get_param_fn fn;
	char v_mode[32];

	if (out_active != NULL)
		*out_active = 0;

	if (__atomic_load_n(&s_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "GetParameter");
		dijun_ohos_get_param_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_get_param, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&s_get_param, __ATOMIC_RELAXED);
	if (fn == NULL)
		return -ENOSYS;

	memset(v_mode, 0, sizeof(v_mode));
	if (fn("persist.dijun.unattended_mode", "0", v_mode, (uint32_t)sizeof(v_mode)) >= 0) {
		if (strcmp(v_mode, "1") == 0 || strcmp(v_mode, "true") == 0 ||
		    strcmp(v_mode, "enable") == 0) {
			if (out_active != NULL)
				*out_active = 1;
		}
	}
	return 0;
}

int dijun_sys_get_param(const char *key, const char *def, char *val, uint32_t cap)
{
	static dijun_ohos_get_param_fn s_get_param;
	static int s_probed;
	dijun_ohos_get_param_fn fn;
	int rc;

	if (key == NULL || key[0] == '\0' || val == NULL || cap < 2u)
		return -EINVAL;
	val[0] = '\0';

	if (__atomic_load_n(&s_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "GetParameter");
		dijun_ohos_get_param_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_get_param, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&s_get_param, __ATOMIC_RELAXED);
	if (fn == NULL)
		return -ENOSYS;

	memset(val, 0, cap);
	rc = fn(key, def != NULL ? def : "", val, cap);
	val[cap - 1u] = '\0';
	return rc >= 0 ? rc : -ENOENT;
}

/*
 * Verified .130 SP10 libsensor_agent.z.so / libsensor_client.z.so ABI:
 *   - SENSOR_TYPE_ID_COLOR = 14
 *   - struct SensorUser (0x90 = 144 B): name[128] (+0x00), callback (+0x80), userData (+0x88)
 *   - struct SensorEvent (0x30 = 48 B): sensorTypeId (+0x00), version (+0x04), timestamp (+0x08),
 *       option (+0x10), mode (+0x14), data (+0x18), dataLen (+0x20), deviceId (+0x24),
 *       sensorId (+0x28), location (+0x2c)
 *   - ColorData payload: float[2] = { lightIntensity (lux), colorTemperature (Kelvin) }
 */
#define DIJUN_OHOS_SENSOR_TYPE_COLOR 14
#define DIJUN_OHOS_COLOR_SAMPLE_NS   300000000ll

struct dijun_ohos_sensor_event {
	int32_t sensor_type_id;
	int32_t version;
	int64_t timestamp;
	uint32_t option;
	int32_t mode;
	uint8_t *data;
	uint32_t data_len;
	int32_t device_id;
	int32_t sensor_id;
	int32_t location;
};

struct dijun_ohos_sensor_user {
	char name[128];
	void (*callback)(struct dijun_ohos_sensor_event *event);
	void *user_data;
};

_Static_assert(sizeof(struct dijun_ohos_sensor_event) == 48u,
	"OHOS SensorEvent ABI size must be 48 bytes");
_Static_assert(offsetof(struct dijun_ohos_sensor_event, data) == 0x18u &&
	offsetof(struct dijun_ohos_sensor_event, data_len) == 0x20u,
	"OHOS SensorEvent data/dataLen offset mismatch");
_Static_assert(sizeof(struct dijun_ohos_sensor_user) == 144u &&
	offsetof(struct dijun_ohos_sensor_user, callback) == 0x80u,
	"OHOS SensorUser ABI layout mismatch");

typedef int32_t (*dijun_sensor_sub_fn)(int32_t sensor_type_id,
	const struct dijun_ohos_sensor_user *user);
typedef int32_t (*dijun_sensor_batch_fn)(int32_t sensor_type_id,
	const struct dijun_ohos_sensor_user *user, int64_t sampling_interval,
	int64_t report_interval);

static pthread_mutex_t g_cct_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cct_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_sensor_agent_dl;
static int g_sensor_agent_probed;
static dijun_sensor_sub_fn g_sensor_subscribe;
static dijun_sensor_batch_fn g_sensor_set_batch;
static dijun_sensor_sub_fn g_sensor_activate;
static dijun_sensor_sub_fn g_sensor_deactivate;
static dijun_sensor_sub_fn g_sensor_unsubscribe;
static struct dijun_ohos_sensor_user g_cct_sensor_user;
static int g_cct_sensor_active;
static uint32_t g_cct_sub_fail_count;
static uint64_t g_cct_sub_next_retry_ms;
static dijun_ambient_cct_cb_fn g_cct_cb;
static void *g_cct_cb_user;

static void dijun_ohos_color_sensor_trampoline(struct dijun_ohos_sensor_event *event)
{
	float vals[2];
	float cct_f = 0.0f;
	float lux_f = 0.0f;
	uint32_t cct_k;
	uint32_t lux_u;
	uint64_t ts_ns;

	if (event == NULL || event->sensor_type_id != DIJUN_OHOS_SENSOR_TYPE_COLOR ||
	    event->data == NULL || event->data_len < sizeof(float))
		return;
	if (event->data_len >= 2u * sizeof(float)) {
		memcpy(vals, event->data, sizeof(vals));
		lux_f = vals[0];
		cct_f = vals[1];
		/* Accept swapped single-channel fallback if [0] is Kelvin and [1] is non-Kelvin */
		if (!(cct_f >= 2000.0f && cct_f <= 12000.0f) &&
		    (vals[0] >= 2000.0f && vals[0] <= 12000.0f)) {
			cct_f = vals[0];
			lux_f = (vals[1] >= 0.0f && vals[1] <= 200000.0f) ? vals[1] : 0.0f;
		}
	} else {
		memcpy(&cct_f, event->data, sizeof(float));
		lux_f = 0.0f;
	}
	if (!(cct_f >= 2000.0f && cct_f <= 12000.0f))
		return;
	if (!(lux_f >= 0.0f && lux_f <= 200000.0f))
		lux_f = 0.0f;
	cct_k = (uint32_t)(cct_f + 0.5f);
	lux_u = (uint32_t)(lux_f + 0.5f);
	ts_ns = (event->timestamp > 0) ? (uint64_t)event->timestamp : dijun_sys_now_ns();

	pthread_mutex_lock(&g_cct_cb_lock);
	if (g_cct_cb != NULL)
		g_cct_cb(g_cct_cb_user, cct_k, lux_u, ts_ns);
	pthread_mutex_unlock(&g_cct_cb_lock);
}

static int probe_sensor_agent_locked(void)
{
	void *sym;

	if (g_sensor_agent_probed)
		return (g_sensor_subscribe != NULL && g_sensor_activate != NULL &&
		        g_sensor_deactivate != NULL && g_sensor_unsubscribe != NULL) ? 0 : -ENOSYS;
	g_sensor_agent_probed = 1;
	g_sensor_agent_dl = dlopen("libsensor_agent.z.so", RTLD_LAZY | RTLD_LOCAL);
	if (g_sensor_agent_dl == NULL)
		g_sensor_agent_dl = dlopen("/system/lib64/libsensor_agent.z.so", RTLD_LAZY | RTLD_LOCAL);
	if (g_sensor_agent_dl == NULL)
		return -ENOSYS;

	sym = dlsym(g_sensor_agent_dl, "SubscribeSensor");
	if (sym != NULL)
		memcpy(&g_sensor_subscribe, &sym, sizeof(sym));
	sym = dlsym(g_sensor_agent_dl, "SetBatch");
	if (sym != NULL)
		memcpy(&g_sensor_set_batch, &sym, sizeof(sym));
	sym = dlsym(g_sensor_agent_dl, "ActivateSensor");
	if (sym != NULL)
		memcpy(&g_sensor_activate, &sym, sizeof(sym));
	sym = dlsym(g_sensor_agent_dl, "DeactivateSensor");
	if (sym != NULL)
		memcpy(&g_sensor_deactivate, &sym, sizeof(sym));
	sym = dlsym(g_sensor_agent_dl, "UnsubscribeSensor");
	if (sym != NULL)
		memcpy(&g_sensor_unsubscribe, &sym, sizeof(sym));

	if (g_sensor_subscribe == NULL || g_sensor_activate == NULL ||
	    g_sensor_deactivate == NULL || g_sensor_unsubscribe == NULL)
		return -ENOSYS;
	return 0;
}

int dijun_sys_ambient_cct_subscribe(dijun_ambient_cct_cb_fn cb, void *user)
{
	const char *optin;
	uint64_t now_ms;
	int32_t rc;

	if (cb == NULL)
		return -EINVAL;
	/*
	 * b000030 Track-2 (D5): Disable direct composer_host -> ISensorService
	 * SubscribeSensor(14) by default to permanently eliminate the 120Hz/8ms
	 * ret:29201 CreateSensorDataChannel storm. Production ambient CCT flows
	 * over Sidecar dijun_sensor_bridge -> ambient_cct.state / AOD IPC with
	 * zero cross-service SELinux expansion.
	 * Opt-in only when DIJUN_ENABLE_NATIVE_SENSOR_AGENT_CCT=1 (guarded by
	 * bounded exponential backoff + permanent latch after 3 failures).
	 */
	optin = getenv("DIJUN_ENABLE_NATIVE_SENSOR_AGENT_CCT");
	if (optin == NULL || strcmp(optin, "1") != 0)
		return -EOPNOTSUPP;

	pthread_mutex_lock(&g_cct_lock);
	if (g_cct_sensor_active) {
		pthread_mutex_lock(&g_cct_cb_lock);
		g_cct_cb = cb;
		g_cct_cb_user = user;
		pthread_mutex_unlock(&g_cct_cb_lock);
		pthread_mutex_unlock(&g_cct_lock);
		return 0;
	}
	if (g_cct_sub_fail_count >= 3u) {
		pthread_mutex_unlock(&g_cct_lock);
		return -EOPNOTSUPP;
	}
	now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
	if (g_cct_sub_next_retry_ms != 0ull && now_ms < g_cct_sub_next_retry_ms) {
		pthread_mutex_unlock(&g_cct_lock);
		return -EAGAIN;
	}
	if (probe_sensor_agent_locked() != 0) {
		g_cct_sub_fail_count = 3u;
		pthread_mutex_unlock(&g_cct_lock);
		return -ENOSYS;
	}
	pthread_mutex_lock(&g_cct_cb_lock);
	g_cct_cb = cb;
	g_cct_cb_user = user;
	pthread_mutex_unlock(&g_cct_cb_lock);

	memset(&g_cct_sensor_user, 0, sizeof(g_cct_sensor_user));
	(void)snprintf(g_cct_sensor_user.name, sizeof(g_cct_sensor_user.name),
		"dijun_composer_cct");
	g_cct_sensor_user.callback = dijun_ohos_color_sensor_trampoline;
	g_cct_sensor_user.user_data = NULL;

	rc = g_sensor_subscribe(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user);
	if (rc != 0) {
		uint64_t backoff_ms = 5000ull << (g_cct_sub_fail_count < 3u ? g_cct_sub_fail_count : 3u);
		g_cct_sub_fail_count++;
		g_cct_sub_next_retry_ms = now_ms + backoff_ms;
		pthread_mutex_lock(&g_cct_cb_lock);
		g_cct_cb = NULL;
		g_cct_cb_user = NULL;
		pthread_mutex_unlock(&g_cct_cb_lock);
		pthread_mutex_unlock(&g_cct_lock);
		return -EIO;
	}
	if (g_sensor_set_batch != NULL)
		(void)g_sensor_set_batch(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user,
			DIJUN_OHOS_COLOR_SAMPLE_NS, DIJUN_OHOS_COLOR_SAMPLE_NS);
	rc = g_sensor_activate(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user);
	if (rc != 0) {
		uint64_t backoff_ms = 5000ull << (g_cct_sub_fail_count < 3u ? g_cct_sub_fail_count : 3u);
		g_cct_sub_fail_count++;
		g_cct_sub_next_retry_ms = now_ms + backoff_ms;
		(void)g_sensor_unsubscribe(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user);
		pthread_mutex_lock(&g_cct_cb_lock);
		g_cct_cb = NULL;
		g_cct_cb_user = NULL;
		pthread_mutex_unlock(&g_cct_cb_lock);
		pthread_mutex_unlock(&g_cct_lock);
		return -EIO;
	}
	g_cct_sub_fail_count = 0u;
	g_cct_sub_next_retry_ms = 0ull;
	g_cct_sensor_active = 1;
	pthread_mutex_unlock(&g_cct_lock);
	return 0;
}

void dijun_sys_ambient_cct_unsubscribe(void)
{
	pthread_mutex_lock(&g_cct_lock);
	if (g_cct_sensor_active) {
		if (g_sensor_deactivate != NULL)
			(void)g_sensor_deactivate(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user);
		if (g_sensor_unsubscribe != NULL)
			(void)g_sensor_unsubscribe(DIJUN_OHOS_SENSOR_TYPE_COLOR, &g_cct_sensor_user);
		g_cct_sensor_active = 0;
	}
	pthread_mutex_lock(&g_cct_cb_lock);
	g_cct_cb = NULL;
	g_cct_cb_user = NULL;
	pthread_mutex_unlock(&g_cct_cb_lock);
	pthread_mutex_unlock(&g_cct_lock);
}

const char *dijun_sys_log_primary_path(void)
{
	return DIJUN_LOG_PRIMARY;
}

const char *dijun_sys_log_fallback_path(void)
{
	return DIJUN_LOG_FALLBACK;
}

unsigned long long dijun_sys_log_cap_bytes(void)
{
	return DIJUN_LOG_CAP_BYTES;
}

int dijun_sys_log_fd(void)
{
	return g_log_fd;
}

const char *dijun_sys_log_path(void)
{
	return g_log_path;
}

unsigned long long dijun_sys_log_bytes_written(void)
{
	return g_log_bytes;
}

unsigned long long dijun_sys_log_existing_bytes(void)
{
	return g_log_existing_bytes;
}

unsigned long long dijun_sys_log_truncated_bytes(void)
{
	return g_log_truncated_bytes;
}

int dijun_sys_log_capped(void)
{
	return g_log_capped;
}

static void kmsg_stderr_write(const char *line)
{
	size_t length;

	if (line == NULL)
		return;
	length = strlen(line);
	kmsg_lazy_open();
	if (g_kmsg_fd >= 0) {
		char buffer[512];
		int n = snprintf(buffer, sizeof(buffer), "dijun vdi: %s\n", line);

		if (n > 0) {
			if (n >= (int)sizeof(buffer))
				n = (int)sizeof(buffer) - 1;
			(void)dijun_sys_write(g_kmsg_fd, buffer, (size_t)n);
		}
	}
	(void)fprintf(stderr, "dijun vdi: %s\n", line);
	(void)length;
}

static int log_open_path(const char *path, int *err_out)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_TRUNC | O_CLOEXEC, 0644);
	unsigned long long previous = 0;

	if (fd < 0) {
		*err_out = errno;
		return -1;
	}
	{
		struct stat st;

		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0)
			previous = (unsigned long long)st.st_size;
	}
	if (ftruncate(fd, 0) != 0)
		previous = 0;
	g_log_truncated_bytes = previous;
	return fd;
}

static void log_file_append(const char *payload);

static void log_file_open(void)
{
	char note[512];
	int fd = -1;
	int uid;

	if (g_log_tried)
		return;
	g_log_tried = 1;

	/* Under composer_host (non-root/non-shell vendor UID), /data/local/tmp is
	 * 0771 root:shell and probing it with O_CREAT triggers kernel dac_override
	 * and dac_read_search AVCs. Open /data/vendor/display/dijun-vdi.log directly. */
	uid = dijun_sys_getuid();
	if (uid == 0 || uid == 2000) {
		fd = log_open_path(DIJUN_LOG_PRIMARY, &g_log_primary_errno);
		if (fd >= 0)
			g_log_path = DIJUN_LOG_PRIMARY;
	} else {
		g_log_primary_errno = EACCES;
	}
	if (fd < 0) {
		fd = log_open_path(DIJUN_LOG_FALLBACK, &g_log_fallback_errno);
		if (fd >= 0) {
			g_log_path = DIJUN_LOG_FALLBACK;
			g_log_is_fallback = 1;
		}
	}
	if (fd < 0) {
		(void)snprintf(note, sizeof(note),
			"file-channel unavailable primary=%s errno=%d fallback=%s errno=%d note=keep-kmsg-stderr",
			DIJUN_LOG_PRIMARY, g_log_primary_errno, DIJUN_LOG_FALLBACK,
			g_log_fallback_errno);
		kmsg_stderr_write(note);
		return;
	}

	g_log_fd = fd;
	g_log_bytes = 0;
	g_log_existing_bytes = g_log_truncated_bytes;
	if (g_log_is_fallback) {
		(void)snprintf(note, sizeof(note),
			"channel=file primary=%s errno=%d note=using-fallback",
			DIJUN_LOG_PRIMARY, g_log_primary_errno);
		log_file_append(note);
	}
	(void)snprintf(note, sizeof(note),
		"channel=file open=%s path=%s cap=%llu mode=0644 rotate=per-boot"
		" note=truncated-%llu-bytes base=%llu",
		g_log_is_fallback ? "fallback" : "primary",
		g_log_path, (unsigned long long)DIJUN_LOG_CAP_BYTES,
		g_log_truncated_bytes, g_log_bytes);
	log_file_append(note);
}

static void log_file_append(const char *payload)
{
	char record[DIJUN_LOG_RECORD_MAX];
	char marker[DIJUN_LOG_MARKER_RESERVE + 64];
	int n;

	if (g_log_fd < 0 || g_log_capped || payload == NULL)
		return;
	n = snprintf(record, sizeof(record), "dijun vdi: mono_ms=%d pid=%d uid=%d %s\n",
		dijun_sys_now_ms(), dijun_sys_getpid(), dijun_sys_getuid(), payload);
	if (n <= 0)
		return;
	if (n >= (int)sizeof(record))
		n = (int)sizeof(record) - 1;
	if (g_log_bytes + (unsigned long long)n + DIJUN_LOG_MARKER_RESERVE >
		DIJUN_LOG_CAP_BYTES) {
		if (g_log_bytes + DIJUN_LOG_MARKER_RESERVE <= DIJUN_LOG_CAP_BYTES) {
			int m = snprintf(marker, sizeof(marker),
				"dijun vdi: mono_ms=%d pid=%d uid=%d capped=1 cap=%llu written=%llu\n",
				dijun_sys_now_ms(), dijun_sys_getpid(), dijun_sys_getuid(),
				DIJUN_LOG_CAP_BYTES, g_log_bytes);

			if (m > 0) {
				ssize_t written = write(g_log_fd, marker,
					(size_t)(m < (int)sizeof(marker) ? m : (int)sizeof(marker) - 1));

				if (written > 0)
					g_log_bytes += (unsigned long long)written;
			}
		}
		g_log_capped = 1;
		return;
	}
	{
		ssize_t written = write(g_log_fd, record, (size_t)n);

		if (written > 0)
			g_log_bytes += (unsigned long long)written;
	}
}

void dijun_sys_log(const char *line)
{
	if (line == NULL)
		return;
	pthread_mutex_lock(&g_log_lock);
	log_file_open();
	log_file_append(line);
	kmsg_stderr_write(line);
	pthread_mutex_unlock(&g_log_lock);
}

typedef int (*dijun_hilog_print_fn)(int type, int level, unsigned int domain,
	const char *tag, const char *fmt, ...);

void dijun_sys_hilog_mirror(int slot, int level, uint32_t min_interval_ms, const char *line)
{
	static dijun_hilog_print_fn s_hilog;
	static int s_hilog_probed;
	static uint64_t s_last_ns[DIJUN_HILOG_SLOT_COUNT];
	static uint32_t s_suppressed[DIJUN_HILOG_SLOT_COUNT];
	dijun_hilog_print_fn fn;
	uint64_t now_ns;
	uint64_t prev_ns;
	uint64_t min_ns;
	uint32_t sup;
	int saved_errno;
	char msg[448];

	if (line == NULL || line[0] == '\0')
		return;
	if (slot < 0 || slot >= DIJUN_HILOG_SLOT_COUNT)
		slot = DIJUN_HILOG_SLOT_OTHER;

	saved_errno = errno;
	if (__atomic_load_n(&s_hilog_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
		dijun_hilog_print_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&s_hilog, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&s_hilog_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&s_hilog, __ATOMIC_RELAXED);
	if (fn == NULL) {
		errno = saved_errno;
		return;
	}

	now_ns = dijun_sys_now_ns();
	min_ns = (uint64_t)min_interval_ms * 1000000ull;
	if (now_ns != 0ull) {
		prev_ns = __atomic_load_n(&s_last_ns[slot], __ATOMIC_RELAXED);
		for (;;) {
			if (min_ns > 0ull && prev_ns != 0ull &&
			    (now_ns <= prev_ns || (now_ns - prev_ns) < min_ns)) {
				(void)__atomic_fetch_add(&s_suppressed[slot], 1u, __ATOMIC_RELAXED);
				errno = saved_errno;
				return;
			}
			if (now_ns <= prev_ns)
				break;
			if (__atomic_compare_exchange_n(&s_last_ns[slot], &prev_ns, now_ns, 1,
			    __ATOMIC_RELAXED, __ATOMIC_RELAXED))
				break;
		}
	}
	sup = __atomic_exchange_n(&s_suppressed[slot], 0u, __ATOMIC_RELAXED);
	/* LogType 3 = LOG_CORE (matches composer_host / libdisplay_composer_service_1.5.z.so). */
	if (sup > 0u) {
		(void)snprintf(msg, sizeof(msg), "%s (suppressed=%u)", line, (unsigned)sup);
		(void)fn(3, level, 0xD002515u, "DIJUN_COMPOSER_VDI", "%{public}s", msg);
	} else {
		(void)fn(3, level, 0xD002515u, "DIJUN_COMPOSER_VDI", "%{public}s", line);
	}
	errno = saved_errno;
}
