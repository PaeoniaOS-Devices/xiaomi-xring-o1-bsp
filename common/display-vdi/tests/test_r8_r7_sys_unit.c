/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host unit & TSan test for real dijun_sys.c:
 *   - dijun_sys_aod_service_active (ignores read-only libdijun_aod_bridge.z.so,
 *     honors /data/vendor/dijun/native_aod.disable, /dev/aod, native_aod_frame.bin,
 *     and persist.dijun.aod.enable).
 *   - dijun_sys_hilog_mirror (LogType=3 LOG_CORE, errno preservation, rate-limit
 *     suppressed counter, monotonic CAS never writing back an older timestamp,
 *     and concurrent 4-thread TSan stress).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_sys.h"

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern int __real_access(const char *path, int mode);
extern int __real_clock_gettime(clockid_t clk_id, struct timespec *tp);

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
	}
}

/* Mock filesystem presence via --wrap=access */
static int g_has_bridge_so = 0;
static int g_has_dev_aod = 0;
static int g_has_native_frame = 0;
static int g_has_native_disable = 0;

int __wrap_access(const char *path, int mode)
{
	if (path != NULL) {
		if (strcmp(path, "/vendor/lib64/libdijun_aod_bridge.z.so") == 0)
			return g_has_bridge_so ? 0 : (errno = ENOENT, -1);
		if (strcmp(path, "/dev/aod") == 0)
			return g_has_dev_aod ? 0 : (errno = ENOENT, -1);
		if (strcmp(path, "/data/vendor/display/native_aod_frame.bin") == 0)
			return g_has_native_frame ? 0 : (errno = ENOENT, -1);
		if (strcmp(path, DIJUN_NATIVE_AOD_DISABLE_PATH) == 0)
			return g_has_native_disable ? 0 : (errno = ENOENT, -1);
	}
	return __real_access(path, mode);
}

/* Deterministic monotonic clock injection via --wrap=clock_gettime */
static uint64_t g_fake_mono_ns = 0ull;

int __wrap_clock_gettime(clockid_t clk_id, struct timespec *tp)
{
	uint64_t f = __atomic_load_n(&g_fake_mono_ns, __ATOMIC_ACQUIRE);

	if (clk_id == CLOCK_MONOTONIC && f != 0ull && tp != NULL) {
		tp->tv_sec = (time_t)(f / 1000000000ull);
		tp->tv_nsec = (long)(f % 1000000000ull);
		return 0;
	}
	return __real_clock_gettime(clk_id, tp);
}

/* Exported mock OHOS GetParameter (resolved via dlsym RTLD_DEFAULT with -rdynamic) */
static char g_param_sw[32] = "";
static char g_param_pid[32] = "0";

__attribute__((visibility("default")))
int GetParameter(const char *key, const char *def, char *val, uint32_t len)
{
	const char *src = def ? def : "";

	if (key != NULL && strcmp(key, "persist.dijun.aod.enable") == 0)
		src = g_param_sw;
	else if (key != NULL && strcmp(key, "startup.service.ctl.aod_service.pid") == 0)
		src = g_param_pid;
	if (val != NULL && len > 0u) {
		int n = snprintf(val, len, "%s", src);
		return n >= 0 ? n : -1;
	}
	return -1;
}

/* Exported mock HiLogPrint (resolved via dlsym RTLD_DEFAULT with -rdynamic) */
static pthread_mutex_t g_hl_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_hl_calls = 0;
static int g_hl_bad_type = 0;
static int g_hl_last_type = -1;
static char g_hl_last_msg[512];

__attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
	va_list ap;
	const char *s = "";

	(void)level;
	(void)domain;
	(void)tag;
	(void)fmt;
	va_start(ap, fmt);
	s = va_arg(ap, const char *);
	va_end(ap);

	pthread_mutex_lock(&g_hl_mu);
	g_hl_calls++;
	g_hl_last_type = type;
	if (type != 3)
		g_hl_bad_type++;
	snprintf(g_hl_last_msg, sizeof(g_hl_last_msg), "%s", s ? s : "");
	pthread_mutex_unlock(&g_hl_mu);

	errno = EPIPE;
	return 0;
}

static void *hilog_worker(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < 200; i++)
		dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_OTHER, 4, 1u, "tsan-burst");
	return NULL;
}

int main(void)
{
	int active = -1;
	int rc;
	int before;
	pthread_t th[4];
	int i;

	/* S1: Read-only libdijun_aod_bridge.z.so alone must NOT make has_dev_aod true */
	snprintf(g_param_sw, sizeof(g_param_sw), "%s", "");
	snprintf(g_param_pid, sizeof(g_param_pid), "%s", "1234");
	g_has_bridge_so = 1;
	g_has_dev_aod = 0;
	g_has_native_frame = 0;
	g_has_native_disable = 0;
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 0, "S1: bridge .so alone + pid=1234 -> inactive");

	/* S2: native_aod_frame.bin or /dev/aod + pid=1234 -> active */
	g_has_native_frame = 1;
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 1, "S2: native_aod_frame.bin + pid=1234 -> active");
	g_has_native_frame = 0;
	g_has_dev_aod = 1;
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 1, "S2: /dev/aod + pid=1234 -> active");

	/* S3: native_aod.disable overrides /dev/aod, pid=1234, and persist=1 */
	g_has_native_disable = 1;
	snprintf(g_param_sw, sizeof(g_param_sw), "%s", "1");
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 0, "S3: native_aod.disable overrides persist=1 and /dev/aod");
	g_has_native_disable = 0;

	/* S4: explicit persist.dijun.aod.enable=1 / 0 / false */
	g_has_dev_aod = 0;
	g_has_bridge_so = 0;
	snprintf(g_param_pid, sizeof(g_param_pid), "%s", "0");
	snprintf(g_param_sw, sizeof(g_param_sw), "%s", "1");
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 1, "S4: persist=1 enables even without /dev/aod or pid");
	g_has_dev_aod = 1;
	snprintf(g_param_pid, sizeof(g_param_pid), "%s", "1234");
	snprintf(g_param_sw, sizeof(g_param_sw), "%s", "0");
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 0, "S4: persist=0 disables even with /dev/aod and pid");
	snprintf(g_param_sw, sizeof(g_param_sw), "%s", "false");
	rc = dijun_sys_aod_service_active(&active);
	check(rc == 0 && active == 0, "S4: persist=false disables even with /dev/aod and pid");

	/* S5: dijun_sys_hilog_mirror LogType=3 & errno preservation */
	__atomic_store_n(&g_fake_mono_ns, 1000000000ull, __ATOMIC_RELEASE);
	errno = ENOENT;
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 4, 0u, "hello-aod");
	check(errno == ENOENT, "S5: errno preserved across HiLogPrint");
	pthread_mutex_lock(&g_hl_mu);
	check(g_hl_calls == 1 && g_hl_last_type == 3 && g_hl_bad_type == 0,
		"S5: LogType == 3 (LOG_CORE)");
	pthread_mutex_unlock(&g_hl_mu);

	/* S6: Monotonic CAS never writes back an older timestamp */
	before = g_hl_calls;
	__atomic_store_n(&g_fake_mono_ns, 10000000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 500u, "t10");
	__atomic_store_n(&g_fake_mono_ns, 12000000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 500u, "t12");
	/* Older unthrottled timestamp (11s < 12s) must not regress s_last_ns */
	__atomic_store_n(&g_fake_mono_ns, 11000000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 0u, "t11-old");
	/* Older throttled timestamp (11.5s < 12s) is suppressed */
	__atomic_store_n(&g_fake_mono_ns, 11500000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 500u, "t11.5-old");
	/* 12.2s - 12.0s = 200ms < 500ms -> still suppressed (would emit if regressed to 11s) */
	__atomic_store_n(&g_fake_mono_ns, 12200000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 500u, "t12.2-sup");
	check(g_hl_calls == before + 3, "S6: monotonic guard kept 12s anchor and suppressed older/early calls");
	/* 12.6s -> emits with (suppressed=2) */
	__atomic_store_n(&g_fake_mono_ns, 12600000000ull, __ATOMIC_RELEASE);
	dijun_sys_hilog_mirror(DIJUN_HILOG_SLOT_DP_HPD, 4, 500u, "t12.6-emit");
	check(g_hl_calls == before + 4 && strstr(g_hl_last_msg, "(suppressed=2)") != NULL,
		"S6: emit after window reports (suppressed=2)");

	/* S7: 4-thread TSan concurrent stress on real monotonic clock */
	__atomic_store_n(&g_fake_mono_ns, 0ull, __ATOMIC_RELEASE);
	for (i = 0; i < 4; i++)
		check(pthread_create(&th[i], NULL, hilog_worker, NULL) == 0, "S7: spawn worker");
	for (i = 0; i < 4; i++)
		pthread_join(th[i], NULL);
	pthread_mutex_lock(&g_hl_mu);
	check(g_hl_bad_type == 0 && g_hl_calls >= before + 5,
		"S7: 4-thread concurrent mirror clean and LogType=3");
	pthread_mutex_unlock(&g_hl_mu);

	printf("R8_R7_SYS_UNIT pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
