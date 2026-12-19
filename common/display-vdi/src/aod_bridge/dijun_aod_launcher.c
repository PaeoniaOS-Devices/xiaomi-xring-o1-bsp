/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-S2 (P1-07): Formal Phase 2 Enforcing=1 same-domain launcher for aod_service.
 *
 * Why a same-domain launcher instead of init-level LD_PRELOAD in aod_service.cfg:
 *   Under Phase 2 Enforcing=1, init -> aod_service crosses a SELinux domain boundary
 *   and neverallow forbids (process (noatsecure)), so the kernel sets AT_SECURE=1
 *   and musl strips init-supplied LD_PRELOAD.
 *   Installing /system/bin/dijun_aod_launcher labeled u:object_r:samain_exec:s0
 *   lets init enter u:r:aod_service:s0 cleanly with ZERO env LD_PRELOAD, then
 *   dijun_aod_launcher performs a same-domain execv("/system/bin/sa_main", ...)
 *   (AT_SECURE=0) with LD_PRELOAD=/vendor/lib64/libdijun_aod_bridge.z.so when
 *   enabled, or cleanly unsets LD_PRELOAD and execs stock sa_main when disabled
 *   or bridge library is absent (preserving pure-black composer_vdi AOD fallback).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_AOD_LAUNCHER_BRIDGE_SO   "/vendor/lib64/libdijun_aod_bridge.z.so"
#define DIJUN_AOD_LAUNCHER_SA_MAIN     "/system/bin/sa_main"
#define DIJUN_AOD_LAUNCHER_DISABLE_FLG "/data/vendor/dijun/native_aod.disable"
#define DIJUN_AOD_LAUNCHER_CONF_PATH   "/data/vendor/dijun/aod.conf"

static int is_regular_nonempty(const char *path)
{
	struct stat st;

	if (path == NULL || path[0] != '/')
		return 0;
	if (stat(path, &st) != 0)
		return 0;
	return (S_ISREG(st.st_mode) && st.st_size > 0) ? 1 : 0;
}

static int file_exists_any(const char *path)
{
	struct stat st;

	if (path == NULL || path[0] != '/')
		return 0;
	return (stat(path, &st) == 0) ? 1 : 0;
}

static int conf_disables_native_aod(const char *conf_path)
{
	char buf[1024];
	int fd;
	ssize_t n;
	size_t total = 0u;
	char *line;
	char *next;

	if (conf_path == NULL || conf_path[0] != '/')
		return 0;
	fd = open(conf_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return 0;
	while (total + 1u < sizeof(buf)) {
		n = read(fd, buf + total, sizeof(buf) - 1u - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	(void)close(fd);
	buf[total] = '\0';

	line = buf;
	while (line != NULL && *line != '\0') {
		next = strchr(line, '\n');
		if (next != NULL) {
			*next = '\0';
			next++;
		}
		while (*line == ' ' || *line == '\t' || *line == '\r')
			line++;
		if (strncmp(line, "enable=0", 8u) == 0 ||
		    strncmp(line, "native_aod=0", 12u) == 0 ||
		    strncmp(line, "force_off=1", 11u) == 0)
			return 1;
		line = next;
	}
	return 0;
}

static const char *resolve_path_opt(const char *fallback, const char *test_env)
{
#ifdef DIJUN_HOST_TEST
	const char *env = getenv(test_env);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
#else
	(void)test_env;
#endif
	return fallback;
}

int main(int argc, char **argv)
{
	const char *bridge_so = resolve_path_opt(DIJUN_AOD_LAUNCHER_BRIDGE_SO,
		"DIJUN_AOD_LAUNCHER_BRIDGE_SO");
	const char *sa_main = resolve_path_opt(DIJUN_AOD_LAUNCHER_SA_MAIN,
		"DIJUN_AOD_LAUNCHER_SA_MAIN");
	const char *disable_flag = resolve_path_opt(DIJUN_AOD_LAUNCHER_DISABLE_FLG,
		"DIJUN_AOD_LAUNCHER_DISABLE_FLAG");
	const char *conf_path = resolve_path_opt(DIJUN_AOD_LAUNCHER_CONF_PATH,
		"DIJUN_AOD_LAUNCHER_CONF_PATH");
	int use_bridge = 1;
	const char *reason = "enabled";

	if (file_exists_any(disable_flag)) {
		use_bridge = 0;
		reason = "disable_flag";
	} else if (conf_disables_native_aod(conf_path)) {
		use_bridge = 0;
		reason = "conf_disabled";
	} else if (!is_regular_nonempty(bridge_so)) {
		use_bridge = 0;
		reason = "bridge_missing";
	}

	if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
		printf("DIJUN_AOD_LAUNCHER_SELFTEST=PASS mode=%s reason=%s preload=%s target=%s\n",
			use_bridge ? "native_bridge" : "stock_fallback",
			reason, bridge_so, sa_main);
		return 0;
	}
	if (argc >= 2 && strcmp(argv[1], "--dry-run") == 0) {
		printf("MODE=%s REASON=%s PRELOAD=%s TARGET=%s\n",
			use_bridge ? "native_bridge" : "stock_fallback",
			reason, use_bridge ? bridge_so : "", sa_main);
		return 0;
	}

	if (use_bridge)
		(void)setenv("LD_PRELOAD", bridge_so, 1);
	else
		(void)unsetenv("LD_PRELOAD");

	argv[0] = (char *)sa_main;
	execv(sa_main, argv);
	fprintf(stderr, "dijun_aod_launcher: execv(%s) failed errno=%d\n", sa_main, errno);
	return 127;
}
