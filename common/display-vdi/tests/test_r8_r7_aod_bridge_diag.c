/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host unit test for R8-R7 dijun_aod_bridge diagnostic state file & zero dir-open
 * contract (avoids aod_service -> data_vendor:dir open under Enforcing=1).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/aod_bridge/dijun_aod_bridge.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static int g_hilog_calls = 0;

/* Exported mock HiLogPrint: re-enters intercepted open/close/ioctl to guard against g_lock deadlock. */
__attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
	int fd;
	(void)type;
	(void)level;
	(void)domain;
	(void)tag;
	(void)fmt;
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		(void)ioctl(fd, 0, NULL);
		(void)close(fd);
	}
	errno = EPIPE;
	g_hilog_calls++;
	return 0;
}

static void check(int cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
	}
}

static int read_file_str(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, cap - 1u);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	return 0;
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");
	char dir[256];
	char frame_path[320];
	char diag_path[320];
	char sock_path[320];
	char diag_buf[1024];
	struct dijun_aod_bridge_stats st;
	int aod_fd;
	int heap_fd;
	struct dijun_dmabuf_heap_buffer hbuf;
	uint8_t start_req[56];
	uint8_t dyn_req[12 + 28];
	uint8_t end_req[24];
	uint8_t pause_req[16];
	uint32_t sz;
	uint32_t ct;

	snprintf(dir, sizeof(dir), "%s/aod_br_r8r7_%ld", tmp ? tmp : ".", (long)getpid());
	(void)mkdir(dir, 0755);
	snprintf(frame_path, sizeof(frame_path), "%s/native_aod_frame.bin", dir);
	snprintf(diag_path, sizeof(diag_path), "%s/aod_bridge_diag.state", dir);
	snprintf(sock_path, sizeof(sock_path), "%s/missing_ipc.sock", dir);
	(void)unlink(frame_path);
	(void)unlink(diag_path);

	setenv("DIJUN_NATIVE_AOD_FRAME_PATH", frame_path, 1);
	unsetenv("DIJUN_AOD_BRIDGE_DIAG_PATH");
	setenv("DIJUN_AOD_IPC_SOCK", sock_path, 1);
	dijun_aod_bridge_test_reset();

	aod_fd = open("/dev/aod", O_RDWR | O_CLOEXEC);
	check(aod_fd >= 0, "A1: virtual /dev/aod open succeeds");

	/* START without DynamicFB -> records last_rc=-ENODATA in stats & diag file */
	memset(start_req, 0, sizeof(start_req));
	sz = (uint32_t)sizeof(start_req);
	ct = 1u;
	memcpy(start_req, &sz, 4u);
	memcpy(start_req + 4u, &ct, 4u);
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == 0,
		"A1: START ioctl returns 0 even when empty");
	dijun_aod_bridge_test_get_stats(&st);
	check(st.last_publish_rc == -ENODATA && st.frames_rejected_empty == 1u &&
		st.last_publish_event == 1u && st.diag_writes >= 1u,
		"A1: empty START records last_rc=-ENODATA and writes diag");
	check(read_file_str(diag_path, diag_buf, sizeof(diag_buf)) == 0 &&
		strstr(diag_buf, "event=start\n") != NULL &&
		strstr(diag_buf, "frames_rejected_empty=1\n") != NULL &&
		strstr(diag_buf, "dyn_fb_count=0\n") != NULL,
		"A1: diag file contains event=start & rejected_empty=1");

	/* Allocate small aod_heap bitmap, paint non-black pixel, publish under 0300 dir (no read!) */
	heap_fd = DmabufHeapOpen("aod_heap");
	check(heap_fd >= 0, "A2: DmabufHeapOpen(aod_heap) ok");
	memset(&hbuf, 0, sizeof(hbuf));
	hbuf.fd = -1;
	hbuf.size = 64u * 64u * 4u;
	check(DmabufHeapBufferAlloc((unsigned int)heap_fd, &hbuf) == 0 && hbuf.fd >= 0,
		"A2: DmabufHeapBufferAlloc 64x64 RGBA ok");
	{
		uint32_t *px = (uint32_t *)mmap(NULL, hbuf.size, PROT_READ | PROT_WRITE,
			MAP_SHARED, hbuf.fd, 0);
		check(px != MAP_FAILED, "A2: mmap aod_heap ok");
		if (px != MAP_FAILED) {
			memset(px, 0, hbuf.size);
			px[0] = 0xFFFFFFFFu;
			px[1] = 0xFFFFFFFFu;
			munmap(px, hbuf.size);
		}
	}

	memset(dyn_req, 0, sizeof(dyn_req));
	sz = (uint32_t)sizeof(dyn_req);
	ct = DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB;
	memcpy(dyn_req, &sz, 4u);
	memcpy(dyn_req + 4u, &ct, 4u);
	{
		uint32_t fb_cnt = 1u;
		struct dijun_aod_dynamic_fb_entry e;
		memcpy(dyn_req + 8u, &fb_cnt, 4u);
		memset(&e, 0, sizeof(e));
		e.buf_size = (uint32_t)hbuf.size;
		e.ion_buf_fd = hbuf.fd;
		e.pixel_format = DIJUN_AOD_FMT_RGBA_8888;
		e.src_xres = 64u;
		e.src_yres = 64u;
		memcpy(dyn_req + 12u, &e, sizeof(e));
	}
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB, dyn_req) == 0,
		"A2: SET_DYNAMIC_FB ok");

	/* Strip read bit from dir (0300: write+search only, no O_RDONLY|O_DIRECTORY) */
	if (geteuid() != 0)
		check(chmod(dir, 0300) == 0, "A2: chmod 0300 on output dir ok");

	memset(end_req, 0, sizeof(end_req));
	sz = (uint32_t)sizeof(end_req);
	ct = 6u;
	memcpy(end_req, &sz, 4u);
	memcpy(end_req + 4u, &ct, 4u);
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_END_UPDATE, end_req) == 0,
		"A2: END_UPDATE ok under 0300 dir");
	dijun_aod_bridge_test_get_stats(&st);
	check(st.last_publish_rc == 0 && st.frames_published == 1u &&
		st.last_publish_event == 3u && st.ipc_sent_err == 1u && st.last_ipc_rc != 0,
		"A2: frame published cleanly without dir-open; missing IPC error captured");

	if (geteuid() != 0)
		(void)chmod(dir, 0755);

	check(read_file_str(diag_path, diag_buf, sizeof(diag_buf)) == 0 &&
		strstr(diag_buf, "event=end_update\n") != NULL &&
		strstr(diag_buf, "last_rc=0\n") != NULL &&
		strstr(diag_buf, "frames_published=1\n") != NULL &&
		strstr(diag_buf, "ipc_sent_err=1\n") != NULL,
		"A2: diag file matches end_update & frames_published=1");

	/* PAUSE records event=pause */
	memset(pause_req, 0, sizeof(pause_req));
	sz = (uint32_t)sizeof(pause_req);
	ct = DIJUN_AOD_CMDTYPE_PAUSE;
	memcpy(pause_req, &sz, 4u);
	memcpy(pause_req + 4u, &ct, 4u);
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_PAUSE, pause_req) == 0 && errno != EPIPE,
		"A3: PAUSE ok and HiLogPrint errno=EPIPE does not leak");
	check(read_file_str(diag_path, diag_buf, sizeof(diag_buf)) == 0 &&
		strstr(diag_buf, "event=pause\n") != NULL &&
		strstr(diag_buf, "paused=1\n") != NULL,
		"A3: diag file records pause");
	check(g_hilog_calls >= 1,
		"A4: HiLogPrint mirror invoked outside g_lock without open/ioctl/close reentrancy deadlock");

	(void)DmabufHeapBufferFree(&hbuf);
	DmabufHeapClose((unsigned int)heap_fd);
	close(aod_fd);
	(void)unlink(frame_path);
	(void)unlink(diag_path);
	(void)rmdir(dir);

	printf("R8_R7_AOD_BRIDGE_DIAG pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
