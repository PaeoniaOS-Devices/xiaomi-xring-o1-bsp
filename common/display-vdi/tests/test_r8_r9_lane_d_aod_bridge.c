/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode unit test for R8-r9 Lane D AOD bridge fixes:
 *   - Safe proportional auto-dimming for full-screen wallpaper AOD (e.g. 14.7% OPR)
 *   - Raw hard-cap rejection (>450000 ppm) with -1 / errno=E2BIG on START/RESUME/END_UPDATE
 *   - DIJUN_NATIVE_AOD_AUTO_DIM=0 fail-closed -E2BIG propagation (no silent swallow)
 *   - Extreme DIJUN_NATIVE_AOD_MAX_OPR_PPM=1000 dim-down convergence
 *   - Goodix ultrasonic FP core (720, 2502) r=24px strictly 0x00000000 post-dim
 *   - HiLogPrint LogType=3 (LOG_CORE), WARN (5), and independent state vs error slots
 *   - Diag state fields (raw_opr_ppm, frames_autodimmed, autodim_scale_permil, aod_type)
 *   - fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/aod_bridge/dijun_aod_bridge.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static int g_hilog_warn_core = 0;
static int g_hilog_bad_type = 0;
static int g_hilog_err_seen = 0;
static int g_hilog_open_seen = 0;
static int g_hilog_start_seen = 0;

__attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
	char msg[512];
	const char *payload = NULL;
	va_list ap;

	(void)domain;
	(void)tag;
	msg[0] = '\0';
	va_start(ap, fmt);
	if (fmt != NULL && strcmp(fmt, "%{public}s") == 0) {
		payload = va_arg(ap, const char *);
		if (payload != NULL)
			snprintf(msg, sizeof(msg), "%s", payload);
	} else {
		(void)vsnprintf(msg, sizeof(msg), fmt ? fmt : "", ap);
	}
	va_end(ap);
	if (type != 3)
		__atomic_fetch_add(&g_hilog_bad_type, 1, __ATOMIC_RELAXED);
	if (level >= 5 && type == 3)
		__atomic_fetch_add(&g_hilog_warn_core, 1, __ATOMIC_RELAXED);
	if (strstr(msg, "rc=-7") != NULL)
		__atomic_fetch_add(&g_hilog_err_seen, 1, __ATOMIC_RELAXED);
	if (strstr(msg, "aod-dev-open") != NULL)
		__atomic_fetch_add(&g_hilog_open_seen, 1, __ATOMIC_RELAXED);
	if (strstr(msg, "aod-start ") != NULL)
		__atomic_fetch_add(&g_hilog_start_seen, 1, __ATOMIC_RELAXED);
	errno = EPIPE;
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

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	int n = 0;
	struct dirent *ent;

	if (!d)
		return -1;
	while ((ent = readdir(d)) != NULL) {
		if (ent->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

static int bind_ipc_sock(const char *path)
{
	struct sockaddr_un addr;
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	(void)unlink(path);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int drain_ipc(int sfd, struct dijun_aod_ipc_msg *last)
{
	int cnt = 0;
	struct dijun_aod_ipc_msg m;

	while (recv(sfd, &m, sizeof(m), MSG_DONTWAIT) == (ssize_t)sizeof(m)) {
		if (last)
			*last = m;
		cnt++;
	}
	return cnt;
}

static int register_rect(int aod_fd, int h_fd, uint32_t w, uint32_t h, uint8_t r, uint8_t g, uint8_t b,
	struct dijun_dmabuf_heap_buffer *out_buf)
{
	uint8_t fb_req[12 + sizeof(struct dijun_aod_dynamic_fb_entry)];
	uint8_t gen_req[8 + 4 + sizeof(struct dijun_aod_layer_tlv_entry)];
	struct dijun_aod_dynamic_fb_entry e;
	struct dijun_aod_layer_tlv_entry l;
	uint32_t v;
	uint16_t tt, tl;
	uint8_t *p;
	size_t i;

	memset(out_buf, 0, sizeof(*out_buf));
	out_buf->fd = -1;
	out_buf->size = (size_t)w * (size_t)h * 4u;
	if (DmabufHeapBufferAlloc((unsigned int)h_fd, out_buf) != 0 || out_buf->fd < 0)
		return -1;
	p = (uint8_t *)mmap(NULL, out_buf->size, PROT_READ | PROT_WRITE, MAP_SHARED, out_buf->fd, 0);
	if (p == MAP_FAILED)
		return -1;
	for (i = 0; i < (size_t)w * (size_t)h; i++) {
		p[i * 4u + 0u] = r;
		p[i * 4u + 1u] = g;
		p[i * 4u + 2u] = b;
		p[i * 4u + 3u] = 0xFFu;
	}
	munmap(p, out_buf->size);

	memset(&e, 0, sizeof(e));
	e.buf_size = (uint32_t)out_buf->size;
	e.ion_buf_fd = out_buf->fd;
	e.pixel_format = DIJUN_AOD_FMT_RGBA_8888;
	e.src_xres = w;
	e.src_yres = h;
	v = (uint32_t)sizeof(fb_req); memcpy(fb_req, &v, 4u);
	v = DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB; memcpy(fb_req + 4u, &v, 4u);
	v = 1u; memcpy(fb_req + 8u, &v, 4u);
	memcpy(fb_req + 12u, &e, sizeof(e));
	if (ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB, fb_req) != 0)
		return -1;

	memset(&l, 0, sizeof(l));
	l.w = (uint16_t)w;
	l.h = (uint16_t)h;
	l.pixel_format = DIJUN_AOD_FMT_RGBA_8888;
	l.visible = 1u;
	l.flags = 1u;
	v = (uint32_t)sizeof(gen_req); memcpy(gen_req, &v, 4u);
	v = DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO; memcpy(gen_req + 4u, &v, 4u);
	tt = DIJUN_AOD_TLV_LAYERS; tl = (uint16_t)sizeof(l);
	memcpy(gen_req + 8u, &tt, 2u);
	memcpy(gen_req + 10u, &tl, 2u);
	memcpy(gen_req + 12u, &l, sizeof(l));
	return ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON, gen_req);
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");
	char dir[256], frame_path[320], diag_path[320], sock_path[320];
	int fd0 = count_open_fds();
	int sfd, aod_fd, h_fd;
	struct dijun_dmabuf_heap_buffer buf;
	struct dijun_aod_bridge_stats st;
	struct dijun_aod_ipc_msg ipc;
	uint8_t start_req[56], resume_req[48], end_req[24];
	uint32_t sz, aod_type;

	snprintf(dir, sizeof(dir), "%s/lane_d_aod_br_%ld", tmp ? tmp : ".", (long)getpid());
	(void)mkdir(dir, 0755);
	snprintf(frame_path, sizeof(frame_path), "%s/native_aod_frame.bin", dir);
	snprintf(diag_path, sizeof(diag_path), "%s/aod_bridge_diag.state", dir);
	snprintf(sock_path, sizeof(sock_path), "%s/aod_ipc.sock", dir);
	setenv(DIJUN_NATIVE_AOD_FRAME_ENV, frame_path, 1);
	unsetenv("DIJUN_AOD_BRIDGE_DIAG_PATH");
	setenv("DIJUN_AOD_IPC_SOCK", sock_path, 1);
	setenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV, "80000", 1);
	unsetenv(DIJUN_NATIVE_AOD_AUTODIM_ENV);
	dijun_aod_bridge_test_reset();

	sfd = bind_ipc_sock(sock_path);
	aod_fd = open("/dev/aod", O_RDWR | O_CLOEXEC);
	h_fd = DmabufHeapOpen("aod_heap");
	check(sfd >= 0 && aod_fd >= 0 && h_fd >= 0, "init: sock, /dev/aod, aod_heap ok");
	check(g_hilog_open_seen == 1 && g_hilog_bad_type == 0, "open: one-shot LOG_CORE WARN emitted");

	/* 1. Full-screen 00_sleep.jpeg-like frame (~14.7% OPR: RGB 41,37,31 across 1440x3200, covering FP core!) */
	check(register_rect(aod_fd, h_fd, 1440u, 3200u, 41u, 37u, 31u, &buf) == 0,
		"D1: register 1440x3200 wallpaper AOD (~14.5% OPR)");
	memset(start_req, 0, sizeof(start_req));
	sz = 56u; aod_type = 4u;
	memcpy(start_req, &sz, 4u);
	memcpy(start_req + 36u, &aod_type, 4u);
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == 0,
		"D1: 14.5% full-screen themeType=4 auto-dims and returns 0");
	dijun_aod_bridge_test_get_stats(&st);
	check(st.frames_published == 1u && st.frames_autodimmed == 1u && st.frames_rejected_opr == 0u &&
		st.last_raw_opr_ppm > 130000u && st.last_raw_opr_ppm < 160000u &&
		st.last_opr_ppm <= 80000u && st.last_opr_ppm > 60000u &&
		st.last_autodim_scale_permil >= 450u && st.last_autodim_scale_permil <= 600u,
		"D1: post-dim OPR strictly inside (60k, 80k] and raw_opr/scale recorded");
	check(drain_ipc(sfd, &ipc) == 1 && ipc.cmd == DIJUN_AOD_CMD_NATIVE_FRAME && ipc.force_off == 0u,
		"D1: IPC dispatched for auto-dimmed full-screen AOD");
	check(__atomic_load_n(&g_hilog_start_seen, __ATOMIC_RELAXED) == 1 &&
		__atomic_load_n(&g_hilog_err_seen, __ATOMIC_RELAXED) == 0,
		"D1: aod-start WARN not suppressed by one-shot aod-dev-open and err_seen stays 0");

	/* Verify published file header flag, CRC, and FP core strictly black */
	{
		int ffd = open(frame_path, O_RDONLY | O_CLOEXEC);
		struct dijun_native_aod_file_hdr hdr;
		uint32_t *pix = (uint32_t *)malloc(DIJUN_NATIVE_AOD_PIXEL_BYTES);
		ssize_t nr1 = (ffd >= 0) ? read(ffd, &hdr, sizeof(hdr)) : -1;
		size_t got = 0;
		while (ffd >= 0 && pix != NULL && got < DIJUN_NATIVE_AOD_PIXEL_BYTES) {
			ssize_t r = read(ffd, (uint8_t *)pix + got, DIJUN_NATIVE_AOD_PIXEL_BYTES - got);
			if (r <= 0) break;
			got += (size_t)r;
		}
		if (ffd >= 0) close(ffd);
		check(nr1 == (ssize_t)sizeof(hdr) && got == DIJUN_NATIVE_AOD_PIXEL_BYTES &&
			(hdr.flags & DIJUN_NATIVE_AOD_FLAG_AUTO_DIMMED) != 0u &&
			(hdr.flags & DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED) != 0u &&
			hdr.aod_type == 4u && hdr.opr_ppm <= 80000u &&
			hdr.header_crc32 == dijun_native_aod_hdr_crc32(&hdr) &&
			hdr.pixel_crc32 == dijun_native_aod_crc32_update(0u, pix, DIJUN_NATIVE_AOD_PIXEL_BYTES) &&
			dijun_native_aod_verify_fp_core_black(pix, 1440u, 3200u, 5760u,
				DIJUN_NATIVE_AOD_FP_CX, DIJUN_NATIVE_AOD_FP_CY, DIJUN_NATIVE_AOD_FP_CORE_RADIUS) == 1,
			"D1: file header flags/CRC/aod_type valid and FP core (720,2502) r=24 strictly black");
		free(pix);
	}
	/* Verify diag file includes new telemetry keys */
	{
		char dbuf[1024];
		int dfd = open(diag_path, O_RDONLY | O_CLOEXEC);
		ssize_t dn = (dfd >= 0) ? read(dfd, dbuf, sizeof(dbuf) - 1u) : -1;
		if (dfd >= 0) close(dfd);
		if (dn > 0) dbuf[dn] = '\0'; else dbuf[0] = '\0';
		check(strstr(dbuf, "frames_autodimmed=1\n") != NULL &&
			strstr(dbuf, "raw_opr_ppm=") != NULL &&
			strstr(dbuf, "autodim_scale_permil=") != NULL &&
			strstr(dbuf, "aod_type=4\n") != NULL,
			"D1: aod_bridge_diag.state records autodimmed/raw_opr/scale/aod_type");
	}
	/* Auto-dim disabled -> -E2BIG on same 14.5% frame */
	setenv(DIJUN_NATIVE_AOD_AUTODIM_ENV, "0", 1);
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == -1 && errno == E2BIG,
		"D2: AUTO_DIM=0 rejects 14.5% with -1 / E2BIG");
	unsetenv(DIJUN_NATIVE_AOD_AUTODIM_ENV);
	check(drain_ipc(sfd, NULL) == 0, "D2: no IPC sent on E2BIG");
	check(__atomic_load_n(&g_hilog_err_seen, __ATOMIC_RELAXED) == 1,
		"D2: independent WARN_ERR slot emitted immediately despite recent state log");
	DmabufHeapBufferFree(&buf);

	/* 2. Boundary: 44% raw OPR (<= 450000) auto-dims cleanly */
	check(register_rect(aod_fd, h_fd, 1440u, 3200u, 112u, 112u, 112u, &buf) == 0,
		"D3: register ~43.9% raw OPR frame");
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == 0,
		"D3: ~43.9% (<=45%) auto-dims cleanly");
	dijun_aod_bridge_test_get_stats(&st);
	check(st.last_opr_ppm <= 80000u && st.frames_published == 2u, "D3: post-dim OPR <= 80000");
	(void)drain_ipc(sfd, NULL);
	DmabufHeapBufferFree(&buf);

	/* 3. Over hard cap: 46% raw OPR (> 450000) rejected on START, RESUME, END_UPDATE with -E2BIG */
	check(register_rect(aod_fd, h_fd, 1440u, 3200u, 120u, 120u, 120u, &buf) == 0,
		"D4: register ~47.1% raw OPR frame (>45% hard cap)");
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == -1 && errno == E2BIG,
		"D4: START >45% returns -1 / E2BIG");
	memset(resume_req, 0, sizeof(resume_req)); sz = 48u; memcpy(resume_req, &sz, 4u);
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_RESUME, resume_req) == -1 && errno == E2BIG,
		"D4: RESUME >45% returns -1 / E2BIG");
	memset(end_req, 0, sizeof(end_req)); sz = 24u; memcpy(end_req, &sz, 4u);
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_END_UPDATE, end_req) == -1 && errno == E2BIG,
		"D4: END_UPDATE >45% returns -1 / E2BIG");
	check(drain_ipc(sfd, NULL) == 0, "D4: zero IPC emitted across 3 hard-cap rejections");
	DmabufHeapBufferFree(&buf);

	/* 4. 100% pure white burn-in frame strictly rejected */
	check(register_rect(aod_fd, h_fd, 1440u, 3200u, 255u, 255u, 255u, &buf) == 0,
		"D5: register 100% white burn-in frame");
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == -1 && errno == E2BIG,
		"D5: 100% white rejected with -1 / E2BIG");
	DmabufHeapBufferFree(&buf);

	/* 5. Extreme dim-down convergence: max_opr=1000 ppm with 2% raw frame */
	setenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV, "1000", 1);
	check(register_rect(aod_fd, h_fd, 400u, 400u, 150u, 150u, 150u, &buf) == 0,
		"D6: register 400x400 frame with max_opr=1000");
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == 0,
		"D6: extreme dim-down converges");
	dijun_aod_bridge_test_get_stats(&st);
	check(st.last_opr_ppm <= 1000u && st.frames_published == 3u, "D6: post-dim OPR <= 1000");
	(void)drain_ipc(sfd, NULL);
	DmabufHeapBufferFree(&buf);
	unsetenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV);

	check(g_hilog_bad_type == 0 && g_hilog_warn_core >= 2,
		"D7: all HiLogPrint calls use LOG_CORE=3 and WARN>=5");

	DmabufHeapClose((unsigned int)h_fd);
	close(aod_fd);
	close(sfd);

	/* 6. Cold-start rejection on 100% white must keep started=0 (and RESUME while paused keeps paused=1) */
	dijun_aod_bridge_test_reset();
	aod_fd = open("/dev/aod", O_RDWR | O_CLOEXEC);
	h_fd = DmabufHeapOpen("aod_heap");
	check(aod_fd >= 0 && h_fd >= 0, "D8: fresh reset reopen ok");
	check(register_rect(aod_fd, h_fd, 1440u, 3200u, 255u, 255u, 255u, &buf) == 0,
		"D8: register 100% white frame on cold start");
	errno = 0;
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == -1 && errno == E2BIG,
		"D8: cold START on 100% white returns -1 / E2BIG");
	{
		char dbuf[1024];
		int dfd = open(diag_path, O_RDONLY | O_CLOEXEC);
		ssize_t dn = (dfd >= 0) ? read(dfd, dbuf, sizeof(dbuf) - 1u) : -1;
		if (dfd >= 0) close(dfd);
		if (dn > 0) dbuf[dn] = '\0'; else dbuf[0] = '\0';
		check(strstr(dbuf, "started=0\n") != NULL,
			"D8: cold START failure keeps started=0 in diag state");
	}
	{
		uint8_t pause_req[16];
		uint32_t ct = DIJUN_AOD_CMDTYPE_PAUSE;
		memset(pause_req, 0, sizeof(pause_req));
		sz = 16u; memcpy(pause_req, &sz, 4u); memcpy(pause_req + 4u, &ct, 4u);
		check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_PAUSE, pause_req) == 0, "D8: PAUSE ok");
		errno = 0;
		check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_RESUME, resume_req) == -1 && errno == E2BIG,
			"D8: RESUME on 100% white returns -1 / E2BIG");
		char dbuf[1024];
		int dfd = open(diag_path, O_RDONLY | O_CLOEXEC);
		ssize_t dn = (dfd >= 0) ? read(dfd, dbuf, sizeof(dbuf) - 1u) : -1;
		if (dfd >= 0) close(dfd);
		if (dn > 0) dbuf[dn] = '\0'; else dbuf[0] = '\0';
		check(strstr(dbuf, "started=0\n") != NULL && strstr(dbuf, "paused=1\n") != NULL,
			"D8: failed RESUME preserves started=0 paused=1");
	}
	DmabufHeapBufferFree(&buf);
	DmabufHeapClose((unsigned int)h_fd);
	close(aod_fd);
	(void)unlink(frame_path);
	(void)unlink(diag_path);
	(void)unlink(sock_path);
	(void)rmdir(dir);
	check(count_open_fds() == fd0, "FINAL: fd_delta == 0");
	printf("LANE_D_AOD_BRIDGE pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
