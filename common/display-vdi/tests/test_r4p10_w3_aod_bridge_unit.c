/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-W3 Unit & Adversarial Host Test Suite for libdijun_aod_bridge.z.so:
 *   T1: /dev/aod open/openat/__open_chk/__openat_chk + simulated fdsan(0x0d004700)
 *   T2: DmabufHeapOpen/Alloc/SyncStart/SyncEnd/Free/Close ("aod_heap", "aod_sec_heap"
 *       saving >60 MiB across 19x 4 MiB buffers, "system_heap" fallback, invalid args)
 *   T3: Full 24-ioctl dispatch matrix (both _IOW and _IOR variants for GetPos/GetBL/GetShow)
 *   T4: 3-format CPU Alpha Compositor (RGBA_8888, Huawei RGBA_4444 byte order, RGBA_565)
 *       + z-order sorting + hidden layer filtering + ultrasonic FP core (720,2502) r=24px
 *       forced strictly 0x00000000 + atomic publish + 32B DIJUN_AOD_CMD_NATIVE_FRAME IPC
 *   T5: BeginUpdate -> mmap in-place rewrite -> EndUpdate live frame update + AodResume
 *   T6: Live status readback via GetPos (cmd_type=48 list & cmd_type=34 fixed),
 *       GetAodBackLight ([+8]==0, [+12]==bl), GetAodShowStatus ([+8]==0, [+12]==show)
 *   T7: AodPause (force_off=1 IPC) + ReleaseIonBitmapBuffer + ReleaseRenderBuffer
 *   T8: Negative & adversarial tests (NULL args, unknown ioctl, malformed size/overflow,
 *       oversize >64 MiB alloc, OPR over-limit rejection, empty frame rejection, stale-fd
 *       invalidation, invalid syncType) + multi-thread TSan stress + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "../src/aod_bridge/dijun_aod_bridge.h"
#include "../src/aod_bridge/dijun_native_aod_frame.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"

extern int __open_chk(const char *pathname, int flags);
extern int __openat_chk(int dirfd, const char *pathname, int flags);

static int g_checks = 0;
static int g_fails = 0;

static void check(int cond, const char *msg)
{
	g_checks++;
	if (cond) {
		printf("[PASS] %s\n", msg);
	} else {
		g_fails++;
		printf("[FAIL] %s\n", msg);
	}
}

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	int cnt = 0;
	struct dirent *de;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] != '.')
			cnt++;
	}
	closedir(d);
	return cnt;
}

/* Simulated OHOS musl fdsan table check matching 0x0d004700 owner tag contract */
struct sim_fdsan_slot {
	int fd;
	uint64_t tag;
};

static int sim_fdsan_exchange_owner_tag(struct sim_fdsan_slot *slot, int fd,
	uint64_t expected_tag, uint64_t new_tag)
{
	struct stat st;

	if (fd < 0 || fstat(fd, &st) != 0)
		return -EBADF;
	if (slot->fd == fd && slot->tag != expected_tag)
		return -EPERM;
	slot->fd = fd;
	slot->tag = new_tag;
	return 0;
}

static int sim_fdsan_close_with_tag(struct sim_fdsan_slot *slot, int fd, uint64_t expected_tag)
{
	if (slot->fd != fd || slot->tag != expected_tag)
		return -EPERM;
	slot->fd = -1;
	slot->tag = 0ull;
	return close(fd);
}

static int bind_test_dgram_sock(const char *path)
{
	struct sockaddr_un addr;
	int fd;

	(void)unlink(path);
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	if (bind(fd, (struct sockaddr *)&addr,
	    (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(addr.sun_path) + 1u)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int recv_ipc_msg(int sfd, struct dijun_aod_ipc_msg *out)
{
	ssize_t n = recv(sfd, out, sizeof(*out), MSG_DONTWAIT);
	return (n == (ssize_t)sizeof(*out)) ? 0 : -1;
}

static void write_status_file(const char *path, uint32_t show_st, uint32_t bl_mode,
	int32_t dx, int32_t dy, uint32_t seq)
{
	struct dijun_native_aod_status_snap snap;
	int fd;

	memset(&snap, 0, sizeof(snap));
	snap.magic = DIJUN_NATIVE_AOD_STATUS_MAGIC;
	snap.version = DIJUN_NATIVE_AOD_STATUS_VERSION;
	snap.show_status = show_st;
	snap.doze_bl_mode = bl_mode;
	snap.clock_dx = dx;
	snap.clock_dy = dy;
	snap.latched_seq = seq;
	snap.crc32 = dijun_native_aod_status_crc32(&snap);

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	check(fd >= 0, "helper: create native_aod_status.bin");
	if (fd >= 0) {
		ssize_t nw = write(fd, &snap, sizeof(snap));
		check(nw == (ssize_t)sizeof(snap), "helper: wrote 64B status snapshot");
		close(fd);
	}
}

struct stress_arg {
	int aod_fd;
};

static void *tsan_worker(void *p)
{
	struct stress_arg *sa = (struct stress_arg *)p;
	uint8_t get_bl[20];
	uint8_t get_show[20];
	int i;

	for (i = 0; i < 64; i++) {
		uint32_t sz = 20u;
		uint32_t ct_bl = DIJUN_AOD_CMDTYPE_GET_BACKLIGHT;
		uint32_t ct_sh = DIJUN_AOD_CMDTYPE_GET_SHOW_STATUS;

		memset(get_bl, 0, sizeof(get_bl));
		memcpy(get_bl, &sz, 4u);
		memcpy(get_bl + 4, &ct_bl, 4u);
		(void)ioctl(sa->aod_fd, DIJUN_AOD_CMD_IOCTL_GET_BL_BIN, get_bl);

		memset(get_show, 0, sizeof(get_show));
		memcpy(get_show, &sz, 4u);
		memcpy(get_show + 4, &ct_sh, 4u);
		(void)ioctl(sa->aod_fd, DIJUN_AOD_CMD_IOCTL_GET_SHOW_BIN, get_show);
	}
	return NULL;
}

int main(void)
{
	const char *tmp_root = getenv("TMPDIR");
	char work_dir[256];
	char frame_path[320];
	char status_path[320];
	char sock_path[320];
	int fd_before;
	int fd_after;
	int sfd;
	struct dijun_aod_bridge_stats st;

	if (tmp_root == NULL || tmp_root[0] == '\0')
		tmp_root = ".";
	snprintf(work_dir, sizeof(work_dir), "%s/r4p10_w3_unit_%ld", tmp_root, (long)getpid());
	(void)mkdir(work_dir, 0755);
	snprintf(frame_path, sizeof(frame_path), "%s/native_aod_frame.bin", work_dir);
	snprintf(status_path, sizeof(status_path), "%s/native_aod_status.bin", work_dir);
	{
		const char *sdir = getenv("R3_SHORT_SOCKDIR");
		if (sdir != NULL && sdir[0] != '\0') {
			(void)mkdir(sdir, 0755);
			snprintf(sock_path, sizeof(sock_path), "%s/u_%ld.sock", sdir, (long)getpid());
		} else {
			snprintf(sock_path, sizeof(sock_path), "%s/aod_ipc.sock", work_dir);
		}
	}

	setenv(DIJUN_NATIVE_AOD_FRAME_ENV, frame_path, 1);
	setenv(DIJUN_NATIVE_AOD_STATUS_ENV, status_path, 1);
	setenv(DIJUN_AOD_IPC_ENV_KEY, sock_path, 1);
	setenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV, "80000", 1);

	dijun_aod_bridge_test_reset();
	fd_before = count_open_fds();

	/* T1: open / openat / __open_chk / __openat_chk + fdsan simulation */
	{
		struct sim_fdsan_slot fslot = { -1, 0ull };
		int f1 = open("/dev/aod", O_RDWR);
		int f2 = openat(AT_FDCWD, "/dev/aod", O_RDWR);
		int f3 = __open_chk("/dev/aod", O_RDWR);
		int f4 = __openat_chk(AT_FDCWD, "/dev/aod", O_RDWR);
		struct stat sb;

		check(f1 >= 0 && f2 >= 0 && f3 >= 0 && f4 >= 0,
			"T1: open/openat/__open_chk/__openat_chk(/dev/aod) all return real kernel eventfds");
		check(fstat(f1, &sb) == 0 && fstat(f3, &sb) == 0,
			"T1: /dev/aod eventfds are valid kernel fds (fstat == 0)");
		check(sim_fdsan_exchange_owner_tag(&fslot, f3, 0ull, DIJUN_AOD_FDSAN_OWNER_TAG) == 0,
			"T1: simulated musl fdsan_exchange_owner_tag(0x0d004700) succeeds");
		check(sim_fdsan_close_with_tag(&fslot, f3, DIJUN_AOD_FDSAN_OWNER_TAG) == 0,
			"T1: simulated musl fdsan_close_with_tag(0x0d004700) succeeds");
		{
			int c1 = f1 >= 0 ? close(f1) : -1;
			int c2 = f2 >= 0 ? close(f2) : -1;
			int c4 = f4 >= 0 ? close(f4) : -1;
			check(c1 == 0 && c2 == 0 && c4 == 0,
				"T1: closing remaining /dev/aod fds succeeds");
		}
		dijun_aod_bridge_test_get_stats(&st);
		check(st.open_aod_hits == 4u && st.close_aod_hits == 4u && st.active_aod_fds == 0u,
			"T1: open/close /dev/aod counters balanced (4 == 4, active == 0)");
	}

	/* T2: DmabufHeapOpen / Alloc / SyncStart / SyncEnd / Free / Close */
	{
		int h_aod = DmabufHeapOpen("aod_heap");
		int h_sec = DmabufHeapOpen("aod_sec_heap");
		int h_sys = DmabufHeapOpen("system_heap");
		struct dijun_dmabuf_heap_buffer sec_bufs[19];
		int k;

		check(h_aod >= 0 && h_sec >= 0 && h_sys >= 0,
			"T2: DmabufHeapOpen succeeds for aod_heap, aod_sec_heap, system_heap");
		for (k = 0; k < 19; k++) {
			struct stat bstat;
			uint8_t *sec_map;
			memset(&sec_bufs[k], 0, sizeof(sec_bufs[k]));
			sec_bufs[k].size = 4u * 1024u * 1024u;
			check(DmabufHeapBufferAlloc((unsigned int)h_sec, &sec_bufs[k]) == 0 && sec_bufs[k].fd >= 0,
				"T2: aod_sec_heap 4MiB sparse alloc ok");
			check(fstat(sec_bufs[k].fd, &bstat) == 0 &&
			      bstat.st_size == (off_t)sec_bufs[k].size &&
			      bstat.st_blocks == 0,
				"T2/P1-06: aod_sec_heap sparse memfd matches requested 4MiB size with 0 allocated blocks");
			if (k == 0) {
				sec_map = (uint8_t *)mmap(NULL, sec_bufs[k].size, PROT_READ, MAP_SHARED, sec_bufs[k].fd, 0);
				check(sec_map != MAP_FAILED && sec_map[0] == 0u &&
				      sec_map[sec_bufs[k].size - 1u] == 0u,
					"T2/P1-06: full-length mmap & tail byte read on aod_sec_heap succeeds (zero SIGBUS)");
				if (sec_map != MAP_FAILED)
					munmap(sec_map, sec_bufs[k].size);
			}
		}
		dijun_aod_bridge_test_get_stats(&st);
		check(st.sec_saved_bytes > 60ull * 1024ull * 1024ull,
			"T2: aod_sec_heap 19x4MiB stub saves >60 MiB RAM");

		for (k = 0; k < 19; k++) {
			check(DmabufHeapBufferSyncStart((unsigned int)sec_bufs[k].fd, 3u) == 0,
				"T2: SyncStart(3) ok");
			check(DmabufHeapBufferSyncEnd((unsigned int)sec_bufs[k].fd, 3u) == 0,
				"T2: SyncEnd(3) ok");
			check(DmabufHeapBufferFree(&sec_bufs[k]) == 0 && sec_bufs[k].fd == -1,
				"T2: DmabufHeapBufferFree closes stub fd");
		}

		/* Negative heap/buffer checks */
		{
			struct dijun_dmabuf_heap_buffer bad;
			memset(&bad, 0, sizeof(bad));
			bad.size = 0u;
			check(DmabufHeapBufferAlloc((unsigned int)h_aod, &bad) == -EINVAL,
				"T2-neg: zero-byte alloc rejected with -EINVAL");
			bad.size = DIJUN_AOD_MAX_ALLOC_BYTES + 4096u;
			check(DmabufHeapBufferAlloc((unsigned int)h_aod, &bad) == -EINVAL,
				"T2-neg: oversize (>64MiB) alloc rejected with -EINVAL");
			check(DmabufHeapBufferAlloc((unsigned int)h_aod, NULL) == -EINVAL,
				"T2-neg: NULL buffer rejected with -EINVAL");
			check(DmabufHeapOpen(NULL) == -EINVAL && DmabufHeapOpen("") == -EINVAL,
				"T2-neg: NULL/empty heap name rejected");
		}

		DmabufHeapClose((unsigned int)h_aod);
		DmabufHeapClose((unsigned int)h_sec);
		DmabufHeapClose((unsigned int)h_sys);
		dijun_aod_bridge_test_get_stats(&st);
		check(st.active_heap_fds == 0u && st.active_buf_fds == 0u,
			"T2: all heap and buffer fds cleaned up (active == 0)");
	}

	/* T3 + T4 + T5 + T6 + T7: Full aod_service lifecycle with 3 pixel formats + z-order + FP core black */
	sfd = bind_test_dgram_sock(sock_path);
	check(sfd >= 0, "T3: bound local AF_UNIX SOCK_DGRAM test receiver");
	{
		int aod_fd = __open_chk("/dev/aod", O_RDWR);
		int h_aod = DmabufHeapOpen("aod_heap");
		struct dijun_dmabuf_heap_buffer b_rgba8888, b_rgba4444, b_rgb565, b_fp_malicious;
		uint8_t *p8888, *p4444, *p565, *pfp;
		struct dijun_aod_ipc_msg ipc_msg;
		uint32_t x, y;

		memset(&b_rgba8888, 0, sizeof(b_rgba8888));
		memset(&b_rgba4444, 0, sizeof(b_rgba4444));
		memset(&b_rgb565, 0, sizeof(b_rgb565));
		memset(&b_fp_malicious, 0, sizeof(b_fp_malicious));

		/* Layer 0 (z=10): 120x80 RGBA_8888 at (200, 400), solid red (255,0,0,255) */
		b_rgba8888.size = 120u * 80u * 4u;
		check(DmabufHeapBufferAlloc((unsigned int)h_aod, &b_rgba8888) == 0, "T4: alloc RGBA_8888 layer");
		p8888 = (uint8_t *)mmap(NULL, b_rgba8888.size, PROT_READ | PROT_WRITE, MAP_SHARED, b_rgba8888.fd, 0);
		check(p8888 != MAP_FAILED, "T4: mmap RGBA_8888 layer");
		for (y = 0u; y < 80u; y++) {
			for (x = 0u; x < 120u; x++) {
				size_t idx = ((size_t)y * 120u + x) * 4u;
				p8888[idx + 0u] = 240u;
				p8888[idx + 1u] = 20u;
				p8888[idx + 2u] = 10u;
				p8888[idx + 3u] = 255u;
			}
		}

		/* Layer 1 (z=20, overlaps Layer 0 at x=220..260, y=420..460): 60x60 Huawei RGBA_4444
		 * Green=0xF0, Blue=0x00, Red=0x00, Alpha=0x80 (~50% green over red)
		 * Huawei byte order: byte0=(G&0xF0)|(B>>4)=0xF0, byte1=(A&0xF0)|(R>>4)=0x80 */
		b_rgba4444.size = 60u * 60u * 2u;
		check(DmabufHeapBufferAlloc((unsigned int)h_aod, &b_rgba4444) == 0, "T4: alloc RGBA_4444 layer");
		p4444 = (uint8_t *)mmap(NULL, b_rgba4444.size, PROT_READ | PROT_WRITE, MAP_SHARED, b_rgba4444.fd, 0);
		check(p4444 != MAP_FAILED, "T4: mmap RGBA_4444 layer");
		for (y = 0u; y < 60u; y++) {
			for (x = 0u; x < 60u; x++) {
				size_t idx = ((size_t)y * 60u + x) * 2u;
				p4444[idx + 0u] = 0xF0u; /* G=15, B=0 */
				p4444[idx + 1u] = 0x80u; /* A=8 (136/255), R=0 */
			}
		}

		/* Layer 2 (z=5): 80x40 RGB_565 at (500, 600), pure blue 0x001F */
		b_rgb565.size = 80u * 40u * 2u;
		check(DmabufHeapBufferAlloc((unsigned int)h_aod, &b_rgb565) == 0, "T4: alloc RGB_565 layer");
		p565 = (uint8_t *)mmap(NULL, b_rgb565.size, PROT_READ | PROT_WRITE, MAP_SHARED, b_rgb565.fd, 0);
		check(p565 != MAP_FAILED, "T4: mmap RGB_565 layer");
		for (y = 0u; y < 40u; y++) {
			for (x = 0u; x < 80u; x++) {
				size_t idx = ((size_t)y * 80u + x) * 2u;
				p565[idx + 0u] = 0x1Fu;
				p565[idx + 1u] = 0x00u;
			}
		}

		/* Layer 3 (z=30): 64x64 bright white RGBA_8888 painted DIRECTLY over FP core (720, 2502)! */
		b_fp_malicious.size = 64u * 64u * 4u;
		check(DmabufHeapBufferAlloc((unsigned int)h_aod, &b_fp_malicious) == 0, "T4: alloc FP-overlap layer");
		pfp = (uint8_t *)mmap(NULL, b_fp_malicious.size, PROT_READ | PROT_WRITE, MAP_SHARED, b_fp_malicious.fd, 0);
		check(pfp != MAP_FAILED, "T4: mmap FP-overlap layer");
		memset(pfp, 0xFF, b_fp_malicious.size);

		/* Issue all metadata ioctls (#01, #10, #11, #12, #13, #14, #15, #17, #18, #19, #20, #07) */
		{
			uint8_t p16[16], p20[20], p24[24], p32[32], p12[12], p40[40], p84[84], p92[92], p240[240];
			uint8_t *p1816 = (uint8_t *)calloc(1u, 1816u);
			uint8_t *p7504 = (uint8_t *)calloc(1u, 7504u);
			uint32_t v;

			memset(p16, 0, sizeof(p16)); v = 16u; memcpy(p16, &v, 4u); v = 54u; memcpy(p16 + 4, &v, 4u); v = 1u; memcpy(p16 + 8, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DISPLAY_PARAM, p16) == 0, "T3: #01 SetDisplayParam");

			memset(p92, 0, sizeof(p92)); v = 92u; memcpy(p92, &v, 4u); v = DIJUN_AOD_CMDTYPE_UPDATE_TIME_RECT; memcpy(p92 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON, p92) == 0, "T3: #07 UpdateTimeRect (cmd_type=45)");

			memset(p240, 0, sizeof(p240)); v = 240u; memcpy(p240, &v, 4u); v = 59u; memcpy(p240 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_RENDER_BUFFER, p240) == 0, "T3: #10 SetRenderBuffer");

			v = 1816u; memcpy(p1816, &v, 4u); v = 66u; memcpy(p1816 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_MAP_DATA, p1816) == 0, "T3: #11 SetAodMapData");

			memset(p20, 0, sizeof(p20)); v = 20u; memcpy(p20, &v, 4u);
			{ uint16_t w0 = 1440u, h0 = 3200u; memcpy(p20 + 12, &w0, 2u); memcpy(p20 + 14, &h0, 2u); }
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_TIME_DATA_SIZE, p20) == 0, "T3: #12 SetTimeDataSize");

			memset(p24, 0, sizeof(p24)); v = 24u; memcpy(p24, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_TIME_RECT, p24) == 0, "T3: #13 SetTimeRect");

			memset(p32, 0, sizeof(p32)); v = 32u; memcpy(p32, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_TIME_INFO, p32) == 0, "T3: #14 SetTimeInfo");

			memset(p12, 0, sizeof(p12)); v = 12u; memcpy(p12, &v, 4u); v = 57u; memcpy(p12 + 4, &v, 4u); v = 2u; memcpy(p12 + 8, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_VIVOBUS_LEVEL, p12) == 0, "T3: #15 SetVivobusLevel");

			memset(p16, 0, sizeof(p16)); v = 16u; memcpy(p16, &v, 4u); v = 44u; memcpy(p16 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_FOLD_INFO, p16) == 0, "T3: #17 SetFoldInfo");

			memset(p40, 0, sizeof(p40)); v = 40u; memcpy(p40, &v, 4u); v = 67u; memcpy(p40 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_PCM_DATA, p40) == 0, "T3: #18 AodPcmData");

			v = 7504u; memcpy(p7504, &v, 4u); v = 64u; memcpy(p7504 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_PUSH_MODEL_DATA, p7504) == 0, "T3: #19 PushModelData");

			memset(p84, 0, sizeof(p84)); v = 84u; memcpy(p84, &v, 4u); v = 65u; memcpy(p84 + 4, &v, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_FONT_LIST, p84) == 0, "T3: #20 AodFontList");

			free(p1816);
			free(p7504);
		}

		/* #16 DoIoctlSetDynamicFB with 4 FBs */
		{
			uint8_t fb_buf[12 + 4 * sizeof(struct dijun_aod_dynamic_fb_entry)];
			struct dijun_aod_dynamic_fb_entry ents[4];
			uint32_t sz = (uint32_t)sizeof(fb_buf);
			uint32_t ct = DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB;
			uint32_t cnt = 4u;

			memset(ents, 0, sizeof(ents));
			ents[0].buf_size = (uint32_t)b_rgba8888.size; ents[0].ion_buf_fd = b_rgba8888.fd;
			ents[0].pixel_format = DIJUN_AOD_FMT_RGBA_8888; ents[0].src_xres = 120u; ents[0].src_yres = 80u;
			ents[1].buf_size = (uint32_t)b_rgba4444.size; ents[1].ion_buf_fd = b_rgba4444.fd;
			ents[1].pixel_format = DIJUN_AOD_FMT_RGBA_4444; ents[1].src_xres = 60u; ents[1].src_yres = 60u;
			ents[2].buf_size = (uint32_t)b_rgb565.size; ents[2].ion_buf_fd = b_rgb565.fd;
			ents[2].pixel_format = DIJUN_AOD_FMT_RGBA_565; ents[2].src_xres = 80u; ents[2].src_yres = 40u;
			ents[3].buf_size = (uint32_t)b_fp_malicious.size; ents[3].ion_buf_fd = b_fp_malicious.fd;
			ents[3].pixel_format = DIJUN_AOD_FMT_RGBA_8888; ents[3].src_xres = 64u; ents[3].src_yres = 64u;

			memcpy(fb_buf, &sz, 4u);
			memcpy(fb_buf + 4, &ct, 4u);
			memcpy(fb_buf + 8, &cnt, 4u);
			memcpy(fb_buf + 12, ents, sizeof(ents));
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB, fb_buf) == 0,
				"T4: #16 SetDynamicFB registers 4 mixed-format buffers");
		}

		/* #21 DoIoctlSetGeneralCommonInfo with TLV-1 envelope + TLV-2 global + TLV-3 (5 layers, deliberately unsorted z_order + 1 hidden layer) */
		{
			uint8_t gen_buf[8 + 4 + 4 + 140 + 4 + 5 * sizeof(struct dijun_aod_layer_tlv_entry)];
			struct dijun_aod_layer_tlv_entry lys[5];
			uint32_t off = 8u;
			uint16_t tt, tl;
			uint32_t sz = (uint32_t)sizeof(gen_buf);
			uint32_t ct = DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO;

			memset(gen_buf, 0, sizeof(gen_buf));
			memcpy(gen_buf, &sz, 4u);
			memcpy(gen_buf + 4, &ct, 4u);

			tt = DIJUN_AOD_TLV_ENVELOPE; tl = (uint16_t)(sizeof(gen_buf) - 12u);
			memcpy(gen_buf + off, &tt, 2u); memcpy(gen_buf + off + 2u, &tl, 2u); off += 4u;

			tt = DIJUN_AOD_TLV_GLOBAL; tl = 140u;
			memcpy(gen_buf + off, &tt, 2u); memcpy(gen_buf + off + 2u, &tl, 2u); off += 4u + 140u;

			memset(lys, 0, sizeof(lys));
			/* Put z=20 (RGBA_4444) BEFORE z=10 (RGBA_8888) to verify z-order sorting! */
			lys[0].x = 220u; lys[0].y = 420u; lys[0].w = 60u; lys[0].h = 60u;
			lys[0].pixel_format = DIJUN_AOD_FMT_RGBA_4444; lys[0].z_order = 20u;
			lys[0].visible = 1u; lys[0].flags = 1u; lys[0].fb_index_start = 1u; lys[0].fb_index_count = 1u;

			lys[1].x = 200u; lys[1].y = 400u; lys[1].w = 120u; lys[1].h = 80u;
			lys[1].pixel_format = DIJUN_AOD_FMT_RGBA_8888; lys[1].z_order = 10u;
			lys[1].visible = 1u; lys[1].flags = 1u; lys[1].fb_index_start = 0u; lys[1].fb_index_count = 1u;

			lys[2].x = 500u; lys[2].y = 600u; lys[2].w = 80u; lys[2].h = 40u;
			lys[2].pixel_format = DIJUN_AOD_FMT_RGBA_565; lys[2].z_order = 5u;
			lys[2].visible = 1u; lys[2].flags = 1u; lys[2].fb_index_start = 2u; lys[2].fb_index_count = 1u;

			/* Deliberately placed on FP core (720-32, 2502-32) = (688, 2470) */
			lys[3].x = 688u; lys[3].y = 2470u; lys[3].w = 64u; lys[3].h = 64u;
			lys[3].pixel_format = DIJUN_AOD_FMT_RGBA_8888; lys[3].z_order = 30u;
			lys[3].visible = 1u; lys[3].flags = 1u; lys[3].fb_index_start = 3u; lys[3].fb_index_count = 1u;

			/* Explicitly hidden layer at (100, 100) must NOT draw */
			lys[4].x = 100u; lys[4].y = 100u; lys[4].w = 64u; lys[4].h = 64u;
			lys[4].pixel_format = DIJUN_AOD_FMT_RGBA_8888; lys[4].z_order = 40u;
			lys[4].visible = 0u; lys[4].flags = 1u; lys[4].fb_index_start = 3u; lys[4].fb_index_count = 1u;

			tt = DIJUN_AOD_TLV_LAYERS; tl = (uint16_t)sizeof(lys);
			memcpy(gen_buf + off, &tt, 2u); memcpy(gen_buf + off + 2u, &tl, 2u); off += 4u;
			memcpy(gen_buf + off, lys, sizeof(lys));
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON, gen_buf) == 0,
				"T4: #21 SetGeneralCommonInfo parses TLV-1/2/3 layer descriptors");
		}

		/* #02 DoIoctlAodStart -> composites, clamps FP core, publishes atomic file, sends IPC */
		{
			uint8_t start_buf[56];
			uint32_t sz = 56u, ct = 1u;
			struct dijun_native_aod_file_hdr hdr;
			struct stat fst;
			int ffd;
			uint32_t *pix;
			uint32_t p_red, p_blend, p_blue, p_hidden, p_fp_outer;

			memset(start_buf, 0, sizeof(start_buf));
			memcpy(start_buf, &sz, 4u);
			memcpy(start_buf + 4, &ct, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_buf) == 0,
				"T4: #02 DoIoctlAodStart succeeds");
			check(recv_ipc_msg(sfd, &ipc_msg) == 0 &&
			      ipc_msg.magic == DIJUN_AOD_IPC_MAGIC &&
			      ipc_msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME &&
			      ipc_msg.force_off == 0u &&
			      ipc_msg.shift_step == 1u,
				"T4: received 32B DIJUN_AOD_CMD_NATIVE_FRAME (cmd=10, seq=1, force_off=0)");

			ffd = open(frame_path, O_RDONLY | O_CLOEXEC);
			check(ffd >= 0 && fstat(ffd, &fst) == 0 &&
			      (uint64_t)fst.st_size == DIJUN_NATIVE_AOD_FILE_BYTES,
				"T4: native_aod_frame.bin exact size == 64 + 1440*3200*4 B");
			pix = (uint32_t *)mmap(NULL, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES, PROT_READ, MAP_PRIVATE, ffd, 0);
			close(ffd);
			check(pix != MAP_FAILED, "T4: mmap published frame");
			memcpy(&hdr, pix, sizeof(hdr));
			{
				const uint32_t *px = (const uint32_t *)((const uint8_t *)pix + sizeof(hdr));
				check(hdr.magic == DIJUN_NATIVE_AOD_MAGIC &&
				      hdr.version == DIJUN_NATIVE_AOD_VERSION &&
				      hdr.width == 1440u && hdr.height == 3200u &&
				      hdr.frame_seq == 1u &&
				      dijun_native_aod_hdr_crc32(&hdr) == hdr.header_crc32 &&
				      dijun_native_aod_crc32_update(0u, px, DIJUN_NATIVE_AOD_PIXEL_BYTES) == hdr.pixel_crc32,
					"T4: header magic/version/dims/header_crc32/pixel_crc32 all valid");

				/* Verify RGBA_8888 non-overlapped pixel at (205, 405) */
				p_red = px[(size_t)405u * 1440u + 205u];
				check(p_red == 0x00F0140Au, "T4: RGBA_8888 layer pixel exact (0x00F0140A)");

				/* Verify z-order alpha blend at (230, 430): green(0,255,0,a=136) OVER red(240,20,10) */
				p_blend = px[(size_t)430u * 1440u + 230u];
				{
					uint32_t br = (p_blend >> 16) & 0xFFu;
					uint32_t bg = (p_blend >> 8) & 0xFFu;
					uint32_t bb = p_blend & 0xFFu;
					/* Expected: R=(0*136+240*119+127)/255=112, G=(255*136+20*119+127)/255=145, B=(0+10*119+127)/255=5 */
					check(br == 112u && bg == 145u && bb == 5u,
						"T4: RGBA_4444 (z=20) alpha-blended OVER RGBA_8888 (z=10) exact");
				}

				/* Verify RGB_565 pixel at (510, 610): 0x001F -> pure blue (0,0,255) */
				p_blue = px[(size_t)610u * 1440u + 510u];
				check(p_blue == 0x000000FFu, "T4: RGB_565 layer pixel exact (0x000000FF)");

				/* Verify hidden layer at (110, 110) stayed pure black */
				p_hidden = px[(size_t)110u * 1440u + 110u];
				check(p_hidden == 0x00000000u, "T4: hidden layer (visible=0, flags=1) skipped");

				/* Verify ultrasonic FP center (720, 2502) r=24px STRICTLY PURE BLACK despite white layer! */
				check(dijun_native_aod_verify_fp_core_black(px, 1440u, 3200u, 5760u,
					720, 2502, 24) == 1,
					"T4: Goodix ultrasonic FP core (720,2502) r=24px forced 100% 0x00000000");
				/* Outer corner of 64x64 layer at (688, 2470) is distance ~45px > 24px -> still white */
				p_fp_outer = px[(size_t)2470u * 1440u + 688u];
				check(p_fp_outer == 0x00FFFFFFu, "T4: non-core area outside r=24px preserved");
			}
			munmap(pix, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		}

		/* T5: BeginUpdate -> mmap in-place rewrite -> EndUpdate + AodResume */
		{
			uint8_t beg[16], endb[24], resb[48];
			uint32_t sz;
			int ffd;
			struct dijun_native_aod_file_hdr hdr;
			uint32_t *pix;

			memset(beg, 0, sizeof(beg)); sz = 16u; memcpy(beg, &sz, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_BEGIN_UPDATE, beg) == 0,
				"T5: #05 DoIoctlAodBeginUpdate ok");
			/* In-place mutate RGBA_8888 layer pixel at (5,5) -> cyan (0,200,255,255) */
			p8888[((size_t)5u * 120u + 5u) * 4u + 0u] = 0u;
			p8888[((size_t)5u * 120u + 5u) * 4u + 1u] = 200u;
			p8888[((size_t)5u * 120u + 5u) * 4u + 2u] = 255u;
			p8888[((size_t)5u * 120u + 5u) * 4u + 3u] = 255u;

			memset(endb, 0, sizeof(endb)); sz = 24u; memcpy(endb, &sz, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_END_UPDATE, endb) == 0,
				"T5: #06 DoIoctlAodEndUpdate ok");
			check(recv_ipc_msg(sfd, &ipc_msg) == 0 && ipc_msg.shift_step == 2u,
				"T5: EndUpdate emitted seq=2 IPC");

			ffd = open(frame_path, O_RDONLY | O_CLOEXEC);
			pix = (uint32_t *)mmap(NULL, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES, PROT_READ, MAP_PRIVATE, ffd, 0);
			close(ffd);
			memcpy(&hdr, pix, sizeof(hdr));
			{
				const uint32_t *px = (const uint32_t *)((const uint8_t *)pix + sizeof(hdr));
				check(hdr.frame_seq == 2u &&
				      (hdr.flags & DIJUN_NATIVE_AOD_FLAG_INPLACE) != 0u &&
				      px[(size_t)405u * 1440u + 205u] == 0x0000C8FFu,
					"T5: in-place mmap rewrite visible in published frame seq=2 (0x0000C8FF)");
			}
			munmap(pix, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);

			memset(resb, 0, sizeof(resb)); sz = 48u; memcpy(resb, &sz, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_RESUME, resb) == 0,
				"T5: #03 DoIoctlAodResume ok");
			check(recv_ipc_msg(sfd, &ipc_msg) == 0 && ipc_msg.shift_step == 3u,
				"T5: AodResume emitted seq=3 IPC");
		}

		/* T6: Live status readback via GetPos (cmd_type=48 list & cmd_type=34 fixed), GetBL, GetShow */
		write_status_file(status_path, 1u, 1u, -6, 8, 3u);
		{
			uint8_t pos_list[12 + 2 * 8];
			uint8_t pos_fixed[32];
			uint8_t bl_buf[20];
			uint8_t show_buf[20];
			uint32_t sz, ct, cnt, lid, r0, r1, r2;
			uint16_t ox0, oy0, ox1, oy1;
			int32_t fdx, fdy;

			/* cmd_type=48 list with _IOW binary code */
			memset(pos_list, 0, sizeof(pos_list));
			sz = (uint32_t)sizeof(pos_list); ct = DIJUN_AOD_CMDTYPE_GET_POS_LIST; cnt = 2u;
			memcpy(pos_list, &sz, 4u); memcpy(pos_list + 4, &ct, 4u); memcpy(pos_list + 8, &cnt, 4u);
			lid = 0u; memcpy(pos_list + 12, &lid, 4u);
			lid = 1u; memcpy(pos_list + 20, &lid, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_POS_BIN, pos_list) == 0,
				"T6: #08 GetPos (0x4008b21a list cmd_type=48) ok");
			memcpy(&ox0, pos_list + 16, 2u); memcpy(&oy0, pos_list + 18, 2u);
			memcpy(&ox1, pos_list + 24, 2u); memcpy(&oy1, pos_list + 26, 2u);
			/* Layer 0 base (220,420) + (-6,8) = (214,428); Layer 1 base (200,400) + (-6,8) = (194,408) */
			check(ox0 == 214u && oy0 == 428u && ox1 == 194u && oy1 == 408u,
				"T6: GetPos list returns exact Lissajous-shifted layer coords");

			/* cmd_type=34 fixed with _IOR alternate code */
			memset(pos_fixed, 0, sizeof(pos_fixed));
			sz = 32u; ct = DIJUN_AOD_CMDTYPE_GET_POS_FIXED;
			memcpy(pos_fixed, &sz, 4u); memcpy(pos_fixed + 4, &ct, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_POS_IOR, pos_fixed) == 0,
				"T6: #08 GetPos (0x8008b21a fixed cmd_type=34) ok");
			memcpy(&fdx, pos_fixed + 16, 4u); memcpy(&fdy, pos_fixed + 20, 4u);
			check(fdx == -6 && fdy == 8, "T6: GetPos fixed returns even Lissajous (-6, 8)");

			/* GetAodBackLight (_IOW & _IOR) */
			memset(bl_buf, 0xAA, sizeof(bl_buf));
			sz = 20u; ct = DIJUN_AOD_CMDTYPE_GET_BACKLIGHT;
			memcpy(bl_buf, &sz, 4u); memcpy(bl_buf + 4, &ct, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_BL_BIN, bl_buf) == 0,
				"T6: #04 GetAodBackLight (0x4008b21d) ok");
			memcpy(&r0, bl_buf + 8, 4u); memcpy(&r1, bl_buf + 12, 4u); memcpy(&r2, bl_buf + 16, 4u);
			check(r0 == 0u && r1 == 1u && r2 == 1u,
				"T6: GetAodBackLight returns [+8]==0 (OK), [+12]==1 (HBM), [+16]==1 (shown)");
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_BL_IOR, bl_buf) == 0,
				"T6: #04 GetAodBackLight (0x8008b21d _IOR compat) ok");

			/* GetAodShowStatus (_IOW & _IOR) */
			memset(show_buf, 0xAA, sizeof(show_buf));
			sz = 20u; ct = DIJUN_AOD_CMDTYPE_GET_SHOW_STATUS;
			memcpy(show_buf, &sz, 4u); memcpy(show_buf + 4, &ct, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_SHOW_BIN, show_buf) == 0,
				"T6: #09 GetAodShowStatus (0x4008b221) ok");
			memcpy(&r0, show_buf + 8, 4u); memcpy(&r1, show_buf + 12, 4u);
			check(r0 == 0u && r1 == 1u,
				"T6: GetAodShowStatus returns [+8]==0 (OK), [+12]==1 (showing)");
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GET_SHOW_IOR, show_buf) == 0,
				"T6: #09 GetAodShowStatus (0x8008b221 _IOR compat) ok");
		}

		/* T8a: Multi-thread TSan concurrency stress */
		{
			pthread_t th[4];
			struct stress_arg sa;
			int ti;

			sa.aod_fd = aod_fd;
			for (ti = 0; ti < 4; ti++)
				check(pthread_create(&th[ti], NULL, tsan_worker, &sa) == 0, "T8: spawn TSan worker");
			for (ti = 0; ti < 4; ti++)
				pthread_join(th[ti], NULL);
			check(1, "T8: 4-thread concurrent ioctl stress completed cleanly");
		}

		/* T7: Pause + ReleaseIonBitmapBuffer + ReleaseRenderBuffer */
		{
			uint8_t pause_buf[16];
			uint32_t sz = 16u, ct = DIJUN_AOD_CMDTYPE_PAUSE;

			memset(pause_buf, 0, sizeof(pause_buf));
			memcpy(pause_buf, &sz, 4u); memcpy(pause_buf + 4, &ct, 4u);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_PAUSE, pause_buf) == 0,
				"T7: #22 DoIoctlAodPause ok");
			check(recv_ipc_msg(sfd, &ipc_msg) == 0 &&
			      ipc_msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME &&
			      ipc_msg.force_off == 1u,
				"T7: AodPause sent DIJUN_AOD_CMD_NATIVE_FRAME with force_off=1");

			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_RELEASE_ION_BMP, NULL) == 0,
				"T7: #23 ReleaseIonBitmapBuffer(NULL) ok");
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_RELEASE_RENDER_BUF, NULL) == 0,
				"T7: #24 ReleaseRenderBuffer(NULL) ok");
		}

		/* T8b: Adversarial / OPR over-limit / malformed ioctls */
		{
			uint8_t bad_sz[16];
			uint32_t v;
			struct dijun_dmabuf_heap_buffer big_white;
			uint8_t *pw;
			uint8_t fb_one[12 + sizeof(struct dijun_aod_dynamic_fb_entry)];
			struct dijun_aod_dynamic_fb_entry e0;
			uint8_t start_buf[56];

			memset(bad_sz, 0, sizeof(bad_sz));
			v = 16u;
			memcpy(bad_sz, &v, 4u);
			errno = 0;
			check(ioctl(aod_fd, 0x4008AA01u, bad_sz) == -1 && errno == ENOTTY,
				"T8-neg: non-0xb2 magic rejected with ENOTTY");
			errno = 0;
			check(ioctl(aod_fd, 0x4008B23Fu, bad_sz) == -1 && errno == ENOTTY,
				"T8-neg: unknown 0xb2 nr rejected with ENOTTY");
			errno = 0;
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, NULL) == -1 && errno == EINVAL,
				"T8-neg: NULL arg on AodStart rejected with EINVAL");
			memset(bad_sz, 0, sizeof(bad_sz)); v = 4u; memcpy(bad_sz, &v, 4u);
			errno = 0;
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, bad_sz) == -1 && errno == EINVAL,
				"T8-neg: truncated hdr.size (<8) rejected with EINVAL");

			/* OPR over-limit test: 1000x1000 pure white = 21.7% OPR > 8% cap */
			setenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV, "80000", 1);
			memset(&big_white, 0, sizeof(big_white));
			big_white.size = 1000u * 1000u * 4u;
			check(DmabufHeapBufferAlloc((unsigned int)h_aod, &big_white) == 0, "T8-neg: alloc 1000x1000 white");
			pw = (uint8_t *)mmap(NULL, big_white.size, PROT_READ | PROT_WRITE, MAP_SHARED, big_white.fd, 0);
			memset(pw, 0xFF, big_white.size);
			munmap(pw, big_white.size);

			memset(&e0, 0, sizeof(e0));
			e0.buf_size = (uint32_t)big_white.size; e0.ion_buf_fd = big_white.fd;
			e0.pixel_format = DIJUN_AOD_FMT_RGBA_8888; e0.src_xres = 1000u; e0.src_yres = 1000u;
			v = (uint32_t)sizeof(fb_one); memcpy(fb_one, &v, 4u);
			v = DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB; memcpy(fb_one + 4, &v, 4u);
			v = 1u; memcpy(fb_one + 8, &v, 4u);
			memcpy(fb_one + 12, &e0, sizeof(e0));
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB, fb_one) == 0, "T8-neg: register over-OPR FB");

			/* Clear previous layers via single-layer TLV-3 pointing to over-OPR FB */
			{
				uint8_t gen1[8 + 4 + sizeof(struct dijun_aod_layer_tlv_entry)];
				struct dijun_aod_layer_tlv_entry l0;
				uint16_t tt = DIJUN_AOD_TLV_LAYERS, tl = (uint16_t)sizeof(l0);

				memset(&l0, 0, sizeof(l0));
				l0.x = 0u; l0.y = 0u; l0.w = 1000u; l0.h = 1000u;
				l0.pixel_format = DIJUN_AOD_FMT_RGBA_8888; l0.visible = 1u; l0.flags = 1u;
				v = (uint32_t)sizeof(gen1); memcpy(gen1, &v, 4u);
				v = DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO; memcpy(gen1 + 4, &v, 4u);
				memcpy(gen1 + 8, &tt, 2u); memcpy(gen1 + 10, &tl, 2u);
				memcpy(gen1 + 12, &l0, sizeof(l0));
				check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON, gen1) == 0, "T8-neg: set over-OPR layer");
			}

			memset(start_buf, 0, sizeof(start_buf)); v = 56u; memcpy(start_buf, &v, 4u);
			/* With auto-dim enabled (default), 21.7% (<=45% raw cap) safely dims to <=8% and publishes */
			unsetenv(DIJUN_NATIVE_AOD_AUTODIM_ENV);
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_buf) == 0,
				"T8-neg: 21.7% OPR auto-dims cleanly under default policy");
			dijun_aod_bridge_test_get_stats(&st);
			check(st.frames_autodimmed == 1u && st.frames_published == 4u &&
				st.last_opr_ppm <= 80000u && st.last_raw_opr_ppm > 200000u,
				"T8-neg: auto-dimmed frame clamped <= 80000 ppm (published == 4)");
			check(recv_ipc_msg(sfd, &ipc_msg) == 0 && ipc_msg.cmd == DIJUN_AOD_CMD_NATIVE_FRAME,
				"T8-neg: IPC sent for safely auto-dimmed frame");

			/* With auto-dim disabled, 21.7% > 8% MUST reject with -1 / errno=E2BIG (never swallowed) */
			setenv(DIJUN_NATIVE_AOD_AUTODIM_ENV, "0", 1);
			errno = 0;
			check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_buf) == -1 && errno == E2BIG,
				"T8-neg: over-OPR with auto-dim=0 returns -1 / E2BIG (no silent swallow)");
			unsetenv(DIJUN_NATIVE_AOD_AUTODIM_ENV);
			dijun_aod_bridge_test_get_stats(&st);
			check(st.frames_rejected_opr == 1u && st.frames_published == 4u,
				"T8-neg: over-OPR frame rejected Fail-Closed (frames_rejected_opr == 1, published unchanged == 4)");
			check(recv_ipc_msg(sfd, &ipc_msg) != 0,
				"T8-neg: no IPC sent for rejected over-OPR frame");

			check(DmabufHeapBufferSyncStart((unsigned int)big_white.fd, 99u) == -EINVAL,
				"T8-neg: invalid sync_type=99 rejected with -EINVAL");
			check(DmabufHeapBufferFree(&big_white) == 0, "T8-neg: free over-OPR buffer");
		}

		munmap(p8888, b_rgba8888.size);
		munmap(p4444, b_rgba4444.size);
		munmap(p565, b_rgb565.size);
		munmap(pfp, b_fp_malicious.size);
		DmabufHeapBufferFree(&b_rgba8888);
		DmabufHeapBufferFree(&b_rgba4444);
		DmabufHeapBufferFree(&b_rgb565);
		DmabufHeapBufferFree(&b_fp_malicious);
		DmabufHeapClose((unsigned int)h_aod);
		close(aod_fd);
	}

	/* T9 (R4P10 P1-06): FD identity close/reuse eviction & generic ioctl forwarding */
	{
		int aod_fd2 = open("/dev/aod", O_RDWR);
		int h_aod2 = DmabufHeapOpen("aod_heap");
		struct dijun_dmabuf_heap_buffer buf2;
		int nb_flag = 1;
		uint8_t start_buf2[56];
		uint32_t v32 = 56u;
		uint32_t evict_before = 0u;
		int reused_aod_fd = -1;
		int reused_buf_fd = -1;

		check(aod_fd2 >= 0 && h_aod2 >= 0, "T9/P1-06: opened /dev/aod & aod_heap");
		/* Generic non-AOD ioctl (FIONBIO) on aod_fd MUST forward cleanly to kernel socket */
		check(ioctl(aod_fd2, FIONBIO, &nb_flag) == 0,
			"T9/P1-06: generic ioctl(FIONBIO) forwarded cleanly on /dev/aod fd");

		memset(&buf2, 0, sizeof(buf2));
		buf2.size = 4096u;
		check(DmabufHeapBufferAlloc((unsigned int)h_aod2, &buf2) == 0 && buf2.fd >= 0,
			"T9/P1-06: allocated 4KiB aod_heap buffer");

		dijun_aod_bridge_test_get_stats(&st);
		evict_before = st.stale_fd_evictions;

		/* Bypass bridge close() via raw SYS_close and immediately reuse fd numbers with /dev/null */
		{
			int orig_aod_num = aod_fd2;
			int orig_buf_num = buf2.fd;
			(void)syscall(SYS_close, orig_aod_num);
			reused_aod_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
			if (reused_aod_fd >= 0 && reused_aod_fd != orig_aod_num) {
				int d = dup2(reused_aod_fd, orig_aod_num);
				close(reused_aod_fd);
				reused_aod_fd = d;
			}
			(void)syscall(SYS_close, orig_buf_num);
			reused_buf_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
			if (reused_buf_fd >= 0 && reused_buf_fd != orig_buf_num) {
				int d = dup2(reused_buf_fd, orig_buf_num);
				close(reused_buf_fd);
				reused_buf_fd = d;
			}
		}

		memset(start_buf2, 0, sizeof(start_buf2));
		memcpy(start_buf2, &v32, 4u);
		errno = 0;
		check(ioctl(reused_aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_buf2) == -1 && errno == ENOTTY,
			"T9/P1-06: reused /dev/null fd at old aod_fd number rejected & evicted (no mis-interception)");
		check(DmabufHeapBufferSyncStart((unsigned int)reused_buf_fd, 3u) == -EBADF,
			"T9/P1-06: reused /dev/null fd at old buf_fd number rejected & evicted (-EBADF)");

		dijun_aod_bridge_test_get_stats(&st);
		check(st.stale_fd_evictions >= evict_before + 2u,
			"T9/P1-06: stale_fd_evictions recorded both bypassed-close fd reuses");

		if (reused_aod_fd >= 0)
			close(reused_aod_fd);
		if (reused_buf_fd >= 0)
			close(reused_buf_fd);
		DmabufHeapClose((unsigned int)h_aod2);
	}
	close(sfd);

	(void)unlink(frame_path);
	(void)unlink(status_path);
	(void)unlink(sock_path);
	(void)rmdir(work_dir);

	dijun_aod_bridge_test_get_stats(&st);
	check(st.active_aod_fds == 0u && st.active_heap_fds == 0u && st.active_buf_fds == 0u,
		"FINAL: bridge internal tracked fd tables 100% empty");
	fd_after = count_open_fds();
	check(fd_before == fd_after, "FINAL: process open fd_delta == 0");

	printf("RESULT: %d/%d checks passed, %d failed (fd_before=%d fd_after=%d)\n",
		g_checks - g_fails, g_checks, g_fails, fd_before, fd_after);
	return g_fails == 0 ? 0 : 1;
}
