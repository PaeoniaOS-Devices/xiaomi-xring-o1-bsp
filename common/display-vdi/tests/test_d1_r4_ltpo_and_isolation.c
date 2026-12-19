/* SPDX-License-Identifier: Apache-2.0 */
/* Pure in-memory logic harness verifying:
 *   1. Exact 537B (on-device) & 635B (repo) ltpo_modes.conf full-read & boundaries (4094..4098B, EIO, EINTR, EACCES, 0B)
 *   2. Explicit hot-reload error state & Fail-Closed fallback contract in dijun_vdi_apply_ltpo_conf()
 *   3. Exact full-file single-line parsing of unattended_mode (rejects 0\n1\n / oversize / EIO / empty)
 *   4. Per-path, per-flag, exact integer call-count audit of dijun_sys.c & dijun_drm.c without executing target ELF
 *   5. Invariant fingerprint physical anchor contract (y=782/1000, r=92px, hbm_spot=0, 1440x3200 center=(720,2502))
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_drm.h"
#include "dijun_aod_renderer.h"
#include "dijun_sys.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---- Pure In-Memory VFS & Exact Per-Call Syscall Audit Stubs ---- */

#define STUB_MAX_VFILES 16
#define STUB_MAX_VFDS   64
#define STUB_MAX_EVENTS 256
#define STUB_FD_BASE    4000

enum stub_op_kind {
	STUB_OP_OPEN = 1,
	STUB_OP_OPENAT,
	STUB_OP_ACCESS,
	STUB_OP_FSTAT,
	STUB_OP_FTRUNCATE,
	STUB_OP_CLOSE,
};

struct stub_vfs_file {
	int used;
	char path[160];
	char content[8192];
	size_t len;
	int open_errno;
	int eio_at_offset; /* >= 0 injects EIO at exact byte offset */
	int eintr_times;
	int eintr_at_offset; /* -1 for all reads, >= 0 for exact offset */
};

struct stub_vfd {
	int used;
	int file_idx;
	size_t pos;
	int eintr_left;
	int eio_fired;
};

struct stub_event {
	enum stub_op_kind op;
	char path[160];
	int flags;
	unsigned int mode;
	int fd;
	int ret;
	int err;
};

static pthread_mutex_t g_stub_mu = PTHREAD_MUTEX_INITIALIZER;
static struct stub_vfs_file g_vfiles[STUB_MAX_VFILES];
static struct stub_vfd g_vfds[STUB_MAX_VFDS];
static struct stub_event g_events[STUB_MAX_EVENTS];
static size_t g_event_count;
static size_t g_short_read_chunk;
static int g_stub_uid = 1000;
static int g_stub_pid = 4242;
static int g_stub_now_ms = 50000;
static char g_stderr_buf[4096];
static size_t g_stderr_len;
static char g_kmsg_buf[4096];
static size_t g_kmsg_len;
static int g_open_ok_count;
static int g_close_ok_count;

static void stub_record_event_locked(enum stub_op_kind op, const char *path,
	int flags, unsigned int mode, int fd, int ret, int err)
{
	if (g_event_count < STUB_MAX_EVENTS) {
		struct stub_event *ev = &g_events[g_event_count++];
		ev->op = op;
		ev->flags = flags;
		ev->mode = mode;
		ev->fd = fd;
		ev->ret = ret;
		ev->err = err;
		if (path != NULL)
			(void)snprintf(ev->path, sizeof(ev->path), "%s", path);
		else
			ev->path[0] = '\0';
	}
}

static void stub_vfs_clear_files(void)
{
	pthread_mutex_lock(&g_stub_mu);
	memset(g_vfiles, 0, sizeof(g_vfiles));
	memset(g_vfds, 0, sizeof(g_vfds));
	g_short_read_chunk = 0u;
	pthread_mutex_unlock(&g_stub_mu);
}

static void stub_audit_clear_events(void)
{
	pthread_mutex_lock(&g_stub_mu);
	memset(g_events, 0, sizeof(g_events));
	g_event_count = 0u;
	g_stderr_len = 0u;
	g_stderr_buf[0] = '\0';
	g_kmsg_len = 0u;
	g_kmsg_buf[0] = '\0';
	g_open_ok_count = 0;
	g_close_ok_count = 0;
	pthread_mutex_unlock(&g_stub_mu);
}

static void stub_vfs_set(const char *path, const char *data, size_t len,
	int open_errno, int eio_at_offset, int eintr_times, int eintr_at_offset)
{
	int slot = -1;
	size_t i;

	pthread_mutex_lock(&g_stub_mu);
	for (i = 0u; i < STUB_MAX_VFILES; i++) {
		if (g_vfiles[i].used && strcmp(g_vfiles[i].path, path) == 0) {
			slot = (int)i;
			break;
		}
		if (!g_vfiles[i].used && slot < 0)
			slot = (int)i;
	}
	if (slot >= 0) {
		struct stub_vfs_file *vf = &g_vfiles[slot];
		memset(vf, 0, sizeof(*vf));
		vf->used = 1;
		(void)snprintf(vf->path, sizeof(vf->path), "%s", path);
		if (data != NULL && len > 0u) {
			size_t cp = len < sizeof(vf->content) ? len : sizeof(vf->content);
			memcpy(vf->content, data, cp);
			vf->len = cp;
		}
		vf->open_errno = open_errno;
		vf->eio_at_offset = eio_at_offset;
		vf->eintr_times = eintr_times;
		vf->eintr_at_offset = eintr_at_offset;
	}
	pthread_mutex_unlock(&g_stub_mu);
}

static int stub_open_impl(enum stub_op_kind op, const char *path, int flags, unsigned int mode)
{
	int ret = -1;
	int err = ENOENT;
	size_t i;

	pthread_mutex_lock(&g_stub_mu);
	if (path == NULL) {
		err = EINVAL;
		stub_record_event_locked(op, NULL, flags, mode, -1, -1, err);
		pthread_mutex_unlock(&g_stub_mu);
		errno = err;
		return -1;
	}
	for (i = 0u; i < STUB_MAX_VFILES; i++) {
		if (g_vfiles[i].used && strcmp(g_vfiles[i].path, path) == 0) {
			if (g_vfiles[i].open_errno != 0) {
				err = g_vfiles[i].open_errno;
				ret = -1;
			} else {
				size_t j;
				for (j = 0u; j < STUB_MAX_VFDS; j++) {
					if (!g_vfds[j].used) {
						g_vfds[j].used = 1;
						g_vfds[j].file_idx = (int)i;
						g_vfds[j].pos = 0u;
						g_vfds[j].eintr_left = g_vfiles[i].eintr_times;
						g_vfds[j].eio_fired = 0;
						ret = STUB_FD_BASE + (int)j;
						err = 0;
						g_open_ok_count++;
						break;
					}
				}
				if (ret < 0)
					err = EMFILE;
			}
			break;
		}
	}
	stub_record_event_locked(op, path, flags, mode, ret, ret, err);
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static int stub_open(const char *path, int flags, ...)
{
	unsigned int mode = 0u;

	if ((flags & O_CREAT) != 0) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, unsigned int);
		va_end(ap);
	}
	return stub_open_impl(STUB_OP_OPEN, path, flags, mode);
}

static int stub_close(int fd)
{
	int ret = 0;
	int err = 0;

	pthread_mutex_lock(&g_stub_mu);
	if (fd >= STUB_FD_BASE && fd < STUB_FD_BASE + STUB_MAX_VFDS) {
		struct stub_vfd *d = &g_vfds[fd - STUB_FD_BASE];
		if (!d->used) {
			ret = -1;
			err = EBADF;
		} else {
			d->used = 0;
			g_close_ok_count++;
		}
	} else {
		ret = -1;
		err = EBADF;
	}
	stub_record_event_locked(STUB_OP_CLOSE, NULL, 0, 0u, fd, ret, err);
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static ssize_t stub_read(int fd, void *buf, size_t count)
{
	ssize_t ret = -1;
	int err = EBADF;

	pthread_mutex_lock(&g_stub_mu);
	if (fd >= STUB_FD_BASE && fd < STUB_FD_BASE + STUB_MAX_VFDS && buf != NULL) {
		struct stub_vfd *d = &g_vfds[fd - STUB_FD_BASE];
		if (d->used) {
			struct stub_vfs_file *vf = &g_vfiles[d->file_idx];
			if (vf->eio_at_offset >= 0 && d->pos == (size_t)vf->eio_at_offset && !d->eio_fired) {
				d->eio_fired = 1;
				err = EIO;
				ret = -1;
			} else if (d->eintr_left > 0 &&
				   (vf->eintr_at_offset < 0 || d->pos == (size_t)vf->eintr_at_offset)) {
				d->eintr_left--;
				err = EINTR;
				ret = -1;
			} else {
				size_t rem = (d->pos < vf->len) ? (vf->len - d->pos) : 0u;
				size_t take = rem < count ? rem : count;
				if (g_short_read_chunk > 0u && take > g_short_read_chunk)
					take = g_short_read_chunk;
				if (take > 0u) {
					memcpy(buf, vf->content + d->pos, take);
					d->pos += take;
				}
				ret = (ssize_t)take;
				err = 0;
			}
		}
	}
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static ssize_t stub_write(int fd, const void *buf, size_t count)
{
	ssize_t ret = -1;
	int err = EBADF;

	pthread_mutex_lock(&g_stub_mu);
	if (fd >= STUB_FD_BASE && fd < STUB_FD_BASE + STUB_MAX_VFDS && buf != NULL) {
		struct stub_vfd *d = &g_vfds[fd - STUB_FD_BASE];
		if (d->used) {
			struct stub_vfs_file *vf = &g_vfiles[d->file_idx];
			if (strcmp(vf->path, "/dev/kmsg") == 0) {
				size_t room = sizeof(g_kmsg_buf) - 1u - g_kmsg_len;
				size_t cp = count < room ? count : room;
				if (cp > 0u) {
					memcpy(g_kmsg_buf + g_kmsg_len, buf, cp);
					g_kmsg_len += cp;
					g_kmsg_buf[g_kmsg_len] = '\0';
				}
			} else {
				size_t room = sizeof(vf->content) - 1u - vf->len;
				size_t cp = count < room ? count : room;
				if (cp > 0u) {
					memcpy(vf->content + vf->len, buf, cp);
					vf->len += cp;
					vf->content[vf->len] = '\0';
				}
			}
			ret = (ssize_t)count;
			err = 0;
		}
	}
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static int stub_access(const char *path, int mode)
{
	int ret = -1;
	int err = ENOENT;
	size_t i;

	pthread_mutex_lock(&g_stub_mu);
	for (i = 0u; i < STUB_MAX_VFILES; i++) {
		if (g_vfiles[i].used && path != NULL && strcmp(g_vfiles[i].path, path) == 0) {
			if (g_vfiles[i].open_errno == 0) {
				ret = 0;
				err = 0;
			} else {
				err = g_vfiles[i].open_errno;
			}
			break;
		}
	}
	stub_record_event_locked(STUB_OP_ACCESS, path, mode, 0u, -1, ret, err);
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static int stub_fstat(int fd, struct stat *st)
{
	int ret = -1;
	int err = EBADF;

	pthread_mutex_lock(&g_stub_mu);
	if (fd >= STUB_FD_BASE && fd < STUB_FD_BASE + STUB_MAX_VFDS && st != NULL) {
		struct stub_vfd *d = &g_vfds[fd - STUB_FD_BASE];
		if (d->used) {
			struct stub_vfs_file *vf = &g_vfiles[d->file_idx];
			memset(st, 0, sizeof(*st));
			st->st_mode = S_IFREG | 0644;
			st->st_size = (off_t)vf->len;
			ret = 0;
			err = 0;
		}
	}
	stub_record_event_locked(STUB_OP_FSTAT, NULL, 0, 0u, fd, ret, err);
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static int stub_ftruncate(int fd, off_t length)
{
	int ret = -1;
	int err = EBADF;

	pthread_mutex_lock(&g_stub_mu);
	if (fd >= STUB_FD_BASE && fd < STUB_FD_BASE + STUB_MAX_VFDS && length >= 0) {
		struct stub_vfd *d = &g_vfds[fd - STUB_FD_BASE];
		if (d->used) {
			struct stub_vfs_file *vf = &g_vfiles[d->file_idx];
			vf->len = ((size_t)length < vf->len) ? (size_t)length : vf->len;
			ret = 0;
			err = 0;
		}
	}
	stub_record_event_locked(STUB_OP_FTRUNCATE, NULL, 0, 0u, fd, ret, err);
	pthread_mutex_unlock(&g_stub_mu);
	if (ret < 0)
		errno = err;
	return ret;
}

static uid_t stub_getuid(void)
{
	uid_t u;
	pthread_mutex_lock(&g_stub_mu);
	u = (uid_t)g_stub_uid;
	pthread_mutex_unlock(&g_stub_mu);
	return u;
}

static pid_t stub_getpid(void)
{
	pid_t p;
	pthread_mutex_lock(&g_stub_mu);
	p = (pid_t)g_stub_pid;
	pthread_mutex_unlock(&g_stub_mu);
	return p;
}

static int stub_fprintf(FILE *stream, const char *fmt, ...)
{
	int n;
	va_list ap;

	va_start(ap, fmt);
	if (stream == stderr) {
		pthread_mutex_lock(&g_stub_mu);
		n = vsnprintf(g_stderr_buf + g_stderr_len,
			sizeof(g_stderr_buf) - g_stderr_len, fmt, ap);
		if (n > 0) {
			size_t avail = sizeof(g_stderr_buf) - 1u - g_stderr_len;
			size_t add = (size_t)n < avail ? (size_t)n : avail;
			g_stderr_len += add;
			g_stderr_buf[g_stderr_len] = '\0';
		}
		pthread_mutex_unlock(&g_stub_mu);
	} else {
		n = vfprintf(stream, fmt, ap);
	}
	va_end(ap);
	return n;
}

static void *stub_dlsym(void *handle, const char *symbol)
{
	(void)handle;
	(void)symbol;
	return NULL;
}

static int stub_ioctl(int fd, unsigned long req, ...)
{
	(void)fd;
	(void)req;
	errno = ENOSYS;
	return -1;
}

static void *stub_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
	(void)addr; (void)len; (void)prot; (void)flags; (void)fd; (void)off;
	errno = ENOSYS;
	return MAP_FAILED;
}

static int stub_munmap(void *addr, size_t len)
{
	(void)addr; (void)len;
	return 0;
}

static int stub_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	(void)fds; (void)nfds; (void)timeout;
	return 0;
}

static int stub_eventfd(unsigned int initval, int flags)
{
	(void)initval; (void)flags;
	errno = ENOSYS;
	return -1;
}

static int stub_socket(int domain, int type, int proto)
{
	(void)domain; (void)type; (void)proto;
	errno = ENOSYS;
	return -1;
}

static int stub_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen)
{
	(void)fd; (void)level; (void)optname; (void)optval; (void)optlen;
	errno = ENOSYS;
	return -1;
}

static int stub_bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	(void)fd; (void)addr; (void)addrlen;
	errno = ENOSYS;
	return -1;
}

static int stub_fcntl(int fd, int cmd, ...)
{
	(void)fd; (void)cmd;
	errno = EBADF;
	return -1;
}

static int stub_clock_gettime(clockid_t clk_id, struct timespec *tp)
{
	(void)clk_id;
	if (tp != NULL) {
		pthread_mutex_lock(&g_stub_mu);
		tp->tv_sec = g_stub_now_ms / 1000;
		tp->tv_nsec = (long)(g_stub_now_ms % 1000) * 1000000L;
		pthread_mutex_unlock(&g_stub_mu);
	}
	return 0;
}

/* Intercept only dijun_sys.c POSIX calls inside this isolated TU. */
#undef _GNU_SOURCE
#undef open
#define open stub_open
#undef close
#define close stub_close
#undef read
#define read stub_read
#undef write
#define write stub_write
#undef access
#define access stub_access
#undef fstat
#define fstat stub_fstat
#undef ftruncate
#define ftruncate stub_ftruncate
#undef getuid
#define getuid stub_getuid
#undef getpid
#define getpid stub_getpid
#undef fprintf
#define fprintf stub_fprintf
#undef dlsym
#define dlsym stub_dlsym
#undef ioctl
#define ioctl stub_ioctl
#undef mmap
#define mmap stub_mmap
#undef munmap
#define munmap stub_munmap
#undef poll
#define poll stub_poll
#undef eventfd
#define eventfd stub_eventfd
#undef socket
#define socket stub_socket
#undef setsockopt
#define setsockopt stub_setsockopt
#undef bind
#define bind stub_bind
#undef fcntl
#define fcntl stub_fcntl
#undef clock_gettime
#define clock_gettime stub_clock_gettime

#include "../src/composer_vdi/dijun_sys.c"

#undef open
#undef close
#undef read
#undef write
#undef access
#undef fstat
#undef ftruncate
#undef getuid
#undef getpid
#undef fprintf
#undef dlsym
#undef ioctl
#undef mmap
#undef munmap
#undef poll
#undef eventfd
#undef socket
#undef setsockopt
#undef bind
#undef fcntl
#undef clock_gettime

static void stub_reset_sys_log_state(void)
{
	pthread_mutex_lock(&g_log_lock);
	if (g_log_fd >= 0) {
		(void)stub_close(g_log_fd);
		g_log_fd = -1;
	}
	if (g_kmsg_fd >= 0) {
		(void)stub_close(g_kmsg_fd);
		g_kmsg_fd = -1;
	}
	g_kmsg_tried = 0;
	g_log_tried = 0;
	g_log_capped = 0;
	g_log_primary_errno = 0;
	g_log_fallback_errno = 0;
	g_log_path = NULL;
	g_log_is_fallback = 0;
	g_log_bytes = 0ull;
	g_log_existing_bytes = 0ull;
	g_log_truncated_bytes = 0ull;
	pthread_mutex_unlock(&g_log_lock);
}

/* Pure stub implementations for renderer symbols referenced by dijun_drm.c */
void dijun_aod_sample_env_info(uint32_t shift_step, struct dijun_aod_frame_info *out_info)
{
	(void)shift_step;
	if (out_info != NULL)
		memset(out_info, 0, sizeof(*out_info));
}

int dijun_aod_render_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *info,
	struct dijun_aod_render_stats *out_stats)
{
	(void)pixels; (void)width; (void)height; (void)stride_bytes; (void)info;
	if (out_stats != NULL)
		memset(out_stats, 0, sizeof(*out_stats));
	return 0;
}

int dijun_aod_fp_anim_load(struct dijun_aod_fp_anim_cache *cache, const char *root_dir,
	const char *theme_override)
{
	(void)cache; (void)root_dir; (void)theme_override;
	return -ENOENT;
}

int dijun_aod_fp_anim_composite_dirty_xrgb8888(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int has_prev_dirty,
	int32_t prev_x0, int32_t prev_y0, int32_t prev_x1, int32_t prev_y1,
	int32_t *out_x0, int32_t *out_y0, int32_t *out_x1, int32_t *out_y1,
	struct dijun_aod_fp_anim_stats *out_stats)
{
	(void)cache; (void)frame_idx; (void)pixels; (void)width; (void)height; (void)stride_bytes;
	(void)has_prev_dirty; (void)prev_x0; (void)prev_y0; (void)prev_x1; (void)prev_y1;
	(void)out_x0; (void)out_y0; (void)out_x1; (void)out_y1; (void)out_stats;
	return -ENOENT;
}

void dijun_aod_fp_anim_release(struct dijun_aod_fp_anim_cache *cache)
{
	(void)cache;
}

/* ---- Test Counters ---- */

static atomic_int g_checks = 0;
static atomic_int g_fails = 0;

static void check_cond(int cond, const char *label)
{
	atomic_fetch_add(&g_checks, 1);
	if (!cond) {
		atomic_fetch_add(&g_fails, 1);
		fprintf(stdout, "[FAIL] %s\n", label);
	}
}

/* Exact 537B on-device config (last key starts at byte 513) */
static const char k_ltpo_live_537[] =
	"# DSI-1 1-120Hz LTPO content-adaptive cadence & DDIC VRR policy\n"
	"# Installed to /vendor/etc/display/ltpo_modes.conf (EROFS SELinux-safe default)\n"
	"# with optional runtime override at /data/vendor/dijun/ltpo_modes.conf\n"
	"# mode_down_debounce_ms=0 eliminates 1.2s VSyncGenerator::UpdatePeriodLocked mismatch\n"
	"# by delegating downshift debounce solely to HGM upTimeOut.\n"
	"allow_24hz=1\n"
	"allow_40hz=1\n"
	"phase_b_vrr=1\n"
	"idle_stepdown=1\n"
	"idle_ms=1500\n"
	"min_bl_threshold=411\n"
	"fuse_timeout_ms=32\n"
	"max_consec_errors=3\n"
	"min_vrr_hz=1\n"
	"mode_down_debounce_ms=0\n";

/* Exact 635B repo config (configs/ltpo_modes.conf, last key starts at byte 611) */
static const char k_ltpo_repo_635[] =
	"# DSI-1 1-120Hz 7-tier LTPO content-adaptive cadence & DDIC VRR policy\n"
	"# Installed to /vendor/etc/display/ltpo_modes.conf (EROFS SELinux-safe default)\n"
	"# with optional runtime override at /data/vendor/dijun/ltpo_modes.conf\n"
	"# hgm_full_ltpo=1 exposes all 7 TE-synchronized LTPO modes (120/60/40/30/24/10/1Hz)\n"
	"# real_vblank_ns=8276224 aligns VSyncGenerator with measured o2s DSI VBlank (120.83Hz)\n"
	"allow_24hz=1\n"
	"allow_40hz=1\n"
	"hgm_full_ltpo=1\n"
	"idle_stepdown_with_vsync=1\n"
	"real_vblank_ns=8276224\n"
	"phase_b_vrr=1\n"
	"idle_stepdown=1\n"
	"idle_ms=1500\n"
	"min_bl_threshold=411\n"
	"fuse_timeout_ms=32\n"
	"max_consec_errors=3\n"
	"min_vrr_hz=1\n"
	"mode_down_debounce_ms=0\n";

static void test_part_a_ltpo_samples_and_bounds(void)
{
	static const size_t chunks[] = { 1u, 8u, 17u, 37u, 64u, 256u, 512u, 4096u };
	const size_t len537 = strlen(k_ltpo_live_537);
	const size_t len635 = strlen(k_ltpo_repo_635);
	size_t ci;
	char buf[4120];
	struct dijun_vdi_ltpo_conf lc;

	check_cond(len537 == 537u, "PartA: live fixture is exactly 537B");
	check_cond(len635 == 635u, "PartA: repo fixture is exactly 635B");

	/* Test both 537B and 635B across all 8 chunk sizes */
	for (ci = 0u; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
		stub_vfs_clear_files();
		g_short_read_chunk = chunks[ci];
		stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, k_ltpo_live_537, len537, 0, -1, 0, -1);
		dijun_vdi_ltpo_read_conf(&lc);
		check_cond(lc.conf_present == 1 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
			lc.conf_errno == 0 && lc.has_mode_down_debounce_ms == 1 &&
			lc.mode_down_debounce_ms == 0u && lc.extra_modes_mask == 3u &&
			lc.phase_b_vrr == 1 && lc.idle_stepdown == 1,
			"PartA: 537B parsed completely across chunk sizes");

		stub_vfs_clear_files();
		g_short_read_chunk = chunks[ci];
		stub_vfs_set(DIJUN_LTPO_MODES_RO_CONF_PATH, k_ltpo_repo_635, len635, 0, -1, 0, -1);
		dijun_vdi_ltpo_read_conf(&lc);
		check_cond(lc.conf_present == 1 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
			lc.conf_errno == 0 && lc.has_mode_down_debounce_ms == 1 &&
			lc.mode_down_debounce_ms == 0u && (lc.extra_modes_mask & 7u) == 7u &&
			lc.real_vblank_ns == 8276224u,
			"PartA: 635B fallback parsed completely across chunk sizes");
	}

	/* Boundary sizes 4094..4098 with/without trailing newline */
	for (int nl = 0; nl <= 1; nl++) {
		const char *key = nl ? "\nmode_down_debounce_ms=12345\n" : "\nmode_down_debounce_ms=12345";
		size_t klen = strlen(key);
		size_t blen;

		for (blen = 4094u; blen <= 4098u; blen++) {
			int expect_ok = (blen <= 4095u);

			memset(buf, '#', blen);
			memcpy(buf + blen - klen, key, klen);
			stub_vfs_clear_files();
			g_short_read_chunk = 37u;
			stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, blen, 0, -1, 0, -1);
			dijun_vdi_ltpo_read_conf(&lc);
			if (expect_ok) {
				check_cond(lc.conf_present == 1 &&
					lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
					lc.has_mode_down_debounce_ms == 1 &&
					lc.mode_down_debounce_ms == 12345u,
					"PartA: <=4095B boundary parsed fully");
			} else {
				check_cond(lc.conf_present == 0 &&
					lc.conf_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
					lc.conf_errno == EMSGSIZE &&
					lc.has_mode_down_debounce_ms == 0 &&
					lc.mode_down_debounce_ms == DIJUN_VDI_MODE_DOWN_COALESCE_MS,
					"PartA: >=4096B oversize rejected with ERR_TRUNCATED");
			}
		}
	}

	/* EIO at EOF probe byte 4095 */
	memset(buf, '#', 4095u);
	memcpy(buf + 4095u - strlen("\nmode_down_debounce_ms=12345"),
		"\nmode_down_debounce_ms=12345", strlen("\nmode_down_debounce_ms=12345"));
	stub_vfs_clear_files();
	g_short_read_chunk = 256u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, 4095u, 0, 4095, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_IO &&
		lc.conf_errno == EIO && lc.has_mode_down_debounce_ms == 0 &&
		lc.mode_down_debounce_ms == 1500u,
		"PartA: 4095B EOF probe EIO rejected with ERR_IO");

	/* 3x EINTR at EOF probe succeeds; 4x EINTR fails (more_eintr == 4 exhausted) */
	stub_vfs_clear_files();
	g_short_read_chunk = 256u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, 4095u, 0, -1, 3, 4095);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 1 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
		lc.has_mode_down_debounce_ms == 1 && lc.mode_down_debounce_ms == 12345u,
		"PartA: 3x EINTR at EOF probe recovers");

	stub_vfs_clear_files();
	g_short_read_chunk = 256u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, 4095u, 0, -1, 4, 4095);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_IO &&
		lc.conf_errno == EINTR && lc.has_mode_down_debounce_ms == 0,
		"PartA: 4x EINTR at EOF probe fails with ERR_IO");

	/* Primary EIO vs Empty vs Dual-EACCES vs EACCES->RO fallback */
	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, "", 0u, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_EMPTY &&
		lc.conf_errno == ENODATA,
		"PartA: 0B ltpo_modes.conf sets ERR_EMPTY");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, NULL, 0u, EACCES, -1, 0, -1);
	stub_vfs_set(DIJUN_LTPO_MODES_RO_CONF_PATH, k_ltpo_repo_635, len635, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 1 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
		lc.mode_down_debounce_ms == 0u,
		"PartA: EACCES on primary falls back cleanly to RO config");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, NULL, 0u, EACCES, -1, 0, -1);
	stub_vfs_set(DIJUN_LTPO_MODES_RO_CONF_PATH, NULL, 0u, EACCES, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_OPEN &&
		lc.conf_errno == EACCES,
		"PartA: dual EACCES sets ERR_OPEN");
}

static void test_part_b_hot_reload_consumer_contract(void)
{
	struct dijun_vdi v;
	struct dijun_vdi_ltpo_conf lc;
	char buf[4120];

	memset(&v, 0, sizeof(v));
	v.fd = -1;

	/* 1. Initial valid 537B load -> configured=1, debounce=0, phase_b=1 */
	stub_vfs_clear_files();
	g_short_read_chunk = 19u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, k_ltpo_live_537, strlen(k_ltpo_live_537), 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 1);
	check_cond(lc.conf_present == 1 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
		v.mode_down_debounce_configured == 1 && v.mode_down_debounce_ms == 0u &&
		v.phase_b_conf_enabled == 1 && v.ltpo_idle_stepdown_enabled == 1 &&
		v.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_NONE && v.ltpo_conf_reload_errors == 0u,
		"PartB: step1 valid 537B initializes consumer");

	/* 2. Hot-reload 4096B oversize -> resets debounce=1500, configured=0, ERR_TRUNCATED */
	memset(buf, '#', 4096u);
	stub_vfs_clear_files();
	g_short_read_chunk = 19u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, 4096u, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
		v.mode_down_debounce_configured == 0 &&
		v.mode_down_debounce_ms == DIJUN_VDI_MODE_DOWN_COALESCE_MS &&
		v.phase_b_conf_enabled == 0 && v.ltpo_idle_stepdown_enabled == 0 &&
		v.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
		v.ltpo_conf_last_errno == EMSGSIZE && v.ltpo_conf_reload_errors == 1u,
		"PartB: step2 oversize 4096B clears stale configured=1/0ms back to 1500ms");

	/* 3. Hot-reload valid 635B -> recovers debounce=0, configured=1, last_error cleared */
	stub_vfs_clear_files();
	g_short_read_chunk = 19u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, k_ltpo_repo_635, strlen(k_ltpo_repo_635), 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(lc.conf_present == 1 && v.mode_down_debounce_configured == 1 &&
		v.mode_down_debounce_ms == 0u && v.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_NONE &&
		v.ltpo_conf_reload_errors == 1u,
		"PartB: step3 valid 635B recovers consumer state");

	/* 4. Hot-reload 4095B EOF probe EIO -> resets debounce=1500, configured=0, ERR_IO */
	memset(buf, '#', 4095u);
	stub_vfs_clear_files();
	g_short_read_chunk = 19u;
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, buf, 4095u, 0, 4095, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_IO &&
		v.mode_down_debounce_configured == 0 && v.mode_down_debounce_ms == 1500u &&
		v.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_IO && v.ltpo_conf_last_errno == EIO &&
		v.ltpo_conf_reload_errors == 2u,
		"PartB: step4 4095B EOF EIO resets consumer state cleanly");

	/* 5. Reload valid config without mode_down_debounce_ms -> resets to 1500ms, configured=0 */
	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, "mode_down_debounce_ms=0\n", 24u, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(v.mode_down_debounce_configured == 1 && v.mode_down_debounce_ms == 0u,
		"PartB: step5a explicit debounce=0 applied");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, "phase_b_vrr=1\n", 14u, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(v.phase_b_conf_enabled == 1 && v.mode_down_debounce_configured == 0 &&
		v.mode_down_debounce_ms == 1500u,
		"PartB: step5b removing key resets debounce to 1500ms");

	/* 6. Removing both config files (ENOENT) after file-backed load -> resets to 1500ms */
	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, "mode_down_debounce_ms=0\n", 24u, 0, -1, 0, -1);
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(v.mode_down_debounce_configured == 1 && v.mode_down_debounce_ms == 0u,
		"PartB: step6a re-enabled debounce=0");

	stub_vfs_clear_files();
	dijun_vdi_ltpo_read_conf(&lc);
	dijun_vdi_apply_ltpo_conf(&v, &lc, 0);
	check_cond(lc.conf_present == 0 && lc.conf_error == DIJUN_LTPO_CONF_ERR_NONE &&
		v.mode_down_debounce_configured == 0 && v.mode_down_debounce_ms == 1500u &&
		v.ltpo_conf_was_present == 0,
		"PartB: step6b ENOENT after prior file load resets debounce to 1500ms");
}

static void *concurrent_ltpo_reader(void *arg)
{
	int iter;
	(void)arg;
	for (iter = 0; iter < 50; iter++) {
		struct dijun_vdi_ltpo_conf lc;
		struct dijun_vdi v;
		memset(&v, 0, sizeof(v));
		v.fd = -1;
		dijun_vdi_ltpo_read_conf(&lc);
		dijun_vdi_apply_ltpo_conf(&v, &lc, 1);
		check_cond(lc.conf_present == 1 && v.mode_down_debounce_ms == 0u,
			"PartB-MT: concurrent reader sees consistent 537B config");
	}
	return NULL;
}

static void *tsan_warmup_thread(void *arg)
{
	(void)arg;
	return NULL;
}

static void test_part_c_per_path_per_flag_isolation(void)
{
	struct dijun_vdi_ltpo_conf lc;
	struct dijun_vdi va;
	const int log_open_flags = O_WRONLY | O_CREAT | O_APPEND | O_TRUNC | O_CLOEXEC;

	/* 1. UID 1000: dijun_sys_log skips primary, attempts exact [fallback, kmsg] == 2 calls */
	stub_reset_sys_log_state();
	stub_vfs_clear_files();
	stub_audit_clear_events();
	pthread_mutex_lock(&g_stub_mu);
	g_stub_uid = 1000;
	pthread_mutex_unlock(&g_stub_mu);
	stub_vfs_set(DIJUN_LOG_PRIMARY, NULL, 0u, EACCES, -1, 0, -1);
	stub_vfs_set(DIJUN_LOG_FALLBACK, NULL, 0u, EACCES, -1, 0, -1);
	stub_vfs_set("/dev/kmsg", NULL, 0u, EACCES, -1, 0, -1);

	dijun_sys_log("probe-uid1000");

	pthread_mutex_lock(&g_stub_mu);
	check_cond(g_event_count == 2u, "PartC: UID 1000 dijun_sys_log exact syscall count == 2");
	check_cond(g_event_count == 2u &&
		g_events[0].op == STUB_OP_OPEN &&
		strcmp(g_events[0].path, DIJUN_LOG_FALLBACK) == 0 &&
		g_events[0].flags == log_open_flags &&
		g_events[0].mode == 0644u &&
		g_events[0].err == EACCES,
		"PartC: UID 1000 event[0] exact open(/data/vendor/display/dijun-vdi.log, flags, 0644)");
	check_cond(g_event_count == 2u &&
		g_events[1].op == STUB_OP_OPEN &&
		strcmp(g_events[1].path, "/dev/kmsg") == 0 &&
		g_events[1].flags == (O_WRONLY | O_CLOEXEC) &&
		g_events[1].mode == 0u &&
		g_events[1].err == EACCES,
		"PartC: UID 1000 event[1] exact open(/dev/kmsg, O_WRONLY|O_CLOEXEC, 0)");
	pthread_mutex_unlock(&g_stub_mu);

	/* 2. UID 2000 & UID 0 denied everywhere: exact [primary, fallback, kmsg] == 3 calls */
	for (int u = 0; u <= 2000; u += 2000) {
		stub_reset_sys_log_state();
		stub_vfs_clear_files();
		stub_audit_clear_events();
		pthread_mutex_lock(&g_stub_mu);
		g_stub_uid = u;
		pthread_mutex_unlock(&g_stub_mu);
		stub_vfs_set(DIJUN_LOG_PRIMARY, NULL, 0u, EACCES, -1, 0, -1);
		stub_vfs_set(DIJUN_LOG_FALLBACK, NULL, 0u, EACCES, -1, 0, -1);
		stub_vfs_set("/dev/kmsg", NULL, 0u, EACCES, -1, 0, -1);

		dijun_sys_log("probe-uid-priv");

		pthread_mutex_lock(&g_stub_mu);
		check_cond(g_event_count == 3u, "PartC: UID 0/2000 exact syscall count == 3");
		check_cond(g_event_count == 3u &&
			g_events[0].op == STUB_OP_OPEN &&
			strcmp(g_events[0].path, DIJUN_LOG_PRIMARY) == 0 &&
			g_events[0].flags == log_open_flags && g_events[0].mode == 0644u,
			"PartC: UID 0/2000 event[0] exact primary log open");
		check_cond(g_event_count == 3u &&
			g_events[1].op == STUB_OP_OPEN &&
			strcmp(g_events[1].path, DIJUN_LOG_FALLBACK) == 0 &&
			g_events[1].flags == log_open_flags && g_events[1].mode == 0644u,
			"PartC: UID 0/2000 event[1] exact fallback log open");
		check_cond(g_event_count == 3u &&
			g_events[2].op == STUB_OP_OPEN &&
			strcmp(g_events[2].path, "/dev/kmsg") == 0 &&
			g_events[2].flags == (O_WRONLY | O_CLOEXEC) && g_events[2].mode == 0u,
			"PartC: UID 0/2000 event[2] exact /dev/kmsg open");
		pthread_mutex_unlock(&g_stub_mu);
	}

	/* 3. UID 2000 primary open succeeds: exact [open(primary), fstat, ftruncate, open(/dev/kmsg)] */
	stub_reset_sys_log_state();
	stub_vfs_clear_files();
	stub_audit_clear_events();
	pthread_mutex_lock(&g_stub_mu);
	g_stub_uid = 2000;
	pthread_mutex_unlock(&g_stub_mu);
	stub_vfs_set(DIJUN_LOG_PRIMARY, "old-bytes", 9u, 0, -1, 0, -1);
	stub_vfs_set("/dev/kmsg", "", 0u, 0, -1, 0, -1);

	dijun_sys_log("hello-channel");
	stub_reset_sys_log_state();

	pthread_mutex_lock(&g_stub_mu);
	check_cond(g_event_count == 6u &&
		g_events[0].op == STUB_OP_OPEN && strcmp(g_events[0].path, DIJUN_LOG_PRIMARY) == 0 &&
		g_events[1].op == STUB_OP_FSTAT &&
		g_events[2].op == STUB_OP_FTRUNCATE &&
		g_events[3].op == STUB_OP_OPEN && strcmp(g_events[3].path, "/dev/kmsg") == 0 &&
		g_events[4].op == STUB_OP_CLOSE &&
		g_events[5].op == STUB_OP_CLOSE &&
		g_open_ok_count == 2 && g_close_ok_count == 2,
		"PartC: UID 2000 primary open + fstat + ftruncate + kmsg + balanced close");
	check_cond(strstr(g_kmsg_buf, "dijun vdi: hello-channel\n") != NULL,
		"PartC: /dev/kmsg received exact payload line");
	pthread_mutex_unlock(&g_stub_mu);

	/* 4. LTPO read exact [open(primary), open(ro), close] with O_RDONLY|O_CLOEXEC */
	stub_reset_sys_log_state();
	stub_vfs_clear_files();
	stub_audit_clear_events();
	stub_vfs_set(DIJUN_LTPO_MODES_RO_CONF_PATH, k_ltpo_repo_635, strlen(k_ltpo_repo_635), 0, -1, 0, -1);

	dijun_vdi_ltpo_read_conf(&lc);

	pthread_mutex_lock(&g_stub_mu);
	check_cond(lc.conf_present == 1 && g_event_count == 3u &&
		g_events[0].op == STUB_OP_OPEN &&
		strcmp(g_events[0].path, DIJUN_LTPO_MODES_CONF_PATH) == 0 &&
		g_events[0].flags == (O_RDONLY | O_CLOEXEC) && g_events[0].err == ENOENT &&
		g_events[1].op == STUB_OP_OPEN &&
		strcmp(g_events[1].path, DIJUN_LTPO_MODES_RO_CONF_PATH) == 0 &&
		g_events[1].flags == (O_RDONLY | O_CLOEXEC) && g_events[1].err == 0 &&
		g_events[2].op == STUB_OP_CLOSE && g_events[2].fd == g_events[1].fd &&
		g_open_ok_count == 1 && g_close_ok_count == 1,
		"PartC: LTPO read exact per-path O_RDONLY|O_CLOEXEC and balanced close");
	pthread_mutex_unlock(&g_stub_mu);

	/* 5. unattended_mode strict whole-file single-value contract via dijun_vdi_aod_is_enabled */
	memset(&va, 0, sizeof(va));
	va.aod_tap_session = 1u;

	stub_vfs_clear_files();
	check_cond(dijun_vdi_aod_is_enabled(&va) == 1, "PartC: unattended ENOENT allows tap AOD");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_UNATTENDED_MODE_PATH, "0\n", 2u, 0, -1, 0, -1);
	check_cond(dijun_vdi_aod_is_enabled(&va) == 1, "PartC: unattended '0\\n' allows tap AOD");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_UNATTENDED_MODE_PATH, "0\n1\n", 4u, 0, -1, 0, -1);
	check_cond(dijun_vdi_aod_is_enabled(&va) == 0, "PartC: unattended '0\\n1\\n' fails closed");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_UNATTENDED_MODE_PATH, "0 extra\n", 8u, 0, -1, 0, -1);
	check_cond(dijun_vdi_aod_is_enabled(&va) == 0, "PartC: unattended trailing junk fails closed");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_UNATTENDED_MODE_PATH, "", 0u, 0, -1, 0, -1);
	check_cond(dijun_vdi_aod_is_enabled(&va) == 0, "PartC: unattended empty file fails closed");

	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_UNATTENDED_MODE_PATH, "0\n", 2u, 0, 0, 0, -1);
	check_cond(dijun_vdi_aod_is_enabled(&va) == 0, "PartC: unattended EIO fails closed");

	/* Multi-threaded TSan check on concurrent LTPO reads + applies */
	stub_reset_sys_log_state();
	stub_vfs_clear_files();
	stub_vfs_set(DIJUN_LTPO_MODES_CONF_PATH, k_ltpo_live_537, strlen(k_ltpo_live_537), 0, -1, 0, -1);
	{
		pthread_t th[4];
		int t;
		for (t = 0; t < 4; t++)
			check_cond(pthread_create(&th[t], NULL, concurrent_ltpo_reader, NULL) == 0,
				"PartB-MT: pthread_create");
		for (t = 0; t < 4; t++)
			(void)pthread_join(th[t], NULL);
	}
	stub_reset_sys_log_state();
}

static void test_part_d_fingerprint_anchors(void)
{
	uint32_t cx = 1440u / 2u;
	uint32_t cy = (3200u * DIJUN_AOD_FP_CENTER_Y_THOUSANDTH + 500u) / 1000u;

	check_cond(DIJUN_AOD_FP_CENTER_Y_THOUSANDTH == 782u, "PartD: FP center Y permil == 782");
	check_cond(DIJUN_AOD_FP_OLED_HBM_SPOT == 0u, "PartD: FP oled_hbm_spot == 0");
	check_cond(cx == 720u && cy == 2502u, "PartD: 1440x3200 physical FP center == (720, 2502)");
}

static int count_open_fds_self(void)
{
	/* Use getdtablesize / POSIX close_range-free probe on small fd window */
	int count = 0;
	int fd;
	for (fd = 0; fd < 256; fd++) {
		if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
			count++;
	}
	return count;
}

int main(void)
{
	pthread_t warm;
	int fd_before;
	int fd_after;

	if (pthread_create(&warm, NULL, tsan_warmup_thread, NULL) == 0)
		(void)pthread_join(warm, NULL);

	fd_before = count_open_fds_self();
	test_part_a_ltpo_samples_and_bounds();
	test_part_b_hot_reload_consumer_contract();
	test_part_c_per_path_per_flag_isolation();
	test_part_d_fingerprint_anchors();
	fd_after = count_open_fds_self();
	check_cond(fd_before == fd_after, "FD_DELTA: zero leaked host descriptors");

	printf("SUMMARY suite=test_d1_r4_ltpo_and_isolation checks=%d fail=%d fd_delta=%d status=%s\n",
		atomic_load(&g_checks), atomic_load(&g_fails), fd_after - fd_before,
		atomic_load(&g_fails) == 0 ? "PASS" : "FAIL");
	return atomic_load(&g_fails) == 0 ? 0 : 1;
}
