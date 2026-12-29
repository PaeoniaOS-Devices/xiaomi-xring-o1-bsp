/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-W3: Pure Userspace Native Huawei AOD Bridge (Route A) - libdijun_aod_bridge.z.so
 *
 * Preloaded inside aod_service (u:r:aod_service:s0, SA 65840).
 * Zero kernel modifications, zero /dev/dri/card0 contact, zero abort/fchmod/emutls.
 *
 * Design:
 *   1. Intercepts open/openat/__open_chk for exact "/dev/aod" and returns a real
 *      kernel eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) so OHOS musl
 *      fdsan_exchange_owner_tag(fd, 0, 0x0d004700) and fdsan_close_with_tag()
 *      succeed with zero SIGABRT.
 *   2. Intercepts DmabufHeapOpen / Close / BufferAlloc / BufferFree / SyncStart /
 *      SyncEnd for "aod_heap" (real mmap-able memfd_create) and "aod_sec_heap"
 *      (4 KiB stub memfd saving >60 MiB RAM across 19 SensorHub scratch buffers).
 *   3. Dispatches all 24 magic 0xb2 /dev/aod ioctl commands in libaod_service.z.so.
 *   4. On DoIoctlAodStart (0x4008b201), DoIoctlAodResume (0x4008b204), and
 *      DoIoctlAodEndUpdate (0x4008b206), CPU alpha-composites active DynamicFB +
 *      GeneralCommonInfo layers (RGBA_8888 / RGBA_4444 / RGBA_565 / BGRA / ARGB)
 *      in ascending z-order onto a 1440x3200 XRGB8888 canvas, forces the Goodix
 *      3D ultrasonic fingerprint core (720, 2502) radius 24 px to pure black
 *      0x00000000, verifies OLED OPR upper bound, atomically publishes
 *      /data/vendor/display/native_aod_frame.bin (O_CREAT|O_EXCL|O_NOFOLLOW +
 *      fsync + rename), and notifies composer_vdi via 32-byte aod_ipc.sock.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_aod_bridge.h"
#include "../composer_vdi/dijun_aod_ipc.h"

#include <dlfcn.h>
#include <errno.h>
/* Prevent glibc _FORTIFY_SOURCE inline open/openat wrappers from colliding with interposed definitions */
#define open __dijun_libc_open_skip
#define openat __dijun_libc_openat_skip
#define __open_2 __dijun_libc_open2_skip
#define __openat_2 __dijun_libc_openat2_skip
#include <fcntl.h>
#undef open
#undef openat
#undef __open_2
#undef __openat_2
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
#endif

static int dijun_memfd_create(const char *name, unsigned int flags)
{
#ifdef SYS_memfd_create
	return (int)syscall(SYS_memfd_create, name, flags);
#elif defined(__aarch64__)
	return (int)syscall(279, name, flags);
#elif defined(__x86_64__)
	return (int)syscall(319, name, flags);
#else
	(void)name;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#if defined(__GLIBC__)
typedef unsigned long dijun_ioctl_req_t;
#else
typedef int dijun_ioctl_req_t;
#endif

#define DIJUN_AOD_MAX_AODS     16u
#define DIJUN_AOD_MAX_HEAPS    16u
#define DIJUN_AOD_MAX_GEN_SIZE (256u * 1024u)

enum dijun_heap_kind {
	HEAP_KIND_NONE    = 0,
	HEAP_KIND_AOD     = 1,
	HEAP_KIND_AOD_SEC = 2,
	HEAP_KIND_SYSTEM  = 3
};

enum dijun_buf_kind {
	BUF_KIND_NONE     = 0,
	BUF_KIND_AOD      = 1,
	BUF_KIND_SEC_STUB = 2
};

struct fd_identity {
	dev_t  dev;
	ino_t  ino;
	mode_t mode;
};

struct tracked_aod {
	int                fd;
	struct fd_identity id;
};

struct tracked_heap {
	int                  fd;
	enum dijun_heap_kind kind;
	struct fd_identity   id;
};

struct tracked_buf {
	int                 fd;
	enum dijun_buf_kind kind;
	size_t              req_size;
	size_t              actual_size;
	struct fd_identity  id;
};

struct resolved_layer {
	uint16_t x;
	uint16_t y;
	uint16_t w;
	uint16_t h;
	uint8_t  pixel_format;
	uint8_t  z_order;
	uint8_t  visible;
	uint8_t  explicit_vis;
	uint16_t fb_index_start;
	uint16_t fb_index_count;
	uint32_t layer_id;
};

struct aod_bridge_state {
	struct tracked_aod  aod_fds[DIJUN_AOD_MAX_AODS];
	struct tracked_heap heaps[DIJUN_AOD_MAX_HEAPS];
	struct tracked_buf  bufs[DIJUN_AOD_MAX_TRACKED_FDS];

	struct dijun_aod_dynamic_fb_entry dyn_fbs[DIJUN_AOD_MAX_DYNAMIC_FBS];
	struct fd_identity dyn_fb_ids[DIJUN_AOD_MAX_DYNAMIC_FBS];
	uint8_t dyn_fb_id_valid[DIJUN_AOD_MAX_DYNAMIC_FBS];
	uint32_t dyn_fb_count;

	struct resolved_layer layers[DIJUN_AOD_MAX_LAYERS];
	uint32_t layer_count;

	uint32_t canvas_w;
	uint32_t canvas_h;
	uint32_t aod_color_mode;
	uint32_t vivobus_level;
	uint32_t last_aod_type;
	uint32_t last_fp_mode;
	uint16_t start_x;
	uint16_t start_y;
	uint32_t dual_clocks;
	uint32_t display_space_count;
	int64_t  curr_time;
	int32_t  time_zone;
	int32_t  sec_time_zone;
	uint32_t time_format;
	uint8_t  color_style;
	uint8_t  time_rect_raw[76];
	uint8_t  time_rect_valid;
	uint8_t  update_in_progress;
	uint8_t  started;
	uint8_t  paused;
	uint32_t screen_status;
	uint32_t render_buf_count;

	uint32_t frame_seq;
	uint32_t last_published_opr_ppm;
	uint32_t last_published_lit_pixels;
	uint32_t last_raw_opr_ppm;
	uint32_t last_autodim_scale_permil;
	uint32_t frames_autodimmed;
	uint8_t  last_frame_autodimmed;
	uint8_t  has_published_frame;

	uint32_t *staging_pixels; /* Heap-allocated 1440x3200x4, freed in destructor */
	uint8_t  staging_dirty_valid;
	uint32_t staging_dirty_x0;
	uint32_t staging_dirty_y0;
	uint32_t staging_dirty_x1;
	uint32_t staging_dirty_y1;

	/* Diagnostics */
	uint32_t open_aod_hits;
	uint32_t close_aod_hits;
	uint32_t ioctl_total_hits;
	uint32_t ioctl_nr_hits[48];
	uint32_t heap_aod_opens;
	uint32_t heap_sec_opens;
	uint32_t buf_aod_allocs;
	uint32_t buf_sec_stub_allocs;
	uint64_t sec_saved_bytes;
	uint32_t frames_published;
	uint32_t frames_rejected_opr;
	uint32_t frames_rejected_empty;
	uint32_t ipc_sent_ok;
	uint32_t ipc_sent_err;
	uint32_t stale_fd_evictions;
	uint32_t generic_ioctl_forwards;
	int32_t  last_publish_rc;
	int32_t  last_ipc_rc;
	uint32_t last_publish_event; /* 0=none, 1=start, 2=resume, 3=end_update, 4=pause */
	uint32_t diag_writes;
	uint64_t last_diag_write_ns;
	uint32_t last_fb_fmt;
	uint32_t last_layer_fmt;
	uint32_t last_resolved_fmt;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct aod_bridge_state g_st;
static int g_state_inited;

/* Resolved RTLD_NEXT function pointers */
typedef int  (*fn_open_t)(const char *, int, ...);
typedef int  (*fn_openat_t)(int, const char *, int, ...);
typedef int  (*fn_open_chk_t)(const char *, int);
typedef int  (*fn_openat_chk_t)(int, const char *, int);
typedef int  (*fn_close_t)(int);
typedef int  (*fn_ioctl_t)(int, dijun_ioctl_req_t, ...);
typedef int  (*fn_heap_open_t)(const char *);
typedef void (*fn_heap_close_t)(unsigned int);
typedef int  (*fn_heap_alloc_t)(unsigned int, struct dijun_dmabuf_heap_buffer *);
typedef int  (*fn_heap_free_t)(struct dijun_dmabuf_heap_buffer *);
typedef int  (*fn_heap_sync_t)(unsigned int, unsigned int);

static int g_syms_state; /* 0 = uninit, 1 = resolving, 2 = ready */
static fn_open_t       g_real_open;
static fn_openat_t     g_real_openat;
static fn_open_chk_t   g_real_open_chk;
static fn_openat_chk_t g_real_openat_chk;
static fn_close_t      g_real_close;
static fn_ioctl_t      g_real_ioctl;
static fn_heap_open_t  g_real_heap_open;
static fn_heap_close_t g_real_heap_close;
static fn_heap_alloc_t g_real_heap_alloc;
static fn_heap_free_t  g_real_heap_free;
static fn_heap_sync_t  g_real_heap_sync_start;
static fn_heap_sync_t  g_real_heap_sync_end;

static void *resolve_next_sym(const char *name)
{
	return dlsym(RTLD_NEXT, name);
}

static void ensure_real_syms(void)
{
	while (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) != 2) {
		int expected = 0;

		if (__atomic_compare_exchange_n(&g_syms_state, &expected, 1, 0,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			void *p;

			p = resolve_next_sym("open");
			if (p != NULL)
				memcpy(&g_real_open, &p, sizeof(p));
			p = resolve_next_sym("openat");
			if (p != NULL)
				memcpy(&g_real_openat, &p, sizeof(p));
			p = resolve_next_sym("__open_chk");
			if (p != NULL)
				memcpy(&g_real_open_chk, &p, sizeof(p));
			p = resolve_next_sym("__openat_chk");
			if (p != NULL)
				memcpy(&g_real_openat_chk, &p, sizeof(p));
			p = resolve_next_sym("close");
			if (p != NULL)
				memcpy(&g_real_close, &p, sizeof(p));
			p = resolve_next_sym("ioctl");
			if (p != NULL)
				memcpy(&g_real_ioctl, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapOpen");
			if (p != NULL)
				memcpy(&g_real_heap_open, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapClose");
			if (p != NULL)
				memcpy(&g_real_heap_close, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapBufferAlloc");
			if (p != NULL)
				memcpy(&g_real_heap_alloc, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapBufferFree");
			if (p != NULL)
				memcpy(&g_real_heap_free, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapBufferSyncStart");
			if (p != NULL)
				memcpy(&g_real_heap_sync_start, &p, sizeof(p));
			p = resolve_next_sym("DmabufHeapBufferSyncEnd");
			if (p != NULL)
				memcpy(&g_real_heap_sync_end, &p, sizeof(p));

			__atomic_store_n(&g_syms_state, 2, __ATOMIC_RELEASE);
			return;
		}
		(void)sched_yield();
	}
}

static int raw_openat_call(int dirfd, const char *path, int flags, mode_t mode)
{
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_openat != NULL)
		return g_real_openat(dirfd, path, flags, mode);
	return (int)syscall(SYS_openat, dirfd, path, flags, mode);
}

static int raw_close_call(int fd)
{
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_close != NULL)
		return g_real_close(fd);
	return (int)syscall(SYS_close, fd);
}

static int raw_ioctl_call(int fd, dijun_ioctl_req_t req, void *arg)
{
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_ioctl != NULL)
		return g_real_ioctl(fd, req, arg);
	return (int)syscall(SYS_ioctl, fd, req, arg);
}

static void state_init_locked(void)
{
	uint32_t i;

	if (g_state_inited)
		return;
	memset(&g_st, 0, sizeof(g_st));
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++)
		g_st.aod_fds[i].fd = -1;
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++)
		g_st.heaps[i].fd = -1;
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++)
		g_st.bufs[i].fd = -1;
	g_st.canvas_w = DIJUN_NATIVE_AOD_WIDTH;
	g_st.canvas_h = DIJUN_NATIVE_AOD_HEIGHT;
	g_state_inited = 1;
}

__attribute__((destructor))
static void dijun_aod_bridge_fini(void)
{
	pthread_mutex_lock(&g_lock);
	if (g_state_inited && g_st.staging_pixels != NULL) {
		free(g_st.staging_pixels);
		g_st.staging_pixels = NULL;
	}
	pthread_mutex_unlock(&g_lock);
}

static uint64_t now_mono_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0ull;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint32_t configured_max_opr_ppm(void)
{
	const char *env = getenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV);

	if (env != NULL && env[0] != '\0') {
		char *endp = NULL;
		unsigned long v = strtoul(env, &endp, 10);
		if (endp != env && *endp == '\0') {
			if (v < 1000ul)
				return 1000u;
			if (v > (unsigned long)DIJUN_NATIVE_AOD_OPR_HARD_PPM)
				return DIJUN_NATIVE_AOD_OPR_HARD_PPM;
			return (uint32_t)v;
		}
	}
	return DIJUN_NATIVE_AOD_OPR_MAX_PPM;
}

static uint32_t configured_autodim_enabled(void)
{
	const char *env = getenv(DIJUN_NATIVE_AOD_AUTODIM_ENV);

	if (env != NULL && (strcmp(env, "0") == 0 || strcmp(env, "false") == 0))
		return 0u;
	return 1u;
}

static const char *configured_frame_path(void)
{
	const char *env = getenv(DIJUN_NATIVE_AOD_FRAME_ENV);

	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_NATIVE_AOD_FRAME_PATH;
}

static const char *configured_status_path(void)
{
	const char *env = getenv(DIJUN_NATIVE_AOD_STATUS_ENV);

	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_NATIVE_AOD_STATUS_PATH;
}

static const char *configured_ipc_sock_path(void)
{
	const char *env = getenv(DIJUN_AOD_IPC_ENV_KEY);

	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_AOD_IPC_SOCK_DISPLAY;
}

typedef int (*dijun_bridge_hilog_fn)(int, int, unsigned int, const char *, const char *, ...);

/* Independent atomic rate-limit slots: 0=INFO, 1=WARN_STATE, 2=WARN_ERR (so INFO/state never drops errors). */
#define DIJUN_BRIDGE_HILOG_SLOTS 3u
static dijun_bridge_hilog_fn g_hilog_fn;
static int g_hilog_probed;
static uint64_t g_hilog_last_ns[DIJUN_BRIDGE_HILOG_SLOTS];
static uint32_t g_hilog_suppressed[DIJUN_BRIDGE_HILOG_SLOTS];
static uint32_t g_open_aod_logged;

static void bridge_hilog_mirror_lvl(uint32_t slot, int level, uint32_t min_interval_ms,
	const char *fmt, ...)
{
	dijun_bridge_hilog_fn fn;
	uint64_t now_ns;
	uint64_t prev_ns;
	uint64_t min_ns;
	uint32_t sup;
	char msg[320];
	char out[384];
	va_list ap;

	if (fmt == NULL)
		return;
	if (slot >= DIJUN_BRIDGE_HILOG_SLOTS)
		slot = 0u;
	if (__atomic_load_n(&g_hilog_probed, __ATOMIC_ACQUIRE) == 0) {
		void *sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
		dijun_bridge_hilog_fn resolved = NULL;

		if (sym != NULL)
			memcpy(&resolved, &sym, sizeof(sym));
		__atomic_store_n(&g_hilog_fn, resolved, __ATOMIC_RELEASE);
		__atomic_store_n(&g_hilog_probed, 1, __ATOMIC_RELEASE);
	}
	fn = __atomic_load_n(&g_hilog_fn, __ATOMIC_RELAXED);
	if (fn == NULL)
		return;
	min_ns = (uint64_t)min_interval_ms * 1000000ull;
	if (min_ns > 0ull) {
		now_ns = now_mono_ns();
		prev_ns = __atomic_load_n(&g_hilog_last_ns[slot], __ATOMIC_RELAXED);
		if (prev_ns != 0ull && now_ns >= prev_ns && (now_ns - prev_ns) < min_ns) {
			(void)__atomic_fetch_add(&g_hilog_suppressed[slot], 1u, __ATOMIC_RELAXED);
			return;
		}
		if (now_ns != 0ull)
			__atomic_store_n(&g_hilog_last_ns[slot], now_ns, __ATOMIC_RELAXED);
		sup = __atomic_exchange_n(&g_hilog_suppressed[slot], 0u, __ATOMIC_RELAXED);
	} else {
		/* Unthrottled one-shot (e.g. aod-dev-open) must not stamp or drain the slot's rate limiter. */
		sup = 0u;
	}
	va_start(ap, fmt);
	(void)vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	/* Use LogType=3 (LOG_CORE) matching libaod_service.z.so & dijun_sys_hilog_mirror. */
	if (sup > 0u) {
		(void)snprintf(out, sizeof(out), "%s (suppressed=%u)", msg, (unsigned)sup);
		(void)fn(3, level, 0xD002515u, "DIJUN_AOD_BRIDGE", "%{public}s", out);
	} else {
		(void)fn(3, level, 0xD002515u, "DIJUN_AOD_BRIDGE", "%{public}s", msg);
	}
}

static int resolve_diag_state_path(char *out, size_t cap)
{
	const char *env = getenv("DIJUN_AOD_BRIDGE_DIAG_PATH");
	const char *frame_path;
	const char *slash;
	size_t dir_len;

	if (out == NULL || cap < 32u)
		return -EINVAL;
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL) {
		if (snprintf(out, cap, "%s", env) >= (int)cap)
			return -ENAMETOOLONG;
		return 0;
	}
	frame_path = configured_frame_path();
	slash = (frame_path != NULL) ? strrchr(frame_path, '/') : NULL;
	if (slash == NULL || slash == frame_path)
		return -EINVAL;
	dir_len = (size_t)(slash - frame_path);
	if (snprintf(out, cap, "%.*s/aod_bridge_diag.state", (int)dir_len, frame_path) >= (int)cap)
		return -ENAMETOOLONG;
	return 0;
}

/* ---------- fd identity & tracking helpers (caller holds g_lock) ---------- */

static int fd_stat_id(int fd, struct fd_identity *out)
{
	struct stat st;

	if (fd < 0 || out == NULL)
		return -1;
	if (fstat(fd, &st) != 0)
		return -1;
	out->dev = st.st_dev;
	out->ino = st.st_ino;
	out->mode = st.st_mode & S_IFMT;
	return 0;
}

static int fd_matches_id(int fd, const struct fd_identity *id)
{
	struct stat st;

	if (fd < 0 || id == NULL)
		return 0;
	if (fstat(fd, &st) != 0)
		return 0;
	return (st.st_dev == id->dev &&
		st.st_ino == id->ino &&
		(st.st_mode & S_IFMT) == id->mode) ? 1 : 0;
}

static void clear_aod_slot_locked(uint32_t i)
{
	g_st.aod_fds[i].fd = -1;
	memset(&g_st.aod_fds[i].id, 0, sizeof(g_st.aod_fds[i].id));
}

static void clear_heap_slot_locked(uint32_t i)
{
	g_st.heaps[i].fd = -1;
	g_st.heaps[i].kind = HEAP_KIND_NONE;
	memset(&g_st.heaps[i].id, 0, sizeof(g_st.heaps[i].id));
}

static void clear_buf_slot_locked(uint32_t i)
{
	g_st.bufs[i].fd = -1;
	g_st.bufs[i].kind = BUF_KIND_NONE;
	g_st.bufs[i].req_size = 0u;
	g_st.bufs[i].actual_size = 0u;
	memset(&g_st.bufs[i].id, 0, sizeof(g_st.bufs[i].id));
}

static void sweep_stale_slots_locked(void)
{
	uint32_t i;

	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
		if (g_st.aod_fds[i].fd >= 0 &&
		    !fd_matches_id(g_st.aod_fds[i].fd, &g_st.aod_fds[i].id)) {
			clear_aod_slot_locked(i);
			g_st.stale_fd_evictions++;
		}
	}
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
		if (g_st.heaps[i].fd >= 0 &&
		    !fd_matches_id(g_st.heaps[i].fd, &g_st.heaps[i].id)) {
			clear_heap_slot_locked(i);
			g_st.stale_fd_evictions++;
		}
	}
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
		if (g_st.bufs[i].fd >= 0 &&
		    !fd_matches_id(g_st.bufs[i].fd, &g_st.bufs[i].id)) {
			clear_buf_slot_locked(i);
			g_st.stale_fd_evictions++;
		}
	}
	for (i = 0u; i < g_st.dyn_fb_count && i < DIJUN_AOD_MAX_DYNAMIC_FBS; i++) {
		if (g_st.dyn_fbs[i].ion_buf_fd >= 0 && g_st.dyn_fb_id_valid[i] &&
		    !fd_matches_id(g_st.dyn_fbs[i].ion_buf_fd, &g_st.dyn_fb_ids[i])) {
			g_st.dyn_fbs[i].ion_buf_fd = -1;
			g_st.dyn_fb_id_valid[i] = 0u;
			g_st.stale_fd_evictions++;
		}
	}
}

static void untrack_fd_locked(int fd, int from_close)
{
	uint32_t i;

	if (fd < 0)
		return;
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
		if (g_st.aod_fds[i].fd == fd) {
			int matched = from_close ? fd_matches_id(fd, &g_st.aod_fds[i].id) : 0;
			clear_aod_slot_locked(i);
			if (from_close) {
				if (matched)
					g_st.close_aod_hits++;
				else
					g_st.stale_fd_evictions++;
			} else {
				g_st.stale_fd_evictions++;
			}
		}
	}
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
		if (g_st.heaps[i].fd == fd) {
			if (!from_close || !fd_matches_id(fd, &g_st.heaps[i].id))
				g_st.stale_fd_evictions++;
			clear_heap_slot_locked(i);
		}
	}
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
		if (g_st.bufs[i].fd == fd) {
			if (!from_close || !fd_matches_id(fd, &g_st.bufs[i].id))
				g_st.stale_fd_evictions++;
			clear_buf_slot_locked(i);
		}
	}
	for (i = 0u; i < g_st.dyn_fb_count && i < DIJUN_AOD_MAX_DYNAMIC_FBS; i++) {
		if (g_st.dyn_fbs[i].ion_buf_fd == fd) {
			g_st.dyn_fbs[i].ion_buf_fd = -1;
			g_st.dyn_fb_id_valid[i] = 0u;
		}
	}
}

static int track_aod_fd_locked(int fd, const struct fd_identity *id)
{
	uint32_t i;
	int slot = -1;

	/* Reclaim stale slots if fds were closed via raw SYS_close / fdsan_close_with_tag / dup2 */
	untrack_fd_locked(fd, 0);
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
		if (g_st.aod_fds[i].fd < 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		sweep_stale_slots_locked();
		for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
			if (g_st.aod_fds[i].fd < 0) {
				slot = (int)i;
				break;
			}
		}
	}
	if (slot < 0)
		return -EMFILE;
	g_st.aod_fds[slot].fd = fd;
	g_st.aod_fds[slot].id = *id;
	g_st.open_aod_hits++;
	return 0;
}

static int is_aod_fd_locked(int fd)
{
	uint32_t i;

	if (fd < 0)
		return 0;
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
		if (g_st.aod_fds[i].fd == fd) {
			if (fd_matches_id(fd, &g_st.aod_fds[i].id))
				return 1;
			clear_aod_slot_locked(i);
			g_st.stale_fd_evictions++;
			return 0;
		}
	}
	return 0;
}

static int track_heap_fd_locked(int fd, enum dijun_heap_kind kind, const struct fd_identity *id)
{
	uint32_t i;
	int slot = -1;

	untrack_fd_locked(fd, 0);
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
		if (g_st.heaps[i].fd < 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		sweep_stale_slots_locked();
		for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
			if (g_st.heaps[i].fd < 0) {
				slot = (int)i;
				break;
			}
		}
	}
	if (slot < 0)
		return -EMFILE;
	g_st.heaps[slot].fd = fd;
	g_st.heaps[slot].kind = kind;
	g_st.heaps[slot].id = *id;
	return 0;
}

static enum dijun_heap_kind find_heap_kind_locked(int fd)
{
	uint32_t i;

	if (fd < 0)
		return HEAP_KIND_NONE;
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
		if (g_st.heaps[i].fd == fd) {
			if (fd_matches_id(fd, &g_st.heaps[i].id))
				return g_st.heaps[i].kind;
			clear_heap_slot_locked(i);
			g_st.stale_fd_evictions++;
			return HEAP_KIND_NONE;
		}
	}
	return HEAP_KIND_NONE;
}

static int track_buf_fd_locked(int fd, enum dijun_buf_kind kind, size_t req_sz, size_t act_sz,
	const struct fd_identity *id)
{
	uint32_t i;
	int slot = -1;

	untrack_fd_locked(fd, 0);
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
		if (g_st.bufs[i].fd < 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		sweep_stale_slots_locked();
		for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
			if (g_st.bufs[i].fd < 0) {
				slot = (int)i;
				break;
			}
		}
	}
	if (slot < 0)
		return -EMFILE;
	g_st.bufs[slot].fd = fd;
	g_st.bufs[slot].kind = kind;
	g_st.bufs[slot].req_size = req_sz;
	g_st.bufs[slot].actual_size = act_sz;
	g_st.bufs[slot].id = *id;
	return 0;
}

static const struct tracked_buf *find_buf_locked(int fd)
{
	uint32_t i;

	if (fd < 0)
		return NULL;
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
		if (g_st.bufs[i].fd == fd) {
			if (fd_matches_id(fd, &g_st.bufs[i].id))
				return &g_st.bufs[i];
			clear_buf_slot_locked(i);
			g_st.stale_fd_evictions++;
			return NULL;
		}
	}
	return NULL;
}

/* ---------- Live status snapshot reader (composer_vdi -> bridge) ---------- */

static int read_composer_status_snap(struct dijun_native_aod_status_snap *out)
{
	const char *path = configured_status_path();
	struct dijun_native_aod_status_snap snap;
	int fd;
	size_t got = 0u;

	if (out == NULL)
		return -EINVAL;
	fd = raw_openat_call(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	memset(&snap, 0, sizeof(snap));
	while (got < sizeof(snap)) {
		ssize_t n = read(fd, (uint8_t *)&snap + got, sizeof(snap) - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			(void)raw_close_call(fd);
			return -errno;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	(void)raw_close_call(fd);
	if (got != sizeof(snap))
		return -EIO;
	if (snap.magic != DIJUN_NATIVE_AOD_STATUS_MAGIC ||
	    snap.version != DIJUN_NATIVE_AOD_STATUS_VERSION)
		return -EINVAL;
	if (dijun_native_aod_status_crc32(&snap) != snap.crc32)
		return -EBADMSG;
	*out = snap;
	return 0;
}

/* ---------- Atomic file writer + aod_ipc.sock notifier ---------- */

static int write_all_fd(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;

	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		off += (size_t)n;
	}
	return 0;
}

static int atomic_publish_frame(const struct dijun_native_aod_file_hdr *hdr,
	const uint32_t *pixels, size_t pixel_bytes)
{
	const char *dst_path = configured_frame_path();
	const char *slash;
	char tmp_path[512];
	char dir_path[384];
	size_t dir_len;
	int fd;
	int rc;

	if (hdr == NULL || pixels == NULL || pixel_bytes != DIJUN_NATIVE_AOD_PIXEL_BYTES)
		return -EINVAL;
	slash = strrchr(dst_path, '/');
	if (slash == NULL || slash == dst_path)
		return -EINVAL;
	dir_len = (size_t)(slash - dst_path);
	if (dir_len >= sizeof(dir_path))
		return -ENAMETOOLONG;
	memcpy(dir_path, dst_path, dir_len);
	dir_path[dir_len] = '\0';

	if (snprintf(tmp_path, sizeof(tmp_path), "%s/.native_aod_frame.tmp.%ld.%u",
	    dir_path, (long)getpid(), hdr->frame_seq) >= (int)sizeof(tmp_path))
		return -ENAMETOOLONG;

	/* Ensure zero collision if an orphan tmp existed from an earlier crashed pid */
	(void)unlink(tmp_path);

	/* /data/vendor/display is 0775 composer_host:graphics without setgid; 0644 avoids DAC_OVERRIDE while SELinux data_vendor enforces MAC */
	fd = raw_openat_call(AT_FDCWD, tmp_path,
		O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;

	/* Volatile runtime frame regenerated on every AOD tick: atomic O_EXCL+rename
	 * without blocking UFS fsync barrier eliminates ~500ms minute-jump stall. */
	rc = write_all_fd(fd, hdr, sizeof(*hdr));
	if (rc == 0)
		rc = write_all_fd(fd, pixels, pixel_bytes);
	(void)raw_close_call(fd);

	if (rc != 0) {
		(void)unlink(tmp_path);
		return rc;
	}

	if (rename(tmp_path, dst_path) != 0) {
		rc = -errno;
		(void)unlink(tmp_path);
		return rc;
	}
	/* Do not open/fsync dir_path: aod_service lacks data_vendor:dir open under Enforcing=1. */
	return 0;
}

static void write_bridge_diag_locked(int force)
{
	static const char *const kEvtNames[5] = {
		"none", "start", "resume", "end_update", "pause"
	};
	char dst_path[384];
	char tmp_path[512];
	char buf[768];
	const char *slash;
	const char *evt;
	uint64_t now_ns;
	size_t dir_len;
	int n;
	int fd;
	int rc;

	now_ns = now_mono_ns();
	if (!force && g_st.last_diag_write_ns != 0ull && now_ns >= g_st.last_diag_write_ns &&
	    (now_ns - g_st.last_diag_write_ns) < 250000000ull)
		return;
	if (resolve_diag_state_path(dst_path, sizeof(dst_path)) != 0)
		return;
	slash = strrchr(dst_path, '/');
	if (slash == NULL || slash == dst_path)
		return;
	dir_len = (size_t)(slash - dst_path);
	g_st.diag_writes++;
	if (snprintf(tmp_path, sizeof(tmp_path), "%.*s/.aod_bridge_diag.tmp.%ld.%u",
	    (int)dir_len, dst_path, (long)getpid(), (unsigned)g_st.diag_writes) >= (int)sizeof(tmp_path))
		return;
	evt = (g_st.last_publish_event < 5u) ? kEvtNames[g_st.last_publish_event] : "other";
	n = snprintf(buf, sizeof(buf),
		"event=%s\n"
		"last_rc=%d\n"
		"last_ipc_rc=%d\n"
		"started=%u\n"
		"paused=%u\n"
		"open_aod=%u\n"
		"ioctl_total=%u\n"
		"nr_start=%u\n"
		"nr_resume=%u\n"
		"nr_end_update=%u\n"
		"nr_set_dynfb=%u\n"
		"nr_gen_info=%u\n"
		"nr_pause=%u\n"
		"dyn_fb_count=%u\n"
		"layer_count=%u\n"
		"frames_published=%u\n"
		"frames_rejected_empty=%u\n"
		"frames_rejected_opr=%u\n"
		"frames_autodimmed=%u\n"
		"last_opr_ppm=%u\n"
		"raw_opr_ppm=%u\n"
		"autodim_scale_permil=%u\n"
		"aod_type=%u\n"
		"last_fb_fmt=%u\n"
		"last_layer_fmt=%u\n"
		"last_resolved_fmt=%u\n"
		"ipc_sent_ok=%u\n"
		"ipc_sent_err=%u\n",
		evt,
		(int)g_st.last_publish_rc,
		(int)g_st.last_ipc_rc,
		(unsigned)g_st.started,
		(unsigned)g_st.paused,
		(unsigned)g_st.open_aod_hits,
		(unsigned)g_st.ioctl_total_hits,
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_START],
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_RESUME],
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_END_UPDATE],
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_SET_DYNAMIC_FB],
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_GENERAL_OR_TRECT],
		(unsigned)g_st.ioctl_nr_hits[DIJUN_AOD_NR_PAUSE],
		(unsigned)g_st.dyn_fb_count,
		(unsigned)g_st.layer_count,
		(unsigned)g_st.frames_published,
		(unsigned)g_st.frames_rejected_empty,
		(unsigned)g_st.frames_rejected_opr,
		(unsigned)g_st.frames_autodimmed,
		(unsigned)g_st.last_published_opr_ppm,
		(unsigned)g_st.last_raw_opr_ppm,
		(unsigned)g_st.last_autodim_scale_permil,
		(unsigned)g_st.last_aod_type,
		(unsigned)g_st.last_fb_fmt,
		(unsigned)g_st.last_layer_fmt,
		(unsigned)g_st.last_resolved_fmt,
		(unsigned)g_st.ipc_sent_ok,
		(unsigned)g_st.ipc_sent_err);
	if (n <= 0 || n >= (int)sizeof(buf))
		return;
	(void)unlink(tmp_path);
	fd = raw_openat_call(AT_FDCWD, tmp_path,
		O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	rc = write_all_fd(fd, buf, (size_t)n);
	(void)raw_close_call(fd);
	if (rc != 0 || rename(tmp_path, dst_path) != 0) {
		(void)unlink(tmp_path);
		return;
	}
	g_st.last_diag_write_ns = now_ns;
}

static int send_aod_ipc_native_frame(uint32_t frame_seq, uint8_t force_off, uint64_t ts_ns)
{
	const char *sock_path = configured_ipc_sock_path();
	struct sockaddr_un addr;
	struct dijun_aod_ipc_msg msg;
	size_t path_len;
	int sfd;
	ssize_t n;

	if (sock_path == NULL || sock_path[0] == '\0')
		return -EINVAL;
	path_len = strlen(sock_path);
	if (path_len >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;

	sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (sfd < 0)
		return -errno;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, sock_path, path_len + 1u);

	memset(&msg, 0, sizeof(msg));
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = (uint16_t)DIJUN_AOD_CMD_NATIVE_FRAME;
	msg.force_off = force_off;
	msg.battery_pct = 0xFFu;
	msg.charging = 0xFFu;
	msg.shift_step = frame_seq;
	msg.timestamp_ns = ts_ns;

	n = sendto(sfd, &msg, sizeof(msg), MSG_DONTWAIT,
		(const struct sockaddr *)&addr,
		(socklen_t)(offsetof(struct sockaddr_un, sun_path) + path_len + 1u));
	if (n < 0) {
		int err = errno;
		(void)raw_close_call(sfd);
		return -err;
	}
	(void)raw_close_call(sfd);
	return (n == (ssize_t)sizeof(msg)) ? 0 : -EIO;
}

/* ---------- CPU Alpha Compositor (RGBA_8888 / RGBA_4444 / RGBA_565) ---------- */

static uint32_t infer_pixel_format(uint32_t hint_layer_fmt, uint32_t hint_fb_fmt,
	uint32_t w, uint32_t h, uint32_t buf_size)
{
	uint64_t px_cnt = (uint64_t)w * (uint64_t)h;

	/*
	 * Explicit unambiguous format hints take precedence.
	 * Huawei /dev/aod value 1 (DIJUN_AOD_FMT_HUAWEI_DEFAULT) is emitted
	 * unconditionally by .130 libaod_service.z.so::AddDynamicFB (0x363a4)
	 * for both 4 B/px RGBA_8888 and 2 B/px ConvertRGBA8888ToRGBA4444 layers
	 * and MUST NOT be interpreted as ARGB_8888 (which swapped A=255 into B=255).
	 */
	if (hint_layer_fmt == DIJUN_AOD_FMT_RGBA_8888 ||
	    hint_layer_fmt == DIJUN_AOD_FMT_RGBA_4444 ||
	    hint_layer_fmt == DIJUN_AOD_FMT_RGBA_565 ||
	    hint_layer_fmt == DIJUN_AOD_FMT_BGRA_8888 ||
	    hint_layer_fmt == DIJUN_AOD_FMT_EXPLICIT_ARGB_8888)
		return hint_layer_fmt;

	if (hint_fb_fmt == DIJUN_AOD_FMT_RGBA_8888 ||
	    hint_fb_fmt == DIJUN_AOD_FMT_RGBA_4444 ||
	    hint_fb_fmt == DIJUN_AOD_FMT_RGBA_565 ||
	    hint_fb_fmt == DIJUN_AOD_FMT_BGRA_8888 ||
	    hint_fb_fmt == DIJUN_AOD_FMT_EXPLICIT_ARGB_8888)
		return hint_fb_fmt;

	if (px_cnt > 0ull && buf_size > 0u) {
		if ((uint64_t)buf_size >= px_cnt * 4ull)
			return DIJUN_AOD_FMT_RGBA_8888;
		if ((uint64_t)buf_size >= px_cnt * 2ull)
			return DIJUN_AOD_FMT_RGBA_4444;
	}
	return DIJUN_AOD_FMT_RGBA_8888;
}

static uint32_t bytes_per_pixel_for_fmt(uint32_t fmt)
{
	switch (fmt) {
	case DIJUN_AOD_FMT_RGBA_565:
	case DIJUN_AOD_FMT_RGBA_4444:
		return 2u;
	case DIJUN_AOD_FMT_RGBA_8888:
	case DIJUN_AOD_FMT_BGRA_8888:
	case DIJUN_AOD_FMT_EXPLICIT_ARGB_8888:
	default:
		return 4u;
	}
}

static inline uint32_t blend_src_over_xrgb8888(uint32_t dst_xrgb,
	uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa)
{
	uint32_t dr, dg, db, inv, rr, rg, rb;

	if (sa == 0u)
		return dst_xrgb;
	if (sa == 255u)
		return ((uint32_t)sr << 16) | ((uint32_t)sg << 8) | (uint32_t)sb;

	dr = (dst_xrgb >> 16) & 0xFFu;
	dg = (dst_xrgb >> 8) & 0xFFu;
	db = dst_xrgb & 0xFFu;
	inv = 255u - (uint32_t)sa;

	rr = ((uint32_t)sr * (uint32_t)sa + dr * inv + 127u) / 255u;
	rg = ((uint32_t)sg * (uint32_t)sa + dg * inv + 127u) / 255u;
	rb = ((uint32_t)sb * (uint32_t)sa + db * inv + 127u) / 255u;
	if (rr > 255u)
		rr = 255u;
	if (rg > 255u)
		rg = 255u;
	if (rb > 255u)
		rb = 255u;
	return (rr << 16) | (rg << 8) | rb;
}

static int blit_fb_to_canvas(uint32_t *canvas,
	const struct dijun_aod_dynamic_fb_entry *fb,
	uint32_t dst_x, uint32_t dst_y, uint32_t dst_w, uint32_t dst_h,
	uint32_t fmt, uint32_t *out_x0, uint32_t *out_y0,
	uint32_t *out_x1, uint32_t *out_y1)
{
	struct stat st;
	uint32_t src_w, src_h, bpp, copy_w, copy_h, x, y;
	uint64_t needed_bytes;
	uint64_t map_len;
	void *mapped;
	const uint8_t *src_base;

	if (canvas == NULL || fb == NULL || fb->ion_buf_fd < 0)
		return 0;
	src_w = fb->src_xres > 0u ? fb->src_xres : dst_w;
	src_h = fb->src_yres > 0u ? fb->src_yres : dst_h;
	if (src_w == 0u || src_h == 0u ||
	    src_w > DIJUN_NATIVE_AOD_WIDTH || src_h > DIJUN_NATIVE_AOD_HEIGHT)
		return 0;
	if (dst_x >= DIJUN_NATIVE_AOD_WIDTH || dst_y >= DIJUN_NATIVE_AOD_HEIGHT)
		return 0;

	bpp = bytes_per_pixel_for_fmt(fmt);
	needed_bytes = (uint64_t)src_w * (uint64_t)src_h * (uint64_t)bpp;
	if (needed_bytes == 0ull || needed_bytes > (uint64_t)DIJUN_AOD_MAX_ALLOC_BYTES)
		return 0;
	if (fb->buf_size > 0u && needed_bytes > (uint64_t)fb->buf_size)
		return 0;

	if (fstat(fb->ion_buf_fd, &st) != 0 || st.st_size <= 0)
		return 0;
	if ((uint64_t)fb->offset > (uint64_t)st.st_size ||
	    needed_bytes > (uint64_t)st.st_size - (uint64_t)fb->offset)
		return 0;

	map_len = (uint64_t)fb->offset + needed_bytes;
	if (map_len > (uint64_t)DIJUN_AOD_MAX_ALLOC_BYTES)
		return 0;

	mapped = mmap(NULL, (size_t)map_len, PROT_READ, MAP_SHARED, fb->ion_buf_fd, 0);
	if (mapped == MAP_FAILED)
		return 0;

	src_base = (const uint8_t *)mapped + fb->offset;
	copy_w = dst_w > 0u && dst_w < src_w ? dst_w : src_w;
	copy_h = dst_h > 0u && dst_h < src_h ? dst_h : src_h;
	if (copy_w > DIJUN_NATIVE_AOD_WIDTH - dst_x)
		copy_w = DIJUN_NATIVE_AOD_WIDTH - dst_x;
	if (copy_h > DIJUN_NATIVE_AOD_HEIGHT - dst_y)
		copy_h = DIJUN_NATIVE_AOD_HEIGHT - dst_y;
	if (copy_w == 0u || copy_h == 0u) {
		(void)munmap(mapped, (size_t)map_len);
		return 0;
	}

	for (y = 0u; y < copy_h; y++) {
		const uint8_t *srow = src_base + (size_t)y * (size_t)src_w * (size_t)bpp;
		uint32_t *drow = canvas + (size_t)(dst_y + y) * DIJUN_NATIVE_AOD_WIDTH + dst_x;

		if (fmt == DIJUN_AOD_FMT_RGBA_8888) {
			for (x = 0u; x < copy_w; x++) {
				const uint8_t *px = srow + (size_t)x * 4u;
				drow[x] = blend_src_over_xrgb8888(drow[x], px[0], px[1], px[2], px[3]);
			}
		} else if (fmt == DIJUN_AOD_FMT_BGRA_8888) {
			for (x = 0u; x < copy_w; x++) {
				const uint8_t *px = srow + (size_t)x * 4u;
				drow[x] = blend_src_over_xrgb8888(drow[x], px[2], px[1], px[0], px[3]);
			}
		} else if (fmt == DIJUN_AOD_FMT_EXPLICIT_ARGB_8888) {
			for (x = 0u; x < copy_w; x++) {
				const uint8_t *px = srow + (size_t)x * 4u;
				drow[x] = blend_src_over_xrgb8888(drow[x], px[1], px[2], px[3], px[0]);
			}
		} else if (fmt == DIJUN_AOD_FMT_RGBA_4444) {
			/*
			 * Binary-verified libaod_common.z.so::ConvertRGBA8888ToRGBA4444 (0x23fc4):
			 *   byte[0] = (G & 0xF0) | (B >> 4)
			 *   byte[1] = (A & 0xF0) | (R >> 4)
			 */
			for (x = 0u; x < copy_w; x++) {
				uint8_t b0 = srow[(size_t)x * 2u];
				uint8_t b1 = srow[(size_t)x * 2u + 1u];
				uint8_t r = (uint8_t)((b1 & 0x0Fu) * 17u);
				uint8_t g = (uint8_t)(((b0 >> 4) & 0x0Fu) * 17u);
				uint8_t b = (uint8_t)((b0 & 0x0Fu) * 17u);
				uint8_t a = (uint8_t)(((b1 >> 4) & 0x0Fu) * 17u);
				drow[x] = blend_src_over_xrgb8888(drow[x], r, g, b, a);
			}
		} else {
			/* RGB_565 / RGBA_565 little-endian 16-bit */
			for (x = 0u; x < copy_w; x++) {
				uint16_t p16 = (uint16_t)srow[(size_t)x * 2u] |
					((uint16_t)srow[(size_t)x * 2u + 1u] << 8);
				if (p16 == 0u)
					continue;
				uint8_t r5 = (uint8_t)((p16 >> 11) & 0x1Fu);
				uint8_t g6 = (uint8_t)((p16 >> 5) & 0x3Fu);
				uint8_t b5 = (uint8_t)(p16 & 0x1Fu);
				uint8_t r = (uint8_t)((r5 << 3) | (r5 >> 2));
				uint8_t g = (uint8_t)((g6 << 2) | (g6 >> 4));
				uint8_t b = (uint8_t)((b5 << 3) | (b5 >> 2));
				drow[x] = ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
			}
		}
	}
	(void)munmap(mapped, (size_t)map_len);
	if (out_x0 != NULL)
		*out_x0 = dst_x;
	if (out_y0 != NULL)
		*out_y0 = dst_y;
	if (out_x1 != NULL)
		*out_x1 = dst_x + copy_w;
	if (out_y1 != NULL)
		*out_y1 = dst_y + copy_h;
	return 1;
}

static void clear_staging_rect(uint32_t *canvas, uint32_t x0, uint32_t y0,
	uint32_t x1, uint32_t y1)
{
	uint32_t y;
	size_t row_bytes;

	if (canvas == NULL || x0 >= x1 || y0 >= y1)
		return;
	if (x1 > DIJUN_NATIVE_AOD_WIDTH)
		x1 = DIJUN_NATIVE_AOD_WIDTH;
	if (y1 > DIJUN_NATIVE_AOD_HEIGHT)
		y1 = DIJUN_NATIVE_AOD_HEIGHT;
	if (x0 == 0u && x1 == DIJUN_NATIVE_AOD_WIDTH) {
		memset(canvas + (size_t)y0 * DIJUN_NATIVE_AOD_WIDTH, 0,
			(size_t)(y1 - y0) * DIJUN_NATIVE_AOD_WIDTH * sizeof(uint32_t));
		return;
	}
	row_bytes = (size_t)(x1 - x0) * sizeof(uint32_t);
	for (y = y0; y < y1; y++)
		memset(canvas + (size_t)y * DIJUN_NATIVE_AOD_WIDTH + x0, 0, row_bytes);
}

static int composite_and_publish_locked(uint32_t extra_flags)
{
	struct dijun_native_aod_file_hdr hdr;
	uint32_t order[DIJUN_AOD_MAX_LAYERS];
	uint32_t i, j;
	uint32_t cur_x0 = DIJUN_NATIVE_AOD_WIDTH;
	uint32_t cur_y0 = DIJUN_NATIVE_AOD_HEIGHT;
	uint32_t cur_x1 = 0u;
	uint32_t cur_y1 = 0u;
	uint64_t lit_pixels = 0ull;
	uint64_t luma_sum = 0ull;
	uint32_t opr_ppm;
	uint32_t max_opr = configured_max_opr_ppm();
	uint64_t ts_ns;
	int pub_rc;
	int ipc_rc;

	g_st.last_raw_opr_ppm = 0u;
	g_st.last_autodim_scale_permil = 1000u;
	g_st.last_frame_autodimmed = 0u;

	if (g_st.staging_pixels == NULL) {
		g_st.staging_pixels = (uint32_t *)calloc(DIJUN_NATIVE_AOD_PIXEL_COUNT, sizeof(uint32_t));
		if (g_st.staging_pixels == NULL)
			return -ENOMEM;
		g_st.staging_dirty_valid = 0u;
	} else if (g_st.staging_dirty_valid) {
		clear_staging_rect(g_st.staging_pixels,
			g_st.staging_dirty_x0, g_st.staging_dirty_y0,
			g_st.staging_dirty_x1, g_st.staging_dirty_y1);
		g_st.staging_dirty_valid = 0u;
	} else {
		memset(g_st.staging_pixels, 0, DIJUN_NATIVE_AOD_PIXEL_BYTES);
	}

	if (g_st.layer_count > 0u && g_st.dyn_fb_count > 0u) {
		uint32_t n = g_st.layer_count;

		if (n > DIJUN_AOD_MAX_LAYERS)
			n = DIJUN_AOD_MAX_LAYERS;
		for (i = 0u; i < n; i++)
			order[i] = i;
		/* Stable ascending insertion sort by z_order */
		for (i = 1u; i < n; i++) {
			uint32_t key = order[i];
			uint8_t key_z = g_st.layers[key].z_order;
			j = i;
			while (j > 0u && g_st.layers[order[j - 1u]].z_order > key_z) {
				order[j] = order[j - 1u];
				j--;
			}
			order[j] = key;
		}
		for (i = 0u; i < n; i++) {
			const struct resolved_layer *ly = &g_st.layers[order[i]];
			const struct dijun_aod_dynamic_fb_entry *fb;
			uint32_t fmt;
			uint32_t bx0 = 0u, by0 = 0u, bx1 = 0u, by1 = 0u;

			if (ly->explicit_vis && !ly->visible)
				continue;
			if (ly->fb_index_start >= g_st.dyn_fb_count)
				continue;
			if (g_st.dyn_fb_id_valid[ly->fb_index_start] &&
			    !fd_matches_id(g_st.dyn_fbs[ly->fb_index_start].ion_buf_fd,
			        &g_st.dyn_fb_ids[ly->fb_index_start])) {
				g_st.dyn_fbs[ly->fb_index_start].ion_buf_fd = -1;
				g_st.dyn_fb_id_valid[ly->fb_index_start] = 0u;
				g_st.stale_fd_evictions++;
				continue;
			}
			fb = &g_st.dyn_fbs[ly->fb_index_start];
			fmt = infer_pixel_format(ly->pixel_format, fb->pixel_format,
				fb->src_xres > 0u ? fb->src_xres : ly->w,
				fb->src_yres > 0u ? fb->src_yres : ly->h,
				fb->buf_size);
			g_st.last_fb_fmt = fb->pixel_format;
			g_st.last_layer_fmt = ly->pixel_format;
			g_st.last_resolved_fmt = fmt;
			if (blit_fb_to_canvas(g_st.staging_pixels, fb,
				ly->x, ly->y, ly->w, ly->h, fmt, &bx0, &by0, &bx1, &by1)) {
				if (bx0 < cur_x0) cur_x0 = bx0;
				if (by0 < cur_y0) cur_y0 = by0;
				if (bx1 > cur_x1) cur_x1 = bx1;
				if (by1 > cur_y1) cur_y1 = by1;
			}
		}
	} else if (g_st.dyn_fb_count > 0u) {
		/* Fallback when GeneralCommonInfo was not sent: draw registered DynamicFBs in order */
		for (i = 0u; i < g_st.dyn_fb_count; i++) {
			const struct dijun_aod_dynamic_fb_entry *fb = &g_st.dyn_fbs[i];
			uint32_t w = fb->src_xres;
			uint32_t h = fb->src_yres;
			uint32_t fmt = infer_pixel_format(0u, fb->pixel_format, w, h, fb->buf_size);
			uint32_t bx0 = 0u, by0 = 0u, bx1 = 0u, by1 = 0u;

			g_st.last_fb_fmt = fb->pixel_format;
			g_st.last_layer_fmt = 0u;
			g_st.last_resolved_fmt = fmt;

			if (g_st.dyn_fb_id_valid[i] &&
			    !fd_matches_id(fb->ion_buf_fd, &g_st.dyn_fb_ids[i])) {
				g_st.dyn_fbs[i].ion_buf_fd = -1;
				g_st.dyn_fb_id_valid[i] = 0u;
				g_st.stale_fd_evictions++;
				continue;
			}
			if (blit_fb_to_canvas(g_st.staging_pixels, fb,
				g_st.start_x, g_st.start_y, w, h, fmt, &bx0, &by0, &bx1, &by1)) {
				if (bx0 < cur_x0) cur_x0 = bx0;
				if (by0 < cur_y0) cur_y0 = by0;
				if (bx1 > cur_x1) cur_x1 = bx1;
				if (by1 > cur_y1) cur_y1 = by1;
			}
		}
	} else {
		/* No DynamicFB layers registered -> Fail-Closed empty frame */
		g_st.frames_rejected_empty++;
		return -ENODATA;
	}

	if (cur_x0 < cur_x1 && cur_y0 < cur_y1) {
		g_st.staging_dirty_valid = 1u;
		g_st.staging_dirty_x0 = cur_x0;
		g_st.staging_dirty_y0 = cur_y0;
		g_st.staging_dirty_x1 = cur_x1;
		g_st.staging_dirty_y1 = cur_y1;
	} else {
		g_st.frames_rejected_empty++;
		return -ENODATA;
	}

	/*
	 * HARD REDLINE: Force Goodix 3D ultrasonic fingerprint center (720, 2502)
	 * radius 24 px core strictly to pure black 0x00000000 (oled_hbm_spot == 0).
	 */
	dijun_native_aod_clamp_fp_core_black(g_st.staging_pixels,
		DIJUN_NATIVE_AOD_WIDTH, DIJUN_NATIVE_AOD_HEIGHT,
		DIJUN_NATIVE_AOD_STRIDE_BYTES,
		DIJUN_NATIVE_AOD_FP_CX, DIJUN_NATIVE_AOD_FP_CY,
		DIJUN_NATIVE_AOD_FP_CORE_RADIUS);

	/* Compute lit pixels & luminance-weighted OPR strictly over dirty bbox */
	for (uint32_t y = cur_y0; y < cur_y1; y++) {
		const uint32_t *row = g_st.staging_pixels + (size_t)y * DIJUN_NATIVE_AOD_WIDTH;
		uint32_t x = cur_x0;
		while (x + 1u < cur_x1) {
			uint32_t p0 = row[x] & 0x00FFFFFFu;
			uint32_t p1 = row[x + 1u] & 0x00FFFFFFu;
			if ((p0 | p1) != 0u) {
				if (p0 != 0u) {
					uint32_t luma = (((p0 >> 16) & 0xFFu) * 77u +
						((p0 >> 8) & 0xFFu) * 150u + (p0 & 0xFFu) * 29u) >> 8;
					lit_pixels++;
					luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
				}
				if (p1 != 0u) {
					uint32_t luma = (((p1 >> 16) & 0xFFu) * 77u +
						((p1 >> 8) & 0xFFu) * 150u + (p1 & 0xFFu) * 29u) >> 8;
					lit_pixels++;
					luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
				}
			}
			x += 2u;
		}
		if (x < cur_x1) {
			uint32_t px = row[x] & 0x00FFFFFFu;
			if (px != 0u) {
				uint32_t luma = (((px >> 16) & 0xFFu) * 77u +
					((px >> 8) & 0xFFu) * 150u + (px & 0xFFu) * 29u) >> 8;
				lit_pixels++;
				luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
			}
		}
	}
	if (lit_pixels == 0ull) {
		g_st.frames_rejected_empty++;
		return -ENODATA;
	}

	opr_ppm = (uint32_t)((luma_sum * 1000000ull) /
		((uint64_t)DIJUN_NATIVE_AOD_PIXEL_COUNT * 255ull));
	if (opr_ppm == 0u)
		opr_ppm = 1u;
	g_st.last_raw_opr_ppm = opr_ppm;
	if (opr_ppm > max_opr) {
		uint32_t raw_opr_ppm = opr_ppm;

		if (configured_autodim_enabled() &&
		    raw_opr_ppm <= DIJUN_NATIVE_AOD_OPR_AUTODIM_RAW_MAX_PPM) {
			uint32_t target_opr = max_opr - (max_opr / 50u);
			uint32_t pass;

			if (target_opr < 100u)
				target_opr = max_opr > 1u ? (max_opr - 1u) : 1u;
			for (pass = 0u; pass < 8u && opr_ppm > max_opr; pass++) {
				uint32_t step_q16 = (uint32_t)(((uint64_t)target_opr << 16) / (uint64_t)opr_ppm);
				uint32_t round_bias = (pass == 0u) ? 32768u : 0u;

				if (step_q16 == 0u)
					step_q16 = 1u;
				if (pass >= 1u && step_q16 > 58982u)
					step_q16 = 58982u;
				if (pass >= 3u && step_q16 > 49152u)
					step_q16 = 49152u;
				lit_pixels = 0ull;
				luma_sum = 0ull;
				for (uint32_t y = cur_y0; y < cur_y1; y++) {
					uint32_t *row = g_st.staging_pixels + (size_t)y * DIJUN_NATIVE_AOD_WIDTH;
					for (uint32_t x = cur_x0; x < cur_x1; x++) {
						uint32_t raw = row[x];
						uint32_t px = raw & 0x00FFFFFFu;

						if (px != 0u) {
							uint32_t r = (((px >> 16) & 0xFFu) * step_q16 + round_bias) >> 16;
							uint32_t g = (((px >> 8) & 0xFFu) * step_q16 + round_bias) >> 16;
							uint32_t b = ((px & 0xFFu) * step_q16 + round_bias) >> 16;
							uint32_t luma;
							uint32_t npx;

							if (r > 255u) r = 255u;
							if (g > 255u) g = 255u;
							if (b > 255u) b = 255u;
							luma = (r * 77u + g * 150u + b * 29u) >> 8;
							if (pass >= 2u && luma <= (pass - 2u)) {
								r = 0u;
								g = 0u;
								b = 0u;
							}
							npx = (r << 16) | (g << 8) | b;
							if (npx != 0u) {
								row[x] = (raw & 0xFF000000u) | npx;
								lit_pixels++;
								luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
							} else {
								row[x] = 0x00000000u;
							}
						}
					}
				}
				if (lit_pixels == 0ull)
					break;
				opr_ppm = (uint32_t)((luma_sum * 1000000ull) /
					((uint64_t)DIJUN_NATIVE_AOD_PIXEL_COUNT * 255ull));
				if (opr_ppm == 0u)
					opr_ppm = 1u;
			}
			/* Re-enforce ultrasonic FP center core (720, 2502) r=24px pure black post-dim. */
			dijun_native_aod_clamp_fp_core_black(g_st.staging_pixels,
				DIJUN_NATIVE_AOD_WIDTH, DIJUN_NATIVE_AOD_HEIGHT,
				DIJUN_NATIVE_AOD_STRIDE_BYTES,
				DIJUN_NATIVE_AOD_FP_CX, DIJUN_NATIVE_AOD_FP_CY,
				DIJUN_NATIVE_AOD_FP_CORE_RADIUS);
			if (lit_pixels == 0ull) {
				g_st.frames_rejected_empty++;
				return -ENODATA;
			}
			if (opr_ppm > max_opr) {
				g_st.frames_rejected_opr++;
				return -E2BIG;
			}
			extra_flags |= DIJUN_NATIVE_AOD_FLAG_AUTO_DIMMED;
			g_st.frames_autodimmed++;
			g_st.last_frame_autodimmed = 1u;
			g_st.last_autodim_scale_permil = (uint32_t)(((uint64_t)opr_ppm * 1000ull +
				(uint64_t)raw_opr_ppm / 2ull) / (uint64_t)raw_opr_ppm);
		} else {
			g_st.frames_rejected_opr++;
			return -E2BIG;
		}
	}

	ts_ns = now_mono_ns();
	g_st.frame_seq++;
	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = DIJUN_NATIVE_AOD_MAGIC;
	hdr.version = DIJUN_NATIVE_AOD_VERSION;
	hdr.width = DIJUN_NATIVE_AOD_WIDTH;
	hdr.height = DIJUN_NATIVE_AOD_HEIGHT;
	hdr.stride_bytes = DIJUN_NATIVE_AOD_STRIDE_BYTES;
	hdr.frame_seq = g_st.frame_seq;
	hdr.pixel_crc32 = dijun_native_aod_crc32_update(0u, g_st.staging_pixels,
		DIJUN_NATIVE_AOD_PIXEL_BYTES);
	hdr.timestamp_ns = ts_ns;
	hdr.lit_pixels = (uint32_t)lit_pixels;
	hdr.opr_ppm = opr_ppm;
	hdr.flags = DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED | extra_flags;
	hdr.aod_type = g_st.last_aod_type;
	hdr.color_mode = g_st.aod_color_mode;
	hdr.fp_core_radius_px = DIJUN_NATIVE_AOD_FP_CORE_RADIUS;
	hdr.header_crc32 = dijun_native_aod_hdr_crc32(&hdr);

	pub_rc = atomic_publish_frame(&hdr, g_st.staging_pixels, DIJUN_NATIVE_AOD_PIXEL_BYTES);
	if (pub_rc != 0)
		return pub_rc;

	g_st.frames_published++;
	g_st.last_published_opr_ppm = opr_ppm;
	g_st.last_published_lit_pixels = (uint32_t)lit_pixels;
	g_st.has_published_frame = 1u;

	ipc_rc = send_aod_ipc_native_frame(hdr.frame_seq, 0u, ts_ns);
	g_st.last_ipc_rc = ipc_rc;
	if (ipc_rc == 0)
		g_st.ipc_sent_ok++;
	else
		g_st.ipc_sent_err++;
	return 0;
}

/* ---------- GeneralCommonInfo (TLV-3 / layer table) parser ---------- */

static int parse_general_common_info_locked(const uint8_t *buf, uint32_t size)
{
	uint32_t off = 8u;
	uint32_t parsed = 0u;

	if (buf == NULL || size < 12u || size > DIJUN_AOD_MAX_GEN_SIZE)
		return -EINVAL;

	/*
	 * Parse binary-verified Huawei AodTrigger TLV stream (0x31d4c..0x31e90):
	 *   TLV header: u16 type, u16 length
	 *   type=1 (envelope header, 4B marker followed by child TLVs)
	 *   type=2 (140B global metadata)
	 *   type=3 (N * 28B serialized AodLayer records)
	 *   type=4 (triggers), type=5 (actions)
	 */
	while (off + 4u <= size) {
		uint16_t tlv_type;
		uint16_t tlv_len;

		memcpy(&tlv_type, buf + off, 2u);
		memcpy(&tlv_len, buf + off + 2u, 2u);
		off += 4u;

		if (tlv_type == DIJUN_AOD_TLV_ENVELOPE) {
			/* Envelope wraps subsequent TLVs; continue scanning child TLVs */
			continue;
		}
		if (tlv_len > size - off)
			return -EINVAL;

		if (tlv_type == DIJUN_AOD_TLV_LAYERS) {
			uint32_t count = tlv_len / (uint32_t)sizeof(struct dijun_aod_layer_tlv_entry);
			uint32_t k;

			if (count > DIJUN_AOD_MAX_LAYERS)
				count = DIJUN_AOD_MAX_LAYERS;
			for (k = 0u; k < count; k++) {
				struct dijun_aod_layer_tlv_entry ent;

				memcpy(&ent, buf + off + k * sizeof(ent), sizeof(ent));
				g_st.layers[parsed].x = ent.x;
				g_st.layers[parsed].y = ent.y;
				g_st.layers[parsed].w = ent.w;
				g_st.layers[parsed].h = ent.h;
				g_st.layers[parsed].pixel_format = ent.pixel_format;
				g_st.layers[parsed].z_order = ent.z_order;
				g_st.layers[parsed].visible = ent.visible;
				g_st.layers[parsed].explicit_vis = (ent.flags & 0x01u) ? 1u : 0u;
				g_st.layers[parsed].fb_index_start = ent.fb_index_start;
				g_st.layers[parsed].fb_index_count = ent.fb_index_count;
				g_st.layers[parsed].layer_id = parsed;
				parsed++;
				if (parsed >= DIJUN_AOD_MAX_LAYERS)
					break;
			}
		}
		off += tlv_len;
	}
	if (parsed > 0u)
		g_st.layer_count = parsed;
	return 0;
}

/* ---------- All 24 /dev/aod ioctl dispatch ---------- */

static int handle_aod_ioctl_locked(uint32_t req, void *arg, char *hilog_buf, size_t hilog_cap,
	int *out_hilog_level, uint32_t *out_hilog_slot)
{
	uint32_t ioc_type = (req >> 8) & 0xFFu;
	uint32_t ioc_nr = req & 0xFFu;
	uint32_t ioc_size = (req >> 16) & 0x3FFFu;
	struct dijun_aod_ioctl_hdr hdr;

	if (ioc_type != DIJUN_AOD_IOC_MAGIC || ioc_size != 8u) {
		errno = ENOTTY;
		return -1;
	}

	g_st.ioctl_total_hits++;
	if (ioc_nr < 48u)
		g_st.ioctl_nr_hits[ioc_nr]++;

	/* NULL-arg release ioctls (#23 and #24) */
	if (ioc_nr == DIJUN_AOD_NR_RELEASE_ION_BMP) {
		g_st.dyn_fb_count = 0u;
		memset(g_st.dyn_fbs, 0, sizeof(g_st.dyn_fbs));
		memset(g_st.dyn_fb_ids, 0, sizeof(g_st.dyn_fb_ids));
		memset(g_st.dyn_fb_id_valid, 0, sizeof(g_st.dyn_fb_id_valid));
		return 0;
	}
	if (ioc_nr == DIJUN_AOD_NR_RELEASE_RENDER_BUF) {
		g_st.render_buf_count = 0u;
		return 0;
	}

	if (arg == NULL) {
		errno = EINVAL;
		return -1;
	}

	memcpy(&hdr, arg, sizeof(hdr));
	if (hdr.size < sizeof(hdr) || hdr.size > DIJUN_AOD_MAX_GEN_SIZE) {
		errno = EINVAL;
		return -1;
	}

	switch (ioc_nr) {
	case DIJUN_AOD_NR_SET_DISPLAY_PARAM: /* #01 0x4008b21e (16 B, cmd_type=54) */
		if (hdr.size < 16u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.aod_color_mode, (const uint8_t *)arg + 8, 4u);
		return 0;

	case DIJUN_AOD_NR_START: /* #02 0x4008b201 (56 B) */
		if (hdr.size < 32u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.start_x, (const uint8_t *)arg + 8, 2u);
		memcpy(&g_st.start_y, (const uint8_t *)arg + 10, 2u);
		if (hdr.size >= 44u) {
			memcpy(&g_st.last_aod_type, (const uint8_t *)arg + 36, 4u);
			memcpy(&g_st.last_fp_mode, (const uint8_t *)arg + 40, 4u);
		}
		g_st.last_publish_event = 1u;
		g_st.last_publish_rc = composite_and_publish_locked(0u);
		if (g_st.last_publish_rc == 0 || g_st.last_publish_rc == -ENODATA) {
			g_st.started = 1u;
			g_st.paused = 0u;
		}
		write_bridge_diag_locked(1);
		if (hilog_buf != NULL && hilog_cap > 0u) {
			(void)snprintf(hilog_buf, hilog_cap,
				"aod-start rc=%d ipc_rc=%d dynfb=%u layers=%u pub=%u dim=%u empty=%u opr_rej=%u opr=%u raw_opr=%u scale=%u type=%u fmt=%u/%u->%u",
				(int)g_st.last_publish_rc, (int)g_st.last_ipc_rc,
				(unsigned)g_st.dyn_fb_count, (unsigned)g_st.layer_count,
				(unsigned)g_st.frames_published, (unsigned)g_st.frames_autodimmed,
				(unsigned)g_st.frames_rejected_empty, (unsigned)g_st.frames_rejected_opr,
				(unsigned)g_st.last_published_opr_ppm, (unsigned)g_st.last_raw_opr_ppm,
				(unsigned)g_st.last_autodim_scale_permil, (unsigned)g_st.last_aod_type,
				(unsigned)g_st.last_fb_fmt, (unsigned)g_st.last_layer_fmt,
				(unsigned)g_st.last_resolved_fmt);
		}
		if (out_hilog_level != NULL)
			*out_hilog_level = 5;
		if (out_hilog_slot != NULL)
			*out_hilog_slot = (g_st.last_publish_rc != 0 || g_st.last_ipc_rc != 0) ? 2u : 1u;
		if (g_st.last_publish_rc < 0 && g_st.last_publish_rc != -ENODATA) {
			errno = -g_st.last_publish_rc;
			return -1;
		}
		return 0;

	case DIJUN_AOD_NR_RESUME: /* #03 0x4008b204 (48 B or 32 B) */
		if (hdr.size < 24u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.start_x, (const uint8_t *)arg + 8, 2u);
		memcpy(&g_st.start_y, (const uint8_t *)arg + 10, 2u);
		g_st.last_publish_event = 2u;
		if (g_st.dyn_fb_count > 0u) {
			g_st.last_publish_rc = composite_and_publish_locked(DIJUN_NATIVE_AOD_FLAG_RESUME);
		} else if (g_st.has_published_frame) {
			int irc = send_aod_ipc_native_frame(g_st.frame_seq, 0u, now_mono_ns());
			g_st.last_ipc_rc = irc;
			g_st.last_publish_rc = 0;
			if (irc == 0)
				g_st.ipc_sent_ok++;
			else
				g_st.ipc_sent_err++;
		} else {
			g_st.last_publish_rc = -ENODATA;
		}
		if (g_st.last_publish_rc == 0 || g_st.last_publish_rc == -ENODATA) {
			g_st.started = 1u;
			g_st.paused = 0u;
		}
		write_bridge_diag_locked(1);
		if (hilog_buf != NULL && hilog_cap > 0u) {
			(void)snprintf(hilog_buf, hilog_cap,
				"aod-resume rc=%d ipc_rc=%d dynfb=%u layers=%u pub=%u dim=%u raw_opr=%u",
				(int)g_st.last_publish_rc, (int)g_st.last_ipc_rc,
				(unsigned)g_st.dyn_fb_count, (unsigned)g_st.layer_count,
				(unsigned)g_st.frames_published, (unsigned)g_st.frames_autodimmed,
				(unsigned)g_st.last_raw_opr_ppm);
		}
		if (out_hilog_level != NULL)
			*out_hilog_level = 5;
		if (out_hilog_slot != NULL)
			*out_hilog_slot = (g_st.last_publish_rc != 0 || g_st.last_ipc_rc != 0) ? 2u : 1u;
		if (g_st.last_publish_rc < 0 && g_st.last_publish_rc != -ENODATA) {
			errno = -g_st.last_publish_rc;
			return -1;
		}
		return 0;

	case DIJUN_AOD_NR_GET_BACKLIGHT: { /* #04 0x4008b21d / 0x8008b21d (20 B, cmd_type=52) */
		struct dijun_native_aod_status_snap snap;
		uint32_t res_ok = 0u;
		uint32_t bl_val = 1u; /* Default HBM=1 (60 nit) */
		uint32_t aux_val = g_st.started && !g_st.paused ? 1u : 0u;

		if (hdr.size < 20u) {
			errno = EINVAL;
			return -1;
		}
		if (read_composer_status_snap(&snap) == 0) {
			bl_val = (snap.doze_bl_mode == 1u || snap.doze_bl_mode == 2u) ?
				snap.doze_bl_mode : 1u;
			aux_val = snap.show_status;
		}
		/* Binary-verified 0x1c8ec: [arg+8]==0 means OK, [arg+12] is backlight value */
		memcpy((uint8_t *)arg + 8, &res_ok, 4u);
		memcpy((uint8_t *)arg + 12, &bl_val, 4u);
		memcpy((uint8_t *)arg + 16, &aux_val, 4u);
		return 0;
	}

	case DIJUN_AOD_NR_BEGIN_UPDATE: /* #05 0x8008b205 (16 B) */
		if (hdr.size < 16u) {
			errno = EINVAL;
			return -1;
		}
		g_st.update_in_progress = 1u;
		return 0;

	case DIJUN_AOD_NR_END_UPDATE: /* #06 0x4008b206 (24 B) */
		if (hdr.size < 24u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.last_aod_type, (const uint8_t *)arg + 12, 4u);
		g_st.update_in_progress = 0u;
		if (!g_st.paused) {
			g_st.last_publish_event = 3u;
			g_st.last_publish_rc = composite_and_publish_locked(DIJUN_NATIVE_AOD_FLAG_INPLACE);
			write_bridge_diag_locked(1);
			if (hilog_buf != NULL && hilog_cap > 0u) {
				(void)snprintf(hilog_buf, hilog_cap,
					"aod-end-update rc=%d ipc_rc=%d dynfb=%u layers=%u pub=%u dim=%u opr=%u raw_opr=%u fmt=%u/%u->%u",
					(int)g_st.last_publish_rc, (int)g_st.last_ipc_rc,
					(unsigned)g_st.dyn_fb_count, (unsigned)g_st.layer_count,
					(unsigned)g_st.frames_published, (unsigned)g_st.frames_autodimmed,
					(unsigned)g_st.last_published_opr_ppm, (unsigned)g_st.last_raw_opr_ppm,
					(unsigned)g_st.last_fb_fmt, (unsigned)g_st.last_layer_fmt,
					(unsigned)g_st.last_resolved_fmt);
			}
			if (out_hilog_level != NULL)
				*out_hilog_level = 5;
			if (out_hilog_slot != NULL)
				*out_hilog_slot = (g_st.last_publish_rc != 0 || g_st.last_ipc_rc != 0) ? 2u : 1u;
			if (g_st.last_publish_rc < 0 && g_st.last_publish_rc != -ENODATA) {
				errno = -g_st.last_publish_rc;
				return -1;
			}
		}
		return 0;

	case DIJUN_AOD_NR_GENERAL_OR_TRECT: /* #07 cmd_type=45 (92 B) & #21 cmd_type=42 (var) */
		if (hdr.cmd_type == DIJUN_AOD_CMDTYPE_UPDATE_TIME_RECT) {
			if (hdr.size < 92u) {
				errno = EINVAL;
				return -1;
			}
			memcpy(g_st.time_rect_raw, (const uint8_t *)arg + 16, 76u);
			g_st.time_rect_valid = 1u;
			return 0;
		}
		if (hdr.cmd_type == DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO) {
			int prc = parse_general_common_info_locked((const uint8_t *)arg, hdr.size);
			if (prc != 0) {
				errno = -prc;
				return -1;
			}
			return 0;
		}
		errno = EINVAL;
		return -1;

	case DIJUN_AOD_NR_GET_POS: { /* #08 0x4008b21a / 0x8008b21a (list cmd_type=48 or fixed cmd_type=34) */
		struct dijun_native_aod_status_snap snap;
		int32_t dx = 0;
		int32_t dy = 0;

		if (read_composer_status_snap(&snap) == 0) {
			dx = snap.clock_dx & ~1;
			dy = snap.clock_dy & ~1;
		}
		if (hdr.cmd_type == DIJUN_AOD_CMDTYPE_GET_POS_LIST) {
			uint32_t count = 0u;
			uint32_t k;

			if (hdr.size < 12u) {
				errno = EINVAL;
				return -1;
			}
			memcpy(&count, (const uint8_t *)arg + 8, 4u);
			if (count > DIJUN_AOD_MAX_LAYERS ||
			    (uint64_t)12u + (uint64_t)count * 8ull > (uint64_t)hdr.size) {
				errno = EINVAL;
				return -1;
			}
			for (k = 0u; k < count; k++) {
				uint32_t lid = 0u;
				int32_t bx = (int32_t)g_st.start_x;
				int32_t by = (int32_t)g_st.start_y;
				uint16_t ox, oy;

				memcpy(&lid, (const uint8_t *)arg + 12u + k * 8u, 4u);
				if (lid < g_st.layer_count) {
					bx = (int32_t)g_st.layers[lid].x;
					by = (int32_t)g_st.layers[lid].y;
				}
				bx += dx;
				by += dy;
				if (bx < 0)
					bx = 0;
				if (bx >= (int32_t)DIJUN_NATIVE_AOD_WIDTH)
					bx = (int32_t)DIJUN_NATIVE_AOD_WIDTH - 1;
				if (by < 0)
					by = 0;
				if (by >= (int32_t)DIJUN_NATIVE_AOD_HEIGHT)
					by = (int32_t)DIJUN_NATIVE_AOD_HEIGHT - 1;
				ox = (uint16_t)bx;
				oy = (uint16_t)by;
				memcpy((uint8_t *)arg + 16u + k * 8u, &ox, 2u);
				memcpy((uint8_t *)arg + 18u + k * 8u, &oy, 2u);
			}
			return 0;
		}
		if (hdr.size >= 32u) {
			/* Fixed 32-byte GetPos variant (cmd_type=34): write even (dx, dy) at +0x10/+0x14 */
			memcpy((uint8_t *)arg + 16, &dx, 4u);
			memcpy((uint8_t *)arg + 20, &dy, 4u);
			return 0;
		}
		errno = EINVAL;
		return -1;
	}

	case DIJUN_AOD_NR_GET_SHOW_STATUS: { /* #09 0x4008b221 / 0x8008b221 (20 B, cmd_type=58) */
		struct dijun_native_aod_status_snap snap;
		uint32_t res_ok = 0u;
		uint32_t show_st = (g_st.started && !g_st.paused && g_st.has_published_frame) ? 1u : 0u;
		uint32_t alpha_val = show_st ? 255u : 0u;

		if (hdr.size < 20u) {
			errno = EINVAL;
			return -1;
		}
		if (read_composer_status_snap(&snap) == 0) {
			show_st = snap.show_status ? 1u : 0u;
			alpha_val = show_st ? 255u : 0u;
		}
		memcpy((uint8_t *)arg + 8, &res_ok, 4u);
		memcpy((uint8_t *)arg + 12, &show_st, 4u);
		memcpy((uint8_t *)arg + 16, &alpha_val, 4u);
		return 0;
	}

	case DIJUN_AOD_NR_SET_RENDER_BUFFER: /* #10 0x4008b222 (240 B, cmd_type=59) */
		if (hdr.size < 12u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.render_buf_count, (const uint8_t *)arg + 8, 4u);
		return 0;

	case DIJUN_AOD_NR_SET_MAP_DATA: /* #11 0x4008b226 (1816 B, cmd_type=66) */
		return 0;

	case DIJUN_AOD_NR_SET_TIME_DATA_SIZE: { /* #12 0x4008b208 (20 B) */
		uint16_t x0 = 0u, y0 = 0u;

		if (hdr.size < 20u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&x0, (const uint8_t *)arg + 12, 2u);
		memcpy(&y0, (const uint8_t *)arg + 14, 2u);
		if (x0 > 0u && y0 > 0u &&
		    x0 <= DIJUN_NATIVE_AOD_WIDTH && y0 <= DIJUN_NATIVE_AOD_HEIGHT) {
			g_st.canvas_w = x0;
			g_st.canvas_h = y0;
		}
		return 0;
	}

	case DIJUN_AOD_NR_SET_TIME_RECT: /* #13 0x4008b209 (24 B) */
		if (hdr.size < 24u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.dual_clocks, (const uint8_t *)arg + 8, 4u);
		memcpy(&g_st.display_space_count, (const uint8_t *)arg + 16, 4u);
		return 0;

	case DIJUN_AOD_NR_SET_TIME_INFO: /* #14 0x4008b207 (32 B) */
		if (hdr.size < 32u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.curr_time, (const uint8_t *)arg + 8, 8u);
		memcpy(&g_st.time_zone, (const uint8_t *)arg + 16, 4u);
		memcpy(&g_st.sec_time_zone, (const uint8_t *)arg + 20, 4u);
		memcpy(&g_st.time_format, (const uint8_t *)arg + 24, 4u);
		memcpy(&g_st.color_style, (const uint8_t *)arg + 28, 1u);
		return 0;

	case DIJUN_AOD_NR_SET_VIVOBUS_LEVEL: /* #15 0x4008b220 (12 B, cmd_type=57) */
		if (hdr.size < 12u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.vivobus_level, (const uint8_t *)arg + 8, 4u);
		return 0;

	case DIJUN_AOD_NR_SET_DYNAMIC_FB: { /* #16 0x4008b216 (12 + 28*N, cmd_type=43) */
		uint32_t fb_count = 0u;
		uint32_t k;

		if (hdr.size < 12u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&fb_count, (const uint8_t *)arg + 8, 4u);
		if (fb_count > DIJUN_AOD_MAX_DYNAMIC_FBS ||
		    (uint64_t)12u + (uint64_t)fb_count * (uint64_t)sizeof(struct dijun_aod_dynamic_fb_entry) >
		    (uint64_t)hdr.size) {
			errno = EINVAL;
			return -1;
		}
		g_st.dyn_fb_count = fb_count;
		memset(g_st.dyn_fb_id_valid, 0, sizeof(g_st.dyn_fb_id_valid));
		for (k = 0u; k < fb_count; k++) {
			memcpy(&g_st.dyn_fbs[k],
				(const uint8_t *)arg + 12u + k * sizeof(struct dijun_aod_dynamic_fb_entry),
				sizeof(struct dijun_aod_dynamic_fb_entry));
			if (g_st.dyn_fbs[k].ion_buf_fd >= 0 &&
			    fd_stat_id(g_st.dyn_fbs[k].ion_buf_fd, &g_st.dyn_fb_ids[k]) == 0) {
				g_st.dyn_fb_id_valid[k] = 1u;
			} else {
				g_st.dyn_fbs[k].ion_buf_fd = -1;
				g_st.dyn_fb_id_valid[k] = 0u;
			}
		}
		return 0;
	}

	case DIJUN_AOD_NR_SET_FOLD_INFO: /* #17 0x4008b218 (16 B, cmd_type=44) */
		if (hdr.size < 16u) {
			errno = EINVAL;
			return -1;
		}
		return 0;

	case DIJUN_AOD_NR_PCM_DATA: /* #18 0x4008b227 (40 B, cmd_type=67) */
		return 0;

	case DIJUN_AOD_NR_PUSH_MODEL_DATA: /* #19 0x4008b224 (7504 B, cmd_type=64) */
		return 0;

	case DIJUN_AOD_NR_FONT_LIST: /* #20 0x4008b225 (84 B, cmd_type=65) */
		return 0;

	case DIJUN_AOD_NR_PAUSE: { /* #22 0x8008b219 (16 B, cmd_type=33) */
		int irc;

		if (hdr.size < 16u) {
			errno = EINVAL;
			return -1;
		}
		memcpy(&g_st.screen_status, (const uint8_t *)arg + 8, 4u);
		g_st.started = 0u;
		g_st.paused = 1u;
		/*
		 * Notify composer_vdi with force_off=1 on DIJUN_AOD_CMD_NATIVE_FRAME to clear
		 * native frame latch WITHOUT forcibly blanking during 93ms urgent wake/unlock.
		 */
		irc = send_aod_ipc_native_frame(g_st.frame_seq, 1u, now_mono_ns());
		g_st.last_ipc_rc = irc;
		g_st.last_publish_event = 4u;
		if (irc == 0)
			g_st.ipc_sent_ok++;
		else
			g_st.ipc_sent_err++;
		write_bridge_diag_locked(1);
		if (hilog_buf != NULL && hilog_cap > 0u) {
			(void)snprintf(hilog_buf, hilog_cap, "aod-pause ipc_rc=%d screen=%u",
				irc, (unsigned)g_st.screen_status);
		}
		if (out_hilog_level != NULL)
			*out_hilog_level = 5;
		if (out_hilog_slot != NULL)
			*out_hilog_slot = (irc != 0) ? 2u : 1u;
		return 0;
	}

	default:
		errno = ENOTTY;
		return -1;
	}
}

/* ---------- Exported Interposed C ABI Symbols ---------- */

static int open_virtual_dev_aod(void)
{
	struct fd_identity id;
	int vfd;
	int rc;

	/*
	 * R4P10 P1-06: Use AF_UNIX SOCK_DGRAM (unique sockfs inode per fd) instead of eventfd
	 * (shared anon_inodefs singleton inode) so close/reuse via raw SYS_close or
	 * fdsan_close_with_tag is 100% detectable via (st_dev, st_ino, st_mode) verification.
	 */
	vfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (vfd < 0)
		vfd = dijun_memfd_create("dijun_dev_aod", MFD_CLOEXEC);
	if (vfd < 0)
		vfd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
	if (vfd < 0)
		return -1;
	if (fd_stat_id(vfd, &id) != 0) {
		int err = errno;
		(void)raw_close_call(vfd);
		errno = err != 0 ? err : EBADF;
		return -1;
	}
	pthread_mutex_lock(&g_lock);
	state_init_locked();
	rc = track_aod_fd_locked(vfd, &id);
	pthread_mutex_unlock(&g_lock);
	if (rc != 0) {
		(void)raw_close_call(vfd);
		errno = -rc;
		return -1;
	}
	if (__atomic_exchange_n(&g_open_aod_logged, 1u, __ATOMIC_RELAXED) == 0u) {
		int saved_errno = errno;
		bridge_hilog_mirror_lvl(1u, 5, 0u, "aod-dev-open intercepted vfd=%d", vfd);
		errno = saved_errno;
	}
	return vfd;
}

static int needs_mode_arg(int flags)
{
	if ((flags & O_CREAT) != 0)
		return 1;
#ifdef O_TMPFILE
	if ((flags & O_TMPFILE) == O_TMPFILE)
		return 1;
#endif
	return 0;
}

DIJUN_BRIDGE_EXPORT int open(const char *pathname, int flags, ...)
{
	mode_t mode = 0;

	if (needs_mode_arg(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, unsigned int);
		va_end(ap);
	}
	ensure_real_syms();
	if (pathname != NULL && strcmp(pathname, DIJUN_AOD_DEV_PATH) == 0)
		return open_virtual_dev_aod();
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_open != NULL)
		return g_real_open(pathname, flags, mode);
	return (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, mode);
}

DIJUN_BRIDGE_EXPORT int openat(int dirfd, const char *pathname, int flags, ...)
{
	mode_t mode = 0;

	if (needs_mode_arg(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, unsigned int);
		va_end(ap);
	}
	ensure_real_syms();
	if (pathname != NULL && strcmp(pathname, DIJUN_AOD_DEV_PATH) == 0)
		return open_virtual_dev_aod();
	return raw_openat_call(dirfd, pathname, flags, mode);
}

DIJUN_BRIDGE_EXPORT int __open_chk(const char *pathname, int flags)
{
	ensure_real_syms();
	if (pathname != NULL && strcmp(pathname, DIJUN_AOD_DEV_PATH) == 0)
		return open_virtual_dev_aod();
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2) {
		if (g_real_open_chk != NULL)
			return g_real_open_chk(pathname, flags);
		if (g_real_open != NULL)
			return g_real_open(pathname, flags, 0);
	}
	return (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, 0);
}

DIJUN_BRIDGE_EXPORT int __openat_chk(int dirfd, const char *pathname, int flags)
{
	ensure_real_syms();
	if (pathname != NULL && strcmp(pathname, DIJUN_AOD_DEV_PATH) == 0)
		return open_virtual_dev_aod();
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_openat_chk != NULL)
		return g_real_openat_chk(dirfd, pathname, flags);
	return raw_openat_call(dirfd, pathname, flags, 0);
}

#if defined(__GLIBC__)
DIJUN_BRIDGE_EXPORT int __open_2(const char *pathname, int flags)
{
	return __open_chk(pathname, flags);
}

DIJUN_BRIDGE_EXPORT int __openat_2(int dirfd, const char *pathname, int flags)
{
	return __openat_chk(dirfd, pathname, flags);
}
#endif

DIJUN_BRIDGE_EXPORT int close(int fd)
{
	ensure_real_syms();
	if (fd >= 0) {
		pthread_mutex_lock(&g_lock);
		if (g_state_inited)
			untrack_fd_locked(fd, 1);
		pthread_mutex_unlock(&g_lock);
	}
	return raw_close_call(fd);
}

DIJUN_BRIDGE_EXPORT int ioctl(int fd, dijun_ioctl_req_t request, ...)
{
	unsigned long arg_u = 0ul;
	void *arg;
	va_list ap;
	int is_aod;

	va_start(ap, request);
	arg_u = va_arg(ap, unsigned long);
	va_end(ap);
	arg = (void *)(uintptr_t)arg_u;

	ensure_real_syms();
	pthread_mutex_lock(&g_lock);
	state_init_locked();
	is_aod = is_aod_fd_locked(fd);
	if (is_aod) {
		uint32_t req32 = (uint32_t)request;
		uint32_t ioc_type = (req32 >> 8) & 0xFFu;
		uint32_t ioc_size = (req32 >> 16) & 0x3FFFu;

		if (ioc_type == DIJUN_AOD_IOC_MAGIC && ioc_size == 8u) {
			char hilog_msg[320];
			int hilog_level = 4;
			uint32_t hilog_slot = 0u;
			int rc;

			hilog_msg[0] = '\0';
			rc = handle_aod_ioctl_locked(req32, arg, hilog_msg, sizeof(hilog_msg),
				&hilog_level, &hilog_slot);
			pthread_mutex_unlock(&g_lock);
			if (hilog_msg[0] != '\0') {
				int saved_errno = errno;
				uint32_t interval_ms = (hilog_slot == 2u) ? 100u : 200u;
				bridge_hilog_mirror_lvl(hilog_slot, hilog_level, interval_ms, "%s", hilog_msg);
				errno = saved_errno;
			}
			return rc;
		}
		g_st.generic_ioctl_forwards++;
	}
	pthread_mutex_unlock(&g_lock);
	return raw_ioctl_call(fd, request, arg);
}

DIJUN_BRIDGE_EXPORT int DmabufHeapOpen(const char *heap_name)
{
	enum dijun_heap_kind kind = HEAP_KIND_NONE;
	int efd;
	int rc;

	ensure_real_syms();
	if (heap_name == NULL || heap_name[0] == '\0')
		return -EINVAL;

	if (strcmp(heap_name, "aod_heap") == 0)
		kind = HEAP_KIND_AOD;
	else if (strcmp(heap_name, "aod_sec_heap") == 0)
		kind = HEAP_KIND_AOD_SEC;
	else if (strcmp(heap_name, "system_heap") == 0) {
		/* On dijun XRING O1, /dev/dma_heap/system_heap is absent; use virtual memfd fallback */
		if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_open != NULL) {
			int real_fd = g_real_heap_open(heap_name);
			if (real_fd >= 0)
				return real_fd;
		}
		kind = HEAP_KIND_SYSTEM;
	}

	if (kind != HEAP_KIND_NONE) {
		struct fd_identity id;

		/* Unique shmem inode per virtual heap fd (never collides after raw close/reuse) */
		efd = dijun_memfd_create("dijun_aod_heap", MFD_CLOEXEC);
		if (efd < 0)
			efd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		if (efd < 0)
			efd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
		if (efd < 0)
			return -errno;
		if (fd_stat_id(efd, &id) != 0) {
			int err = errno;
			(void)raw_close_call(efd);
			return -(err != 0 ? err : EBADF);
		}
		pthread_mutex_lock(&g_lock);
		state_init_locked();
		rc = track_heap_fd_locked(efd, kind, &id);
		if (rc == 0) {
			if (kind == HEAP_KIND_AOD)
				g_st.heap_aod_opens++;
			else if (kind == HEAP_KIND_AOD_SEC)
				g_st.heap_sec_opens++;
		}
		pthread_mutex_unlock(&g_lock);
		if (rc != 0) {
			(void)raw_close_call(efd);
			return rc;
		}
		return efd;
	}

	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_open != NULL)
		return g_real_heap_open(heap_name);
	return -ENOENT;
}

DIJUN_BRIDGE_EXPORT void DmabufHeapClose(unsigned int fd)
{
	int is_tracked = 0;

	ensure_real_syms();
	pthread_mutex_lock(&g_lock);
	if (g_state_inited && find_heap_kind_locked((int)fd) != HEAP_KIND_NONE) {
		untrack_fd_locked((int)fd, 1);
		is_tracked = 1;
	}
	pthread_mutex_unlock(&g_lock);

	if (is_tracked) {
		(void)raw_close_call((int)fd);
		return;
	}
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_close != NULL)
		g_real_heap_close(fd);
	else
		(void)raw_close_call((int)fd);
}

DIJUN_BRIDGE_EXPORT int DmabufHeapBufferAlloc(unsigned int fd, struct dijun_dmabuf_heap_buffer *buffer)
{
	enum dijun_heap_kind kind;
	size_t alloc_size;
	enum dijun_buf_kind bkind;
	const char *mfd_name;
	int mfd;
	int rc;

	ensure_real_syms();
	if (buffer == NULL)
		return -EINVAL;

	pthread_mutex_lock(&g_lock);
	state_init_locked();
	kind = find_heap_kind_locked((int)fd);
	pthread_mutex_unlock(&g_lock);

	if (kind == HEAP_KIND_NONE) {
		if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_alloc != NULL)
			return g_real_heap_alloc(fd, buffer);
		return -EBADF;
	}

	if (buffer->size == 0u || buffer->size > (size_t)DIJUN_AOD_MAX_ALLOC_BYTES)
		return -EINVAL;

	if (kind == HEAP_KIND_AOD_SEC) {
		/*
		 * R4P10 P1-06: Match requested length via sparse zero-page memfd (ftruncate to
		 * buffer->size gives st_size == buffer->size with st_blocks == 0): guarantees
		 * zero SIGBUS if SensorHub/aod_service maps and reads the full requested range,
		 * while committing 0 physical RAM pages until touched (>60 MiB RAM still saved).
		 */
		alloc_size = buffer->size;
		bkind = BUF_KIND_SEC_STUB;
		mfd_name = "dijun_aod_sec";
	} else {
		alloc_size = buffer->size;
		bkind = BUF_KIND_AOD;
		mfd_name = "dijun_aod_bmp";
	}

	mfd = dijun_memfd_create(mfd_name, MFD_CLOEXEC);
	if (mfd < 0)
		return -errno;
	if (ftruncate(mfd, (off_t)alloc_size) != 0) {
		int err = errno;
		(void)raw_close_call(mfd);
		return -err;
	}

	{
		struct fd_identity id;
		struct stat mst;
		uint64_t backing_bytes = 0ull;

		if (fstat(mfd, &mst) != 0) {
			int err = errno;
			(void)raw_close_call(mfd);
			return -(err != 0 ? err : EBADF);
		}
		id.dev = mst.st_dev;
		id.ino = mst.st_ino;
		id.mode = mst.st_mode & S_IFMT;
		backing_bytes = mst.st_blocks > 0 ? (uint64_t)mst.st_blocks * 512ull : 0ull;

		pthread_mutex_lock(&g_lock);
		rc = track_buf_fd_locked(mfd, bkind, buffer->size, alloc_size, &id);
		if (rc == 0) {
			if (bkind == BUF_KIND_SEC_STUB) {
				g_st.buf_sec_stub_allocs++;
				if ((uint64_t)buffer->size > backing_bytes)
					g_st.sec_saved_bytes += (uint64_t)buffer->size - backing_bytes;
			} else {
				g_st.buf_aod_allocs++;
			}
		}
		pthread_mutex_unlock(&g_lock);
	}

	if (rc != 0) {
		(void)raw_close_call(mfd);
		return rc;
	}
	buffer->fd = mfd;
	return 0;
}

DIJUN_BRIDGE_EXPORT int DmabufHeapBufferFree(struct dijun_dmabuf_heap_buffer *buffer)
{
	int is_tracked = 0;

	ensure_real_syms();
	if (buffer == NULL)
		return -EINVAL;

	pthread_mutex_lock(&g_lock);
	if (g_state_inited && find_buf_locked(buffer->fd) != NULL) {
		untrack_fd_locked(buffer->fd, 1);
		is_tracked = 1;
	}
	pthread_mutex_unlock(&g_lock);

	if (is_tracked) {
		int bfd = buffer->fd;
		buffer->fd = -1;
		return raw_close_call(bfd) == 0 ? 0 : -errno;
	}
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_free != NULL)
		return g_real_heap_free(buffer);
	return raw_close_call(buffer->fd) == 0 ? 0 : -errno;
}

DIJUN_BRIDGE_EXPORT int DmabufHeapBufferSyncStart(unsigned int fd, unsigned int sync_type)
{
	int is_tracked = 0;

	ensure_real_syms();
	pthread_mutex_lock(&g_lock);
	if (g_state_inited && find_buf_locked((int)fd) != NULL)
		is_tracked = 1;
	pthread_mutex_unlock(&g_lock);

	if (is_tracked) {
		if (sync_type < 1u || sync_type > 3u)
			return -EINVAL;
		__atomic_thread_fence(__ATOMIC_SEQ_CST);
		return 0;
	}
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_sync_start != NULL)
		return g_real_heap_sync_start(fd, sync_type);
	return -EBADF;
}

DIJUN_BRIDGE_EXPORT int DmabufHeapBufferSyncEnd(unsigned int fd, unsigned int sync_type)
{
	int is_tracked = 0;

	ensure_real_syms();
	pthread_mutex_lock(&g_lock);
	if (g_state_inited && find_buf_locked((int)fd) != NULL)
		is_tracked = 1;
	pthread_mutex_unlock(&g_lock);

	if (is_tracked) {
		if (sync_type < 1u || sync_type > 3u)
			return -EINVAL;
		__atomic_thread_fence(__ATOMIC_SEQ_CST);
		return 0;
	}
	if (__atomic_load_n(&g_syms_state, __ATOMIC_ACQUIRE) == 2 && g_real_heap_sync_end != NULL)
		return g_real_heap_sync_end(fd, sync_type);
	return -EBADF;
}

#ifdef DIJUN_HOST_TEST
DIJUN_BRIDGE_EXPORT void dijun_aod_bridge_test_reset(void)
{
	uint32_t i;

	pthread_mutex_lock(&g_lock);
	if (g_state_inited && g_st.staging_pixels != NULL) {
		free(g_st.staging_pixels);
		g_st.staging_pixels = NULL;
	}
	g_state_inited = 0;
	state_init_locked();
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++)
		g_st.aod_fds[i].fd = -1;
	pthread_mutex_unlock(&g_lock);
	for (i = 0u; i < DIJUN_BRIDGE_HILOG_SLOTS; i++) {
		__atomic_store_n(&g_hilog_last_ns[i], 0ull, __ATOMIC_RELAXED);
		__atomic_store_n(&g_hilog_suppressed[i], 0u, __ATOMIC_RELAXED);
	}
	__atomic_store_n(&g_open_aod_logged, 0u, __ATOMIC_RELAXED);
}

DIJUN_BRIDGE_EXPORT void dijun_aod_bridge_test_get_stats(struct dijun_aod_bridge_stats *out)
{
	uint32_t i;

	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));
	pthread_mutex_lock(&g_lock);
	state_init_locked();
	out->open_aod_hits = g_st.open_aod_hits;
	out->close_aod_hits = g_st.close_aod_hits;
	out->ioctl_total_hits = g_st.ioctl_total_hits;
	memcpy(out->ioctl_nr_hits, g_st.ioctl_nr_hits, sizeof(out->ioctl_nr_hits));
	out->heap_aod_opens = g_st.heap_aod_opens;
	out->heap_sec_opens = g_st.heap_sec_opens;
	out->buf_aod_allocs = g_st.buf_aod_allocs;
	out->buf_sec_stub_allocs = g_st.buf_sec_stub_allocs;
	out->sec_saved_bytes = g_st.sec_saved_bytes;
	out->frames_published = g_st.frames_published;
	out->frames_rejected_opr = g_st.frames_rejected_opr;
	out->frames_rejected_empty = g_st.frames_rejected_empty;
	out->ipc_sent_ok = g_st.ipc_sent_ok;
	out->ipc_sent_err = g_st.ipc_sent_err;
	out->last_frame_seq = g_st.frame_seq;
	out->last_opr_ppm = g_st.last_published_opr_ppm;
	out->last_lit_pixels = g_st.last_published_lit_pixels;
	for (i = 0u; i < DIJUN_AOD_MAX_AODS; i++) {
		if (g_st.aod_fds[i].fd >= 0)
			out->active_aod_fds++;
	}
	for (i = 0u; i < DIJUN_AOD_MAX_HEAPS; i++) {
		if (g_st.heaps[i].fd >= 0)
			out->active_heap_fds++;
	}
	for (i = 0u; i < DIJUN_AOD_MAX_TRACKED_FDS; i++) {
		if (g_st.bufs[i].fd >= 0)
			out->active_buf_fds++;
	}
	out->stale_fd_evictions = g_st.stale_fd_evictions;
	out->generic_ioctl_forwards = g_st.generic_ioctl_forwards;
	out->last_publish_rc = g_st.last_publish_rc;
	out->last_ipc_rc = g_st.last_ipc_rc;
	out->last_publish_event = g_st.last_publish_event;
	out->diag_writes = g_st.diag_writes;
	out->frames_autodimmed = g_st.frames_autodimmed;
	out->last_raw_opr_ppm = g_st.last_raw_opr_ppm;
	out->last_autodim_scale_permil = g_st.last_autodim_scale_permil;
	out->last_fb_fmt = g_st.last_fb_fmt;
	out->last_layer_fmt = g_st.last_layer_fmt;
	out->last_resolved_fmt = g_st.last_resolved_fmt;
	pthread_mutex_unlock(&g_lock);
}
#endif
