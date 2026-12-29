/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3-H (FIX-R3-DISPLAY-VDI-AOD-FREEZE-AND-EDGE) Comprehensive Host Unit Test Suite
 * Supports 5-mode verification + 5x TSan (Normal / ASan+UBSan+LSan / TSan x5 / Fortify3 Clang / Fortify3 GCC):
 *
 * Build modes:
 *   1) Default (linked with mock_drm.c + dijun_drm.c + dijun_aod_renderer.c + dijun_vdi_entry.cpp):
 *      - T1: AOD config parser comments, whitespace around '=', AOD=0, OOBE aod_service_active=0
 *            without requiring cur_backlight_level==0.
 *      - T2: DOZE(7)/STANDBY(1)/DOZE_SUSPEND(8)/SUSPEND(2)/OFF(3) when !aod_on -> true DPMS OFF
 *            (zero GRAM residual frame freeze), mid-DOZE FORCE_OFF(1), mid-DOZE config disable via
 *            tick_and_guard & RunLtpoDailyIdleStepdown, ALS_PROX force_off & mid-DOZE disable,
 *            MINUTE_TICK mid-DOZE disable, o2s kernel rejecting pre-off BRI=0 still zeroed post-off,
 *            no spurious off-state backlight write on redundant FORCE_OFF, normal 1Hz GRAM AOD preserved.
 *      - T3: TAP_WAKE guard blocking explicit hard-off in aod.conf / smart_aod.conf / force_off /
 *            pocket / oled_blank.lock / unattended_mode / override=1 while preserving absent aod.conf
 *            5s single-tap session and custom dwell_ms preservation; mid-DOZE rejected TAP_WAKE blanks.
 *      - T4: OpenTouchscreenInputFd 5-layer Fail-Closed evdev filter (O_NOFOLLOW symlink reject,
 *            S_ISCHR regular file reject, BUS_VIRTUAL, all 5 virtual VID:PIDs, icase uinput/dijun/bridge
 *            names, empty/failed ioctls, truncated readlink, real 2-hop sysfs symlink directory tree,
 *            explicit uinput path NEVER whitelisted even with spoofed Xiaomi_Touch_Input_0, exact
 *            6-condition Xiaomi_Touch_Input_<N> / Xiaomi_Touch_Device_<N> whitelist & mismatch rejects).
 *      - T5: dijun_vdi_sanitize_layer_rects exact D4 inverse off-screen clip across all 12 transforms
 *            (48 edge cases), rot90 YUV odd dst_w/dst_h returns -EINVAL (no 1px shrink seam) & GPU
 *            fallback via PrepareDisplayLayers, unscaled 1:1 rot90 YUV avoids spurious 2px inset,
 *            single-axis scaled YUV insets only scaled axis, scaled 1920x1080->1440x810 keeps src_h=1076,
 *            2px near-fullscreen offset is NOT blindly clamped, Lanczos3 phase-0 identity tap + sum==1024,
 *            edge-diag-near-fs low-frequency deduplicated probe capped at 8 entries.
 *      - T6: Multi-threaded TSan stress (concurrent aod_is_enabled, sanitize_layer_rects, evdev filter,
 *            and HDI SetDisplayPowerStatus + IPC transitions) with strict fd_delta == 0.
 *
 *   2) -DR3_DUAL_CONF_VFS (linked with dijun_drm.c + dijun_aod_renderer.c):
 *      - Independent in-memory VFS distinguishing smart_aod.conf, aod_gesture.conf, and aod.conf
 *        with full 2048B Wave-B header comments, verifying either file's explicit hard-off wins,
 *        AOD=0, whitespace around '=', partial-prefix non-matches (force_off=10, aod_enabled=01),
 *        aod.conf enable=0 vs enable=0\nenable=1 vs tuning-only, tap session dwell_ms preservation,
 *        unattended_mode file/param, aod_service_active=0 regardless of cur_backlight_level, and
 *        multi-threaded TSan stress with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "uapi/dijun_drm_uapi.h"

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *msg)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] != '.')
			count++;
	}
	(void)closedir(d);
	return count;
}

} // namespace

#ifdef R3_DUAL_CONF_VFS

namespace {

struct VfsFile {
	bool used = false;
	char path[256]{};
	std::string data;
};

struct VfsOpenFd {
	bool used = false;
	size_t off = 0u;
	std::string data;
};

pthread_mutex_t g_vfsMu = PTHREAD_MUTEX_INITIALIZER;
VfsFile g_vfsFiles[16];
VfsOpenFd g_vfsFds[128];
std::atomic<int> g_svcParamPresent{0};
std::atomic<int> g_svcActive{1};
std::atomic<int> g_unattendedParam{0};

void VfsReset()
{
	pthread_mutex_lock(&g_vfsMu);
	for (int i = 0; i < 16; i++) {
		g_vfsFiles[i].used = false;
		g_vfsFiles[i].path[0] = '\0';
		g_vfsFiles[i].data.clear();
	}
	for (int f = 0; f < 128; f++) {
		g_vfsFds[f].used = false;
		g_vfsFds[f].off = 0u;
		g_vfsFds[f].data.clear();
	}
	pthread_mutex_unlock(&g_vfsMu);
	g_svcParamPresent.store(0, std::memory_order_relaxed);
	g_svcActive.store(1, std::memory_order_relaxed);
	g_unattendedParam.store(0, std::memory_order_relaxed);
}

void VfsSet(const char *path, const char *content)
{
	pthread_mutex_lock(&g_vfsMu);
	for (int i = 0; i < 16; i++) {
		if (g_vfsFiles[i].used && std::strcmp(g_vfsFiles[i].path, path) == 0) {
			if (content == nullptr) {
				g_vfsFiles[i].used = false;
				g_vfsFiles[i].data.clear();
			} else {
				g_vfsFiles[i].data.assign(content);
			}
			pthread_mutex_unlock(&g_vfsMu);
			return;
		}
	}
	if (content != nullptr) {
		for (int i = 0; i < 16; i++) {
			if (!g_vfsFiles[i].used) {
				g_vfsFiles[i].used = true;
				(void)std::snprintf(g_vfsFiles[i].path,
					sizeof(g_vfsFiles[i].path), "%s", path);
				g_vfsFiles[i].data.assign(content);
				break;
			}
		}
	}
	pthread_mutex_unlock(&g_vfsMu);
}

} // namespace

extern "C" {

int dijun_sys_open(const char *path, int flags)
{
	(void)path;
	(void)flags;
	errno = ENOENT;
	return -1;
}

int dijun_sys_open_create(const char *path, int flags, unsigned int mode)
{
	(void)path;
	(void)flags;
	(void)mode;
	errno = ENOENT;
	return -1;
}

int dijun_sys_open_ro(const char *path)
{
	if (path == nullptr) {
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_lock(&g_vfsMu);
	for (int i = 0; i < 16; i++) {
		if (g_vfsFiles[i].used && std::strcmp(g_vfsFiles[i].path, path) == 0) {
			for (int f = 0; f < 128; f++) {
				if (!g_vfsFds[f].used) {
					g_vfsFds[f].used = true;
					g_vfsFds[f].off = 0u;
					g_vfsFds[f].data = g_vfsFiles[i].data;
					pthread_mutex_unlock(&g_vfsMu);
					return 2000 + f;
				}
			}
		}
	}
	pthread_mutex_unlock(&g_vfsMu);
	errno = ENOENT;
	return -1;
}

long dijun_sys_read(int fd, char *buf, size_t length)
{
	if (fd < 2000 || fd >= 2128 || buf == nullptr) {
		errno = EBADF;
		return -1;
	}
	pthread_mutex_lock(&g_vfsMu);
	VfsOpenFd &s = g_vfsFds[fd - 2000];
	if (!s.used) {
		pthread_mutex_unlock(&g_vfsMu);
		errno = EBADF;
		return -1;
	}
	const size_t rem = (s.off < s.data.size()) ? (s.data.size() - s.off) : 0u;
	const size_t take = rem < length ? rem : length;
	if (take > 0u) {
		std::memcpy(buf, s.data.data() + s.off, take);
		s.off += take;
	}
	pthread_mutex_unlock(&g_vfsMu);
	return static_cast<long>(take);
}

long dijun_sys_write(int fd, const char *buf, size_t length)
{
	(void)fd;
	(void)buf;
	return static_cast<long>(length);
}

int dijun_sys_close(int fd)
{
	if (fd >= 2000 && fd < 2128) {
		pthread_mutex_lock(&g_vfsMu);
		g_vfsFds[fd - 2000].used = false;
		g_vfsFds[fd - 2000].data.clear();
		pthread_mutex_unlock(&g_vfsMu);
	}
	return 0;
}

int dijun_sys_ioctl(int fd, unsigned long request, void *arg)
{
	(void)fd;
	(void)request;
	(void)arg;
	errno = ENOSYS;
	return -1;
}

void *dijun_sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset)
{
	(void)addr;
	(void)length;
	(void)prot;
	(void)flags;
	(void)fd;
	(void)offset;
	return reinterpret_cast<void *>(-1);
}

int dijun_sys_munmap(void *addr, size_t length)
{
	(void)addr;
	(void)length;
	return 0;
}

int dijun_sys_poll(struct pollfd *fds, unsigned long nfds, int timeout_ms)
{
	(void)fds;
	(void)nfds;
	(void)timeout_ms;
	return 0;
}

int dijun_sys_eventfd(unsigned int initval, int flags)
{
	(void)initval;
	(void)flags;
	return -1;
}

int dijun_sys_netlink_open(void) { return -1; }

int dijun_sys_access(const char *path, int mode)
{
	(void)mode;
	if (path == nullptr)
		return -1;
	pthread_mutex_lock(&g_vfsMu);
	for (int i = 0; i < 16; i++) {
		if (g_vfsFiles[i].used && std::strcmp(g_vfsFiles[i].path, path) == 0) {
			pthread_mutex_unlock(&g_vfsMu);
			return 0;
		}
	}
	pthread_mutex_unlock(&g_vfsMu);
	errno = ENOENT;
	return -1;
}

int dijun_sys_file_age_ms(int fd, uint64_t *out_age_ms)
{
	(void)fd;
	if (out_age_ms != nullptr)
		*out_age_ms = 0u;
	return -1;
}

int dijun_sys_dup_cloexec(int fd)
{
	(void)fd;
	return -1;
}

int dijun_sys_now_ms(void) { return 1000; }
uint64_t dijun_sys_now_ns(void) { return 1000000000ULL; }
int dijun_sys_getpid(void) { return 1234; }
int dijun_sys_getuid(void) { return 1003; }
int dijun_sys_bootanim_window_state(int *out_started, int *out_finished)
{
	if (out_started != nullptr)
		*out_started = 1;
	if (out_finished != nullptr)
		*out_finished = 1;
	return 0;
}

int dijun_sys_aod_service_active(int *out_active)
{
	if (g_svcParamPresent.load(std::memory_order_acquire) == 0)
		return -ENOSYS;
	if (out_active != nullptr)
		*out_active = g_svcActive.load(std::memory_order_acquire);
	return 0;
}

int dijun_sys_unattended_mode_active(int *out_active)
{
	if (out_active != nullptr)
		*out_active = g_unattendedParam.load(std::memory_order_acquire);
	return 0;
}

int dijun_sys_get_param(const char *key, const char *def, char *val, uint32_t cap)
{
	(void)key;
	(void)def;
	if (val == nullptr || cap == 0u)
		return -EINVAL;
	val[0] = '\0';
	return -ENOSYS;
}

void dijun_sys_log(const char *line) { (void)line; }
void dijun_sys_hilog_mirror(int slot, int level, uint32_t min_interval_ms, const char *line)
{
	(void)slot; (void)level; (void)min_interval_ms; (void)line;
}
const char *dijun_sys_log_primary_path(void) { return ""; }
const char *dijun_sys_log_fallback_path(void) { return ""; }
unsigned long long dijun_sys_log_cap_bytes(void) { return 0ULL; }
int dijun_sys_log_fd(void) { return -1; }
const char *dijun_sys_log_path(void) { return ""; }
unsigned long long dijun_sys_log_bytes_written(void) { return 0ULL; }
unsigned long long dijun_sys_log_existing_bytes(void) { return 0ULL; }
unsigned long long dijun_sys_log_truncated_bytes(void) { return 0ULL; }
int dijun_sys_log_capped(void) { return 0; }

} // extern "C"

namespace {

void *DualConfReaderWorker(void *arg)
{
	const int tid = *static_cast<int *>(arg);
	for (int i = 0; i < 400; i++) {
		struct dijun_vdi v{};
		v.fd = -1;
		v.aod_max_dwell_ms = 5000u;
		v.aod_tap_session = ((tid + i) & 1) ? 1u : 0u;
		(void)dijun_vdi_aod_is_enabled(&v);
	}
	return nullptr;
}

} // namespace

int main()
{
	const int fdBase = CountOpenFds();
	VfsReset();

	static const char kWaveBAodConf[] =
		"# dijun Real Hardware 1Hz GRAM AOD Default Contract\n"
		"# Set force_off=1 (or enable=0 / aod_enabled=0 / AOD=0 / AOD=OFF) for seal-off.\n"
		"   # indented force_aod_off=1 comment\n"
		"version=w49d_hw_aod_v1\n"
		"enable = 1 # trailing comment\n"
		"force_off = 0\n"
		"max_hw_bl = 310\n"
		"max_dwell_ms = 120000\n"
		"doze_mode = hbm\n";

	static const char kSmartAodOn[] =
		"# BRI=0 / oled_blank.lock / force_off=1 / force_aod_off=1 / aod_enabled=0 / AOD=0\n"
		"aod_enabled = 1\n"
		"force_off=10\n"
		"force_aod_off=11\n"
		"aod_enabled=01\n"
		"enable=00\n"
		"AOD=01\n"
		"AOD=OFFLINE\n"
		"my_force_off=1\n";

	struct dijun_vdi v{};
	v.fd = -1;

	/* Comment lines and partial-prefix tokens must NOT disable AOD */
	VfsSet(DIJUN_AOD_CONF_PATH, kWaveBAodConf);
	VfsSet(DIJUN_SMART_AOD_CONF_PATH, kSmartAodOn);
	VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, "# AOD=0\n# aod_enabled=0\nAOD = 1\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 1, "dual-vfs: comments + non-delimited prefixes stay enabled");
	Check(v.aod_max_hw_bl == 310u && v.aod_max_dwell_ms == 120000u &&
		v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM,
		"dual-vfs: whitespace around '=' parses tuning fields");

	/* Dual-file precedence: aod_gesture.conf hard-off overrides smart_aod.conf ON */
	const char *hardOffCases[] = {
		"aod_enabled=0\n",
		"aod_enabled = 0 # off\n",
		"enable=0\n",
		"enable = 0\n",
		"force_off=1\n",
		"force_off = 1#inline\n",
		"force_aod_off=1\n",
		"AOD=0\n",
		"AOD = 0\n",
		"AOD=OFF\n",
		"AOD = OFF\n",
	};
	for (size_t i = 0; i < sizeof(hardOffCases) / sizeof(hardOffCases[0]); i++) {
		VfsSet(DIJUN_SMART_AOD_CONF_PATH, "aod_enabled=1\nforce_off=0\n");
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, hardOffCases[i]);
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: aod_gesture.conf hard-off overrides smart_aod=1");

		v.aod_tap_session = 1u;
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: aod_gesture.conf hard-off also blocks tap_session");
		v.aod_tap_session = 0u;

		/* Reverse direction: smart_aod.conf hard-off overrides aod_gesture.conf ON */
		VfsSet(DIJUN_SMART_AOD_CONF_PATH, hardOffCases[i]);
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, "aod_enabled=1\nAOD=1\n");
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: smart_aod.conf hard-off overrides aod_gesture=1");
	}

	/* Long >1KB, >2KB, >4KB comment headers, chunk-split enable=10, BOM, >64KB Fail-Closed */
	{
		std::string bigConf;
		for (int i = 0; i < 16; i++)
			bigConf += "# header force_off=1 aod_enabled=0 AOD=0 padding line 0123456789abcdef\n";
		bigConf += "enable=1\nmax_dwell_ms=90000\n";
		VfsSet(DIJUN_SMART_AOD_CONF_PATH, nullptr);
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, nullptr);
		VfsSet(DIJUN_AOD_CONF_PATH, bigConf.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 1 && v.aod_max_dwell_ms == 90000u,
			"dual-vfs: >1KB comment header parses enable=1 accurately");

		/* >2KB and >4KB single comment line hiding hard-off in aod_gesture.conf */
		std::string bigGest = "# " + std::string(5000u, 'x') + "\naod_enabled=0\n";
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, bigGest.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0,
			"dual-vfs: >4KB comment line before aod_enabled=0 in aod_gesture.conf still disables");
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, nullptr);

		/* aod.conf enable=1 + >5KB comment header + appended force_off=1 at EOF */
		std::string bigAodOff = "enable=1\n# " + std::string(5200u, 'y') + "\nforce_off=1\n";
		VfsSet(DIJUN_AOD_CONF_PATH, bigAodOff.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0,
			"dual-vfs: >5KB aod.conf with force_off=1 at EOF disables AOD");

		/* Chunk-boundary split: 'enable=10' straddling byte 4096 (4088..4096) must NOT parse as enable=1 */
		std::string splitConf = "# " + std::string(4085u, 'z') + "\nenable=10\n";
		Check(splitConf.find("enable=10") == 4088u, "dual-vfs: split test offset == 4088");
		VfsSet(DIJUN_AOD_CONF_PATH, splitConf.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0,
			"dual-vfs: enable=10 split across 4096B chunk boundary does not false-enable");

		/* Exact 65536B config succeeds; 65537B oversize config fails closed (0) */
		const std::string tailOn = "\nenable=1\n";
		std::string exact64k = "# " + std::string(65536u - 2u - tailOn.size(), 'c') + tailOn;
		Check(exact64k.size() == 65536u, "dual-vfs: exact 64KiB size");
		VfsSet(DIJUN_AOD_CONF_PATH, exact64k.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 1, "dual-vfs: exact 64KiB aod.conf parsed cleanly");
		std::string over64k = exact64k + "\n";
		VfsSet(DIJUN_AOD_CONF_PATH, over64k.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: >64KiB aod.conf fails closed");
		v.aod_tap_session = 1u;
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: >64KiB aod.conf also blocks tap_session");
		v.aod_tap_session = 0u;
		VfsSet(DIJUN_AOD_CONF_PATH, "enable=1\n");
		VfsSet(DIJUN_SMART_AOD_CONF_PATH, over64k.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: >64KiB smart_aod.conf fails closed");
		VfsSet(DIJUN_SMART_AOD_CONF_PATH, nullptr);

		/* Overlong (>511B) non-comment line: no false enable, delimited hard-off still honored */
		std::string overLineOn = "enable=1 " + std::string(600u, 'a') + "\n";
		VfsSet(DIJUN_AOD_CONF_PATH, overLineOn.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: >511B non-comment enable=1 ignored");
		std::string overLineOff = "enable=1\nenable=0 " + std::string(600u, 'b') + "\n";
		VfsSet(DIJUN_AOD_CONF_PATH, overLineOff.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: >511B delimited enable=0 still forces off");
		std::string longInline = "enable=1\nforce_off=1 # " + std::string(1000u, 'd') + "\n";
		VfsSet(DIJUN_AOD_CONF_PATH, longInline.c_str());
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: force_off=1 with >1KB inline comment forces off");

		/* UTF-8 BOM on byte 0 handled; spaces before BOM rejected; negative/garbage tuning rejected */
		VfsSet(DIJUN_AOD_CONF_PATH, "\xEF\xBB\xBF" "enable=0\n");
		v.aod_tap_session = 1u;
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: UTF-8 BOM enable=0 blocks tap_session");
		v.aod_tap_session = 0u;
		VfsSet(DIJUN_AOD_CONF_PATH, "  \xEF\xBB\xBF" "enable=1\n");
		Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: leading spaces before BOM not treated as BOM");
		VfsSet(DIJUN_AOD_CONF_PATH, "enable=1\nmax_hw_bl=-10\nmax_dwell_ms=50000abc\n");
		Check(dijun_vdi_aod_is_enabled(&v) == 1 &&
			v.aod_max_hw_bl == DIJUN_AOD_MAX_HW_BL &&
			v.aod_max_dwell_ms == DIJUN_AOD_MAX_DWELL_MS,
			"dual-vfs: negative and trailing-garbage numeric values ignored");
	}

	/* aod.conf explicit-off blocks tap_session; enable=0 then enable=1 allows; tuning-only allows tap */
	VfsSet(DIJUN_AOD_CONF_PATH, "enable=0\n");
	v.aod_tap_session = 1u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: aod.conf enable=0 blocks tap_session");
	VfsSet(DIJUN_AOD_CONF_PATH, "AOD = 0\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: aod.conf AOD=0 blocks tap_session");
	VfsSet(DIJUN_AOD_CONF_PATH, "enable=1\nforce_off=1\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: aod.conf force_off=1 blocks tap_session");
	VfsSet(DIJUN_AOD_CONF_PATH, "enable=0\nenable=1\nmax_dwell_ms=180000\n");
	v.aod_max_dwell_ms = 5000u;
	Check(dijun_vdi_aod_is_enabled(&v) == 1 && v.aod_max_dwell_ms == 5000u,
		"dual-vfs: tap_session with aod.conf enable=0->1 allowed & preserves 5000ms dwell");
	VfsSet(DIJUN_AOD_CONF_PATH, "max_hw_bl=250\nmax_dwell_ms=180000\n");
	v.aod_tap_session = 0u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: tuning-only aod.conf defaults normal AOD OFF");
	v.aod_tap_session = 1u;
	v.aod_max_dwell_ms = 5000u;
	Check(dijun_vdi_aod_is_enabled(&v) == 1 && v.aod_max_dwell_ms == 5000u,
		"dual-vfs: tuning-only aod.conf allows tap_session & preserves 5000ms dwell");
	VfsSet(DIJUN_AOD_CONF_PATH, nullptr);
	Check(dijun_vdi_aod_is_enabled(&v) == 1, "dual-vfs: absent aod.conf allows tap_session (w49b contract)");
	v.aod_tap_session = 0u;

	/* OOBE fix: aod_service_active=0 disables AOD (and TAP_WAKE!) even when backlight > 0 */
	VfsSet(DIJUN_AOD_CONF_PATH, "enable=1\n");
	g_svcParamPresent.store(1, std::memory_order_release);
	g_svcActive.store(0, std::memory_order_release);
	v.cur_backlight_known = 0;
	v.cur_backlight_level = 0u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: OOBE aod_service=0 with !cur_backlight_known -> OFF");
	v.cur_backlight_known = 1;
	v.cur_backlight_level = 32768u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: OOBE aod_service=0 with cur_backlight_level>0 -> OFF");
	v.aod_tap_session = 1u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: OOBE aod_service=0 blocks tap_session w/ enable=1");
	VfsSet(DIJUN_AOD_CONF_PATH, "");
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: OOBE aod_service=0 blocks tap_session w/ empty aod.conf");
	VfsSet(DIJUN_AOD_CONF_PATH, nullptr);
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: OOBE aod_service=0 blocks tap_session w/ absent aod.conf");
	v.aod_tap_session = 0u;
	VfsSet(DIJUN_AOD_CONF_PATH, "enable=1\n");
	g_svcActive.store(1, std::memory_order_release);
	Check(dijun_vdi_aod_is_enabled(&v) == 1, "dual-vfs: aod_service=1 with cur_backlight_level>0 -> ON");
	v.aod_tap_session = 1u;
	Check(dijun_vdi_aod_is_enabled(&v) == 1, "dual-vfs: aod_service=1 allows tap_session");
	v.aod_tap_session = 0u;

	/* unattended_mode & oled_blank.lock override everything including tap_session */
	g_unattendedParam.store(1, std::memory_order_release);
	v.aod_tap_session = 1u;
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: unattended param blocks AOD + tap_session");
	g_unattendedParam.store(0, std::memory_order_release);
	VfsSet(DIJUN_UNATTENDED_MODE_PATH, "1\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: unattended file blocks AOD + tap_session");
	VfsSet(DIJUN_UNATTENDED_MODE_PATH, nullptr);
	VfsSet(DIJUN_OLED_BLANK_LOCK_PATH, "1\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 0, "dual-vfs: oled_blank.lock blocks AOD + tap_session");
	VfsSet(DIJUN_OLED_BLANK_LOCK_PATH, nullptr);

	/* Multi-threaded TSan stress across 4 readers + 1 toggle writer */
	pthread_t th[4];
	int tids[4] = {0, 1, 2, 3};
	for (int t = 0; t < 4; t++)
		Check(pthread_create(&th[t], nullptr, DualConfReaderWorker, &tids[t]) == 0,
			"dual-vfs: pthread_create reader");
	for (int i = 0; i < 150; i++) {
		VfsSet(DIJUN_AOD_GESTURE_CONF_PATH, (i & 1) ? "AOD=0\n" : "aod_enabled=1\n");
		g_svcActive.store((i & 2) ? 1 : 0, std::memory_order_release);
	}
	for (int t = 0; t < 4; t++)
		(void)pthread_join(th[t], nullptr);

	/* Ensure zero leaked mock VFS slots and zero OS FD delta */
	int openSlots = 0;
	pthread_mutex_lock(&g_vfsMu);
	for (int f = 0; f < 128; f++) {
		if (g_vfsFds[f].used)
			openSlots++;
	}
	pthread_mutex_unlock(&g_vfsMu);
	const int fdEnd = CountOpenFds();
	Check(openSlots == 0, "dual-vfs: zero leaked VFS fd slots");
	Check(fdEnd == fdBase, "dual-vfs: fd_delta == 0");

	std::printf("%s: test_fix_r3_display_vdi_dual_conf checks=%d fails=%d fd_delta=%d\n",
		g_fails.load() == 0 ? "PASS" : "FAIL",
		g_checks.load(), g_fails.load(), fdEnd - fdBase);
	return g_fails.load() == 0 ? 0 : 1;
}

#else /* Default full HDI + KMS + evdev + D4 clip + TSan suite */

#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <vector>

#include "composer_exports.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_set_max_hw_planes_override_for_test(int val);
uint32_t dijun_vdi_transform_to_drm_for_test(int32_t ohosTransform);
int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_get_aod_stats_for_test(uint32_t *outOprPpm, uint32_t *outFlushes,
	uint32_t *outGramMode);
int dijun_vdi_evdev_id_allowed_for_test(uint16_t bustype, uint16_t vendor,
	uint16_t product, uint16_t version);
int dijun_vdi_sysfs_evdev_kind_for_test(const char *sysfsRoot, const char *evName,
	ssize_t (*readlinkFn)(const char *, char *, size_t, void *), void *user);
int dijun_vdi_touch_evdev_should_accept_for_test(int fd, const char *sysfsRoot,
	const char *evName,
	int (*getId)(int, struct input_id *, void *),
	int (*getName)(int, char *, size_t, void *),
	int (*getPhys)(int, char *, size_t, void *),
	int (*getProp)(int, unsigned char *, size_t, void *),
	int (*getAbsBits)(int, unsigned char *, size_t, void *),
	ssize_t (*readlinkFn)(const char *, char *, size_t, void *),
	void *user, int *reasonOut);
int dijun_vdi_open_touch_evdev_from_roots_for_test(const char *devDir, const char *sysfsRoot);
uint32_t dijun_vdi_get_edge_diag_count_for_test(void);
void dijun_vdi_reset_edge_diag_for_test(void);
}

#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif
#ifndef INPUT_PROP_DIRECT
#define INPUT_PROP_DIRECT 0x01
#endif

namespace {

std::string MakeSafeTempDir()
{
	auto isSafeBase = [](const char *p) -> bool {
		return p != nullptr && p[0] != '\0' &&
		       std::strncmp(p, "/tmp", 4) != 0 &&
		       std::strncmp(p, "/dev/shm", 8) != 0;
	};
	const char *base = std::getenv("R3_TEST_TMPDIR");
	if (!isSafeBase(base))
		base = std::getenv("TMPDIR");
	if (!isSafeBase(base))
		base = ".";
	char tmpl[512];
	const int n = std::snprintf(tmpl, sizeof(tmpl), "%s/r3_XXXXXX", base);
	if (n <= 0 || static_cast<size_t>(n) >= sizeof(tmpl))
		return std::string();
	char *res = mkdtemp(tmpl);
	return res != nullptr ? std::string(res) : std::string();
}

void RemoveTreeSmall(const std::string &path)
{
	struct stat st;
	if (::lstat(path.c_str(), &st) != 0)
		return;
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(path.c_str());
		if (d != nullptr) {
			struct dirent *de = nullptr;
			while ((de = readdir(d)) != nullptr) {
				if (std::strcmp(de->d_name, ".") == 0 ||
				    std::strcmp(de->d_name, "..") == 0)
					continue;
				RemoveTreeSmall(path + "/" + de->d_name);
			}
			(void)closedir(d);
		}
		(void)::rmdir(path.c_str());
	} else {
		(void)::unlink(path.c_str());
	}
}

void OnHotplugNoop(uint32_t devId, bool connected, void *data)
{
	(void)devId;
	(void)connected;
	(void)data;
}

BufferHandle MakeHandle(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt)
{
	BufferHandle bh{};
	bh.fd = fd;
	bh.width = w;
	bh.height = h;
	bh.stride = stride;
	bh.format = fmt;
	bh.size = stride * h;
	bh.usage = 0;
	bh.phyAddr = 0;
	bh.reserveFds = 0;
	bh.reserveInts = 0;
	return bh;
}

bool SendAodIpc(const std::string &sockPath, const struct dijun_aod_ipc_msg &msg)
{
	int s = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		return false;
	struct sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	const int n = std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	if (n <= 0 || static_cast<size_t>(n) >= sizeof(addr.sun_path)) {
		(void)::close(s);
		return false;
	}
	const ssize_t sent = ::sendto(s, &msg, sizeof(msg), MSG_DONTWAIT,
		reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
	(void)::close(s);
	return sent == static_cast<ssize_t>(sizeof(msg));
}

struct MockEvdevCase {
	bool idFail = false;
	struct input_id id{};
	bool nameFail = false;
	std::string name;
	bool physFail = false;
	std::string phys;
	bool propFail = false;
	bool propDirect = false;
	bool absFail = false;
	bool hasAbsX = false;
	bool hasAbsY = false;
	std::string linkEv;
	std::string linkDev;
	std::string linkInp;
	bool truncEv = false;
	bool truncDev = false;
	bool truncInp = false;
};

int CbGetId(int fd, struct input_id *out, void *user)
{
	(void)fd;
	const auto *c = static_cast<const MockEvdevCase *>(user);
	if (c->idFail)
		return -1;
	*out = c->id;
	return 0;
}

int CbGetName(int fd, char *buf, size_t cap, void *user)
{
	(void)fd;
	const auto *c = static_cast<const MockEvdevCase *>(user);
	if (c->nameFail)
		return -1;
	const size_t n = c->name.size() < cap ? c->name.size() : cap;
	if (n > 0u)
		std::memcpy(buf, c->name.data(), n);
	if (n < cap)
		buf[n] = '\0';
	return static_cast<int>(n);
}

int CbGetPhys(int fd, char *buf, size_t cap, void *user)
{
	(void)fd;
	const auto *c = static_cast<const MockEvdevCase *>(user);
	if (c->physFail)
		return -1;
	const size_t n = c->phys.size() < cap ? c->phys.size() : cap;
	if (n > 0u)
		std::memcpy(buf, c->phys.data(), n);
	if (n < cap)
		buf[n] = '\0';
	return static_cast<int>(n);
}

int CbGetProp(int fd, unsigned char *buf, size_t cap, void *user)
{
	(void)fd;
	const auto *c = static_cast<const MockEvdevCase *>(user);
	if (c->propFail)
		return -1;
	std::memset(buf, 0, cap);
	if (c->propDirect && (INPUT_PROP_DIRECT / 8) < static_cast<int>(cap))
		buf[INPUT_PROP_DIRECT / 8] |= static_cast<unsigned char>(1u << (INPUT_PROP_DIRECT % 8));
	return static_cast<int>(cap);
}

int CbGetAbs(int fd, unsigned char *buf, size_t cap, void *user)
{
	(void)fd;
	const auto *c = static_cast<const MockEvdevCase *>(user);
	if (c->absFail)
		return -1;
	std::memset(buf, 0, cap);
	if (c->hasAbsX && (ABS_MT_POSITION_X / 8) < static_cast<int>(cap))
		buf[ABS_MT_POSITION_X / 8] |= static_cast<unsigned char>(1u << (ABS_MT_POSITION_X % 8));
	if (c->hasAbsY && (ABS_MT_POSITION_Y / 8) < static_cast<int>(cap))
		buf[ABS_MT_POSITION_Y / 8] |= static_cast<unsigned char>(1u << (ABS_MT_POSITION_Y % 8));
	return static_cast<int>(cap);
}

ssize_t CbReadlink(const char *path, char *buf, size_t cap, void *user)
{
	const auto *c = static_cast<const MockEvdevCase *>(user);
	const std::string p(path);
	auto emit = [&](const std::string &val, bool trunc) -> ssize_t {
		if (trunc) {
			std::memset(buf, 'a', cap);
			return static_cast<ssize_t>(cap);
		}
		if (val.empty()) {
			errno = ENOENT;
			return -1;
		}
		const size_t n = val.size() < cap ? val.size() : cap;
		std::memcpy(buf, val.data(), n);
		return static_cast<ssize_t>(n);
	};
	if (p.size() >= 7u && p.compare(p.size() - 7u, 7u, "/device") == 0)
		return emit(c->linkDev, c->truncDev);
	if (p.find("/class/input/input") != std::string::npos)
		return emit(c->linkInp, c->truncInp);
	return emit(c->linkEv, c->truncEv);
}

void ApplyDrmTransformPixel(uint32_t drmRot, int sx, int sy, int sw, int sh, int &ox, int &oy)
{
	/* XRING O1 DPU silicon (dpu_plane.c + veu_wdma.c): CW ROT_* first, then H_FLIP/V_FLIP */
	int rx = sx;
	int ry = sy;
	int rw = sw;
	int rh = sh;
	if ((drmRot & DRM_MODE_ROTATE_90) != 0u) {
		rx = (sh - 1) - sy;
		ry = sx;
		rw = sh;
		rh = sw;
	} else if ((drmRot & DRM_MODE_ROTATE_180) != 0u) {
		rx = (sw - 1) - sx;
		ry = (sh - 1) - sy;
	} else if ((drmRot & DRM_MODE_ROTATE_270) != 0u) {
		rx = sy;
		ry = (sw - 1) - sx;
		rw = sh;
		rh = sw;
	}
	if ((drmRot & DRM_MODE_REFLECT_X) != 0u)
		rx = (rw - 1) - rx;
	if ((drmRot & DRM_MODE_REFLECT_Y) != 0u)
		ry = (rh - 1) - ry;
	ox = rx;
	oy = ry;
}

void RunT1AndT2CoreAod()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;

	struct dijun_vdi core{};
	core.fd = -1;
	core.video_plane_idx = -1;
	Check(dijun_vdi_init(&core) == 0 && dijun_vdi_power_on(&core) == 0, "T1: core init + ON");
	core.wake_bl_gate_armed = 0u;
	Check(dijun_vdi_backlight_set_for_vdi(&core, 40000u) == 0 && g_mock.backlight_hw > 0u,
		"T1: core set backlight > 0");

	/* T1: OOBE scenario: aod.conf has enable=1, comments with force_off=1, aod_service_active=0,
	 * backlight still > 0 (not yet ramped to 0 before SetPowerStatus(3)) -> MUST power OFF! */
	g_mock.mock_aod_conf_present = 1;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"# force_off=1 aod_enabled=0 AOD=0\nenable = 1\nmax_hw_bl = 300\ndoze_mode = lbm\n");
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 0;
	Check(dijun_vdi_aod_is_enabled(&core) == 0,
		"T1: OOBE aod_service=0 disables AOD even while cur_backlight_level > 0");
	auto allPlanesDetached = []() -> bool {
		const struct mock_commit &mc = g_mock.last_dsi_commit;
		const unsigned int cnt = mc.plane_count < MOCK_MAX_PLANES ? mc.plane_count : MOCK_MAX_PLANES;
		for (unsigned int p = 0u; p < cnt; p++) {
			if (mc.plane_fbs[p] != 0u)
				return false;
		}
		return mc.plane_fb == 0u;
	};
	Check(dijun_vdi_set_power_status(&core, 3 /* OFF */) == 0, "T1: OOBE OFF(3) returns 0");
	Check(core.power_mode == DPU_POWER_MODE_OFF && core.powered_on == 0 &&
		core.aod_active == 0u && core.aod_hw_gram_mode == 0u &&
		g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
		g_mock.crtc_active_state[0] == 0u &&
		g_mock.last_dsi_commit.active == 0u &&
		g_mock.last_dsi_commit.power_mode == DPU_POWER_MODE_OFF &&
		allPlanesDetached(),
		"T1: OOBE OFF(3) enters true DPMS OFF (no GRAM freeze)");

	/* T2a: All DOZE/STANDBY/DOZE_SUSPEND/SUSPEND/OFF codes with !aod_on -> true DPMS OFF */
	g_mock.mock_aod_svc_param_present = 0;
	g_mock.mock_aod_conf_present = 1;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=0\n");
	const int32_t sleepStatuses[5] = {1, 2, 7, 8, 3};
	for (int i = 0; i < 5; i++) {
		Check(dijun_vdi_set_power_status(&core, 0) == 0, "T2a: wake ON");
		core.wake_bl_gate_armed = 0u;
		Check(dijun_vdi_backlight_set_for_vdi(&core, 35000u) == 0 && g_mock.backlight_hw > 0u,
			"T2a: restore BL > 0");
		const uint32_t dozeBefore = core.aod_doze_entries;
		Check(dijun_vdi_set_power_status(&core, sleepStatuses[i]) == 0,
			"T2a: sleep status returns 0 when !aod_on");
		Check(core.power_mode == DPU_POWER_MODE_OFF && core.powered_on == 0 &&
			core.aod_doze_entries == dozeBefore &&
			g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
			g_mock.crtc_active_state[0] == 0u &&
			g_mock.last_dsi_commit.power_mode == DPU_POWER_MODE_OFF &&
			g_mock.last_dsi_commit.active == 0u &&
			allPlanesDetached(),
			"T2a: !aod_on bypasses DOZE completely and commits true DPMS OFF");
	}

	/* T2b: Enabled AOD on OFF(3), DOZE(7), DOZE_SUSPEND(8) preserves 1Hz GRAM AOD */
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"# Set force_off=1 to disable\nenable=1\nmax_hw_bl=300\nmax_dwell_ms=60000\ndoze_mode=lbm\n");
	mock_set_smart_aod_conf("# force_aod_off=1 / AOD=0\naod_enabled=1\nforce_off=0\n");
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 1;
	mock_set_now_ms(5000);
	Check(dijun_vdi_set_power_status(&core, 0) == 0, "T2b: wake ON for AOD enabled");
	Check(dijun_vdi_set_power_status(&core, 3 /* OFF */) == 0, "T2b: OFF(3) with AOD=1 ok");
	Check(core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND && core.aod_active == 1u &&
		core.aod_hw_gram_mode == 1u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
		"T2b: OFF(3) preserves 1Hz GRAM AOD self-refresh");

	/* T2c: Mid-DOZE_SUSPEND FORCE_OFF(1) exits DOZE -> true OFF + o2s post-off BRI=0 */
	g_mock.mock_mi_hwc_doze_skip = 1;
	struct dijun_aod_ipc_msg foff{};
	foff.magic = DIJUN_AOD_IPC_MAGIC;
	foff.version = DIJUN_AOD_IPC_VERSION;
	foff.cmd = DIJUN_AOD_CMD_FORCE_OFF;
	foff.force_off = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &foff) == 0, "T2c: mid-DOZE FORCE_OFF(1) ok");
	Check(core.power_mode == DPU_POWER_MODE_OFF && core.aod_active == 0u &&
		core.aod_hw_gram_mode == 0u && core.aod_enabled == 0u &&
		g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"T2c: mid-DOZE FORCE_OFF(1) exits to true DPMS OFF + BRI=0 + doze=0");

	/* Redundant FORCE_OFF(1) while already OFF & BRI=0 must NOT increment off-state BL writes */
	const int offBlWritesBefore = g_mock.backlight_writes_while_panel_off;
	Check(dijun_vdi_aod_apply_ipc(&core, &foff) == 0, "T2c: redundant FORCE_OFF(1) while OFF ok");
	Check(g_mock.backlight_writes_while_panel_off == offBlWritesBefore,
		"T2c: redundant FORCE_OFF(1) performs zero spurious off-state backlight writes");

	/* Clear force_off */
	foff.force_off = 0u;
	Check(dijun_vdi_aod_apply_ipc(&core, &foff) == 0 && core.aod_force_off == 0u,
		"T2c: FORCE_OFF(0) clears latch");
	g_mock.mock_mi_hwc_doze_skip = 0;

	/* T2d: Mid-DOZE config hard-off via tick_and_guard unconditionally exits to DPMS OFF */
	Check(dijun_vdi_set_power_status(&core, 0) == 0, "T2d: wake ON");
	Check(dijun_vdi_set_power_status(&core, 7 /* DOZE */) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE, "T2d: enter DOZE");
	mock_set_smart_aod_conf("AOD = 0\n");
	Check(dijun_vdi_aod_tick_and_guard(&core) == 1,
		"T2d: tick_and_guard returns 1 when mid-DOZE config disables AOD");
	Check(core.power_mode == DPU_POWER_MODE_OFF && core.aod_active == 0u &&
		g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"T2d: tick_and_guard exited DOZE to true DPMS OFF");

	/* T2e: Mid-DOZE ALS_PROX with force_off=1 and mid-DOZE config off */
	mock_set_smart_aod_conf("aod_enabled=1\n");
	Check(dijun_vdi_set_power_status(&core, 0) == 0 &&
		dijun_vdi_set_power_status(&core, 8 /* DOZE_SUSPEND */) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND, "T2e: enter DOZE_SUSPEND");
	struct dijun_aod_ipc_msg als{};
	als.magic = DIJUN_AOD_IPC_MAGIC;
	als.version = DIJUN_AOD_IPC_VERSION;
	als.cmd = DIJUN_AOD_CMD_ALS_PROX;
	als.force_off = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_force_off == 1u &&
		g_mock.backlight_hw == 0u, "T2e: ALS_PROX force_off=1 exits DOZE_SUSPEND to OFF");
	core.aod_force_off = 0u;

	Check(dijun_vdi_set_power_status(&core, 0) == 0 &&
		dijun_vdi_set_power_status(&core, 7 /* DOZE */) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE, "T2e: re-enter DOZE");
	/* Verify ALS 1600 -> HBM and 750 holds HBM across both ALS_PROX and tick_and_guard */
	als.force_off = 0u;
	als.ambient_lux = 1600u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM,
		"T2e: ALS 1600 lux switches DOZE to HBM without config clobber");
	Check(dijun_vdi_aod_tick_and_guard(&core) == 0 &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM,
		"T2e: tick_and_guard preserves live ALS HBM hysteresis");
	als.ambient_lux = 750u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
		"T2e: ALS 750 lux holds HBM without flicker");
	mock_set_smart_aod_conf("aod_enabled=0\n");
	als.ambient_lux = 1200u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF,
		"T2e: ALS_PROX mid-DOZE detects config off -> exits to DPMS OFF");

	/* T2f: MINUTE_TICK preserves outdoor ALS HBM & IPC dwell_ms; pocket un-occlude preserves HBM */
	mock_set_smart_aod_conf("aod_enabled=1\n");
	Check(dijun_vdi_set_power_status(&core, 0) == 0 &&
		dijun_vdi_set_power_status(&core, 8) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND, "T2f: enter DOZE_SUSPEND");
	als.force_off = 0u;
	als.prox_near = 0u;
	als.ambient_lux = 1800u;
	als.dwell_ms = 30000u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_max_dwell_ms == 30000u,
		"T2f: ALS_PROX sets HBM & preserves IPC dwell_ms=30000 without config clobber");
	Check(dijun_vdi_aod_tick_and_guard(&core) == 0 &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_max_dwell_ms == 30000u,
		"T2f: tick_and_guard preserves both HBM and IPC dwell_ms=30000");
	struct dijun_aod_ipc_msg tick{};
	tick.magic = DIJUN_AOD_IPC_MAGIC;
	tick.version = DIJUN_AOD_IPC_VERSION;
	tick.cmd = DIJUN_AOD_CMD_MINUTE_TICK;
	tick.shift_step = 4u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tick) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_max_dwell_ms == 30000u,
		"T2f: MINUTE_TICK preserves outdoor ALS HBM & IPC dwell_ms across GRAM refresh");
	/* Pocket occlude then un-occlude directly into bright sunlight (2500 lux -> HBM) */
	struct dijun_aod_ipc_msg pkt{};
	pkt.magic = DIJUN_AOD_IPC_MAGIC;
	pkt.version = DIJUN_AOD_IPC_VERSION;
	pkt.cmd = DIJUN_AOD_CMD_POCKET;
	pkt.prox_near = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &pkt) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF, "T2f: pocket near blanks to OFF");
	als.ambient_lux = 2500u;
	als.prox_near = 0u;
	als.dwell_ms = 25000u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
		core.aod_max_dwell_ms == 25000u,
		"T2f: pocket un-occlude at 2500 lux enters DOZE directly in HBM & keeps dwell_ms=25000");
	als.dwell_ms = 0u;
	/* ALS_PROX force_off=1 while already OFF clears stuck residual backlight */
	mock_set_smart_aod_conf("force_aod_off = 1\n");
	Check(dijun_vdi_aod_apply_ipc(&core, &tick) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_active == 0u,
		"T2f: MINUTE_TICK mid-DOZE detects force_aod_off=1 -> exits to DPMS OFF");
	g_mock.backlight_hw = 35u;
	g_mock.mock_actual_bl_hw = 35u;
	als.force_off = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &als) == 0 && g_mock.backlight_hw == 0u,
		"T2f: ALS_PROX force_off=1 while OFF clears stuck residual backlight");
	core.aod_force_off = 0u;
	als.force_off = 0u;

	/* T2g: Fallback when mock_mi_doze_present == 0 still works for enabled AOD */
	mock_set_smart_aod_conf(nullptr);
	g_mock.mock_mi_doze_present = 0;
	Check(dijun_vdi_set_power_status(&core, 0) == 0 &&
		dijun_vdi_set_power_status(&core, 3) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE && core.aod_active == 1u &&
		core.aod_hw_gram_mode == 0u,
		"T2g: enabled AOD preserves active 30Hz fallback when mi_doze sysfs absent");
	g_mock.mock_mi_doze_present = 1;
	Check(dijun_vdi_power_off(&core) == 0, "T2g: clean OFF");

	/* T3: TAP_WAKE guard matrix */
	struct dijun_aod_ipc_msg tap{};
	tap.magic = DIJUN_AOD_IPC_MAGIC;
	tap.version = DIJUN_AOD_IPC_VERSION;
	tap.cmd = DIJUN_AOD_CMD_TAP_WAKE;

	/* Blocked by aod.conf enable=0 */
	g_mock.mock_aod_conf_present = 1;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=0\n");
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_tap_session == 0u,
		"T3: TAP_WAKE blocked by aod.conf enable=0");

	/* Blocked by smart_aod/aod_gesture hard-off even when aod.conf has enable=1 */
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=1\n");
	mock_set_smart_aod_conf("AOD=0\n");
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_tap_session == 0u,
		"T3: TAP_WAKE blocked by smart_aod/aod_gesture AOD=0");
	mock_set_smart_aod_conf(nullptr);

	/* Blocked by force_off, pocket, oled_blank.lock, unattended, override=1 */
	core.aod_force_off = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 && core.power_mode == DPU_POWER_MODE_OFF,
		"T3: TAP_WAKE blocked by aod_force_off=1");
	core.aod_force_off = 0u;

	core.aod_pocket_occluded = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 && core.power_mode == DPU_POWER_MODE_OFF,
		"T3: TAP_WAKE blocked by aod_pocket_occluded=1");
	core.aod_pocket_occluded = 0u;

	g_mock.mock_oled_blank_lock_present = 1;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 && core.power_mode == DPU_POWER_MODE_OFF,
		"T3: TAP_WAKE blocked by oled_blank.lock");
	g_mock.mock_oled_blank_lock_present = 0;

	g_mock.mock_unattended_param_present = 1;
	g_mock.mock_unattended_mode_active = 1;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 && core.power_mode == DPU_POWER_MODE_OFF,
		"T3: TAP_WAKE blocked by unattended_mode=1");
	g_mock.mock_unattended_mode_active = 0;

	dijun_vdi_aod_set_enabled(&core, 0);
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 && core.power_mode == DPU_POWER_MODE_OFF,
		"T3: TAP_WAKE blocked by aod_enable_override=1");
	core.aod_enable_override = 0;

	/* Blocked by aod_service_active=0 (OOBE / Settings-OFF / persist.dijun.aod.enable=0) */
	g_mock.mock_aod_svc_active = 0;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_tap_session == 0u,
		"T3: TAP_WAKE blocked when aod_service_active=0 (seeded enable=1)");
	g_mock.mock_aod_svc_active = 1;

	/* Allowed with aod.conf enable=1 and preserves custom dwell_ms=5000 */
	tap.dwell_ms = 5000u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		core.aod_tap_session == 1u && core.aod_max_dwell_ms == 5000u,
		"T3: TAP_WAKE allowed with enable=1 and preserves custom 5000ms dwell");

	/* Mid-DOZE TAP_WAKE when aod_force_off=1 already set -> exits DOZE to OFF */
	core.aod_force_off = 1u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_tap_session == 0u,
		"T3: mid-DOZE TAP_WAKE with aod_force_off=1 exits DOZE to OFF");
	core.aod_force_off = 0u;

	/* Re-enter then test mid-DOZE TAP_WAKE with enable=0 -> exits to true OFF */
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND, "T3: re-enter DOZE_SUSPEND");
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=0\n");
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_tap_session == 0u,
		"T3: mid-DOZE TAP_WAKE rejected by enable=0 -> exits DOZE to OFF");

	/* Absent aod.conf still permits 5s single-tap wake session (w49b contract) */
	g_mock.mock_aod_conf_present = 0;
	tap.dwell_ms = 0u;
	Check(dijun_vdi_aod_apply_ipc(&core, &tap) == 0 &&
		core.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		core.aod_tap_session == 1u &&
		core.aod_max_dwell_ms == DIJUN_AOD_SMART_DEFAULT_DWELL_MS,
		"T3: absent aod.conf permits default 5s single-tap GRAM AOD");

	/* Direct dijun_vdi_enter_hw_aod_gram when !aod_on powers off instead of sleeping/DOZE */
	mock_set_smart_aod_conf("enable=0\n");
	Check(dijun_vdi_enter_hw_aod_gram(&core) == 0 &&
		core.power_mode == DPU_POWER_MODE_OFF && core.aod_active == 0u,
		"T3: enter_hw_aod_gram with !aod_on blanks directly to OFF");

	/* Direct o2s DOZE -> OFF when pre-off BRI=0 fails inside DOZE: post-off verifies BRI=0 */
	mock_set_smart_aod_conf(nullptr);
	g_mock.mock_aod_conf_present = 1;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=1\n");
	Check(dijun_vdi_set_power_status(&core, 0) == 0 &&
		dijun_vdi_set_power_status(&core, 7) == 0, "T3: enter DOZE for post-off check");
	g_mock.backlight_hw = 35u;
	core.aod_hw_bl_latched = 1u;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_LBM;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "enable=0\n");
	Check(dijun_vdi_aod_tick_and_guard(&core) == 1 &&
		core.power_mode == DPU_POWER_MODE_OFF &&
		g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"T3: mid-DOZE o2s residual BL=35 zeroed on post-off verification");

	dijun_vdi_fini(&core);
}

void RunT4EvdevFilter(const std::string &tmpDir)
{
	const int fdBefore = CountOpenFds();

	/* Known virtual VID:PID + BUS_VIRTUAL checks */
	Check(dijun_vdi_evdev_id_allowed_for_test(BUS_VIRTUAL, 0x06C2, 0x0040, 0) == 0,
		"T4: reject BUS_VIRTUAL");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x18, 0x2717, 0xD14A, 1) == 0,
		"T4: reject 0x2717:0xD14A (dijun_touch_wake_bridge)");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x18, 0x2717, 0x5F0D, 1) == 0,
		"T4: reject 0x2717:0x5F0D (dijun-fod-wakeup)");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x18, 0x2717, 0x5B7A, 1) == 0,
		"T4: reject 0x2717:0x5B7A (dijun-backtap-input)");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x18, 0x2717, 0x4904, 1) == 0,
		"T4: reject 0x2717:0x4904 (dijun-headset-media-key)");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x03, 0x18D1, 0x4E45, 1) == 0,
		"T4: reject 0x18D1:0x4E45 (dijun_anco_touch_240hz)");
	Check(dijun_vdi_evdev_id_allowed_for_test(0x1C, 0x2717, 0x0040, 0) == 1,
		"T4: allow non-virtual SPI touch");

	auto runCase = [](MockEvdevCase &c, const char *evName, int *reason) -> int {
		return dijun_vdi_touch_evdev_should_accept_for_test(
			0, "/sys", evName, CbGetId, CbGetName, CbGetPhys, CbGetProp, CbGetAbs,
			CbReadlink, &c, reason);
	};

	int reason = -1;

	/* Real physical SPI/I2C touch */
	{
		MockEvdevCase c;
		c.id = {0x1C, 0x0911, 0x1234, 0x0001};
		c.name = "goodix_ts";
		c.hasAbsX = true;
		c.hasAbsY = true;
		c.linkEv = "../../devices/platform/soc/e1000000.spi/input/input2/event2";
		Check(runCase(c, "event2", &reason) == 1 && reason == 0, "T4: accept physical SPI touch");
	}

	/* Missing ABS_MT_POSITION_Y rejected */
	{
		MockEvdevCase c;
		c.id = {0x1C, 0x0911, 0x1234, 0x0001};
		c.name = "goodix_ts";
		c.hasAbsX = true;
		c.hasAbsY = false;
		c.linkEv = "../../devices/platform/soc/e1000000.spi/input/input2/event2";
		Check(runCase(c, "event2", &reason) == 0 && reason == 9, "T4: reject missing ABS_MT_POSITION_Y");
	}

	/* Real Xiaomi 15S Pro event3 wrapper via 2-hop sysfs symlink */
	MockEvdevCase xmBase;
	xmBase.id = {0x0000, 0x06C2, 0x0040, 0x0000};
	xmBase.name = "Xiaomi_Touch_Input_0";
	xmBase.phys = "Xiaomi_Touch_Device_0";
	xmBase.propDirect = true;
	xmBase.hasAbsX = true;
	xmBase.hasAbsY = true;
	xmBase.linkDev = "../../input3";
	xmBase.linkInp = "../../devices/virtual/input/input3";
	Check(runCase(xmBase, "event3", &reason) == 1 && reason == 0,
		"T4: accept real Xiaomi_Touch_Input_0 via 2-hop virtual sysfs whitelist");

	/* Multi-digit matching suffix accepted */
	{
		MockEvdevCase c = xmBase;
		c.name = "Xiaomi_Touch_Input_12";
		c.phys = "Xiaomi_Touch_Device_12";
		Check(runCase(c, "event12", &reason) == 1, "T4: accept matching multi-digit suffix _12");
	}

	/* Mismatched suffix rejected */
	{
		MockEvdevCase c = xmBase;
		c.phys = "Xiaomi_Touch_Device_1";
		Check(runCase(c, "event3", &reason) == 0 && reason == 8,
			"T4: reject Xiaomi_Touch_Input_0 vs Xiaomi_Touch_Device_1 suffix mismatch");
	}

	/* Non-digit suffix rejected */
	{
		MockEvdevCase c = xmBase;
		c.name = "Xiaomi_Touch_Input_0a";
		c.phys = "Xiaomi_Touch_Device_0a";
		Check(runCase(c, "event3", &reason) == 0 && reason == 8, "T4: reject non-digit suffix");
	}

	/* version != 0 rejected */
	{
		MockEvdevCase c = xmBase;
		c.id.version = 1;
		Check(runCase(c, "event3", &reason) == 0 && reason == 8, "T4: reject version != 0 on wrapper");
	}

	/* Missing INPUT_PROP_DIRECT rejected */
	{
		MockEvdevCase c = xmBase;
		c.propDirect = false;
		Check(runCase(c, "event3", &reason) == 0 && reason == 8, "T4: reject missing INPUT_PROP_DIRECT");
	}

	/* Explicit uinput path segment NEVER whitelisted even with spoofed Xiaomi_Touch_Input_0 */
	{
		MockEvdevCase c = xmBase;
		c.linkInp = "../../devices/virtual/misc/uinput/input3";
		Check(runCase(c, "event3", &reason) == 0 && reason == 7,
			"T4: reject spoofed Xiaomi_Touch_Input_0 under uinput path");
	}

	/* Virtual input without Xiaomi wrapper credentials rejected */
	{
		MockEvdevCase c = xmBase;
		c.name = "generic_touch";
		Check(runCase(c, "event4", &reason) == 0 && reason == 8,
			"T4: reject generic virtual/input device");
	}

	/* Case-insensitive virtual bridge / uinput name rejects */
	const char *badNames[] = {
		"uinput", "UINPUT_touch", "my_UiNpUt_dev",
		"dijun_anco_touch_240hz", "DIJUN_touch_wake_bridge",
		"dijun-fod-wakeup", "custom_BRIDGE", "custom-bridge",
		""
	};
	for (size_t i = 0; i < sizeof(badNames) / sizeof(badNames[0]); i++) {
		MockEvdevCase c;
		c.id = {0x1C, 0x0911, 0x1234, 0x0001};
		c.name = badNames[i];
		c.hasAbsX = true;
		c.hasAbsY = true;
		c.linkEv = "../../devices/platform/soc/e1000000.spi/input/input2/event2";
		Check(runCase(c, "event2", &reason) == 0, "T4: reject virtual/uinput/empty name");
	}

	/* Failed ioctls -> Fail-Closed */
	{
		MockEvdevCase c = xmBase;
		c.idFail = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 1, "T4: EVIOCGID failure Fail-Closed");
		c = xmBase;
		c.nameFail = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 4, "T4: EVIOCGNAME failure Fail-Closed");
		c = xmBase;
		c.physFail = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 8, "T4: EVIOCGPHYS failure Fail-Closed");
		c = xmBase;
		c.propFail = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 8, "T4: EVIOCGPROP failure Fail-Closed");
		c = xmBase;
		c.absFail = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 9, "T4: EVIOCGBIT failure Fail-Closed");
	}

	/* Truncated readlink -> immediate Fail-Closed */
	{
		MockEvdevCase c = xmBase;
		c.truncEv = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 6, "T4: truncated event readlink Fail-Closed");
		c = xmBase;
		c.truncDev = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 6, "T4: truncated device readlink Fail-Closed");
		c = xmBase;
		c.truncInp = true;
		Check(runCase(c, "event3", &reason) == 0 && reason == 6, "T4: truncated input readlink Fail-Closed");
	}

	/* Strict event[0-9]+ node name check */
	Check(dijun_vdi_sysfs_evdev_kind_for_test("/sys", "event3a", CbReadlink, &xmBase) == -1,
		"T4: non-strict event name rejected");
	Check(dijun_vdi_sysfs_evdev_kind_for_test("/sys", "../event3", CbReadlink, &xmBase) == -1,
		"T4: traversal event name rejected");

	/* Real filesystem symlink tree test: O_NOFOLLOW rejects symlink, S_ISCHR rejects regular file,
	 * and real ::readlink verifies 2-hop sysfs classification. */
	if (!tmpDir.empty()) {
		const std::string devDir = tmpDir + "/dev_input";
		const std::string sysDir = tmpDir + "/sys";
		const std::string clsDir = sysDir + "/class/input";
		(void)::mkdir(devDir.c_str(), 0700);
		(void)::mkdir(sysDir.c_str(), 0700);
		(void)::mkdir((sysDir + "/class").c_str(), 0700);
		(void)::mkdir(clsDir.c_str(), 0700);

		/* Regular file event0 -> rejected by S_ISCHR */
		const std::string regEv0 = devDir + "/event0";
		int rfd = ::open(regEv0.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
		if (rfd >= 0)
			(void)::close(rfd);
		/* Symlink event1 -> /dev/null -> rejected by O_NOFOLLOW */
		const std::string symEv1 = devDir + "/event1";
		Check(::symlink("/dev/null", symEv1.c_str()) == 0, "T4: create symlink event1");
		Check(dijun_vdi_open_touch_evdev_from_roots_for_test(devDir.c_str(), sysDir.c_str()) == -1,
			"T4: OpenTouchscreenInputFdFromRoots rejects regular file and symlink");

		/* Real sysfs 2-hop symlink readlink checks */
		Check(::symlink("../../devices/platform/soc/ts/input/input0/event0",
			(clsDir + "/event0").c_str()) == 0, "T4: symlink phys event0");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event0", nullptr, nullptr) == 1,
			"T4: real readlink classifies physical event0 == 1");

		const std::string ev3Dir = clsDir + "/event3";
		(void)::mkdir(ev3Dir.c_str(), 0700);
		Check(::symlink("../../input3", (ev3Dir + "/device").c_str()) == 0,
			"T4: symlink event3/device -> ../../input3");
		Check(::symlink("../../devices/virtual/input/input3",
			(clsDir + "/input3").c_str()) == 0,
			"T4: symlink input3 -> devices/virtual/input/input3");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event3", nullptr, nullptr) == 0,
			"T4: real 2-hop readlink classifies virtual event3 == 0");

		Check(::symlink("../../devices/virtual/misc/uinput/input9/event9",
			(clsDir + "/event9").c_str()) == 0, "T4: symlink uinput event9");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event9", nullptr, nullptr) == -3,
			"T4: real readlink classifies uinput event9 == -3");

		/* Non-input virtual devices (uhid / virtual/hid), fake_devices segment, trailing slash, hop2 truncation */
		Check(::symlink("../../devices/virtual/misc/uhid/0003:046D:4082.0001/input/input10/event10",
			(clsDir + "/event10").c_str()) == 0, "T4: symlink uhid event10");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event10", nullptr, nullptr) == -3,
			"T4: uhid virtual HID rejected as -3 (never whitelisted)");
		Check(::symlink("../../devices/virtual/hid/hid0/input/input11/event11",
			(clsDir + "/event11").c_str()) == 0, "T4: symlink virtual/hid event11");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event11", nullptr, nullptr) == -3,
			"T4: devices/virtual/hid rejected as -3 (never whitelisted)");
		Check(::symlink("../../fake_devices/soc/ts/event12",
			(clsDir + "/event12").c_str()) == 0, "T4: symlink fake_devices event12");
		Check(dijun_vdi_sysfs_evdev_kind_for_test(sysDir.c_str(), "event12", nullptr, nullptr) == -1,
			"T4: fake_devices substring without segment boundary fails closed (-1)");
		{
			MockEvdevCase c = xmBase;
			c.linkEv.clear();
			c.linkDev = "../../input3/";
			c.linkInp = "../../devices/virtual/input/input3";
			Check(runCase(c, "event3", &reason) == 1 && reason == 0,
				"T4: 2-hop trailing slash '../../input3/' still resolves Xiaomi wrapper");
		}
		{
			MockEvdevCase c;
			c.id = {0x1C, 0x0911, 0x1234, 0x0001};
			c.name = std::string(260u, 'A') + "_uinput";
			c.hasAbsX = true;
			c.hasAbsY = true;
			c.linkEv = "../../devices/platform/soc/e1000000.spi/input/input2/event2";
			Check(runCase(c, "event2", &reason) == 0 && reason == 4,
				"T4: overlong truncated EVIOCGNAME fails closed");
		}
		{
			auto rlHop2Trunc = [](const char *path, char *buf, size_t cap, void *) -> ssize_t {
				const char *t = std::strstr(path, "/event1/device")
					? "../../input12345678901234567890"
					: (std::strstr(path, "/event1") ? "../../devices/platform/soc/event1" : nullptr);
				if (!t) { errno = ENOENT; return -1; }
				size_t n = std::strlen(t);
				if (n > cap) n = cap;
				std::memcpy(buf, t, n);
				return static_cast<ssize_t>(n);
			};
			std::string longRoot(482u, 'a');
			longRoot[0] = '/';
			Check(dijun_vdi_sysfs_evdev_kind_for_test(longRoot.c_str(), "event1",
				rlHop2Trunc, nullptr) == -1,
				"T4: 2nd-hop snprintf truncation fails closed (-1)");
		}
	}

	Check(CountOpenFds() == fdBefore, "T4: fd_delta == 0");
}

static std::atomic<int> g_hdiFdDelta{0};

void RunT5SanitizeAndScaler()
{
	struct dijun_vdi v{};
	v.fb_width = 1440u;
	v.fb_height = 3200u;

	/* Exhaustive D4 dihedral off-screen clip check across all 12 OHOS transforms x 4 edges */
	const int sw = 120;
	const int sh = 80;
	const int edgeCases[4][2] = {
		{-16, 200},          /* left clip */
		{1440 - 60, 200},    /* right clip */
		{300, -12},          /* top clip */
		{300, 3200 - 50},    /* bottom clip */
	};
	for (int tf = 0; tf < 12; tf++) {
		const uint32_t drmRot = dijun_vdi_transform_to_drm_for_test(tf);
		Check(drmRot != 0u, "T5: valid DRM rot mask");
		const bool rot90 = ((drmRot & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u);
		const int origDw = rot90 ? sh : sw;
		const int origDh = rot90 ? sw : sh;

		for (int ec = 0; ec < 4; ec++) {
			const int dx = edgeCases[ec][0];
			const int dy = edgeCases[ec][1];

			/* Compute exact expected source bounding box of visible screen pixels */
			int minSx = sw, maxSx = -1, minSy = sh, maxSy = -1;
			for (int sy = 0; sy < sh; sy++) {
				for (int sx = 0; sx < sw; sx++) {
					int ox = 0, oy = 0;
					ApplyDrmTransformPixel(drmRot, sx, sy, sw, sh, ox, oy);
					const int px = dx + ox;
					const int py = dy + oy;
					if (px >= 0 && px < 1440 && py >= 0 && py < 3200) {
						if (sx < minSx) minSx = sx;
						if (sx > maxSx) maxSx = sx;
						if (sy < minSy) minSy = sy;
						if (sy > maxSy) maxSy = sy;
					}
				}
			}

			struct dijun_vdi_layer_commit lc{};
			lc.width = 400;
			lc.height = 400;
			lc.format = 12; /* RGBA_8888 */
			lc.src_x = 40;
			lc.src_y = 60;
			lc.src_w = sw;
			lc.src_h = sh;
			lc.dst_x = dx;
			lc.dst_y = dy;
			lc.dst_w = origDw;
			lc.dst_h = origDh;
			lc.rotation = drmRot;

			const int rc = dijun_vdi_sanitize_layer_rects(&v, &lc);
			const bool exact = (rc == 0 &&
				lc.src_x == 40 + minSx &&
				lc.src_y == 60 + minSy &&
				lc.src_w == (maxSx - minSx + 1) &&
				lc.src_h == (maxSy - minSy + 1));
			if (!exact) {
				std::fprintf(stderr,
					"D4 mismatch tf=%d drm=0x%x ec=%d got=(%d,%d,%d,%d) exp=(%d,%d,%d,%d)\n",
					tf, drmRot, ec, lc.src_x, lc.src_y, lc.src_w, lc.src_h,
					40 + minSx, 60 + minSy, maxSx - minSx + 1, maxSy - minSy + 1);
			}
			Check(exact, "T5: exact D4 off-screen source clip");
		}
	}

	/* rot90 YUV odd dst_w / dst_h returns -EINVAL instead of shrinking by 1px */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1080; lc.format = 24; /* NV12 */
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 719; lc.dst_h = 1280;
		lc.rotation = DRM_MODE_ROTATE_90;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == -EINVAL,
			"T5: rot90 YUV odd dst_w returns -EINVAL (no 1px shrink seam)");

		lc.dst_w = 720; lc.dst_h = 1279;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == -EINVAL,
			"T5: rot90 YUV odd dst_h returns -EINVAL (no 1px shrink seam)");
	}

	/* Unscaled 1:1 rot90 YUV avoids spurious 2px inset (keeps exact 1920x1080) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1080; lc.format = 24; /* NV12 */
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = 180; lc.dst_y = 640; lc.dst_w = 1080; lc.dst_h = 1920;
		lc.rotation = DRM_MODE_ROTATE_90;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
			lc.src_x == 0 && lc.src_y == 0 &&
			lc.src_w == 1920 && lc.src_h == 1080 &&
			lc.dst_w == 1080 && lc.dst_h == 1920,
			"T5: unscaled 1:1 rot90 YUV avoids spurious 2px inset");
	}

	/* Single-axis UPSCALE YUV (ratio==1.0, cutoff==1.0, phase0==[0,0,1024,0,0,0]): inset scaled axis only */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 960; lc.height = 720; lc.format = 24; /* NV12 */
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 960; lc.src_h = 720;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1280; lc.dst_h = 720;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
			lc.src_x == 2 && lc.src_w == 956 &&
			lc.src_y == 0 && lc.src_h == 720,
			"T5: single-axis X-upscaled YUV insets X only, preserves exact Y=720");
		struct dijun_dpu_2d_scaler_cfg sc{};
		Check(dijun_dpu_build_2d_scaler_cfg(lc.src_w, lc.src_h, lc.dst_w, lc.dst_h, &sc) == 0 &&
			sc.lanczos3_kernel.lanczos3_kernel_2_3[0] == 1024u &&
			sc.lanczos3_kernel.lanczos3_kernel_1_4[0] == 0 &&
			sc.lanczos3_kernel.lanczos3_kernel_0_5[0] == 0,
			"T5: single-axis upscale shared Lanczos3 phase 0 is exact Kronecker delta");
	}

	/* Single-axis DOWNSCALE YUV (ratio>1.0, cutoff<1.0): shared LUT phase 0 has 5 nonzero taps,
	 * so BOTH axes MUST inset 2px to shield against 1080->1088 decoder padding bleed! */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1088; lc.format = 24; /* NV12 with 8px decoder pad */
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1440; lc.dst_h = 1080;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
			lc.src_x == 2 && lc.src_w == 1916 &&
			lc.src_y == 2 && lc.src_h == 1076,
			"T5: single-axis X-downscaled YUV insets BOTH X & Y (shared band-limited LUT)");
		struct dijun_dpu_2d_scaler_cfg sc{};
		Check(dijun_dpu_build_2d_scaler_cfg(lc.src_w, lc.src_h, lc.dst_w, lc.dst_h, &sc) == 0 &&
			sc.lanczos3_kernel.lanczos3_kernel_2_3[0] < 1024u &&
			sc.lanczos3_kernel.lanczos3_kernel_1_4[0] != 0,
			"T5: single-axis downscale shared Lanczos3 phase 0 has nonzero neighbor taps");
	}

	/* Scaled 1920x1080 -> 1440x810 preserves mod03 contract (src_x=2,src_w=1916,src_y=2,src_h=1076) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1088; lc.format = 24; /* NV12 with 8px pad */
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = 0; lc.dst_y = 200; lc.dst_w = 1440; lc.dst_h = 810;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
			lc.src_x == 2 && lc.src_w == 1916 &&
			lc.src_y == 2 && lc.src_h == 1076,
			"T5: scaled 1920x1080->1440x810 preserves 2px inset src_h=1076");
	}

	/* Near-fullscreen 2px offset is NOT blindly clamped (no global hack!) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 3200; lc.format = 12;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1438; lc.src_h = 3200;
		lc.dst_x = 2; lc.dst_y = 0; lc.dst_w = 1438; lc.dst_h = 3200;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
			lc.dst_x == 2 && lc.dst_w == 1438,
			"T5: 2px near-fullscreen offset is NOT blindly clamped");
	}

	/* Lanczos3 phase 0 identity tap check (ratio <= 1.0) & constant-gain sum==1024 */
	{
		struct dijun_dpu_2d_scaler_cfg sc{};
		Check(dijun_dpu_build_2d_scaler_cfg(1080, 1920, 1440, 2560, &sc) == 0,
			"T5: build Lanczos3 upscale cfg ok");
		Check(sc.stripe_init_phase == 0u, "T5: stripe_init_phase == 0u (matches OS4 contract)");
		Check(sc.lanczos3_kernel.lanczos3_kernel_0_5[0] == 0 &&
			sc.lanczos3_kernel.lanczos3_kernel_1_4[0] == 0 &&
			sc.lanczos3_kernel.lanczos3_kernel_2_3[0] == 1024u,
			"T5: Lanczos3 phase-0 upscale tap[2]==1024 identity delta");
		bool allSum1024 = true;
		for (int i = 0; i <= 128; i++) {
			const int32_t s =
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_0_5[i]) +
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_1_4[i]) +
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_2_3[i]) +
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_2_3[128 - i]) +
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_1_4[128 - i]) +
				static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_0_5[128 - i]);
			if (s != 1024) {
				allSum1024 = false;
				break;
			}
		}
		Check(allSum1024, "T5: Lanczos3 6-tap sum == 1024 across all 129 phases");
	}
}

struct TsanStressCtx {
	std::string sockPath;
	std::atomic<int> sentOk{0};
};

void *TsanSanitizeAndEvdevWorker(void *arg)
{
	(void)arg;
	struct dijun_vdi v{};
	v.fb_width = 1440u;
	v.fb_height = 3200u;
	MockEvdevCase xm{};
	xm.id = {0x0000, 0x06C2, 0x0040, 0x0000};
	xm.name = "Xiaomi_Touch_Input_0";
	xm.phys = "Xiaomi_Touch_Device_0";
	xm.propDirect = true;
	xm.hasAbsX = true;
	xm.hasAbsY = true;
	xm.linkDev = "../../input3";
	xm.linkInp = "../../devices/virtual/input/input3";

	for (int i = 0; i < 300; i++) {
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1080; lc.format = (i & 1) ? 24 : 12;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = -10; lc.dst_y = 0; lc.dst_w = 1080; lc.dst_h = 1920;
		lc.rotation = dijun_vdi_transform_to_drm_for_test(i % 12);
		(void)dijun_vdi_sanitize_layer_rects(&v, &lc);

		int reason = -1;
		int ok = dijun_vdi_touch_evdev_should_accept_for_test(
			0, "/sys", "event3", CbGetId, CbGetName, CbGetPhys, CbGetProp, CbGetAbs,
			CbReadlink, &xm, &reason);
		if (ok != 1)
			Check(false, "T6: concurrent evdev accept failed");
	}
	return nullptr;
}

void *TsanIpcWorker(void *arg)
{
	auto *ctx = static_cast<TsanStressCtx *>(arg);
	for (int i = 0; i < 60; i++) {
		struct dijun_aod_ipc_msg msg{};
		msg.magic = DIJUN_AOD_IPC_MAGIC;
		msg.version = DIJUN_AOD_IPC_VERSION;
		if ((i % 3) == 0) {
			msg.cmd = DIJUN_AOD_CMD_TAP_WAKE;
			msg.dwell_ms = 5000u;
		} else if ((i % 3) == 1) {
			msg.cmd = DIJUN_AOD_CMD_FORCE_OFF;
			msg.force_off = 1u;
		} else {
			msg.cmd = DIJUN_AOD_CMD_FORCE_OFF;
			msg.force_off = 0u;
		}
		if (SendAodIpc(ctx->sockPath, msg))
			ctx->sentOk.fetch_add(1, std::memory_order_relaxed);
		dijun_vdi_ltpo_daily_step_for_test();
	}
	return nullptr;
}

void RunHdiAndTsan(const std::string &tmpDir)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_conf_present = 1;
	(void)std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_hw_bl=300\nmax_dwell_ms=60000\ndoze_mode=lbm\n");
	mock_set_now_ms(10000);
	dijun_vdi_set_max_hw_planes_override_for_test(8);

	Check(RegHotPlugCallback(OnHotplugNoop, nullptr) == 0, "HDI: RegHotPlugCallback");
	Check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "HDI: initial ON");
	const int fdBase = CountOpenFds();

	/* HDI mid-DOZE background step-down guard (RunLtpoDailyIdleStepdown) */
	Check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "HDI: OFF(3) enters GRAM AOD");
	uint32_t opr = 0u, flushes = 0u, gram = 0u;
	dijun_vdi_get_aod_stats_for_test(&opr, &flushes, &gram);
	Check(gram == 1u && flushes >= 1u, "HDI: GRAM AOD active before mid-DOZE disable");

	mock_set_smart_aod_conf("aod_enabled = 0\n");
	dijun_vdi_ltpo_daily_step_for_test();
	V1_4::PanelPowerStatus pstat = V1_4::PANEL_POWER_STATUS_ON;
	Check(GetPanelPowerStatus(0, pstat) == 0 && pstat == V1_4::PANEL_POWER_STATUS_OFF,
		"HDI: RunLtpoDailyIdleStepdown mid-DOZE blanks panel to true OFF");
	Check(g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"HDI: RunLtpoDailyIdleStepdown mid-DOZE resets BRI=0 & doze=0");
	mock_set_smart_aod_conf(nullptr);

	/* HDI PrepareDisplayLayers: rot90 YUV odd dst falls back to COMPOSITION_CLIENT
	 * and edge-diag-near-fs deduplicates and caps at 8 entries. */
	Check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "HDI: wake ON for layer prep");
	dijun_vdi_reset_edge_diag_for_test();

	uint32_t lid = 0u;
	LayerInfo yuvInfo{1920, 1080, V1_0::LAYER_TYPE_GRAPHIC, 12, V1_0::PIXEL_FMT_YCBCR_420_SP};
	Check(CreateLayer(0, yuvInfo, lid) == 0, "HDI: CreateLayer NV12");
	int yfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	BufferHandle ybh = MakeHandle(yfd, 1920, 1080, 1920, 24);
	ybh.size = 1920 * 1080 * 3 / 2;
	Check(SetLayerBuffer(0, lid, ybh, -1) == 0, "HDI: SetLayerBuffer NV12");
	Check(SetLayerCrop(0, lid, IRect{0, 0, 1920, 1080}) == 0, "HDI: SetLayerCrop NV12");
	Check(SetLayerRegion(0, lid, IRect{0, 0, 719, 1280}) == 0, "HDI: SetLayerRegion odd 719x1280");
	Check(SetLayerTransformMode(0, lid, V1_0::ROTATE_90) == 0, "HDI: SetLayerTransformMode ROTATE_90");
	bool needFlush = false;
	Check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		"HDI: rot90 YUV odd dst falls back to GPU COMPOSITION_CLIENT");
	Check(DestroyLayer(0, lid) == 0, "HDI: DestroyLayer NV12");
	(void)::close(yfd);

	/* edge-diag-near-fs dedup & cap at 8 */
	uint32_t rgbLid = 0u;
	LayerInfo rgbInfo{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};
	Check(CreateLayer(0, rgbInfo, rgbLid) == 0, "HDI: CreateLayer RGBA");
	int rfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	BufferHandle rbh = MakeHandle(rfd, 1440, 3200, 1440 * 4, 12);
	Check(SetLayerBuffer(0, rgbLid, rbh, -1) == 0, "HDI: SetLayerBuffer RGBA");
	Check(SetLayerCrop(0, rgbLid, IRect{0, 0, 1440, 3200}) == 0, "HDI: SetLayerCrop RGBA");

	/* Duplicate same rect 5 times -> counts once */
	Check(SetLayerRegion(0, rgbLid, IRect{1, 0, 1439, 3200}) == 0, "HDI: near-fs (1,0,1439,3200)");
	for (int rep = 0; rep < 5; rep++)
		(void)PrepareDisplayLayers(0, needFlush);
	Check(dijun_vdi_get_edge_diag_count_for_test() == 1u, "HDI: edge-diag-near-fs deduplicates");

	/* Exact fullscreen and far-from-fullscreen must NOT trigger */
	Check(SetLayerRegion(0, rgbLid, IRect{0, 0, 1440, 3200}) == 0, "HDI: exact fullscreen");
	(void)PrepareDisplayLayers(0, needFlush);
	Check(SetLayerRegion(0, rgbLid, IRect{100, 200, 800, 1000}) == 0, "HDI: floating window");
	(void)PrepareDisplayLayers(0, needFlush);
	Check(dijun_vdi_get_edge_diag_count_for_test() == 1u,
		"HDI: exact fullscreen & floating window do not spam edge-diag");

	/* 12 distinct near-fs rects -> strictly capped at 8 */
	const IRect distinctRects[12] = {
		{2, 0, 1438, 3200}, {0, 1, 1440, 3199}, {0, 2, 1440, 3198},
		{0, 0, 1439, 3200}, {0, 0, 1438, 3200}, {0, 0, 1440, 3199},
		{0, 0, 1440, 3198}, {1, 1, 1439, 3199}, {2, 1, 1438, 3199},
		{1, 2, 1439, 3198}, {2, 2, 1438, 3198}, {1, 0, 1438, 3200},
	};
	for (int i = 0; i < 12; i++) {
		Check(SetLayerRegion(0, rgbLid, distinctRects[i]) == 0, "HDI: set distinct near-fs");
		(void)PrepareDisplayLayers(0, needFlush);
	}
	Check(dijun_vdi_get_edge_diag_count_for_test() == 8u, "HDI: edge-diag-near-fs capped at 8");
	Check(DestroyLayer(0, rgbLid) == 0, "HDI: DestroyLayer RGBA");
	(void)::close(rfd);

	/* VirtualDisplay WB1 (864x1920 screenrec) near-fs 1px offset is also recorded by edge-diag */
	{
		dijun_vdi_reset_edge_diag_for_test();
		uint32_t vid = 0u;
		int32_t vfmt = 12;
		Check(CreateVirtualDisplay(864u, 1920u, vfmt, vid) == 0, "HDI: CreateVirtualDisplay 864x1920");
		uint32_t vlid = 0u;
		LayerInfo vinfo{864, 1920, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};
		Check(CreateLayer(vid, vinfo, vlid) == 0, "HDI: CreateLayer WB1");
		int vfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		BufferHandle vbh = MakeHandle(vfd, 864, 1920, 864 * 4, 12);
		Check(SetLayerBuffer(vid, vlid, vbh, -1) == 0, "HDI: SetLayerBuffer WB1");
		Check(SetLayerRegion(vid, vlid, IRect{1, 0, 863, 1920}) == 0, "HDI: WB1 near-fs (1,0,863,1920)");
		bool vnf = false;
		Check(PrepareDisplayLayers(vid, vnf) == 0, "HDI: PrepareDisplayLayers WB1");
		Check(dijun_vdi_get_edge_diag_count_for_test() == 1u,
			"HDI: edge-diag-near-fs captures WB1 virtual display (screenrec) offset");
		Check(DestroyLayer(vid, vlid) == 0, "HDI: DestroyLayer WB1");
		Check(DestroyVirtualDisplay(vid) == 0, "HDI: DestroyVirtualDisplay WB1");
		(void)::close(vfd);
	}

	/* Real AF_UNIX AOD IPC socket + T6 multi-threaded TSan stress */
	const std::string sockPath = tmpDir + "/a.sock";
	Check(sockPath.size() < sizeof(sockaddr_un::sun_path),
		"T6: socket path fits sockaddr_un::sun_path (<108B)");
	Check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
		"T6: bind AOD IPC socket in safe tmpdir");
	TsanStressCtx ctx;
	ctx.sockPath = sockPath;
	pthread_t t1, t2, t3;
	Check(pthread_create(&t1, nullptr, TsanSanitizeAndEvdevWorker, nullptr) == 0, "T6: spawn worker 1");
	Check(pthread_create(&t2, nullptr, TsanSanitizeAndEvdevWorker, nullptr) == 0, "T6: spawn worker 2");
	Check(pthread_create(&t3, nullptr, TsanIpcWorker, &ctx) == 0, "T6: spawn IPC worker");
	for (int i = 0; i < 30; i++) {
		(void)SetDisplayPowerStatus(0, (i & 1) ? V1_0::POWER_STATUS_ON :
			static_cast<V1_0::DispPowerStatus>(7));
		(void)SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF);
	}
	(void)pthread_join(t1, nullptr);
	(void)pthread_join(t2, nullptr);
	(void)pthread_join(t3, nullptr);
	Check(ctx.sentOk.load(std::memory_order_relaxed) == 60,
		"T6: all 60 AF_UNIX AOD IPC datagrams delivered");

	/* Mandatory BRI=0 teardown & release IPC socket before fd_delta check */
	Check(dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr) == 0, "T6: unbind AOD IPC socket");
	mock_set_smart_aod_conf("force_off=1\n");
	Check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "T6: final OFF teardown");
	Check(g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"T6: final teardown BRI=0 & doze=0");
	{
		std::vector<uint32_t> rl;
		std::vector<int32_t> rf;
		if (GetDisplayReleaseFence(0, rl, rf) == 0) {
			for (int32_t fd : rf)
				(void)dijun_sys_close(fd);
		}
	}

	const int fdEnd = CountOpenFds();
	g_hdiFdDelta.store(fdEnd - fdBase, std::memory_order_relaxed);
	Check(g_mock.close_calls == 0, "HDI: card0 never closed");
	Check(fdEnd == fdBase, "HDI: strict fd_delta == 0");
}

} // namespace

int main()
{
	const std::string tmpDir = MakeSafeTempDir();
	Check(!tmpDir.empty(), "setup: create safe temp dir outside /tmp and /dev/shm");

	RunT1AndT2CoreAod();
	RunT4EvdevFilter(tmpDir);
	RunT5SanitizeAndScaler();
	RunHdiAndTsan(tmpDir);

	if (!tmpDir.empty())
		RemoveTreeSmall(tmpDir);

	std::printf("%s: test_fix_r3_display_vdi_aod_and_edge checks=%d fails=%d fd_delta=%d\n",
		g_fails.load() == 0 ? "PASS" : "FAIL",
		g_checks.load(), g_fails.load(), g_hdiFdDelta.load(std::memory_order_relaxed));
	return g_fails.load() == 0 ? 0 : 1;
}

#endif /* R3_DUAL_CONF_VFS */
