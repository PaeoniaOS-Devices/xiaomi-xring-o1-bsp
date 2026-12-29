/* SPDX-License-Identifier: Apache-2.0
 * dijun_fod_early_preon.h - Zero-AVC shared-page futex channel for FOD auth_succeeded -> early PRE_ON
 *
 * Security & SELinux Invariants (verified against policy.31 597cf391 & developer_policy 005c0ea1):
 *   - NEW_CIL_RULES = 0: Uses /data/vendor/dijun/fod_early_preon.mmap (dijun_sidecar_data_file).
 *   - Producer: dijun_fp_sidecar_bridge (u:r:dijun_sidecar_fp:s0, uid=0) opens O_RDWR|O_CREAT|0644
 *     (only root writable; non-root processes cannot spoof early PRE_ON) and publishes an
 *     even/odd seqlock + SYS_futex(FUTEX_WAKE) ONLY after verified auth_succeeded.
 *   - Consumer: composer_host (u:r:composer_host:s0) opens STRICTLY O_RDONLY|O_NOFOLLOW|O_CLOEXEC
 *     and maps PROT_READ|MAP_SHARED + SYS_futex(FUTEX_WAIT) (0 Hz idle wakeups, zero write perms).
 *   - Zero chmod/chown/fchmod/fchown/lchown/abort/exit/assert; single source of truth shared by
 *     both display-vdi and fingerprint-vdi.
 */
#ifndef DIJUN_FOD_EARLY_PREON_H
#define DIJUN_FOD_EARLY_PREON_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FOD_EARLY_PREON_MAGIC          0x4F504644u /* 'DFPO' */
#define DIJUN_FOD_EARLY_PREON_VERSION        1u
#define DIJUN_FOD_EARLY_PREON_PATH           "/data/vendor/dijun/fod_early_preon.mmap"
#define DIJUN_FOD_EARLY_PREON_ENV_PATH       "DIJUN_FOD_EARLY_PREON_PATH"
#define DIJUN_FOD_EARLY_PREON_PAGE_BYTES     4096u
#define DIJUN_FOD_EARLY_PREON_MAX_AGE_NS     500000000ULL /* 500 ms freshness cap */
#define DIJUN_FOD_EARLY_PREON_TTL_MS         1500u        /* 1500 ms anti-ghost-on hard TTL */
#define DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK       0x01u
#define DIJUN_FOD_EARLY_PREON_SPECULATIVE_TTL_MS 450u /* 450 ms speculative hard TTL */
#define DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE   0x02u
#define DIJUN_FOD_EARLY_PREON_FLAG_CANCEL        0x04u
#define DIJUN_FOD_EARLY_PREON_FLAGS_VALID_MASK   (DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK | \
	DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE | DIJUN_FOD_EARLY_PREON_FLAG_CANCEL)

struct dijun_fod_early_preon_page {
	uint32_t magic;
	uint32_t version;
	uint32_t seq;          /* even = quiescent/stable, odd = publishing; futex word */
	uint32_t flags;
	uint64_t auth_mono_ns; /* CLOCK_MONOTONIC ns when auth_succeeded verified */
	uint64_t schedule_id;
	uint32_t auth_count;
	uint32_t reserved0;
	uint8_t  pad[DIJUN_FOD_EARLY_PREON_PAGE_BYTES - 40u];
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_fod_early_preon_page) == DIJUN_FOD_EARLY_PREON_PAGE_BYTES,
	"dijun_fod_early_preon_page must be exactly 4096 bytes");
static_assert(offsetof(struct dijun_fod_early_preon_page, seq) == 8u,
	"seq must be 4B aligned at offset 8");
#else
_Static_assert(sizeof(struct dijun_fod_early_preon_page) == DIJUN_FOD_EARLY_PREON_PAGE_BYTES,
	"dijun_fod_early_preon_page must be exactly 4096 bytes");
_Static_assert(offsetof(struct dijun_fod_early_preon_page, seq) == 8u,
	"seq must be 4B aligned at offset 8");
#endif

struct dijun_fod_early_preon_snap {
	uint32_t seq;
	uint32_t flags;
	uint64_t auth_mono_ns;
	uint64_t schedule_id;
	uint32_t auth_count;
};

static inline uint64_t dijun_fod_early_preon_now_mono_ns(void)
{
	struct timespec ts;

	ts.tv_sec = 0;
	ts.tv_nsec = 0;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0ULL;
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline const char *dijun_fod_early_preon_resolve_path(const char *override_path,
	int allow_default)
{
	const char *envp;

	if (override_path != NULL && override_path[0] == '/')
		return override_path;
	envp = getenv(DIJUN_FOD_EARLY_PREON_ENV_PATH);
	if (envp != NULL && envp[0] == '/')
		return envp;
	return allow_default ? DIJUN_FOD_EARLY_PREON_PATH : NULL;
}

/* Producer (dijun_fp_sidecar_bridge): opens or creates regular 4096B file with 0644 mode
 * (zero chmod/chown/fchmod/fchown), preserving existing inode across restarts. */
static inline struct dijun_fod_early_preon_page *dijun_fod_early_preon_open_rw(const char *path)
{
	int fd;
	struct stat st;
	void *mapped;
	struct dijun_fod_early_preon_page *page;

	if (path == NULL || path[0] != '/')
		return NULL;
	fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1u ||
	    (st.st_mode & 0777) != 0644) {
		struct stat lst;

		(void)close(fd);
		/* Self-heal pre-existing regular file with non-0644 mode (e.g., stale 0600
		 * from an earlier umask race) by atomic unlink + O_CREAT|O_EXCL under caller's
		 * umask(0022), with ZERO chmod/fchmod. Never unlink symlinks or non-regulars. */
		if (lstat(path, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_nlink != 1u ||
		    (lst.st_mode & 0777) == 0644)
			return NULL;
		if (unlink(path) != 0)
			return NULL;
		fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (fd < 0)
			return NULL;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1u ||
		    (st.st_mode & 0777) != 0644) {
			(void)close(fd);
			return NULL;
		}
	}
	if ((uint64_t)st.st_size != (uint64_t)DIJUN_FOD_EARLY_PREON_PAGE_BYTES) {
		if (ftruncate(fd, (off_t)DIJUN_FOD_EARLY_PREON_PAGE_BYTES) != 0) {
			(void)close(fd);
			return NULL;
		}
	}
	mapped = mmap(NULL, DIJUN_FOD_EARLY_PREON_PAGE_BYTES,
		PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	(void)close(fd);
	if (mapped == MAP_FAILED)
		return NULL;
	page = (struct dijun_fod_early_preon_page *)mapped;
	if (__atomic_load_n(&page->magic, __ATOMIC_RELAXED) != DIJUN_FOD_EARLY_PREON_MAGIC ||
	    __atomic_load_n(&page->version, __ATOMIC_RELAXED) != DIJUN_FOD_EARLY_PREON_VERSION) {
		__atomic_store_n(&page->magic, DIJUN_FOD_EARLY_PREON_MAGIC, __ATOMIC_RELAXED);
		__atomic_store_n(&page->version, DIJUN_FOD_EARLY_PREON_VERSION, __ATOMIC_RELAXED);
	}
	/* Unconditionally repair an odd seqlock left by a prior producer crash mid-publish
	 * (even when magic/version were already valid): clear payload fields and emit a
	 * release fence BEFORE advancing seq to even + FUTEX_WAKE, so a restarting producer
	 * NEVER causes a sleeping consumer to fire a spurious early PRE_ON on fresh
	 * residual FLAG_AUTH_OK / auth_mono_ns left by the crashed publish. */
	if ((__atomic_load_n(&page->seq, __ATOMIC_RELAXED) & 1u) != 0u) {
		uint32_t cur_odd = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
		uint32_t next_even = cur_odd + 1u;

		if (next_even == 0u)
			next_even = 2u;
		__atomic_thread_fence(__ATOMIC_ACQ_REL);
		__atomic_store_n(&page->flags, 0u, __ATOMIC_RELAXED);
		__atomic_store_n(&page->auth_mono_ns, 0ULL, __ATOMIC_RELAXED);
		__atomic_store_n(&page->schedule_id, 0ULL, __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_RELEASE);
		__atomic_store_n(&page->seq, next_even, __ATOMIC_RELEASE);
		(void)syscall(SYS_futex, &page->seq, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
	}
	return page;
}

/* Consumer (composer_host): strictly read-only open + PROT_READ MAP_SHARED mapping. */
static inline const struct dijun_fod_early_preon_page *dijun_fod_early_preon_open_ro(const char *path)
{
	int fd;
	struct stat st;
	void *mapped;

	if (path == NULL || path[0] != '/')
		return NULL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1u ||
	    (st.st_mode & 0777) != 0644 ||
	    (uint64_t)st.st_size != (uint64_t)DIJUN_FOD_EARLY_PREON_PAGE_BYTES) {
		(void)close(fd);
		return NULL;
	}
	mapped = mmap(NULL, DIJUN_FOD_EARLY_PREON_PAGE_BYTES,
		PROT_READ, MAP_SHARED, fd, 0);
	(void)close(fd);
	if (mapped == MAP_FAILED)
		return NULL;
	return (const struct dijun_fod_early_preon_page *)mapped;
}

static inline void dijun_fod_early_preon_close(const struct dijun_fod_early_preon_page *page)
{
	if (page != NULL)
		(void)munmap((void *)(uintptr_t)page, DIJUN_FOD_EARLY_PREON_PAGE_BYTES);
}

/* Producer publish: even -> odd -> atomic field writes -> even + FUTEX_WAKE (zero blocking). */
static inline int dijun_fod_early_preon_publish_ex(struct dijun_fod_early_preon_page *page,
	uint64_t schedule_id, uint64_t auth_mono_ns, uint32_t flags)
{
	uint32_t cur_seq;
	uint32_t odd_seq;
	uint32_t even_seq;
	uint32_t cnt;

	if (page == NULL || (flags & DIJUN_FOD_EARLY_PREON_FLAGS_VALID_MASK) == 0u ||
	    (flags & ~DIJUN_FOD_EARLY_PREON_FLAGS_VALID_MASK) != 0u)
		return -EINVAL;
	if (auth_mono_ns == 0ULL)
		auth_mono_ns = dijun_fod_early_preon_now_mono_ns();
	cur_seq = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
	odd_seq = (cur_seq & 1u) != 0u ? cur_seq : (cur_seq + 1u);
	even_seq = odd_seq + 1u;
	if (even_seq == 0u)
		even_seq = 2u;

	/* ARM64 weak memory-order seqlock writer protocol:
	 *   1) Store odd seq (relaxed) + full acq_rel fence (dmb ish) so NO payload store can
	 *      hoist before seq becomes odd.
	 *   2) Store payload fields (relaxed).
	 *   3) Store even seq (release / stlr) so NO payload store can sink after seq becomes even. */
	__atomic_store_n(&page->seq, odd_seq, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_ACQ_REL);
	__atomic_store_n(&page->magic, DIJUN_FOD_EARLY_PREON_MAGIC, __ATOMIC_RELAXED);
	__atomic_store_n(&page->version, DIJUN_FOD_EARLY_PREON_VERSION, __ATOMIC_RELAXED);
	__atomic_store_n(&page->flags, flags, __ATOMIC_RELAXED);
	__atomic_store_n(&page->auth_mono_ns, auth_mono_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->schedule_id, schedule_id, __ATOMIC_RELAXED);
	if ((flags & DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK) != 0u) {
		cnt = __atomic_load_n(&page->auth_count, __ATOMIC_RELAXED) + 1u;
		__atomic_store_n(&page->auth_count, cnt, __ATOMIC_RELAXED);
	}
	__atomic_store_n(&page->seq, even_seq, __ATOMIC_RELEASE);

	(void)syscall(SYS_futex, &page->seq, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
	return 0;
}

static inline int dijun_fod_early_preon_publish(struct dijun_fod_early_preon_page *page,
	uint64_t schedule_id, uint64_t auth_mono_ns)
{
	return dijun_fod_early_preon_publish_ex(page, schedule_id, auth_mono_ns,
		DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK);
}

/* Consumer lockless seqlock snapshot read with explicit state distinction (TSan-clean):
 *   return  1     : valid even snapshot written to *out (*out_obs_seq = out->seq)
 *   return  0     : stable even page with seq==0 or invalid magic/ver/flags (*out_obs_seq = s1)
 *   return -EAGAIN: transient odd or torn seqlock across retries (*out_obs_seq = observed odd
 *                   seq or pre-tear s1; NEVER a fresh post-loop even seq so FUTEX_WAIT cannot
 *                   drop an odd->even publish transition) */
static inline int dijun_fod_early_preon_read_snapshot_state(
	const struct dijun_fod_early_preon_page *page,
	struct dijun_fod_early_preon_snap *out,
	uint32_t *out_obs_seq)
{
	int attempt;
	uint32_t last_obs = 0u;

	if (out_obs_seq != NULL)
		*out_obs_seq = 0u;
	if (page == NULL || out == NULL)
		return 0;
	for (attempt = 0; attempt < 8; attempt++) {
		uint32_t s1 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
		uint32_t magic;
		uint32_t ver;
		uint32_t flags;
		uint64_t ts_ns;
		uint64_t sched;
		uint32_t cnt;
		uint32_t s2;

		if (s1 == 0u) {
			if (out_obs_seq != NULL)
				*out_obs_seq = 0u;
			return 0;
		}
		if ((s1 & 1u) != 0u) {
			last_obs = s1;
			continue;
		}
		magic = __atomic_load_n(&page->magic, __ATOMIC_RELAXED);
		ver = __atomic_load_n(&page->version, __ATOMIC_RELAXED);
		flags = __atomic_load_n(&page->flags, __ATOMIC_RELAXED);
		ts_ns = __atomic_load_n(&page->auth_mono_ns, __ATOMIC_RELAXED);
		sched = __atomic_load_n(&page->schedule_id, __ATOMIC_RELAXED);
		cnt = __atomic_load_n(&page->auth_count, __ATOMIC_RELAXED);
		/* ARM64 seqlock reader fence (dmb ishld) prevents any payload load above from
		 * reordering after the closing seq load s2. */
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		s2 = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
		if (s1 != s2) {
			last_obs = ((s2 & 1u) != 0u) ? s2 : s1;
			continue;
		}
		if (out_obs_seq != NULL)
			*out_obs_seq = s1;
		if (magic != DIJUN_FOD_EARLY_PREON_MAGIC ||
		    ver != DIJUN_FOD_EARLY_PREON_VERSION ||
		    (flags & DIJUN_FOD_EARLY_PREON_FLAGS_VALID_MASK) == 0u ||
		    (flags & ~DIJUN_FOD_EARLY_PREON_FLAGS_VALID_MASK) != 0u)
			return 0;
		out->seq = s1;
		out->flags = flags;
		out->auth_mono_ns = ts_ns;
		out->schedule_id = sched;
		out->auth_count = cnt;
		return 1;
	}
	if (out_obs_seq != NULL)
		*out_obs_seq = last_obs;
	return -EAGAIN;
}

/* Consumer lockless seqlock snapshot read (TSan-clean: all shared-page reads are atomic). */
static inline int dijun_fod_early_preon_read_snapshot(
	const struct dijun_fod_early_preon_page *page,
	struct dijun_fod_early_preon_snap *out)
{
	return dijun_fod_early_preon_read_snapshot_state(page, out, NULL) == 1 ? 1 : 0;
}

static inline int dijun_fod_early_preon_is_fresh(uint64_t auth_mono_ns, uint64_t now_mono_ns)
{
	if (auth_mono_ns == 0ULL || now_mono_ns < auth_mono_ns)
		return 0;
	return (now_mono_ns - auth_mono_ns) <= DIJUN_FOD_EARLY_PREON_MAX_AGE_NS ? 1 : 0;
}

/* Consumer futex wait on PROT_READ shared page (0 Hz idle; wakes on producer or self FUTEX_WAKE). */
static inline int dijun_fod_early_preon_wait(const struct dijun_fod_early_preon_page *page,
	uint32_t expected_seq, const struct timespec *rel_timeout)
{
	long rc;

	if (page == NULL)
		return -EINVAL;
	rc = syscall(SYS_futex, (uint32_t *)(uintptr_t)&page->seq,
		FUTEX_WAIT, expected_seq, rel_timeout, NULL, 0);
	if (rc == 0)
		return 0;
	return -errno;
}

/* Wake waiter(s) on the shared page (safe even on PROT_READ mapping for clean shutdown). */
static inline void dijun_fod_early_preon_wake(const struct dijun_fod_early_preon_page *page)
{
	if (page != NULL)
		(void)syscall(SYS_futex, (uint32_t *)(uintptr_t)&page->seq,
			FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FOD_EARLY_PREON_H */
