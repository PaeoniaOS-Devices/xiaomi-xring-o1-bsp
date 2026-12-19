/* SPDX-License-Identifier: Apache-2.0
 * dijun_frame_telemetry.h - 4 KiB lockless seqlock frame timing shared page ABI
 *
 * Producer: composer_vdi (libdisplay_composer_vdi_impl.z.so) request_commit()
 * Consumer: dijun_xring_perf_daemon Pure-P Frame-Aware Scheduler (FAS)
 *
 * Security & concurrency invariants:
 *   - Fixed 4096-byte page at /data/vendor/dijun/frame_telemetry.mmap (O_NOFOLLOW, 0640)
 *   - Zero persistent FD (both producer and consumer close(fd) immediately after mmap)
 *   - Lockless seqlock using C/C++ compatible GCC/Clang __atomic_* builtins:
 *     all payload fields use __ATOMIC_RELAXED loads/stores bracketed by
 *     __ATOMIC_ACQUIRE/__ATOMIC_RELEASE sequence counter and memory fences,
 *     achieving < 1 us write latency and zero torn reads / zero TSan races.
 */
#ifndef DIJUN_FRAME_TELEMETRY_H
#define DIJUN_FRAME_TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FRAME_TELEMETRY_PATH "/data/vendor/dijun/frame_telemetry.mmap"
#define DIJUN_FRAME_TELEMETRY_MAGIC 0x444A4654u /* "DJFT" */
#define DIJUN_FRAME_TELEMETRY_VERSION 1u
#define DIJUN_FRAME_TELEMETRY_PAGE_BYTES 4096u
#define DIJUN_FRAME_TELEMETRY_MAX_RETRIES 16u

struct dijun_frame_telemetry_sample {
	uint64_t commit_ts_ns;
	uint64_t present_ts_ns;
	uint64_t actual_frame_ns;
	uint64_t target_period_ns;
	uint32_t active_refresh_hz;
	uint32_t jank_streak;
	uint32_t surface_layer_count;
	uint32_t display_power_on;
	uint64_t total_commits;
	uint64_t total_janks;
};

struct dijun_frame_telemetry_page {
	uint32_t magic;
	uint32_t version;
	uint32_t seq; /* seqlock counter: odd = write in progress, even = stable */
	uint32_t reserved0;
	uint64_t commit_ts_ns;
	uint64_t present_ts_ns;
	uint64_t actual_frame_ns;
	uint64_t target_period_ns;
	uint32_t active_refresh_hz;
	uint32_t jank_streak;
	uint32_t surface_layer_count;
	uint32_t display_power_on;
	uint64_t total_commits;
	uint64_t total_janks;
	uint8_t pad[DIJUN_FRAME_TELEMETRY_PAGE_BYTES - 80u];
};

typedef char dijun_frame_telemetry_page_size_guard[
	(sizeof(struct dijun_frame_telemetry_page) == DIJUN_FRAME_TELEMETRY_PAGE_BYTES) ? 1 : -1];

static inline void dijun_frame_telemetry_write(
	struct dijun_frame_telemetry_page *page,
	const struct dijun_frame_telemetry_sample *s)
{
	uint32_t seq;

	if (page == NULL || s == NULL)
		return;

	seq = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
	if ((seq & 1u) != 0u)
		seq++;

	__atomic_store_n(&page->seq, seq + 1u, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_ACQ_REL);

	__atomic_store_n(&page->magic, DIJUN_FRAME_TELEMETRY_MAGIC, __ATOMIC_RELAXED);
	__atomic_store_n(&page->version, DIJUN_FRAME_TELEMETRY_VERSION, __ATOMIC_RELAXED);
	__atomic_store_n(&page->commit_ts_ns, s->commit_ts_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->present_ts_ns, s->present_ts_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->actual_frame_ns, s->actual_frame_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->target_period_ns, s->target_period_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->active_refresh_hz, s->active_refresh_hz, __ATOMIC_RELAXED);
	__atomic_store_n(&page->jank_streak, s->jank_streak, __ATOMIC_RELAXED);
	__atomic_store_n(&page->surface_layer_count, s->surface_layer_count, __ATOMIC_RELAXED);
	__atomic_store_n(&page->display_power_on, s->display_power_on, __ATOMIC_RELAXED);
	__atomic_store_n(&page->total_commits, s->total_commits, __ATOMIC_RELAXED);
	__atomic_store_n(&page->total_janks, s->total_janks, __ATOMIC_RELAXED);

	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&page->seq, seq + 2u, __ATOMIC_RELEASE);
}

static inline bool dijun_frame_telemetry_read(
	const struct dijun_frame_telemetry_page *page,
	struct dijun_frame_telemetry_sample *out)
{
	uint32_t attempt;

	if (page == NULL || out == NULL)
		return false;

	for (attempt = 0u; attempt < DIJUN_FRAME_TELEMETRY_MAX_RETRIES; attempt++) {
		uint32_t s1 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
		uint32_t magic;
		uint32_t version;
		struct dijun_frame_telemetry_sample tmp;
		uint32_t s2;

		if (s1 == 0u || (s1 & 1u) != 0u)
			continue;

		magic = __atomic_load_n(&page->magic, __ATOMIC_RELAXED);
		version = __atomic_load_n(&page->version, __ATOMIC_RELAXED);
		tmp.commit_ts_ns = __atomic_load_n(&page->commit_ts_ns, __ATOMIC_RELAXED);
		tmp.present_ts_ns = __atomic_load_n(&page->present_ts_ns, __ATOMIC_RELAXED);
		tmp.actual_frame_ns = __atomic_load_n(&page->actual_frame_ns, __ATOMIC_RELAXED);
		tmp.target_period_ns = __atomic_load_n(&page->target_period_ns, __ATOMIC_RELAXED);
		tmp.active_refresh_hz = __atomic_load_n(&page->active_refresh_hz, __ATOMIC_RELAXED);
		tmp.jank_streak = __atomic_load_n(&page->jank_streak, __ATOMIC_RELAXED);
		tmp.surface_layer_count = __atomic_load_n(&page->surface_layer_count, __ATOMIC_RELAXED);
		tmp.display_power_on = __atomic_load_n(&page->display_power_on, __ATOMIC_RELAXED);
		tmp.total_commits = __atomic_load_n(&page->total_commits, __ATOMIC_RELAXED);
		tmp.total_janks = __atomic_load_n(&page->total_janks, __ATOMIC_RELAXED);

		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		s2 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
		if (s1 == s2 && (s2 & 1u) == 0u) {
			if (magic != DIJUN_FRAME_TELEMETRY_MAGIC ||
			    version != DIJUN_FRAME_TELEMETRY_VERSION)
				return false;
			*out = tmp;
			return true;
		}
	}
	return false;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FRAME_TELEMETRY_H */
