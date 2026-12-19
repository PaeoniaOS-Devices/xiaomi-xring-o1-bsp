/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_22_bench_cpu_threads.c - Adversarial test for P1-22:
 *   Tracks pthread_create success per slot, joins ONLY slots that were actually
 *   created (never joining uninitialized handles or leaking live threads), and
 *   aggregates results across ALL n_threads slots (both threaded and inline).
 */
#define _GNU_SOURCE
#include "../src/dijun_bench_common.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int (*bench_thread_create_fn)(pthread_t *thread, const pthread_attr_t *attr,
                                      void *(*start_routine)(void *), void *arg);
typedef int (*bench_thread_join_fn)(pthread_t thread, void **retval);

extern uint64_t dijun_bench_cpu_test_int_pool(int n_threads, unsigned int iters,
                                              bench_thread_create_fn create_fn,
                                              bench_thread_join_fn join_fn,
                                              int *out_spawned, int *out_joined);
extern uint64_t dijun_bench_cpu_test_single_int(unsigned int iters);

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static unsigned int g_fail_mask = 0u;
static int g_call_idx = 0;
static pthread_t g_created_tids[10];
static int g_created_count = 0;
static int g_joined_mask = 0;
static int g_invalid_join_hits = 0;

static void reset_tracker(unsigned int fail_mask)
{
    g_fail_mask = fail_mask;
    g_call_idx = 0;
    g_created_count = 0;
    g_joined_mask = 0;
    g_invalid_join_hits = 0;
    memset(g_created_tids, 0, sizeof(g_created_tids));
}

static int mock_create(pthread_t *thread, const pthread_attr_t *attr,
                       void *(*start_routine)(void *), void *arg)
{
    int idx = g_call_idx++;
    if ((g_fail_mask & (1u << idx)) != 0u) {
        return EAGAIN;
    }
    int rc = pthread_create(thread, attr, start_routine, arg);
    if (rc == 0 && g_created_count < 10) {
        g_created_tids[g_created_count++] = *thread;
    }
    return rc;
}

static int mock_join(pthread_t thread, void **retval)
{
    int found = -1;
    for (int i = 0; i < g_created_count; i++) {
        if (pthread_equal(g_created_tids[i], thread) && ((g_joined_mask & (1 << i)) == 0)) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        g_invalid_join_hits++;
        return EINVAL;
    }
    g_joined_mask |= (1 << found);
    return pthread_join(thread, retval);
}

int main(void)
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    const unsigned int iters = 2000u;
    const uint64_t ref = dijun_bench_cpu_test_single_int(iters);
    EXPECT(ref != 0ULL, "reference int kernel sink is non-zero");

    int spawned = -1, joined = -1;
    uint64_t sink = 0ULL;

    /* Case 1: Slot 0 fails, slots 1/2/3 succeed (even n=4 -> XOR of 4 identical sinks == 0) */
    reset_tracker(1u << 0);
    sink = dijun_bench_cpu_test_int_pool(4, iters, mock_create, mock_join, &spawned, &joined);
    EXPECT(spawned == 3 && joined == 3, "Case 1 spawned==3 joined==3");
    EXPECT(g_invalid_join_hits == 0, "Case 1 zero invalid/uninitialized pthread_join");
    EXPECT(g_joined_mask == 0x7, "Case 1 all 3 created handles joined exactly once");
    EXPECT(sink == 0ULL, "Case 1 all 4 slots aggregated (even XOR == 0)");

    /* Case 2: Alternating slots 0, 2, 4 fail; slots 1, 3 succeed (odd n=5 -> XOR == ref) */
    reset_tracker((1u << 0) | (1u << 2) | (1u << 4));
    sink = dijun_bench_cpu_test_int_pool(5, iters, mock_create, mock_join, &spawned, &joined);
    EXPECT(spawned == 2 && joined == 2, "Case 2 spawned==2 joined==2");
    EXPECT(g_invalid_join_hits == 0, "Case 2 zero invalid pthread_join");
    EXPECT(g_joined_mask == 0x3, "Case 2 both created handles joined exactly once");
    EXPECT(sink == ref, "Case 2 all 5 slots aggregated (odd XOR == ref)");

    /* Case 3: All slots fail (n=3 -> inline fallback for all 3, XOR == ref) */
    reset_tracker(0x7u);
    sink = dijun_bench_cpu_test_int_pool(3, iters, mock_create, mock_join, &spawned, &joined);
    EXPECT(spawned == 0 && joined == 0, "Case 3 spawned==0 joined==0");
    EXPECT(g_invalid_join_hits == 0, "Case 3 zero invalid pthread_join");
    EXPECT(sink == ref, "Case 3 all 3 inline slots aggregated (odd XOR == ref)");

    /* Case 4: All slots succeed (n=4 -> XOR == 0) */
    reset_tracker(0u);
    sink = dijun_bench_cpu_test_int_pool(4, iters, mock_create, mock_join, &spawned, &joined);
    EXPECT(spawned == 4 && joined == 4, "Case 4 spawned==4 joined==4");
    EXPECT(g_invalid_join_hits == 0, "Case 4 zero invalid pthread_join");
    EXPECT(g_joined_mask == 0xF, "Case 4 all 4 created handles joined");
    EXPECT(sink == 0ULL, "Case 4 all 4 threaded slots aggregated");

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "fd_delta == 0");

    printf("test_histfix_p1_22_bench_cpu_threads: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
