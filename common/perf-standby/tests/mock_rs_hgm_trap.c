/* SPDX-License-Identifier: Apache-2.0
 * mock_rs_hgm_trap.c - Host shared library simulating OHOS librender_service_client.z.so
 * and the libhitracechain.so dangling-hook crash if dlclose() is ever invoked.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    int32_t current_mode;
    int32_t fail_mode;
    int     return_null_inst;
    uint64_t set_calls;
    uint64_t get_calls;
} mock_rs_state_t;

static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static mock_rs_state_t g_mock = {
    .current_mode = 0,
    .fail_mode = -999,
    .return_null_inst = 0,
    .set_calls = 0ULL,
    .get_calls = 0ULL,
};
static int g_dummy_instance = 0x52534946;

static void record_lifecycle_event(const char *ev) {
    const char *p = getenv("DIJUN_MOCK_RS_LOG");
    if (!p || !p[0]) return;
    FILE *fp = fopen(p, "a");
    if (!fp) return;
    fprintf(fp, "%s\n", ev);
    fclose(fp);
}

__attribute__((constructor))
static void mock_rs_ctor(void) {
    /* If a previous dlclose() ever ran our destructor, simulate the real
     * libhitracechain.so dangling hook SIGSEGV on the very next dlopen(). */
    const char *p = getenv("DIJUN_MOCK_RS_LOG");
    if (p && p[0]) {
        FILE *fp = fopen(p, "r");
        if (fp) {
            char line[64];
            while (fgets(line, sizeof(line), fp)) {
                if (line[0] == 'D' && line[1] == 'T' && line[2] == 'O' && line[3] == 'R') {
                    fclose(fp);
                    raise(SIGSEGV);
                }
            }
            fclose(fp);
        }
    }
    record_lifecycle_event("CTOR");
}

__attribute__((destructor))
static void mock_rs_dtor(void) {
    record_lifecycle_event("DTOR");
}

/* Exact Itanium C++ ABI mangled symbols expected by dijun_xring_perf_daemon.c */
void *_ZN4OHOS5Rosen12RSInterfaces11GetInstanceEv(void) {
    pthread_mutex_lock(&g_mock_mu);
    int ret_null = g_mock.return_null_inst;
    pthread_mutex_unlock(&g_mock_mu);
    return ret_null ? NULL : (void *)&g_dummy_instance;
}

void _ZN4OHOS5Rosen12RSInterfaces18SetRefreshRateModeEi(void *self, int32_t mode) {
    if (!self) return;
    pthread_mutex_lock(&g_mock_mu);
    g_mock.set_calls++;
    if (mode != g_mock.fail_mode) {
        g_mock.current_mode = mode;
    }
    pthread_mutex_unlock(&g_mock_mu);
}

int32_t _ZN4OHOS5Rosen12RSInterfaces25GetCurrentRefreshRateModeEv(void *self) {
    if (!self) return -1;
    pthread_mutex_lock(&g_mock_mu);
    g_mock.get_calls++;
    int32_t v = g_mock.current_mode;
    pthread_mutex_unlock(&g_mock_mu);
    return v;
}

void mock_rs_set_behavior(int return_null_inst, int32_t fail_mode) {
    pthread_mutex_lock(&g_mock_mu);
    g_mock.return_null_inst = return_null_inst;
    g_mock.fail_mode = fail_mode;
    pthread_mutex_unlock(&g_mock_mu);
}

void mock_rs_get_stats(uint64_t *out_set_calls, uint64_t *out_get_calls, int32_t *out_mode) {
    pthread_mutex_lock(&g_mock_mu);
    if (out_set_calls) *out_set_calls = g_mock.set_calls;
    if (out_get_calls) *out_get_calls = g_mock.get_calls;
    if (out_mode) *out_mode = g_mock.current_mode;
    pthread_mutex_unlock(&g_mock_mu);
}
