/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_socperf_forward.c -- Ultra-lightweight native SocPerf <inf> plugin
 * (libdijun_socperf_forward.z.so -> /sys_prod/lib64/libdijun_socperf_forward.z.so).
 *
 * Strict architectural invariants:
 *   1. ZERO hardware sysfs / devfreq / cgroup / proc writes.
 *      Single hardware write authority belongs exclusively to
 *      dijun_xring_perf_daemon + dijun_xring_thermd.
 *   2. ZERO blocking calls, ZERO sleeps, ZERO retry loops:
 *      AF_UNIX SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC + sendto(MSG_DONTWAIT|MSG_NOSIGNAL).
 *   3. Token-bucket flood rate-limiting + 15ms duplicate-payload suppression +
 *      emergency bypass lane for scenario switches and full-release resets.
 *   4. Silent exponential backoff (50ms -> 1000ms) when perf_daemon is offline or
 *      restarting; instant self-recovery once perf_daemon rebinds.
 *   5. Pure C11 with DT_NEEDED == ["libc.so"], zero libc++ / abort / emutls / fchmod.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_socperf_proto.h"

#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define FWD_RATE_SCALE          1000LL
#define FWD_BUCKET_BURST_FP     (16LL * FWD_RATE_SCALE)  /* 16-packet burst */
#define FWD_REFILL_PER_MS_FP    120LL                    /* 120 packets / sec */
#define FWD_EMG_MIN_GAP_MS      20ULL                    /* Emergency lane for reset/scenario */
#define FWD_DEDUP_WINDOW_MS     15ULL                    /* Suppress identical bursts within 15ms */
#define FWD_BACKOFF_MIN_MS      50ULL
#define FWD_BACKOFF_MAX_MS      1000ULL
#define FWD_MAX_VECTOR_ELEMS    512U

typedef struct {
    uint64_t calls_data;
    uint64_t calls_scenario;
    uint64_t sent_ok;
    uint64_t dropped_invalid;
    uint64_t dropped_ratelimit;
    uint64_t dropped_dedup;
    uint64_t dropped_backoff;
    uint64_t dropped_send_err;
    uint64_t send_eagain;
    uint64_t send_offline;
} dijun_socperf_fwd_stats_t;

static pthread_rwlock_t g_fd_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static int g_sock_fd = -1;
static char g_sock_name[DIJUN_SOCPERF_SOCK_NAME_MAX] = DIJUN_SOCPERF_SOCK_NAME;

static pthread_mutex_t g_state_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_seq = 0U;
static int64_t g_tokens_fp = FWD_BUCKET_BURST_FP;
static uint64_t g_last_refill_ms = 0ULL;
static uint64_t g_last_emg_ms = 0ULL;
static uint64_t g_backoff_until_ms = 0ULL;
static uint64_t g_backoff_cur_ms = 0ULL;
static uint32_t g_last_batch_sig = 0U;
static uint64_t g_last_batch_ms = 0ULL;
static dijun_socperf_fwd_stats_t g_stats;

static uint64_t fwd_mono_ms(void)
{
    struct timespec ts = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 1ULL;
    }
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    return ms > 0ULL ? ms : 1ULL;
}

static int64_t fwd_realtime_ms(void)
{
    struct timespec ts = { 0, 0 };
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static bool fwd_is_high_priority_res(int32_t res_id)
{
    switch (res_id) {
    case DIJUN_SP_RES_LIT_CPU_MIN:
    case DIJUN_SP_RES_MID_CPU_MIN:
    case DIJUN_SP_RES_BIG_CPU_MIN:
    case DIJUN_SP_RES_BIG2_CPU_MIN:
    case DIJUN_SP_RES_GPU_MIN:
    case DIJUN_SP_RES_DDR_MIN:
    case DIJUN_SP_RES_L3C_MIN:
    case DIJUN_SP_RES_NPU_MIN:
    case DIJUN_SP_RES_IPA_POWER:
    case DIJUN_SP_RES_UCLAMP_FG:
    case DIJUN_SP_RES_UCLAMP_TOP_APP:
    case DIJUN_SP_RES_UCLAMP_GRAPHIC:
    case DIJUN_SP_RES_UCLAMP_BOOST:
    case DIJUN_SP_RES_UCLAMP_SELF_RENDER:
    case DIJUN_SP_RES_UCLAMP_GFX_HIGH:
    case DIJUN_SP_RES_UCLAMP_GFX_NORMAL:
    case DIJUN_SP_RES_UCLAMP_FG_CUST:
    case DIJUN_SP_RES_UCLAMP_TOP_APP_CUST:
    case DIJUN_SP_RES_UCLAMP_GRAPHIC_CUST:
    case DIJUN_SP_RES_UCLAMP_BOOST_CUST:
    case DIJUN_SP_RES_UCLAMP_VIP_CUST:
    case DIJUN_SP_RES_UCLAMP_SELF_RENDER_CUST:
    case DIJUN_SP_RES_UCLAMP_GFX_HIGH_CUST:
    case DIJUN_SP_RES_UCLAMP_GFX_NORMAL_CUST:
    case DIJUN_SP_RES_GLOBAL_BOOST:
    case DIJUN_SP_RES_THERM_HARD_LIMIT:
    case DIJUN_SP_RES_THERM_FORCE_LIMIT:
    case DIJUN_SP_RES_CPU_HYPER_BOOST:
    case DIJUN_SP_RES_APPSTART_NOTIFY:
        return true;
    default:
        return false;
    }
}

static int fwd_ensure_sock_locked_write(void)
{
    if (g_sock_fd >= 0) {
        return 0;
    }
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? err : EBADF;
    }
    g_sock_fd = fd;
    return 0;
}

static uint32_t fwd_hash_batch(const dijun_sp_res_item_t *items, uint16_t count, uint32_t flags)
{
    uint32_t h = 2166136261U ^ flags;
    for (uint16_t i = 0; i < count; i++) {
        uint32_t id = (uint32_t)items[i].res_id;
        uint64_t v = (uint64_t)items[i].value;
        uint32_t active_bit = (items[i].ttl_ms > 0LL) ? 1U : 0U;
        h ^= id;
        h *= 16777619U;
        h ^= (uint32_t)(v & 0xFFFFFFFFULL);
        h *= 16777619U;
        h ^= (uint32_t)(v >> 32) ^ active_bit;
        h *= 16777619U;
    }
    return h;
}

static bool fwd_admit_locked(uint64_t now_ms, bool check_dedup, uint32_t batch_sig,
                             bool is_emergency, uint32_t *out_seq)
{
    if (g_backoff_until_ms > 0ULL && now_ms < g_backoff_until_ms) {
        g_stats.dropped_backoff++;
        return false;
    }

    if (check_dedup && g_last_batch_ms > 0ULL && now_ms >= g_last_batch_ms &&
        (now_ms - g_last_batch_ms) < FWD_DEDUP_WINDOW_MS && batch_sig == g_last_batch_sig) {
        g_stats.dropped_dedup++;
        return false;
    }

    if (g_last_refill_ms == 0ULL || now_ms < g_last_refill_ms) {
        g_tokens_fp = FWD_BUCKET_BURST_FP;
        g_last_refill_ms = now_ms;
    } else if (now_ms > g_last_refill_ms) {
        uint64_t dt = now_ms - g_last_refill_ms;
        if (dt > 1000ULL) {
            dt = 1000ULL;
        }
        g_tokens_fp += (int64_t)dt * FWD_REFILL_PER_MS_FP;
        if (g_tokens_fp > FWD_BUCKET_BURST_FP) {
            g_tokens_fp = FWD_BUCKET_BURST_FP;
        }
        g_last_refill_ms = now_ms;
    }

    bool allowed = false;
    if (g_tokens_fp >= FWD_RATE_SCALE) {
        g_tokens_fp -= FWD_RATE_SCALE;
        allowed = true;
    } else if (is_emergency &&
               (g_last_emg_ms == 0ULL || now_ms < g_last_emg_ms ||
                (now_ms - g_last_emg_ms) >= FWD_EMG_MIN_GAP_MS)) {
        g_last_emg_ms = now_ms;
        allowed = true;
    } else {
        g_stats.dropped_ratelimit++;
    }

    if (allowed) {
        g_seq++;
        *out_seq = g_seq;
        if (check_dedup) {
            g_last_batch_sig = batch_sig;
            g_last_batch_ms = now_ms;
        } else if (is_emergency) {
            /* Release/scenario invalidates previous dedup signature so a subsequent re-boost passes */
            g_last_batch_ms = 0ULL;
        }
    }
    return allowed;
}

static bool fwd_consume_rate_limit(uint64_t now_ms, bool is_emergency, uint32_t *out_seq)
{
    pthread_mutex_lock(&g_state_mu);
    bool allowed = fwd_admit_locked(now_ms, false, 0U, is_emergency, out_seq);
    pthread_mutex_unlock(&g_state_mu);
    return allowed;
}

static void fwd_record_send_result(uint64_t now_ms, bool ok, int err_no, bool is_batch)
{
    pthread_mutex_lock(&g_state_mu);
    if (ok) {
        g_stats.sent_ok++;
        g_backoff_cur_ms = 0ULL;
        g_backoff_until_ms = 0ULL;
    } else {
        g_stats.dropped_send_err++;
        if (is_batch) {
            /* Never suppress a subsequent retry after transient send failure or backoff */
            g_last_batch_ms = 0ULL;
        }
        if (err_no == EAGAIN || err_no == EWOULDBLOCK || err_no == ENOBUFS) {
            g_stats.send_eagain++;
        } else if (err_no == ECONNREFUSED || err_no == ENOENT || err_no == EACCES || err_no == EPERM) {
            g_stats.send_offline++;
            if (g_backoff_cur_ms == 0ULL) {
                g_backoff_cur_ms = FWD_BACKOFF_MIN_MS;
            } else if (g_backoff_cur_ms < FWD_BACKOFF_MAX_MS) {
                g_backoff_cur_ms *= 2ULL;
                if (g_backoff_cur_ms > FWD_BACKOFF_MAX_MS) {
                    g_backoff_cur_ms = FWD_BACKOFF_MAX_MS;
                }
            }
            g_backoff_until_ms = now_ms + g_backoff_cur_ms;
        }
    }
    pthread_mutex_unlock(&g_state_mu);
}

static void fwd_send_packet(dijun_socperf_pkt_t *pkt, uint64_t now_ms)
{
    bool is_batch = (pkt->msg_type == (uint16_t)DIJUN_SP_MSG_RES_BATCH);
    size_t wire_len = dijun_socperf_pkt_wire_len(pkt);
    if (wire_len == 0U) {
        pthread_mutex_lock(&g_state_mu);
        g_stats.dropped_invalid++;
        pthread_mutex_unlock(&g_state_mu);
        return;
    }
    pkt->crc32 = dijun_socperf_pkt_compute_crc32(pkt, wire_len);

    int sock_err = 0;
    pthread_rwlock_rdlock(&g_fd_rwlock);
    if (g_sock_fd < 0) {
        pthread_rwlock_unlock(&g_fd_rwlock);
        pthread_rwlock_wrlock(&g_fd_rwlock);
        sock_err = fwd_ensure_sock_locked_write();
        pthread_rwlock_unlock(&g_fd_rwlock);
        pthread_rwlock_rdlock(&g_fd_rwlock);
    }

    if (g_sock_fd < 0 || g_sock_name[0] == '\0') {
        pthread_rwlock_unlock(&g_fd_rwlock);
        int err_out = (sock_err != 0) ? sock_err : EBADF;
        fwd_record_send_result(now_ms, false, err_out, is_batch);
        return;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(g_sock_name);
    if (nlen == 0U || nlen >= sizeof(addr.sun_path) - 1U) {
        pthread_rwlock_unlock(&g_fd_rwlock);
        fwd_record_send_result(now_ms, false, EINVAL, is_batch);
        return;
    }
    addr.sun_path[0] = '\0';
    memcpy(&addr.sun_path[1], g_sock_name, nlen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + nlen);

    ssize_t wr = sendto(g_sock_fd, pkt, wire_len, MSG_DONTWAIT | MSG_NOSIGNAL,
                        (const struct sockaddr *)&addr, addrlen);
    int saved_err = (wr < 0) ? errno : 0;
    pthread_rwlock_unlock(&g_fd_rwlock);

    fwd_record_send_result(now_ms, (wr == (ssize_t)wire_len), saved_err, is_batch);
}

static size_t fwd_vec_i32_len(const dijun_libcxx_vec_i32_t *v)
{
    if (!v || !v->begin || !v->end || v->end < v->begin) {
        return 0U;
    }
    uintptr_t b = (uintptr_t)v->begin;
    uintptr_t e = (uintptr_t)v->end;
    uintptr_t diff = e - b;
    if ((diff % sizeof(int32_t)) != 0U) {
        return 0U;
    }
    size_t n = (size_t)(diff / sizeof(int32_t));
    return (n > FWD_MAX_VECTOR_ELEMS) ? FWD_MAX_VECTOR_ELEMS : n;
}

static size_t fwd_vec_i64_len(const dijun_libcxx_vec_i64_t *v)
{
    if (!v || !v->begin || !v->end || v->end < v->begin) {
        return 0U;
    }
    uintptr_t b = (uintptr_t)v->begin;
    uintptr_t e = (uintptr_t)v->end;
    uintptr_t diff = e - b;
    if ((diff % sizeof(int64_t)) != 0U) {
        return 0U;
    }
    size_t n = (size_t)(diff / sizeof(int64_t));
    return (n > FWD_MAX_VECTOR_ELEMS) ? FWD_MAX_VECTOR_ELEMS : n;
}

/*
 * Exported <inf func="ReportDataToPerfSo"> entry point.
 * Exact ABI match to libsocperf_server.z.so ReportToPerfSo (0x240c4..0x240d8):
 *   x0: std::__h::vector<int>& resId
 *   x1: std::__h::vector<long>& value
 *   x2: std::__h::vector<long>& endTime
 *   x3: std::__h::string& msg (untouched -> preserves empty SSO on caller stack)
 */
__attribute__((visibility("default")))
void ReportDataToPerfSo(const dijun_libcxx_vec_i32_t *res_id,
                        const dijun_libcxx_vec_i64_t *value,
                        const dijun_libcxx_vec_i64_t *end_time,
                        void *msg)
{
    (void)msg;
    pthread_mutex_lock(&g_state_mu);
    g_stats.calls_data++;
    pthread_mutex_unlock(&g_state_mu);

    size_t n_id = fwd_vec_i32_len(res_id);
    size_t n_val = fwd_vec_i64_len(value);
    size_t n_end = fwd_vec_i64_len(end_time);
    size_t n = n_id;
    if (n_val < n) n = n_val;
    if (n_end < n) n = n_end;
    if (n == 0U) {
        pthread_mutex_lock(&g_state_mu);
        g_stats.dropped_invalid++;
        pthread_mutex_unlock(&g_state_mu);
        return;
    }

    uint64_t now_mono = fwd_mono_ms();
    int64_t now_rt = fwd_realtime_ms();

    dijun_socperf_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = DIJUN_SOCPERF_PROTO_MAGIC;
    pkt.version = DIJUN_SOCPERF_PROTO_VERSION;
    pkt.msg_type = (uint16_t)DIJUN_SP_MSG_RES_BATCH;
    pkt.sent_mono_ms = now_mono;

    uint16_t out_n = 0U;
    bool all_release = true;
    bool has_therm_limit = false;
    bool truncated = false;

    /* Pass 1: prioritize frequency/uclamp/scene-semantic IDs */
    for (size_t pass = 0; pass < 2U; pass++) {
        for (size_t i = 0; i < n; i++) {
            int32_t rid = res_id->begin[i];
            if (rid < 0 || rid > 100000) {
                continue;
            }
            bool hp = fwd_is_high_priority_res(rid);
            if ((pass == 0U && !hp) || (pass == 1U && hp)) {
                continue;
            }
            if (out_n >= DIJUN_SOCPERF_MAX_ITEMS) {
                truncated = true;
                break;
            }
            int64_t val = value->begin[i];
            int64_t et = end_time->begin[i];
            int64_t ttl = 0LL;
            if (!dijun_sp_is_release_entry(rid, val, et)) {
                if (et == INT64_MAX) {
                    /* Persistent duration=0 / PerfRequestEx(onOff=true) active boost */
                    ttl = DIJUN_SOCPERF_PERSIST_TTL_MS;
                } else if (now_rt > 0LL && et > now_rt) {
                    ttl = et - now_rt;
                } else if (et > 0LL && et <= DIJUN_SOCPERF_MAX_TTL_MS) {
                    /* Support direct relative ms if caller passed relative duration */
                    ttl = et;
                } else {
                    ttl = 500LL;
                }
                if (ttl < DIJUN_SOCPERF_MIN_ACTIVE_TTL_MS) {
                    ttl = DIJUN_SOCPERF_MIN_ACTIVE_TTL_MS;
                }
                if (ttl > DIJUN_SOCPERF_MAX_TTL_MS) {
                    ttl = DIJUN_SOCPERF_MAX_TTL_MS;
                }
                if (rid == DIJUN_SP_RES_THERM_HARD_LIMIT || rid == DIJUN_SP_RES_THERM_FORCE_LIMIT) {
                    has_therm_limit = true;
                }
                all_release = false;
            } else {
                val = -1LL;
                ttl = 0LL;
            }
            pkt.u.items[out_n].res_id = rid;
            pkt.u.items[out_n].reserved = 0;
            pkt.u.items[out_n].value = val;
            pkt.u.items[out_n].ttl_ms = ttl;
            out_n++;
        }
    }

    if (out_n == 0U) {
        pthread_mutex_lock(&g_state_mu);
        g_stats.dropped_invalid++;
        pthread_mutex_unlock(&g_state_mu);
        return;
    }

    pkt.item_count = out_n;
    if (all_release) {
        pkt.flags |= DIJUN_SP_FLAG_RESET_HINT;
    }
    if (truncated) {
        pkt.flags |= DIJUN_SP_FLAG_TRUNCATED_BATCH;
    }

    uint32_t sig = fwd_hash_batch(pkt.u.items, out_n, pkt.flags);
    uint32_t seq = 0U;
    bool is_emergency = all_release || has_therm_limit;
    pthread_mutex_lock(&g_state_mu);
    bool admitted = fwd_admit_locked(now_mono, !is_emergency, sig, is_emergency, &seq);
    pthread_mutex_unlock(&g_state_mu);
    if (!admitted) {
        return;
    }
    pkt.seq = seq;
    fwd_send_packet(&pkt, now_mono);
}

/*
 * Exported <inf scenarioFunc="ReportScenarioToPerfSo"> entry point.
 * Exact ABI match to libsocperf_server.z.so RequestDeviceMode (0x16750..0x16754):
 *   x0: const std::__h::basic_string<char>& modeStr (e.g. "powerStatus:perfMode")
 */
__attribute__((visibility("default")))
void ReportScenarioToPerfSo(const dijun_libcxx_string_t *mode_str)
{
    pthread_mutex_lock(&g_state_mu);
    g_stats.calls_scenario++;
    pthread_mutex_unlock(&g_state_mu);

    char scene_buf[DIJUN_SOCPERF_SCENE_STR_MAX];
    size_t slen = dijun_libcxx_string_extract(mode_str, scene_buf, sizeof(scene_buf));
    if (slen == 0U) {
        pthread_mutex_lock(&g_state_mu);
        g_stats.dropped_invalid++;
        pthread_mutex_unlock(&g_state_mu);
        return;
    }

    uint64_t now_mono = fwd_mono_ms();
    uint32_t seq = 0U;
    if (!fwd_consume_rate_limit(now_mono, true, &seq)) {
        return;
    }

    dijun_socperf_pkt_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = DIJUN_SOCPERF_PROTO_MAGIC;
    pkt.version = DIJUN_SOCPERF_PROTO_VERSION;
    pkt.msg_type = (uint16_t)DIJUN_SP_MSG_SCENARIO;
    pkt.seq = seq;
    pkt.sent_mono_ms = now_mono;
    pkt.scene_len = (uint16_t)slen;
    memcpy(pkt.u.scene, scene_buf, slen + 1U);

    fwd_send_packet(&pkt, now_mono);
}

__attribute__((destructor))
static void dijun_socperf_fwd_fini(void)
{
    pthread_rwlock_wrlock(&g_fd_rwlock);
    if (g_sock_fd >= 0) {
        close(g_sock_fd);
        g_sock_fd = -1;
    }
    pthread_rwlock_unlock(&g_fd_rwlock);
}

#ifdef DIJUN_SOCPERF_FWD_TEST
void dijun_socperf_fwd_test_reset(const char *sock_name)
{
    pthread_rwlock_wrlock(&g_fd_rwlock);
    if (g_sock_fd >= 0) {
        close(g_sock_fd);
        g_sock_fd = -1;
    }
    if (sock_name && sock_name[0] != '\0' && strlen(sock_name) < sizeof(g_sock_name)) {
        memcpy(g_sock_name, sock_name, strlen(sock_name) + 1U);
    } else {
        memcpy(g_sock_name, DIJUN_SOCPERF_SOCK_NAME, sizeof(DIJUN_SOCPERF_SOCK_NAME));
    }
    pthread_rwlock_unlock(&g_fd_rwlock);

    pthread_mutex_lock(&g_state_mu);
    g_seq = 0U;
    g_tokens_fp = FWD_BUCKET_BURST_FP;
    g_last_refill_ms = 0ULL;
    g_last_emg_ms = 0ULL;
    g_backoff_until_ms = 0ULL;
    g_backoff_cur_ms = 0ULL;
    g_last_batch_sig = 0U;
    g_last_batch_ms = 0ULL;
    memset(&g_stats, 0, sizeof(g_stats));
    pthread_mutex_unlock(&g_state_mu);
}

void dijun_socperf_fwd_test_get_stats(dijun_socperf_fwd_stats_t *out)
{
    if (!out) {
        return;
    }
    pthread_mutex_lock(&g_state_mu);
    *out = g_stats;
    pthread_mutex_unlock(&g_state_mu);
}
#endif
