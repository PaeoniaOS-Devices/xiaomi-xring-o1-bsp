/* SPDX-License-Identifier: Apache-2.0
 * test_b000040_q6_gnss_hilog_and_qepo.c
 *
 * Regression test suite for dijun b000040 Track Q6 (P1):
 *   T1. bridge_bind_hilog_with_ops(): exact dlopen candidate priority, dlclose on missing symbols,
 *       HiLogPrint (LOG_CORE=3) vs OH_LOG_Print (LOG_APP=0) ABI, unbound state, and sanitized
 *       LOG_WARN milestone format (zero PII).
 *   T2. QEPO production config defaults (qepo_enabled=false, nlp_emit_hw_location=false,
 *       real MediaTek tgepodownload/tepodownload QG_R.DAT URLs), 7-day offline cache probe
 *       (alignment, total_bytes, fresh_7d), online cache refresh via hook with EPOHAL.DAT protection,
 *       and bridge_sync_epo_from_probe() full truth table.
 *   T3. Live E2E forked dijun_gnss_bridge status & state machine:
 *       - 3a: b000039 parity (online, qepo_enabled=false, QEPOHAL.DAT 720B present) ->
 *             epo_rc=0, epo_bytes=720, epo_ready=1, hilog_bound/hilog_type/hilog_src present.
 *       - 3b: offline cold start (net=0, qepo_enabled=true, fresh 720B cache) ->
 *             qepo_dns_queries=0, epo_rc=0, epo_bytes=720, epo_ready=1,
 *             epo_fail_stage=disk_cache, handoff_state=agps_epo_injected.
 *       - 3c: offline cold start (net=0, qepo_enabled=true, stale 8-day cache) ->
 *             qepo_dns_queries=0, epo_ready=0, epo_fail_stage=stale_7d, epo_bytes=720.
 *   Global fd_delta == 0, zero PII, 3-mode (Normal / ASan+UBSan+LSan / TSan) clean.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#define DIJUN_GNSS_BRIDGE_NO_MAIN 1
#include "dijun_gnss_bridge.c"

static _Atomic int g_pass = 0;
static _Atomic int g_fail = 0;

#define TCHECK(cond, msg) do {                                        \
    if (cond) {                                                       \
        atomic_fetch_add(&g_pass, 1);                                 \
    } else {                                                          \
        atomic_fetch_add(&g_fail, 1);                                 \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
    }                                                                 \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void rm_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) { (void)unlink(path); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[512];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) rm_tree(sub);
        else (void)unlink(sub);
    }
    closedir(d);
    (void)rmdir(path);
}

static int write_bytes_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t wn = write(fd, p + off, len - off);
        if (wn <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)wn;
    }
    close(fd);
    return 0;
}

static int write_text_file(const char *path, const char *s, mode_t mode)
{
    return write_bytes_file(path, s, strlen(s), mode);
}

static ssize_t read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

static int send_gnss_frame(int fd, uint16_t msg_type, const void *pay, uint32_t plen)
{
    DijunGnssFrameHdr hdr = {
        .magic = DIJUN_GNSS_WIRE_MAGIC,
        .version = DIJUN_GNSS_WIRE_VERSION,
        .msg_type = msg_type,
        .payload_len = plen,
        .reserved = 0u,
    };
    if (send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) return -1;
    if (plen > 0u && pay) {
        if (send(fd, pay, plen, MSG_NOSIGNAL) != (ssize_t)plen) return -1;
    }
    return 0;
}

static int connect_unix_retry(const char *path, int tries)
{
    for (int i = 0; i < tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

/* ==================== T1: Mock HiLog dynamic loader ==================== */

static int g_mock_hilog_open_cnt = 0;
static int g_mock_hilog_close_cnt = 0;
static int g_mock_hilog_sym_calls = 0;
static int g_mock_hilog_log_calls = 0;
static int g_mock_hilog_last_type = -99;
static int g_mock_hilog_last_level = -99;
static unsigned int g_mock_hilog_last_domain = 0u;
static char g_mock_hilog_last_tag[32];
static char g_mock_hilog_last_body[256];
static char g_mock_hilog_opens[8][64];
static char g_mock_hilog_syms[16][32];
static int  g_mock_open_mask = 0;
static int  g_mock_core_mask = 0;
static int  g_mock_app_mask  = 0;
static int  g_mock_handles[8] = { 10, 11, 12, 13, 14, 15, 16, 17 };

static void mock_hilog_reset(int open_mask, int core_mask, int app_mask)
{
    g_mock_hilog_open_cnt = 0;
    g_mock_hilog_close_cnt = 0;
    g_mock_hilog_sym_calls = 0;
    g_mock_hilog_log_calls = 0;
    g_mock_hilog_last_type = -99;
    g_mock_hilog_last_level = -99;
    g_mock_hilog_last_domain = 0u;
    g_mock_hilog_last_tag[0] = '\0';
    g_mock_hilog_last_body[0] = '\0';
    memset(g_mock_hilog_opens, 0, sizeof(g_mock_hilog_opens));
    memset(g_mock_hilog_syms, 0, sizeof(g_mock_hilog_syms));
    g_mock_open_mask = open_mask;
    g_mock_core_mask = core_mask;
    g_mock_app_mask  = app_mask;
}

static int mock_hilog_sink_fn(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...)
{
    g_mock_hilog_last_type = type;
    g_mock_hilog_last_level = level;
    g_mock_hilog_last_domain = domain;
    snprintf(g_mock_hilog_last_tag, sizeof(g_mock_hilog_last_tag), "%s", tag ? tag : "");
    va_list ap;
    va_start(ap, fmt);
    const char *body = va_arg(ap, const char *);
    va_end(ap);
    snprintf(g_mock_hilog_last_body, sizeof(g_mock_hilog_last_body), "%s", body ? body : "");
    g_mock_hilog_log_calls++;
    return 0;
}

static int cand_index_by_path(const char *path)
{
    const size_t n = sizeof(k_gnss_hilog_cands) / sizeof(k_gnss_hilog_cands[0]);
    for (size_t i = 0u; i < n; ++i) {
        if (path && strcmp(path, k_gnss_hilog_cands[i].path) == 0) return (int)i;
    }
    return -1;
}

static void *mock_dlopen(const char *path, int flags)
{
    (void)flags;
    if (g_mock_hilog_open_cnt < 8) {
        snprintf(g_mock_hilog_opens[g_mock_hilog_open_cnt],
                 sizeof(g_mock_hilog_opens[0]), "%s", path ? path : "");
    }
    g_mock_hilog_open_cnt++;
    int idx = cand_index_by_path(path);
    if (idx < 0 || (g_mock_open_mask & (1 << idx)) == 0) return NULL;
    return &g_mock_handles[idx];
}

static void *mock_dlsym(void *handle, const char *sym)
{
    if (g_mock_hilog_sym_calls < 16) {
        snprintf(g_mock_hilog_syms[g_mock_hilog_sym_calls],
                 sizeof(g_mock_hilog_syms[0]), "%s", sym ? sym : "");
    }
    g_mock_hilog_sym_calls++;
    if (!handle || !sym) return NULL;
    int idx = *(const int *)handle - 10;
    if (idx < 0 || idx >= 7) return NULL;
    if (strcmp(sym, "HiLogPrint") == 0 && (g_mock_core_mask & (1 << idx)) != 0) {
        void *p = NULL;
        dijun_gnss_hilog_fn_t fn = mock_hilog_sink_fn;
        memcpy(&p, &fn, sizeof(p));
        return p;
    }
    if (strcmp(sym, "OH_LOG_Print") == 0 && (g_mock_app_mask & (1 << idx)) != 0) {
        void *p = NULL;
        dijun_gnss_hilog_fn_t fn = mock_hilog_sink_fn;
        memcpy(&p, &fn, sizeof(p));
        return p;
    }
    return NULL;
}

static int mock_dlclose(void *handle)
{
    (void)handle;
    g_mock_hilog_close_cnt++;
    return 0;
}

static void test_t1_hilog_loader_priority_and_abi(void)
{
    const size_t n_cands = sizeof(k_gnss_hilog_cands) / sizeof(k_gnss_hilog_cands[0]);
    TCHECK(n_cands == 7u, "T1 candidate count == 7");
    TCHECK(strcmp(k_gnss_hilog_cands[0].path, "/system/lib64/chipset-pub-sdk/libhilog.z.so") == 0 &&
           strcmp(k_gnss_hilog_cands[1].path, "libhilog.z.so") == 0 &&
           strcmp(k_gnss_hilog_cands[2].path, "/system/lib64/ndk/libhilog_ndk.z.so") == 0 &&
           strcmp(k_gnss_hilog_cands[3].path, "libhilog_ndk.z.so") == 0 &&
           strcmp(k_gnss_hilog_cands[4].path, "libhilog.so") == 0 &&
           strcmp(k_gnss_hilog_cands[5].path, "/system/lib64/chipset-pub-sdk/libhilog.so") == 0 &&
           strcmp(k_gnss_hilog_cands[6].path, "/system/lib64/platformsdk/libhilog.so") == 0,
           "T1 exact dlopen candidate priority order");

    dijun_gnss_hilog_fn_t fn = NULL;
    int ltype = -99;
    const char *src = NULL;

    /* 1. None available -> unbound, 7 probes in exact order, 0 dlclose */
    mock_hilog_reset(0, 0, 0);
    TCHECK(bridge_bind_hilog_with_ops(mock_dlopen, mock_dlsym, mock_dlclose,
                                      &fn, &ltype, &src) == 0 &&
           fn == NULL && ltype == -1 && strcmp(src, "none") == 0 &&
           g_mock_hilog_open_cnt == 7 && g_mock_hilog_close_cnt == 0,
           "T1 none available -> unbound with 7 ordered attempts");

    /* 2. chipset-pub-sdk/libhilog.z.so exports HiLogPrint -> LOG_CORE=3, 1 dlopen */
    mock_hilog_reset(1 << 0, 1 << 0, 1 << 0);
    TCHECK(bridge_bind_hilog_with_ops(mock_dlopen, mock_dlsym, mock_dlclose,
                                      &fn, &ltype, &src) == 1 &&
           fn == mock_hilog_sink_fn && ltype == 3 &&
           strcmp(src, "chipset_hilog_z") == 0 &&
           g_mock_hilog_open_cnt == 1 && g_mock_hilog_close_cnt == 0,
           "T1 chipset libhilog.z.so HiLogPrint binds LOG_CORE=3 first");

    /* 3. chipset libhilog.z.so missing symbols -> dlclose(1), falls to libhilog.z.so OH_LOG_Print (LOG_APP=0) */
    mock_hilog_reset((1 << 0) | (1 << 1), 0, 1 << 1);
    TCHECK(bridge_bind_hilog_with_ops(mock_dlopen, mock_dlsym, mock_dlclose,
                                      &fn, &ltype, &src) == 1 &&
           fn == mock_hilog_sink_fn && ltype == 0 &&
           strcmp(src, "hilog_z") == 0 &&
           g_mock_hilog_open_cnt == 2 && g_mock_hilog_close_cnt == 1,
           "T1 missing sym dlcloses handle and falls back to libhilog.z.so OH_LOG_Print");

    /* 4. Both libhilog.z.so absent, ndk abs present -> binds OH_LOG_Print (LOG_APP=0) without querying HiLogPrint */
    mock_hilog_reset((1 << 2) | (1 << 4), 1 << 4, 1 << 2);
    TCHECK(bridge_bind_hilog_with_ops(mock_dlopen, mock_dlsym, mock_dlclose,
                                      &fn, &ltype, &src) == 1 &&
           ltype == 0 && strcmp(src, "ndk_hilog_z_abs") == 0 &&
           g_mock_hilog_open_cnt == 3 && g_mock_hilog_sym_calls == 1 &&
           strcmp(g_mock_hilog_syms[0], "OH_LOG_Print") == 0,
           "T1 ndk libhilog_ndk.z.so binds OH_LOG_Print LOG_APP=0 directly");

    /* 5. Real dijun 130 SP10 tail fallback: only /system/lib64/platformsdk/libhilog.so exists */
    mock_hilog_reset(1 << 6, 1 << 6, 0);
    TCHECK(bridge_bind_hilog_with_ops(mock_dlopen, mock_dlsym, mock_dlclose,
                                      &fn, &ltype, &src) == 1 &&
           ltype == 3 && strcmp(src, "platform_hilog_so") == 0 &&
           g_mock_hilog_open_cnt == 7 && g_mock_hilog_close_cnt == 0,
           "T1 platformsdk/libhilog.so tail fallback binds LOG_CORE=3");

    /* 6. Bound function emits exact LOG_WARN milestone with split hw_fix_ok/nlp_fix_ok + QEPO fields and zero PII */
    g_gnss_hilog_test_hook = fn;
    g_gnss_hilog_type = ltype;
    bridge_emit_milestone_warn("START", MTK_GPS_POSITION_MODE_MS_BASED, 1, 500, 18u, 35.0f, 0u,
                               0, 1, 1, 0, 720u, "none");
    g_gnss_hilog_test_hook = NULL;
    g_gnss_hilog_type = -1;
    TCHECK(g_mock_hilog_log_calls == 1 &&
           g_mock_hilog_last_type == 3 &&
           g_mock_hilog_last_level == 5 &&
           g_mock_hilog_last_domain == 0xD002B51u &&
           strcmp(g_mock_hilog_last_tag, "DIJUN_GNSS") == 0 &&
           strcmp(g_mock_hilog_last_body,
                  "MILESTONE=START pos_mode=MS_BASED net=1 time_unc_ms=500 sv_peak=18 cn0_peak=35.0 "
                  "last_sess_s=0 hw_fix_ok=0 nlp_fix_ok=1 epo_ready=1 epo_rc=0 epo_bytes=720 epo_stage=none") == 0,
           "T1 bound HiLogPrint emits exact sanitized LOG_WARN milestone with hw/nlp split and QEPO fields");
}

/* ==================== T2: QEPO defaults, 7d cache probe & sync ==================== */

static int g_q6_http_calls = 0;
static char g_q6_last_url[256];

static int q6_mock_http_ok(const char *url, const char *method, const char *ct,
                           const void *req_body, size_t req_len, uint32_t timeout_ms,
                           uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                           int *out_status, void *user)
{
    (void)method; (void)ct; (void)req_body; (void)req_len; (void)timeout_ms; (void)user;
    g_q6_http_calls++;
    snprintf(g_q6_last_url, sizeof(g_q6_last_url), "%s", url ? url : "");
    if (resp_cap < 144u) return -ENOSPC;
    memset(resp_buf, 0x42, 144u);
    *out_len = 144u;
    *out_status = 200;
    return 0;
}

static void test_t2_qepo_urls_7d_cache_and_sync(const char *td, const char *prod_cfg)
{
    /* Defaults and production nlp_config.json */
    DijunNlpConfig def;
    dijun_nlp_config_defaults(&def);
    TCHECK(def.qepo_enabled == 0 && def.emit_hw_location == 0 &&
           strcmp(def.qepo_primary_url, "https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0") == 0 &&
           strcmp(def.qepo_fallback_url, "https://tepodownload.mediatek.com/QG_R.DAT?retryCount=2") == 0,
           "T2 defaults keep F6 qepo_enabled=0 and use live MediaTek QG_R.DAT URLs");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, prod_cfg) == 0, "T2 init prod nlp_config.json");
    if (res) {
        TCHECK(res->cfg.qepo_enabled == 0 && res->cfg.emit_hw_location == 0 &&
               res->cfg.geolocate_api_key[0] == '\0' &&
               res->cfg.amap_network_api_key[0] == '\0' &&
               res->cfg.tencent_network_api_key[0] == '\0' &&
               res->cfg.amap_ip_api_key[0] == '\0' &&
               res->cfg.tencent_ip_api_key[0] == '\0' &&
               strcmp(res->cfg.qepo_primary_url, "https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0") == 0 &&
               strcmp(res->cfg.qepo_fallback_url, "https://tepodownload.mediatek.com/QG_R.DAT?retryCount=2") == 0,
               "T2 prod nlp_config.json enforces F6 qepo_enabled=false, keeps empty keys and live QG_R.DAT URLs");

        /* Online QEPO prefetch saves 72B-aligned cache and hits disk on subsequent call (0 extra HTTP) */
        char qdir[320], epo_p[360], mir_p[360], hal_p[360];
        snprintf(qdir, sizeof(qdir), "%s/t2_fetch", td);
        (void)mkdir(qdir, 0755);
        snprintf(epo_p, sizeof(epo_p), "%s/EPO.DAT", qdir);
        snprintf(mir_p, sizeof(mir_p), "%s/MIR_EPO.DAT", qdir);
        snprintf(hal_p, sizeof(hal_p), "%s/EPOHAL.DAT", qdir);
        res->cfg.qepo_enabled = 1;
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s", epo_p);
        snprintf(res->cfg.epo_mirror_path, sizeof(res->cfg.epo_mirror_path), "%s", mir_p);
        res->cfg.epo_gps_mirror_path[0] = '\0';
        res->http_transport_hook = q6_mock_http_ok;
        g_q6_http_calls = 0;
        g_q6_last_url[0] = '\0';
        int64_t now_utc = realtime_ms();
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 10000ULL, now_utc, 1) == 0 &&
               g_q6_http_calls == 1 &&
               strcmp(g_q6_last_url, "https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0") == 0 &&
               res->last_epo_bytes == 144u,
               "T2 online QEPO fetch uses primary tgepodownload QG_R.DAT and writes 144B");
        struct stat st;
        TCHECK(stat(epo_p, &st) == 0 && st.st_size == 144 &&
               stat(mir_p, &st) == 0 && st.st_size == 144 &&
               stat(hal_p, &st) == 0 && st.st_size == 144,
               "T2 online QEPO fetch persists primary + mirror + non-managed EPOHAL.DAT");
        /* Second call within interval hits disk cache with zero HTTP */
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 20000ULL, now_utc + 60000LL, 1) == 0 &&
               g_q6_http_calls == 1,
               "T2 cached QEPO hits disk with 0 extra HTTP requests");
        free(res);
    }

    /* Probe 7-day freshness & alignment */
    char epo_dir[320], fp[360];
    snprintf(epo_dir, sizeof(epo_dir), "%s/t2_probe", td);
    (void)mkdir(epo_dir, 0755);
    setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);

    DijunEpo5Probe ep;
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0u && ep.total_bytes == 0u && ep.fresh_7d == 0,
           "T2 empty EPO dir reports mask=0 bytes=0 fresh_7d=0");

    uint8_t bad73[73];
    memset(bad73, 0x11, sizeof(bad73));
    snprintf(fp, sizeof(fp), "%s/QEPOHAL.DAT", epo_dir);
    TCHECK(write_bytes_file(fp, bad73, sizeof(bad73), 0644) == 0, "T2 write unaligned 73B QEPOHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 0u && ep.total_bytes == 0u, "T2 unaligned 73B QEPOHAL ignored");

    uint8_t good720[720];
    memset(good720, 0x5A, sizeof(good720));
    TCHECK(write_bytes_file(fp, good720, sizeof(good720), 0644) == 0, "T2 write aligned 720B QEPOHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 2u && ep.qepo_ready == 1 && ep.total_bytes == 720u && ep.fresh_7d == 1,
           "T2 fresh 720B QEPOHAL reports mask=2 bytes=720 fresh_7d=1");

    /* Sync truth table */
    SessionMirrorCtx mc;
    memset(&mc, 0, sizeof(mc));
    mc.nlp_enabled = 1;
    mc.net_connected = 1;
    mc.last_epo_rc = -ENOENT;
    bridge_sync_epo_from_probe(&mc, 0, &ep);
    TCHECK(mc.epo_ready == 1 && mc.last_epo_rc == 0 && mc.last_epo_bytes == 720u &&
           strcmp(mc.last_epo_fail_stage, "none") == 0,
           "T2 sync b000039 parity: qepo_enabled=0 + QEPOHAL -> epo_rc=0 bytes=720 ready=1");

    memset(&mc, 0, sizeof(mc));
    mc.nlp_enabled = 1;
    mc.net_connected = 0;
    mc.last_epo_rc = -ENETUNREACH;
    snprintf(mc.last_epo_fail_stage, sizeof(mc.last_epo_fail_stage), "net_offline");
    bridge_sync_epo_from_probe(&mc, 1, &ep);
    TCHECK(mc.epo_ready == 1 && mc.last_epo_rc == 0 && mc.last_epo_bytes == 720u &&
           strcmp(mc.last_epo_fail_stage, "disk_cache") == 0,
           "T2 sync offline fresh cache with qepo_enabled=1 -> epo_rc=0 disk_cache");

    memset(&mc, 0, sizeof(mc));
    mc.nlp_enabled = 1;
    mc.last_offline_priv = 1;
    mc.last_epo_rc = -EPERM;
    snprintf(mc.last_epo_fail_stage, sizeof(mc.last_epo_fail_stage), "privacy_block");
    bridge_sync_epo_from_probe(&mc, 0, &ep);
    TCHECK(mc.epo_ready == 0 && mc.last_epo_rc == -EPERM &&
           strcmp(mc.last_epo_fail_stage, "privacy_block") == 0,
           "T2 sync privacy lock preserves -EPERM and epo_ready=0");

    /* Stale 8-day QEPOHAL */
    struct utimbuf ut;
    time_t old_t = time(NULL) - (8 * 86400);
    ut.actime = old_t;
    ut.modtime = old_t;
    TCHECK(utime(fp, &ut) == 0, "T2 backdate QEPOHAL by 8 days");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 2u && ep.total_bytes == 720u && ep.fresh_7d == 0,
           "T2 8-day-old QEPOHAL reports mask=2 bytes=720 fresh_7d=0");

    memset(&mc, 0, sizeof(mc));
    mc.nlp_enabled = 1;
    mc.net_connected = 0;
    bridge_sync_epo_from_probe(&mc, 1, &ep);
    TCHECK(mc.epo_ready == 0 && mc.last_epo_bytes == 720u &&
           strcmp(mc.last_epo_fail_stage, "stale_7d") == 0,
           "T2 sync stale 8-day cache offline -> epo_ready=0 stale_7d");

    /* Multi-file total_bytes sum */
    uint8_t nav100[100];
    memset(nav100, 0x33, sizeof(nav100));
    snprintf(fp, sizeof(fp), "%s/MTKNAVHAL.DAT", epo_dir);
    TCHECK(write_bytes_file(fp, nav100, sizeof(nav100), 0644) == 0, "T2 write fresh 100B MTKNAVHAL");
    bridge_probe_epo_5files(&ep);
    TCHECK(ep.mask == 18u && ep.total_bytes == 820u && ep.fresh_7d == 1,
           "T2 sum mask=18 bytes=820 fresh_7d=1");

    unsetenv("DIJUN_GNSS_EPO_DIR");
}

/* ==================== T3: Live E2E forked bridge daemon ==================== */

static void run_bridge_e2e_case(const char *case_dir, const char *bridge_bin,
                                const char *nlp_cfg_path, const char *net_val,
                                int seed_qepo, int backdate_8d,
                                char *out_status, size_t out_cap)
{
    (void)mkdir(case_dir, 0700);
    char b_sock[320], st_p[320], log_p[320], epo_dir[320], net_p[320], qfile[360];
    snprintf(b_sock, sizeof(b_sock), "%s/b.sock", case_dir);
    snprintf(st_p, sizeof(st_p), "%s/st.txt", case_dir);
    snprintf(log_p, sizeof(log_p), "%s/br.log", case_dir);
    snprintf(epo_dir, sizeof(epo_dir), "%s/epo", case_dir);
    snprintf(net_p, sizeof(net_p), "%s/net", case_dir);
    (void)mkdir(epo_dir, 0755);
    TCHECK(write_text_file(net_p, net_val, 0644) == 0, "T3 write net state");
    if (seed_qepo) {
        uint8_t buf[720];
        memset(buf, 0x5A, sizeof(buf));
        snprintf(qfile, sizeof(qfile), "%s/QEPOHAL.DAT", epo_dir);
        TCHECK(write_bytes_file(qfile, buf, sizeof(buf), 0644) == 0, "T3 seed QEPOHAL.DAT");
        if (backdate_8d) {
            struct utimbuf ut;
            time_t old_t = time(NULL) - (8 * 86400);
            ut.actime = old_t;
            ut.modtime = old_t;
            TCHECK(utime(qfile, &ut) == 0, "T3 backdate QEPOHAL.DAT 8d");
        }
    }

    pid_t pid = fork();
    TCHECK(pid >= 0, "T3 fork dijun_gnss_bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", st_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_GNSS_EPO_DIR", epo_dir, 1);
        setenv("DIJUN_GNSS_NET_STATE_PATH", net_p, 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_q6_dev", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--no-sidecar",
              "--no-dnsproxyd",
              "--loc-engine-sock", "none",
              "--nlp-config", nlp_cfg_path,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "T3 connect bridge");
    if (cfd >= 0) {
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T3 ENABLE");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T3 START");
        usleep(180000);
        out_status[0] = '\0';
        TCHECK(read_text_file(st_p, out_status, out_cap) > 0, "T3 read status");
        TCHECK(send_gnss_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T3 STOP");
        usleep(80000);
        close(cfd);
    }
    kill(pid, SIGTERM);
    int wst = 0;
    (void)waitpid(pid, &wst, 0);
}

static void test_t3_e2e_bridge_status(const char *td, const char *bridge_bin, const char *prod_cfg)
{
    char d[320], st[2048];

    /* 3a: b000042 online start with prod qepo_enabled=false + fresh QEPOHAL.DAT 720B present */
    snprintf(d, sizeof(d), "%s/e3a", td);
    run_bridge_e2e_case(d, bridge_bin, prod_cfg, "1\n", 1, 0, st, sizeof(st));
    TCHECK(strstr(st, "epo_5files_mask=2 ") != NULL &&
           strstr(st, "qepo_ready=1 ") != NULL &&
           strstr(st, "epo_ready=1 ") != NULL &&
           strstr(st, "epo_rc=0 ") != NULL &&
           strstr(st, "epo_bytes=720 ") != NULL &&
           strstr(st, "nlp_emit_hw_loc=0 ") != NULL &&
           strstr(st, "hw_fix_ok=0 ") != NULL &&
           strstr(st, "nlp_fix_ok=") != NULL &&
           strstr(st, "hilog_bound=") != NULL &&
           strstr(st, "hilog_type=") != NULL &&
           strstr(st, "hilog_src=") != NULL,
           "T3a b000042 prod qepo=false: epo_rc=0 epo_bytes=720 epo_ready=1 hw_fix_ok=0 hilog_bound/type/src");
    {
        char br_log[16384], br_lp[360];
        snprintf(br_lp, sizeof(br_lp), "%s/br.log", d);
        if (read_text_file(br_lp, br_log, sizeof(br_log)) > 0) {
            TCHECK(strstr(br_log, "MILESTONE=START ") != NULL &&
                   strstr(br_log, "hw_fix_ok=0 ") != NULL &&
                   strstr(br_log, "nlp_fix_ok=") != NULL &&
                   strstr(br_log, "epo_ready=1 ") != NULL &&
                   strstr(br_log, "epo_bytes=720 ") != NULL &&
                   strstr(br_log, "epo_stage=") != NULL &&
                   strstr(br_log, "lat=") == NULL &&
                   strstr(br_log, "lon=") == NULL,
                   "T3a START milestone exports split hw/nlp fix and QEPO fields with zero PII");
        } else {
            TCHECK(0, "T3a read br.log");
        }
    }

    /* Build temp offline-testable qepo_enabled=true config pointing at closed loopback */
    char cfg_p[320], priv_p[320], cfg_buf[1024];
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", td);
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T3 write priv.conf");
    snprintf(cfg_p, sizeof(cfg_p), "%s/qepo_on.json", td);
    snprintf(cfg_buf, sizeof(cfg_buf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"nlp_emit_hw_location\":false,\"active_scan_enabled\":false,"
             "\"privacy_conf_path\":\"%s\",\"qepo_enabled\":true,\"qepo_interval_ms\":21600000,"
             "\"qepo_primary_url\":\"http://127.0.0.1:1/QG_R.DAT\","
             "\"qepo_fallback_url\":\"http://127.0.0.1:1/QG_R.DAT\","
             "\"epo_output_path\":\"%s/unused/EPO.DAT\","
             "\"epo_mirror_path\":\"%s/unused/MIR.DAT\"}\n",
             priv_p, td, td);
    TCHECK(write_text_file(cfg_p, cfg_buf, 0644) == 0, "T3 write qepo_on.json");

    /* 3b: offline cold start with fresh 720B QEPOHAL.DAT -> zero DNS, disk_cache hit */
    snprintf(d, sizeof(d), "%s/e3b", td);
    run_bridge_e2e_case(d, bridge_bin, cfg_p, "0\n", 1, 0, st, sizeof(st));
    TCHECK(strstr(st, "pos_mode=STANDALONE ") != NULL &&
           strstr(st, "net_connected=0 ") != NULL &&
           strstr(st, "qepo_dns_queries=0 ") != NULL &&
           strstr(st, "epo_rc=0 ") != NULL &&
           strstr(st, "epo_bytes=720 ") != NULL &&
           strstr(st, "epo_ready=1 ") != NULL &&
           strstr(st, "epo_fail_stage=disk_cache ") != NULL &&
           strstr(st, "handoff_state=agps_epo_injected ") != NULL,
           "T3b offline cold start reuses fresh 7d QEPO cache with 0 DNS");

    /* 3c: offline cold start with stale 8-day QEPOHAL.DAT -> zero DNS, stale_7d */
    snprintf(d, sizeof(d), "%s/e3c", td);
    run_bridge_e2e_case(d, bridge_bin, cfg_p, "0\n", 1, 1, st, sizeof(st));
    TCHECK(strstr(st, "pos_mode=STANDALONE ") != NULL &&
           strstr(st, "net_connected=0 ") != NULL &&
           strstr(st, "qepo_dns_queries=0 ") != NULL &&
           strstr(st, "epo_ready=0 ") != NULL &&
           strstr(st, "epo_bytes=720 ") != NULL &&
           strstr(st, "epo_fail_stage=stale_7d ") != NULL,
           "T3c offline cold start flags 8-day-old QEPO cache stale_7d with 0 DNS");
}

/* ==================== T4: b000041 P1-2 privacy gate & domestic key priority ==================== */

static int g_t4_calls = 0;
static char g_t4_urls[8][256];
static int g_t4_fail_amap = 0;
static int g_t4_fail_tx = 0;

static int t4_mock_http(const char *url, const char *method, const char *ct,
                        const void *req_body, size_t req_len, uint32_t timeout_ms,
                        uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                        int *out_status, void *user)
{
    (void)method; (void)ct; (void)req_body; (void)req_len; (void)timeout_ms; (void)user;
    if (g_t4_calls < 8) {
        snprintf(g_t4_urls[g_t4_calls], sizeof(g_t4_urls[0]), "%s", url ? url : "");
    }
    g_t4_calls++;
    const char *body = NULL;
    if (url && strstr(url, "apilocate.amap.com") != NULL) {
        if (g_t4_fail_amap) { *out_status = 500; *out_len = 0u; return -EIO; }
        body = "{\"status\":\"1\",\"infocode\":\"10000\",\"result\":{\"location\":\"116.40,39.91\",\"radius\":\"35\"}}";
    } else if (url && strstr(url, "apis.map.qq.com") != NULL) {
        if (g_t4_fail_tx) { *out_status = 500; *out_len = 0u; return -EIO; }
        body = "{\"status\":0,\"result\":{\"location\":{\"lat\":39.91,\"lng\":116.40},\"accuracy\":42}}";
    } else if (url && strstr(url, "beacondb.net") != NULL) {
        body = "{\"location\":{\"lat\":39.90,\"lng\":116.39},\"accuracy\":180}";
    } else {
        *out_status = 404; *out_len = 0u; return -EIO;
    }
    size_t bl = strlen(body);
    if (bl >= resp_cap) return -ENOSPC;
    memcpy(resp_buf, body, bl);
    *out_len = bl;
    *out_status = 200;
    return 0;
}

static void t4_reset_http(int fail_amap, int fail_tx)
{
    g_t4_calls = 0;
    g_t4_fail_amap = fail_amap;
    g_t4_fail_tx = fail_tx;
    memset(g_t4_urls, 0, sizeof(g_t4_urls));
}

static void test_t4_privacy_and_domestic_key_priority(const char *td, const char *prod_cfg)
{
    char pdir[320], priv_p[360], vault_p[360], wifi_p[360], cell_p[360], cache_p[360], cfg_p[360];
    snprintf(pdir, sizeof(pdir), "%s/t4_nlp", td);
    (void)mkdir(pdir, 0700);
    snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", pdir);
    snprintf(vault_p, sizeof(vault_p), "%s/location_keys.json", pdir);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_scan.txt", pdir);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_info.txt", pdir);
    snprintf(cache_p, sizeof(cache_p), "%s/cache.json", pdir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", pdir);

    TCHECK(write_text_file(wifi_p, "00:11:22:33:44:55,-58,5180\n", 0644) == 0, "T4 write wifi");
    TCHECK(write_text_file(cell_p, "460,0,1234,56789,-90,5,1797453000000000000\n", 0644) == 0, "T4 write cell");

    char cfg_buf[1024];
    snprintf(cfg_buf, sizeof(cfg_buf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":true,\"nlp_emit_hw_location\":false,\"active_scan_enabled\":false,"
             "\"geolocate_provider\":\"beacondb\",\"geolocate_scheme\":\"https\","
             "\"geolocate_host\":\"api.beacondb.net\",\"geolocate_port\":443,\"geolocate_path\":\"/v1/geolocate\","
             "\"geolocate_api_key\":\"\",\"amap_network_api_key\":\"\",\"tencent_network_api_key\":\"\","
             "\"fallback_host\":\"\",\"fallback_port\":0,"
             "\"qepo_enabled\":true,\"qepo_interval_ms\":21600000,"
             "\"qepo_primary_url\":\"https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0\","
             "\"privacy_conf_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"cache_path\":\"%s\",\"epo_output_path\":\"%s/EPO.DAT\",\"epo_mirror_path\":\"\"}\n",
             priv_p, wifi_p, cell_p, cache_p, pdir);
    TCHECK(write_text_file(cfg_p, cfg_buf, 0600) == 0, "T4 write nlp.json");

    /* 4a: privacy_mode=1 strictly blocks QEPO fetch for prod (qepo_enabled=false) and forced qepo_enabled=1 */
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=1\n", 0644) == 0, "T4 enable privacy");
    setenv("DIJUN_LOCATION_KEYS_PATH", vault_p, 1);
    unlink(vault_p);
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, prod_cfg) == 0, "T4 init prod cfg with privacy=1");
    if (res) {
        TCHECK(res->cfg.qepo_enabled == 0, "T4a prod nlp_config.json enforces qepo_enabled=false");
        res->cfg.qepo_enabled = 1;
        snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", priv_p);
        snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s/EPO.DAT", pdir);
        res->cfg.epo_mirror_path[0] = '\0';
        res->cfg.epo_gps_mirror_path[0] = '\0';
        res->http_transport_hook = t4_mock_http;
        t4_reset_http(0, 0);
        TCHECK(dijun_nlp_maybe_refresh_epo_ex(res, 10000ULL, realtime_ms(), 1) == -EPERM &&
               strcmp(res->epo_fail_stage, "privacy_block") == 0 &&
               g_t4_calls == 0,
               "T4a privacy=1 strictly blocks forced qepo_enabled=1 with 0 HTTP calls");
        free(res);
    }

    /* 4b: location_keys.json (0600) with synthetic Amap+Tencent keys beats default beacondb */
    TCHECK(write_text_file(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "T4 disable privacy");
    TCHECK(write_text_file(vault_p,
                           "{\"amap_web_key\":\"SYNTH_AMAP_KEY_T4\",\"tencent_web_key\":\"SYNTH_TX_KEY_T4\"}\n",
                           0600) == 0, "T4 write 0600 vault");
    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, cfg_p) == 0, "T4b init with vault");
    if (res) {
        res->http_transport_hook = t4_mock_http;
        DijunNlpFix fix;
        t4_reset_http(0, 0);
        TCHECK(dijun_nlp_resolve(res, 20000ULL, realtime_ms(), &fix) == 0 &&
               fix.source == DIJUN_NLP_SRC_API &&
               strcmp(res->last_err_stage, "l2b_amap_ok") == 0 &&
               g_t4_calls == 1 && strstr(g_t4_urls[0], "apilocate.amap.com") != NULL,
               "T4b valid Amap key in location_keys.json prioritized ahead of beacondb");

        /* 4c: Amap fails -> falls over to Tencent ahead of beacondb */
        res->cache_count = 0u;
        memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
        res->last_api_query_mono_ms = 0ULL;
        t4_reset_http(1, 0);
        TCHECK(dijun_nlp_resolve(res, 40000ULL, realtime_ms(), &fix) == 0 &&
               fix.source == DIJUN_NLP_SRC_API &&
               strcmp(res->last_err_stage, "l2b_tencent_ok") == 0 &&
               g_t4_calls == 2 &&
               strstr(g_t4_urls[0], "apilocate.amap.com") != NULL &&
               strstr(g_t4_urls[1], "apis.map.qq.com") != NULL,
               "T4c Amap failure falls over to Tencent ahead of beacondb");

        /* 4d: Both Amap and Tencent fail -> safely falls back to beacondb */
        res->cache_count = 0u;
        memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
        res->last_api_query_mono_ms = 0ULL;
        t4_reset_http(1, 1);
        TCHECK(dijun_nlp_resolve(res, 60000ULL, realtime_ms(), &fix) == 0 &&
               fix.source == DIJUN_NLP_SRC_API &&
               strcmp(res->last_err_stage, "api_ok") == 0 &&
               g_t4_calls == 3 &&
               strstr(g_t4_urls[2], "beacondb.net") != NULL,
               "T4d Amap+Tencent failure safely falls back to beacondb");
        free(res);
    }

    /* 4e: Late vault arrival picked up automatically on resolve retry */
    unlink(vault_p);
    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, cfg_p) == 0, "T4e init without vault");
    if (res) {
        res->http_transport_hook = t4_mock_http;
        DijunNlpFix fix;
        TCHECK(write_text_file(vault_p, "{\"amap_web_key\":\"SYNTH_LATE_AMAP_T4\"}\n", 0600) == 0,
               "T4e create late 0600 vault");
        t4_reset_http(0, 0);
        TCHECK(dijun_nlp_resolve(res, 80000ULL, realtime_ms(), &fix) == 0 &&
               strcmp(res->last_err_stage, "l2b_amap_ok") == 0 &&
               g_t4_calls == 1 && strstr(g_t4_urls[0], "apilocate.amap.com") != NULL,
               "T4e late location_keys.json reloaded and prioritized");

        /* 4f: Explicit geolocate_provider=amap with empty geolocate_api_key uses amap_network_api_key */
        res->cache_count = 0u;
        memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
        snprintf(res->cfg.geolocate_provider, sizeof(res->cfg.geolocate_provider), "amap");
        snprintf(res->cfg.geolocate_host, sizeof(res->cfg.geolocate_host), "apilocate.amap.com");
        res->cfg.geolocate_api_key[0] = '\0';
        res->last_api_query_mono_ms = 0ULL;
        t4_reset_http(0, 0);
        TCHECK(dijun_nlp_resolve(res, 100000ULL, realtime_ms(), &fix) == 0 &&
               strcmp(res->last_err_stage, "api_ok") == 0 &&
               g_t4_calls == 1 && strstr(g_t4_urls[0], "apilocate.amap.com") != NULL,
               "T4f explicit provider=amap falls back to amap_network_api_key");
        free(res);
    }

    /* 4g: No keys at all -> uses beacondb directly */
    unlink(vault_p);
    res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL && dijun_nlp_init(res, cfg_p) == 0, "T4g init keyless");
    if (res) {
        res->http_transport_hook = t4_mock_http;
        DijunNlpFix fix;
        t4_reset_http(0, 0);
        TCHECK(dijun_nlp_resolve(res, 120000ULL, realtime_ms(), &fix) == 0 &&
               strcmp(res->last_err_stage, "api_ok") == 0 &&
               g_t4_calls == 1 && strstr(g_t4_urls[0], "beacondb.net") != NULL,
               "T4g keyless safely uses beacondb directly");
        free(res);
    }

    unsetenv("DIJUN_LOCATION_KEYS_PATH");
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <tmp_dir> <host_bridge_bin> <prod_nlp_config_json>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *tmp_dir = argv[1];
    const char *bridge_bin = argv[2];
    const char *prod_cfg = argv[3];
    (void)mkdir(tmp_dir, 0700);
    int fd_before = count_open_fds();

    test_t1_hilog_loader_priority_and_abi();
    test_t2_qepo_urls_7d_cache_and_sync(tmp_dir, prod_cfg);
    test_t3_e2e_bridge_status(tmp_dir, bridge_bin, prod_cfg);
    test_t4_privacy_and_domestic_key_priority(tmp_dir, prod_cfg);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "global fd_delta == 0");

    rm_tree(tmp_dir);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("[TRACK_Q6_SUMMARY] pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           p, f, fd_before, fd_after, fd_delta);
    return (f == 0) ? 0 : 1;
}
