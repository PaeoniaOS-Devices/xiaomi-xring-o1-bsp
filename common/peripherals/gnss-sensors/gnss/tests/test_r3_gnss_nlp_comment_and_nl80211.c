/* SPDX-License-Identifier: Apache-2.0
 * test_r3_gnss_nlp_comment_and_nl80211.c - Host 5-Mode + 5x TSan Regression Suite for R3 Fix K
 *
 * Covers:
 *   T1: Exact R2 nlp_privacy.conf comment-line replay ("# When offline_privacy_mode=1:")
 *       + EPO refresh & Tier-2/3 resolve unblocked + cleaned template check
 *   T2: Strict line-by-line privacy conf parser edge cases, CRLF, BOM, inline #/; comments,
 *       per-key last-wins + Fail-Closed OR, embedded NUL, oversized line discard (no forged key),
 *       64 KiB cap partial-tail discard, symlink/FIFO/dir rejection, same-mtime rename reload
 *   T3: String-literal-aware JSON config/response lookup + exact cascade host dedup
 *   T4: Dynamic MSG_PEEK|MSG_TRUNC netlink receive over real AF_UNIX SOCK_DGRAM socketpairs:
 *       12,288 B & 65,536 B CTRL_CMD_GETFAMILY, NLM_F_MULTI GETFAMILY, multi-packet GET_SCAN
 *       (including 24,576 B datagram), GET_STATION fallback, NLMSG_ERROR, oversized frame drain,
 *       0-byte datagram drain, EAGAIN, SIGUSR1 EINTR retry, truncated/malformed/unaligned buffers
 *   T5: read_cells() / dijun_nlp_parse_cells_text() (4..7 cols, 5G NR 64-bit NCI, string RAT,
 *       dedup, comments, sentinel rejection, oversize/truncation) + wifi_scan/baro comments
 *   T6: Canonical dijun_nlp_classify_err_stage() & resolve()/maybe_refresh_epo() diagnostics
 *   T7: End-to-end host dijun_gnss_bridge daemon status mirror (0644, zero PII, R2 privacy replay,
 *       privacy_block non-clobber across EPO, no_aps_cells, mock Sidecar cmd_start_tx /
 *       nmea_rx_lines / sv_in_view / reconnect replay / inflated sv count clamp)
 *   T8: 4-thread TSan concurrency stress (atomic rename reload + dynamic netlink socketpairs)
 *   Global fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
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

#include "dijun_gnss_proto.h"
#include "dijun_nlp_resolver.h"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;
static volatile sig_atomic_t g_sigusr1_hits = 0;

static void on_sigusr1(int sig)
{
    (void)sig;
    g_sigusr1_hits++;
}

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed);           \
        } else {                                                                   \
            atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed);           \
            fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg));              \
        }                                                                          \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static int write_bytes_file(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int write_text_file(const char *path, const char *s)
{
    return write_bytes_file(path, s, strlen(s));
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t n = read(fd, buf + off, cap - 1u - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    buf[off] = '\0';
    return (int)off;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

/* Exact 7-line R2 real-silicon /data/vendor/dijun/nlp_privacy.conf */
static const char k_r2_stock_privacy_conf[] =
    "# Pure Offline Location Privacy Mode Master Switch\n"
    "# Target: /data/vendor/dijun/nlp_privacy.conf (toggled by DijunControl.hap)\n"
    "# When offline_privacy_mode=1:\n"
    "#   - Tier 1 (4096-point local FNV-1a hashed LRU cache + spl07 barometer ISA) remains active (<10ms)\n"
    "#   - Tier 2 (OS4 container nlp_assist.v1) and Tier 3 (BeaconDB/HTTP) are HARD-BLOCKED (0 B outbound)\n"
    "offline_privacy_mode=0\n"
    "pure_offline_mode=0\n";

/* Cleaned R3 template avoiding literal key=1 tokens inside comment lines */
static const char k_r3_clean_privacy_conf[] =
    "# Pure Offline Location Privacy Mode Master Switch\n"
    "# Target: /data/vendor/dijun/nlp_privacy.conf (toggled by DijunControl.hap)\n"
    "# Set offline_privacy_mode to 1 (or true) to enable pure offline mode:\n"
    "#   - Tier 1 (4096-point local FNV-1a hashed LRU cache + spl07 barometer ISA) remains active (<10ms)\n"
    "#   - Tier 2 (online HTTPS geolocation) and Tier 3 (6h QEPO download) are HARD-BLOCKED (0 B outbound)\n"
    "# Set both keys to 0 (or false) for normal online geolocation and QEPO refresh.\n"
    "offline_privacy_mode=0\n"
    "pure_offline_mode=0\n";

typedef struct {
    int mode; /* 0=ok_geo_and_epo, 1=net_offline, 2=http200_bad_json, 3=record_urls */
    int calls;
    char urls[16][128];
    int url_cnt;
} MockHttpCtx;

static int mock_http_hook(const char *url, const char *method, const char *content_type,
                          const void *req_body, size_t req_len, uint32_t timeout_ms,
                          uint8_t *resp_buf, size_t resp_cap, size_t *out_resp_len,
                          int *out_http_status, void *user)
{
    (void)method;
    (void)content_type;
    (void)req_body;
    (void)req_len;
    (void)timeout_ms;
    MockHttpCtx *ctx = (MockHttpCtx *)user;
    ctx->calls++;
    if (ctx->url_cnt < 16 && url) {
        snprintf(ctx->urls[ctx->url_cnt], sizeof(ctx->urls[0]), "%s", url);
        ctx->url_cnt++;
    }
    if (ctx->mode == 1) {
        *out_http_status = 0;
        *out_resp_len = 0u;
        return -EHOSTUNREACH;
    }
    if (ctx->mode == 2) {
        const char *bad = "{\"status\":\"ok\",\"msg\":\"no_coords_here\"}";
        size_t blen = strlen(bad);
        if (blen >= resp_cap) blen = resp_cap - 1u;
        memcpy(resp_buf, bad, blen);
        *out_resp_len = blen;
        *out_http_status = 200;
        return 0;
    }
    if (ctx->mode == 3) {
        *out_http_status = 503;
        *out_resp_len = 0u;
        return -EIO;
    }
    if (url && (strstr(url, "EPO.DAT") != NULL || strstr(url, "QG_R.DAT") != NULL)) {
        size_t elen = DIJUN_NLP_EPO_RECORD_BYTES * 10u; /* 720 B valid multiple of 72 */
        if (elen > resp_cap) return -ENOSPC;
        memset(resp_buf, 0x5A, elen);
        *out_resp_len = elen;
        *out_http_status = 200;
        return 0;
    }
    const char *ok_json = "{\"location\":{\"lat\":31.230400,\"lng\":121.473700},\"accuracy\":38.0}";
    size_t jlen = strlen(ok_json);
    if (jlen >= resp_cap) return -ENOSPC;
    memcpy(resp_buf, ok_json, jlen);
    *out_resp_len = jlen;
    *out_http_status = 200;
    return 0;
}

static void test_t1_r2_privacy_replay(const char *wd)
{
    char dir[192];
    snprintf(dir, sizeof(dir), "%s/t1", wd);
    mkdir_p(dir);

    /* Confirm old naive strstr logic WOULD have misfired on R2 stock file */
    CHECK(strstr(k_r2_stock_privacy_conf, "offline_privacy_mode=1") != NULL,
          "T1: R2 stock conf contains legacy strstr trap in comment line 3");

    int parsed = -1;
    CHECK(dijun_nlp_parse_privacy_conf_text(k_r2_stock_privacy_conf,
                                            strlen(k_r2_stock_privacy_conf), &parsed) == 1 &&
              parsed == 0,
          "T1: strict parser parses embedded R2 stock conf as offline_privacy_mode=0");

    parsed = -1;
    CHECK(dijun_nlp_parse_privacy_conf_text(k_r3_clean_privacy_conf,
                                            strlen(k_r3_clean_privacy_conf), &parsed) == 1 &&
              parsed == 0,
          "T1: strict parser parses cleaned R3 template as offline_privacy_mode=0");
    CHECK(strstr(k_r3_clean_privacy_conf, "offline_privacy_mode=1") == NULL &&
              strstr(k_r3_clean_privacy_conf, "pure_offline_mode=1") == NULL,
          "T1: cleaned R3 template removes literal key=1 comment trap");

    /* Optional replay against real pulled silicon file if provided via env */
    const char *real_r2 = getenv("DIJUN_R2_PRIVACY_CONF_PATH");
    if (real_r2 && real_r2[0]) {
        char rbuf[2048];
        int rn = read_text_file(real_r2, rbuf, sizeof(rbuf));
        CHECK(rn > 0, "T1: read real pulled R2 nlp_privacy.conf");
        if (rn > 0) {
            CHECK(strstr(rbuf, "# When offline_privacy_mode=1:") != NULL,
                  "T1: real pulled R2 nlp_privacy.conf contains comment line 3 trap");
            int rmode = -1;
            CHECK(dijun_nlp_parse_privacy_conf_text(rbuf, (size_t)rn, &rmode) == 1 && rmode == 0,
                  "T1: strict parser parses real pulled R2 nlp_privacy.conf as 0");
        }
    }

    /* Full resolver lifecycle: JSON sets true, stock R2 privacy conf overrides to 0 */
    char priv_p[224], cfg_p[224], wifi_p[224], epo_p[224], epom_p[224], cache_p[224], anc_p[224];
    snprintf(priv_p, sizeof(priv_p), "%s/nlp_privacy.conf", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp_config.json", dir);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_scan.txt", dir);
    snprintf(epo_p, sizeof(epo_p), "%s/EPO.DAT", dir);
    snprintf(epom_p, sizeof(epom_p), "%s/mirror_EPO.DAT", dir);
    snprintf(cache_p, sizeof(cache_p), "%s/cache.json", dir);
    snprintf(anc_p, sizeof(anc_p), "%s/anchor.json", dir);
    (void)unlink(cache_p);
    (void)unlink(anc_p);
    (void)unlink(epo_p);
    (void)unlink(epom_p);

    CHECK(write_text_file(priv_p, k_r2_stock_privacy_conf) == 0, "T1: write R2 stock conf");
    CHECK(write_text_file(wifi_p, "# synthetic scan\n00:11:22:33:44:55,-54,5180\n") == 0,
          "T1: write wifi_scan");
    char cfg_json[4096];
    snprintf(cfg_json, sizeof(cfg_json),
             "{\n"
             "  \"enabled\": true,\n"
             "  \"offline_privacy_mode\": true,\n"
             "  \"allow_public_api\": true,\n"
             "  \"qepo_enabled\": true,\n"
             "  \"privacy_conf_path\": \"%s\",\n"
             "  \"wifi_scan_path\": \"%s\",\n"
             "  \"cache_path\": \"%s\",\n"
             "  \"anchor_path\": \"%s\",\n"
             "  \"epo_output_path\": \"%s\",\n"
             "  \"epo_mirror_path\": \"%s\"\n"
             "}\n",
             priv_p, wifi_p, cache_p, anc_p, epo_p, epom_p);
    CHECK(write_text_file(cfg_p, cfg_json) == 0, "T1: write cfg json");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T1: alloc resolver");
    if (!res) return;
    CHECK(dijun_nlp_init(res, cfg_p) == 0, "T1: dijun_nlp_init");
    CHECK(res->cfg.offline_privacy_mode == 0,
          "T1: R2 stock conf offline_privacy_mode=0 overrides JSON true despite comment trap");

    MockHttpCtx hctx;
    memset(&hctx, 0, sizeof(hctx));
    res->http_transport_hook = mock_http_hook;
    res->http_transport_user = &hctx;

    int erc = dijun_nlp_maybe_refresh_epo(res, 5000ULL, 1765000000000LL);
    CHECK(erc == 0 && res->last_epo_rc == 0 && res->last_epo_bytes == 720u,
          "T1: QEPO refresh succeeds (no -EPERM) with R2 stock comment conf");

    DijunNlpFix fix;
    memset(&fix, 0, sizeof(fix));
    int rrc = dijun_nlp_resolve(res, 6000ULL, 1765000001000LL, &fix);
    CHECK(rrc == 0 && fix.source == DIJUN_NLP_SRC_API && res->last_n_aps == 1u &&
              fabs(fix.latitude - 31.2304) < 1e-4 && fabs(fix.longitude - 121.4737) < 1e-4,
          "T1: Tier-2 online geolocation succeeds with R2 stock comment conf");
    CHECK(strcmp(dijun_nlp_classify_err_stage(res->last_err_stage, res->cfg.offline_privacy_mode,
                                              res->last_n_aps, res->last_n_cells,
                                              res->last_curl_rc, res->last_http_code, 1),
                 "ok") == 0,
          "T1: canonical stage is ok");
    free(res);
    printf("[PASS] T1: R2 nlp_privacy.conf comment replay + EPO/NLP unblocked\n");
}

static void test_t2_privacy_parser_edge_cases(const char *wd)
{
    int v = -1;
    CHECK(dijun_nlp_parse_privacy_conf_text(NULL, 5u, &v) == -EINVAL, "T2: NULL text w/ len");
    CHECK(dijun_nlp_parse_privacy_conf_text("a", 1u, NULL) == -EINVAL, "T2: NULL out");
    CHECK(dijun_nlp_parse_privacy_conf_text(NULL, 0u, &v) == 0, "T2: NULL empty");
    CHECK(dijun_nlp_parse_privacy_conf_text("", 0u, &v) == 0, "T2: empty string");

    /* Comments only */
    const char *c_only =
        "   # offline_privacy_mode=1\n"
        "\t; offline_privacy_mode=true\r\n"
        "  # pure_offline_mode=1\n"
        "   \t \r\n";
    v = 77;
    CHECK(dijun_nlp_parse_privacy_conf_text(c_only, strlen(c_only), &v) == 0 && v == 77,
          "T2: comments-only leaves out untouched");

    /* Inline comments, CRLF, leading/trailing ws, no trailing newline */
    const char *inline_0 = "  \t offline_privacy_mode = false # offline_privacy_mode=1\r\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(inline_0, strlen(inline_0), &v) == 1 && v == 0,
          "T2: inline # comment stripped & whitespace around = allowed");

    const char *inline_1 = "\v\foffline_privacy_mode=TRUE;offline_privacy_mode=0";
    CHECK(dijun_nlp_parse_privacy_conf_text(inline_1, strlen(inline_1), &v) == 1 && v == 1,
          "T2: inline ; comment stripped & uppercase TRUE no-newline EOF");

    /* UTF-8 BOM */
    const char bom_1[] = "\xEF\xBB\xBFoffline_privacy_mode=1\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(bom_1, sizeof(bom_1) - 1u, &v) == 1 && v == 1,
          "T2: UTF-8 BOM before key=1");
    const char bom_c[] = "\xEF\xBB\xBF# offline_privacy_mode=1\noffline_privacy_mode=0\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(bom_c, sizeof(bom_c) - 1u, &v) == 1 && v == 0,
          "T2: UTF-8 BOM before comment + key=0");

    /* Same-key last-wins */
    const char *lw1 = "offline_privacy_mode=1\noffline_privacy_mode=0\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(lw1, strlen(lw1), &v) == 1 && v == 0,
          "T2: offline=0 overrides earlier offline=1");
    const char *lw2 = "offline_privacy_mode=true\noffline_privacy_mode=False\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(lw2, strlen(lw2), &v) == 1 && v == 0,
          "T2: offline=False overrides earlier offline=true");
    const char *lw3 = "offline_privacy_mode=0\noffline_privacy_mode=1\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(lw3, strlen(lw3), &v) == 1 && v == 1,
          "T2: offline=1 overrides earlier offline=0");
    const char *lw4 = "pure_offline_mode=1\npure_offline_mode=0\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(lw4, strlen(lw4), &v) == 1 && v == 0,
          "T2: pure=0 overrides earlier pure=1");
    const char *lw5 = "pure_offline_mode=true\npure_offline_mode=false\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(lw5, strlen(lw5), &v) == 1 && v == 0,
          "T2: pure=false overrides earlier pure=true");

    /* Two-key Fail-Closed OR (editing only one line of stock 2-line conf must NOT leak!) */
    const char *fc1 = "offline_privacy_mode=1\npure_offline_mode=0\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(fc1, strlen(fc1), &v) == 1 && v == 1,
          "T2: Fail-Closed OR when offline=1 and pure=0");
    const char *fc2 = "offline_privacy_mode=0\npure_offline_mode=1\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(fc2, strlen(fc2), &v) == 1 && v == 1,
          "T2: Fail-Closed OR when offline=0 and pure=1");

    /* Invalid keys & values strictly rejected */
    const char *bad_lines =
        "my_offline_privacy_mode=1\n"
        "offline_privacy_mode_extra=1\n"
        "When offline_privacy_mode=1\n"
        "export offline_privacy_mode=1\n"
        "OFFLINE_PRIVACY_MODE=1\n"
        "offline_privacy_mode=\n"
        "offline_privacy_mode=2\n"
        "offline_privacy_mode=10\n"
        "offline_privacy_mode=01\n"
        "offline_privacy_mode=00\n"
        "offline_privacy_mode=yes\n"
        "offline_privacy_mode=on\n"
        "offline_privacy_mode=true1\n"
        "offline_privacy_mode=1x\n"
        "offline_privacy_mode=1 foo\n"
        "offline_privacy_mode=1=0\n"
        "offline_privacy_mode=\"1\"\n"
        "offline_privacy_mode=1\rgarbage\n"
        "# comment\roffline_privacy_mode=1\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(bad_lines, strlen(bad_lines), &v) == 0,
          "T2: all malformed/prefix/suffix/invalid-value lines rejected");

    /* Embedded NUL byte spoofing rejected */
    const char nul1[] = "# comment\0offline_privacy_mode=1\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(nul1, sizeof(nul1) - 1u, &v) == 0,
          "T2: embedded NUL after # rejected");
    const char nul2[] = "offline_privacy_mode=1\0junk\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(nul2, sizeof(nul2) - 1u, &v) == 0,
          "T2: embedded NUL inside directive line rejected");
    const char nul3[] = "offline_privacy_mode=1\0junk\noffline_privacy_mode=0\n";
    CHECK(dijun_nlp_parse_privacy_conf_text(nul3, sizeof(nul3) - 1u, &v) == 1 && v == 0,
          "T2: valid line after NUL-tainted line still parsed");

    /* Oversized line (>= DIJUN_NLP_PRIVACY_LINE_MAX=256) MUST discard whole line, never forge */
    char long_buf[1024];
    memset(long_buf, 'a', 255u);
    memcpy(long_buf + 255u, "offline_privacy_mode=1\n", 23u);
    CHECK(dijun_nlp_parse_privacy_conf_text(long_buf, 255u + 23u, &v) == 0,
          "T2: 255-byte prefix + key=1 discarded without truncation-forging key");

    memset(long_buf, 'a', 500u);
    long_buf[0] = '#';
    long_buf[1] = ' ';
    memcpy(long_buf + 500u, "offline_privacy_mode=1\noffline_privacy_mode=0\n", 46u);
    CHECK(dijun_nlp_parse_privacy_conf_text(long_buf, 500u + 46u, &v) == 1 && v == 0,
          "T2: 522-byte comment line discarded, following line parsed cleanly");

    /* Header > 512 B (exceeds old fixed buf[512]!) */
    char big_hdr[1200];
    size_t bh_pos = 0u;
    for (int i = 0; i < 12; ++i) {
        int wn = snprintf(big_hdr + bh_pos, sizeof(big_hdr) - bh_pos,
                          "# Header line %02d padding text offline_privacy_mode=0 ......\n", i);
        if (wn > 0) bh_pos += (size_t)wn;
    }
    memcpy(big_hdr + bh_pos, "offline_privacy_mode=1\n", 23u);
    bh_pos += 23u;
    CHECK(bh_pos > 700u, "T2: header exceeds old 512 B limit");
    CHECK(dijun_nlp_parse_privacy_conf_text(big_hdr, bh_pos, &v) == 1 && v == 1,
          "T2: directive past byte 700 parsed cleanly");

    /* 64 KiB cap boundary: partial line crossing byte 65536 MUST be discarded */
    size_t cap_sz = DIJUN_NLP_PRIVACY_MAX_BYTES + 16u;
    char *cap_buf = (char *)malloc(cap_sz);
    CHECK(cap_buf != NULL, "T2: malloc 64KiB+16");
    if (cap_buf) {
        size_t pos = 0u;
        const char *pad = "# 0123456789abcdef0123456789abcdef\n";
        size_t plen = strlen(pad);
        while (pos + plen + 22u <= DIJUN_NLP_PRIVACY_MAX_BYTES) {
            memcpy(cap_buf + pos, pad, plen);
            pos += plen;
        }
        /* Pad with spaces + newline so "offline_privacy_mode=1" ends at exact byte 65536 */
        size_t need = DIJUN_NLP_PRIVACY_MAX_BYTES - pos - 22u;
        if (need > 0u) {
            cap_buf[pos++] = '#';
            for (size_t k = 1u; k + 1u < need; ++k) cap_buf[pos++] = ' ';
            if (need >= 2u) cap_buf[pos++] = '\n';
        }
        memcpy(cap_buf + pos, "offline_privacy_mode=12\n", 24u);
        size_t total = pos + 24u;
        CHECK(total > DIJUN_NLP_PRIVACY_MAX_BYTES, "T2: cap_buf crosses 64 KiB boundary");
        CHECK(dijun_nlp_parse_privacy_conf_text(cap_buf, total, &v) == 0,
              "T2: offline_privacy_mode=12 split at 64 KiB cap NOT forged into =1");

        /* Same test via real file streaming in dijun_nlp_reload_privacy_conf */
        char dir[192], pfile[224], ptmp[224], psym[224], pfifo[224], pdir[224];
        snprintf(dir, sizeof(dir), "%s/t2", wd);
        mkdir_p(dir);
        snprintf(pfile, sizeof(pfile), "%s/priv.conf", dir);
        snprintf(ptmp, sizeof(ptmp), "%s/priv.conf.new", dir);
        snprintf(psym, sizeof(psym), "%s/priv.sym", dir);
        snprintf(pfifo, sizeof(pfifo), "%s/priv.fifo", dir);
        snprintf(pdir, sizeof(pdir), "%s/priv.dir", dir);

        DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
        CHECK(res != NULL, "T2: alloc res");
        if (res) {
            dijun_nlp_config_defaults(&res->cfg);
            snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", pfile);
            CHECK(write_bytes_file(pfile, cap_buf, total) == 0, "T2: write 64KiB+ file");
            res->cfg.offline_privacy_mode = 0;
            CHECK(dijun_nlp_reload_privacy_conf(res, 1) == 0 && res->cfg.offline_privacy_mode == 0,
                  "T2: file stream discards partial line at 64 KiB cap");

            /* Rewrite with >512B header + pure_offline_mode=1, then atomic rename to offline=0 */
            CHECK(write_bytes_file(pfile, big_hdr, bh_pos) == 0, "T2: write big_hdr");
            CHECK(dijun_nlp_reload_privacy_conf(res, 0) == 1 && res->cfg.offline_privacy_mode == 1,
                  "T2: reload picks up >512B file");

            /* Atomic rename with exact same mtime (futimens) -> inode/size change forces reload */
            struct stat st_old;
            CHECK(stat(pfile, &st_old) == 0, "T2: stat old");
            CHECK(write_text_file(ptmp, "offline_privacy_mode=0\n") == 0, "T2: write ptmp");
            struct timespec ts[2] = { st_old.st_atim, st_old.st_mtim };
            int tfd = open(ptmp, O_RDWR | O_CLOEXEC);
            if (tfd >= 0) {
                (void)futimens(tfd, ts);
                close(tfd);
            }
            CHECK(rename(ptmp, pfile) == 0, "T2: atomic rename");
            CHECK(dijun_nlp_reload_privacy_conf(res, 0) == 1 && res->cfg.offline_privacy_mode == 0,
                  "T2: same-mtime atomic rename detected via ino/size and overrides to 0");

            /* Deletion clears present bit safely */
            CHECK(unlink(pfile) == 0, "T2: unlink pfile");
            CHECK(dijun_nlp_reload_privacy_conf(res, 0) == 0 && res->privacy_conf_present == 0,
                  "T2: deleted file clears privacy_conf_present");

            /* Symlink, FIFO, and directory must be rejected without blocking */
            CHECK(write_text_file(ptmp, "offline_privacy_mode=1\n") == 0, "T2: write symlink target");
            (void)unlink(psym);
            CHECK(symlink(ptmp, psym) == 0, "T2: create symlink");
            snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", psym);
            CHECK(dijun_nlp_reload_privacy_conf(res, 1) == 0 && res->cfg.offline_privacy_mode == 0,
                  "T2: symlink privacy conf rejected (O_NOFOLLOW/lstat)");

            (void)unlink(pfifo);
            CHECK(mkfifo(pfifo, 0644) == 0, "T2: create fifo");
            snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", pfifo);
            CHECK(dijun_nlp_reload_privacy_conf(res, 1) == 0 && res->cfg.offline_privacy_mode == 0,
                  "T2: FIFO privacy conf rejected without blocking");

            (void)mkdir(pdir, 0755);
            snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", pdir);
            CHECK(dijun_nlp_reload_privacy_conf(res, 1) == 0 && res->cfg.offline_privacy_mode == 0,
                  "T2: directory privacy conf rejected");

            free(res);
        }
        free(cap_buf);
    }
    printf("[PASS] T2: strict line-by-line privacy conf parser edge cases\n");
}

static void test_t3_json_and_cascade_dedup(const char *wd)
{
    char dir[384], cfg_p[416];
    snprintf(dir, sizeof(dir), "%s/t3", wd);
    mkdir_p(dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp.json", dir);

    const char *tricky_json =
        "{\n"
        "  \"_comment\": \"When \\\"offline_privacy_mode\\\":true and \\\"enabled\\\":false\",\n"
        "  \"offline_privacy_mode_note\": true,\n"
        "  \"enabled\": true,\n"
        "  \"offline_privacy_mode\": false,\n"
        "  \"allow_public_api\": true,\n"
        "  \"privacy_conf_path\": \"/nonexistent/dijun_r3_test_priv.conf\",\n"
        "  \"fallback_scheme\": \"https\",\n"
        "  \"fallback_host\": \"ip.sb\",\n"
        "  \"fallback_port\": 443,\n"
        "  \"fallback_path\": \"/geoip\"\n"
        "}\n";
    CHECK(write_text_file(cfg_p, tricky_json) == 0, "T3: write tricky json");
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T3: alloc res");
    if (!res) return;
    CHECK(dijun_nlp_init(res, cfg_p) == 0, "T3: init tricky json");
    CHECK(res->cfg.enabled == 1 && res->cfg.offline_privacy_mode == 0,
          "T3: JSON parser ignores escaped keys inside string values & prefix keys");

    /* Exact host dedup: fallback_host="ip.sb" must NOT skip "https://api.ip.sb:443/geoip" */
    MockHttpCtx hctx;
    memset(&hctx, 0, sizeof(hctx));
    hctx.mode = 3;
    res->http_transport_hook = mock_http_hook;
    res->http_transport_user = &hctx;
    DijunNlpFix fix;
    memset(&fix, 0, sizeof(fix));
    CHECK(dijun_nlp_resolve(res, 1000ULL, 1765000000000LL, &fix) < 0, "T3: cascade all 503");
    int saw_api_ip_sb = 0;
    for (int i = 0; i < hctx.url_cnt; ++i) {
        if (strcmp(hctx.urls[i], "https://api.ip.sb:443/geoip") == 0) saw_api_ip_sb = 1;
    }
    CHECK(saw_api_ip_sb == 1, "T3: exact host dedup does not skip api.ip.sb when fallback_host=ip.sb");

    /* When fallback_host="api.ip.sb", cascade MUST skip duplicate api.ip.sb */
    snprintf(res->cfg.fallback_host, sizeof(res->cfg.fallback_host), "api.ip.sb");
    memset(&hctx, 0, sizeof(hctx));
    hctx.mode = 3;
    CHECK(dijun_nlp_resolve(res, 60000ULL, 1765000060000LL, &fix) < 0, "T3: cascade skip dup");
    int cnt_api_ip_sb = 0;
    for (int i = 0; i < hctx.url_cnt; ++i) {
        if (strcmp(hctx.urls[i], "https://api.ip.sb:443/geoip") == 0) cnt_api_ip_sb++;
    }
    CHECK(cnt_api_ip_sb == 1, "T3: exact host dedup calls api.ip.sb once when primary");

    /* Provider response edge cases */
    double lat = 0.0, lon = 0.0, alt = 0.0;
    int has_alt = 0;
    float acc = 0.0f;
    CHECK(dijun_nlp_parse_provider_response(
              "{\"note\":\"escaped \\\"location\\\":\\\"0,0\\\"\",\"lat\":31.2304,\"lon\":121.4737}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              fabs(lat - 31.2304) < 1e-4,
          "T3: string-value location ignored");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"error\":{\"code\":404},\"lat\":31.23,\"lon\":121.47}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: nested error code 404 rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"lat\":31.23abc,\"lon\":121.47}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: trailing garbage on number rejected");
    free(res);
    printf("[PASS] T3: JSON string-aware parser & exact cascade host dedup\n");
}

/* Helpers to build synthetic Netlink/Generic Netlink/nl80211 packets */
static size_t append_nla(uint8_t *buf, size_t off, size_t cap,
                         uint16_t type, const void *payload, size_t plen)
{
    size_t raw = (size_t)NLA_HDRLEN + plen;
    size_t aligned = (raw + 3u) & ~(size_t)3u;
    if (off + aligned > cap || raw > 65535u) return 0u;
    struct nlattr na;
    na.nla_len = (uint16_t)raw;
    na.nla_type = type;
    memcpy(buf + off, &na, sizeof(na));
    if (plen > 0u && payload) {
        memcpy(buf + off + NLA_HDRLEN, payload, plen);
    }
    if (aligned > raw) {
        memset(buf + off + raw, 0, aligned - raw);
    }
    return off + aligned;
}

/* Build a CTRL_CMD_GETFAMILY reply of exact target_size (>= 4096, e.g. 12288 or 65536 B)
 * with dummy CTRL_ATTR_OPS padding BEFORE CTRL_ATTR_FAMILY_ID so any truncation loses fam_id! */
static uint8_t *build_large_getfamily_pkt(size_t target_size, uint32_t seq, uint16_t flags,
                                          uint16_t fam_id, size_t *out_len)
{
    size_t aligned_target = (target_size + 3u) & ~(size_t)3u;
    uint8_t *buf = (uint8_t *)calloc(1u, aligned_target);
    if (!buf) return NULL;
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr gh;
    memset(&gh, 0, sizeof(gh));
    gh.cmd = CTRL_CMD_NEWFAMILY;
    gh.version = 1u;
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));

    /* Fill with many 96-byte dummy CTRL_ATTR_OPS attributes (mimicking MT6639 122+ ops) */
    uint8_t dummy_op[92];
    memset(dummy_op, 0x33, sizeof(dummy_op));
    size_t tail_reserve = (fam_id != 0u) ? 8u : 0u; /* CTRL_ATTR_FAMILY_ID (4 hdr + 2 val + 2 pad) */
    while (off + tail_reserve + 96u <= aligned_target) {
        off = append_nla(buf, off, aligned_target, CTRL_ATTR_OPS, dummy_op, sizeof(dummy_op));
    }
    if (off + tail_reserve + (size_t)NLA_HDRLEN <= aligned_target) {
        size_t rem_payload = aligned_target - off - tail_reserve - (size_t)NLA_HDRLEN;
        if (rem_payload == 0u) {
            off = append_nla(buf, off, aligned_target, CTRL_ATTR_MCAST_GROUPS, NULL, 0u);
        } else if (rem_payload <= 65000u) {
            uint8_t *pad = (uint8_t *)calloc(1u, rem_payload);
            if (!pad) {
                free(buf);
                return NULL;
            }
            off = append_nla(buf, off, aligned_target, CTRL_ATTR_MCAST_GROUPS, pad, rem_payload);
            free(pad);
        }
    }
    if (fam_id != 0u) {
        off = append_nla(buf, off, aligned_target, CTRL_ATTR_FAMILY_ID, &fam_id, sizeof(fam_id));
    }
    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)off;
    nlh.nlmsg_type = GENL_ID_CTRL;
    nlh.nlmsg_flags = flags;
    nlh.nlmsg_seq = seq;
    memcpy(buf, &nlh, sizeof(nlh));
    *out_len = off;
    return buf;
}

static size_t build_scan_bss_msg(uint8_t *buf, size_t cap, uint32_t seq, uint16_t fam_id,
                                 uint16_t flags, const uint8_t mac[6], uint32_t freq_mhz,
                                 int32_t sig_mbm, size_t ie_pad_bytes)
{
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    if (off > cap) return 0u;
    struct genlmsghdr gh;
    memset(&gh, 0, sizeof(gh));
    gh.cmd = NL80211_CMD_NEW_SCAN_RESULTS;
    gh.version = 1u;
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));

    /* Optional large vendor IE pad attribute BEFORE BSS so fixed small buffer truncates BSS */
    while (ie_pad_bytes >= 1024u) {
        uint8_t z[1020];
        memset(z, 0x22, sizeof(z));
        size_t noff = append_nla(buf, off, cap, NL80211_ATTR_IE, z, sizeof(z));
        if (noff == 0u) return 0u;
        off = noff;
        ie_pad_bytes -= 1024u;
    }

    size_t bss_start = off;
    if (bss_start + (size_t)NLA_HDRLEN > cap) return 0u;
    off += (size_t)NLA_HDRLEN;
    off = append_nla(buf, off, cap, NL80211_BSS_BSSID, mac, 6u);
    if (off == 0u) return 0u;
    off = append_nla(buf, off, cap, NL80211_BSS_FREQUENCY, &freq_mhz, sizeof(freq_mhz));
    if (off == 0u) return 0u;
    off = append_nla(buf, off, cap, NL80211_BSS_SIGNAL_MBM, &sig_mbm, sizeof(sig_mbm));
    if (off == 0u) return 0u;
    struct nlattr bss_hdr;
    bss_hdr.nla_len = (uint16_t)(off - bss_start);
    bss_hdr.nla_type = NL80211_ATTR_BSS | NLA_F_NESTED;
    memcpy(buf + bss_start, &bss_hdr, sizeof(bss_hdr));

    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)off;
    nlh.nlmsg_type = fam_id;
    nlh.nlmsg_flags = flags;
    nlh.nlmsg_seq = seq;
    memcpy(buf, &nlh, sizeof(nlh));
    return off;
}

static size_t build_done_msg(uint8_t *buf, size_t cap, uint32_t seq)
{
    size_t len = (size_t)NLMSG_LENGTH(0);
    if (len > cap) return 0u;
    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)len;
    nlh.nlmsg_type = NLMSG_DONE;
    nlh.nlmsg_flags = NLM_F_MULTI;
    nlh.nlmsg_seq = seq;
    memcpy(buf, &nlh, sizeof(nlh));
    return len;
}

static size_t build_error_msg(uint8_t *buf, size_t cap, uint32_t seq, int err_val)
{
    size_t len = (size_t)NLMSG_LENGTH(sizeof(struct nlmsgerr));
    if (len > cap) return 0u;
    struct nlmsghdr nlh;
    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len = (uint32_t)len;
    nlh.nlmsg_type = NLMSG_ERROR;
    nlh.nlmsg_seq = seq;
    memcpy(buf, &nlh, sizeof(nlh));
    struct nlmsgerr ne;
    memset(&ne, 0, sizeof(ne));
    ne.error = err_val;
    memcpy(buf + NLMSG_HDRLEN, &ne, sizeof(ne));
    return len;
}

static int make_dgram_pair(int sv[2], int buf_sz)
{
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
        return -1;
    }
    (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    return 0;
}

typedef struct {
    int peer_fd;
    size_t fam_size;
    uint16_t fam_id;
    int scenario; /* 0=normal_multi_scan, 1=empty_scan_station_fb, 2=multi_fam, 3=fam_err, 4=scan_err */
    pthread_t sig_target;
    int send_sigusr1;
} MockNlServerArg;

static int wait_recv_req(int fd, uint8_t *buf, size_t cap, int tmo_ms, uint32_t *out_seq)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    for (;;) {
        int rc = poll(&pfd, 1, tmo_ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return -1;
        ssize_t n = recv(fd, buf, cap, 0);
        if (n < (ssize_t)sizeof(struct nlmsghdr)) return -1;
        struct nlmsghdr nh;
        memcpy(&nh, buf, sizeof(nh));
        if (out_seq) *out_seq = nh.nlmsg_seq;
        return (int)n;
    }
}

static void *mock_nl_server_thread(void *arg)
{
    MockNlServerArg *a = (MockNlServerArg *)arg;
    uint8_t req[256];
    uint32_t seq = 0u;
    if (wait_recv_req(a->peer_fd, req, sizeof(req), 1000, &seq) < 0) return NULL;
    if (a->send_sigusr1) {
        usleep(15000);
        (void)pthread_kill(a->sig_target, SIGUSR1);
        usleep(15000);
    }

    if (a->scenario == 3) {
        uint8_t ebuf[64];
        size_t elen = build_error_msg(ebuf, sizeof(ebuf), seq, -ENOENT);
        (void)send(a->peer_fd, ebuf, elen, MSG_NOSIGNAL);
        return NULL;
    }

    /* Prepend a stale seq=99 message before real GETFAMILY reply */
    uint8_t stale[64];
    size_t slen = build_done_msg(stale, sizeof(stale), 99u);
    (void)send(a->peer_fd, stale, slen, MSG_NOSIGNAL);

    if (a->scenario == 2) {
        size_t f1 = 0u;
        uint8_t *p1 = build_large_getfamily_pkt(a->fam_size, seq, NLM_F_MULTI, a->fam_id, &f1);
        if (p1) {
            (void)send(a->peer_fd, p1, f1, MSG_NOSIGNAL);
            free(p1);
        }
        uint8_t dbuf[64];
        size_t dlen = build_done_msg(dbuf, sizeof(dbuf), seq);
        (void)send(a->peer_fd, dbuf, dlen, MSG_NOSIGNAL);
    } else {
        size_t flen = 0u;
        uint8_t *fpkt = build_large_getfamily_pkt(a->fam_size, seq, 0u, a->fam_id, &flen);
        if (fpkt) {
            (void)send(a->peer_fd, fpkt, flen, MSG_NOSIGNAL);
            free(fpkt);
        }
    }

    /* Wait for GET_SCAN (seq=2) */
    if (wait_recv_req(a->peer_fd, req, sizeof(req), 1000, &seq) < 0) return NULL;
    if (a->scenario == 4) {
        uint8_t ebuf[64];
        size_t elen = build_error_msg(ebuf, sizeof(ebuf), seq, -EPERM);
        (void)send(a->peer_fd, ebuf, elen, MSG_NOSIGNAL);
        return NULL;
    }
    if (a->scenario == 1) {
        uint8_t dbuf[64];
        size_t dlen = build_done_msg(dbuf, sizeof(dbuf), seq);
        (void)send(a->peer_fd, dbuf, dlen, MSG_NOSIGNAL);

        /* Expect GET_STATION fallback (seq=3) and reply with >18 KiB padded NEW_STATION */
        if (wait_recv_req(a->peer_fd, req, sizeof(req), 1000, &seq) < 0) return NULL;
        size_t scap = 20480u;
        uint8_t *sbuf = (uint8_t *)calloc(1u, scap);
        if (sbuf) {
            size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
            struct genlmsghdr gh = { .cmd = NL80211_CMD_NEW_STATION, .version = 1u, .reserved = 0u };
            memcpy(sbuf + NLMSG_HDRLEN, &gh, sizeof(gh));
            uint8_t pad[1020];
            memset(pad, 0x44, sizeof(pad));
            for (int k = 0; k < 18; ++k) {
                off = append_nla(sbuf, off, scap, NL80211_ATTR_IE, pad, sizeof(pad));
            }
            const uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
            off = append_nla(sbuf, off, scap, NL80211_ATTR_MAC, mac, 6u);
            size_t sta_off = off;
            off += (size_t)NLA_HDRLEN;
            int8_t sig = -49;
            off = append_nla(sbuf, off, scap, NL80211_STA_INFO_SIGNAL, &sig, 1u);
            struct nlattr sh = { .nla_len = (uint16_t)(off - sta_off),
                                 .nla_type = NL80211_ATTR_STA_INFO | NLA_F_NESTED };
            memcpy(sbuf + sta_off, &sh, sizeof(sh));
            struct nlmsghdr nh;
            memset(&nh, 0, sizeof(nh));
            nh.nlmsg_len = (uint32_t)off;
            nh.nlmsg_type = a->fam_id;
            nh.nlmsg_flags = NLM_F_MULTI;
            nh.nlmsg_seq = seq;
            memcpy(sbuf, &nh, sizeof(nh));
            (void)send(a->peer_fd, sbuf, off, MSG_NOSIGNAL);
            free(sbuf);
        }
        dlen = build_done_msg(dbuf, sizeof(dbuf), seq);
        (void)send(a->peer_fd, dbuf, dlen, MSG_NOSIGNAL);
        return NULL;
    }

    /* Multi-packet GET_SCAN: stale seq=1, large 24,576 B packet, dup/zero/bcast MACs, 6GHz AP, DONE */
    slen = build_done_msg(stale, sizeof(stale), 1u);
    (void)send(a->peer_fd, stale, slen, MSG_NOSIGNAL);

    size_t lcap = 26624u;
    uint8_t *lbuf = (uint8_t *)calloc(1u, lcap);
    if (lbuf) {
        const uint8_t m1[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x01 };
        size_t l1 = build_scan_bss_msg(lbuf, lcap, seq, a->fam_id, NLM_F_MULTI,
                                       m1, 6155u, -5300, 24576u);
        (void)send(a->peer_fd, lbuf, l1, MSG_NOSIGNAL);

        /* Second packet packed with 3 nlmsghdr: duplicate m1, zero MAC, valid m2 (out-of-range RSSI) */
        memset(lbuf, 0, 1024u);
        size_t p = 0u;
        size_t n1 = build_scan_bss_msg(lbuf + p, 1024u - p, seq, a->fam_id, NLM_F_MULTI,
                                       m1, 5180u, -6000, 0u);
        p += (n1 + 3u) & ~(size_t)3u;
        const uint8_t mz[6] = { 0, 0, 0, 0, 0, 0 };
        size_t nz = build_scan_bss_msg(lbuf + p, 1024u - p, seq, a->fam_id, NLM_F_MULTI,
                                       mz, 2412u, -5000, 0u);
        p += (nz + 3u) & ~(size_t)3u;
        const uint8_t m2[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x02 };
        size_t n2 = build_scan_bss_msg(lbuf + p, 1024u - p, seq, a->fam_id, NLM_F_MULTI,
                                       m2, 5745u, 500, 0u); /* +5 dBm invalid -> clamp -70 */
        p += (n2 + 3u) & ~(size_t)3u;
        (void)send(a->peer_fd, lbuf, p, MSG_NOSIGNAL);

        /* Third packet: broadcast MAC + valid m3 + NLMSG_DONE */
        memset(lbuf, 0, 1024u);
        p = 0u;
        const uint8_t mb[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
        size_t nb = build_scan_bss_msg(lbuf + p, 1024u - p, seq, a->fam_id, NLM_F_MULTI,
                                       mb, 2437u, -5500, 0u);
        p += (nb + 3u) & ~(size_t)3u;
        const uint8_t m3[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x03 };
        size_t n3 = build_scan_bss_msg(lbuf + p, 1024u - p, seq, a->fam_id, NLM_F_MULTI,
                                       m3, 2462u, -7800, 0u);
        p += (n3 + 3u) & ~(size_t)3u;
        size_t nd = build_done_msg(lbuf + p, 1024u - p, seq);
        p += nd;
        (void)send(a->peer_fd, lbuf, p, MSG_NOSIGNAL);
        free(lbuf);
    }
    return NULL;
}

static void run_nl_scenario(size_t fam_size, uint16_t fam_id, int scenario, int send_sig,
                            uint32_t expect_cnt, uint16_t expect_fam, int expect_done,
                            const char *label)
{
    int sv[2] = { -1, -1 };
    CHECK(make_dgram_pair(sv, 524288) == 0, label);
    if (sv[0] < 0) return;

    MockNlServerArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.peer_fd = sv[1];
    arg.fam_size = fam_size;
    arg.fam_id = fam_id;
    arg.scenario = scenario;
    arg.sig_target = pthread_self();
    arg.send_sigusr1 = send_sig;

    pthread_t th;
    CHECK(pthread_create(&th, NULL, mock_nl_server_thread, &arg) == 0, label);

    DijunNlpWifiAp aps[8];
    memset(aps, 0, sizeof(aps));
    uint16_t got_fam = 0u;
    int scan_done = 0;
    uint32_t cnt = dijun_nlp_harvest_nl80211_on_fd(sv[0], 3u, 500, aps, 0u, 8u, &got_fam, &scan_done);

    (void)pthread_join(th, NULL);
    close(sv[0]);
    close(sv[1]);

    CHECK(got_fam == expect_fam, label);
    CHECK(scan_done == expect_done, label);
    CHECK(cnt == expect_cnt, label);
    if (scenario == 0 && cnt == 3u) {
        CHECK(strcmp(aps[0].bssid, "02:10:20:30:40:01") == 0 &&
                  aps[0].freq_mhz == 6155 && aps[0].rssi_dbm == -53,
              "T4: 24KiB 6GHz BSS parsed accurately");
        CHECK(strcmp(aps[1].bssid, "02:10:20:30:40:02") == 0 &&
                  aps[1].freq_mhz == 5745 && aps[1].rssi_dbm == -70,
              "T4: dedup + out-of-range RSSI clamped to -70");
        CHECK(strcmp(aps[2].bssid, "02:10:20:30:40:03") == 0 &&
                  aps[2].freq_mhz == 2462 && aps[2].rssi_dbm == -78,
              "T4: third BSS after broadcast MAC parsed");
    } else if (scenario == 1 && cnt == 1u) {
        CHECK(strcmp(aps[0].bssid, "aa:bb:cc:dd:ee:ee") == 0 && aps[0].rssi_dbm == -49,
              "T4: >18KiB GET_STATION fallback AP parsed accurately");
    }
}

static void test_t4_dynamic_netlink_recv(void)
{
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_sigusr1; /* intentionally NO SA_RESTART to test EINTR retry */
    CHECK(sigaction(SIGUSR1, &sa, &old_sa) == 0, "T4: install SIGUSR1");

    /* 12,288 B GETFAMILY (exceeds legacy 8,192 B) + multi-packet 24 KiB GET_SCAN */
    run_nl_scenario(12288u, 31u, 0, 0, 3u, 31u, 1, "T4: 12,288B GETFAMILY + multi GET_SCAN");
    /* 65,536 B GETFAMILY (exceeds both 8,192 B and R2 16,384 B) + multi-packet GET_SCAN */
    run_nl_scenario(65536u, 42u, 0, 0, 3u, 42u, 1, "T4: 65,536B GETFAMILY + multi GET_SCAN");
    /* 12,288 B GETFAMILY with EINTR signal delivered mid-poll */
    g_sigusr1_hits = 0;
    run_nl_scenario(12288u, 33u, 0, 1, 3u, 33u, 1, "T4: EINTR retry during 12,288B GETFAMILY");
    CHECK(g_sigusr1_hits >= 1, "T4: SIGUSR1 was actually delivered");
    /* NLM_F_MULTI GETFAMILY + NLMSG_DONE */
    run_nl_scenario(16384u, 29u, 2, 0, 3u, 29u, 1, "T4: NLM_F_MULTI 16,384B GETFAMILY");
    /* Empty GET_SCAN -> >18 KiB GET_STATION fallback */
    run_nl_scenario(12288u, 27u, 1, 0, 1u, 27u, 1, "T4: empty GET_SCAN -> 18KiB GET_STATION");
    /* NLMSG_ERROR on GETFAMILY (-ENOENT) */
    run_nl_scenario(4096u, 27u, 3, 0, 0u, 0u, 0, "T4: NLMSG_ERROR on GETFAMILY");
    /* NLMSG_ERROR on GET_SCAN (-EPERM) */
    run_nl_scenario(12288u, 27u, 4, 0, 0u, 27u, 0, "T4: NLMSG_ERROR on GET_SCAN");

    (void)sigaction(SIGUSR1, &old_sa, NULL);

    /* Direct dijun_nlp_nl_recv_alloc edge tests: invalid args, EAGAIN, 0-byte drain, oversize drain */
    uint8_t *rx = NULL;
    size_t rlen = 0u;
    CHECK(dijun_nlp_nl_recv_alloc(-1, 64u, 4096u, &rx, &rlen) == -EINVAL, "T4: bad fd");
    CHECK(dijun_nlp_nl_recv_alloc(0, 0u, 4096u, &rx, &rlen) == -EINVAL, "T4: min_cap=0");
    CHECK(dijun_nlp_nl_recv_alloc(0, 8192u, 4096u, &rx, &rlen) == -EINVAL, "T4: min>max");
    CHECK(dijun_nlp_nl_recv_alloc(0, 64u, DIJUN_NLP_NL_MAX_CAP + 1u, &rx, &rlen) == -EINVAL,
          "T4: max_cap > 1 MiB rejected");

    int sv[2] = { -1, -1 };
    CHECK(make_dgram_pair(sv, 262144) == 0, "T4: edge socketpair");
    if (sv[0] >= 0) {
        /* EAGAIN on empty non-blocking socket */
        int rc = dijun_nlp_nl_recv_alloc(sv[0], 64u, 4096u, &rx, &rlen);
        CHECK(rc == -EAGAIN || rc == -EWOULDBLOCK, "T4: EAGAIN on empty socket");
        CHECK(rx == NULL && rlen == 0u, "T4: outputs zeroed on EAGAIN");

        /* 0-byte datagram drained -> returns -EPROTO, subsequent frame readable */
        CHECK(send(sv[1], "", 0u, MSG_NOSIGNAL) == 0, "T4: send 0B dgram");
        CHECK(send(sv[1], "OK12", 4u, MSG_NOSIGNAL) == 4, "T4: send OK12");
        CHECK(dijun_nlp_nl_recv_alloc(sv[0], 64u, 4096u, &rx, &rlen) == -EPROTO && rx == NULL,
              "T4: 0B dgram returns -EPROTO");
        CHECK(dijun_nlp_nl_recv_alloc(sv[0], 64u, 4096u, &rx, &rlen) == 0 &&
                  rlen == 4u && memcmp(rx, "OK12", 4u) == 0,
              "T4: frame after drained 0B dgram readable");
        free(rx);
        rx = NULL;

        /* Oversized (> max_cap) datagram drained -> returns -EMSGSIZE, next frame readable */
        uint8_t *big = (uint8_t *)calloc(1u, 12288u);
        CHECK(big != NULL, "T4: alloc 12288B");
        if (big) {
            memset(big, 0x77, 12288u);
            CHECK(send(sv[1], big, 12288u, MSG_NOSIGNAL) == 12288, "T4: send 12288B");
            CHECK(send(sv[1], "NEXT", 4u, MSG_NOSIGNAL) == 4, "T4: send NEXT");
            CHECK(dijun_nlp_nl_recv_alloc(sv[0], 64u, 8192u, &rx, &rlen) == -EMSGSIZE && rx == NULL,
                  "T4: oversized 12288B > max_cap 8192 returns -EMSGSIZE");
            CHECK(dijun_nlp_nl_recv_alloc(sv[0], 64u, 8192u, &rx, &rlen) == 0 &&
                      rlen == 4u && memcmp(rx, "NEXT", 4u) == 0,
                  "T4: frame after drained oversized dgram readable");
            free(rx);
            rx = NULL;
            free(big);
        }
        close(sv[0]);
        close(sv[1]);
    }

    /* Truncated, malformed, overflow, and unaligned netlink negative tests (ASan+UBSan) */
    uint16_t fid = 0u;
    int is_m = 0, s_end = 0;
    DijunNlpWifiAp taps[4];
    uint32_t tcnt = 0u;
    uint8_t bad[64];
    memset(bad, 0, sizeof(bad));
    CHECK(dijun_nlp_parse_genl_getfamily_msg(NULL, 16u, 1u, &fid, &is_m, &s_end) == -EMSGSIZE,
          "T4: NULL getfamily");
    CHECK(dijun_nlp_parse_genl_getfamily_msg(bad, 8u, 1u, &fid, &is_m, &s_end) == -EMSGSIZE,
          "T4: 8B short getfamily");
    CHECK(dijun_nlp_parse_genl_getfamily_msg(bad, 16u, 1u, &fid, &is_m, &s_end) == -EMSGSIZE,
          "T4: nlmsg_len=0 getfamily");
    CHECK(dijun_nlp_parse_nl80211_scan_msg_seq(bad, 8u, 2u, taps, &tcnt, 4u) == -EMSGSIZE,
          "T4: 8B short scan");
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = 0xFFFFFFFFu;
    nh.nlmsg_type = GENL_ID_CTRL;
    nh.nlmsg_seq = 1u;
    memcpy(bad, &nh, sizeof(nh));
    CHECK(dijun_nlp_parse_genl_getfamily_msg(bad, 32u, 1u, &fid, &is_m, &s_end) == -EMSGSIZE,
          "T4: nlmsg_len=0xFFFFFFFF getfamily");
    nh.nlmsg_seq = 2u;
    memcpy(bad, &nh, sizeof(nh));
    CHECK(dijun_nlp_parse_nl80211_scan_msg_seq(bad, 32u, 2u, taps, &tcnt, 4u) == -EMSGSIZE,
          "T4: nlmsg_len=0xFFFFFFFF scan");
    CHECK(dijun_nlp_parse_nl80211_station_msg_seq(bad, 32u, 2u, taps, &tcnt, 4u) == 0 && tcnt == 0u,
          "T4: nlmsg_len=0xFFFFFFFF station");

    /* Truncated NLMSG_ERROR (missing struct nlmsgerr) */
    nh.nlmsg_len = (uint32_t)sizeof(nh);
    nh.nlmsg_type = NLMSG_ERROR;
    nh.nlmsg_seq = 1u;
    memcpy(bad, &nh, sizeof(nh));
    CHECK(dijun_nlp_parse_genl_getfamily_msg(bad, sizeof(nh), 1u, &fid, &is_m, &s_end) == -EMSGSIZE,
          "T4: short NLMSG_ERROR getfamily");
    nh.nlmsg_seq = 2u;
    memcpy(bad, &nh, sizeof(nh));
    CHECK(dijun_nlp_parse_nl80211_scan_msg_seq(bad, sizeof(nh), 2u, taps, &tcnt, 4u) == -EMSGSIZE,
          "T4: short NLMSG_ERROR scan");

    /* Malformed unaligned trailing nla_len (must not underflow size_t) */
    memset(bad, 0, sizeof(bad));
    nh.nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN) + 6u; /* 26 B, unaligned */
    nh.nlmsg_type = GENL_ID_CTRL;
    nh.nlmsg_seq = 1u;
    memcpy(bad + 1u, &nh, sizeof(nh)); /* intentionally unaligned buffer base + 1 */
    struct genlmsghdr ugh = { .cmd = CTRL_CMD_NEWFAMILY, .version = 1u, .reserved = 0u };
    memcpy(bad + 1u + NLMSG_HDRLEN, &ugh, sizeof(ugh));
    struct nlattr na = { .nla_len = 6u, .nla_type = CTRL_ATTR_FAMILY_ID };
    memcpy(bad + 1u + NLMSG_LENGTH(GENL_HDRLEN), &na, sizeof(na));
    uint16_t raw_fid = 55u;
    memcpy(bad + 1u + NLMSG_LENGTH(GENL_HDRLEN) + NLA_HDRLEN, &raw_fid, sizeof(raw_fid));
    fid = 0u;
    CHECK(dijun_nlp_parse_genl_getfamily_msg(bad + 1u, nh.nlmsg_len, 1u, &fid, &is_m, &s_end) == 1 &&
              fid == 55u,
          "T4: unaligned buffer + unaligned final nla_len safe under UBSan");

    /* Bad nla_len = 0 and nla_len > remaining inside scan msg */
    memset(bad, 0, sizeof(bad));
    nh.nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN) + 8u;
    nh.nlmsg_type = 27u;
    nh.nlmsg_flags = NLM_F_MULTI;
    nh.nlmsg_seq = 2u;
    memcpy(bad, &nh, sizeof(nh));
    struct genlmsghdr sgh = { .cmd = NL80211_CMD_NEW_SCAN_RESULTS, .version = 1u, .reserved = 0u };
    memcpy(bad + NLMSG_HDRLEN, &sgh, sizeof(sgh));
    na.nla_len = 0u;
    na.nla_type = NL80211_ATTR_BSS;
    memcpy(bad + NLMSG_LENGTH(GENL_HDRLEN), &na, sizeof(na));
    CHECK(dijun_nlp_parse_nl80211_scan_msg_seq(bad, nh.nlmsg_len, 2u, taps, &tcnt, 4u) == 0 &&
              tcnt == 0u,
          "T4: nla_len=0 terminates attribute loop cleanly");
    na.nla_len = 64u;
    memcpy(bad + NLMSG_LENGTH(GENL_HDRLEN), &na, sizeof(na));
    CHECK(dijun_nlp_parse_nl80211_scan_msg_seq(bad, nh.nlmsg_len, 2u, taps, &tcnt, 4u) == 0 &&
              tcnt == 0u,
          "T4: nla_len>remaining terminates attribute loop cleanly");
    printf("[PASS] T4: dynamic MSG_PEEK|MSG_TRUNC netlink (12K/64K/multi/station/EINTR/neg)\n");
}

static void test_t5_cells_wifi_baro_tolerance(const char *wd)
{
    const char *cells_txt =
        "# serving cells exported by dijun_ril_bridge\r\n"
        "; comment line\n"
        "  460,00,12345,67890123,-85,6,1700000000000 # LTE 7-col\r\n"
        "460,00,12345,67890123,-85,6,1700000000001\n" /* duplicate -> skipped */
        "460,11,456789,12345678901,-94,20,1700000000000\n" /* 5G NR 64-bit NCI */
        "460,1,22222,33333,NR,-96\n" /* string RAT */
        "460 0 -1 44444 -88\n" /* space-separated + unknown lac=-1 -> 0 */
        "0,0,1,1,-80\n";
    DijunNlpCellInfo cells[6];
    memset(cells, 0, sizeof(cells));
    uint32_t n = dijun_nlp_parse_cells_text(cells_txt, strlen(cells_txt), 0, cells, 6u);
    CHECK(n == 4u, "T5: parsed 4 unique valid cells");
    if (n == 4u) {
        CHECK(cells[0].mcc == 460 && cells[0].mnc == 0 && cells[0].lac == 12345 &&
                  cells[0].cid == 67890123LL && cells[0].signal_dbm == -85,
              "T5: RIL 7-col LTE cell");
        CHECK(cells[1].mcc == 460 && cells[1].mnc == 11 && cells[1].cid == 12345678901LL &&
                  cells[1].signal_dbm == -94,
              "T5: 5G NR 64-bit NCI cell");
        CHECK(cells[2].mcc == 460 && cells[2].mnc == 1 && cells[2].signal_dbm == -96,
              "T5: string-RAT 6-col cell");
        CHECK(cells[3].lac == 0 && cells[3].cid == 44444LL && cells[3].signal_dbm == -88,
              "T5: space-separated cell with lac=-1 normalized to 0");
    }

    /* Sentinel & malformed rejections */
    const char *bad_cells =
        "0,0,10,100,-80\n"
        "1000,0,10,100,-80\n"
        "460,-1,10,100,-80\n"
        "460,0,10,0,-80\n"
        "460,0,10,2147483647,-80\n"
        "460,0,10,9223372036854775807,-80\n"
        "460,0,10,abc,-80\n"
        "460,0,10\n";
    CHECK(dijun_nlp_parse_cells_text(bad_cells, strlen(bad_cells), 0, cells, 4u) == 0u,
          "T5: invalid & UNAVAILABLE sentinel cells rejected");

    /* Truncated EOF line discarded, non-truncated no-newline EOF kept */
    const char *no_nl = "460,0,111,222,-79";
    CHECK(dijun_nlp_parse_cells_text(no_nl, strlen(no_nl), 0, cells, 4u) == 1u &&
              cells[0].signal_dbm == -79,
          "T5: non-truncated no-newline cell kept");
    CHECK(dijun_nlp_parse_cells_text(no_nl, strlen(no_nl), 1, cells, 4u) == 0u,
          "T5: truncated EOF cell discarded");

    /* Legacy 6-col rat,dbm + 4-col minimal */
    const char *leg = "460,0,100,200,6,-92\n460,0,100,201\n";
    CHECK(dijun_nlp_parse_cells_text(leg, strlen(leg), 0, cells, 4u) == 2u &&
              cells[0].signal_dbm == -92 && cells[1].signal_dbm == -85,
          "T5: 6-col rat,dbm and 4-col default -85");

    /* End-to-end comment lines in baro_alt_m.txt + wifi_scan.txt */
    char dir[192], baro_p[224], wifi_p[224], cell_p[224], cfg_p[224], cache_p[224];
    snprintf(dir, sizeof(dir), "%s/t5", wd);
    mkdir_p(dir);
    snprintf(baro_p, sizeof(baro_p), "%s/baro.txt", dir);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi.txt", dir);
    snprintf(cell_p, sizeof(cell_p), "%s/cell.txt", dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg.json", dir);
    snprintf(cache_p, sizeof(cache_p), "%s/c.json", dir);
    (void)unlink(cache_p);
    CHECK(write_text_file(baro_p, "# spl07 barometer\r\n1013.25, 58.5\r\n") == 0, "T5: write baro");
    CHECK(write_text_file(wifi_p, "# comment\n02:aa:00:00:00:01,-61,5180 # home\r\n") == 0,
          "T5: write wifi");
    CHECK(write_text_file(cell_p, "# cell\n460,00,1234,56789,-83,6,12345\n") == 0, "T5: write cell");
    char cj[2048];
    snprintf(cj, sizeof(cj),
             "{\"enabled\":true,\"allow_public_api\":true,"
             "\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\",\"baro_alt_path\":\"%s\","
             "\"cache_path\":\"%s/c.json\",\"anchor_path\":\"%s/a.json\","
             "\"privacy_conf_path\":\"%s/none.conf\"}\n",
             wifi_p, cell_p, baro_p, dir, dir, dir);
    CHECK(write_text_file(cfg_p, cj) == 0, "T5: write cfg");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T5: alloc res");
    if (res) {
        CHECK(dijun_nlp_init(res, cfg_p) == 0, "T5: init");
        MockHttpCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        res->http_transport_hook = mock_http_hook;
        res->http_transport_user = &hctx;
        DijunNlpFix fix;
        memset(&fix, 0, sizeof(fix));
        CHECK(dijun_nlp_resolve(res, 1000ULL, 1765000000000LL, &fix) == 0 &&
                  res->last_n_aps == 1u && res->last_n_cells == 1u &&
                  fix.has_altitude == 1 && fabs(fix.altitude - 58.5) < 0.2,
              "T5: wifi/cell/baro files with # comments and CRLF resolved cleanly");
        free(res);
    }
    printf("[PASS] T5: read_cells / wifi_scan / baro_alt tolerance\n");
}

static void test_t6_err_stage_classifier(const char *wd)
{
    CHECK(strcmp(dijun_nlp_classify_err_stage("privacy_block", 1, 0, 0, 0, 0, 0), "privacy_block") == 0,
          "T6: privacy_block");
    CHECK(strcmp(dijun_nlp_classify_err_stage("startup", 1, 0, 0, 0, 0, 0), "privacy_block") == 0,
          "T6: startup w/ priv=1 -> privacy_block");
    CHECK(strcmp(dijun_nlp_classify_err_stage("ip_all_fail", 0, 0, 0, -EHOSTUNREACH, 0, 0),
                 "net_offline") == 0,
          "T6: ip_all_fail w/ curl_rc -> net_offline");
    CHECK(strcmp(dijun_nlp_classify_err_stage("api_net", 0, 2, 1, -7, 0, 0), "net_offline") == 0,
          "T6: api_net -> net_offline");
    CHECK(strcmp(dijun_nlp_classify_err_stage("no_aps_cells", 0, 0, 0, 0, 0, 0), "no_aps_cells") == 0,
          "T6: no_aps_cells");
    CHECK(strcmp(dijun_nlp_classify_err_stage("ip_all_fail", 0, 0, 0, 0, 200, 0), "no_aps_cells") == 0,
          "T6: ip_all_fail HTTP 200 + 0 aps/cells -> no_aps_cells");
    CHECK(strcmp(dijun_nlp_classify_err_stage("api_ok", 0, 2, 0, 0, 200, 1), "ok") == 0, "T6: ok");
    CHECK(strcmp(dijun_nlp_classify_err_stage("tier1_cache", 1, 1, 0, 0, 0, 1), "ok") == 0,
          "T6: tier1_cache hit under privacy mode -> ok");

    char dir[192], cfg_p[224];
    snprintf(dir, sizeof(dir), "%s/t6", wd);
    mkdir_p(dir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg.json", dir);
    char cj[2048];
    snprintf(cj, sizeof(cj),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":true,"
             "\"wifi_scan_path\":\"%s/no_w\",\"cell_info_path\":\"%s/no_c\","
             "\"cache_path\":\"%s/no_cache\",\"anchor_path\":\"%s/no_anc\","
             "\"privacy_conf_path\":\"%s/priv.conf\",\"fallback_host\":\"\",\"fallback_port\":0}\n",
             dir, dir, dir, dir, dir);
    CHECK(write_text_file(cfg_p, cj) == 0, "T6: write cfg");
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T6: alloc res");
    if (res) {
        CHECK(dijun_nlp_init(res, cfg_p) == 0, "T6: init");
        MockHttpCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        hctx.mode = 1;
        res->http_transport_hook = mock_http_hook;
        res->http_transport_user = &hctx;
        DijunNlpFix fix;
        memset(&fix, 0, sizeof(fix));
        CHECK(dijun_nlp_resolve(res, 1000ULL, 1765000000000LL, &fix) < 0 &&
                  strcmp(res->last_err_stage, "no_aps_cells") == 0,
              "T6: 0 APs/cells + no fallback sets last_err_stage=no_aps_cells");

        /* Net offline with fallback host */
        snprintf(res->cfg.fallback_host, sizeof(res->cfg.fallback_host), "free.freeipapi.com");
        res->cfg.fallback_port = 443u;
        CHECK(dijun_nlp_resolve(res, 20000ULL, 1765000020000LL, &fix) < 0 &&
                  strcmp(dijun_nlp_classify_err_stage(res->last_err_stage, 0, 0, 0,
                                                      res->last_curl_rc, res->last_http_code, 0),
                         "net_offline") == 0,
              "T6: unreachable fallback classifies as net_offline");

        /* Privacy lock sets last_err_stage=privacy_block on BOTH epo & resolve with 0 HTTP calls */
        hctx.calls = 0;
        dijun_nlp_set_offline_privacy(res, 1);
        res->last_err_stage[0] = '\0';
        CHECK(dijun_nlp_maybe_refresh_epo(res, 30000ULL, 1765000030000LL) == -EPERM &&
                  strcmp(res->last_err_stage, "privacy_block") == 0 && hctx.calls == 0,
              "T6: maybe_refresh_epo sets privacy_block and sends 0 B");
        res->last_err_stage[0] = '\0';
        CHECK(dijun_nlp_resolve(res, 40000ULL, 1765000040000LL, &fix) < 0 &&
                  strcmp(res->last_err_stage, "privacy_block") == 0 && hctx.calls == 0,
              "T6: resolve sets privacy_block and sends 0 B");
        free(res);
    }
    printf("[PASS] T6: canonical last_err_stage classifier & telemetry\n");
}

static int send_wire_frame(int fd, uint16_t type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr;
    hdr.magic = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type = type;
    hdr.payload_len = plen;
    hdr.reserved = 0u;
    if (send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) return -1;
    if (plen > 0u && payload) {
        if (send(fd, payload, plen, MSG_NOSIGNAL) != (ssize_t)plen) return -1;
    }
    return 0;
}

static int recv_wire_exact(int fd, void *buf, size_t len, int tmo_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int rc = poll(&pfd, 1, tmo_ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return -1;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

typedef struct {
    int lfd;
    atomic_int start_rx_cnt;
    atomic_int stop_flag;
} MockSidecarCtx;

static void *mock_sidecar_thread(void *arg)
{
    MockSidecarCtx *ctx = (MockSidecarCtx *)arg;
    for (int conn = 0; conn < 2 && !atomic_load(&ctx->stop_flag); ++conn) {
        struct pollfd pfd = { .fd = ctx->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 2000) <= 0) break;
        int sfd = accept4(ctx->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (sfd < 0) break;
        uint8_t payload[512];
        while (!atomic_load(&ctx->stop_flag)) {
            DijunGnssFrameHdr hdr;
            if (recv_wire_exact(sfd, &hdr, sizeof(hdr), 500) != 0) break;
            if (hdr.payload_len > sizeof(payload)) break;
            if (hdr.payload_len > 0u && recv_wire_exact(sfd, payload, hdr.payload_len, 500) != 0) {
                break;
            }
            if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
                int c = atomic_fetch_add(&ctx->start_rx_cnt, 1) + 1;
                if (c == 1) {
                    /* Send 3 NMEA frames */
                    for (int k = 0; k < 3; ++k) {
                        const char *sent = "$GNGGA,120000.00,,,,,0,00,99.99,,,,,,*7B";
                        size_t slen = strlen(sent);
                        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 64u];
                        DijunGnssWireNmeaHdr nh = { .timestamp_ms = 1765000000000LL,
                                                    .length = (uint32_t)slen,
                                                    .reserved = 0u };
                        memcpy(nbuf, &nh, sizeof(nh));
                        memcpy(nbuf + sizeof(nh), sent, slen);
                        (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_NMEA, nbuf,
                                              (uint32_t)(sizeof(nh) + slen));
                    }
                    /* Send SV_STATUS with inflated count=999 but only 11 real items (tests clamp!)
                     * with realistic outdoor CN0 + USED_IN_FIX so subsequent HW fix passes R11 emit gate */
                    uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + 11u * sizeof(DijunGnssWireSvItem)];
                    memset(sbuf, 0, sizeof(sbuf));
                    DijunGnssWireSvHdr svh = { .count = 999u, .reserved = 0u };
                    memcpy(sbuf, &svh, sizeof(svh));
                    DijunGnssWireSvItem *sitems = (DijunGnssWireSvItem *)(sbuf + sizeof(svh));
                    for (uint32_t si = 0u; si < 11u; ++si) {
                        sitems[si].satellite_id = (int16_t)(si + 1u);
                        sitems[si].constellation_type = OHOS_GNSS_CONSTELLATION_GPS;
                        sitems[si].elevation = 45.0f;
                        sitems[si].azimuth = (float)((si * 36u) % 360u);
                        sitems[si].cn0 = 38.0f + (float)si * 0.5f;
                        sitems[si].additional_info = OHOS_SV_INFO_USED_IN_FIX;
                    }
                    (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, (uint32_t)sizeof(sbuf));

                    /* Send 1 valid HW location */
                    DijunGnssWireLocation loc;
                    memset(&loc, 0, sizeof(loc));
                    loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
                    loc.latitude = 31.2304;
                    loc.longitude = 121.4737;
                    loc.horizontal_accuracy = 3.5f;
                    (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_LOCATION, &loc, (uint32_t)sizeof(loc));
                    usleep(60000);
                    /* Drop connection to trigger reconnect replay of CMD_START! */
                    break;
                }
            }
        }
        close(sfd);
    }
    return NULL;
}

static int connect_unix_retry(const char *path, int max_tries)
{
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sun.sun_path)) return -1;
    memcpy(sun.sun_path, path, strlen(path) + 1u);
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0 && connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) == 0) {
            return fd;
        }
        if (fd >= 0) close(fd);
        usleep(25000);
    }
    return -1;
}

static void drain_fd_nonblock(int fd)
{
    uint8_t tmp[512];
    for (;;) {
        ssize_t n = recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT);
        if (n <= 0) break;
    }
}

static void run_bridge_daemon_case(const char *gnss_bin, const char *cdir,
                                   const char *priv_content, int allow_api, int with_sidecar,
                                   char *out_status, size_t out_cap)
{
    mkdir_p(cdir);
    char sock[224], sc_sock[224], mirror[224], blog[224], priv_p[224], cfg_p[224];
    snprintf(sock, sizeof(sock), "%s/gnss.sock", cdir);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sidecar.sock", cdir);
    snprintf(mirror, sizeof(mirror), "%s/gnss_bridge.status", cdir);
    snprintf(blog, sizeof(blog), "%s/gnss_bridge.log", cdir);
    snprintf(priv_p, sizeof(priv_p), "%s/nlp_privacy.conf", cdir);
    snprintf(cfg_p, sizeof(cfg_p), "%s/nlp_config.json", cdir);
    (void)unlink(sock);
    (void)unlink(sc_sock);
    (void)unlink(mirror);

    CHECK(write_text_file(priv_p, priv_content) == 0, "T7: write priv");
    char cj[2048];
    snprintf(cj, sizeof(cj),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_public_api\":%s,"
             "\"qepo_enabled\":%s,\"privacy_conf_path\":\"%s\","
             "\"wifi_scan_path\":\"%s/no_w\",\"cell_info_path\":\"%s/no_c\","
             "\"cache_path\":\"%s/no_cache\",\"anchor_path\":\"%s/no_anc\","
             "\"epo_output_path\":\"%s/EPO.DAT\",\"epo_mirror_path\":\"\","
             "\"fallback_scheme\":\"http\",\"fallback_host\":\"127.0.0.1\","
             "\"fallback_port\":1,\"http_timeout_ms\":100}\n",
             (allow_api & 1) ? "true" : "false",
             (allow_api & 2) ? "true" : "false",
             priv_p, cdir, cdir, cdir, cdir, cdir);
    CHECK(write_text_file(cfg_p, cj) == 0, "T7: write cfg");

    MockSidecarCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.lfd = -1;
    pthread_t sth;
    int started_sth = 0;
    if (with_sidecar) {
        sctx.lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(sctx.lfd >= 0, "T7: sidecar socket");
        struct sockaddr_un ssun;
        memset(&ssun, 0, sizeof(ssun));
        ssun.sun_family = AF_UNIX;
        CHECK(strlen(sc_sock) < sizeof(ssun.sun_path), "T7: sc_sock fits sun_path");
        if (strlen(sc_sock) < sizeof(ssun.sun_path)) {
            memcpy(ssun.sun_path, sc_sock, strlen(sc_sock) + 1u);
            CHECK(bind(sctx.lfd, (const struct sockaddr *)&ssun, sizeof(ssun)) == 0 &&
                      listen(sctx.lfd, 4) == 0,
                  "T7: sidecar bind/listen");
            CHECK(pthread_create(&sth, NULL, mock_sidecar_thread, &sctx) == 0, "T7: start sidecar");
            started_sth = 1;
        }
    }

    pid_t pid = fork();
    CHECK(pid >= 0, "T7: fork bridge");
    if (pid == 0) {
        (void)umask(0077);
        setenv("DIJUN_GNSS_STATUS_MIRROR", mirror, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", blog, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        execl(gnss_bin, gnss_bin,
              "--allow-self-uid", "--max-sessions", "1",
              "--socket", sock,
              "--sidecar-sock", sc_sock,
              "--nlp-config", cfg_p,
              "--nlp-delay-ms", "10",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(sock, 80);
    CHECK(cfd >= 0, "T7: connect bridge");
    if (cfd >= 0) {
        CHECK(send_wire_frame(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "T7: ENABLE");
        usleep(80000);
        CHECK(send_wire_frame(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T7: START");
        if (with_sidecar) {
            for (int i = 0; i < 60 && atomic_load(&sctx.start_rx_cnt) < 2; ++i) {
                drain_fd_nonblock(cfd);
                usleep(30000);
            }
            CHECK(atomic_load(&sctx.start_rx_cnt) == 2, "T7: sidecar saw initial + replay CMD_START");
        } else {
            usleep(220000);
        }
        drain_fd_nonblock(cfd);
        CHECK(send_wire_frame(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T7: STOP");
        usleep(40000);
        CHECK(send_wire_frame(cfd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) == 0, "T7: DISABLE");
        close(cfd);
    }

    int wst = 0;
    CHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
          "T7: bridge clean exit 0");

    if (started_sth) {
        atomic_store(&sctx.stop_flag, 1);
        (void)pthread_join(sth, NULL);
    }
    if (sctx.lfd >= 0) {
        close(sctx.lfd);
    }

    struct stat mst;
    CHECK(lstat(mirror, &mst) == 0 && S_ISREG(mst.st_mode) && (mst.st_mode & 0777) == 0644,
          "T7: gnss_bridge.status is regular 0644 file");
    int rn = read_text_file(mirror, out_status, out_cap);
    CHECK(rn > 0, "T7: read gnss_bridge.status");
    CHECK(strstr(out_status, "build=fix-r8-r7-gnss-20261217") != NULL, "T7: new build tag");
    CHECK(strstr(out_status, "lat=") == NULL && strstr(out_status, "lon=") == NULL &&
              strstr(out_status, "bssid") == NULL,
          "T7: zero PII in gnss_bridge.status");
}

static void test_t7_bridge_daemon_e2e(const char *wd, const char *gnss_bin)
{
    char st[1024];
    char d[384];

    /* 7a: Active privacy lock -> privacy_block preserved across EPO & STOP (Bug #3 fixed!) */
    snprintf(d, sizeof(d), "%s/t7a", wd);
    run_bridge_daemon_case(gnss_bin, d,
                           "offline_privacy_mode=1\npure_offline_mode=0\n", 3, 0, st, sizeof(st));
    CHECK(strstr(st, "offline_privacy_mode=1") != NULL &&
              strstr(st, "epo_rc=-1 ") != NULL &&
              strstr(st, "last_err_stage=privacy_block ") != NULL &&
              strstr(st, "cmd_start_tx=0 ") != NULL,
          "T7a: privacy lock shows offline_privacy_mode=1 epo_rc=-1 last_err_stage=privacy_block");

    /* 7b: R2 stock comment conf (with offline_privacy_mode=0) + qepo/api disabled -> no_aps_cells */
    snprintf(d, sizeof(d), "%s/t7b", wd);
    run_bridge_daemon_case(gnss_bin, d, k_r2_stock_privacy_conf, 0, 0, st, sizeof(st));
    CHECK(strstr(st, "offline_privacy_mode=0") != NULL &&
              strstr(st, "epo_rc=-2 ") != NULL &&
              strstr(st, "last_err_stage=no_aps_cells ") != NULL &&
              strstr(st, "cmd_start_tx=0 ") != NULL,
          "T7b: R2 stock conf unlocks privacy mode (0, not -EPERM) and reports no_aps_cells");

    /* 7c: R2 stock comment conf + local refused loopback HTTP port 1 -> net_offline preserved across retry */
    snprintf(d, sizeof(d), "%s/t7c", wd);
    run_bridge_daemon_case(gnss_bin, d, k_r2_stock_privacy_conf, 1, 0, st, sizeof(st));
    CHECK(strstr(st, "offline_privacy_mode=0") != NULL &&
              strstr(st, "curl_rc=-5 ") != NULL &&
              strstr(st, "last_err_stage=net_offline ") != NULL &&
              strstr(st, "cmd_start_tx=0 ") != NULL,
          "T7c: R2 stock conf unlocks privacy mode and preserves net_offline across rate-limited retry");

    /* 7d: Mock Sidecar -> cmd_start_tx=2 (initial + reconnect replay), nmea_rx_lines=3, sv_in_view=11, hw_emitted=1, ok */
    snprintf(d, sizeof(d), "%s/t7d", wd);
    run_bridge_daemon_case(gnss_bin, d, k_r2_stock_privacy_conf, 0, 1, st, sizeof(st));
    CHECK(strstr(st, "offline_privacy_mode=0") != NULL &&
              strstr(st, "cmd_start_tx=2 ") != NULL &&
              strstr(st, "nmea_rx_lines=3 ") != NULL &&
              strstr(st, "sv_in_view=11 ") != NULL &&
              strstr(st, "hw_emitted=1 ") != NULL &&
              strstr(st, "last_err_stage=ok ") != NULL,
          "T7d: sidecar cmd_start_tx=2 nmea_rx_lines=3 sv_in_view=11(clamped) hw_emitted=1 ok");

    printf("[PASS] T7: end-to-end dijun_gnss_bridge status mirror verified\n");
}

typedef struct {
    int tid;
    const char *shared_priv;
    const char *dir;
} TsanWorkerArg;

static void *tsan_worker_fn(void *arg)
{
    TsanWorkerArg *a = (TsanWorkerArg *)arg;
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    if (!res) return NULL;
    dijun_nlp_config_defaults(&res->cfg);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", a->shared_priv);

    for (int i = 0; i < 60; ++i) {
        if (a->tid == 0) {
            char tp[416];
            snprintf(tp, sizeof(tp), "%s/tmp.%d", a->dir, i & 3);
            const char *txt = (i & 1) ? "offline_privacy_mode=1\n" : k_r2_stock_privacy_conf;
            if (write_text_file(tp, txt) == 0) {
                (void)rename(tp, a->shared_priv);
            }
        }
        (void)dijun_nlp_reload_privacy_conf(res, (i % 5) == 0);
        int pm = -1;
        CHECK(dijun_nlp_parse_privacy_conf_text(k_r2_stock_privacy_conf,
                                                strlen(k_r2_stock_privacy_conf), &pm) == 1 &&
                  pm == 0,
              "T8: concurrent parse R2 conf");
        DijunNlpCellInfo cs[2];
        const char *ct = "460,00,123,456789,-84,6,999\n";
        CHECK(dijun_nlp_parse_cells_text(ct, strlen(ct), 0, cs, 2u) == 1u,
              "T8: concurrent parse cells");
        CHECK(strcmp(dijun_nlp_classify_err_stage("privacy_block", 1, 0, 0, 0, 0, 0),
                     "privacy_block") == 0,
              "T8: concurrent classify");
        if ((i % 15) == 0) {
            size_t fsz = (i & 1) ? 12288u : 32768u;
            int sv[2] = { -1, -1 };
            if (make_dgram_pair(sv, 262144) == 0) {
                size_t flen = 0u;
                uint8_t *fp = build_large_getfamily_pkt(fsz, 1u, 0u, (uint16_t)(20 + a->tid), &flen);
                if (fp) {
                    (void)send(sv[1], fp, flen, MSG_NOSIGNAL);
                    free(fp);
                }
                uint8_t *rx = NULL;
                size_t rlen = 0u;
                int rc = dijun_nlp_nl_recv_alloc(sv[0], DIJUN_NLP_NL_MIN_CAP,
                                                 DIJUN_NLP_NL_MAX_CAP, &rx, &rlen);
                uint16_t got_f = 0u;
                int im = 0, se = 0;
                CHECK(rc == 0 && flen == fsz && rlen == flen &&
                          dijun_nlp_parse_genl_getfamily_msg(rx, rlen, 1u, &got_f, &im, &se) == 1 &&
                          got_f == (uint16_t)(20 + a->tid),
                      "T8: concurrent dynamic nl_recv_alloc");
                free(rx);
                close(sv[0]);
                close(sv[1]);
            }
        }
    }
    free(res);
    return NULL;
}

static void test_t8_tsan_stress(const char *wd)
{
    char dir[192], shared_p[224];
    snprintf(dir, sizeof(dir), "%s/t8", wd);
    mkdir_p(dir);
    snprintf(shared_p, sizeof(shared_p), "%s/shared_privacy.conf", dir);
    CHECK(write_text_file(shared_p, k_r2_stock_privacy_conf) == 0, "T8: seed shared conf");

    pthread_t ths[4];
    TsanWorkerArg args[4];
    for (int t = 0; t < 4; ++t) {
        args[t].tid = t;
        args[t].shared_priv = shared_p;
        args[t].dir = dir;
        CHECK(pthread_create(&ths[t], NULL, tsan_worker_fn, &args[t]) == 0, "T8: create thread");
    }
    for (int t = 0; t < 4; ++t) {
        (void)pthread_join(ths[t], NULL);
    }
    printf("[PASS] T8: 4-thread TSan concurrency stress passed\n");
}

static int t9_offline_http_hook(const char *method, const char *url,
                                const char *content_type, const void *req_body, size_t req_len,
                                uint32_t timeout_ms, uint8_t *resp_buf, size_t resp_cap,
                                size_t *out_len, int *out_http_code, void *user)
{
    (void)method; (void)url; (void)content_type; (void)req_body; (void)req_len;
    (void)timeout_ms; (void)resp_buf; (void)resp_cap; (void)user;
    if (out_len) *out_len = 0u;
    if (out_http_code) *out_http_code = 0;
    return -EHOSTUNREACH;
}

static int t9_epo_ok_http_hook(const char *method, const char *url,
                               const char *content_type, const void *req_body, size_t req_len,
                               uint32_t timeout_ms, uint8_t *resp_buf, size_t resp_cap,
                               size_t *out_len, int *out_http_code, void *user)
{
    (void)method; (void)url; (void)content_type; (void)req_body; (void)req_len;
    (void)timeout_ms; (void)user;
    if (resp_cap < 720u) return -ENOSPC;
    memset(resp_buf, 0x42, 720u);
    if (out_len) *out_len = 720u;
    if (out_http_code) *out_http_code = 200;
    return 0;
}

static int t9_capture_req_hook(const char *method, const char *url,
                               const char *content_type, const void *req_body, size_t req_len,
                               uint32_t timeout_ms, uint8_t *resp_buf, size_t resp_cap,
                               size_t *out_len, int *out_http_code, void *user)
{
    (void)method; (void)url; (void)content_type; (void)timeout_ms;
    (void)resp_buf; (void)resp_cap;
    char *dst = (char *)user;
    if (dst && dst[0] == '\0' && req_body && req_len > 0u) {
        size_t cp = (req_len < 1023u) ? req_len : 1023u;
        memcpy(dst, req_body, cp);
        dst[cp] = '\0';
    }
    if (out_len) *out_len = 0u;
    if (out_http_code) *out_http_code = 0;
    return -EHOSTUNREACH;
}

typedef struct {
    int         lfd;
    const char *sock_path;
} T9ScArg;

static void *t9_malformed_nmea_sc_thread(void *arg)
{
    T9ScArg *sa = (T9ScArg *)arg;
    int sfd = accept(sa->lfd, NULL, NULL);
    if (sfd < 0) return NULL;
    if (sa->sock_path) (void)unlink(sa->sock_path);
    DijunGnssFrameHdr hdr;
    uint8_t buf[256];
    for (int i = 0; i < 12; ++i) {
        if (recv_wire_exact(sfd, &hdr, sizeof(hdr), 800) != 0) break;
        if (hdr.payload_len > sizeof(buf)) break;
        if (hdr.payload_len > 0u && recv_wire_exact(sfd, buf, hdr.payload_len, 800) != 0) break;
        if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
            /* 1) Empty NMEA frame (length=0) must NOT increment nmea_rx_lines */
            DijunGnssWireNmeaHdr nh0 = { .timestamp_ms = 1, .length = 0u, .reserved = 0u };
            (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_NMEA, &nh0, (uint32_t)sizeof(nh0));
            /* 2) Truncated NMEA frame (length=50, payload only 4 bytes) must NOT increment */
            uint8_t trunc_buf[sizeof(DijunGnssWireNmeaHdr) + 4u];
            DijunGnssWireNmeaHdr nh1 = { .timestamp_ms = 2, .length = 50u, .reserved = 0u };
            memcpy(trunc_buf, &nh1, sizeof(nh1));
            memcpy(trunc_buf + sizeof(nh1), "$GNG", 4u);
            (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_NMEA, trunc_buf, (uint32_t)sizeof(trunc_buf));
            /* 3) Single valid NMEA frame */
            const char *good = "$GNGGA,120000.00,,,,,0,00,99.99,,,,,,*7B";
            size_t glen = strlen(good);
            uint8_t gbuf[sizeof(DijunGnssWireNmeaHdr) + 64u];
            DijunGnssWireNmeaHdr nh2 = { .timestamp_ms = 3, .length = (uint32_t)glen, .reserved = 0u };
            memcpy(gbuf, &nh2, sizeof(nh2));
            memcpy(gbuf + sizeof(nh2), good, glen);
            (void)send_wire_frame(sfd, DIJUN_GNSS_EVT_NMEA, gbuf, (uint32_t)(sizeof(nh2) + glen));
            usleep(60000);
            break;
        }
    }
    close(sfd);
    return NULL;
}

static void test_t9_adversarial_regressions(const char *wd, const char *gnss_bin)
{
    /* T9a: NLMSG_NOOP ignored before GETFAMILY and inside GET_SCAN dump */
    {
        int sv[2];
        CHECK(make_dgram_pair(sv, 65536) == 0, "T9a: socketpair");
        struct nlmsghdr noop1;
        memset(&noop1, 0, sizeof(noop1));
        noop1.nlmsg_len = (uint32_t)sizeof(noop1);
        noop1.nlmsg_type = NLMSG_NOOP;
        noop1.nlmsg_seq = 1u;
        size_t flen = 0u;
        uint8_t *fam = build_large_getfamily_pkt(4096u, 1u, 0u, 37u, &flen);
        CHECK(fam != NULL, "T9a: build fam");
        struct nlmsghdr noop2 = noop1;
        noop2.nlmsg_seq = 2u;
        uint8_t bss[256], done[64];
        const uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
        size_t blen = build_scan_bss_msg(bss, sizeof(bss), 2u, 37u, NLM_F_MULTI, mac, 5745u, -5400, 0u);
        size_t dlen = build_done_msg(done, sizeof(done), 2u);
        CHECK(send(sv[1], &noop1, sizeof(noop1), 0) == (ssize_t)sizeof(noop1), "T9a: send noop1");
        CHECK(send(sv[1], fam, flen, 0) == (ssize_t)flen, "T9a: send fam");
        CHECK(send(sv[1], &noop2, sizeof(noop2), 0) == (ssize_t)sizeof(noop2), "T9a: send noop2");
        CHECK(send(sv[1], bss, blen, 0) == (ssize_t)blen, "T9a: send bss");
        CHECK(send(sv[1], done, dlen, 0) == (ssize_t)dlen, "T9a: send done");
        DijunNlpWifiAp aps[4];
        memset(aps, 0, sizeof(aps));
        uint16_t fid = 0u;
        int sdone = 0;
        uint32_t cnt = dijun_nlp_harvest_nl80211_on_fd(sv[0], 5u, 120, aps, 0u, 4u, &fid, &sdone);
        CHECK(fid == 37u && sdone == 1 && cnt == 1u && aps[0].freq_mhz == 5745 && aps[0].rssi_dbm == -54,
              "T9a: NLMSG_NOOP ignored in GETFAMILY and GET_SCAN");
        free(fam);
        close(sv[0]);
        close(sv[1]);
    }

    /* T9b: CTRL_CMD_DELFAMILY rejected, NLMSG_OVERRUN -> -ENOBUFS, NLMSG_DONE(err<0) propagated */
    {
        size_t flen = 0u;
        uint8_t *del = build_large_getfamily_pkt(4096u, 1u, 0u, 99u, &flen);
        CHECK(del != NULL, "T9b: alloc del");
        struct genlmsghdr gh;
        memcpy(&gh, del + NLMSG_HDRLEN, sizeof(gh));
        gh.cmd = CTRL_CMD_DELFAMILY;
        memcpy(del + NLMSG_HDRLEN, &gh, sizeof(gh));
        uint16_t fid = 0u;
        int im = 0, se = 0;
        (void)dijun_nlp_parse_genl_getfamily_msg(del, flen, 1u, &fid, &im, &se);
        CHECK(fid == 0u, "T9b: CTRL_CMD_DELFAMILY rejected");
        free(del);

        struct nlmsghdr ovr;
        memset(&ovr, 0, sizeof(ovr));
        ovr.nlmsg_len = (uint32_t)sizeof(ovr);
        ovr.nlmsg_type = NLMSG_OVERRUN;
        ovr.nlmsg_seq = 2u;
        DijunNlpWifiAp aps[4];
        uint32_t cnt = 0u;
        CHECK(dijun_nlp_parse_nl80211_scan_msg_seq((const uint8_t *)&ovr, sizeof(ovr), 2u, aps, &cnt, 4u) == -ENOBUFS,
              "T9b: GET_SCAN NLMSG_OVERRUN returns -ENOBUFS");
        ovr.nlmsg_seq = 1u;
        CHECK(dijun_nlp_parse_genl_getfamily_msg((const uint8_t *)&ovr, sizeof(ovr), 1u, &fid, &im, &se) == -ENOBUFS,
              "T9b: GETFAMILY NLMSG_OVERRUN returns -ENOBUFS");

        struct { struct nlmsghdr nlh; int err; } de;
        memset(&de, 0, sizeof(de));
        de.nlh.nlmsg_len = (uint32_t)sizeof(de);
        de.nlh.nlmsg_type = NLMSG_DONE;
        de.nlh.nlmsg_flags = NLM_F_MULTI;
        de.nlh.nlmsg_seq = 2u;
        de.err = -ENODEV;
        CHECK(dijun_nlp_parse_nl80211_scan_msg_seq((const uint8_t *)&de, sizeof(de), 2u, aps, &cnt, 4u) == -ENODEV,
              "T9b: GET_SCAN NLMSG_DONE(-ENODEV) returns -ENODEV");
        de.err = 0;
        CHECK(dijun_nlp_parse_nl80211_scan_msg_seq((const uint8_t *)&de, sizeof(de), 2u, aps, &cnt, 4u) == 1,
              "T9b: GET_SCAN NLMSG_DONE(0) returns 1");
        de.nlh.nlmsg_seq = 1u;
        de.err = -ENOENT;
        CHECK(dijun_nlp_parse_genl_getfamily_msg((const uint8_t *)&de, sizeof(de), 1u, &fid, &im, &se) == -ENOENT,
              "T9b: GETFAMILY NLMSG_DONE(-ENOENT) returns -ENOENT");
    }

    /* T9c: Real host kernel AF_NETLINK NETLINK_GENERIC GETFAMILY + NLM_F_DUMP (if permitted) */
    {
        int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
        if (nl >= 0) {
            struct sockaddr_nl sa;
            memset(&sa, 0, sizeof(sa));
            sa.nl_family = AF_NETLINK;
            if (bind(nl, (const struct sockaddr *)&sa, sizeof(sa)) == 0) {
                struct {
                    struct nlmsghdr nlh;
                    struct genlmsghdr gh;
                    struct nlattr na;
                    char name[8];
                } req;
                memset(&req, 0, sizeof(req));
                req.nlh.nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 7u);
                req.nlh.nlmsg_type = GENL_ID_CTRL;
                req.nlh.nlmsg_flags = NLM_F_REQUEST;
                req.nlh.nlmsg_seq = 55u;
                req.gh.cmd = CTRL_CMD_GETFAMILY;
                req.gh.version = 1u;
                req.na.nla_len = (uint16_t)(NLA_HDRLEN + 7u);
                req.na.nla_type = CTRL_ATTR_FAMILY_NAME;
                memcpy(req.name, "nlctrl", 7u);
                if (send(nl, &req, req.nlh.nlmsg_len, MSG_NOSIGNAL) == (ssize_t)req.nlh.nlmsg_len) {
                    struct pollfd pfd = { .fd = nl, .events = POLLIN, .revents = 0 };
                    int pr = poll(&pfd, 1, 200);
                    if (pr > 0) {
                        uint8_t *rx = NULL;
                        size_t rlen = 0u;
                        int rc = dijun_nlp_nl_recv_alloc(nl, DIJUN_NLP_NL_MIN_CAP, DIJUN_NLP_NL_MAX_CAP,
                                                         &rx, &rlen);
                        uint16_t fid = 0u;
                        int im = 0, se = 0;
                        int parse_rc = (rc == 0)
                            ? dijun_nlp_parse_genl_getfamily_msg(rx, rlen, 55u, &fid, &im, &se)
                            : -1;
                        CHECK(rc == 0 && parse_rc == 1 && fid == GENL_ID_CTRL && se == 1,
                              "T9c: real kernel AF_NETLINK GETFAMILY nlctrl");
                        free(rx);
                    }
                }
                /* Multi-part NLM_F_DUMP of all registered generic netlink families */
                struct { struct nlmsghdr nlh; struct genlmsghdr gh; } dreq;
                memset(&dreq, 0, sizeof(dreq));
                dreq.nlh.nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN);
                dreq.nlh.nlmsg_type = GENL_ID_CTRL;
                dreq.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
                dreq.nlh.nlmsg_seq = 56u;
                dreq.gh.cmd = CTRL_CMD_GETFAMILY;
                dreq.gh.version = 1u;
                if (send(nl, &dreq, dreq.nlh.nlmsg_len, MSG_NOSIGNAL) == (ssize_t)dreq.nlh.nlmsg_len) {
                    int saw_done = 0, pkts = 0;
                    for (int k = 0; k < 64 && !saw_done; ++k) {
                        struct pollfd pfd = { .fd = nl, .events = POLLIN, .revents = 0 };
                        if (poll(&pfd, 1, 200) <= 0) break;
                        uint8_t *rx = NULL;
                        size_t rlen = 0u;
                        int rc = dijun_nlp_nl_recv_alloc(nl, DIJUN_NLP_NL_MIN_CAP, DIJUN_NLP_NL_MAX_CAP,
                                                         &rx, &rlen);
                        if (rc != 0) break;
                        pkts++;
                        uint16_t fid = 0u;
                        int im = 0;
                        int prc = dijun_nlp_parse_genl_getfamily_msg(rx, rlen, 56u, &fid, &im, &saw_done);
                        free(rx);
                        if (prc < 0) break;
                    }
                    CHECK(pkts >= 1 && saw_done == 1, "T9c: real kernel AF_NETLINK NLM_F_DUMP completed");
                }
            }
            close(nl);
        }
    }

    /* T9d: Stale privacy_block cleared when offline_privacy_mode toggles 1 -> 0 */
    {
        char dir[192], priv_p[224], priv_tmp[240], cfg_p[224], epo_p[224];
        snprintf(dir, sizeof(dir), "%s/t9", wd);
        mkdir_p(dir);
        snprintf(priv_p, sizeof(priv_p), "%s/priv.conf", dir);
        snprintf(priv_tmp, sizeof(priv_tmp), "%s/priv.conf.new", dir);
        snprintf(cfg_p, sizeof(cfg_p), "%s/cfg.json", dir);
        snprintf(epo_p, sizeof(epo_p), "%s/EPO.DAT", dir);
        CHECK(write_text_file(priv_p, "offline_privacy_mode=1\n") == 0, "T9d: write priv=1");
        char cfg[1024];
        snprintf(cfg, sizeof(cfg),
                 "{\"enabled\":true,\"qepo_enabled\":true,\"privacy_conf_path\":\"%s\","
                 "\"epo_output_path\":\"%s\",\"qepo_primary_url\":\"https://example.invalid/EPO.DAT\"}\n",
                 priv_p, epo_p);
        CHECK(write_text_file(cfg_p, cfg) == 0, "T9d: write cfg");
        DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
        CHECK(res != NULL && dijun_nlp_init(res, cfg_p) == 0, "T9d: init");
        if (res) {
            res->http_transport_hook = t9_offline_http_hook;
            CHECK(dijun_nlp_maybe_refresh_epo(res, 1000ULL, 1765000000000LL) == -EPERM &&
                      strcmp(res->last_err_stage, "privacy_block") == 0,
                  "T9d: priv=1 sets privacy_block");
            CHECK(write_text_file(priv_tmp, "offline_privacy_mode=0\n") == 0 &&
                      rename(priv_tmp, priv_p) == 0,
                  "T9d: flip priv 1->0");
            CHECK(dijun_nlp_maybe_refresh_epo(res, 70000ULL, 1765000069000LL) == -EIO &&
                      res->cfg.offline_privacy_mode == 0 &&
                      strcmp(res->last_err_stage, "net_offline") == 0,
                  "T9d: priv 1->0 offline updates privacy_block -> net_offline");
            CHECK(write_text_file(priv_tmp, "offline_privacy_mode=1\n") == 0 &&
                      rename(priv_tmp, priv_p) == 0 &&
                      dijun_nlp_maybe_refresh_epo(res, 140000ULL, 1765000139000LL) == -EPERM,
                  "T9d: re-enable priv=1");
            CHECK(write_text_file(priv_tmp, "offline_privacy_mode=0\n") == 0 &&
                      rename(priv_tmp, priv_p) == 0,
                  "T9d: flip priv 1->0 again");
            res->http_transport_hook = t9_epo_ok_http_hook;
            CHECK(dijun_nlp_maybe_refresh_epo(res, 210000ULL, 1765000209000LL) == 0 &&
                      strcmp(res->last_err_stage, "privacy_block") != 0,
                  "T9d: priv 1->0 EPO ok clears stale privacy_block");
            free(res);
        }
    }

    /* T9e: JSON delimiter rejects trailing '"' on unquoted number/bool + space-sep wifi_scan + BOM cell/baro */
    {
        double lat = 0.0, lon = 0.0;
        float acc = 0.0f;
        CHECK(dijun_nlp_parse_geolocate_json("{\"lat\":39.9\"evil\",\"lng\":116.4}", &lat, &lon, &acc) != 0,
              "T9e: reject unquoted number followed by quote");
        char dir[192], bcfg[224], wifi_p[224], wcfg[224], priv_p[224];
        snprintf(dir, sizeof(dir), "%s/t9", wd);
        snprintf(bcfg, sizeof(bcfg), "%s/badbool.json", dir);
        CHECK(write_text_file(bcfg, "{\"offline_privacy_mode\":true\"evil\"}\n") == 0, "T9e: write badbool");
        DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
        CHECK(res != NULL && dijun_nlp_init(res, bcfg) == 0 && res->cfg.offline_privacy_mode == 0,
              "T9e: reject unquoted bool followed by quote");
        free(res);

        snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_space.txt", dir);
        snprintf(wcfg, sizeof(wcfg), "%s/wcfg.json", dir);
        snprintf(priv_p, sizeof(priv_p), "%s/priv0.conf", dir);
        const char wtxt[] = "\xEF\xBB\xBF" "00:00:00:00:00:01 -52 5180\n";
        CHECK(write_bytes_file(wifi_p, wtxt, sizeof(wtxt) - 1u) == 0, "T9e: write BOM space wifi");
        CHECK(write_text_file(priv_p, "offline_privacy_mode=0\n") == 0, "T9e: write priv0");
        char cfg[1024];
        snprintf(cfg, sizeof(cfg),
                 "{\"enabled\":true,\"allow_public_api\":true,\"wifi_scan_path\":\"%s\","
                 "\"privacy_conf_path\":\"%s\",\"geolocate_host\":\"example.invalid\",\"geolocate_port\":443}\n",
                 wifi_p, priv_p);
        CHECK(write_text_file(wcfg, cfg) == 0, "T9e: write wcfg");
        res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
        CHECK(res != NULL && dijun_nlp_init(res, wcfg) == 0, "T9e: init wcfg");
        if (res) {
            char cap_req[1024];
            cap_req[0] = '\0';
            res->http_transport_hook = t9_capture_req_hook;
            res->http_transport_user = cap_req;
            DijunNlpFix fix;
            (void)dijun_nlp_resolve(res, 10000ULL, 1765000000000LL, &fix);
            CHECK(strstr(cap_req, "\"signalStrength\":-52") != NULL &&
                      strstr(cap_req, "\"frequency\":5180") != NULL,
                  "T9e: space-separated BOM wifi_scan preserves rssi=-52 freq=5180");
            free(res);
        }

        const char bom_cell[] = "\xEF\xBB\xBF" "460,00,1234,56789,-88,6,1000\n";
        DijunNlpCellInfo cs[4];
        uint32_t cn = dijun_nlp_parse_cells_text(bom_cell, sizeof(bom_cell) - 1u, 0, cs, 4u);
        CHECK(cn == 1u && cs[0].mcc == 460 && cs[0].mnc == 0 && cs[0].signal_dbm == -88,
              "T9e: UTF-8 BOM stripped on cell_info.txt line 1");
    }

    /* T9f: Sidecar empty/truncated NMEA rejected, disconnect updates sc_connected=0, STOP sticky */
    if (gnss_bin) {
        char dir[192], inner[224], sc[224], st[224], cfg[224], sbuf[1024];
        snprintf(dir, sizeof(dir), "%s/t9", wd);
        mkdir_p(dir);
        snprintf(inner, sizeof(inner), "%s/inner.sock", dir);
        snprintf(sc, sizeof(sc), "%s/sc.sock", dir);
        snprintf(st, sizeof(st), "%s/status", dir);
        snprintf(cfg, sizeof(cfg), "%s/off.json", dir);
        (void)unlink(inner);
        (void)unlink(sc);
        (void)unlink(st);
        CHECK(write_text_file(cfg, "{\"enabled\":false}\n") == 0, "T9f: write cfg");
        int slfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(slfd >= 0, "T9f: slfd");
        if (slfd >= 0) {
            struct sockaddr_un ssa;
            memset(&ssa, 0, sizeof(ssa));
            ssa.sun_family = AF_UNIX;
            size_t sclen = strlen(sc);
            CHECK(sclen < sizeof(ssa.sun_path), "T9f: sc path fits sun_path");
            if (sclen < sizeof(ssa.sun_path)) {
                memcpy(ssa.sun_path, sc, sclen + 1u);
            }
            if (sclen < sizeof(ssa.sun_path) &&
                bind(slfd, (const struct sockaddr *)&ssa, sizeof(ssa)) == 0 && listen(slfd, 2) == 0) {
                T9ScArg sca = { .lfd = slfd, .sock_path = sc };
                pthread_t th;
                CHECK(pthread_create(&th, NULL, t9_malformed_nmea_sc_thread, &sca) == 0, "T9f: sc thread");
                pid_t pid = fork();
                if (pid == 0) {
                    setenv("DIJUN_GNSS_STATUS_MIRROR", st, 1);
                    execl(gnss_bin, gnss_bin, "--socket", inner, "--sidecar-sock", sc,
                          "--nlp-config", cfg, "--allow-self-uid", "--max-sessions", "1", (char *)NULL);
                    _exit(127);
                }
                int cl = connect_unix_retry(inner, 60);
                CHECK(cl >= 0, "T9f: connect bridge");
                if (cl >= 0) {
                    usleep(80000);
                    CHECK(send_wire_frame(cl, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T9f: START");
                    usleep(180000);
                    memset(sbuf, 0, sizeof(sbuf));
                    (void)read_text_file(st, sbuf, sizeof(sbuf));
                    CHECK(strstr(sbuf, "sc_connected=0") != NULL &&
                              strstr(sbuf, "nmea_rx_lines=1") != NULL,
                          "T9f: disconnect updates sc_connected=0 and empty/trunc NMEA ignored");
                    CHECK(send_wire_frame(cl, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "T9f: STOP");
                    usleep(80000);
                    memset(sbuf, 0, sizeof(sbuf));
                    (void)read_text_file(st, sbuf, sizeof(sbuf));
                    CHECK(strstr(sbuf, "last_stage=stopped") != NULL &&
                              strstr(sbuf, "nmea_rx_lines=1") != NULL,
                          "T9f: last_stage=stopped preserved across reconnect and nmea_rx_lines=1");
                    close(cl);
                }
                (void)pthread_join(th, NULL);
                int wst = 0;
                (void)waitpid(pid, &wst, 0);
            }
            close(slfd);
            (void)unlink(sc);
            (void)unlink(inner);
        }

        /* T9g: Direct nmea_fd FIFO multi-sentence GSV + >2s continuous NMEA batch refresh */
        char fifo[224];
        snprintf(fifo, sizeof(fifo), "%s/nmea.fifo", dir);
        (void)unlink(inner);
        (void)unlink(st);
        (void)unlink(fifo);
        CHECK(mkfifo(fifo, 0644) == 0, "T9g: mkfifo");
        pid_t pid = fork();
        if (pid == 0) {
            setenv("DIJUN_GNSS_STATUS_MIRROR", st, 1);
            execl(gnss_bin, gnss_bin, "--socket", inner, "--no-sidecar",
                  "--nmea-dev", fifo, "--nlp-config", cfg, "--allow-self-uid",
                  "--max-sessions", "1", (char *)NULL);
            _exit(127);
        }
        int cl = connect_unix_retry(inner, 60);
        CHECK(cl >= 0, "T9g: connect bridge");
        if (cl >= 0) {
            CHECK(send_wire_frame(cl, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "T9g: START");
            int fw = open(fifo, O_WRONLY | O_CLOEXEC);
            CHECK(fw >= 0, "T9g: open fifo write");
            if (fw >= 0) {
                const char *g1 = "$GNGGA,120000.00,,,,,0,00,99.99,,,,,,*7B\r\n";
                CHECK(write(fw, g1, strlen(g1)) == (ssize_t)strlen(g1), "T9g: write first GGA");
                usleep(2100000);
                /* Send GPS(2) + BDS(2) + empty GAL(0) + repeat GPS(2) -> must report sv_in_view=4, nmea_rx_lines=5 */
                const char *bodies[4] = {
                    "GPGSV,1,1,02,01,45,120,35,02,60,240,40",
                    "GBGSV,1,1,02,05,30,090,32,06,50,180,38",
                    "GAGSV,1,1,00",
                    "GPGSV,1,1,02,01,45,120,35,02,60,240,40",
                };
                char batch[512];
                size_t bpos = 0u;
                for (int bi = 0; bi < 4; ++bi) {
                    unsigned ck = 0u;
                    for (const char *cp = bodies[bi]; *cp; ++cp) ck ^= (unsigned char)*cp;
                    int wn = snprintf(batch + bpos, sizeof(batch) - bpos, "$%s*%02X\r\n",
                                      bodies[bi], ck & 0xFFu);
                    if (wn > 0) bpos += (size_t)wn;
                }
                CHECK(write(fw, batch, bpos) == (ssize_t)bpos, "T9g: write 4-line GSV batch");
                usleep(120000);
                memset(sbuf, 0, sizeof(sbuf));
                (void)read_text_file(st, sbuf, sizeof(sbuf));
                CHECK(strstr(sbuf, "nmea_rx_lines=5") != NULL &&
                          strstr(sbuf, "sv_in_view=4") != NULL,
                      "T9g: direct nmea_fd refreshed nmea_rx_lines=5 and preserved multi-constellation sv_in_view=4");
                close(fw);
            }
            (void)send_wire_frame(cl, DIJUN_GNSS_CMD_STOP, NULL, 0u);
            close(cl);
        }
        int wst = 0;
        (void)waitpid(pid, &wst, 0);
        (void)unlink(fifo);
        (void)unlink(inner);
    }

    printf("[PASS] T9: adversarial regressions (NOOP/OVERRUN/DONE_err/real_nl/priv_1to0/json/wifi_bom/GSV/nmea_fd)\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <workdir> [host_dijun_gnss_bridge_bin]\n", argv[0]);
        return 2;
    }
    const char *wd = argv[1];
    const char *gnss_bin = (argc >= 3 && argv[2][0]) ? argv[2] : NULL;
    mkdir_p(wd);
    setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);

    int fd_before = count_open_fds();
    test_t1_r2_privacy_replay(wd);
    test_t2_privacy_parser_edge_cases(wd);
    test_t3_json_and_cascade_dedup(wd);
    test_t4_dynamic_netlink_recv();
    test_t5_cells_wifi_baro_tolerance(wd);
    test_t6_err_stage_classifier(wd);
    if (gnss_bin) {
        test_t7_bridge_daemon_e2e(wd, gnss_bin);
    }
    test_t8_tsan_stress(wd);
    test_t9_adversarial_regressions(wd, gnss_bin);
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "Global fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("R3_GNSS_NLP_SUITE=%s pass=%d fail=%d fd_delta=%d\n",
           (f == 0) ? "PASS" : "FAIL", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
